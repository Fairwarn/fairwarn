from __future__ import annotations

from collections.abc import Callable, Iterable
from contextlib import closing, nullcontext
from socket import socket
from ssl import SSLContext
from time import monotonic
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urljoin, urlsplit

import httpcore
import httpx
from httpcore._backends.base import SOCKET_OPTION
from httpcore._backends.sync import SyncStream

from fairwarn.collector.net_guard import (
    _connect_public_ip,
    _request_url,
    _resolve_with_timeout,
    _split_target,
)
from fairwarn.config import HTTP_TIMEOUT_SECONDS, MAX_BODY_BYTES, MAX_REDIRECT_HOPS, USER_AGENT
from fairwarn.errors import ScanInputError, ScanNetworkError, SsrfBlockedError
from fairwarn.models import HttpHop, HttpResult, NetworkFailure

if TYPE_CHECKING:
    from fairwarn.collector.pacing import CollectionPacer

_REDIRECTS = frozenset({301, 302, 303, 307, 308})


class _DeadlineExpiry(httpcore.ConnectTimeout):
    """A connect timeout raised before or during deadline cancellation.

    The breaker counts only genuine transport connect timeouts, so deadline
    expiry that never reached (or never finished starting) a connection stays
    unclassified. httpx still maps this to its own ConnectTimeout.
    """


class _PinnedConnectTimeout(httpcore.ConnectTimeout):
    """A timeout raised by the pinned TCP connect call itself."""


class _PinnedConnectError(httpcore.ConnectError):
    """A connection failure raised by the pinned TCP connect call itself."""


class _RequestURL(httpx.URL):
    def __str__(self) -> str:
        return self._url

    @property
    def raw_path(self) -> bytes:
        return self._target

    def __init__(self, url: str) -> None:
        super().__init__(url)
        self._url = url
        parts = urlsplit(url)
        target = parts.path
        if "?" in url:
            target += "?" + parts.query
        # HTTPX normally removes dot segments before sending the request.
        self._target = quote(target, safe="/?%:@!$&'()*+,;=[]").encode("ascii")


class _GuardedTransport(httpx.HTTPTransport):
    def handle_request(self, request: httpx.Request) -> httpx.Response:
        response = super().handle_request(request)
        location = response.headers.get("location")
        if response.status_code in _REDIRECTS and location:
            try:
                response.extensions["guarded_location"] = _redirect_url(str(request.url), location)
            except (ScanInputError, SsrfBlockedError):
                response.close()
                raise
        return response


class _DeadlineStream(httpcore.NetworkStream):
    def __init__(
        self, stream: httpcore.NetworkStream, deadline: float, clock: Callable[[], float]
    ) -> None:
        self.stream = stream
        self.clock = clock
        self.deadline = deadline

    def _remaining(self, timeout: float | None) -> float:
        remaining = max(0.0, self.deadline - self.clock())
        return min(remaining, timeout) if timeout is not None else remaining

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        remaining = self._remaining(timeout)
        if remaining <= 0:
            raise httpcore.ReadTimeout("HTTP deadline expired")
        return self.stream.read(max_bytes, remaining)

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        sock = self.stream.get_extra_info("socket")
        write_deadline = self.clock() + timeout if timeout is not None else self.deadline
        pending = memoryview(buffer)
        while pending:
            remaining = min(write_deadline, self.deadline) - self.clock()
            if remaining <= 0:
                raise httpcore.WriteTimeout("HTTP deadline expired")
            try:
                sock.settimeout(remaining)
                sent = sock.send(pending)
            except TimeoutError as exc:
                raise httpcore.WriteTimeout(str(exc)) from exc
            except OSError as exc:
                raise httpcore.WriteError(str(exc)) from exc
            if not sent:
                raise httpcore.WriteError("Connection closed during HTTP write")
            pending = pending[sent:]

    def start_tls(
        self,
        ssl_context: SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        remaining = self._remaining(timeout)
        if remaining <= 0:
            raise _DeadlineExpiry("HTTP deadline expired")
        stream = self.stream.start_tls(ssl_context, server_hostname, remaining)
        return _DeadlineStream(stream, self.deadline, self.clock)

    def get_extra_info(self, info: str) -> Any:
        return self.stream.get_extra_info(info)

    def close(self) -> None:
        self.stream.close()


class _PinnedBackend(httpcore.NetworkBackend):
    def __init__(
        self,
        validated_ip: str,
        deadline: float,
        clock: Callable[[], float],
        connect: Callable[[str, int, float], socket],
    ) -> None:
        self.validated_ip = validated_ip
        self.clock = clock
        self.connect = connect
        self.deadline = deadline

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        remaining = self.deadline - self.clock()
        if timeout is not None:
            remaining = min(timeout, remaining)
        if remaining <= 0:
            raise _DeadlineExpiry("HTTP deadline expired")
        try:
            sock = self.connect(self.validated_ip, port, remaining)
        except TimeoutError as exc:
            raise _PinnedConnectTimeout(str(exc)) from exc
        except OSError as exc:
            raise _PinnedConnectError(str(exc)) from exc
        return _DeadlineStream(SyncStream(sock), self.deadline, self.clock)


def pinned_transport(
    validated_ip: str,
    deadline: float,
    *,
    clock: Callable[[], float],
    connect: Callable[[str, int, float], socket] | None = None,
    transport_type: type[httpx.HTTPTransport] = httpx.HTTPTransport,
) -> httpx.HTTPTransport:
    transport = transport_type(
        trust_env=False, limits=httpx.Limits(max_keepalive_connections=0), retries=0
    )
    # HTTPX does not expose the network backend through its transport constructor.
    transport._pool.close()
    transport._pool = httpcore.ConnectionPool(
        ssl_context=httpx.create_ssl_context(trust_env=False),
        max_keepalive_connections=0,
        retries=0,
        network_backend=_PinnedBackend(
            validated_ip, deadline, clock, connect or _connect_public_ip
        ),
    )
    return transport


def _client(
    validated_ip: str, deadline: float, timeout: float, *, clock: Callable[[], float]
) -> httpx.Client:
    transport = pinned_transport(
        validated_ip, deadline, clock=clock, transport_type=_GuardedTransport
    )
    return httpx.Client(
        transport=transport, follow_redirects=False, trust_env=False, timeout=timeout
    )


def _read_body(response: httpx.Response, max_bytes: int) -> tuple[str, bool, str | None]:
    encoding = response.headers.get("content-encoding", "identity").strip().lower()
    if encoding not in {"", "identity"}:
        return "", False, f"Server sent unsupported content encoding: {encoding}"
    body = bytearray()
    truncated = False
    for chunk in response.iter_raw():
        room = max_bytes - len(body)
        body.extend(chunk[:room])
        if len(chunk) > room:
            truncated = True
            break
    try:
        return body.decode(response.encoding or "utf-8", errors="replace"), truncated, None
    except (LookupError, UnicodeError):
        return body.decode("utf-8", errors="replace"), truncated, None


def _redirect_url(url: str, location: str) -> str:
    if any(ord(char) < 32 or ord(char) == 127 for char in location):
        raise ScanInputError("Redirect URL contains a control character")
    try:
        parts = urlsplit(location)
        if parts.scheme or location.startswith("//"):
            absolute = location if parts.scheme else f"{urlsplit(url).scheme}:{location}"
            absolute_parts, _, _ = _split_target(absolute)
            return _request_url(absolute_parts, absolute)
        redirected = urljoin(url, location)
        if "?" in location.partition("#")[0] and not parts.query:
            redirected = redirected.partition("#")[0].partition("?")[0] + "?"
        return redirected
    except ValueError as exc:
        raise ScanInputError("Invalid redirect URL") from exc


def fetch_passive_get(
    url: str,
    *,
    timeout: float = HTTP_TIMEOUT_SECONDS,
    max_hops: int = MAX_REDIRECT_HOPS,
    max_bytes: int = MAX_BODY_BYTES,
    clock: Callable[[], float] = monotonic,
    pacer: CollectionPacer | None = None,
) -> HttpResult:
    return _fetch_passive_get(
        url, timeout=timeout, max_hops=max_hops, max_bytes=max_bytes, clock=clock, pacer=pacer
    )


def _fetch_passive_get(
    url: str,
    *,
    timeout: float,
    max_hops: int,
    max_bytes: int,
    initial_ip: str | None = None,
    clock: Callable[[], float] = monotonic,
    pacer: CollectionPacer | None = None,
) -> HttpResult:
    if max_hops < 0 or max_bytes < 0:
        raise ValueError("max_hops and max_bytes must be non-negative")
    deadline = clock() + timeout
    hops: list[HttpHop] = []
    current = url
    try:
        for hop in range(max_hops + 1):
            parts, host, port = _split_target(current)
            current = _request_url(parts, current)
            remaining = deadline - clock()
            if remaining <= 0:
                raise ScanNetworkError("HTTP deadline expired")
            validated_ip = (
                initial_ip
                if hop == 0 and initial_ip is not None
                else _resolve_with_timeout(host, port, remaining, clock=clock, pacer=pacer)[0]
            )
            remaining = deadline - clock()
            if remaining <= 0:
                raise ScanNetworkError("HTTP deadline expired")
            if pacer is not None:
                lease = pacer.destination(host, validated_ip, deadline)
            else:
                lease = nullcontext()
            # The lease spans address validation through the close of the hop,
            # so redirects release it before the next hop's own resolution.
            with lease, _client(validated_ip, deadline, remaining, clock=clock) as client:
                request = client.build_request(
                    "GET",
                    current,
                    headers={"Accept-Encoding": "identity", "User-Agent": USER_AGENT},
                )
                request.url = _RequestURL(current)
                with closing(client.send(request, stream=True)) as response:
                    location = response.headers.get("location")
                    hops.append(HttpHop(current, response.status_code, location))
                    if response.status_code in _REDIRECTS and location:
                        next_url = response.extensions["guarded_location"]
                        if hop < max_hops:
                            current = next_url
                            continue
                        return HttpResult(
                            url,
                            None,
                            response.status_code,
                            (),
                            (),
                            "",
                            False,
                            tuple(hops),
                            "Redirect limit reached",
                        )
                    try:
                        body, truncated, error = _read_body(response, max_bytes)
                    except httpx.HTTPError as exc:
                        body, truncated, error = "", False, str(exc)
                    return HttpResult(
                        url,
                        current,
                        response.status_code,
                        tuple(response.headers.multi_items()),
                        tuple(response.headers.get_list("set-cookie")),
                        body,
                        truncated,
                        tuple(hops),
                        error,
                    )
    except (httpx.HTTPError, ScanNetworkError) as exc:
        return HttpResult(
            url, None, None, (), (), "", False, tuple(hops), str(exc), _failure_code(exc)
        )
    raise AssertionError("HTTP hop loop did not return")


def _failure_code(exc: BaseException) -> NetworkFailure | None:
    """Classify only failures raised at the pinned TCP connect boundary.

    HTTPX and httpcore also wrap TLS handshake and certificate errors as
    connect errors, and deadline expiry maps to a connect timeout, so neither
    may count for the breaker; only the marked boundary exceptions classify.
    """
    if isinstance(exc, ScanNetworkError):
        return exc.failure_code
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, _PinnedConnectTimeout):
            return "connect_timeout"
        if isinstance(current, _PinnedConnectError):
            return "connect_failure"
        current = current.__cause__ or current.__context__
    return None
