from __future__ import annotations

import re
import socket
from collections.abc import Callable, Sequence
from concurrent.futures import Future
from ipaddress import IPv6Address, ip_address
from threading import Thread
from time import monotonic
from typing import TYPE_CHECKING, cast
from urllib.parse import SplitResult, urlsplit, urlunsplit

from fairwarn.collector.pacing import ResolverWaitTimeout
from fairwarn.config import ALLOWED_PORTS, DNS_TIMEOUT_SECONDS
from fairwarn.errors import ScanInputError, ScanNetworkError, SsrfBlockedError
from fairwarn.models import HOST_LABEL, ICANN_SUFFIXES, NetworkFailure
from fairwarn.models import registrable_domain as registrable_domain

if TYPE_CHECKING:
    from fairwarn.collector.pacing import CollectionPacer

_URL_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE | re.ASCII)


def extract_apex_domain(host: str) -> str | None:
    try:
        ip_address(host)
    except ValueError:
        apex = ICANN_SUFFIXES.privatesuffix(host)
        parent = host.removeprefix("www.")
        if parent != host and apex == host and "." in parent:
            if ICANN_SUFFIXES.publicsuffix(parent) == parent:
                return parent
        return apex
    return None


def _public_ip(address: str) -> str:
    ip = ip_address(address)
    if isinstance(ip, IPv6Address):
        if ip.scope_id is not None:
            raise SsrfBlockedError(f"Scoped IP address blocked: {address}")
        ip = ip.ipv4_mapped or ip
    if not ip.is_global or ip.is_multicast:
        raise SsrfBlockedError(f"Non-public IP address blocked: {address}")
    return str(ip)


def _validate_port(port: int) -> None:
    if port not in ALLOWED_PORTS:
        raise SsrfBlockedError(f"Port {port} is blocked")


def _split_target(url: str) -> tuple[SplitResult, str, int]:
    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise ScanInputError("URL contains a control character")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        explicit_port = parts.port
    except ValueError as exc:
        raise ScanInputError("Invalid URL authority") from exc
    if parts.scheme not in {"http", "https"} or not host:
        raise ScanInputError("Expected an HTTP or HTTPS URL with a host")
    if "@" in parts.netloc:
        raise SsrfBlockedError("URL credentials are blocked")
    if parts.netloc.endswith(":") or "\\" in parts.netloc:
        raise ScanInputError("Invalid URL authority")
    if "[" in parts.netloc:
        bracket_suffix = parts.netloc.partition("]")[2]
        if bracket_suffix and not bracket_suffix.startswith(":"):
            raise ScanInputError("Invalid URL authority")

    port = explicit_port if explicit_port is not None else (443 if parts.scheme == "https" else 80)
    _validate_port(port)
    try:
        address = ip_address(host)
    except ValueError:
        try:
            host = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ScanInputError("Invalid hostname") from exc
        if len(host) > 253 or not all(HOST_LABEL.fullmatch(label) for label in host.split(".")):
            raise ScanInputError("Invalid hostname")
    else:
        _public_ip(host)
        host = str(address)
    authority = f"[{host}]" if ":" in host else host
    if explicit_port is not None:
        authority = f"{authority}:{port}"
    return parts._replace(netloc=authority, path=parts.path or "/", fragment=""), host, port


def _request_url(parts: SplitResult, raw: str) -> str:
    url = urlunsplit(parts)
    if not parts.query and "?" in raw.partition("#")[0]:
        url += "?"
    return url


def normalize_target_url(raw: str) -> tuple[str, str, str | None]:
    target = raw.strip(" ")
    if target.startswith("//"):
        target = f"https:{target}"
    elif not _URL_SCHEME.match(target):
        target = f"https://{target}"
    parts, host, _ = _split_target(target)
    if parts.scheme == "http" and parts.port == 80:
        parts = parts._replace(netloc=parts.netloc.removesuffix(":80"))
    return _request_url(parts._replace(scheme="https"), target), host, extract_apex_domain(host)


_AddressInfo = tuple[int, int, int, str, tuple[object, ...]]


def resolve_and_validate_public_ips(
    host: str,
    port: int,
    resolver: Callable[[str, int, int, int], Sequence[_AddressInfo]] = socket.getaddrinfo,
) -> tuple[str, ...]:
    _validate_port(port)
    try:
        ip_address(host)
    except ValueError:
        pass
    else:
        return (_public_ip(host),)
    try:
        addresses = resolver(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except OSError as exc:
        unknown_name = isinstance(exc, socket.gaierror) and exc.errno == socket.EAI_NONAME
        code: NetworkFailure = "dns_no_address" if unknown_name else "dns_failure"
        raise ScanNetworkError(f"Could not resolve {host}: {exc}", failure_code=code) from exc
    if not addresses:
        raise ScanNetworkError(f"No addresses found for {host}", failure_code="dns_no_address")
    return tuple(dict.fromkeys(_public_ip(cast(str, result[4][0])) for result in addresses))


def _resolve_with_timeout(
    host: str,
    port: int,
    timeout: float,
    *,
    clock: Callable[[], float] = monotonic,
    pacer: CollectionPacer | None = None,
) -> tuple[str, ...]:
    deadline = clock() + min(timeout, DNS_TIMEOUT_SECONDS)

    def lookup() -> tuple[str, ...]:
        return resolve_and_validate_public_ips(host, port, resolver=socket.getaddrinfo)

    if pacer is not None:
        try:
            return pacer.resolve(host, lookup, deadline)
        except ResolverWaitTimeout as exc:
            # Pacing wait, not name resolution: the lookup never started, so
            # this stays out of the breaker.
            raise ScanNetworkError(
                f"Address lookup for {host} never started before the deadline"
            ) from exc
        except TimeoutError as exc:
            raise ScanNetworkError(
                f"Address lookup timed out for {host}", failure_code="dns_timeout"
            ) from exc
    result: Future[tuple[str, ...]] = Future()

    def resolve() -> None:
        try:
            ips = lookup()
        except Exception as exc:
            result.set_exception(exc)
        else:
            result.set_result(ips)

    # The system resolver cannot be interrupted and never opens an HTTP or TLS connection.
    Thread(target=resolve, daemon=True).start()
    try:
        return result.result(timeout=max(0.0, deadline - clock()))
    except TimeoutError as exc:
        raise ScanNetworkError(
            f"Address lookup timed out for {host}", failure_code="dns_timeout"
        ) from exc


def _connect_public_ip(validated_ip: str, port: int, timeout: float) -> socket.socket:
    _validate_port(port)
    ip = _public_ip(validated_ip)
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((ip, port))
    except BaseException:
        sock.close()
        raise
    return sock
