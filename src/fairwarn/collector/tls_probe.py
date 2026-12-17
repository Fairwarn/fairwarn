from __future__ import annotations

import _ssl
import socket
import ssl
from contextlib import nullcontext
from dataclasses import replace
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import monotonic
from typing import TYPE_CHECKING, TypedDict, cast

from fairwarn.collector.net_guard import _connect_public_ip
from fairwarn.config import HTTP_TIMEOUT_SECONDS
from fairwarn.models import NetworkFailure, TlsInfo

if TYPE_CHECKING:
    from collections.abc import Callable

    from fairwarn.collector.pacing import CollectionPacer

_CERT_ERROR_PREFIX = "Certificate verification failed:"


class _TLSConnectError(OSError):
    failure_code: NetworkFailure


class _ConnectTimeout(_TLSConnectError):
    failure_code = "connect_timeout"


class _ConnectFailure(_TLSConnectError):
    failure_code = "connect_failure"


class _PeerCertificate(TypedDict, total=False):
    subject: tuple[tuple[tuple[str, str], ...], ...]
    subjectAltName: tuple[tuple[str, str], ...]
    notAfter: str


def _decode_peer_cert(sock: ssl.SSLSocket) -> _PeerCertificate:
    # getpeercert() returns only DER bytes when verification is off.
    der = sock.getpeercert(binary_form=True)
    if der is None:
        raise ValueError("Peer did not provide a certificate")
    pem = ssl.DER_cert_to_PEM_cert(der)
    with NamedTemporaryFile(mode="w", delete=False) as cert_file:
        cert_path = Path(cert_file.name)
    try:
        cert_path.write_text(pem, encoding="ascii")
        return cast(_PeerCertificate, _ssl._test_decode_cert(str(cert_path)))  # type: ignore[attr-defined]
    finally:
        cert_path.unlink()


def _hostname_matches(
    host: str, alt_names: tuple[tuple[str, str], ...], common_name: str | None
) -> bool:
    try:
        ip = ip_address(host)
    except ValueError:
        host = host.rstrip(".").lower()
        names = [value for kind, value in alt_names if kind == "DNS"]
        if not names and not alt_names and common_name:
            names = [common_name]
        for name in names:
            name = name.rstrip(".").lower()
            if name == host or (name.startswith("*.") and name[2:] == host.partition(".")[2]):
                return True
        return False
    return any(kind == "IP Address" and ip_address(value) == ip for kind, value in alt_names)


def _inspect(
    context: ssl.SSLContext,
    host: str,
    validated_ip: str,
    port: int,
    deadline: float,
    error: str | None,
    *,
    clock: Callable[[], float],
    pacer: CollectionPacer | None,
) -> TlsInfo:
    remaining = deadline - clock()
    if remaining <= 0:
        raise TimeoutError("TLS inspection timed out")
    # Each handshake attempt holds its own lease from connect to close.
    if pacer is not None:
        lease = pacer.destination(host, validated_ip, deadline)
    else:
        lease = nullcontext()
    with lease:
        remaining = deadline - clock()
        if remaining <= 0:
            raise TimeoutError("TLS inspection timed out")
        with _guarded_connect(validated_ip, port, remaining) as sock:
            remaining = deadline - clock()
            if remaining <= 0:
                raise TimeoutError("TLS inspection timed out")
            sock.settimeout(remaining)
            with context.wrap_socket(sock, server_hostname=host) as secure:
                protocol = secure.version()
                if error is None:
                    raw_cert = secure.getpeercert()
                    if raw_cert is None:
                        raise ValueError("Peer did not provide a certificate")
                    cert = cast(_PeerCertificate, raw_cert)
                else:
                    cert = _decode_peer_cert(secure)
    cn = next(
        (value for group in cert.get("subject", ()) for key, value in group if key == "commonName"),
        None,
    )
    alt_names = cert.get("subjectAltName", ())
    san_dns = tuple(value for kind, value in alt_names if kind == "DNS")
    not_after = cert.get("notAfter")
    expires = (
        datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), UTC) if not_after else None
    )
    matches = error is None or _hostname_matches(host, alt_names, cn)
    return TlsInfo(protocol, expires, cn, san_dns, matches, error)


def _guarded_connect(validated_ip: str, port: int, timeout: float) -> socket.socket:
    """Connect and mark transport failures so handshake errors stay unclassified."""
    try:
        return _connect_public_ip(validated_ip, port, timeout)
    except TimeoutError as exc:
        raise _ConnectTimeout(str(exc)) from exc
    except OSError as exc:
        raise _ConnectFailure(str(exc)) from exc


def inspect_tls(
    host: str,
    *,
    validated_ip: str,
    port: int = 443,
    timeout: float = HTTP_TIMEOUT_SECONDS,
    clock: Callable[[], float] = monotonic,
    pacer: CollectionPacer | None = None,
) -> TlsInfo:
    deadline = clock() + timeout
    try:
        return _inspect(
            ssl.create_default_context(),
            host,
            validated_ip,
            port,
            deadline,
            None,
            clock=clock,
            pacer=pacer,
        )
    except ssl.SSLCertVerificationError as exc:
        error = f"{_CERT_ERROR_PREFIX} {exc.verify_message}"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            fallback = _inspect(
                context, host, validated_ip, port, deadline, error, clock=clock, pacer=pacer
            )
        except (OSError, ValueError) as fallback_error:
            code = (
                fallback_error.failure_code
                if isinstance(fallback_error, _TLSConnectError)
                else None
            )
            return TlsInfo(
                None,
                None,
                None,
                (),
                None,
                f"{error}. Certificate read: {fallback_error}",
                verify_code=exc.verify_code,
                verify_reason=exc.verify_message,
                failure_code=code,
            )
        return replace(
            fallback,
            verify_code=exc.verify_code,
            verify_reason=exc.verify_message,
        )
    except _TLSConnectError as exc:
        return TlsInfo(None, None, None, (), None, str(exc), failure_code=exc.failure_code)
    except OSError as exc:
        return TlsInfo(None, None, None, (), None, str(exc))
