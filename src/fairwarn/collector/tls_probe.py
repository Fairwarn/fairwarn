import _ssl
import ssl
from dataclasses import replace
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import monotonic

from fairwarn.collector.net_guard import _connect_public_ip
from fairwarn.config import HTTP_TIMEOUT_SECONDS
from fairwarn.models import TlsInfo

_CERT_ERROR_PREFIX = "Certificate verification failed:"


def _decode_peer_cert(sock: ssl.SSLSocket) -> dict:
    # getpeercert() returns only DER bytes when verification is off.
    der = sock.getpeercert(binary_form=True)
    if der is None:
        raise ValueError("Peer did not provide a certificate")
    pem = ssl.DER_cert_to_PEM_cert(der)
    with NamedTemporaryFile(mode="w", delete=False) as cert_file:
        cert_path = Path(cert_file.name)
    try:
        cert_path.write_text(pem, encoding="ascii")
        return _ssl._test_decode_cert(str(cert_path))
    finally:
        cert_path.unlink()


def _hostname_matches(host: str, alt_names: tuple, common_name: str | None) -> bool:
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
) -> TlsInfo:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("TLS inspection timed out")
    with _connect_public_ip(validated_ip, port, remaining) as sock:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("TLS inspection timed out")
        sock.settimeout(remaining)
        with context.wrap_socket(sock, server_hostname=host) as secure:
            protocol = secure.version()
            cert = secure.getpeercert() if error is None else _decode_peer_cert(secure)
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


def inspect_tls(
    host: str, *, validated_ip: str, port: int = 443, timeout: float = HTTP_TIMEOUT_SECONDS
) -> TlsInfo:
    deadline = monotonic() + timeout
    try:
        return _inspect(ssl.create_default_context(), host, validated_ip, port, deadline, None)
    except ssl.SSLCertVerificationError as exc:
        error = f"{_CERT_ERROR_PREFIX} {exc.verify_message}"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            return replace(
                _inspect(context, host, validated_ip, port, deadline, error),
                verify_code=exc.verify_code,
                verify_reason=exc.verify_message,
            )
        except (OSError, ValueError) as fallback_error:
            return TlsInfo(
                None,
                None,
                None,
                (),
                None,
                f"{error}. Certificate read: {fallback_error}",
                verify_code=exc.verify_code,
                verify_reason=exc.verify_message,
            )
    except OSError as exc:
        return TlsInfo(None, None, None, (), None, str(exc))
