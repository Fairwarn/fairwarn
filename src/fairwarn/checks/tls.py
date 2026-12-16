from collections.abc import Mapping
from urllib.parse import urlsplit

from fairwarn.checks import make_finding
from fairwarn.config import CERT_EXPIRY_WARN_DAYS
from fairwarn.models import PassiveSnapshot, sanitize_evidence

# Same text the collector prefixes to TLS errors after a failed certificate verification.
_CERT_ERROR_PREFIX = "Certificate verification failed:"
# OpenSSL alert and error texts that mean the server rejected the negotiated protocol version.
_VERSION_ALERT_TEXTS = ("protocol version", "unsupported protocol")
_WEAK_PROTOCOLS = frozenset({"SSLv3", "TLSv1", "TLSv1.1"})


def check_tls(snapshot: PassiveSnapshot, catalog: Mapping) -> list:
    findings = []
    https = snapshot.https
    probe = snapshot.http_probe
    # A status code means the probe got a response; transport failures leave it None.
    probe_ok = probe is not None and probe.status_code is not None

    if _https_transport_failed(snapshot) and probe_ok:
        evidence = (
            f"HTTPS GET {https.requested_url} failed: {https.error}\n"
            f"HTTP GET succeeded with status {probe.status_code}"
        )
        findings.append(make_finding(catalog["https-unavailable"], "confirmed", evidence))
    if probe_ok and urlsplit(probe.final_url or "").scheme != "https":
        evidence = (
            f"{probe.requested_url} ended at {probe.final_url} with status "
            f"{probe.status_code} (no redirect to HTTPS)"
        )
        findings.append(make_finding(catalog["http-no-https-redirect"], "confirmed", evidence))

    tls = snapshot.tls
    if tls is None:
        return findings
    if tls.not_after_utc is not None:
        remaining = tls.not_after_utc - snapshot.scanned_at_utc
        if remaining.total_seconds() <= 0:
            evidence = (
                f"Certificate notAfter: {tls.not_after_utc.isoformat()}; "
                f"scanned at: {snapshot.scanned_at_utc.isoformat()}"
            )
            findings.append(make_finding(catalog["tls-cert-expired"], "confirmed", evidence))
        elif 0 < remaining.days <= CERT_EXPIRY_WARN_DAYS:
            evidence = (
                f"Certificate notAfter: {tls.not_after_utc.isoformat()} "
                f"({remaining.days} days after the scan)"
            )
            findings.append(make_finding(catalog["tls-cert-expiring"], "confirmed", evidence))
    if tls.hostname_matches is False:
        alt_names = ", ".join(tls.san_dns) or "(none)"
        evidence = (
            f"Host {snapshot.host}; certificate CN {tls.subject_cn or '(none)'}; "
            f"SAN DNS names: {alt_names}"
        )
        findings.append(make_finding(catalog["tls-cert-mismatch"], "confirmed", evidence))
    reason = tls.verify_reason or tls.error or ""
    trust_text = (
        "self-signed",
        "self signed",
        "unable to get local issuer",
        "untrusted",
        "unable to verify the first certificate",
        "unable to get issuer certificate",
    )
    if (tls.verify_code is not None and tls.verify_code in (2, 18, 19, 20, 21, 27, 28)) or (
        tls.verify_code is None and any(text in reason.casefold() for text in trust_text)
    ):
        findings.append(
            make_finding(catalog["tls-cert-untrusted"], "confirmed", sanitize_evidence(reason))
        )
    if tls.protocol in _WEAK_PROTOCOLS:
        findings.append(
            make_finding(
                catalog["tls-weak-version"], "confirmed", f"Handshake negotiated {tls.protocol}"
            )
        )
    elif tls.error and any(text in tls.error.casefold() for text in _VERSION_ALERT_TEXTS):
        findings.append(
            make_finding(catalog["tls-weak-version"], "likely", f"Handshake failed: {tls.error}")
        )
    return findings


def _https_transport_failed(snapshot: PassiveSnapshot) -> bool:
    https = snapshot.https
    # A transport failure leaves the chain without a status; a redirect limit or a body
    # read error keeps the status of the last response.
    if https.error is None or https.status_code is not None:
        return False
    if "certificate verify failed" in https.error.casefold():
        return False
    tls_error = snapshot.tls.error if snapshot.tls is not None else None
    return not (tls_error and tls_error.startswith(_CERT_ERROR_PREFIX))
