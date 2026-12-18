from collections.abc import Mapping
from urllib.parse import urlsplit

from fairwarn.checks import fetch_issue, make_finding
from fairwarn.config import CERT_EXPIRY_WARN_DAYS
from fairwarn.models import (
    CheckAssessment,
    CheckMeta,
    Finding,
    PassiveSnapshot,
    TlsInfo,
    sanitize_evidence,
)

# Same text the collector prefixes to TLS errors after a failed certificate verification.
_CERT_ERROR_PREFIX = "Certificate verification failed:"
# OpenSSL alert and error texts that mean the server rejected the negotiated protocol version.
_VERSION_ALERT_TEXTS = ("protocol version", "unsupported protocol")
_WEAK_PROTOCOLS = frozenset({"SSLv3", "TLSv1", "TLSv1.1"})


def check_tls(snapshot: PassiveSnapshot, catalog: Mapping[str, CheckMeta]) -> list[Finding]:
    findings = []
    https = snapshot.https
    probe = snapshot.http_probe
    if probe is not None and probe.is_assessable and probe.final_url is not None:
        if _https_transport_failed(snapshot):
            evidence = (
                f"HTTPS GET {https.requested_url} failed: {https.error}\n"
                f"HTTP GET succeeded with status {probe.status_code}"
            )
            findings.append(make_finding(catalog["https-unavailable"], "confirmed", evidence))
        if urlsplit(probe.final_url).scheme == "http":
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
    if https.error is None or https.status_code is not None or snapshot.https_fetch_inconclusive:
        return False
    if "certificate verify failed" in https.error.casefold():
        return False
    tls_error = snapshot.tls.error if snapshot.tls is not None else None
    return not (tls_error and tls_error.startswith(_CERT_ERROR_PREFIX))


def tls_coverage(snapshot: PassiveSnapshot) -> dict[str, CheckAssessment]:
    coverage = {}
    https = snapshot.https
    if https.is_assessable:
        if https.final_url is None:
            coverage["https-unavailable"] = CheckAssessment(1, "skipped", "missing_observation")
        elif urlsplit(https.final_url).scheme == "https":
            coverage["https-unavailable"] = CheckAssessment(1, "assessed")
        else:
            coverage["https-unavailable"] = CheckAssessment(1, "skipped", "non_https")
    else:
        issue = fetch_issue(https) or "http_error"
        coverage["https-unavailable"] = CheckAssessment(1, "error", issue)

    probe = snapshot.http_probe
    if probe is None:
        coverage["http-no-https-redirect"] = CheckAssessment(1, "skipped", "no_response")
    elif probe.is_assessable:
        if probe.final_url is None:
            coverage["http-no-https-redirect"] = CheckAssessment(
                1, "skipped", "missing_observation"
            )
        elif urlsplit(probe.final_url).scheme == "https":
            coverage["http-no-https-redirect"] = CheckAssessment(1, "assessed")
        else:
            coverage["http-no-https-redirect"] = CheckAssessment(1, "skipped", "non_https")
    else:
        issue = fetch_issue(probe) or "http_error"
        coverage["http-no-https-redirect"] = CheckAssessment(1, "error", issue)

    tls = snapshot.tls
    if tls is None:
        missing = CheckAssessment(1, "skipped", "missing_observation")
        coverage.update(
            {
                "tls-cert-expired": missing,
                "tls-cert-expiring": missing,
                "tls-cert-mismatch": missing,
                "tls-cert-untrusted": missing,
                "tls-weak-version": missing,
            }
        )
        return coverage
    # Expiry and hostname observations stand on their own even when certificate
    # verification failed; a fallback inspection can still populate them.
    expiry = _expiry_assessment(tls)
    coverage["tls-cert-expired"] = expiry
    coverage["tls-cert-expiring"] = expiry
    coverage["tls-cert-mismatch"] = _hostname_assessment(tls)
    # Trust and protocol absence claims need an error-free verified observation.
    verified = _verified_assessment(tls)
    coverage["tls-cert-untrusted"] = verified
    coverage["tls-weak-version"] = verified
    return coverage


def _expiry_assessment(tls: TlsInfo) -> CheckAssessment:
    if tls.not_after_utc is not None:
        return CheckAssessment(1, "assessed")
    if tls.error:
        return CheckAssessment(1, "error", "tls_error")
    return CheckAssessment(1, "skipped", "missing_observation")


def _hostname_assessment(tls: TlsInfo) -> CheckAssessment:
    if tls.hostname_matches is True:
        return CheckAssessment(1, "assessed")
    if tls.error:
        return CheckAssessment(1, "error", "tls_error")
    return CheckAssessment(1, "skipped", "missing_observation")


def _verified_assessment(tls: TlsInfo) -> CheckAssessment:
    if tls.error:
        return CheckAssessment(1, "error", "tls_error")
    if tls.protocol is None:
        return CheckAssessment(1, "skipped", "missing_observation")
    return CheckAssessment(1, "assessed")
