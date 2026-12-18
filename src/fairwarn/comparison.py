"""Target identity and deterministic comparison of two saved scan reports."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC
from ipaddress import ip_address
from urllib.parse import quote, urlsplit

from fairwarn.checks.registry import LEGACY_V01_REVISIONS
from fairwarn.collector.net_guard import (
    _public_ip,
    _split_target,
    normalize_target_url,
)
from fairwarn.errors import ReportInputError, ScanInputError, SsrfBlockedError
from fairwarn.models import (
    HOST_LABEL,
    Comparison,
    ComparisonEntry,
    ComparisonReason,
    ComparisonState,
    ScanReport,
)

STATE_LABELS: Mapping[str, str] = {
    "fixed": "Fixed",
    "remaining": "Remaining",
    "new": "New",
    "could_not_verify": "Could not verify",
}

REASON_EXPLANATIONS: Mapping[str, str] = {
    "inactive_check": (
        "This check is retired or unknown in the current Fairwarn version, so it is "
        "compared by ID only and the change cannot be verified."
    ),
    "revision_mismatch": (
        "This check's rules changed between the saved scan and this version, so the "
        "change cannot be verified."
    ),
    "legacy_before_no_coverage": (
        "The earlier report has no per-check coverage, so this current finding may "
        "already have been present."
    ),
    "legacy_after_no_coverage": (
        "The later report has no per-check coverage, so this fix cannot be verified."
    ),
    "missing_coverage": (
        "The saved scan has no assessment for this check, so the change cannot be verified."
    ),
    "redirect_limit": "The scan hit the redirect limit, so this check could not complete.",
    "homepage_blocked": "The site blocked the scan request, so this check could not complete.",
    "http_error": "The scan could not fetch the page, so this check could not complete.",
    "unclassifiable_resource": "An address in the markup could not be classified.",
    "cms_version_unassessed": "The page did not declare one CMS version covered by the table.",
    "stale_cms_table": "The scan date is outside the CMS table’s assessment window.",
    "dns_error": "A DNS lookup failed, so this check could not complete.",
    "tls_error": "The TLS handshake failed, so this check could not complete.",
    "parse_error": "The page could not be parsed, so this check could not complete.",
    "no_apex": "No registrable name was available for this DNS check.",
    "no_response": "No response was received, so this check was skipped.",
    "non_https": "The page was not served over HTTPS, so this check was skipped.",
    "truncated_body": "The page body was truncated. No issue was confirmed in the portion scanned.",
    "empty_body": "The page body was empty, so this check was skipped.",
    "missing_observation": (
        "The scan did not observe the data this check needs, so it was skipped."
    ),
    "header_absent": (
        "No Strict-Transport-Security header was present, so the max-age check was skipped."
    ),
    "unparseable_hsts": (
        "The Strict-Transport-Security header had no usable max-age, so the max-age check "
        "was skipped."
    ),
}

# Notes for findings present on both sides: the entry stays Remaining because the
# finding IDs match, while predicate continuity stays uncertain.
REMAINING_NOTES: Mapping[str, str] = {
    "inactive_check": (
        "This ID appears in both scans, so it is shown as Remaining, but the check is "
        "retired or unknown in the current Fairwarn version and the predicate may not "
        "be the same one."
    ),
    "revision_mismatch": (
        "This ID appears in both scans, so it is shown as Remaining, but the check's "
        "rules changed between the saved scan and this version and the predicate may "
        "not be the same one."
    ),
}


def comparison_note(entry: ComparisonEntry) -> str | None:
    """The explanation for an entry's uncertainty, aware of its comparison state."""
    if entry.reason is None:
        return None
    if entry.state == "remaining":
        return REMAINING_NOTES.get(entry.reason) or REASON_EXPLANATIONS.get(entry.reason)
    return REASON_EXPLANATIONS.get(entry.reason)


@dataclass(frozen=True)
class TargetKey:
    host: str
    port_key: int | None
    path_query: bytes


def _request_path_query(url: str) -> bytes:
    parts = urlsplit(url)
    target = parts.path or "/"
    if "?" in url.partition("#")[0]:
        target += "?" + parts.query
    return quote(target, safe="/?%:@!$&'()*+,;=[]").encode("ascii")


def requested_target_key(raw: str) -> TargetKey:
    """Build the requested target key from raw operator input."""
    try:
        normalized, host, _ = normalize_target_url(raw)
        _, _, port = _split_target(normalized)
    except (ScanInputError, SsrfBlockedError):
        raise ReportInputError("invalid target_url") from None
    return TargetKey(host, port, _request_path_query(normalized))


def requested_key(report: ScanReport) -> TargetKey:
    return requested_target_key(report.target_url)


def landing_key(url: str | None) -> TargetKey | None:
    """Build the landing key for a final URL; None only for a null URL.

    Landing keys may carry any explicit nondefault port, so host normalization
    mirrors the collector guard without its 80/443-only port rule.
    """
    if url is None:
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise ReportInputError("invalid final_url")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ReportInputError("invalid final_url") from None
    if parts.scheme not in ("http", "https") or not host:
        raise ReportInputError("invalid final_url")
    if "@" in parts.netloc or parts.netloc.endswith(":") or "\\" in parts.netloc:
        raise ReportInputError("invalid final_url")
    if port == 0:
        raise ReportInputError("invalid final_url")
    try:
        ip_address(host)
    except ValueError:
        try:
            host = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ReportInputError("invalid final_url") from None
        if len(host) > 253 or not all(HOST_LABEL.fullmatch(label) for label in host.split(".")):
            raise ReportInputError("invalid final_url")
    else:
        try:
            host = _public_ip(host)
        except SsrfBlockedError:
            raise ReportInputError("invalid final_url") from None
    # Fold only the scheme's own default, so https://host:80/ and http://host:443/
    # stay distinct from their default-port spellings.
    port_key = None if port == (443 if parts.scheme == "https" else 80) else port
    return TargetKey(host, port_key, _request_path_query(url))


def with_pack_revisions(
    active: Mapping[str, int], reports: Sequence[ScanReport]
) -> Mapping[str, int]:
    """Extend the active revisions with the pack checks the reports carry.

    Later reports win, so a diff over (before, after) compares by the after
    report's revision for every custom check.
    """
    merged = dict(active)
    for report in reports:
        for check_id, entry in (report.check_coverage or {}).items():
            if check_id.startswith("custom-"):
                merged[check_id] = entry.revision
    return merged


def _is_schema_two(report: ScanReport) -> bool:
    return report.schema_version == 2


def _presence_revision(report: ScanReport, check_id: str) -> int | None:
    if _is_schema_two(report):
        entry = (report.check_coverage or {}).get(check_id)
        return None if entry is None else entry.revision
    return LEGACY_V01_REVISIONS.get(check_id)


def _absence_reason(
    check_id: str,
    presence: ScanReport,
    absence: ScanReport,
    absence_side: str,
    active_revisions: Mapping[str, int],
) -> ComparisonReason | None:
    """Why the absence claim on the absence report cannot (or can) be verified."""
    if check_id not in active_revisions:
        return "inactive_check"
    active_revision = active_revisions[check_id]
    # An unknown presence revision (an active ID missing from the frozen legacy
    # map, or a schema-2 report without its own entry) cannot support a claim.
    if _presence_revision(presence, check_id) != active_revision:
        return "revision_mismatch"
    # Only an explicit schema-2 report can establish absence from coverage.
    coverage = absence.check_coverage if _is_schema_two(absence) else None
    if coverage is None:
        if absence_side == "after":
            return "legacy_after_no_coverage"
        return "legacy_before_no_coverage"
    entry = coverage.get(check_id)
    if entry is not None and entry.revision != active_revision:
        return "revision_mismatch"
    if entry is None:
        return "missing_coverage"
    if entry.status != "assessed":
        return entry.reason or "missing_coverage"
    return None


def compare_reports(
    before: ScanReport, after: ScanReport, active_revisions: Mapping[str, int]
) -> Comparison:
    if requested_key(before) != requested_key(after):
        raise ReportInputError("comparison targets differ (requested URL)")
    if before.final_url is not None and after.final_url is not None:
        if landing_key(before.final_url) != landing_key(after.final_url):
            raise ReportInputError("comparison targets differ (final URL)")

    before_by_id = {finding.id: finding for finding in before.findings}
    after_by_id = {finding.id: finding for finding in after.findings}
    entries = []
    for check_id in sorted(before_by_id.keys() | after_by_id.keys()):
        before_finding = before_by_id.get(check_id)
        after_finding = after_by_id.get(check_id)
        state: ComparisonState
        if before_finding is not None and after_finding is not None:
            reason = _remaining_reason(check_id, before, after, active_revisions)
            entries.append(
                ComparisonEntry(
                    check_id,
                    "remaining",
                    "both",
                    after_finding.title,
                    after_finding.severity,
                    reason,
                )
            )
        elif before_finding is not None:
            reason = _absence_reason(check_id, before, after, "after", active_revisions)
            state = "fixed" if reason is None else "could_not_verify"
            entries.append(
                ComparisonEntry(
                    check_id, state, "before", before_finding.title, before_finding.severity, reason
                )
            )
        elif after_finding is not None:
            reason = _absence_reason(check_id, after, before, "before", active_revisions)
            state = "new" if reason is None else "could_not_verify"
            entries.append(
                ComparisonEntry(
                    check_id, state, "after", after_finding.title, after_finding.severity, reason
                )
            )
    return Comparison(
        before.scanned_at_utc.astimezone(UTC),
        before.fairwarn_version,
        2 if before.schema_version == 2 else 1,
        tuple(entries),
    )


def _remaining_reason(
    check_id: str,
    before: ScanReport,
    after: ScanReport,
    active_revisions: Mapping[str, int],
) -> ComparisonReason | None:
    if check_id not in active_revisions:
        return "inactive_check"
    active_revision = active_revisions[check_id]
    before_revision = _presence_revision(before, check_id)
    after_revision = _presence_revision(after, check_id)
    if before_revision != active_revision or after_revision != active_revision:
        return "revision_mismatch"
    return None
