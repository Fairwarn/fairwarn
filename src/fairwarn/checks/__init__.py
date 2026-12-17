"""Deterministic check engine over a collected PassiveSnapshot."""

from collections.abc import Callable, Mapping

from fairwarn.models import (
    CheckAssessment,
    CheckMeta,
    Confidence,
    CoverageReason,
    Finding,
    HttpResult,
    PassiveSnapshot,
    sanitize_evidence,
)

CheckFn = Callable[[PassiveSnapshot, Mapping[str, CheckMeta]], list[Finding]]

BLOCKED_STATUSES = frozenset({403, 429, 503})
REDIRECT_LIMIT_TEXT = "Redirect limit reached"


def make_finding(meta: CheckMeta, confidence: Confidence, evidence: str) -> Finding:
    return Finding(
        id=meta.id,
        title=meta.title,
        category=meta.category,
        severity=meta.severity,
        confidence=confidence,
        whats_wrong=meta.whats_wrong,
        what_could_happen=meta.what_could_happen,
        fix_effort=meta.fix_effort,
        evidence=sanitize_evidence(evidence),
        citations=meta.citations,
        fix_package=meta.fix_package,
    )


def fetch_issue(result: HttpResult | None) -> CoverageReason | None:
    """Classify why a fetch cannot support a clean (absence) assessment."""
    if result is None:
        return "no_response"
    if REDIRECT_LIMIT_TEXT in (result.error or ""):
        return "redirect_limit"
    if result.status_code in BLOCKED_STATUSES:
        return "homepage_blocked"
    if result.error is not None:
        return "http_error"
    if result.status_code is not None and result.status_code >= 400:
        return "http_error"
    return None


_SPECIFIC_ISSUES = ("redirect_limit", "homepage_blocked")


def homepage_issue(snapshot: PassiveSnapshot) -> CoverageReason:
    """Classify why no homepage response could be selected for the snapshot.

    Redirect limits and blocked responses outrank generic HTTP failures even when
    the generic failure is on the HTTPS fetch and the fallback probe carries the
    specific one, because the probe is still eligible to supply the homepage.
    """
    https_issue = fetch_issue(snapshot.https)
    probe_issue = fetch_issue(snapshot.http_probe)
    for issue in (https_issue, probe_issue):
        if issue in _SPECIFIC_ISSUES:
            return issue
    return https_issue or probe_issue or "http_error"


def homepage_absence_blocked(snapshot: PassiveSnapshot, response: HttpResult) -> bool:
    """True when the homepage assessment used a URL other than the selected final URL."""
    if response is snapshot.https:
        return False
    selected = snapshot.https.final_url
    if selected is None and snapshot.http_probe is not None:
        selected = snapshot.http_probe.final_url
    return response.final_url != selected


def demote_absence_claims(
    coverage: dict[str, CheckAssessment],
    snapshot: PassiveSnapshot,
    response: HttpResult,
) -> dict[str, CheckAssessment]:
    """Downgrade clean assessments when the homepage observation is incomplete."""
    blocked = response.final_url is None or homepage_absence_blocked(snapshot, response)
    if not blocked:
        return coverage
    return {
        check_id: CheckAssessment(1, "skipped", "missing_observation")
        if entry.status == "assessed"
        else entry
        for check_id, entry in coverage.items()
    }
