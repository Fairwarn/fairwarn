"""Deterministic check engine over a collected PassiveSnapshot."""

from collections.abc import Callable, Mapping

from fairwarn.models import CheckMeta, Confidence, Finding, PassiveSnapshot, sanitize_evidence

CheckFn = Callable[[PassiveSnapshot, Mapping[str, CheckMeta]], list[Finding]]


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
