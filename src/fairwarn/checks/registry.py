from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from importlib.resources import files
from types import MappingProxyType
from typing import Any, cast, get_args

import yaml

from fairwarn.checks import CheckFn
from fairwarn.checks.cms import load_cms_table
from fairwarn.checks.dns import evaluate_dns
from fairwarn.checks.email import check_email, email_coverage
from fairwarn.checks.headers import check_headers, headers_coverage
from fairwarn.checks.leaks import check_leaks, leaks_coverage
from fairwarn.checks.packs import CheckPack, evaluate_pack
from fairwarn.checks.page import check_page, evaluate_page, observe_page
from fairwarn.checks.tls import check_tls, tls_coverage
from fairwarn.errors import CheckEvaluationError, FairwarnError
from fairwarn.models import (
    SEVERITY_RANK,
    CheckAssessment,
    CheckMeta,
    CheckRun,
    Citation,
    Finding,
    PassiveSnapshot,
    Severity,
)

CHECK_MODULES: tuple[CheckFn, ...] = (
    check_tls,
    check_headers,
    check_leaks,
    check_page,
    check_email,
)

# One predicate revision per finding ID. Bump the revision only when the predicate
# changes incompatibly; never reuse a retired ID.
CHECK_REVISIONS: dict[str, int] = {
    "https-unavailable": 1,
    "http-no-https-redirect": 1,
    "tls-cert-untrusted": 1,
    "tls-cert-expired": 1,
    "tls-cert-mismatch": 1,
    "tls-cert-expiring": 1,
    "tls-weak-version": 1,
    "missing-hsts": 1,
    "weak-hsts": 1,
    "missing-csp": 1,
    "missing-framing-protection": 1,
    "missing-x-content-type-options": 1,
    "missing-referrer-policy": 1,
    "header-version-leak": 1,
    "insecure-cookie-flags": 1,
    "mixed-content-static": 2,
    "cms-version-exposure": 1,
    "missing-spf": 1,
    "invalid-spf": 1,
    "missing-dmarc": 1,
    "weak-dmarc": 1,
    "missing-caa": 1,
    "missing-dnssec": 1,
    "missing-permissions-policy": 1,
    "missing-sri": 1,
    "insecure-form-action": 1,
    "outdated-cms": 1,
}
ACTIVE_REVISIONS: Mapping[str, int] = MappingProxyType(CHECK_REVISIONS)

# Predicate revisions as they shipped in v0.1.1. Frozen history: v0.1 reports carry no
# per-check coverage, so this map decides whether a legacy presence can support a
# Fixed or New claim. Keep it independent of the current catalog.
LEGACY_V01_REVISIONS: Mapping[str, int] = MappingProxyType(
    {
        "cms-version-exposure": 1,
        "header-version-leak": 1,
        "http-no-https-redirect": 1,
        "https-unavailable": 1,
        "insecure-cookie-flags": 1,
        "invalid-spf": 1,
        "missing-csp": 1,
        "missing-dmarc": 1,
        "missing-framing-protection": 1,
        "missing-hsts": 1,
        "missing-referrer-policy": 1,
        "missing-spf": 1,
        "missing-x-content-type-options": 1,
        "mixed-content-static": 1,
        "tls-cert-expired": 1,
        "tls-cert-expiring": 1,
        "tls-cert-mismatch": 1,
        "tls-cert-untrusted": 1,
        "tls-weak-version": 1,
        "weak-dmarc": 1,
        "weak-hsts": 1,
    }
)

_CHECKS = (
    (check_tls, tls_coverage),
    (check_headers, headers_coverage),
    (check_leaks, leaks_coverage),
    (check_email, email_coverage),
)

_SEVERITIES = frozenset(get_args(Severity))
_REQUIRED_FIELDS = (
    "check_name",
    "title",
    "category",
    "severity",
    "whats_wrong",
    "what_could_happen",
    "fix_effort",
    "fix_package",
)


def load_catalog() -> dict[str, CheckMeta]:
    raw = yaml.safe_load(
        files("fairwarn.checks").joinpath("catalog.yaml").read_text(encoding="utf-8")
    )
    if not isinstance(raw, dict) or not raw:
        raise ValueError("catalog.yaml must be a non-empty mapping of finding IDs")
    return {check_id: parse_check(check_id, entry) for check_id, entry in raw.items()}


def run_all_checks(snapshot: PassiveSnapshot) -> tuple[Finding, ...]:
    return evaluate_checks(snapshot).findings


def evaluate_checks(snapshot: PassiveSnapshot, packs: Sequence[CheckPack] = ()) -> CheckRun:
    catalog = load_catalog()
    findings: list[Finding] = []
    coverage: dict[str, CheckAssessment] = {}
    table = load_cms_table()
    # One homepage parse feeds the built-in page checks and every pack check.
    observation = observe_page(snapshot)

    def collect(
        evaluation: Callable[[], tuple[list[Finding], dict[str, CheckAssessment]]],
        name: str,
        revisions: Mapping[str, int] = CHECK_REVISIONS,
    ) -> None:
        try:
            emitted, entries = evaluation()
        except FairwarnError:
            raise
        except Exception:
            raise CheckEvaluationError(f"check evaluation failed in {name}") from None
        findings.extend(emitted)
        emitted_ids = {finding.id for finding in emitted}
        for check_id, entry in entries.items():
            revision = revisions.get(check_id)
            if revision is None:
                raise CheckEvaluationError(f"check {check_id} has no revision")
            if check_id in emitted_ids:
                entry = CheckAssessment(revision, "assessed", None)
            else:
                entry = replace(entry, revision=revision)
            if check_id in coverage:
                raise CheckEvaluationError(f"check id {check_id} collides with another check")
            coverage[check_id] = entry

    for check, coverage_fn in _CHECKS:
        collect(lambda: (check(snapshot, catalog), coverage_fn(snapshot)), check.__name__)
    collect(lambda: evaluate_page(snapshot, catalog, table, observation), evaluate_page.__name__)
    collect(lambda: evaluate_dns(snapshot, catalog), evaluate_dns.__name__)
    for pack in packs:
        revisions = MappingProxyType({c.meta.id: c.revision for c in pack.checks})
        pack_name = f"pack {pack.ref.namespace}"
        collect(lambda: evaluate_pack(snapshot, observation, pack), pack_name, revisions)
    ordered = sorted(findings, key=lambda finding: (-SEVERITY_RANK[finding.severity], finding.id))
    return CheckRun(tuple(ordered), {check_id: coverage[check_id] for check_id in sorted(coverage)})


def parse_check(check_id: str, entry: object) -> CheckMeta:
    if not isinstance(entry, dict):
        raise ValueError(f"{check_id}: entry must be a mapping")
    values = {}
    for field in _REQUIRED_FIELDS:
        value = entry.get(field)
        if not isinstance(value, str) or not value:
            raise ValueError(f"{check_id}: {field} must be a non-empty string")
        values[field] = value
    if values["severity"] not in _SEVERITIES:
        raise ValueError(f"{check_id}: severity must be one of {sorted(_SEVERITIES)}")
    return CheckMeta(
        id=check_id,
        check_name=values["check_name"],
        title=values["title"],
        category=values["category"],
        severity=cast(Severity, values["severity"]),
        whats_wrong=values["whats_wrong"],
        what_could_happen=values["what_could_happen"],
        fix_effort=values["fix_effort"],
        citations=parse_citations(check_id, entry),
        fix_package=values["fix_package"],
    )


def parse_citations(check_id: str, entry: Mapping[str, Any]) -> tuple[Citation, ...]:
    citations = []
    for item in entry.get("citations", []):
        if not isinstance(item, dict):
            raise ValueError(f"{check_id}: each citation must be a mapping")
        label = item.get("label")
        url = item.get("url")
        if not isinstance(label, str) or not isinstance(url, str) or not url.startswith("https://"):
            raise ValueError(f"{check_id}: citations need a label and an https:// url")
        citations.append(Citation(label, url))
    if not citations:
        raise ValueError(f"{check_id}: at least one citation is required")
    return tuple(citations)
