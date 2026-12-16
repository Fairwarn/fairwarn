from importlib.resources import files

import yaml

from fairwarn.checks import CheckFn
from fairwarn.checks.email import check_email
from fairwarn.checks.headers import check_headers
from fairwarn.checks.leaks import check_leaks
from fairwarn.checks.page import check_page
from fairwarn.checks.tls import check_tls
from fairwarn.models import SEVERITY_RANK, CheckMeta, Citation, Finding, PassiveSnapshot

CHECK_MODULES: tuple[CheckFn, ...] = (
    check_tls,
    check_headers,
    check_leaks,
    check_page,
    check_email,
)

_SEVERITIES = frozenset({"high", "medium", "low"})
_REQUIRED_FIELDS = (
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
    catalog = load_catalog()
    findings = [finding for check in CHECK_MODULES for finding in check(snapshot, catalog)]
    return tuple(
        sorted(findings, key=lambda finding: (-SEVERITY_RANK[finding.severity], finding.id))
    )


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
        title=values["title"],
        category=values["category"],
        severity=values["severity"],
        whats_wrong=values["whats_wrong"],
        what_could_happen=values["what_could_happen"],
        fix_effort=values["fix_effort"],
        citations=parse_citations(check_id, entry),
        fix_package=values["fix_package"],
    )


def parse_citations(check_id: str, entry: dict) -> tuple[Citation, ...]:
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
