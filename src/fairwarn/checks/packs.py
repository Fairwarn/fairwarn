"""Pure evaluation of custom passive check packs over a collected snapshot.

A pack is a lens over data the collector already gathered: nothing here chooses
a host, path, record type or header to request. Every leaf reads the shared
PageObservation, and a missing observation becomes a coverage Unknown instead
of a silent pass.
"""

import json
from dataclasses import dataclass, replace
from typing import Literal
from urllib.parse import urlsplit

from fairwarn.checks import homepage_absence_blocked, homepage_issue, make_finding
from fairwarn.checks.headers import header_values
from fairwarn.checks.page import PageObservation
from fairwarn.config import MAX_PACK_EVIDENCE_VALUE_CHARS, MAX_PAGE_EVIDENCE_ITEMS
from fairwarn.models import (
    AssessmentStatus,
    CheckAssessment,
    CheckMeta,
    Confidence,
    CoverageReason,
    Finding,
    PackRef,
    PassiveSnapshot,
)

PackSubject = Literal[
    "header",
    "cookie_name",
    "final_scheme",
    "dns",
    "html_meta",
    "html_link_rel",
    "html_script_src",
]
PackMatcher = Literal[
    "present",
    "absent",
    "equals",
    "not_equals",
    "contains",
    "not_contains",
    "prefix",
    "not_prefix",
    "suffix",
    "not_suffix",
    "one_of",
    "not_one_of",
    "count_gte",
    "count_lte",
]
DnsField = Literal["a", "aaaa", "mx", "txt", "apex_txt", "dmarc_txt", "caa"]

PackLeafValue = str | tuple[str, ...] | int | None

# Matchers that can only turn from false to true as more values are observed.
# The not_* forms, absent and count_lte can only turn the other way.
_UP_MATCHERS = frozenset(
    {"present", "equals", "contains", "prefix", "suffix", "one_of", "count_gte"}
)
_URL_SUBJECTS = frozenset({"html_link_rel", "html_script_src"})
_HTML_SUBJECTS = frozenset({"html_meta", "html_link_rel", "html_script_src"})
_ASCII_HTML_WHITESPACE = " \t\n\r\f"


@dataclass(frozen=True)
class PackLeaf:
    subject: PackSubject
    name: str | None
    matcher: PackMatcher
    value: PackLeafValue
    ignore_case: bool = False


@dataclass(frozen=True)
class PackGroup:
    op: Literal["all", "any"]
    children: tuple["PackLeaf | PackGroup", ...]


PackNode = PackLeaf | PackGroup


@dataclass(frozen=True)
class PackCheck:
    meta: CheckMeta  # meta.id is the full custom-<namespace>-<id>
    confidence: Confidence
    revision: int
    when: PackNode


@dataclass(frozen=True)
class CheckPack:
    ref: PackRef
    checks: tuple[PackCheck, ...]


@dataclass(frozen=True)
class _Unknown:
    status: AssessmentStatus
    reason: CoverageReason


@dataclass(frozen=True)
class _LeafOutcome:
    result: bool | _Unknown
    line: str


def evaluate_pack(
    snapshot: PassiveSnapshot, page: PageObservation, pack: CheckPack
) -> tuple[list[Finding], dict[str, CheckAssessment]]:
    """Evaluate every check in one pack against the shared homepage observation."""
    findings: list[Finding] = []
    coverage: dict[str, CheckAssessment] = {}
    for check in pack.checks:
        result, lines = _evaluate(check.when, snapshot, page)
        if result is True:
            findings.append(
                replace(
                    make_finding(check.meta, check.confidence, "\n".join(lines)),
                    source="pack",
                )
            )
            coverage[check.meta.id] = CheckAssessment(check.revision, "assessed")
        elif result is False:
            blocked = (
                _observes_homepage(check.when)
                and page.response is not None
                and (
                    page.response.final_url is None
                    or homepage_absence_blocked(snapshot, page.response)
                )
            )
            coverage[check.meta.id] = CheckAssessment(
                check.revision,
                "skipped" if blocked else "assessed",
                "missing_observation" if blocked else None,
            )
        else:
            coverage[check.meta.id] = CheckAssessment(check.revision, result.status, result.reason)
    return findings, coverage


def _observes_homepage(node: PackNode) -> bool:
    if isinstance(node, PackLeaf):
        return node.subject != "dns"
    return any(_observes_homepage(child) for child in node.children)


def _evaluate(
    node: PackNode, snapshot: PassiveSnapshot, page: PageObservation
) -> tuple[bool | _Unknown, list[str]]:
    if isinstance(node, PackLeaf):
        outcome = _evaluate_leaf(node, snapshot, page)
        return outcome.result, [outcome.line]
    results = []
    lines: list[str] = []
    for child in node.children:
        child_result, child_lines = _evaluate(child, snapshot, page)
        results.append(child_result)
        lines.extend(child_lines)
    if node.op == "all":
        if any(result is False for result in results):
            return False, lines
        if all(result is True for result in results):
            return True, lines
    else:
        if any(result is True for result in results):
            return True, lines
        if all(result is False for result in results):
            return False, lines
    for result in results:
        if isinstance(result, _Unknown):
            return result, lines
    return _Unknown("skipped", "missing_observation"), lines


def _evaluate_leaf(
    leaf: PackLeaf, snapshot: PassiveSnapshot, page: PageObservation
) -> _LeafOutcome:
    unknown, values = _leaf_observation(leaf, snapshot, page)
    if unknown is not None:
        return _LeafOutcome(unknown, _line(leaf, None, unknown))
    values = values or ()
    result = _matcher_result(leaf, values)
    parsed = page.parsed
    if (
        leaf.subject in _HTML_SUBJECTS
        and parsed is not None
        and (parsed.truncated or parsed.pack_tags_truncated)
        and not (
            (result is True and leaf.matcher in _UP_MATCHERS)
            or (result is False and leaf.matcher not in _UP_MATCHERS)
        )
    ):
        # Unseen markup cannot flip a result that already stands.
        result = _Unknown("skipped", "truncated_body")
    return _LeafOutcome(result, _line(leaf, values, result))


def _leaf_observation(
    leaf: PackLeaf, snapshot: PassiveSnapshot, page: PageObservation
) -> tuple[_Unknown | None, tuple[str, ...] | None]:
    """Read the observed values for one leaf, or classify why they are missing."""
    response = page.response
    if leaf.subject == "dns":
        if leaf.name in dict(snapshot.dns.errors):
            return _Unknown("error", "dns_error"), None
        if leaf.name in ("apex_txt", "dmarc_txt") and snapshot.apex_domain is None:
            return _Unknown("skipped", "no_apex"), None
        return None, tuple(getattr(snapshot.dns, leaf.name or "", ()))
    if response is None:
        return _Unknown("error", homepage_issue(snapshot)), None
    if leaf.subject == "final_scheme" and response.final_url is None:
        return _Unknown("skipped", "missing_observation"), None
    if leaf.subject in _HTML_SUBJECTS:
        if not response.body_text:
            return _Unknown("skipped", "empty_body"), None
        if page.parsed is None:
            if response.body_truncated:
                return _Unknown("skipped", "truncated_body"), None
            return _Unknown("error", "parse_error"), None
    if leaf.subject == "header":
        return None, tuple(value.strip(" \t") for value in header_values(response, leaf.name or ""))
    if leaf.subject == "cookie_name":
        return None, tuple(
            entry.partition("=")[0].strip() for entry in response.set_cookies if "=" in entry
        )
    if leaf.subject == "final_scheme":
        try:
            return None, (urlsplit(response.final_url or "").scheme,)
        except ValueError:
            return None, ("",)
    parsed = page.parsed
    if parsed is None:  # a dns-free leaf over an unparseable body never gets here
        return _Unknown("error", "parse_error"), None
    if leaf.subject == "html_meta":
        return None, tuple(content for name, content in parsed.meta_tags if name == leaf.name)
    if leaf.subject == "html_link_rel":
        return None, tuple(href for rels, href in parsed.link_tags if leaf.name in rels)
    return None, tuple(parsed.script_srcs)


def _matcher_result(leaf: PackLeaf, values: tuple[str, ...]) -> bool | _Unknown:
    if leaf.matcher == "present":
        return len(values) > 0
    if leaf.matcher == "absent":
        return len(values) == 0
    if leaf.matcher == "count_gte":
        return len(values) >= _count_value(leaf)
    if leaf.matcher == "count_lte":
        return len(values) <= _count_value(leaf)
    expected = leaf.value
    if expected is None:  # the loader rejects a comparison matcher without a value
        return _Unknown("skipped", "missing_observation")
    if leaf.ignore_case:
        values = tuple(value.casefold() for value in values)
        if isinstance(expected, str):
            expected = expected.casefold()
        elif isinstance(expected, tuple):
            expected = tuple(item.casefold() for item in expected)
    if leaf.matcher in ("equals", "not_equals"):
        hit = any(value == expected for value in values)
    elif leaf.matcher in ("contains", "not_contains"):
        hit = any(str(expected) in value for value in values)
    elif leaf.matcher in ("prefix", "not_prefix"):
        hit = any(value.startswith(str(expected)) for value in values)
    elif leaf.matcher in ("suffix", "not_suffix"):
        hit = any(value.endswith(str(expected)) for value in values)
    elif leaf.matcher in ("one_of", "not_one_of"):
        options = set(expected) if isinstance(expected, tuple) else {str(expected)}
        hit = any(value in options for value in values)
    else:  # pragma: no cover - the loader rejects any other matcher
        hit = False
    return hit if leaf.matcher in _UP_MATCHERS else not hit


def _count_value(leaf: PackLeaf) -> int:
    value = leaf.value
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _line(leaf: PackLeaf, values: tuple[str, ...] | None, result: bool | _Unknown) -> str:
    subject = f"{leaf.subject} {leaf.name}" if leaf.name else leaf.subject
    observed = "(unobserved)" if values is None else _render_values(leaf.subject, values)
    detail = _render_matcher_value(leaf)
    case = " (ignore case)" if leaf.ignore_case else ""
    if isinstance(result, _Unknown):
        outcome = f"unknown ({result.reason})"
    else:
        outcome = "true" if result else "false"
    return f"{subject}: {observed} — {leaf.matcher}{detail}{case} → {outcome}"


def _render_values(subject: str, values: tuple[str, ...]) -> str:
    if not values:
        return "(none)"
    shown = values[:MAX_PAGE_EVIDENCE_ITEMS]
    items = [json.dumps(_evidence_value(subject, value)) for value in shown]
    text = "[" + ", ".join(items)
    if len(values) > len(shown):
        text += f" (+{len(values) - len(shown)} more)"
    return text + "]"


def _evidence_value(subject: str, value: str) -> str:
    if subject in _URL_SUBJECTS:
        return pack_url_evidence(value)
    if len(value) > MAX_PACK_EVIDENCE_VALUE_CHARS:
        return value[:MAX_PACK_EVIDENCE_VALUE_CHARS] + "…"
    return value


def _render_matcher_value(leaf: PackLeaf) -> str:
    value = leaf.value
    if value is None:
        return ""
    if isinstance(value, str):
        return f" {json.dumps(value)}"
    if isinstance(value, int):
        return f" {value}"
    return " [" + ", ".join(json.dumps(item) for item in value) + "]"


def pack_url_evidence(raw: str) -> str:
    """Summarize an observed URL so credentials and payloads never reach a report."""
    url = raw.strip(_ASCII_HTML_WHITESPACE)
    if not url:
        return "<empty URL>"
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return "<unparseable URL>"
    scheme = parts.scheme.casefold()
    if scheme == "data":
        return "<data URL omitted>"
    if scheme in ("http", "https"):
        return _clip(f"{scheme}://{_authority(host, port)}{parts.path}")
    if scheme:
        # A scheme like javascript: carries its payload in the path; omit it whole.
        return "<non-HTTP URL omitted>"
    if parts.netloc:
        return _clip(f"//{_authority(host, port)}{parts.path}")
    if parts.path:
        return _clip(parts.path)
    return "<empty URL>"


def _authority(host: str | None, port: int | None) -> str:
    text = host or ""
    if ":" in text:
        text = f"[{text}]"
    if port is not None:
        text = f"{text}:{port}"
    return text


def _clip(value: str) -> str:
    if len(value) <= MAX_PACK_EVIDENCE_VALUE_CHARS:
        return value
    return value[:MAX_PACK_EVIDENCE_VALUE_CHARS] + "…"
