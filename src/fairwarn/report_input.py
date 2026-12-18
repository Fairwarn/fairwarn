"""Load and validate saved Fairwarn scan reports."""

import json
import os
import re
import stat
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import cast, get_args

from fairwarn.collector.net_guard import normalize_target_url
from fairwarn.comparison import landing_key
from fairwarn.config import MAX_PACK_FILES, MAX_PACK_REVISION, MAX_REPORT_BYTES, MAX_REPORT_DEPTH
from fairwarn.errors import ReportInputError, ScanInputError, SsrfBlockedError
from fairwarn.models import (
    ASSESSMENT_STATUSES,
    COVERAGE_REASONS,
    PACK_ID_PATTERN,
    PACK_NAMESPACE_PATTERN,
    PACK_VERSION_PATTERN,
    AssessmentStatus,
    CheckAssessment,
    Citation,
    Confidence,
    CoverageReason,
    Finding,
    PackRef,
    QuoteItem,
    QuoteSummary,
    ScanReport,
    Severity,
)

_READ_CHUNK = 65536
_ID_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?", re.ASCII)
_CONFIDENCES = frozenset(("confirmed", "likely"))
# C0/C1 controls except LF and tab, plus bidi marks and formatting controls.
_BIDI = (0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A))
_PROSE_STRIP = {
    codepoint: None
    for codepoint in [*range(0x00, 0x20), *range(0x7F, 0xA0), *_BIDI]
    if codepoint not in (0x09, 0x0A)
}
_SCALAR_FORBIDDEN = frozenset([*range(0x00, 0x20), *range(0x7F, 0xA0), *_BIDI])


class _DuplicateKey(ValueError):
    pass


class _ForbiddenConstant(ValueError):
    pass


def _object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen[key] = value
    return seen


def _parse_constant(name: str) -> object:
    raise _ForbiddenConstant(name)


def _check_depth(value: object, depth: int = 0) -> None:
    if isinstance(value, (dict, list)):
        depth += 1
        if depth > MAX_REPORT_DEPTH:
            raise ValueError("nesting too deep")
        children = value.values() if isinstance(value, dict) else value
        for item in children:
            _check_depth(item, depth)


def load_report(path: Path) -> ScanReport:
    label = str(path)
    data = _decode_file(path, label)
    return _validate(data, label)


def _decode_file(path: Path, label: str) -> dict[str, object]:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ReportInputError(f"{label}: {exc.strerror or 'could not open file'}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ReportInputError(f"{label}: not a regular file")
        chunks: list[bytes] = []
        size = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_REPORT_BYTES:
                raise ReportInputError(f"{label}: report file exceeds the size limit")
            chunks.append(chunk)
    finally:
        os.close(fd)
    try:
        text = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise ReportInputError(f"{label}: file is not valid UTF-8") from None
    try:
        data = json.loads(text, object_pairs_hook=_object_pairs, parse_constant=_parse_constant)
    except _DuplicateKey:
        raise ReportInputError(f"{label}: duplicate object key") from None
    except _ForbiddenConstant:
        raise ReportInputError(f"{label}: JSON NaN or infinity is not allowed") from None
    except RecursionError:
        raise ReportInputError(f"{label}: JSON nesting is too deep") from None
    except ValueError:
        raise ReportInputError(f"{label}: not valid JSON") from None
    if not isinstance(data, dict):
        raise ReportInputError(f"{label}: top level must be a JSON object")
    try:
        _check_depth(data)
    except ValueError:
        raise ReportInputError(f"{label}: JSON nesting is too deep") from None
    return data


def _field(data: dict[str, object], key: str, label: str) -> object:
    if key not in data:
        raise ReportInputError(f"{label}: missing {key}")
    return data[key]


def _has_surrogate(value: str) -> bool:
    return any(0xD800 <= ord(char) <= 0xDFFF for char in value)


def _prose(value: object, field: str, label: str) -> str:
    if not isinstance(value, str):
        raise ReportInputError(f"{label}: {field} must be a string")
    if _has_surrogate(value):
        raise ReportInputError(f"{label}: {field} contains an unpaired surrogate")
    return value.replace("\r\n", "\n").translate(_PROSE_STRIP)


def _scalar(value: object, field: str, label: str) -> str:
    if not isinstance(value, str):
        raise ReportInputError(f"{label}: {field} must be a string")
    if any(ord(char) in _SCALAR_FORBIDDEN for char in value):
        raise ReportInputError(f"{label}: {field} contains control or bidi characters")
    if _has_surrogate(value):
        raise ReportInputError(f"{label}: {field} contains an unpaired surrogate")
    return value


def _prose_list(value: object, field: str, label: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ReportInputError(f"{label}: {field} must be an array of strings")
    return tuple(_prose(item, field, label) for item in value)


def _timestamp(value: object, field: str, label: str) -> datetime:
    value = _scalar(value, field, label)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise ReportInputError(f"{label}: invalid {field}") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ReportInputError(f"{label}: {field} needs a UTC offset")
    try:
        return parsed.astimezone(UTC)
    except OverflowError:
        raise ReportInputError(f"{label}: invalid {field}") from None


def _decimal(value: object, field: str, label: str) -> Decimal:
    value = _scalar(value, field, label)
    try:
        number = Decimal(value)
    except InvalidOperation:
        raise ReportInputError(f"{label}: {field} must be a decimal string") from None
    if not number.is_finite() or number < 0:
        raise ReportInputError(f"{label}: {field} must be finite and nonnegative")
    return number


_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)


def _finding(raw: object, label: str, pack_namespaces: frozenset[str]) -> Finding:
    if not isinstance(raw, dict):
        raise ReportInputError(f"{label} must be a JSON object")
    finding_id = _scalar(_field(raw, "id", label), "id", label)
    if not _ID_PATTERN.fullmatch(finding_id):
        raise ReportInputError(f"{label}: invalid finding id")
    custom = finding_id.startswith("custom-")
    match = PACK_ID_PATTERN.fullmatch(finding_id) if custom else None
    if custom and (match is None or match.group(1) not in pack_namespaces):
        raise ReportInputError(f"{label}: unknown pack namespace for finding id {finding_id}")
    if not custom and "source" in raw:
        raise ReportInputError(f"{label}: only pack findings carry a source key")
    severity = _field(raw, "severity", label)
    if not isinstance(severity, str) or severity not in get_args(Severity):
        raise ReportInputError(f"{label}: invalid severity")
    if custom and raw.get("source") != "pack":
        raise ReportInputError(f'{label}: a custom- finding requires source "pack"')
    confidence = _field(raw, "confidence", label)
    if not isinstance(confidence, str) or confidence not in _CONFIDENCES:
        raise ReportInputError(f"{label}: invalid confidence")
    citations_raw = _field(raw, "citations", label)
    if not isinstance(citations_raw, list):
        raise ReportInputError(f"{label}: citations must be an array")
    citations = []
    for index, citation in enumerate(citations_raw):
        citation_label = f"{label}: citations[{index}]"
        if not isinstance(citation, dict):
            raise ReportInputError(f"{citation_label} must be a JSON object")
        citations.append(
            Citation(
                _prose(_field(citation, "label", citation_label), "label", citation_label),
                _scalar(_field(citation, "url", citation_label), "url", citation_label),
            )
        )
    return Finding(
        finding_id,
        _prose(_field(raw, "title", label), "title", label),
        _prose(_field(raw, "category", label), "category", label),
        cast(Severity, severity),
        cast(Confidence, confidence),
        _prose(_field(raw, "whats_wrong", label), "whats_wrong", label),
        _prose(_field(raw, "what_could_happen", label), "what_could_happen", label),
        _prose(_field(raw, "fix_effort", label), "fix_effort", label),
        _prose(_field(raw, "evidence", label), "evidence", label),
        tuple(citations),
        _scalar(_field(raw, "fix_package", label), "fix_package", label),
        "pack" if custom else "builtin",
    )


def _quote_item(raw: object, label: str) -> QuoteItem:
    if not isinstance(raw, dict):
        raise ReportInputError(f"{label} must be a JSON object")
    package_id = _scalar(_field(raw, "package_id", label), "package_id", label)
    if not package_id:
        raise ReportInputError(f"{label}: package_id must not be empty")
    finding_ids_raw = _field(raw, "finding_ids", label)
    if not isinstance(finding_ids_raw, list):
        raise ReportInputError(f"{label}: finding_ids must be an array")
    finding_ids = []
    for index, finding_id in enumerate(finding_ids_raw):
        checked = _scalar(finding_id, "finding_ids", label)
        if not _ID_PATTERN.fullmatch(checked):
            raise ReportInputError(f"{label}: invalid finding_ids entry")
        finding_ids.append(checked)
    price = _field(raw, "price", label)
    return QuoteItem(
        package_id,
        _prose(_field(raw, "name", label), "name", label),
        _prose(_field(raw, "summary", label), "summary", label),
        None if price is None else _decimal(price, "price", label),
        tuple(finding_ids),
    )


def _quote(raw: object, label: str) -> QuoteSummary:
    if not isinstance(raw, dict):
        raise ReportInputError(f"{label} must be a JSON object")
    currency = _prose(_field(raw, "currency", label), "currency", label)
    if not currency:
        raise ReportInputError(f"{label}: currency must not be empty")
    items_raw = _field(raw, "items", label)
    if not isinstance(items_raw, list):
        raise ReportInputError(f"{label}: items must be an array")
    items = tuple(
        _quote_item(item, f"{label}: items[{index}]") for index, item in enumerate(items_raw)
    )
    has_unpriced = _field(raw, "has_unpriced", label)
    if not isinstance(has_unpriced, bool):
        raise ReportInputError(f"{label}: has_unpriced must be a boolean")
    return QuoteSummary(
        currency,
        items,
        _decimal(_field(raw, "subtotal", label), "subtotal", label),
        has_unpriced,
    )


def _coverage(
    raw: object, label: str, pack_namespaces: frozenset[str]
) -> dict[str, CheckAssessment]:
    if not isinstance(raw, dict):
        raise ReportInputError(f"{label}: check_coverage must be an object")
    coverage: dict[str, CheckAssessment] = {}
    for check_id, entry in raw.items():
        if not _ID_PATTERN.fullmatch(check_id):
            raise ReportInputError(f"{label}: invalid check_coverage key")
        entry_label = f"{label}: check_coverage[{check_id}]"
        if not isinstance(entry, dict):
            raise ReportInputError(f"{entry_label} must be a JSON object")
        revision = _field(entry, "revision", entry_label)
        max_revision = MAX_PACK_REVISION if check_id.startswith("custom-") else None
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
            raise ReportInputError(f"{entry_label}: revision must be a positive integer")
        if max_revision is not None and revision > max_revision:
            raise ReportInputError(f"{entry_label}: revision must be at most {max_revision}")
        if check_id.startswith("custom-"):
            match = PACK_ID_PATTERN.fullmatch(check_id)
            if match is None or match.group(1) not in pack_namespaces:
                raise ReportInputError(
                    f"{label}: unknown pack namespace for check_coverage key {check_id}"
                )
        status = _field(entry, "status", entry_label)
        if not isinstance(status, str) or status not in ASSESSMENT_STATUSES:
            raise ReportInputError(f"{entry_label}: invalid status")
        reason = _field(entry, "reason", entry_label)
        if reason is not None and (not isinstance(reason, str) or reason not in COVERAGE_REASONS):
            raise ReportInputError(f"{entry_label}: invalid reason")
        if status == "assessed" and reason is not None:
            raise ReportInputError(f"{entry_label}: an assessed entry must have a null reason")
        if status != "assessed" and reason is None:
            raise ReportInputError(f"{entry_label}: a skipped or error entry needs a reason")
        coverage[check_id] = CheckAssessment(
            revision, cast(AssessmentStatus, status), cast(CoverageReason | None, reason)
        )
    return {check_id: coverage[check_id] for check_id in sorted(coverage)}


def _packs(raw: object, label: str) -> tuple[PackRef, ...]:
    if not isinstance(raw, list) or not raw:
        raise ReportInputError(
            f"{label}: packs must be a non-empty array; omit the key when no packs ran"
        )
    if len(raw) > MAX_PACK_FILES:
        raise ReportInputError(f"{label}: packs must hold at most {MAX_PACK_FILES} entries")
    refs: list[PackRef] = []
    seen: set[str] = set()
    for index, entry in enumerate(raw):
        entry_label = f"{label}: packs[{index}]"
        if not isinstance(entry, dict):
            raise ReportInputError(f"{entry_label} must be a JSON object")
        if set(entry) != {"namespace", "version", "sha256"}:
            raise ReportInputError(f"{entry_label}: packs entries need namespace, version, sha256")
        namespace = _scalar(entry["namespace"], "namespace", entry_label)
        version = _scalar(entry["version"], "version", entry_label)
        sha256 = _scalar(entry["sha256"], "sha256", entry_label)
        if not PACK_NAMESPACE_PATTERN.fullmatch(namespace) or namespace == "fairwarn":
            raise ReportInputError(f"{entry_label}: invalid namespace")
        if not PACK_VERSION_PATTERN.fullmatch(version):
            raise ReportInputError(f"{entry_label}: invalid version")
        if not _SHA256.fullmatch(sha256):
            raise ReportInputError(f"{entry_label}: sha256 must be 64 lowercase hex characters")
        if namespace in seen:
            raise ReportInputError(f"{label}: duplicate pack namespace {namespace}")
        seen.add(namespace)
        refs.append(PackRef(namespace, version, sha256))
    return tuple(refs)


def _validate(data: dict[str, object], label: str) -> ScanReport:
    version = _scalar(_field(data, "fairwarn_version", label), "fairwarn_version", label)
    if not version:
        raise ReportInputError(f"{label}: fairwarn_version must not be empty")
    target_url = _scalar(_field(data, "target_url", label), "target_url", label)
    final_raw = _field(data, "final_url", label)
    final_url = None if final_raw is None else _scalar(final_raw, "final_url", label)
    try:
        normalize_target_url(target_url)
    except (ScanInputError, SsrfBlockedError):
        raise ReportInputError(f"{label}: invalid target_url") from None
    if final_url is not None:
        try:
            landing_key(final_url)
        except ReportInputError:
            raise ReportInputError(f"{label}: invalid final_url") from None

    schema_two = "schema_version" in data
    packs: tuple[PackRef, ...] | None = None
    pack_namespaces: frozenset[str] = frozenset()
    if schema_two:
        schema = data["schema_version"]
        if isinstance(schema, bool) or not isinstance(schema, int):
            raise ReportInputError(f"{label}: schema_version must be an integer")
        if schema != 2:
            raise ReportInputError(f"{label}: unsupported schema_version")
        if "packs" in data:
            packs = _packs(data["packs"], label)
            pack_namespaces = frozenset(ref.namespace for ref in packs)
        coverage = _coverage(_field(data, "check_coverage", label), label, pack_namespaces)
    else:
        if not re.fullmatch(r"0\.1(?:\.\d+)?", version):
            raise ReportInputError(
                f"{label}: unsupported fairwarn_version for a report without schema_version"
            )
        if "packs" in data:
            raise ReportInputError(f"{label}: packs requires schema_version 2")
        if "check_coverage" in data:
            raise ReportInputError(
                f"{label}: a report without schema_version cannot declare coverage"
            )
        coverage = None

    findings_raw = _field(data, "findings", label)
    if not isinstance(findings_raw, list):
        raise ReportInputError(f"{label}: findings must be an array")
    findings = []
    seen_ids = set()
    for index, raw in enumerate(findings_raw):
        finding = _finding(raw, f"{label}: findings[{index}]", pack_namespaces)
        if finding.id in seen_ids:
            raise ReportInputError(f"{label}: duplicate finding id {finding.id}")
        seen_ids.add(finding.id)
        findings.append(finding)
    if coverage is not None:
        for finding in findings:
            entry = coverage.get(finding.id)
            if entry is None or entry.status != "assessed":
                raise ReportInputError(
                    f"{label}: finding {finding.id} has no assessed coverage entry"
                )

    quote_raw = _field(data, "quote", label)
    return ScanReport(
        version,
        target_url,
        final_url,
        _timestamp(_field(data, "scanned_at_utc", label), "scanned_at_utc", label),
        _prose(_field(data, "passive_notice", label), "passive_notice", label),
        _prose_list(_field(data, "not_checked", label), "not_checked", label),
        _prose_list(_field(data, "collection_warnings", label), "collection_warnings", label),
        tuple(findings),
        None if quote_raw is None else _quote(quote_raw, f"{label}: quote"),
        2 if schema_two else None,
        coverage,
        packs=packs,
    )
