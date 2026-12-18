"""Strict loader for declarative check packs.

Pack files are untrusted local data: bounded before reading, parsed with a
SafeLoader that rejects every YAML feature that expands or reinterprets input,
and validated completely before any network activity. Loading is the only new
code in a pack run that touches a file; evaluation lives in checks/packs.py.
"""

import hashlib
import re
from collections.abc import Hashable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, NoReturn, cast, get_args

import yaml
from yaml.error import Mark

from fairwarn.checks.packs import (
    CheckPack,
    DnsField,
    PackCheck,
    PackGroup,
    PackLeaf,
    PackLeafValue,
    PackMatcher,
    PackNode,
    PackSubject,
)
from fairwarn.config import (
    MAX_PACK_BYTES,
    MAX_PACK_CATEGORY_CHARS,
    MAX_PACK_CHECK_NAME_CHARS,
    MAX_PACK_CHECKS,
    MAX_PACK_CHECKS_TOTAL,
    MAX_PACK_CITATION_URL_CHARS,
    MAX_PACK_CITATIONS,
    MAX_PACK_COUNT,
    MAX_PACK_DEPTH,
    MAX_PACK_FILES,
    MAX_PACK_LABEL_CHARS,
    MAX_PACK_LEAVES,
    MAX_PACK_ONE_OF,
    MAX_PACK_PROSE_CHARS,
    MAX_PACK_REVISION,
    MAX_PACK_TITLE_CHARS,
    MAX_PACK_VALUE_CHARS,
)
from fairwarn.errors import FairwarnError, PackError
from fairwarn.models import (
    PACK_CHECK_ID_PATTERN,
    PACK_NAMESPACE_PATTERN,
    PACK_VERSION_PATTERN,
    CheckMeta,
    Citation,
    Confidence,
    PackRef,
    Severity,
    safe_citation_url,
)
from fairwarn.output import ProtectedInput, read_bounded_regular_file

_MERGE_TAG = "tag:yaml.org,2002:merge"
# C0/C1 controls, DEL and the bidi and formatting controls report_input rejects;
# defined here because this module must not import the report reader.
_BIDI = (0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A))
_SCALAR_FORBIDDEN = frozenset([*range(0x00, 0x20), *range(0x7F, 0xA0), *_BIDI])
_PROSE_FORBIDDEN = _SCALAR_FORBIDDEN - {0x09, 0x0A}
_TCHAR = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", re.ASCII)
_FIX_PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}", re.ASCII)
_SEVERITIES = ("low", "medium", "high")
_CONFIDENCES = ("confirmed", "likely")
_TOP_KEYS = frozenset({"fairwarn_pack", "namespace", "version", "checks"})
_CHECK_KEYS = frozenset(
    {
        "id",
        "revision",
        "check_name",
        "title",
        "category",
        "severity",
        "confidence",
        "whats_wrong",
        "what_could_happen",
        "fix_effort",
        "fix_package",
        "citations",
        "when",
    }
)
_LEAF_KEYS = frozenset({"subject", "name", "matcher", "value", "ignore_case"})
_CITATION_KEYS = frozenset({"label", "url"})
# Matchers that compare strings, so ignore_case may narrow the comparison.
_CASELESS_MATCHERS = frozenset(
    {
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
    }
)
_NAMED_SUBJECTS = frozenset({"header", "dns", "html_meta", "html_link_rel"})


class _StrictPackYAMLError(Exception):
    """A pack used YAML machinery Fairwarn rejects outright."""


class _ConstructorFailure(Exception):
    """A SafeLoader constructor failed on a plain scalar; carries the node mark."""

    def __init__(self, message: str, mark: Mark | None) -> None:
        super().__init__(message)
        self.mark = mark


def _at(mark: Mark | None) -> str:
    if mark is None:
        return ""
    return f"at line {mark.line + 1}, column {mark.column + 1}: "


class StrictPackLoader(yaml.SafeLoader):
    """A SafeLoader without aliases, anchors, explicit tags or merge keys."""

    def compose_node(self, parent: yaml.Node | None, index: int) -> yaml.Node | None:
        if self.check_event(yaml.AliasEvent):
            event = self.get_event()  # type: ignore[no-untyped-call]
            raise _StrictPackYAMLError(_at(event.start_mark) + "aliases are not allowed")
        event = self.peek_event()  # type: ignore[no-untyped-call]
        if event.anchor is not None:
            raise _StrictPackYAMLError(_at(event.start_mark) + "anchors are not allowed")
        if event.tag is not None:
            raise _StrictPackYAMLError(_at(event.start_mark) + "explicit tags are not allowed")
        return super().compose_node(parent, index)

    def construct_object(self, node: yaml.Node, deep: bool = False) -> object:
        try:
            return super().construct_object(node, deep=deep)
        except (_StrictPackYAMLError, _ConstructorFailure):
            raise
        except Exception as exc:
            raise _ConstructorFailure("YAML value could not be read", node.start_mark) from exc

    def construct_mapping(
        self, node: yaml.MappingNode, deep: bool = False
    ) -> dict[Hashable, object]:
        mapping: dict[Hashable, object] = {}
        for key_node, value_node in node.value:
            if key_node.tag == _MERGE_TAG:
                raise _StrictPackYAMLError(_at(key_node.start_mark) + "merge keys are not allowed")
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, str):
                raise _StrictPackYAMLError(
                    _at(key_node.start_mark) + "mapping keys must be strings"
                )
            if key in mapping:
                raise _StrictPackYAMLError(_at(key_node.start_mark) + f"duplicate key {key!r}")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


@dataclass(frozen=True)
class LoadedPack:
    pack: CheckPack
    protected: ProtectedInput


def load_packs(paths: Sequence[Path]) -> tuple[LoadedPack, ...]:
    """Load every --pack file, or raise PackError before anything is opened."""
    if len(paths) > MAX_PACK_FILES:
        raise PackError(f"more than {MAX_PACK_FILES} pack files were requested")
    loaded: list[LoadedPack] = []
    namespaces: dict[str, str] = {}
    ids: dict[str, str] = {}
    total = 0
    for path in paths:
        try:
            raw, protected = read_bounded_regular_file(path, MAX_PACK_BYTES, "pack")
        except FairwarnError as exc:
            raise PackError(str(exc)) from None
        pack = parse_pack(raw, str(path))
        if pack.ref.namespace in namespaces:
            raise PackError(f"duplicate pack namespace {pack.ref.namespace}")
        namespaces[pack.ref.namespace] = str(path)
        for check in pack.checks:
            if check.meta.id in ids:
                raise PackError(f"duplicate pack check id {check.meta.id}")
            ids[check.meta.id] = str(path)
        total += len(pack.checks)
        if total > MAX_PACK_CHECKS_TOTAL:
            raise PackError(f"more than {MAX_PACK_CHECKS_TOTAL} pack checks in one run")
        loaded.append(LoadedPack(pack, protected))
    return tuple(loaded)


def parse_pack(raw: bytes, label: str) -> CheckPack:
    """Validate one pack file's bytes into a frozen CheckPack; no IO here."""
    text = _decode(raw, label)
    data = _load(text, label)
    _reject_forbidden_strings(data, "", label)
    namespace, version, checks = _validate(data, label)
    ids: set[str] = set()
    for check in checks:
        if check.meta.id in ids:
            _fail(label, "checks", f"duplicate check id {check.meta.id}")
        ids.add(check.meta.id)
    ref = PackRef(namespace, version, hashlib.sha256(raw).hexdigest())
    return CheckPack(ref, tuple(checks))


def _decode(raw: bytes, label: str) -> str:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise PackError(f"invalid pack {label}: file is not valid UTF-8") from None
    if text.startswith("\ufeff"):
        text = text[1:]
    if "\ufeff" in text:
        raise PackError(f"invalid pack {label}: U+FEFF is not allowed")
    if "\x00" in text:
        raise PackError(f"invalid pack {label}: NUL is not allowed")
    return text


def _load(text: str, label: str) -> object:
    try:
        return yaml.load(text, Loader=StrictPackLoader)
    except _StrictPackYAMLError as exc:
        raise PackError(f"invalid pack {label}: {exc}") from None
    except _ConstructorFailure as exc:
        detail = str(exc)
        if exc.mark is not None:
            detail += f" at line {exc.mark.line + 1}, column {exc.mark.column + 1}"
        raise PackError(f"invalid pack {label}: {detail}") from None
    except (
        yaml.YAMLError,
        RecursionError,
        UnicodeError,
        ValueError,
        TypeError,
        OverflowError,
    ) as exc:
        detail = "YAML value could not be read"
        mark = cast(Mark | None, getattr(exc, "problem_mark", None))
        if mark is not None:
            detail += f" at line {mark.line + 1}, column {mark.column + 1}"
        raise PackError(f"invalid pack {label}: {detail}") from None


def _reject_forbidden_strings(node: object, location: str, label: str) -> None:
    def check(value: str, where: str, kind: str) -> None:
        for char in value:
            if 0xD800 <= ord(char) <= 0xDFFF:
                _fail(label, where, f"{kind} contains a lone surrogate")
            if char == "\ufeff":
                _fail(label, where, f"{kind} contains U+FEFF")

    if isinstance(node, str):
        check(node, location or "pack", "string")
    elif isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str):
                check(key, location or "pack", f"key {key!r}")
            child = f"{location}.{key}" if location else str(key)
            _reject_forbidden_strings(value, child, label)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _reject_forbidden_strings(item, f"{location}[{index}]", label)


def _fail(label: str, location: str, message: str) -> NoReturn:
    raise PackError(f"invalid pack {label}: {location}: {message}")


def _validate(data: object, label: str) -> tuple[str, str, list[PackCheck]]:
    if not isinstance(data, dict):
        _fail(label, "top level", "pack must be a mapping")
    for key in data:
        if key not in _TOP_KEYS:
            _fail(label, "top level", f"unknown key {key!r}")
    for key in sorted(_TOP_KEYS):
        if key not in data:
            _fail(label, "top level", f"missing key {key!r}")

    pack_version = data["fairwarn_pack"]
    if type(pack_version) is not int or pack_version != 1:
        _fail(label, "fairwarn_pack", "must be 1")
    namespace = data["namespace"]
    if not isinstance(namespace, str) or not PACK_NAMESPACE_PATTERN.fullmatch(namespace):
        _fail(label, "namespace", "must match [a-z][a-z0-9]{1,23}")
    if namespace == "fairwarn":
        _fail(label, "namespace", "fairwarn is a reserved namespace")
    version = data["version"]
    if not isinstance(version, str) or not PACK_VERSION_PATTERN.fullmatch(version):
        _fail(label, "version", "must match [0-9A-Za-z][0-9A-Za-z.+-]{0,31}; quote it")
    checks_raw = data["checks"]
    if not isinstance(checks_raw, list):
        _fail(label, "checks", "must be a list")
    if not 1 <= len(checks_raw) <= MAX_PACK_CHECKS:
        _fail(label, "checks", f"must hold 1 to {MAX_PACK_CHECKS} checks")
    checks = [_check(entry, index, namespace, label) for index, entry in enumerate(checks_raw)]
    return namespace, version, checks


def _check(entry: object, index: int, namespace: str, label: str) -> PackCheck:
    location = f"checks[{index}]"
    if not isinstance(entry, dict):
        _fail(label, location, "must be a mapping")
    for key in entry:
        if key not in _CHECK_KEYS:
            _fail(label, location, f"unknown key {key!r}")
    for key in sorted(_CHECK_KEYS - {"citations"}):
        if key not in entry:
            _fail(label, location, f"missing key {key!r}")

    check_id = entry["id"]
    if not isinstance(check_id, str) or not PACK_CHECK_ID_PATTERN.fullmatch(check_id):
        _fail(label, f"{location}.id", "must match [a-z0-9][a-z0-9-]{0,62}[a-z0-9]")
    revision = entry["revision"]
    if type(revision) is not int or not 1 <= revision <= MAX_PACK_REVISION:
        _fail(label, f"{location}.revision", f"must be an integer from 1 to {MAX_PACK_REVISION}")

    severity = entry["severity"]
    if severity not in _SEVERITIES:
        _fail(label, f"{location}.severity", "must be low, medium or high")
    confidence = entry["confidence"]
    if confidence not in _CONFIDENCES:
        _fail(label, f"{location}.confidence", "must be confirmed or likely")
    fix_package = entry["fix_package"]
    if not isinstance(fix_package, str) or not _FIX_PACKAGE.fullmatch(fix_package):
        _fail(label, f"{location}.fix_package", "must match [a-z0-9][a-z0-9-]{0,63}")

    citations_raw = entry.get("citations", [])
    if not isinstance(citations_raw, list):
        _fail(label, f"{location}.citations", "must be a list")
    if len(citations_raw) > MAX_PACK_CITATIONS:
        _fail(label, f"{location}.citations", f"must hold at most {MAX_PACK_CITATIONS} citations")
    citations = tuple(
        _citation(item, f"{location}.citations[{position}]", label)
        for position, item in enumerate(citations_raw)
    )

    when = _when(entry["when"], f"{location}.when", 0, label, [0])

    return PackCheck(
        CheckMeta(
            id=f"custom-{namespace}-{check_id}",
            check_name=_single_line(
                entry, "check_name", MAX_PACK_CHECK_NAME_CHARS, location, label
            ),
            title=_single_line(entry, "title", MAX_PACK_TITLE_CHARS, location, label),
            category=_single_line(entry, "category", MAX_PACK_CATEGORY_CHARS, location, label),
            severity=cast(Severity, severity),
            whats_wrong=_prose(entry, "whats_wrong", location, label),
            what_could_happen=_prose(entry, "what_could_happen", location, label),
            fix_effort=_prose(entry, "fix_effort", location, label),
            citations=citations,
            fix_package=fix_package,
        ),
        cast(Confidence, confidence),
        revision,
        when,
    )


def _single_line(entry: dict[str, object], key: str, cap: int, location: str, label: str) -> str:
    value = entry[key]
    if not isinstance(value, str) or any(ord(char) in _SCALAR_FORBIDDEN for char in value):
        _fail(label, f"{location}.{key}", "must be a single-line string")
    stripped = value.strip()
    if not 1 <= len(stripped) <= cap:
        _fail(label, f"{location}.{key}", f"must be 1 to {cap} characters after strip")
    return stripped


def _prose(entry: dict[str, object], key: str, location: str, label: str) -> str:
    value = entry[key]
    if not isinstance(value, str) or any(ord(char) in _PROSE_FORBIDDEN for char in value):
        _fail(label, f"{location}.{key}", "must be text without control or bidi characters")
    stripped = value.strip()
    if not 1 <= len(stripped) <= MAX_PACK_PROSE_CHARS:
        _fail(label, f"{location}.{key}", f"must be 1 to {MAX_PACK_PROSE_CHARS} characters")
    return stripped


def _citation(entry: object, location: str, label: str) -> Citation:
    if not isinstance(entry, dict):
        _fail(label, location, "must be a mapping")
    for key in entry:
        if key not in _CITATION_KEYS:
            _fail(label, location, f"unknown key {key!r}")
    for key in sorted(_CITATION_KEYS):
        if key not in entry:
            _fail(label, location, f"missing key {key!r}")
    citation_label = entry["label"]
    if (
        not isinstance(citation_label, str)
        or any(ord(char) in _SCALAR_FORBIDDEN for char in citation_label)
        or not 1 <= len(citation_label) <= MAX_PACK_LABEL_CHARS
    ):
        _fail(label, f"{location}.label", "must be a single-line string of 1 to 120 characters")
    url = entry["url"]
    if (
        not isinstance(url, str)
        or len(url) > MAX_PACK_CITATION_URL_CHARS
        or any(char.isspace() for char in url)
        or not safe_citation_url(url)
    ):
        _fail(label, f"{location}.url", "must be an https:// URL of at most 512 characters")
    return Citation(citation_label, url)


def _when(
    node: object, location: str, groups_above: int, label: str, leaves: list[int]
) -> PackNode:
    if not isinstance(node, dict):
        _fail(label, location, "must be a leaf or a group mapping")
    keys = set(node)
    if keys <= {"all", "any"}:
        if len(keys) != 1:
            _fail(label, location, "a group holds exactly one of 'all' or 'any'")
        if groups_above + 1 > MAX_PACK_DEPTH:
            _fail(label, location, f"predicate nesting is deeper than {MAX_PACK_DEPTH}")
        op = next(iter(keys))
        children_raw = node[op]
        if not isinstance(children_raw, list) or not 1 <= len(children_raw) <= MAX_PACK_LEAVES:
            _fail(label, f"{location}.{op}", f"must hold 1 to {MAX_PACK_LEAVES} nodes")
        children = tuple(
            _when(child, f"{location}.{op}[{index}]", groups_above + 1, label, leaves)
            for index, child in enumerate(children_raw)
        )
        return PackGroup(cast(Literal["all", "any"], op), children)
    if not keys <= _LEAF_KEYS:
        unknown = sorted(keys - _LEAF_KEYS)
        _fail(label, location, f"unknown key {unknown[0]!r}")
    if "subject" not in keys:
        _fail(label, location, "missing key 'subject'")
    leaves[0] += 1
    if leaves[0] > MAX_PACK_LEAVES:
        _fail(label, location, f"the predicate holds more than {MAX_PACK_LEAVES} leaves")
    return _leaf(node, location, label)


def _leaf(node: dict[str, object], location: str, label: str) -> PackLeaf:
    subject = node["subject"]
    if subject not in get_args(PackSubject):
        _fail(label, f"{location}.subject", "must be one of " + ", ".join(get_args(PackSubject)))
    matcher = node.get("matcher")
    if matcher not in get_args(PackMatcher):
        _fail(label, f"{location}.matcher", "must be one of " + ", ".join(get_args(PackMatcher)))

    if "ignore_case" in node:
        if matcher not in _CASELESS_MATCHERS:
            _fail(label, f"{location}.ignore_case", f"is not allowed on matcher {matcher}")
        if type(node["ignore_case"]) is not bool:
            _fail(label, f"{location}.ignore_case", "must be a boolean")

    name = _leaf_name(node, location, str(subject), label)
    value = _leaf_value(node, location, str(matcher), label)
    return PackLeaf(
        cast(PackSubject, subject),
        name,
        cast(PackMatcher, matcher),
        value,
        bool(node.get("ignore_case", False)),
    )


def _leaf_name(node: dict[str, object], location: str, subject: str, label: str) -> str | None:
    if subject in _NAMED_SUBJECTS:
        if "name" not in node:
            _fail(label, location, f"subject {subject} requires a name")
        raw = node["name"]
        if not isinstance(raw, str):
            _fail(label, f"{location}.name", "must be a string")
        name = raw.casefold()
        if subject == "header":
            if not 1 <= len(name) <= 64 or not _TCHAR.fullmatch(name):
                _fail(label, f"{location}.name", "must be 1 to 64 RFC 9110 tchar bytes")
        elif subject == "dns":
            if name not in get_args(DnsField):
                _fail(label, f"{location}.name", "must be one of " + ", ".join(get_args(DnsField)))
        else:
            if not 1 <= len(name) <= 64 or any(char.isspace() for char in name):
                _fail(label, f"{location}.name", "must be 1 to 64 whitespace-free characters")
        return name
    if "name" in node:
        _fail(label, location, f"subject {subject} takes no name")
    return None


def _leaf_value(node: dict[str, object], location: str, matcher: str, label: str) -> PackLeafValue:
    if matcher in ("present", "absent"):
        if "value" in node:
            _fail(label, location, f"matcher {matcher} takes no value")
        return None
    if "value" not in node:
        _fail(label, location, f"matcher {matcher} requires a value")
    raw = node["value"]
    if matcher in ("one_of", "not_one_of"):
        if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_PACK_ONE_OF:
            _fail(label, f"{location}.value", f"must hold 1 to {MAX_PACK_ONE_OF} unique strings")
        seen: set[str] = set()
        for item in raw:
            if not isinstance(item, str) or not _scalar_value_ok(item) or item in seen:
                _fail(
                    label,
                    f"{location}.value",
                    "must hold unique single-line strings of 1 to 256 characters",
                )
            seen.add(item)
        return tuple(raw)
    if matcher in _CASELESS_MATCHERS:
        if isinstance(raw, str) and _scalar_value_ok(raw):
            return raw
        _fail(
            label,
            f"{location}.value",
            "must be a single-line string of 1 to 256 characters",
        )
    if type(raw) is not int or not 0 <= raw <= MAX_PACK_COUNT:
        _fail(label, f"{location}.value", f"must be an integer from 0 to {MAX_PACK_COUNT}")
    return raw


def _scalar_value_ok(raw: str) -> bool:
    return (
        bool(raw)
        and len(raw) <= MAX_PACK_VALUE_CHARS
        and not any(ord(char) in _SCALAR_FORBIDDEN for char in raw)
    )
