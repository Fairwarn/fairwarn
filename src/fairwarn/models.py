import re
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from ipaddress import ip_address
from typing import Literal, get_args
from urllib.parse import urlsplit

from publicsuffixlist import PublicSuffixList

from fairwarn.config import MAX_EVIDENCE_CHARS

Severity = Literal["high", "medium", "low"]
Confidence = Literal["confirmed", "likely"]
FindingSource = Literal["builtin", "pack"]
SEVERITY_RANK: dict[Severity, int] = {"high": 3, "medium": 2, "low": 1}

AssessmentStatus = Literal["assessed", "skipped", "error"]
CoverageReason = Literal[
    "redirect_limit",
    "homepage_blocked",
    "http_error",
    "dns_error",
    "tls_error",
    "parse_error",
    "no_apex",
    "no_response",
    "non_https",
    "truncated_body",
    "empty_body",
    "missing_observation",
    "header_absent",
    "unparseable_hsts",
    "unclassifiable_resource",
    "cms_version_unassessed",
    "stale_cms_table",
]
ComparisonState = Literal["fixed", "remaining", "new", "could_not_verify"]
ComparisonSide = Literal["before", "after", "both"]
ComparisonReason = (
    CoverageReason
    | Literal[
        "inactive_check",
        "revision_mismatch",
        "legacy_before_no_coverage",
        "legacy_after_no_coverage",
        "missing_coverage",
    ]
)

ASSESSMENT_STATUSES = frozenset(get_args(AssessmentStatus))
COVERAGE_REASONS = frozenset(get_args(CoverageReason))


ICANN_SUFFIXES = PublicSuffixList(accept_unknown=False, only_icann=True)
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
PACK_NAMESPACE_PATTERN = re.compile(r"[a-z][a-z0-9]{1,23}", re.ASCII)
PACK_VERSION_PATTERN = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]{0,31}", re.ASCII)
PACK_CHECK_ID_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?", re.ASCII)
PACK_ID_PATTERN = re.compile(
    r"custom-([a-z][a-z0-9]{1,23})-([a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)", re.ASCII
)


def pack_namespace(finding_id: str) -> str | None:
    """The pack namespace of a custom-<namespace>-<id> finding ID, else None."""
    match = PACK_ID_PATTERN.fullmatch(finding_id)
    return match.group(1) if match else None


def safe_citation_url(url: str) -> bool:
    """True when a citation URL is a safe https:// link with a host."""
    try:
        parts = urlsplit(url)
        return (
            parts.scheme == "https"
            and bool(parts.hostname)
            and "@" not in parts.netloc
            and not any(ord(c) < 32 or ord(c) == 127 for c in url)
        )
    except ValueError:
        return False


def normalize_dns_name(host: str) -> str | None:
    try:
        name = host.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError:
        return None
    if len(name) <= 253 and all(HOST_LABEL.fullmatch(label) for label in name.split(".")):
        return name
    return None


def registrable_domain(host: str) -> str | None:
    name = normalize_dns_name(host)
    if name is None:
        return None
    try:
        ip_address(name)
    except ValueError:
        return ICANN_SUFFIXES.privatesuffix(name)
    return None


DnsAnswerState = Literal["answer", "nodata", "nxdomain", "error", "alias"]
NetworkFailure = Literal[
    "dns_timeout", "dns_no_address", "dns_failure", "connect_timeout", "connect_failure"
]
FileIdentity = tuple[int, int]  # st_dev, st_ino


@dataclass(frozen=True)
class DnsRecords:
    a: tuple[str, ...]
    aaaa: tuple[str, ...]
    mx: tuple[str, ...]
    txt: tuple[str, ...]
    apex_txt: tuple[str, ...]
    caa: tuple[str, ...]
    dmarc_txt: tuple[str, ...]
    errors: tuple[tuple[str, str], ...]
    caa_state: DnsAnswerState | None = None
    dnskey: tuple[str, ...] = ()
    dnskey_state: DnsAnswerState | None = None
    caa_query_names: tuple[str, ...] = ()
    caa_limit: str | None = None

    @property
    def caa_source(self) -> str | None:
        return self.caa_query_names[-1] if self.caa and self.caa_query_names else None


@dataclass(frozen=True)
class TlsInfo:
    protocol: str | None
    not_after_utc: datetime | None
    subject_cn: str | None
    san_dns: tuple[str, ...]
    hostname_matches: bool | None
    error: str | None
    verify_code: int | None = None
    verify_reason: str | None = None
    failure_code: NetworkFailure | None = None


@dataclass(frozen=True)
class HttpHop:
    url: str
    status_code: int
    location: str | None


@dataclass(frozen=True)
class HttpResult:
    requested_url: str
    final_url: str | None
    status_code: int | None
    headers: tuple[tuple[str, str], ...]
    set_cookies: tuple[str, ...]
    body_text: str
    body_truncated: bool
    hops: tuple[HttpHop, ...]
    error: str | None
    failure_code: NetworkFailure | None = None

    @property
    def is_assessable(self) -> bool:
        return self.error is None and self.status_code is not None and 200 <= self.status_code < 400


@dataclass(frozen=True)
class PassiveSnapshot:
    target_input: str
    normalized_url: str
    host: str
    apex_domain: str | None
    scanned_at_utc: datetime
    dns: DnsRecords
    https: HttpResult
    http_probe: HttpResult | None
    tls: TlsInfo | None
    collection_warnings: tuple[str, ...]

    @property
    def https_fetch_inconclusive(self) -> bool:
        """A successful TLS probe rules out inferring an outage from a failed read."""
        return (
            self.https.error is not None
            and self.https.status_code is None
            and self.https.failure_code not in ("connect_timeout", "connect_failure")
            and self.tls is not None
            and self.tls.protocol is not None
            and "certificate verify failed" not in self.https.error.casefold()
        )

    @property
    def homepage_response(self) -> HttpResult | None:
        if self.https.is_assessable:
            return self.https
        probe = self.http_probe
        if (
            self.https.status_code is None
            and not self.https_fetch_inconclusive
            and probe is not None
            and probe.error is None
            and probe.status_code is not None
            and 200 <= probe.status_code < 300
        ):
            return probe
        return None


@dataclass(frozen=True)
class Citation:
    label: str
    url: str


@dataclass(frozen=True)
class CheckMeta:
    id: str
    check_name: str
    title: str
    category: str
    severity: Severity
    whats_wrong: str
    what_could_happen: str
    fix_effort: str
    citations: tuple[Citation, ...]
    fix_package: str


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    whats_wrong: str
    what_could_happen: str
    fix_effort: str
    evidence: str
    citations: tuple[Citation, ...]
    fix_package: str
    source: FindingSource = "builtin"


@dataclass(frozen=True)
class PackRef:
    namespace: str
    version: str
    sha256: str


@dataclass(frozen=True)
class CheckAssessment:
    revision: int
    status: AssessmentStatus
    reason: CoverageReason | None = None


@dataclass(frozen=True)
class CheckRun:
    findings: tuple[Finding, ...]
    check_coverage: dict[str, CheckAssessment]


@dataclass(frozen=True)
class PricePackage:
    package_id: str
    name: str
    summary: str
    price: Decimal


@dataclass(frozen=True)
class PriceCard:
    currency: str
    packages: dict[str, PricePackage]


@dataclass(frozen=True)
class QuoteItem:
    package_id: str
    name: str
    summary: str
    price: Decimal | None
    finding_ids: tuple[str, ...]


@dataclass(frozen=True)
class QuoteSummary:
    currency: str
    items: tuple[QuoteItem, ...]
    subtotal: Decimal
    has_unpriced: bool


@dataclass(frozen=True)
class ComparisonEntry:
    id: str
    state: ComparisonState
    side: ComparisonSide
    title: str
    severity: Severity
    reason: ComparisonReason | None = None


@dataclass(frozen=True)
class Comparison:
    before_scanned_at_utc: datetime
    before_fairwarn_version: str
    before_schema_version: Literal[1, 2]
    entries: tuple[ComparisonEntry, ...]


@dataclass(frozen=True)
class ScanReport:
    fairwarn_version: str
    target_url: str
    final_url: str | None
    scanned_at_utc: datetime
    passive_notice: str
    not_checked: tuple[str, ...]
    collection_warnings: tuple[str, ...]
    findings: tuple[Finding, ...]
    quote: QuoteSummary | None
    schema_version: Literal[2] | None = None
    check_coverage: dict[str, CheckAssessment] | None = None
    comparison: Comparison | None = None
    packs: tuple[PackRef, ...] | None = None


_EVIDENCE_CONTROLS = dict.fromkeys(
    [*range(9), *range(11, 32), 127, *range(0x202A, 0x202F), *range(0x2066, 0x206A)]
)
_TRUNCATED = "… (truncated)"


def sanitize_evidence(raw: str, max_chars: int = MAX_EVIDENCE_CHARS) -> str:
    cleaned = raw.translate(_EVIDENCE_CONTROLS)
    if len(cleaned) <= max_chars:
        return cleaned
    if max_chars < len(_TRUNCATED):
        return cleaned[: max(0, max_chars)]
    return cleaned[: max_chars - len(_TRUNCATED)] + _TRUNCATED
