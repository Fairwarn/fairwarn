import re
from collections.abc import Mapping
from dataclasses import dataclass
from html.parser import HTMLParser
from ipaddress import ip_address
from typing import Literal
from urllib.parse import SplitResult, parse_qsl, urljoin, urlsplit

from fairwarn.checks import (
    demote_absence_claims,
    homepage_absence_blocked,
    homepage_issue,
    make_finding,
)
from fairwarn.checks.cms import HTML_WHITESPACE, CmsTable, load_cms_table, match_cms
from fairwarn.config import (
    MAX_BODY_BYTES,
    MAX_EVIDENCE_CHARS,
    MAX_PACK_TAG_CHARS,
    MAX_PACK_TAGS,
    MAX_PAGE_EVIDENCE_ITEMS,
)
from fairwarn.models import (
    CheckAssessment,
    CheckMeta,
    Finding,
    HttpResult,
    PassiveSnapshot,
    normalize_dns_name,
    registrable_domain,
    sanitize_evidence,
)

_CMS_RE = re.compile(r"wordpress|drupal|joomla", re.IGNORECASE)
_VERSION_RE = re.compile(r"\d+\.\d+")
_FETCHABLE_LINK_RELS = {
    "stylesheet",
    "icon",
    "apple-touch-icon",
    "preload",
    "prefetch",
    "manifest",
    "modulepreload",
}
_LEGACY_IDS = ("mixed-content-static", "cms-version-exposure")
_NEW_IDS = ("missing-sri", "insecure-form-action", "outdated-cms")
PAGE_CHECK_IDS = (*_LEGACY_IDS, *_NEW_IDS)
_IGNORED_LINK_RELS = _FETCHABLE_LINK_RELS - {"stylesheet"}
_SCRIPT_TYPES = {
    "text/javascript",
    "application/javascript",
    "text/ecmascript",
    "application/ecmascript",
    "application/x-javascript",
}
_HTTP_URL = re.compile(r"https?://", re.IGNORECASE | re.ASCII)
_BAD_URL = re.compile(r"[\x00-\x20\x7f\\]")
_ASCII_WHITESPACE = re.compile(r"[ \t\n\r\f]+")
_INERT_TAGS = {"template", "noscript"}
_WP_ASSET_RE = re.compile(
    r"(?:^|/)wp-includes/(?:css/.+\.css|js/(?:dist/.+|wp-[^/]+|"
    r"admin-bar|comment-reply|heartbeat|quicktags|shortcode|utils)(?:\.min)?\.js)$"
)
_WP_LIBRARY_RE = re.compile(
    r"(?:^|/)(?:jquery|underscore|backbone|lodash|moment|react|wp-polyfill|vendor)(?=[/.-]|$)"
)
_WP_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")


@dataclass(frozen=True)
class ResourceRef:
    tag: Literal["script", "link"]
    url: str
    integrity: str


@dataclass(frozen=True)
class PageEvidence:
    refs: tuple[tuple[str, str, bool], ...]
    generators: tuple[str, ...]
    resources: tuple[ResourceRef, ...]
    form_actions: tuple[str, ...]
    base_href: str | None
    cms_generators: tuple[str, ...]
    truncated: bool
    meta_tags: tuple[tuple[str, str], ...] = ()
    link_tags: tuple[tuple[tuple[str, ...], str], ...] = ()
    script_srcs: tuple[str, ...] = ()
    pack_tags_truncated: bool = False


@dataclass(frozen=True)
class PageObservation:
    """The parse prologue shared by built-in page checks and pack checks."""

    response: HttpResult | None
    parsed: PageEvidence | None
    body_issue: CheckAssessment | None


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.refs: list[tuple[str, str, bool]] = []
        self.generators: list[str] = []
        self.resources: list[ResourceRef] = []
        self.form_actions: list[str] = []
        self.base_href: str | None = None
        self.cms_generators: list[str] = []
        self.inert: list[str] = []
        self.meta_tags: list[tuple[str, str]] = []
        self.link_tags: list[tuple[tuple[str, ...], str]] = []
        self.script_srcs: list[str] = []
        self.pack_tag_chars = 0
        self.pack_tags_truncated = False

    def _pack_budget_ok(self, cost: int) -> bool:
        # Pack views stop at the entry or character budget; the built-in views
        # are unchanged and keep their own caps.
        if self.pack_tags_truncated:
            return False
        if len(self.meta_tags) + len(self.link_tags) + len(self.script_srcs) >= MAX_PACK_TAGS:
            self.pack_tags_truncated = True
            return False
        if self.pack_tag_chars + cost > MAX_PACK_TAG_CHARS:
            self.pack_tags_truncated = True
            return False
        self.pack_tag_chars += cost
        return True

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name.casefold(): value or "" for name, value in attrs}
        if tag == "meta":
            if attributes.get("name", "").strip().casefold() == "generator" and attributes.get(
                "content"
            ):
                self.generators.append(attributes["content"])
        elif tag == "link":
            if attributes.get("href"):
                rels = attributes.get("rel", "").casefold().split()
                self.refs.append(
                    (tag, attributes["href"], bool(_FETCHABLE_LINK_RELS.intersection(rels)))
                )
        elif tag in ("script", "img", "iframe") and attributes.get("src"):
            self.refs.append((tag, attributes["src"], True))

        if tag in _INERT_TAGS:
            self.inert.append(tag)
        if self.inert:
            return

        first: dict[str, str] = {}
        for name, value in attrs:
            first.setdefault(name.casefold(), value or "")
        integrity = first.get("integrity", "").strip(HTML_WHITESPACE)
        if tag == "script" and "src" in first:
            script_type = first.get("type", "").strip(HTML_WHITESPACE).casefold()
            essence = script_type.partition(";")[0].strip(HTML_WHITESPACE)
            if script_type in ("", "module") or essence in _SCRIPT_TYPES:
                self.resources.append(ResourceRef("script", first["src"], integrity))
        elif tag == "link" and "href" in first:
            tokens = set(_ASCII_WHITESPACE.split(first.get("rel", "").casefold()))
            if "stylesheet" in tokens and not tokens.intersection(_IGNORED_LINK_RELS):
                self.resources.append(ResourceRef("link", first["href"], integrity))
        elif tag == "form" and "action" in first:
            self.form_actions.append(first["action"])
        elif tag == "base" and self.base_href is None and "href" in first:
            self.base_href = first["href"]
        elif (
            tag == "meta" and first.get("name", "").strip(HTML_WHITESPACE).casefold() == "generator"
        ):
            if "content" in first:
                self.cms_generators.append(first["content"])

        if tag == "meta" and "name" in first and "content" in first:
            name = first["name"].strip(HTML_WHITESPACE).casefold()
            content = first["content"]
            if self._pack_budget_ok(len(name) + len(content)):
                self.meta_tags.append((name, content))
        elif tag == "link" and "href" in first:
            rel_tokens = tuple(_ASCII_WHITESPACE.split(first.get("rel", "").casefold()))
            href = first["href"]
            if self._pack_budget_ok(len(href) + sum(len(token) for token in rel_tokens)):
                self.link_tags.append((rel_tokens, href))
        elif tag == "script" and "src" in first:
            src = first["src"]
            if self._pack_budget_ok(len(src)):
                self.script_srcs.append(src)

    def handle_endtag(self, tag: str) -> None:
        if self.inert and tag == self.inert[-1]:
            self.inert.pop()


def parse_homepage(response: HttpResult) -> PageEvidence | None:
    parser = _PageParser()
    try:
        parser.feed(response.body_text[:MAX_BODY_BYTES])
        parser.close()
    except Exception:
        return None
    return PageEvidence(
        tuple(parser.refs),
        tuple(parser.generators),
        tuple(parser.resources),
        tuple(parser.form_actions),
        parser.base_href,
        tuple(parser.cms_generators),
        response.body_truncated or len(response.body_text) > MAX_BODY_BYTES,
        tuple(parser.meta_tags),
        tuple(parser.link_tags),
        tuple(parser.script_srcs),
        parser.pack_tags_truncated,
    )


def _page_evidence(items: list[str], truncated: bool, overflow: int = 0) -> str:
    suffix = ""
    if overflow:
        noun = "resource" if overflow == 1 else "resources"
        suffix = f"\n... and {overflow} more third-party {noun} without integrity attributes"
    if truncated:
        suffix += "\nNote: Homepage body was truncated. Additional instances may appear later."
    return sanitize_evidence("\n".join(items), MAX_EVIDENCE_CHARS - len(suffix)) + suffix


def _legacy_findings(
    parsed: PageEvidence, https_page: bool, catalog: Mapping[str, CheckMeta]
) -> list[Finding]:
    findings = []
    if https_page:
        mixed = [
            f"{tag}: {url}"
            for tag, url, fetchable in parsed.refs
            if fetchable and url.strip().casefold().startswith("http://")
        ]
        if mixed:
            findings.append(
                make_finding(
                    catalog["mixed-content-static"],
                    "likely",
                    _page_evidence(mixed, parsed.truncated),
                )
            )

    exposed = [
        f"generator meta: {content}"
        for content in parsed.generators
        if _CMS_RE.search(content) and _VERSION_RE.search(content)
    ]
    exposed += [f"{tag}: {url}" for tag, url, _ in parsed.refs if is_versioned_wp_asset(url)]
    if exposed:
        findings.append(
            make_finding(
                catalog["cms-version-exposure"], "likely", _page_evidence(exposed, parsed.truncated)
            )
        )
    return findings


def is_versioned_wp_asset(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    path = parts.path.casefold()
    return bool(
        _WP_ASSET_RE.search(path)
        and not {"wp-content", ".."}.intersection(path.split("/"))
        and not _WP_LIBRARY_RE.search(path)
        and any(
            name.casefold() == "ver" and _WP_VERSION_RE.fullmatch(value)
            for name, value in parse_qsl(parts.query)
        )
    )


def _http_parts(url: str) -> SplitResult | None:
    if not _HTTP_URL.match(url) or _BAD_URL.search(url):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname
        if not host or parts.username is not None or parts.netloc.endswith(":"):
            return None
        _ = parts.port
        if "[" in parts.netloc:
            literal, _, suffix = parts.netloc.partition("]")
            if literal.lower() != f"[{host}" or (suffix and not suffix.startswith(":")):
                return None
            if "%" in host:
                return None
            ip_address(host)
        elif normalize_dns_name(host) is None:
            return None
    except ValueError:
        return None
    return parts


def _address_evidence(tag: str, parts: SplitResult) -> str:
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    return f"{tag}: {parts.scheme}://{host}{parts.path}"


def _base_scheme(final_url: str, href: str | None) -> str:
    base = (href or "").strip(HTML_WHITESPACE)
    if not base or _BAD_URL.search(base):
        return "https"
    try:
        base_parts = urlsplit(base)
        if base_parts.scheme and not _HTTP_URL.match(base):
            return "https"
        if base.startswith("//") and not base_parts.netloc:
            return "https"
        resolved = _http_parts(urljoin(final_url, base))
    except ValueError:
        return "https"
    return resolved.scheme if resolved is not None else "https"


def _sri_evidence(parsed: PageEvidence, final_url: str) -> tuple[list[str], bool]:
    page = _http_parts(final_url)
    site = registrable_domain(page.hostname or "") if page is not None else None
    scheme = _base_scheme(final_url, parsed.base_href)
    unique: dict[str, None] = {}
    unclassifiable = False
    for ref in parsed.resources:
        if ref.integrity:
            continue
        url = ref.url.strip(HTML_WHITESPACE)
        if url.startswith("//"):
            if parsed.truncated:
                unclassifiable = True
                continue
            url = f"{scheme}:{url}"
        if not _HTTP_URL.match(url):
            continue
        parts = _http_parts(url)
        other = registrable_domain(parts.hostname or "") if parts is not None else None
        if site is None or other is None or parts is None:
            unclassifiable = True
        elif site != other:
            unique[_address_evidence(ref.tag, parts)] = None
    return list(unique), unclassifiable


def _form_evidence(parsed: PageEvidence) -> tuple[list[str], bool]:
    evidence: list[str] = []
    unclassifiable = False
    for action in parsed.form_actions:
        url = action.strip(HTML_WHITESPACE)
        if url[:7].lower() != "http://":
            continue
        parts = _http_parts(url)
        if parts is None:
            unclassifiable = True
        else:
            evidence.append(_address_evidence("form", parts))
            if len(evidence) == MAX_PAGE_EVIDENCE_ITEMS:
                break
    return evidence, unclassifiable


def observe_page(snapshot: PassiveSnapshot) -> PageObservation:
    """Parse the homepage once and classify the body for every page-derived check."""
    response = snapshot.homepage_response
    if response is None:
        return PageObservation(None, None, None)
    parsed = parse_homepage(response) if response.body_text else None
    body_issue = None
    if not response.body_text:
        body_issue = CheckAssessment(1, "skipped", "empty_body")
    elif parsed is None:
        body_issue = CheckAssessment(1, "error", "parse_error")
    elif parsed.truncated:
        body_issue = CheckAssessment(1, "skipped", "truncated_body")
    return PageObservation(response, parsed, body_issue)


def evaluate_page(
    snapshot: PassiveSnapshot,
    catalog: Mapping[str, CheckMeta],
    table: CmsTable,
    observation: PageObservation | None = None,
) -> tuple[list[Finding], dict[str, CheckAssessment]]:
    if observation is None:
        observation = observe_page(snapshot)
    response = observation.response
    if response is None:
        issue = CheckAssessment(1, "error", homepage_issue(snapshot))
        return [], dict.fromkeys(PAGE_CHECK_IDS, issue)

    final_url = response.final_url or ""
    https_page = urlsplit(final_url).scheme == "https"
    parsed = observation.parsed
    body_issue = observation.body_issue

    assessed = CheckAssessment(1, "assessed")
    non_https = CheckAssessment(1, "skipped", "non_https")
    coverage = demote_absence_claims(
        {
            "mixed-content-static": (body_issue or assessed) if https_page else non_https,
            "cms-version-exposure": body_issue or assessed,
        },
        snapshot,
        response,
    )
    if parsed is None and response.body_text and response.body_truncated:
        for check_id in _LEGACY_IDS:
            if coverage[check_id].reason == "parse_error":
                coverage[check_id] = CheckAssessment(1, "skipped", "truncated_body")

    findings = _legacy_findings(parsed, https_page, catalog) if parsed is not None else []
    if not final_url or homepage_absence_blocked(snapshot, response):
        coverage.update(
            dict.fromkeys(_NEW_IDS, CheckAssessment(1, "skipped", "missing_observation"))
        )
        return findings, coverage

    for check_id in _NEW_IDS:
        coverage[check_id] = (
            non_https if check_id != "outdated-cms" and not https_page else (body_issue or assessed)
        )
    if parsed is None:
        return findings, coverage

    if https_page:
        for check_id, (evidence, unclassifiable) in (
            ("missing-sri", _sri_evidence(parsed, final_url)),
            ("insecure-form-action", _form_evidence(parsed)),
        ):
            if evidence:
                items = evidence[:MAX_PAGE_EVIDENCE_ITEMS]
                detail = _page_evidence(items, parsed.truncated, len(evidence) - len(items))
                findings.append(make_finding(catalog[check_id], "confirmed", detail))
                coverage[check_id] = assessed
            elif unclassifiable and body_issue is None:
                coverage[check_id] = CheckAssessment(1, "skipped", "unclassifiable_resource")

    if body_issue is None:
        row, reason = match_cms(parsed.cms_generators, table, snapshot.scanned_at_utc.date())
        if reason is not None:
            coverage["outdated-cms"] = CheckAssessment(1, "skipped", reason)
        if row is not None and row.status != "reference":
            version = ".".join(map(str, row.version))
            status = "end of life" if row.status == "eol" else "outdated"
            evidence_text = (
                f"Homepage declares {row.product} {version}. Table dated {table.table_date} "
                f"lists it as {status}. Source: {row.source}."
            )
            findings.append(make_finding(catalog["outdated-cms"], "likely", evidence_text))
    return findings, coverage


def check_page(snapshot: PassiveSnapshot, catalog: Mapping[str, CheckMeta]) -> list[Finding]:
    return evaluate_page(snapshot, catalog, load_cms_table())[0]


def page_coverage(snapshot: PassiveSnapshot) -> dict[str, CheckAssessment]:
    from fairwarn.checks.registry import load_catalog

    return evaluate_page(snapshot, load_catalog(), load_cms_table())[1]
