import re
from collections.abc import Mapping
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlsplit

from fairwarn.checks import demote_absence_claims, homepage_issue, make_finding
from fairwarn.models import CheckAssessment, CheckMeta, Finding, HttpResult, PassiveSnapshot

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
PAGE_CHECK_IDS = ("mixed-content-static", "cms-version-exposure")
_WP_ASSET_RE = re.compile(
    r"(?:^|/)wp-includes/(?:css/.+\.css|js/(?:dist/.+|wp-[^/]+|"
    r"admin-bar|comment-reply|heartbeat|quicktags|shortcode|utils)(?:\.min)?\.js)$"
)
_WP_LIBRARY_RE = re.compile(
    r"(?:^|/)(?:jquery|underscore|backbone|lodash|moment|react|wp-polyfill|vendor)(?=[/.-]|$)"
)
_WP_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.refs: list[tuple[str, str, bool]] = []
        self.generators: list[str] = []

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


def parse_homepage(response: HttpResult) -> _PageParser | None:
    """Parse the homepage body once; None marks a parse failure."""
    parser = _PageParser()
    try:
        parser.feed(response.body_text)
        parser.close()
    except Exception:
        return None
    return parser


def check_page(snapshot: PassiveSnapshot, catalog: Mapping[str, CheckMeta]) -> list[Finding]:
    response = snapshot.homepage_response
    if response is None or not response.body_text:
        return []
    parser = parse_homepage(response)
    if parser is None:
        # The coverage result records error/parse_error for the failed parse.
        return []

    findings = []
    if urlsplit(response.final_url or "").scheme == "https":
        mixed = [
            f"{tag}: {url}"
            for tag, url, fetchable in parser.refs
            if fetchable and url.strip().casefold().startswith("http://")
        ]
        if mixed:
            findings.append(
                make_finding(catalog["mixed-content-static"], "likely", "\n".join(mixed))
            )

    exposed = [
        f"generator meta: {content}"
        for content in parser.generators
        if _CMS_RE.search(content) and _VERSION_RE.search(content)
    ]
    exposed += [f"{tag}: {url}" for tag, url, _ in parser.refs if is_versioned_wp_asset(url)]
    if exposed:
        findings.append(make_finding(catalog["cms-version-exposure"], "likely", "\n".join(exposed)))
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


def page_coverage(snapshot: PassiveSnapshot) -> dict[str, CheckAssessment]:
    response = snapshot.homepage_response
    if response is None:
        reason = homepage_issue(snapshot)
        return {check_id: CheckAssessment(1, "error", reason) for check_id in PAGE_CHECK_IDS}
    https_page = urlsplit(response.final_url or "").scheme == "https"
    coverage = {
        "mixed-content-static": (
            CheckAssessment(1, "assessed")
            if https_page
            else CheckAssessment(1, "skipped", "non_https")
        ),
        "cms-version-exposure": CheckAssessment(1, "assessed"),
    }
    problem = None
    if not response.body_text:
        problem = CheckAssessment(1, "skipped", "empty_body")
    elif response.body_truncated:
        problem = CheckAssessment(1, "skipped", "truncated_body")
    elif parse_homepage(response) is None:
        problem = CheckAssessment(1, "error", "parse_error")
    if problem is not None:
        return {
            check_id: entry if entry.status == "skipped" else problem
            for check_id, entry in coverage.items()
        }
    return demote_absence_claims(coverage, snapshot, response)
