import re
from collections.abc import Mapping
from html.parser import HTMLParser
from urllib.parse import urlsplit

from fairwarn.checks import make_finding
from fairwarn.models import PassiveSnapshot

_CMS_RE = re.compile(r"wordpress|drupal|joomla", re.IGNORECASE)
_VERSION_RE = re.compile(r"\d+\.\d+")
_WP_ASSET_RE = re.compile(r"/wp-(?:content|includes)/", re.IGNORECASE)
_QUERY_VERSION_RE = re.compile(r"[?&]ver=\d+\.\d+", re.IGNORECASE)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.refs: list[tuple[str, str]] = []
        self.generators: list[str] = []

    def handle_starttag(self, tag, attrs):
        attributes = {name.casefold(): value or "" for name, value in attrs}
        if tag == "meta":
            if attributes.get("name", "").strip().casefold() == "generator" and attributes.get(
                "content"
            ):
                self.generators.append(attributes["content"])
        elif tag == "link":
            if attributes.get("href"):
                self.refs.append((tag, attributes["href"]))
        elif tag in ("script", "img", "iframe") and attributes.get("src"):
            self.refs.append((tag, attributes["src"]))


def check_page(snapshot: PassiveSnapshot, catalog: Mapping) -> list:
    response = snapshot.https
    if response.error is not None or response.status_code is None or not response.body_text:
        return []
    parser = _PageParser()
    parser.feed(response.body_text)
    parser.close()

    findings = []
    if urlsplit(response.final_url or "").scheme == "https":
        mixed = [
            f"{tag}: {url}"
            for tag, url in parser.refs
            if url.strip().casefold().startswith("http://")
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
    exposed += [f"{tag}: {url}" for tag, url in parser.refs if is_versioned_wp_asset(url)]
    if exposed:
        findings.append(make_finding(catalog["cms-version-exposure"], "likely", "\n".join(exposed)))
    return findings


def is_versioned_wp_asset(url: str) -> bool:
    lowered = url.casefold()
    return bool(_WP_ASSET_RE.search(lowered) and _QUERY_VERSION_RE.search(lowered))
