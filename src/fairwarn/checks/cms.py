import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from functools import cache
from importlib.resources import files
from typing import Literal, cast
from urllib.parse import urlsplit

from fairwarn.config import CMS_TABLE_MAX_AGE_DAYS, MAX_CMS_TABLE_BYTES
from fairwarn.errors import CheckEvaluationError
from fairwarn.models import CoverageReason

CmsStatus = Literal["outdated", "eol", "reference"]
HTML_WHITESPACE = " \t\n\r\f"
_PRODUCTS = {"WordPress", "Drupal", "Joomla"}
_VERSION = r"(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){0,2}"


@dataclass(frozen=True)
class CmsRow:
    product: str
    version: tuple[int, ...]
    status: CmsStatus
    source: str


@dataclass(frozen=True)
class CmsTable:
    table_date: date
    rows: tuple[CmsRow, ...]


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate CMS table field")
    return fields


def _valid_source(source: object) -> bool:
    if not isinstance(source, str) or re.search(r"[\x00-\x20\x7f\\]", source):
        return False
    parts = urlsplit(source)
    return (
        parts.scheme == "https"
        and bool(parts.hostname)
        and parts.username is None
        and not parts.netloc.endswith(":")
        and (parts.port is None or parts.port > 0)
    )


def parse_cms_table(raw: bytes) -> CmsTable:
    if len(raw) > MAX_CMS_TABLE_BYTES:
        raise CheckEvaluationError("CMS version table exceeds the size limit")
    try:
        data = json.loads(raw, object_pairs_hook=_unique_keys)
        if not isinstance(data, dict) or data.keys() != {"table_date", "rows"}:
            raise ValueError("Invalid CMS table fields")
        stamp = data["table_date"]
        if not isinstance(stamp, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", stamp):
            raise ValueError("Invalid CMS table date")
        table_date = date.fromisoformat(stamp)
        rows = data["rows"]
        if not isinstance(rows, list) or not rows:
            raise ValueError("CMS table requires rows")
        parsed = []
        seen: set[tuple[str, tuple[int, ...]]] = set()
        for row in rows:
            if not isinstance(row, dict) or row.keys() != {
                "product",
                "version",
                "status",
                "source",
            }:
                raise ValueError("Invalid CMS row fields")
            product, version, status, source = (
                row["product"],
                row["version"],
                row["status"],
                row["source"],
            )
            if (
                not isinstance(product, str)
                or product not in _PRODUCTS
                or not isinstance(version, list)
                or not 1 <= len(version) <= 3
                or any(type(part) is not int or not 0 <= part <= 9999 for part in version)
                or status not in ("outdated", "eol", "reference")
                or not _valid_source(source)
            ):
                raise ValueError("Invalid CMS row")
            key = (product, tuple(version))
            if key in seen:
                raise ValueError("Duplicate CMS version")
            seen.add(key)
            parsed.append(CmsRow(*key, cast(CmsStatus, status), cast(str, source)))
    except (ValueError, RecursionError) as exc:
        raise CheckEvaluationError("Invalid bundled CMS version table") from exc
    return CmsTable(table_date, tuple(parsed))


@cache
def load_cms_table() -> CmsTable:
    try:
        with files("fairwarn.checks").joinpath("cms_versions.json").open("rb") as handle:
            raw = handle.read(MAX_CMS_TABLE_BYTES + 1)
    except OSError as exc:
        raise CheckEvaluationError("Could not read the bundled CMS version table") from exc
    return parse_cms_table(raw)


def match_cms(
    generators: Sequence[str], table: CmsTable, scan_date: date
) -> tuple[CmsRow | None, CoverageReason | None]:
    products = {row.product.casefold(): row.product for row in table.rows}
    if "joomla" in products:
        products["joomla!"] = products["joomla"]
    declarations = set()
    for content in generators:
        declaration = re.fullmatch(
            r"(\S+)(\s+)(\d.*)",
            content.strip(HTML_WHITESPACE),
            re.DOTALL,
        )
        if declaration is None:
            continue
        name, separator, version = declaration.groups()
        product = products.get(name.casefold())
        if product is None:
            continue
        if product == "Drupal":
            version = re.sub(r" \(https?://(?:www\.)?drupal\.org\)\Z", "", version)
        elif product == "Joomla":
            version = version.removesuffix(" - Open Source Content Management")
        if separator.strip(" \t") or not re.fullmatch(_VERSION, version):
            return None, "cms_version_unassessed"
        declarations.add((product, tuple(int(part) for part in version.split("."))))

    if len(declarations) != 1:
        return None, "cms_version_unassessed"
    declared_version = declarations.pop()
    for row in table.rows:
        if (row.product, row.version) == declared_version:
            age = (scan_date - table.table_date).days
            if age < 0 or (age > CMS_TABLE_MAX_AGE_DAYS and row.status != "eol"):
                return None, "stale_cms_table"
            return row, None
    return None, "cms_version_unassessed"
