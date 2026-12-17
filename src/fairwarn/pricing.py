from collections.abc import Sequence
from decimal import Decimal, InvalidOperation
from pathlib import Path

import yaml

from fairwarn.config import MAX_BATCH_PRICE_BYTES
from fairwarn.errors import PriceCardError
from fairwarn.models import FileIdentity, Finding, PriceCard, PricePackage, QuoteItem, QuoteSummary
from fairwarn.output import read_bounded_regular_file


def _parse_price_card(data: object, path: Path) -> PriceCard:
    if not isinstance(data, dict) or not isinstance(data.get("packages"), dict):
        raise ValueError("Expected a currency and packages mapping")
    currency = data.get("currency")
    if not isinstance(currency, str) or not currency.strip():
        raise ValueError("Currency must be a non-empty string")
    packages = {}
    for key, value in data["packages"].items():
        if not isinstance(key, str) or not key.strip() or not isinstance(value, dict):
            raise ValueError("Invalid package")
        name, summary, raw_price = value.get("name"), value.get("summary"), value.get("price")
        if (
            not isinstance(name, str)
            or not isinstance(summary, str)
            or not (name.strip() and summary.strip())
        ):
            raise ValueError(f"Invalid name or summary for {key}")
        if isinstance(raw_price, bool) or not isinstance(raw_price, (str, int, float)):
            raise ValueError(f"Invalid price for {key}")
        price = Decimal(str(raw_price))
        if not price.is_finite() or price < 0:
            raise ValueError(f"Invalid price for {key}")
        packages[key] = PricePackage(key, name, summary, price)
    return PriceCard(currency, packages)


def load_price_card(path: Path) -> PriceCard:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return _parse_price_card(data, path)
    except (OSError, UnicodeError, yaml.YAMLError, ValueError, InvalidOperation) as exc:
        raise PriceCardError(f"Invalid price card {path}: {exc}") from exc


def load_tracked_price_card(path: Path) -> tuple[PriceCard, Path, FileIdentity]:
    """Load a price card for batch output and pin the file that was actually read."""
    try:
        raw, protected = read_bounded_regular_file(path, MAX_BATCH_PRICE_BYTES, "price card")
        data = yaml.safe_load(raw.decode("utf-8"))
        return _parse_price_card(data, path), protected.path, protected.identity
    except (OSError, UnicodeError, yaml.YAMLError, ValueError, InvalidOperation) as exc:
        raise PriceCardError(f"Invalid price card {path}: {exc}") from exc


def build_quote(findings: Sequence[Finding], card: PriceCard) -> QuoteSummary:
    groups: dict[str, list[str]] = {}
    for finding in findings:
        groups.setdefault(finding.fix_package, []).append(finding.id)
    items = []
    for key, ids in sorted(groups.items()):
        package = card.packages.get(key)
        items.append(
            QuoteItem(
                key,
                package.name if package else key,
                package.summary if package else "",
                package.price if package else None,
                tuple(sorted(set(ids))),
            )
        )
    return QuoteSummary(
        card.currency,
        tuple(items),
        sum((item.price for item in items if item.price is not None), Decimal(0)),
        any(item.price is None for item in items),
    )
