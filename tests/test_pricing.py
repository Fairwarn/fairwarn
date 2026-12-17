from decimal import Decimal

import pytest

from fairwarn.checks import make_finding
from fairwarn.checks.registry import load_catalog
from fairwarn.errors import PriceCardError
from fairwarn.models import Finding
from fairwarn.pricing import build_quote, load_price_card


def finding(id, package):
    return Finding(
        id, id, "test", "high", "confirmed", "wrong", "impact", "effort", "evidence", (), package
    )


def test_quote_deduplicates_and_preserves_decimals(tmp_path):
    path = tmp_path / "prices.yaml"
    path.write_text('currency: USD\npackages:\n  a: {name: A, summary: Fix, price: "0.10"}\n')
    quote = build_quote(
        [finding("2", "a"), finding("1", "a"), finding("3", "b")], load_price_card(path)
    )
    assert quote.subtotal == Decimal("0.10")
    assert [item.package_id for item in quote.items] == ["a", "b"]
    assert quote.items[0].finding_ids == ("1", "2")
    assert quote.items[1].price is None and quote.has_unpriced


def test_caa_and_dnskey_observations_share_one_dns_quote(tmp_path):
    path = tmp_path / "prices.yaml"
    path.write_text(
        "currency: USD\npackages:\n"
        "  dns-hardening: {name: DNS, summary: Review DNS, price: 150}\n"
        "  tls-hardening: {name: TLS, summary: Review TLS, price: 200}\n",
        encoding="utf-8",
    )
    catalog = load_catalog()
    findings = [
        make_finding(catalog[check_id], "confirmed", "No answer")
        for check_id in ("missing-caa", "missing-dnssec")
    ]

    quote = build_quote(findings, load_price_card(path))
    assert quote.subtotal == Decimal("150")
    assert [item.package_id for item in quote.items] == ["dns-hardening"]
    assert quote.items[0].finding_ids == ("missing-caa", "missing-dnssec")
    assert not quote.has_unpriced


@pytest.mark.parametrize(
    "content",
    [
        "[",
        "currency: USD\npackages: {a: {name: A, summary: B, price: -1}}",
        "currency: ''\npackages: {}",
        "currency: USD\npackages: {a: {name: A, summary: B, price: .nan}}",
    ],
)
def test_invalid_cards(tmp_path, content):
    path = tmp_path / "prices.yaml"
    path.write_text(content)
    with pytest.raises(PriceCardError):
        load_price_card(path)


def test_missing_card(tmp_path):
    with pytest.raises(PriceCardError):
        load_price_card(tmp_path / "missing")
