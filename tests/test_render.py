import json
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal
from importlib.resources import files

from fairwarn.models import Citation, Finding, QuoteItem, QuoteSummary, ScanReport
from fairwarn.render.html_report import render_html
from fairwarn.render.json_report import render_json


def report():
    finding = Finding(
        "a",
        "Title",
        "test",
        "high",
        "confirmed",
        "wrong",
        "impact",
        "effort",
        "<script>alert(1)</script>\u202e" + "x" * 2000,
        (Citation("safe", "https://example.org/reference"), Citation("bad", "javascript:alert(1)")),
        "a",
    )
    return ScanReport(
        "1",
        "https://target.example",
        None,
        datetime(2026, 1, 1, tzinfo=UTC),
        "passive",
        ("No login",),
        ("warning",),
        (finding,),
        None,
    )


def test_html_escapes_and_has_no_external_assets():
    html = render_html(report())
    assert files("fairwarn.render.templates").joinpath("report.html.j2").is_file()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script" not in html and "\u202e" not in html and "truncated" in html
    assert (
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
        "base-uri 'none'; form-action 'none'" in html
    )
    assert "<link" not in html and "<img" not in html and "javascript:" not in html
    assert 'href="https://target.example' not in html
    assert "What we didn't check" in html and "Fix package quote" not in html


def test_html_theme_toggle_uses_css_only():
    html = render_html(report())
    assert '<input type="checkbox" id="fw-theme"' in html
    assert '<label for="fw-theme" class="theme-toggle">' in html
    assert ":has(#fw-theme:checked)" in html
    assert "@media (prefers-color-scheme: dark)" in html
    assert "<script" not in html


def test_json_keys_and_utc():
    data = json.loads(render_json(report()))
    assert list(data) == [
        "fairwarn_version",
        "target_url",
        "final_url",
        "scanned_at_utc",
        "passive_notice",
        "not_checked",
        "collection_warnings",
        "findings",
        "quote",
    ]
    assert data["scanned_at_utc"].endswith("+00:00") and data["quote"] is None


def test_takeaway_branches_and_quote_coverage():
    base = report()
    html = render_html(base)
    assert "Found 1 high-priority issue and 0 hardening gaps" in html
    assert "Fix Title first; collection warnings below" in html
    clean = replace(base, findings=(), collection_warnings=())
    assert "No issues detected across the passive checks that ran." in render_html(clean)
    incomplete = replace(clean, collection_warnings=("timeout",))
    assert "No findings were emitted for the checks that completed." in render_html(incomplete)
    assert "See the collection warnings below" in render_html(incomplete)
    second = replace(base.findings[0], id="b", title="Second", severity="medium")
    quote = QuoteSummary(
        "USD",
        (QuoteItem("a", "Package", "Summary", Decimal("10"), ("b", "a")),),
        Decimal("10"),
        False,
    )
    html = render_html(replace(base, findings=(second, base.findings[0]), quote=quote))
    assert "Covers: Title, Second" in html
    assert "a priced quote is included below" in html


def test_redirect_limit_is_explained_in_executive_takeaway():
    base = replace(report(), collection_warnings=("HTTPS: Redirect limit reached",))
    for findings in (base.findings, ()):
        html = render_html(replace(base, findings=findings))
        takeaway = html.split('aria-label="Executive takeaway">', 1)[1].split("</aside>", 1)[0]
        assert "The homepage could not be assessed" in takeaway
        assert "redirect loop" in takeaway
