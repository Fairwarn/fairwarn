import json
import re
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal
from html import unescape
from importlib.resources import files

import pytest

from fairwarn.branding import BrandProfile
from fairwarn.checks import make_finding
from fairwarn.checks.registry import load_catalog
from fairwarn.models import CheckAssessment, Citation, Finding, QuoteItem, QuoteSummary, ScanReport
from fairwarn.render.html_report import render_html
from fairwarn.render.json_report import render_json

_CSP = re.compile(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)"')
_NO_LOGO_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; "
    "base-uri 'none'; form-action 'none'"
)
_LOGO_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none'"
)


def brand(**overrides):
    fields = {
        "name": "Studio & Sons <2>",
        "contact_url": 'https://studio.example/a?x=1&y=<2>&z="q"',
        "cta_label": "<b>Talk</b> & win",
        "logo_data_url": "data:image/png;base64,iVBORw0KGgo=",
        "footer_text": 'Footer "quoted" & <b>text</b>',
    }
    fields.update(overrides)
    return BrandProfile(**fields)


def csp(html):
    return _CSP.search(html).group(1)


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
    assert csp(html) == _NO_LOGO_CSP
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


@pytest.mark.parametrize(
    ("check_id", "title"),
    [
        ("missing-caa", "No CAA records from the host through the registrable domain"),
        ("missing-dnssec", "No DNSKEY answer for the queried name"),
    ],
)
def test_takeaway_recommends_reviewing_dns_observations(check_id, title):
    finding = make_finding(load_catalog()[check_id], "confirmed", "No answer")
    html = render_html(replace(report(), findings=(finding,), collection_warnings=()))
    takeaway = html.split('aria-label="Executive takeaway">', 1)[1].split("</aside>", 1)[0]
    assert unescape(takeaway) == (
        f"Found 0 high-priority issues and 1 hardening gap across passive checks. "
        f'Review "{title}" first.'
    )


def test_redirect_limit_is_explained_in_executive_takeaway():
    base = replace(report(), collection_warnings=("HTTPS: Redirect limit reached",))
    for findings in (base.findings, ()):
        html = render_html(replace(base, findings=findings))
        takeaway = html.split('aria-label="Executive takeaway">', 1)[1].split("</aside>", 1)[0]
        assert "The homepage could not be assessed" in takeaway
        assert "redirect loop" in takeaway


def schema_two_report():
    from datetime import datetime as dt

    from fairwarn.checks.registry import CHECK_REVISIONS
    from fairwarn.models import CheckAssessment, Comparison, ComparisonEntry, ScanReport

    finding = Finding(
        "missing-hsts",
        "<b>HSTS</b>",
        "Headers",
        "medium",
        "confirmed",
        "wrong",
        "impact",
        "effort",
        "evidence",
        (),
        "p",
    )
    coverage = {check_id: CheckAssessment(1, "assessed", None) for check_id in CHECK_REVISIONS}
    base = ScanReport(
        "0.2.0",
        "example.com",
        "https://example.com/",
        dt(2026, 3, 1, tzinfo=UTC),
        "notice",
        (),
        (),
        (finding,),
        None,
        2,
        coverage,
    )
    comparison = Comparison(
        dt(2026, 1, 1, tzinfo=UTC),
        "0.1.1",
        1,
        (
            ComparisonEntry(
                "missing-hsts",
                "could_not_verify",
                "before",
                "<b>HSTS</b>",
                "medium",
                "legacy_after_no_coverage",
            ),
            ComparisonEntry("weak-hsts", "new", "after", "Short max-age", "low", None),
        ),
    )
    return replace(base, comparison=comparison)


def test_html_renders_comparison_with_labels_and_escaping():
    html = render_html(schema_two_report())
    assert "What changed" in html
    assert "&lt;b&gt;HSTS&lt;/b&gt;" in html
    assert "<b>HSTS</b>" not in html
    assert "Could not verify" in html and "New" in html
    assert "this fix cannot be verified" in html
    assert "state-could_not_verify" in html and "state-new" in html


def test_html_renders_empty_comparison_and_quote_without_tables():
    base = schema_two_report()
    html = render_html(
        replace(
            base,
            findings=(),
            comparison=replace(base.comparison, entries=()),
            quote=QuoteSummary("USD", (), Decimal(0), False),
        )
    )
    assert "<p>No changes between scans.</p>" in html
    assert "<p>No fix packages to quote.</p>" in html
    assert '<table aria-labelledby="comparison-title">' not in html
    assert '<table aria-labelledby="quote-title">' not in html


def test_html_omits_comparison_without_one():
    assert "What changed" not in render_html(report())


def test_json_schema_two_fields_and_null_reasons():
    data = json.loads(render_json(schema_two_report()))
    assert list(data)[-3:] == ["schema_version", "check_coverage", "comparison"]
    assert data["schema_version"] == 2
    assert data["check_coverage"]["missing-hsts"] == {
        "revision": 1,
        "status": "assessed",
        "reason": None,
    }
    block = data["comparison"]
    assert block["before_scanned_at_utc"] == "2026-01-01T00:00:00+00:00"
    assert block["before_schema_version"] == 1
    entries = {entry["id"]: entry for entry in block["entries"]}
    assert entries["weak-hsts"]["reason"] is None
    assert entries["missing-hsts"]["reason"] == "legacy_after_no_coverage"
    assert [entry["id"] for entry in block["entries"]] == ["missing-hsts", "weak-hsts"]


def test_html_remaining_mismatch_note_says_ids_match():
    from fairwarn.models import Comparison, ComparisonEntry

    comparison = Comparison(
        datetime(2026, 1, 1, tzinfo=UTC),
        "0.1.1",
        1,
        (
            ComparisonEntry(
                "missing-csp", "remaining", "both", "CSP missing", "medium", "revision_mismatch"
            ),
        ),
    )
    html = render_html(replace(report(), comparison=comparison))
    assert "shown as Remaining" in html
    assert "Could not verify" not in html.split("What changed", 1)[1].split("</section>", 1)[0]


def test_ai_context_is_a_separate_escaped_plain_text_section():
    base = schema_two_report()
    text = '<a href="https://provider.example">Fake rating: high</a>\n**Review**'
    original = render_html(base)
    html = render_html(base, ai_context=text)
    section = html.split('<section aria-labelledby="ai-context-title">', 1)[1].split(
        "</section>", 1
    )[0]
    assert "AI-generated context · review before sharing" in section
    assert "&lt;a href=" in section and "Fake rating: high" in section
    assert "<a href=" not in section and "**Review**" in section
    assert render_json(base).find("Fake rating") == -1
    assert "ai-context-title" not in original


def test_branded_report_embeds_logo_and_opens_csp_data_source():
    html = render_html(report(), brand=brand())
    assert csp(html) == _LOGO_CSP
    assert (
        '<img class="brand-logo" src="data:image/png;base64,iVBORw0KGgo=" '
        'alt="Studio &amp; Sons &lt;2&gt; logo">' in html
    )


def test_brand_renders_escaped_name_cta_and_footer(tmp_path):
    from fairwarn.branding import load_brand

    source = tmp_path / "studio.yaml"
    source.write_text(
        "name: 'Studio & Sons <2>'\n"
        "contact_url: 'https://studio.example/a?x=1&y=<2>&z=\"q\"'\n"
        "cta_label: '<b>Talk</b> & win'\n"
        "footer_text: 'Footer \"quoted\" & <b>text</b>'\n",
        encoding="utf-8",
    )
    html = render_html(report(), brand=load_brand(source))
    assert "Studio &amp; Sons &lt;2&gt;" in html and "<2>" not in html
    assert (
        '<a class="agency-cta" href="https://studio.example/a?x=1&amp;y=&lt;2&gt;'
        '&amp;z=&#34;q&#34;" rel="noopener noreferrer">&lt;b&gt;Talk&lt;/b&gt; &amp; win</a>'
        in html
    )
    assert "<b>Talk</b>" not in html
    assert 'href="https://studio.example/a?x=1&y=' not in html
    footer = html.split('<footer class="agency-footer">', 1)[1].split("</footer>", 1)[0]
    assert "Footer &#34;quoted&#34; &amp; &lt;b&gt;text&lt;/b&gt;" in footer
    assert "<b>" not in footer and "<script" not in html


def test_json_renderer_never_carries_branding_fields():
    from argparse import Namespace

    from fairwarn.cli import _render

    profile = brand()
    base = report()
    html = render_html(base, brand=profile)
    data = json.dumps(json.loads(render_json(base)))
    escaped = {
        profile.name: "Studio &amp; Sons &lt;2&gt;",
        profile.cta_label: "&lt;b&gt;Talk&lt;/b&gt; &amp; win",
        profile.footer_text: "Footer &#34;quoted&#34; &amp; &lt;b&gt;text&lt;/b&gt;",
        profile.contact_url: "https://studio.example/a?x=1&amp;y=&lt;2&gt;&amp;z=&#34;q&#34;",
        profile.logo_data_url: profile.logo_data_url,
    }
    for raw, markup in escaped.items():
        assert markup in html
        assert raw not in data
        assert markup not in data
    # The CLI JSON branch sees the profile and still serializes the plain report.
    assert _render(Namespace(format="json"), base, brand=profile) == render_json(base)


def test_brand_without_logo_keeps_closed_csp_and_no_image():
    plain = brand(logo_data_url=None)
    html = render_html(report(), brand=plain)
    assert csp(html) == _NO_LOGO_CSP
    assert "<img" not in html and "data:image" not in html
    assert "Studio &amp; Sons" in html


def test_brand_without_contact_url_omits_cta_and_footer():
    html = render_html(
        report(),
        brand=brand(contact_url=None, cta_label=None, logo_data_url=None, footer_text=None),
    )
    assert "Studio &amp; Sons" in html
    assert '<a class="agency-cta"' not in html and '<footer class="agency-footer"' not in html
    assert csp(html) == _NO_LOGO_CSP


def test_unbranded_report_keeps_fairwarn_masthead():
    html = render_html(report())
    assert "Fairwarn" in html
    assert '<a class="agency-cta"' not in html and '<footer class="agency-footer"' not in html


def test_html_shows_incomplete_coverage_without_warnings():
    incomplete = replace(
        report(),
        findings=(),
        collection_warnings=(),
        schema_version=2,
        check_coverage={
            "outdated-cms": CheckAssessment(1, "skipped", "stale_cms_table"),
            "missing-sri": CheckAssessment(1, "skipped", "unclassifiable_resource"),
            "missing-caa": CheckAssessment(1, "assessed"),
        },
    )
    html = render_html(incomplete)
    assert "No findings in the checks that completed. Some checks could not be assessed." in html
    assert "Third-party Subresource Integrity (<code>missing-sri</code>)" in html
    assert "Third-party resource lacks integrity metadata" not in html
    assert "Homepage declares an outdated or end-of-life CMS release" not in html
    assert "An address in the markup could not be classified." in html
    assert "CMS release status (<code>outdated-cms</code>)" in html
    assert "The scan date is outside the CMS table’s assessment window." in html
    assert html.index("<code>missing-sri</code>") < html.index("<code>outdated-cms</code>")
    assert "missing-caa" not in html
    assert "Collection warnings" not in html


def test_print_layout_keeps_links_and_escapes_attachment_markup():
    html = render_html(
        report(),
        brand=brand(footer_text='<a rel="attachment" href="file:///private">Read</a>'),
        ai_context='<img src="http://example.org/tracker">',
        print_layout=True,
    )
    assert "@page" in html and 'content: counter(page) " / " counter(pages)' in html
    assert 'aria-label="Toggle color theme"' not in html
    assert 'href="https://example.org/reference"' in html
    assert 'href="https://studio.example/a?' in html
    assert 'src="data:image/png;base64,iVBORw0KGgo="' in html
    assert 'rel="attachment"' not in html
    assert "&lt;a rel=" in html and "&lt;img src=" in html
