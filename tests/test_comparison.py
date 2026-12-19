"""Tests for target identity, the comparison engine, and legacy revisions."""

import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fairwarn.checks.registry import (
    ACTIVE_REVISIONS,
    CHECK_REVISIONS,
    LEGACY_V01_REVISIONS,
    evaluate_checks,
    load_catalog,
)
from fairwarn.comparison import (
    REASON_EXPLANATIONS,
    STATE_LABELS,
    compare_reports,
    comparison_note,
    landing_key,
    requested_key,
    requested_target_key,
)
from fairwarn.models import (
    CheckAssessment,
    ComparisonEntry,
    DnsRecords,
    Finding,
    HttpResult,
    PassiveSnapshot,
    ScanReport,
    TlsInfo,
)
from fairwarn.render.json_report import render_json
from fairwarn.report_input import load_report

FIXTURES = Path(__file__).parent / "fixtures"
SCANNED_AT = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

EXPECTED_V01_REVISIONS = {
    "cms-version-exposure": 1,
    "header-version-leak": 1,
    "http-no-https-redirect": 1,
    "https-unavailable": 1,
    "insecure-cookie-flags": 1,
    "invalid-spf": 1,
    "missing-csp": 1,
    "missing-dmarc": 1,
    "missing-framing-protection": 1,
    "missing-hsts": 1,
    "missing-referrer-policy": 1,
    "missing-spf": 1,
    "missing-x-content-type-options": 1,
    "mixed-content-static": 1,
    "tls-cert-expired": 1,
    "tls-cert-expiring": 1,
    "tls-cert-mismatch": 1,
    "tls-cert-untrusted": 1,
    "tls-weak-version": 1,
    "weak-dmarc": 1,
    "weak-hsts": 1,
}


def finding(check_id, severity="medium"):
    return Finding(
        check_id,
        f"Title {check_id}",
        "test",
        severity,
        "confirmed",
        "wrong",
        "impact",
        "effort",
        "evidence",
        (),
        "p",
    )


def make_report(
    findings=(),
    coverage=None,
    target="example.com",
    final="https://example.com/",
    at=SCANNED_AT,
    version="0.1.1",
):
    return ScanReport(
        version,
        target,
        final,
        at,
        "notice",
        (),
        (),
        tuple(findings),
        None,
        None if coverage is None else 2,
        coverage,
    )


def entry_by_id(comparison, check_id):
    return next(entry for entry in comparison.entries if entry.id == check_id)


def test_legacy_v01_revision_map_is_frozen_history():
    assert LEGACY_V01_REVISIONS == EXPECTED_V01_REVISIONS
    with pytest.raises(TypeError):
        LEGACY_V01_REVISIONS["missing-hsts"] = 2


def test_active_revisions_cover_the_catalog():
    assert set(CHECK_REVISIONS) == set(load_catalog())
    assert set(ACTIVE_REVISIONS) == set(CHECK_REVISIONS)
    assert all(revision >= 1 for revision in CHECK_REVISIONS.values())


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", ("example.com", 443, b"/")),
        ("https://example.com", ("example.com", 443, b"/")),
        ("http://example.com:80", ("example.com", 443, b"/")),
        ("https://example.com:443", ("example.com", 443, b"/")),
        ("EXAMPLE.com./", ("example.com", 443, b"/")),
        ("example.com/?", ("example.com", 443, b"/?")),
        ("example.com/path?a=1&b=2", ("example.com", 443, b"/path?a=1&b=2")),
        ("https://93.184.216.34/", ("93.184.216.34", 443, b"/")),
    ],
)
def test_requested_target_keys_normalize(raw, expected):
    key = requested_target_key(raw)
    assert (key.host, key.port_key, key.path_query) == expected


@pytest.mark.parametrize(
    "raw", ["", "ftp://example.com", "example.com:8080", "https://[127.0.0.1]/"]
)
def test_requested_keys_reject_malformed_targets(raw):
    with pytest.raises(Exception, match="target_url"):
        requested_target_key(raw)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.com/", ("example.com", None, b"/")),
        ("http://example.com/", ("example.com", None, b"/")),
        ("https://example.com:443/x", ("example.com", None, b"/x")),
        ("http://example.com:80/x", ("example.com", None, b"/x")),
        ("https://example.com:8443/x", ("example.com", 8443, b"/x")),
        ("http://example.com/x?a=1", ("example.com", None, b"/x?a=1")),
    ],
)
def test_landing_keys_fold_default_ports(url, expected):
    key = landing_key(url)
    assert (key.host, key.port_key, key.path_query) == expected


def test_null_landing_url_gives_no_key():
    assert landing_key(None) is None


def test_landing_key_rejects_malformed_final_urls():
    with pytest.raises(Exception, match="final_url"):
        landing_key("https://[127.0.0.1]/")
    with pytest.raises(Exception, match="final_url"):
        landing_key("not a url")


def test_default_port_http_to_https_transition_is_comparable():
    http = make_report(target="example.com", final="http://example.com/")
    https = make_report(target="example.com", final="https://example.com/")
    assert landing_key(http.final_url) == landing_key(https.final_url)


def test_landing_host_and_path_differences_fail():
    before = make_report(final="https://example.com/")
    www = make_report(target="example.com", final="https://www.example.com/")
    with pytest.raises(Exception, match="final URL"):
        compare_reports(before, www, ACTIVE_REVISIONS)
    other_path = make_report(target="example.com", final="https://example.com/other")
    with pytest.raises(Exception, match="final URL"):
        compare_reports(before, other_path, ACTIVE_REVISIONS)


def test_requested_host_differences_fail():
    before = make_report(target="example.com")
    after = make_report(target="sibling.example")
    with pytest.raises(Exception, match="requested URL"):
        compare_reports(before, after, ACTIVE_REVISIONS)


def test_null_final_urls_keep_requested_identity():
    before = make_report(target="example.com", final=None)
    after = make_report(target="https://example.com", final=None)
    comparison = compare_reports(before, after, ACTIVE_REVISIONS)
    assert comparison.entries == ()


def load_fixture(name):
    return load_report(FIXTURES / name)


def test_two_legacy_files_cannot_confirm_a_fix():
    before = load_fixture("v0.1.1-before.json")
    after = load_fixture("v0.1.1-after.json")
    assert requested_key(before) == requested_key(after)
    comparison = compare_reports(before, after, ACTIVE_REVISIONS)
    assert comparison.before_schema_version == 1
    assert comparison.before_fairwarn_version == "0.1.1"
    assert comparison.before_scanned_at_utc == datetime(2026, 1, 1, tzinfo=UTC)
    remaining = entry_by_id(comparison, "missing-csp")
    assert (remaining.state, remaining.side, remaining.reason) == ("remaining", "both", None)
    assert remaining.title == "Content-Security-Policy is missing"
    unverifiable = entry_by_id(comparison, "missing-hsts")
    assert (unverifiable.state, unverifiable.side) == ("could_not_verify", "before")
    assert unverifiable.reason == "legacy_after_no_coverage"
    assert unverifiable.title == "Strict-Transport-Security is missing"


def build_after_snapshot():
    """The after fixture's snapshot, rebuilt for evaluate_checks."""
    return PassiveSnapshot(
        "http://example.com:80",
        "https://example.com/",
        "example.com",
        "example.com",
        datetime(2026, 1, 2, tzinfo=UTC),
        DnsRecords((), (), (), (), (), (), (), ()),
        HttpResult(
            "https://example.com/",
            "https://example.com/",
            200,
            (
                ("x-frame-options", "DENY"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "no-referrer"),
                ("strict-transport-security", "max-age=31536000"),
            ),
            (),
            "<html></html>",
            False,
            (),
            None,
        ),
        None,
        None,
        (),
    )


def test_schema_two_coverage_confirms_the_fix():
    before = load_fixture("v0.1.1-before.json")
    run = evaluate_checks(build_after_snapshot())
    after = ScanReport(
        "0.2.0",
        "http://example.com:80",
        "https://example.com/",
        datetime(2026, 1, 2, tzinfo=UTC),
        "notice",
        (),
        (),
        run.findings,
        None,
        2,
        run.check_coverage,
    )
    comparison = compare_reports(before, after, ACTIVE_REVISIONS)
    assert after.check_coverage["missing-hsts"].status == "assessed"
    fixed = entry_by_id(comparison, "missing-hsts")
    assert (fixed.state, fixed.reason) == ("fixed", None)
    remaining = entry_by_id(comparison, "missing-csp")
    assert remaining.state == "remaining"


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        ("error", "redirect_limit"),
        ("error", "homepage_blocked"),
        ("error", "http_error"),
        ("skipped", "non_https"),
        ("skipped", "missing_observation"),
    ],
)
def test_limited_follow_ups_leave_the_fix_unverified(status, reason):
    before = make_report(findings=(finding("missing-hsts"),))
    after = make_report(coverage={"missing-hsts": CheckAssessment(1, status, reason)})
    entry = entry_by_id(compare_reports(before, after, ACTIVE_REVISIONS), "missing-hsts")
    assert (entry.state, entry.reason, entry.side) == ("could_not_verify", reason, "before")


def test_truncated_body_leaves_page_checks_uncertain_but_headers_intact():
    before = make_report(
        findings=(finding("missing-csp"), finding("cms-version-exposure", "low")),
    )
    after = make_report(
        coverage={
            "missing-csp": CheckAssessment(1, "assessed", None),
            "cms-version-exposure": CheckAssessment(1, "skipped", "truncated_body"),
        }
    )
    comparison = compare_reports(before, after, ACTIVE_REVISIONS)
    assert entry_by_id(comparison, "missing-csp").state == "fixed"
    truncated = entry_by_id(comparison, "cms-version-exposure")
    assert (truncated.state, truncated.reason) == ("could_not_verify", "truncated_body")


def test_retired_id_is_never_fixed():
    before = make_report(findings=(finding("retired-check"),))
    after = make_report()
    entry = entry_by_id(compare_reports(before, after, ACTIVE_REVISIONS), "retired-check")
    assert (entry.state, entry.reason) == ("could_not_verify", "inactive_check")


def test_unknown_after_only_id_is_never_new():
    before = make_report()
    after = make_report(findings=(finding("brand-new-check"),))
    entry = entry_by_id(compare_reports(before, after, ACTIVE_REVISIONS), "brand-new-check")
    assert (entry.state, entry.reason, entry.side) == (
        "could_not_verify",
        "inactive_check",
        "after",
    )


def test_revision_mismatch_blocks_fix_and_marks_remaining():
    before = make_report(
        findings=(finding("missing-hsts"),),
        coverage={"missing-hsts": CheckAssessment(2, "assessed", None)},
    )
    after = make_report(coverage={"missing-hsts": CheckAssessment(1, "assessed", None)})
    entry = entry_by_id(compare_reports(before, after, ACTIVE_REVISIONS), "missing-hsts")
    assert (entry.state, entry.reason) == ("could_not_verify", "revision_mismatch")

    both_present = replace(after, findings=(finding("missing-hsts"),))
    remaining = entry_by_id(compare_reports(before, both_present, ACTIVE_REVISIONS), "missing-hsts")
    assert (remaining.state, remaining.reason) == ("remaining", "revision_mismatch")


def test_unknown_legacy_presence_revision_yields_revision_mismatch(monkeypatch):
    shaken = dict(LEGACY_V01_REVISIONS)
    shaken["missing-hsts"] = 7
    monkeypatch.setattr("fairwarn.comparison.LEGACY_V01_REVISIONS", shaken)
    before = make_report(findings=(finding("missing-hsts"),))
    after = make_report()
    entry = entry_by_id(compare_reports(before, after, ACTIVE_REVISIONS), "missing-hsts")
    assert (entry.state, entry.reason) == ("could_not_verify", "revision_mismatch")


def test_missing_schema_two_entry_gives_missing_coverage():
    before = make_report(findings=(finding("missing-hsts"),))
    after = make_report(coverage={"weak-hsts": CheckAssessment(1, "assessed", None)})
    entry = entry_by_id(compare_reports(before, after, ACTIVE_REVISIONS), "missing-hsts")
    assert (entry.state, entry.reason) == ("could_not_verify", "missing_coverage")


def test_new_finding_needs_clean_historical_coverage():
    before = make_report()
    after = make_report(findings=(finding("weak-hsts", "low"),))
    entry = entry_by_id(compare_reports(before, after, ACTIVE_REVISIONS), "weak-hsts")
    assert (entry.state, entry.reason, entry.side) == (
        "could_not_verify",
        "legacy_before_no_coverage",
        "after",
    )

    verified_before = make_report(coverage={"weak-hsts": CheckAssessment(1, "assessed", None)})
    entry = entry_by_id(compare_reports(verified_before, after, ACTIVE_REVISIONS), "weak-hsts")
    assert (entry.state, entry.reason) == ("new", None)


def test_unrelated_dns_error_leaves_an_assessed_hsts_fix_intact():
    before = make_report(findings=(finding("missing-hsts"),))
    after = make_report(
        coverage={
            "missing-hsts": CheckAssessment(1, "assessed", None),
            "missing-spf": CheckAssessment(1, "error", "dns_error"),
        }
    )
    comparison = compare_reports(before, after, ACTIVE_REVISIONS)
    assert entry_by_id(comparison, "missing-hsts").state == "fixed"


def test_entries_are_sorted_and_titles_follow_the_available_side():
    before = make_report(findings=(finding("missing-hsts"),))
    after = make_report(findings=(finding("weak-hsts", "low"),))
    comparison = compare_reports(before, after, ACTIVE_REVISIONS)
    assert [entry.id for entry in comparison.entries] == ["missing-hsts", "weak-hsts"]
    assert entry_by_id(comparison, "missing-hsts").title == "Title missing-hsts"
    assert entry_by_id(comparison, "weak-hsts").severity == "low"


def test_state_labels_exist_for_every_state():
    for state in ("fixed", "remaining", "new", "could_not_verify"):
        assert STATE_LABELS[state]


def test_legacy_diff_json_keeps_the_legacy_shape_with_a_comparison_block():
    before = load_fixture("v0.1.1-before.json")
    after = load_fixture("v0.1.1-after.json")
    comparison = compare_reports(before, after, ACTIVE_REVISIONS)
    data = json.loads(render_json(replace(after, comparison=comparison)))
    assert "schema_version" not in data and "check_coverage" not in data
    block = data["comparison"]
    assert block["before_schema_version"] == 1
    assert block["before_scanned_at_utc"] == "2026-01-01T00:00:00+00:00"
    assert block["before_fairwarn_version"] == "0.1.1"
    assert [(entry["id"], entry["state"]) for entry in block["entries"]] == [
        ("missing-csp", "remaining"),
        ("missing-hsts", "could_not_verify"),
    ]
    assert block["entries"][1]["reason"] == "legacy_after_no_coverage"
    assert block["entries"][0]["reason"] is None


@pytest.mark.parametrize(
    ("url", "expected_port"),
    [
        ("https://example.com/", None),
        ("https://example.com:443/", None),
        ("https://example.com:80/", 80),
        ("http://example.com:80/", None),
        ("http://example.com:443/", 443),
        ("https://example.com:8443/", 8443),
    ],
)
def test_landing_ports_fold_only_the_schemes_own_default(url, expected_port):
    assert landing_key(url).port_key == expected_port


def test_landing_port_zero_is_rejected():
    with pytest.raises(Exception, match="final_url"):
        landing_key("https://example.com:0/")


def test_cross_scheme_port_spellings_are_not_comparable():
    before = make_report(final="https://example.com/")
    after = make_report(final="https://example.com:80/")
    with pytest.raises(Exception, match="final URL"):
        compare_reports(before, after, ACTIVE_REVISIONS)
    http = make_report(final="http://example.com/")
    https = make_report(final="http://example.com:443/")
    with pytest.raises(Exception, match="final URL"):
        compare_reports(http, https, ACTIVE_REVISIONS)


def test_coverage_without_schema_marker_cannot_establish_absence():
    before = make_report(findings=(finding("missing-hsts"),))
    after = replace(
        make_report(), check_coverage={"missing-hsts": CheckAssessment(1, "assessed", None)}
    )
    entry = entry_by_id(compare_reports(before, after, ACTIVE_REVISIONS), "missing-hsts")
    assert (entry.state, entry.reason) == ("could_not_verify", "legacy_after_no_coverage")


def test_future_active_id_with_legacy_presence_is_revision_mismatch():
    before = make_report(findings=(finding("future-check"),))
    after = make_report()
    comparison = compare_reports(before, after, {"missing-csp": 1, "future-check": 1})
    entry = entry_by_id(comparison, "future-check")
    assert (entry.state, entry.reason) == ("could_not_verify", "revision_mismatch")


def test_comparison_note_is_state_aware():
    remaining = ComparisonEntry(
        "missing-csp", "remaining", "both", "T", "medium", "revision_mismatch"
    )
    note = comparison_note(remaining)
    assert note is not None and "shown as Remaining" in note
    unverifiable = ComparisonEntry(
        "missing-hsts", "could_not_verify", "before", "T", "medium", "revision_mismatch"
    )
    assert comparison_note(unverifiable) == REASON_EXPLANATIONS["revision_mismatch"]
    clean = ComparisonEntry("missing-csp", "remaining", "both", "T", "medium", None)
    assert comparison_note(clean) is None


def test_untrusted_certificate_does_not_block_an_expiry_fix():
    tls = TlsInfo(
        protocol="TLSv1.3",
        not_after_utc=datetime(2027, 6, 1, tzinfo=UTC),
        subject_cn="example.com",
        san_dns=("example.com",),
        hostname_matches=True,
        error="Certificate verification failed: self-signed certificate",
        verify_code=18,
        verify_reason="self-signed certificate",
    )
    evaluated = evaluate_checks(replace(build_after_snapshot(), tls=tls))
    after = ScanReport(
        "0.2.0",
        "http://example.com:80",
        "https://example.com/",
        datetime(2026, 1, 2, tzinfo=UTC),
        "notice",
        (),
        (),
        evaluated.findings,
        None,
        2,
        evaluated.check_coverage,
    )
    assert evaluated.check_coverage["tls-cert-expiring"].status == "assessed"
    before = make_report(findings=(finding("tls-cert-expiring"),))
    comparison = compare_reports(before, after, ACTIVE_REVISIONS)
    assert entry_by_id(comparison, "tls-cert-expiring").state == "fixed"


@pytest.mark.parametrize(
    ("absence", "reason"),
    [
        ({}, "missing_coverage"),
        ({"outdated-cms": CheckAssessment(1, "assessed")}, "revision_mismatch"),
        ({"outdated-cms": CheckAssessment(2, "skipped", "stale_cms_table")}, "stale_cms_table"),
        (
            {"outdated-cms": CheckAssessment(2, "skipped", "cms_version_unassessed")},
            "cms_version_unassessed",
        ),
        (None, "legacy"),
    ],
)
def test_wave_one_missing_or_incompatible_coverage_blocks_new_and_fixed_claims(absence, reason):
    present = make_report(
        (finding("outdated-cms"),), {"outdated-cms": CheckAssessment(2, "assessed")}
    )
    absent = make_report(coverage=absence)
    for before, after, finding_side, absence_side in (
        (absent, present, "after", "before"),
        (present, absent, "before", "after"),
    ):
        (entry,) = compare_reports(before, after, ACTIVE_REVISIONS).entries
        assert entry.state == "could_not_verify"
        assert entry.side == finding_side
        assert entry.reason == (
            f"legacy_{absence_side}_no_coverage" if reason == "legacy" else reason
        )


def test_truncated_body_explains_partial_assessment():
    assert REASON_EXPLANATIONS["truncated_body"] == (
        "The page body was truncated. No issue was confirmed in the portion scanned."
    )
