"""Tests for loading, validating, and filtering saved scan reports."""

import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fairwarn.comparison import requested_key
from fairwarn.models import Citation, Finding, ScanReport
from fairwarn.render.json_report import render_json
from fairwarn.report_input import load_report

FIXTURES = Path(__file__).parent / "fixtures"


def report_fixture():
    finding = Finding(
        "missing-hsts",
        "Strict-Transport-Security is missing",
        "Headers",
        "medium",
        "confirmed",
        "wrong",
        "impact",
        "effort",
        "evidence",
        (Citation("RFC 6797", "https://www.rfc-editor.org/rfc/rfc6797"),),
        "security-headers",
    )
    return ScanReport(
        "0.1.1",
        "example.com",
        "https://example.com/",
        datetime(2026, 1, 1, tzinfo=UTC),
        "notice",
        ("not checked",),
        ("warning",),
        (finding,),
        None,
    )


def write_report(tmp_path, payload, name="report.json"):
    path = tmp_path / name
    path.write_text(payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8")
    return path


BASE = {
    "fairwarn_version": "0.1.1",
    "target_url": "example.com",
    "final_url": "https://example.com/",
    "scanned_at_utc": "2026-01-01T00:00:00+00:00",
    "passive_notice": "notice",
    "not_checked": [],
    "collection_warnings": [],
    "findings": [],
    "quote": None,
}


@pytest.fixture
def base():
    return dict(BASE)


def test_fixtures_are_legacy_shape():
    for name in ("v0.1.1-before.json", "v0.1.1-after.json"):
        data = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
        for key in ("schema_version", "check_coverage", "comparison"):
            assert key not in data, f"{name} must not carry {key}"


def test_fixture_requested_keys_match():
    before = load_report(FIXTURES / "v0.1.1-before.json")
    after = load_report(FIXTURES / "v0.1.1-after.json")
    assert requested_key(before) == requested_key(after)
    assert before.schema_version is None and before.check_coverage is None
    assert before.findings[0].id == "missing-csp"
    assert after.findings[0].id == "missing-csp"


def test_rendered_report_round_trips(tmp_path):
    saved = write_report(tmp_path, render_json(report_fixture()))
    loaded = load_report(saved)
    assert loaded == report_fixture()


def test_extra_top_level_fields_are_accepted(tmp_path, base):
    base["unknown_future_field"] = {"nested": [1, 2]}
    loaded = load_report(write_report(tmp_path, base))
    assert loaded.fairwarn_version == "0.1.1"


def test_saved_comparison_is_ignored_and_recomputed(tmp_path, base):
    base["comparison"] = {"entries": [{"id": "bogus"}]}
    loaded = load_report(write_report(tmp_path, base))
    assert loaded.comparison is None


def test_timestamps_normalize_to_utc(tmp_path, base):
    base["scanned_at_utc"] = "2026-01-01T01:00:00+01:00"
    loaded = load_report(write_report(tmp_path, base))
    assert loaded.scanned_at_utc == datetime(2026, 1, 1, 0, 0, tzinfo=UTC)


def test_prose_fields_are_filtered(tmp_path, base):
    finding = json.loads(render_json(report_fixture()))["findings"][0]
    finding["title"] = "Bad\u0007Title\r\nLine\u202eX"
    finding["evidence"] = "evi\x1fdence"
    base["findings"] = [finding]
    base["passive_notice"] = "notice\r\nnext"
    base["collection_warnings"] = ["warn\u200fing"]
    loaded = load_report(write_report(tmp_path, base))
    assert loaded.findings[0].title == "BadTitle\nLineX"
    assert loaded.findings[0].evidence == "evidence"
    assert loaded.passive_notice == "notice\nnext"
    assert loaded.collection_warnings == ("warning",)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("target_url", "example.com\u202e"),
        ("final_url", "https://example.com/\t"),
        ("fairwarn_version", "0.1.1\n"),
        ("scanned_at_utc", "2026-01-01T00:00:00+00:00\u0007"),
    ],
)
def test_structured_scalars_reject_controls(tmp_path, base, field, value):
    base[field] = value
    with pytest.raises(Exception, match=field):
        load_report(write_report(tmp_path, base))


@pytest.mark.parametrize(
    "payload",
    [
        "{not json",
        "[]",
        '"a string"',
        "{'single': 'quotes'}",
    ],
)
def test_invalid_json(tmp_path, payload):
    with pytest.raises(Exception, match="not valid JSON|JSON object"):
        load_report(write_report(tmp_path, payload))


def test_duplicate_keys_are_rejected(tmp_path, base):
    raw = json.dumps(base)[:-1] + ', "quote": null}'
    with pytest.raises(Exception, match="duplicate object key"):
        load_report(write_report(tmp_path, raw))


def test_nested_duplicate_keys_are_rejected(tmp_path, base):
    raw = json.dumps(base).replace('"findings": []', '"findings": [{"id": "a", "id": "b"}]')
    with pytest.raises(Exception, match="duplicate object key"):
        load_report(write_report(tmp_path, raw))


def test_nan_is_rejected(tmp_path, base):
    raw = json.dumps(base)[:-1] + ', "subtotal": NaN}'
    with pytest.raises(Exception, match="NaN"):
        load_report(write_report(tmp_path, raw))


def test_deep_nesting_is_rejected(tmp_path, base):
    base["unknown_future_field"] = None
    raw = json.dumps(base).replace("null", "[" * 40 + "]" * 40)
    with pytest.raises(Exception, match="nesting"):
        load_report(write_report(tmp_path, raw))


def test_invalid_utf8_is_rejected(tmp_path):
    path = tmp_path / "report.json"
    path.write_bytes(b'{"fairwarn_version": "\xff\xfe"}')
    with pytest.raises(Exception, match="UTF-8"):
        load_report(path)


def test_oversized_file_is_rejected(tmp_path):
    path = tmp_path / "report.json"
    path.write_bytes(('{"filler": "' + "a" * (8 * 1024 * 1024) + '"}').encode())
    with pytest.raises(Exception, match="size"):
        load_report(path)


@pytest.mark.parametrize("key", ["fairwarn_version", "target_url", "findings", "quote"])
def test_missing_fields_are_rejected(tmp_path, base, key):
    del base[key]
    with pytest.raises(Exception, match=key):
        load_report(write_report(tmp_path, base))


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ({"findings": {}}, "findings"),
        ({"not_checked": "text"}, "not_checked"),
        ({"quote": 3}, "quote"),
        ({"schema_version": 3}, "schema_version"),
        ({"schema_version": "2"}, "schema_version"),
        ({"check_coverage": {}}, "coverage"),
        ({"fairwarn_version": "0.2.0"}, "fairwarn_version"),
    ],
)
def test_wrong_types_and_unsupported_versions(tmp_path, base, mutation, error):
    base.update(mutation)
    with pytest.raises(Exception, match=error):
        load_report(write_report(tmp_path, base))


def test_duplicate_finding_ids_are_rejected(tmp_path, base):
    finding = json.loads(render_json(report_fixture()))["findings"][0]
    base["findings"] = [finding, finding]
    with pytest.raises(Exception, match="duplicate finding id"):
        load_report(write_report(tmp_path, base))


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ({"id": "Bad_ID"}, "finding id"),
        ({"id": "-leading"}, "finding id"),
        ({"id": ""}, "finding id"),
        ({"severity": "urgent"}, "severity"),
        ({"confidence": "sure"}, "confidence"),
        ({"citations": {}}, "citations"),
        ({"citations": [{"label": "x"}]}, "url"),
    ],
)
def test_invalid_finding_fields(tmp_path, base, mutation, error):
    finding = json.loads(render_json(report_fixture()))["findings"][0]
    finding.update(mutation)
    base["findings"] = [finding]
    with pytest.raises(Exception, match=error):
        load_report(write_report(tmp_path, base))


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ({"currency": ""}, "currency"),
        ({"subtotal": "10.5.5"}, "subtotal"),
        ({"subtotal": -1}, "subtotal"),
        ({"has_unpriced": "yes"}, "has_unpriced"),
        (
            {
                "items": [
                    {
                        "package_id": "p",
                        "name": "n",
                        "summary": "s",
                        "price": "abc",
                        "finding_ids": [],
                    }
                ]
            },
            "price",
        ),
        (
            {
                "items": [
                    {
                        "package_id": "p",
                        "name": "n",
                        "summary": "s",
                        "price": "10.00",
                        "finding_ids": ["BAD ID"],
                    }
                ]
            },
            "finding_ids",
        ),
    ],
)
def test_invalid_quote_fields(tmp_path, base, mutation, error):
    base["quote"] = {
        "currency": "USD",
        "items": [],
        "subtotal": "0",
        "has_unpriced": False,
    }
    base["quote"].update(mutation)
    with pytest.raises(Exception, match=error):
        load_report(write_report(tmp_path, base))


def test_schema_two_requires_a_coverage_map(tmp_path, base):
    base["schema_version"] = 2
    with pytest.raises(Exception, match="missing check_coverage"):
        load_report(write_report(tmp_path, base))
    base["check_coverage"] = None
    with pytest.raises(Exception, match="check_coverage must be an object"):
        load_report(write_report(tmp_path, base))


def test_schema_two_findings_need_assessed_entries(tmp_path, base):
    finding = json.loads(render_json(report_fixture()))["findings"][0]
    base["schema_version"] = 2
    base["findings"] = [finding]
    base["check_coverage"] = {
        "missing-hsts": {"revision": 1, "status": "skipped", "reason": "header_absent"}
    }
    with pytest.raises(Exception, match="assessed coverage"):
        load_report(write_report(tmp_path, base))


def test_schema_two_round_trip(tmp_path, base):
    from fairwarn.checks.registry import CHECK_REVISIONS

    finding = json.loads(render_json(report_fixture()))["findings"][0]
    base["schema_version"] = 2
    base["findings"] = [finding]
    base["check_coverage"] = {
        check_id: {"revision": 1, "status": "assessed", "reason": None}
        for check_id in CHECK_REVISIONS
    }
    loaded = load_report(write_report(tmp_path, base))
    assert loaded.schema_version == 2
    assert loaded.check_coverage["missing-hsts"].status == "assessed"
    assert list(loaded.check_coverage) == sorted(loaded.check_coverage)


@pytest.mark.parametrize(
    ("status", "reason", "error"),
    [
        ("assessed", "no_response", "null reason"),
        ("skipped", None, "needs a reason"),
        ("skipped", "bogus_reason", "invalid reason"),
        ("maybe", None, "invalid status"),
        ("assessed", None, None),
    ],
)
def test_coverage_entry_validation(tmp_path, base, status, reason, error):
    base["schema_version"] = 2
    base["check_coverage"] = {"missing-hsts": {"revision": 1, "status": status, "reason": reason}}
    if error:
        with pytest.raises(Exception, match=error):
            load_report(write_report(tmp_path, base))
    else:
        loaded = load_report(write_report(tmp_path, base))
        assert loaded.check_coverage["missing-hsts"].status == "assessed"


def test_invalid_revision(tmp_path, base):
    base["schema_version"] = 2
    base["check_coverage"] = {"missing-hsts": {"revision": 0, "status": "assessed", "reason": None}}
    with pytest.raises(Exception, match="revision"):
        load_report(write_report(tmp_path, base))


def test_invalid_target_url_is_rejected(tmp_path, base):
    base["target_url"] = "example.com:8080"
    with pytest.raises(Exception, match="target_url"):
        load_report(write_report(tmp_path, base))


def test_invalid_final_url_is_rejected(tmp_path, base):
    base["final_url"] = "https://[127.0.0.1]/"
    with pytest.raises(Exception, match="final_url"):
        load_report(write_report(tmp_path, base))


def test_missing_file(tmp_path):
    with pytest.raises(Exception, match="report.json"):
        load_report(tmp_path / "report.json")


def test_directory_is_rejected(tmp_path):
    with pytest.raises(Exception, match="regular file"):
        load_report(tmp_path)


def test_fifo_is_rejected_without_blocking(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(Exception, match="regular file"):
        load_report(fifo)


def test_device_is_rejected(tmp_path):
    with pytest.raises(Exception, match="regular file"):
        load_report(Path("/dev/null"))


def test_timestamp_needs_an_offset(tmp_path, base):
    base["scanned_at_utc"] = "2026-01-01T00:00:00"
    with pytest.raises(Exception, match="offset"):
        load_report(write_report(tmp_path, base))


def test_null_final_url_is_kept(tmp_path, base):
    base["final_url"] = None
    loaded = load_report(write_report(tmp_path, base))
    assert loaded.final_url is None


def test_output_write_error_cleanup(tmp_path):
    from fairwarn.output import write_report

    directory = tmp_path / "missing-dir"
    with pytest.raises(OSError):
        write_report(str(directory / "report.html"), "<html></html>")
    assert not list(tmp_path.iterdir())


def test_non_string_enum_values_are_labeled_errors(tmp_path, base):
    finding = json.loads(render_json(report_fixture()))["findings"][0]
    finding["confidence"] = ["confirmed"]
    base["findings"] = [finding]
    with pytest.raises(Exception, match="invalid confidence"):
        load_report(write_report(tmp_path, base))
    finding["confidence"] = "confirmed"
    finding["severity"] = {"high": True}
    with pytest.raises(Exception, match="invalid severity"):
        load_report(write_report(tmp_path, base))


def test_non_string_coverage_values_are_labeled_errors(tmp_path, base):
    base["schema_version"] = 2
    base["check_coverage"] = {
        "missing-hsts": {"revision": 1, "status": ["assessed"], "reason": None}
    }
    with pytest.raises(Exception, match="invalid status"):
        load_report(write_report(tmp_path, base))
    base["check_coverage"] = {
        "missing-hsts": {"revision": 1, "status": "assessed", "reason": ["no_response"]}
    }
    with pytest.raises(Exception, match="invalid reason"):
        load_report(write_report(tmp_path, base))


def test_overflowing_timestamp_is_rejected(tmp_path, base):
    base["scanned_at_utc"] = "0001-01-01T00:00:00+01:00"
    with pytest.raises(Exception, match="invalid scanned_at_utc"):
        load_report(write_report(tmp_path, base))


def test_unpaired_surrogates_are_rejected(tmp_path, base):
    raw = json.dumps(base).replace('"notice"', '"bad \\ud800 title"')
    with pytest.raises(Exception, match="unpaired surrogate"):
        load_report(write_report(tmp_path, raw))
    raw = json.dumps(base).replace('"example.com"', '"example.com\\udfff"')
    with pytest.raises(Exception, match="unpaired surrogate"):
        load_report(write_report(tmp_path, raw))


def test_explicit_null_schema_keys_are_rejected(tmp_path, base):
    base["schema_version"] = None
    with pytest.raises(Exception, match="schema_version must be an integer"):
        load_report(write_report(tmp_path, base))
    del base["schema_version"]
    base["check_coverage"] = None
    with pytest.raises(Exception, match="cannot declare coverage"):
        load_report(write_report(tmp_path, base))


def test_assessed_entry_requires_an_explicit_null_reason(tmp_path, base):
    base["schema_version"] = 2
    base["check_coverage"] = {"missing-hsts": {"revision": 1, "status": "assessed"}}
    with pytest.raises(Exception, match="missing reason"):
        load_report(write_report(tmp_path, base))


def test_timestamp_and_decimal_strings_reject_controls(tmp_path, base):
    base["scanned_at_utc"] = "2026\u202e-01-01T00:00:00+00:00"
    with pytest.raises(Exception, match="control or bidi"):
        load_report(write_report(tmp_path, base))
    base["scanned_at_utc"] = BASE["scanned_at_utc"]
    base["quote"] = {
        "currency": "USD",
        "items": [
            {"package_id": "p", "name": "n", "summary": "s", "price": "1\t", "finding_ids": []}
        ],
        "subtotal": "0",
        "has_unpriced": False,
    }
    with pytest.raises(Exception, match="control or bidi"):
        load_report(write_report(tmp_path, base))


def test_depth_counts_enclosing_containers(tmp_path, base):
    merged = json.dumps(base)[:-1] + ', "extra_key": ' + "[" * 31 + "]" * 31 + "}"
    loaded = load_report(write_report(tmp_path, merged))
    assert loaded.fairwarn_version == "0.1.1"
    deep = json.dumps(base)[:-1] + ', "extra_key": ' + "[" * 32 + "]" * 32 + "}"
    with pytest.raises(Exception, match="nesting"):
        load_report(write_report(tmp_path, deep))


def test_wave_one_schema_two_reasons_round_trip(tmp_path, base):
    base["schema_version"] = 2
    base["check_coverage"] = {
        "missing-sri": {"revision": 1, "status": "skipped", "reason": "unclassifiable_resource"},
        "outdated-cms": {"revision": 1, "status": "skipped", "reason": "stale_cms_table"},
        "insecure-form-action": {"revision": 1, "status": "assessed", "reason": None},
    }
    loaded = load_report(write_report(tmp_path, base))
    assert json.loads(render_json(loaded))["check_coverage"] == base["check_coverage"]
    base["check_coverage"]["outdated-cms"]["reason"] = "cms_version_unassessed"
    loaded = load_report(write_report(tmp_path, base))
    assert json.loads(render_json(loaded))["check_coverage"] == base["check_coverage"]
