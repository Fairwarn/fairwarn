"""Tests for the fairwarn CLI."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from fairwarn import __version__
from fairwarn.cli import main


def test_cli_version_returns_zero(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["--version"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.out.strip() == f"fairwarn {__version__}"


def test_cli_version_via_console_script() -> None:
    candidate = Path(sys.executable).with_name("fairwarn")
    executable = str(candidate) if candidate.is_file() else shutil.which("fairwarn")
    assert executable is not None, "fairwarn console script not installed"

    result = subprocess.run(
        [executable, "--version"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == f"fairwarn {__version__}"


def test_cli_version_via_module() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "fairwarn", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == f"fairwarn {__version__}"


def test_bare_help(capsys):
    assert main([]) == 0
    assert "scan" in capsys.readouterr().out


def test_scan_outputs_json_and_threshold(monkeypatch, capsys):
    import json
    from datetime import UTC, datetime
    from types import SimpleNamespace

    import fairwarn.cli as cli
    from fairwarn.models import CheckRun, Finding

    snapshot = SimpleNamespace(
        target_input="https://example.com",
        https=SimpleNamespace(final_url=None),
        http_probe=None,
        scanned_at_utc=datetime.now(UTC),
        collection_warnings=(),
    )
    finding = Finding("a", "A", "x", "high", "confirmed", "a", "b", "c", "d", (), "p")
    monkeypatch.setattr(cli, "collect_snapshot", lambda url: snapshot)
    monkeypatch.setattr(cli, "evaluate_checks", lambda snapshot, packs=(): CheckRun((finding,), {}))
    assert main(["scan", "example.com", "--format", "json", "--fail-on", "high"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["id"] == "a"
    assert main(["scan", "example.com", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["quote"] is None


def test_errors_leave_stdout_empty(monkeypatch, capsys, tmp_path):
    import fairwarn.cli as cli
    from fairwarn.errors import ScanInputError

    def invalid(url):
        raise ScanInputError("invalid URL")

    monkeypatch.setattr(cli, "collect_snapshot", invalid)
    assert main(["scan", "invalid", "--format", "json"]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "invalid URL" in captured.err
    assert main(["scan", "example.com", "--prices", str(tmp_path / "missing")]) == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err


def test_output_error(monkeypatch, capsys):
    from datetime import UTC, datetime
    from types import SimpleNamespace

    import fairwarn.cli as cli
    from fairwarn.models import CheckRun

    snapshot = SimpleNamespace(
        target_input="x",
        https=SimpleNamespace(final_url=None),
        http_probe=None,
        scanned_at_utc=datetime.now(UTC),
        collection_warnings=(),
    )
    monkeypatch.setattr(cli, "collect_snapshot", lambda url: snapshot)
    monkeypatch.setattr(cli, "evaluate_checks", lambda snapshot, packs=(): CheckRun((), {}))
    assert main(["scan", "x", "--output", "/nonexistent/path/report"]) == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err


@pytest.mark.parametrize("redirect_loop", [False, True])
def test_scan_reports_http_fallback_or_null_final_url(monkeypatch, capsys, redirect_loop):
    import json
    from datetime import UTC, datetime

    import fairwarn.cli as cli
    from fairwarn.models import DnsRecords, HttpHop, HttpResult, PassiveSnapshot

    host = "up.edu.ph" if redirect_loop else "info.cern.ch"
    https = f"https://{host}/"
    http = f"http://{host}/"
    dns = DnsRecords((), (), (), (), (), (), (), ())
    https_result = HttpResult(
        https,
        None,
        302 if redirect_loop else None,
        (),
        (),
        "",
        False,
        (HttpHop(https, 302, https),) if redirect_loop else (),
        "Redirect limit reached" if redirect_loop else "Connection failed",
    )
    http_result = HttpResult(
        http,
        None if redirect_loop else http,
        302 if redirect_loop else 200,
        (),
        (),
        "",
        False,
        (HttpHop(http, 302, https),) if redirect_loop else (HttpHop(http, 200, None),),
        "Redirect limit reached" if redirect_loop else None,
    )
    snapshot = PassiveSnapshot(
        host,
        https,
        host,
        None,
        datetime.now(UTC),
        dns,
        https_result,
        http_result,
        None,
        (),
    )
    monkeypatch.setattr(cli, "collect_snapshot", lambda url: snapshot)

    assert main(["scan", host, "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["final_url"] == (None if redirect_loop else http)
    ids = {finding["id"] for finding in report["findings"]}
    assert ("missing-csp" in ids) is not redirect_loop
    assert "missing-hsts" not in ids


FIXTURES = Path(__file__).parent / "fixtures"


def test_diff_json_reports_comparison_entries(capsys):
    code = main(
        [
            "diff",
            str(FIXTURES / "v0.1.1-before.json"),
            str(FIXTURES / "v0.1.1-after.json"),
            "--format",
            "json",
        ]
    )
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["target_url"] == "http://example.com:80"
    assert "schema_version" not in data and "check_coverage" not in data
    entries = {entry["id"]: entry for entry in data["comparison"]["entries"]}
    assert entries["missing-csp"]["state"] == "remaining"
    assert entries["missing-hsts"]["state"] == "could_not_verify"
    assert entries["missing-hsts"]["reason"] == "legacy_after_no_coverage"


@pytest.mark.parametrize("same_path", [True, False])
def test_diff_warns_when_inputs_represent_same_scan(same_path, capsys, tmp_path):
    before = FIXTURES / "v0.1.1-after.json"
    after = tmp_path / "after.json"
    if same_path:
        after.symlink_to(before)
    else:
        copied = json.loads(before.read_text(encoding="utf-8"))
        copied["target_url"] = "https://EXAMPLE.COM/"
        after.write_text(json.dumps(copied), encoding="utf-8")

    assert main(["diff", str(before), str(after), "--format", "json"]) == 0
    captured = capsys.readouterr()
    assert captured.err.splitlines() == [
        "fairwarn: warning: both diff inputs represent the same scan"
    ]
    entries = json.loads(captured.out)["comparison"]["entries"]
    assert [(entry["id"], entry["state"]) for entry in entries] == [("missing-csp", "remaining")]


@pytest.mark.parametrize("command", ["scan", "diff"])
def test_unknown_price_packages_warn_and_preserve_quote(command, monkeypatch, capsys, tmp_path):
    import fairwarn.cli as cli

    if command == "scan":
        monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
        args = ["scan", "example.com", "--fail-on", "low"]
        expected_exit = 1
    else:
        args = [
            "diff",
            str(FIXTURES / "v0.1.1-before.json"),
            str(FIXTURES / "v0.1.1-after.json"),
        ]
        expected_exit = 0

    prices = tmp_path / "prices.yaml"
    prices.write_text(
        "currency: USD\npackages:\n"
        "  typo-two: {name: Two, summary: Misspelled ID, price: 20}\n"
        "  typo-one: {name: One, summary: Misspelled ID, price: 10}\n",
        encoding="utf-8",
    )

    assert main([*args, "--prices", str(prices), "--output", "-"]) == expected_exit
    captured = capsys.readouterr()
    assert captured.err.splitlines() == [
        "fairwarn: warning: unrecognized price package IDs: 'typo-one', 'typo-two'. "
        "Valid package IDs: cms-hardening, dns-hardening, email-auth, security-headers, "
        "server-hardening, tls-hardening"
    ]
    assert "Quote on request" in captured.out
    assert "Misspelled ID" not in captured.out


def test_diff_exit_codes_follow_after_findings(capsys):
    argv = [
        "diff",
        str(FIXTURES / "v0.1.1-before.json"),
        str(FIXTURES / "v0.1.1-after.json"),
        "--format",
        "json",
        "--fail-on",
    ]
    assert main([*argv, "high"]) == 0
    capsys.readouterr()
    assert main([*argv, "medium"]) == 1
    capsys.readouterr()
    assert main([*argv, "low"]) == 1


def test_diff_writes_html_by_default(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    code = main(["diff", str(FIXTURES / "v0.1.1-before.json"), str(FIXTURES / "v0.1.1-after.json")])
    assert code == 0
    html = (tmp_path / "fairwarn-report.html").read_text(encoding="utf-8")
    assert "What changed" in html
    assert "Could not verify" in html
    assert "Remaining" in html
    assert "this fix cannot be verified" in html


def test_diff_target_mismatch_exits_two(capsys, tmp_path):
    before = json.loads((FIXTURES / "v0.1.1-before.json").read_text(encoding="utf-8"))
    before["target_url"] = "example.org"
    other = tmp_path / "other.json"
    other.write_text(json.dumps(before), encoding="utf-8")
    code = main(["diff", str(other), str(FIXTURES / "v0.1.1-after.json"), "--format", "json"])
    assert code == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "comparison targets differ (requested URL)" in captured.err


def test_diff_final_url_mismatch_exits_two(capsys, tmp_path):
    after = json.loads((FIXTURES / "v0.1.1-after.json").read_text(encoding="utf-8"))
    after["final_url"] = "https://www.example.com/"
    other = tmp_path / "other.json"
    other.write_text(json.dumps(after), encoding="utf-8")
    code = main(["diff", str(FIXTURES / "v0.1.1-before.json"), str(other), "--format", "json"])
    assert code == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "comparison targets differ (final URL)" in captured.err


def test_diff_refuses_to_overwrite_an_input(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    original = (FIXTURES / "v0.1.1-after.json").read_text(encoding="utf-8")
    after = FIXTURES / "v0.1.1-after.json"
    code = main(
        [
            "diff",
            str(FIXTURES / "v0.1.1-before.json"),
            str(after),
            "--output",
            str(after),
        ]
    )
    assert code == 2
    captured = capsys.readouterr()
    assert not captured.out and "would overwrite input" in captured.err
    assert (FIXTURES / "v0.1.1-after.json").read_text(encoding="utf-8") == original


def test_diff_invalid_input_exits_two_with_short_diagnostic(capsys, tmp_path):
    broken = tmp_path / "broken.json"
    broken.write_text("{oops", encoding="utf-8")
    code = main(["diff", str(broken), str(FIXTURES / "v0.1.1-after.json"), "--format", "json"])
    assert code == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "broken.json" in captured.err and "not valid JSON" in captured.err
    assert "Traceback" not in captured.err


def mocked_scan_snapshot():
    from datetime import UTC, datetime

    from fairwarn.models import DnsRecords, HttpResult, PassiveSnapshot

    return PassiveSnapshot(
        "http://example.com:80",
        "https://example.com/",
        "example.com",
        "example.com",
        datetime(2026, 6, 1, 12, 0, tzinfo=UTC),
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
                ("permissions-policy", "geolocation=()"),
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


def test_scan_with_baseline_schema_and_comparison(monkeypatch, capsys):
    import fairwarn.cli as cli

    monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    argv = [
        "scan",
        "http://example.com:80",
        "--baseline",
        str(FIXTURES / "v0.1.1-before.json"),
        "--format",
        "json",
    ]
    assert main(argv) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 2
    assert data["check_coverage"]["missing-hsts"]["status"] == "assessed"
    assert data["check_coverage"]["weak-hsts"] == {
        "revision": 1,
        "status": "assessed",
        "reason": None,
    }
    assert data["check_coverage"]["http-no-https-redirect"] == {
        "revision": 1,
        "status": "skipped",
        "reason": "no_response",
    }
    entries = {entry["id"]: entry["state"] for entry in data["comparison"]["entries"]}
    assert entries == {
        "missing-csp": "remaining",
        "missing-dmarc": "could_not_verify",
        "missing-hsts": "fixed",
        "missing-spf": "could_not_verify",
    }


def test_scan_baseline_matches_diff_entries(monkeypatch, capsys, tmp_path):
    import fairwarn.cli as cli

    monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    argv = [
        "scan",
        "http://example.com:80",
        "--baseline",
        str(FIXTURES / "v0.1.1-before.json"),
        "--format",
        "json",
    ]
    assert main(argv) == 0
    scan_data = json.loads(capsys.readouterr().out)
    saved = tmp_path / "after.json"
    saved.write_text(json.dumps(scan_data), encoding="utf-8")
    assert main(["diff", str(FIXTURES / "v0.1.1-before.json"), str(saved), "--format", "json"]) == 0
    diff_data = json.loads(capsys.readouterr().out)
    assert scan_data["comparison"] == diff_data["comparison"]


def test_scan_baseline_mismatch_fails_before_collection(monkeypatch, capsys):
    import fairwarn.cli as cli

    def no_collection(url):
        raise AssertionError("collection must not run")

    monkeypatch.setattr(cli, "collect_snapshot", no_collection)
    code = main(
        [
            "scan",
            "other.example",
            "--baseline",
            str(FIXTURES / "v0.1.1-before.json"),
            "--format",
            "json",
        ]
    )
    assert code == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "comparison targets differ (requested URL)" in captured.err


def test_scan_baseline_output_collision_checked_before_collection(monkeypatch, capsys, tmp_path):
    import fairwarn.cli as cli

    def no_collection(url):
        raise AssertionError("collection must not run")

    monkeypatch.setattr(cli, "collect_snapshot", no_collection)
    baseline = tmp_path / "baseline.json"
    original = (FIXTURES / "v0.1.1-before.json").read_text(encoding="utf-8")
    baseline.write_text(original, encoding="utf-8")
    code = main(
        [
            "scan",
            "http://example.com:80",
            "--baseline",
            str(baseline),
            "--output",
            str(baseline),
            "--format",
            "json",
        ]
    )
    assert code == 2
    captured = capsys.readouterr()
    assert not captured.out and "would overwrite input" in captured.err


def test_malformed_saved_report_exits_two_without_traceback(capsys, tmp_path):
    broken = tmp_path / "bad.json"
    broken.write_text(
        '{"fairwarn_version": "0.1.1", "target_url": "example.com", "final_url": null,'
        ' "scanned_at_utc": "2026-01-01T00:00:00+00:00", "passive_notice": "bad \\ud800",'
        ' "not_checked": [], "collection_warnings": [], "findings": [], "quote": null}',
        encoding="utf-8",
    )
    code = main(["diff", str(broken), str(FIXTURES / "v0.1.1-after.json"), "--format", "json"])
    assert code == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "unpaired surrogate" in captured.err
    assert "Traceback" not in captured.err

    broken.write_text(
        '{"fairwarn_version": "0.1.1", "target_url": "example.com", "final_url": null,'
        ' "scanned_at_utc": "0001-01-01T00:00:00+01:00", "passive_notice": "n",'
        ' "not_checked": [], "collection_warnings": [], "findings": [], "quote": null}',
        encoding="utf-8",
    )
    assert main(["diff", str(broken), str(FIXTURES / "v0.1.1-after.json"), "--format", "json"]) == 2
    captured = capsys.readouterr()
    assert "invalid scanned_at_utc" in captured.err and "Traceback" not in captured.err


@pytest.mark.parametrize(
    "flags",
    [
        ["--outreach-output", "pitch.txt"],
        ["--ai-model", "model"],
        ["--ai-base-url", "https://provider.example"],
        ["--business-type", "Bakery"],
        ["--ai", "--format", "json"],
        ["--ai", "--outreach-output", "-"],
        ["--ai", "--business-type", "Bakery\nOther"],
        ["--ai", "--business-type", " "],
        ["--ai", "--business-type", "x" * 121],
    ],
)
def test_ai_usage_errors_precede_collection(monkeypatch, capsys, flags):
    import fairwarn.cli as cli

    def forbidden(*args, **kwargs):
        pytest.fail("invalid flags reached collection or AI setup")

    monkeypatch.setattr(cli, "collect_snapshot", forbidden)
    monkeypatch.setattr(cli, "load_ai_settings", forbidden)
    assert main(["scan", "example.com", *flags]) == 2
    assert capsys.readouterr().err.startswith("fairwarn: ")


def test_disabled_ai_does_not_read_provider_settings(monkeypatch, capsys):
    import fairwarn.cli as cli

    def forbidden(*args, **kwargs):
        pytest.fail("AI setup ran without opt-in")

    monkeypatch.setenv("FAIRWARN_AI_BASE_URL", "https://provider.example")
    monkeypatch.setenv("FAIRWARN_AI_MODEL", "model")
    monkeypatch.setenv("FAIRWARN_AI_API_KEY", "secret")
    monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    monkeypatch.setattr(cli, "load_ai_settings", forbidden)
    monkeypatch.setattr(cli, "request_ai", forbidden)
    assert main(["scan", "example.com", "--format", "json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["findings"]
    assert not captured.err


def test_ai_success_and_timeout_preserve_json_quote_and_exit(monkeypatch, capsys, tmp_path):
    from dataclasses import replace
    from functools import partial

    import httpx

    import fairwarn.cli as cli
    from fairwarn.ai import request_ai

    snapshot = mocked_scan_snapshot()
    snapshot = replace(
        snapshot,
        https=replace(
            snapshot.https,
            final_url=None,
            error="Redirect limit reached",
            status_code=302,
            body_text="<html>private raw body</html>",
        ),
        collection_warnings=("HTTPS: Redirect limit reached", "untrusted free form"),
    )
    monkeypatch.setattr(cli, "collect_snapshot", lambda url: snapshot)
    monkeypatch.setenv("FAIRWARN_AI_BASE_URL", "https://provider.example/v1")
    monkeypatch.setenv("FAIRWARN_AI_MODEL", "model")
    monkeypatch.setenv("FAIRWARN_AI_API_KEY", "configured-secret")
    prices = tmp_path / "prices.yaml"
    prices.write_text(
        "currency: USD\npackages:\n  email-auth:\n"
        "    name: Mail\n    summary: Fix mail settings\n    price: '20.00'\n"
    )
    argv = [
        "scan",
        "example.com",
        "--format",
        "json",
        "--fail-on",
        "low",
        "--prices",
        str(prices),
    ]
    assert main(argv) == 1
    baseline = capsys.readouterr().out
    assert json.loads(baseline)["quote"] is not None
    payloads = []

    def handle(request):
        data = json.loads(json.loads(request.content)["messages"][1]["content"])
        payloads.append(data)
        if len(payloads) == 2:
            raise httpx.ReadTimeout("raw provider failure configured-secret")
        content = json.dumps({"business_context": "<b>Fake high rating</b>", "outreach": "Draft"})
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
            },
        )

    monkeypatch.setattr(
        cli,
        "request_ai",
        partial(
            request_ai,
            resolver=lambda *args, **kwargs: ("8.8.8.8",),
            transport_factory=lambda **kwargs: httpx.MockTransport(handle),
        ),
    )
    draft = tmp_path / "pitch.txt"
    assert main([*argv, "--ai", "--outreach-output", str(draft)]) == 1
    first = capsys.readouterr()
    assert first.out == baseline
    assert "https://provider.example" in first.err
    assert draft.read_text() == (
        f"Target: example.com | Scanned at: 2026-06-01T12:00:00+00:00 | Fairwarn: {__version__}\n"
        "\nDraft\n"
    )
    assert "redirect_limit" in payloads[0]["collection_warnings"]
    assert "untrusted free form" not in str(payloads[0])
    assert "private raw body" not in str(payloads[0])
    assert "quote" not in payloads[0]

    next_draft = tmp_path / "other.txt"
    assert main([*argv, "--ai", "--outreach-output", str(next_draft)]) == 1
    second = capsys.readouterr()
    assert second.out == baseline and "AI text is unavailable" in second.err
    assert "configured-secret" not in second.err and "raw provider failure" not in second.err
    assert not next_draft.exists()


def test_missing_ai_settings_warn_and_write_deterministic_html(monkeypatch, capsys):
    import fairwarn.cli as cli

    for setting in ("FAIRWARN_AI_BASE_URL", "FAIRWARN_AI_MODEL", "FAIRWARN_AI_API_KEY"):
        monkeypatch.delenv(setting, raising=False)
    monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    argv = ["scan", "example.com", "--output", "-"]
    assert main(argv) == 0
    original = capsys.readouterr().out
    assert main([*argv, "--ai"]) == 0
    captured = capsys.readouterr()
    assert captured.out == original and "AI text is unavailable" in captured.err


@pytest.mark.parametrize("format", ["json", "html"])
def test_outreach_report_collision_keeps_only_consumable_context(
    monkeypatch,
    capsys,
    tmp_path,
    format,
):
    import fairwarn.cli as cli
    from fairwarn.ai import AiSettings, AiText

    monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    monkeypatch.setattr(cli, "load_ai_settings", lambda *args: AiSettings("local", "model"))
    calls = []

    def generate(settings, summary):
        calls.append(summary)
        return AiText("Narrative text")

    monkeypatch.setattr(cli, "request_ai", generate)
    path = tmp_path / "out"
    assert (
        main(
            [
                "scan",
                "example.com",
                "--ai",
                "--format",
                format,
                "--output",
                str(path),
                "--outreach-output",
                str(path),
            ]
        )
        == 0
    )
    assert "outreach draft could not be written" in capsys.readouterr().err
    text = path.read_text()
    if format == "json":
        assert not calls and json.loads(text)["findings"]
    else:
        assert len(calls) == 1 and not calls[0].outreach_requested
        assert "Narrative text" in text


@pytest.mark.parametrize("report_fails", [True, False])
def test_required_report_write_precedes_draft(monkeypatch, capsys, tmp_path, report_fails):
    import fairwarn.cli as cli
    from fairwarn.ai import AiSettings, AiText

    monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    monkeypatch.setattr(cli, "load_ai_settings", lambda *args: AiSettings("local", "model"))
    monkeypatch.setattr(cli, "request_ai", lambda *args: AiText("Context", "Draft"))
    path = tmp_path / "report"
    if report_fails:
        path = tmp_path / "missing" / "report"
    draft = tmp_path / "draft"

    def unwritable(*args):
        assert not report_fails and path.is_file()
        raise PermissionError("secret filesystem path")

    monkeypatch.setattr(cli, "write_outreach", unwritable)
    code = main(
        [
            "scan",
            "example.com",
            "--ai",
            "--output",
            str(path),
            "--outreach-output",
            str(draft),
        ]
    )
    diagnostic = capsys.readouterr().err
    assert not draft.exists()
    assert "secret filesystem path" not in diagnostic
    if report_fails:
        assert code == 2 and not path.exists()
    else:
        assert code == 0 and "outreach draft could not be written" in diagnostic
        assert "Context" in path.read_text()


def write_brand_files(tmp_path, *, logo=True, contact=True):
    import io

    from PIL import Image

    lines = ["name: Studio Nome"]
    if contact:
        lines += ["contact_url: https://studio.example/contact", "cta_label: Talk to us"]
    logo_path = None
    if logo:
        buffer = io.BytesIO()
        Image.new("RGB", (120, 40), (10, 20, 30)).save(buffer, format="PNG")
        logo_path = tmp_path / "logo.png"
        logo_path.write_bytes(buffer.getvalue())
        lines.append("logo_path: logo.png")
    lines.append("footer_text: Made in Porto")
    brand_path = tmp_path / "studio.yaml"
    brand_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return brand_path, logo_path


def test_brand_with_json_exits_two_before_collection(monkeypatch, capsys, tmp_path):
    import fairwarn.cli as cli

    def forbidden(*args, **kwargs):
        pytest.fail("--brand with JSON reached a file reader or collection")

    monkeypatch.setattr(cli, "collect_snapshot", forbidden)
    monkeypatch.setattr(cli, "load_report", forbidden)
    monkeypatch.setattr(cli, "load_brand_inputs", forbidden)
    monkeypatch.setattr(cli, "load_price_card", forbidden)
    brand_path, _ = write_brand_files(tmp_path)
    assert main(["scan", "example.com", "--format", "json", "--brand", str(brand_path)]) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "--brand requires --format html" in captured.err
    assert (
        main(
            [
                "diff",
                str(FIXTURES / "v0.1.1-before.json"),
                str(FIXTURES / "v0.1.1-after.json"),
                "--format",
                "json",
                "--brand",
                str(brand_path),
            ]
        )
        == 2
    )
    captured = capsys.readouterr()
    assert not captured.out
    assert "--brand requires --format html" in captured.err


def test_branded_scan_renders_agency_and_json_stays_clean(monkeypatch, capsys, tmp_path):
    import fairwarn.cli as cli

    monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    brand_path, _ = write_brand_files(tmp_path)
    report_path = tmp_path / "report.html"
    assert (
        main(
            [
                "scan",
                "http://example.com:80",
                "--brand",
                str(brand_path),
                "--output",
                str(report_path),
            ]
        )
        == 0
    )
    html = report_path.read_text(encoding="utf-8")
    assert "Studio Nome" in html
    assert 'rel="noopener noreferrer"' in html
    assert "data:image/png;base64," in html
    assert "img-src data:;" in html
    saved = tmp_path / "report.json"
    assert main(["scan", "http://example.com:80", "--format", "json", "--output", str(saved)]) == 0
    assert "Studio Nome" not in saved.read_text(encoding="utf-8")


def test_json_branch_with_a_supplied_brand_matches_the_unbranded_report():
    import argparse

    from fairwarn.branding import BrandProfile
    from fairwarn.cli import _render
    from fairwarn.render.json_report import render_json
    from fairwarn.report_input import load_report

    report = load_report(FIXTURES / "v0.1.1-after.json")
    profile = BrandProfile(
        name="Distinct Agency Name",
        contact_url="https://distinct.example/contact",
        cta_label="Distinct CTA",
        logo_data_url="data:image/png;base64,iVBORw0KGgo=",
        footer_text="Distinct footer line",
    )
    args = argparse.Namespace(format="json")
    branded = _render(args, report, brand=profile)
    assert branded == render_json(report)
    for value in ("Distinct", "distinct.example", "data:image"):
        assert value not in branded


def test_collision_check_uses_the_identity_of_the_read_brand_files(tmp_path):
    import os

    import pytest

    from fairwarn.branding import load_brand_inputs
    from fairwarn.cli import _refuse_output_collision
    from fairwarn.errors import FairwarnError

    brand_path, _ = write_brand_files(tmp_path)
    branded = load_brand_inputs(brand_path)
    for source in branded.paths:
        link = tmp_path / f"report-{source.name}"
        os.link(source, link)
        os.unlink(source)
        source.write_text("replaced after the read", encoding="utf-8")
        with pytest.raises(FairwarnError) as raised:
            _refuse_output_collision(str(link), (brand_path,), branded)
        assert "would overwrite input" in str(raised.value)
    elsewhere = tmp_path / "elsewhere.html"
    elsewhere.write_text("unrelated", encoding="utf-8")
    _refuse_output_collision(str(elsewhere), (brand_path,), branded)


def test_scan_invalid_brand_exits_two_before_collection(monkeypatch, capsys, tmp_path):
    import fairwarn.cli as cli

    def forbidden(url):
        pytest.fail("invalid brand reached collection")

    monkeypatch.setattr(cli, "collect_snapshot", forbidden)
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: Studio Nome\ncontact_url: javascript:alert(1)\n", encoding="utf-8")
    assert main(["scan", "http://example.com:80", "--brand", str(bad)]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "contact_url" in captured.err


def test_scan_refuses_output_colliding_with_brand_inputs(monkeypatch, capsys, tmp_path):
    import fairwarn.cli as cli

    def forbidden(url):
        pytest.fail("collision check must precede collection")

    monkeypatch.setattr(cli, "collect_snapshot", forbidden)
    brand_path, logo_path = write_brand_files(tmp_path)
    for target in (brand_path, logo_path):
        assert (
            main(
                [
                    "scan",
                    "http://example.com:80",
                    "--brand",
                    str(brand_path),
                    "--output",
                    str(target),
                ]
            )
            == 2
        )
        assert "would overwrite input" in capsys.readouterr().err


def test_branded_diff_renders_agency(tmp_path):
    brand_path, _ = write_brand_files(tmp_path)
    assert (
        main(
            [
                "diff",
                str(FIXTURES / "v0.1.1-before.json"),
                str(FIXTURES / "v0.1.1-after.json"),
                "--brand",
                str(brand_path),
                "--output",
                str(tmp_path / "changed.html"),
            ]
        )
        == 0
    )
    html = (tmp_path / "changed.html").read_text(encoding="utf-8")
    assert "Studio Nome" in html and 'rel="noopener noreferrer"' in html


def test_scan_brand_and_prices_coexist(monkeypatch, tmp_path):
    import fairwarn.cli as cli

    monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    brand_path, _ = write_brand_files(tmp_path)
    prices = tmp_path / "prices.yaml"
    prices.write_text(
        "currency: USD\npackages:\n  security-headers:\n"
        "    name: Headers\n    summary: Add the missing headers\n    price: '150.00'\n",
        encoding="utf-8",
    )
    report_path = tmp_path / "report.html"
    assert (
        main(
            [
                "scan",
                "http://example.com:80",
                "--prices",
                str(prices),
                "--brand",
                str(brand_path),
                "--output",
                str(report_path),
            ]
        )
        == 0
    )
    html = report_path.read_text(encoding="utf-8")
    assert "Studio Nome" in html and "Fix package quote" in html and "150.00" in html


def test_brand_fields_stay_out_of_ai_payloads_and_json(monkeypatch, capsys, tmp_path):
    import functools
    import io
    import json as jsonlib

    import httpx
    from PIL import Image

    import fairwarn.cli as cli
    from fairwarn.ai import request_ai

    monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    buffer = io.BytesIO()
    Image.new("RGB", (90, 30), (250, 5, 5)).save(buffer, format="PNG")
    (tmp_path / "logo.png").write_bytes(buffer.getvalue())
    brand_path = tmp_path / "distinct.yaml"
    brand_path.write_text(
        "name: 'Distinct Agency Name'\n"
        "contact_url: https://distinct.example/contact\n"
        "cta_label: 'Distinct CTA'\n"
        "logo_path: logo.png\n"
        "footer_text: 'Distinct footer line'\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("FAIRWARN_AI_BASE_URL", "https://provider.example/v1")
    monkeypatch.setenv("FAIRWARN_AI_MODEL", "model")
    monkeypatch.setenv("FAIRWARN_AI_API_KEY", "configured-secret")
    payloads = []

    def handle(request):
        payloads.append(jsonlib.loads(request.content))
        content = jsonlib.dumps({"business_context": "Context", "outreach": "Draft"})
        return httpx.Response(
            200, json={"choices": [{"message": {"content": content}, "finish_reason": "stop"}]}
        )

    monkeypatch.setattr(
        cli,
        "request_ai",
        functools.partial(
            request_ai,
            resolver=lambda *args, **kwargs: ("8.8.8.8",),
            transport_factory=lambda **kwargs: httpx.MockTransport(handle),
        ),
    )
    branded = tmp_path / "branded.html"
    plain = tmp_path / "plain.html"
    first_draft = tmp_path / "first.txt"
    second_draft = tmp_path / "second.txt"
    argv = ["scan", "example.com", "--ai", "--outreach-output"]
    assert (
        main([*argv, str(first_draft), "--output", str(branded), "--brand", str(brand_path)]) == 0
    )
    branded_html = branded.read_text(encoding="utf-8")
    assert main([*argv, str(second_draft), "--output", str(plain)]) == 0
    plain_html = plain.read_text(encoding="utf-8")

    # The branded values rendered, but only in HTML, and the provider request
    # is byte-identical with and without them.
    for value in (
        "Distinct Agency Name",
        "Distinct CTA",
        "Distinct footer line",
        "https://distinct.example/contact",
        "data:image/png;base64,",
    ):
        assert value in branded_html
        assert value not in plain_html
    assert payloads[0] == payloads[1]
    secrets = ("Distinct", "distinct.example", "data:image", "logo.png", "distinct.yaml")
    for secret in secrets:
        assert secret not in str(payloads[0])
        assert secret not in first_draft.read_text(encoding="utf-8")

    saved = tmp_path / "report.json"
    assert main(["scan", "example.com", "--format", "json", "--output", str(saved)]) == 0
    saved_text = saved.read_text(encoding="utf-8")
    for secret in secrets:
        assert secret not in saved_text


@pytest.mark.parametrize("command", ["scan", "diff"])
def test_pdf_binary_stdout_and_threshold(command, monkeypatch, capsysbinary):
    import fairwarn.cli as cli

    def render(html, *, logo):
        assert "@page" in html
        assert logo is None
        return b"%PDF-fixture\x00\xff"

    monkeypatch.setattr(cli, "require_pdf_renderer", lambda: render)
    monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    if command == "scan":
        args = ["scan", "example.com"]
    else:
        args = ["diff", str(FIXTURES / "v0.1.1-before.json"), str(FIXTURES / "v0.1.1-after.json")]
    assert main([*args, "--format", "pdf", "--output", "-", "--fail-on", "low"]) == 1
    assert capsysbinary.readouterr().out == b"%PDF-fixture\x00\xff"


@pytest.mark.parametrize("command", ["scan", "diff"])
@pytest.mark.parametrize("protected", ["brand", "logo", "prices", "report"])
def test_pdf_protects_local_inputs(command, protected, monkeypatch, tmp_path, capsys):
    import fairwarn.cli as cli

    def forbidden(*args, **kwargs):
        pytest.fail("Scan, render or write ran despite an input collision")

    monkeypatch.setattr(cli, "require_pdf_renderer", lambda: forbidden)
    monkeypatch.setattr(cli, "collect_snapshot", forbidden)
    monkeypatch.setattr(cli, "write_report", forbidden)
    brand, logo = write_brand_files(tmp_path)
    prices = tmp_path / "prices.yaml"
    prices.write_text("currency: USD\npackages: {}\n", encoding="utf-8")
    before = FIXTURES / "v0.1.1-before.json"
    after = tmp_path / "after.json"
    shutil.copyfile(FIXTURES / "v0.1.1-after.json", after)

    destination = tmp_path / "alias.pdf"
    source = {"brand": brand, "logo": logo, "prices": prices, "report": after}[protected]
    destination.hardlink_to(source)
    original = source.read_bytes()
    args = (
        ["scan", "http://example.com:80", "--baseline", str(after)]
        if command == "scan"
        else ["diff", str(before), str(after)]
    )
    args += ["--format", "pdf", "--brand", str(brand), "--prices", str(prices)]
    assert main([*args, "--output", str(destination)]) == 2
    assert "would overwrite input" in capsys.readouterr().err
    assert source.read_bytes() == destination.read_bytes() == original


def test_pdf_renders_ai_context_and_writes_outreach(monkeypatch, tmp_path):
    import fairwarn.cli as cli
    from fairwarn.ai import AiSettings, AiText

    def render(html, *, logo):
        assert "Review checkout exposure" in html
        return b"%PDF-fixture"

    def ai(settings, summary):
        assert summary.outreach_requested
        return AiText("Review checkout exposure", "Discuss the report this week.")

    monkeypatch.setattr(cli, "require_pdf_renderer", lambda: render)
    monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    monkeypatch.setattr(cli, "load_ai_settings", lambda *args: AiSettings("local", "model"))
    monkeypatch.setattr(cli, "request_ai", ai)
    pdf, outreach = tmp_path / "report.pdf", tmp_path / "draft.txt"
    assert (
        main(
            [
                "scan",
                "example.com",
                "--format",
                "pdf",
                "--ai",
                "--output",
                str(pdf),
                "--outreach-output",
                str(outreach),
            ]
        )
        == 0
    )
    assert pdf.read_bytes() == b"%PDF-fixture"
    assert "Discuss the report this week." in outreach.read_text(encoding="utf-8")
