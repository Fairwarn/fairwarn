"""Tests for the fairwarn CLI."""

from __future__ import annotations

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
    from fairwarn.models import Finding

    snapshot = SimpleNamespace(
        target_input="https://example.com",
        https=SimpleNamespace(final_url=None),
        http_probe=None,
        scanned_at_utc=datetime.now(UTC),
        collection_warnings=(),
    )
    finding = Finding("a", "A", "x", "high", "confirmed", "a", "b", "c", "d", (), "p")
    monkeypatch.setattr(cli, "collect_snapshot", lambda url: snapshot)
    monkeypatch.setattr(cli, "run_all_checks", lambda snapshot: (finding,))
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

    snapshot = SimpleNamespace(
        target_input="x",
        https=SimpleNamespace(final_url=None),
        http_probe=None,
        scanned_at_utc=datetime.now(UTC),
        collection_warnings=(),
    )
    monkeypatch.setattr(cli, "collect_snapshot", lambda url: snapshot)
    monkeypatch.setattr(cli, "run_all_checks", lambda snapshot: ())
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
