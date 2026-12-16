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
