"""Guard tests enforcing Fairwarn's passive-only invariant."""

from __future__ import annotations

from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src" / "fairwarn"

FORBIDDEN_PROBED_PATHS = (
    "/wp-admin",
    "/wp-login.php",
    "/xmlrpc.php",
    "/.git",
    "/.env",
    "/.htaccess",
    "/readme.html",
    "/phpmyadmin",
    "/server-status",
    "/backup.zip",
    "/config.php",
)


def _iter_source_files() -> list[Path]:
    assert SRC_DIR.is_dir(), f"Expected source directory at {SRC_DIR}"
    return [path for path in SRC_DIR.rglob("*") if path.is_file()]


def test_no_hardcoded_probed_paths_in_source() -> None:
    violations: list[str] = []

    for path in _iter_source_files():
        content = path.read_text(encoding="utf-8", errors="ignore").lower()
        rel_path = path.relative_to(SRC_DIR)
        for forbidden in FORBIDDEN_PROBED_PATHS:
            if forbidden in content:
                violations.append(f"{rel_path}: contains forbidden path probe {forbidden!r}")

    assert not violations, "Passive-only violation(s):\n" + "\n".join(violations)


def test_no_wordlist_files_in_source() -> None:
    violations = [
        str(path.relative_to(SRC_DIR))
        for path in _iter_source_files()
        if "wordlist" in path.name.lower()
    ]

    assert not violations, f"Unexpected wordlist file(s) in src/fairwarn: {violations}"
