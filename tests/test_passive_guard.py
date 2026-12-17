"""Guard tests enforcing Fairwarn's passive-only invariant."""

from __future__ import annotations

from pathlib import Path

import pytest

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


def test_collector_and_provider_keep_separate_connections(monkeypatch, caplog):
    import logging

    from test_collector import fake_network

    from fairwarn.ai import AiSettings, AiSummary, AiText, request_ai
    from fairwarn.collector.http_client import fetch_passive_get

    key = "secret-for-provider"
    body = (
        b'{"choices":[{"finish_reason":"stop","message":{"content":'
        b'"{\\"business_context\\":\\"Context\\",\\"outreach\\":null}"}}]}'
    )
    provider = (
        b"HTTP/1.1 200 OK\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\nX-Provider-Diagnostic: "
        + key.encode()
        + b"\r\n\r\n"
        + body
    )
    target = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    events = fake_network(monkeypatch, [target, provider], ["8.8.8.8", "1.1.1.1"])
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8888")
    monkeypatch.setenv("SSL_CERT_FILE", "/missing")
    with caplog.at_level(logging.DEBUG):
        assert fetch_passive_get("https://target.example/").status_code == 200
        assert request_ai(
            AiSettings("https://provider.example/v1", "model", key),
            AiSummary("target.example", (), (), False),
        ) == AiText("Context")
    assert [item for item in events if item[0] != "send"] == [
        ("resolve", "target.example", 443),
        ("connect", ("8.8.8.8", 443)),
        ("sni", "target.example"),
        ("resolve", "provider.example", 443),
        ("connect", ("1.1.1.1", 443)),
        ("sni", "provider.example"),
    ]
    writes = [item[1] for item in events if item[0] == "send"]
    assert writes[0].startswith(b"GET / HTTP/1.1\r\n") and key.encode() not in writes[0]
    assert writes[1].startswith(b"POST /v1/chat/completions HTTP/1.1\r\n")
    assert b"Host: provider.example" in writes[1] and key.encode() in writes[1]
    assert key not in caplog.text and "provider.example" not in caplog.text


def test_local_provider_transport_uses_ipv4_loopback_without_dns(monkeypatch):
    import socket

    from test_collector import FakeSocket

    from fairwarn.ai import AiSettings, AiSummary, request_ai
    from fairwarn.errors import AiUnavailableError

    events = []

    def socket_factory(family, kind):
        assert (family, kind) == (socket.AF_INET, socket.SOCK_STREAM)
        return FakeSocket(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n", events)

    monkeypatch.setattr(socket, "socket", socket_factory)
    with pytest.raises(AiUnavailableError):
        request_ai(
            AiSettings("http://localhost:1234/v1", "model", "unused-key"),
            AiSummary("target.example", (), (), False),
        )
    assert events[0] == ("connect", ("127.0.0.1", 1234))
    assert b"Host: localhost:1234" in events[1][1]
    assert b"Authorization:" not in events[1][1]
