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


def test_wave_one_stays_within_passive_dns_and_homepage_requests(monkeypatch):
    import dns.flags
    import dns.resolver
    from test_collector import fake_network

    from fairwarn.checks.registry import evaluate_checks
    from fairwarn.collector import collect_snapshot
    from fairwarn.models import TlsInfo

    host = "www.example.com"
    body = (
        b'<meta name="generator" content="WordPress 5.8">'
        b'<script src="https://cdn.net/resource"></script>'
        b'<form action="http://other.net/submit"></form>'
    )
    homepage = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n\r\n"
        + body
    )
    probe = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    network = fake_network(monkeypatch, [homepage, probe])
    queries = []
    resolvers = []

    class Resolver:
        def __init__(self):
            self.edns = None
            resolvers.append(self)

        def use_edns(self, *, edns, ednsflags):
            self.edns = (edns, ednsflags)

        def resolve(self, name, kind, *, lifetime, search):
            assert 0 < lifetime <= 5
            assert search is False
            queries.append((name, kind, self.edns))
            raise dns.resolver.NoAnswer

    monkeypatch.setattr(dns.resolver, "Resolver", Resolver)
    snapshot = collect_snapshot(
        host, tls_inspector=lambda *a, **kw: TlsInfo("TLSv1.3", None, host, (), True, None)
    )
    run = evaluate_checks(snapshot)
    assert {item.id for item in run.findings} >= {
        "missing-caa",
        "missing-dnssec",
        "missing-sri",
        "missing-permissions-policy",
        "insecure-form-action",
    }
    assert queries == [
        *((host, kind, None) for kind in ("A", "AAAA", "MX", "TXT", "CAA")),
        ("example.com", "CAA", None),
        ("example.com", "TXT", None),
        ("_dmarc.example.com", "TXT", None),
        ("example.com.", "DNSKEY", (0, dns.flags.DO)),
    ]
    assert len(resolvers) == 2
    assert [event for event in network if event[0] == "connect"] == [
        ("connect", ("8.8.8.8", 443)),
        ("connect", ("8.8.8.8", 80)),
    ]
    assert [event[1].split(b"\r\n", 1)[0] for event in network if event[0] == "send"] == [
        b"GET / HTTP/1.1",
        b"GET / HTTP/1.1",
    ]


def test_docker_smoke_only_uses_local_targets() -> None:
    script = (SRC_DIR.parents[1] / "scripts/docker-smoke").read_text()
    assert [word for word in script.split() if "https://" in word] == [
        "https://private.fairwarn.test"
    ]
    assert "tests/fixtures" in script


# --- pack modules stay inside the passive boundary -------------------------


PACK_MODULE_IMPORTS = {
    "checks/packs.py": frozenset(
        {
            "json",
            "dataclasses",
            "typing",
            "urllib.parse",
            "fairwarn.checks",
            "fairwarn.checks.headers",
            "fairwarn.checks.page",
            "fairwarn.config",
            "fairwarn.models",
        }
    ),
    "pack_loader.py": frozenset(
        {
            "hashlib",
            "re",
            "collections.abc",
            "dataclasses",
            "pathlib",
            "typing",
            "yaml",
            "yaml.error",
            "fairwarn.checks.packs",
            "fairwarn.config",
            "fairwarn.errors",
            "fairwarn.models",
            "fairwarn.output",
        }
    ),
}


def test_pack_modules_import_only_their_declared_modules() -> None:
    import ast

    for rel_path, allowed in PACK_MODULE_IMPORTS.items():
        source = (SRC_DIR / rel_path).read_text(encoding="utf-8")
        imported = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imported.add(node.module)
        stray = sorted(imported - allowed)
        assert not stray, f"{rel_path} imports outside its allowlist: {stray}"


def test_no_catalog_id_starts_with_custom() -> None:
    from fairwarn.checks.registry import load_catalog

    custom = [check_id for check_id in load_catalog() if check_id.startswith("custom-")]
    assert not custom, f"catalog IDs collide with the pack namespace: {custom}"


def test_request_log_identical_with_and_without_100_pack_checks(monkeypatch, tmp_path):
    import dns.flags
    import dns.resolver
    from test_collector import fake_network
    from test_packs import one_check, pack_yaml

    from fairwarn import cli
    from fairwarn.checks.registry import evaluate_checks
    from fairwarn.collector import collect_snapshot
    from fairwarn.models import TlsInfo

    host = "www.example.com"
    body = b"<html><body><p>Hello</p></body></html>"
    homepage = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n\r\n"
        + body
    )
    probe = b"HTTP/1.1 301 Moved Permanently\r\nContent-Length: 0\r\n\r\n"
    leaf = (
        "        - subject: html_meta\n"
        "          name: topic\n"
        "          matcher: contains\n"
        "          value: nothing\n"
    )
    when = "    when:\n      all:\n" + leaf * 8
    checks = "".join(one_check(f"check-{number}", when) for number in range(25))
    args = []
    for namespace in ("site0", "site1", "site2", "site3"):
        path = tmp_path / f"{namespace}.yaml"
        path.write_text(pack_yaml(checks, namespace))
        args.extend(["--pack", str(path)])

    def collect(target):
        return collect_snapshot(
            target, tls_inspector=lambda *a, **kw: TlsInfo("TLSv1.3", None, host, (), True, None)
        )

    monkeypatch.setattr(cli, "collect_snapshot", collect)

    def collect_and_evaluate(runs_with_packs):
        queries_seen = []
        network = fake_network(monkeypatch, [homepage, probe])

        class Resolver:
            def __init__(self):
                self.edns = None

            def use_edns(self, *, edns, ednsflags):
                self.edns = (edns, ednsflags)

            def resolve(self, name, kind, *, lifetime, search):
                queries_seen.append((name, kind))
                raise dns.resolver.NoAnswer

        monkeypatch.setattr(dns.resolver, "Resolver", Resolver)

        def evaluate(snap, packs):
            assert sum(len(pack.checks) for pack in packs) == (100 if runs_with_packs else 0)
            before_events = list(network)
            before_queries = list(queries_seen)
            run = evaluate_checks(snap, packs)
            assert network == before_events, "evaluation issued network requests"
            assert queries_seen == before_queries, "evaluation issued DNS queries"
            return run

        monkeypatch.setattr(cli, "evaluate_checks", evaluate)
        output = tmp_path / f"scan-{runs_with_packs}.json"
        scan = ["scan", host, "--format", "json", "--output", str(output)]
        assert cli.main(scan + (args if runs_with_packs else [])) == 0
        assert queries_seen and any(event[0] == "send" for event in network)
        return network, queries_seen

    baseline = collect_and_evaluate(runs_with_packs=False)
    assert collect_and_evaluate(runs_with_packs=True) == baseline
