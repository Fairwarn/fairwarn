import socket

import pytest

from fairwarn.collector import net_guard
from fairwarn.collector.net_guard import (
    extract_apex_domain,
    normalize_target_url,
    resolve_and_validate_public_ips,
)
from fairwarn.errors import ScanInputError, SsrfBlockedError

BLOCKED_IPS = (
    "127.0.0.1",
    "::1",
    "::ffff:127.0.0.1",
    "192.168.1.1",
    "172.16.0.1",
    "10.0.0.1",
    "100.64.0.1",
    "169.254.169.254",
    "192.0.2.1",
    "224.0.0.1",
    "ff02::1",
)


@pytest.mark.parametrize("address", BLOCKED_IPS)
def test_rejects_literal_and_dns_answer(address: str) -> None:
    authority = f"[{address}]" if ":" in address else address
    with pytest.raises(SsrfBlockedError):
        normalize_target_url(f"https://{authority}")

    def resolve(host, port, family, socktype):
        assert (host, port, family, socktype) == (
            "example.com",
            443,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM,
        )
        return [
            (socket.AF_INET, socktype, 0, "", ("8.8.8.8", port)),
            (family, socktype, 0, "", (address, port)),
        ]

    with pytest.raises(SsrfBlockedError):
        resolve_and_validate_public_ips("example.com", 443, resolver=resolve)


def test_unwraps_mapped_public_address() -> None:
    assert resolve_and_validate_public_ips("::ffff:8.8.8.8", 443) == ("8.8.8.8",)


@pytest.mark.parametrize("url", ["https://example.com:8080", "example.com:0", "https://user@host"])
def test_blocks_ports_and_credentials(url: str) -> None:
    with pytest.raises(SsrfBlockedError):
        normalize_target_url(url)


@pytest.mark.parametrize(
    "url", ["ftp://example.com", "https://", "http://host:bogus", "http://x\ny"]
)
def test_rejects_invalid_targets(url: str) -> None:
    with pytest.raises(ScanInputError):
        normalize_target_url(url)


@pytest.mark.parametrize(
    ("url", "normalized", "host", "apex"),
    [
        ("Example.COM", "https://example.com/", "example.com", "example.com"),
        (
            "http://Shop.example.co.uk/a//./b?x=%2f&x=+#frag",
            "https://shop.example.co.uk/a//./b?x=%2f&x=+",
            "shop.example.co.uk",
            "example.co.uk",
        ),
        ("shop.unknown/path?", "https://shop.unknown/path?", "shop.unknown", None),
        (
            "example.com/next?return=https://else.example",
            "https://example.com/next?return=https://else.example",
            "example.com",
            "example.com",
        ),
        ("https://[2001:4860::1]/", "https://[2001:4860::1]/", "2001:4860::1", None),
    ],
)
def test_normalizes_target(url: str, normalized: str, host: str, apex: str | None) -> None:
    assert normalize_target_url(url) == (normalized, host, apex)


def test_public_suffix_alone_has_no_apex() -> None:
    assert extract_apex_domain("co.uk") is None


def test_http_default_port_does_not_carry_to_https():
    assert normalize_target_url("http://example.com:80/p?q=1")[0] == "https://example.com/p?q=1"


@pytest.mark.parametrize(
    ("host", "apex"),
    [
        ("httpbin.org", "httpbin.org"),
        ("www.gov.uk", "gov.uk"),
        ("www.bbc.co.uk", "bbc.co.uk"),
        ("unknown.invalidtld", None),
    ],
)
def test_apex_uses_icann_suffixes_and_institutional_www_parent(host, apex):
    assert extract_apex_domain(host) == apex


def test_resolver_failures_carry_typed_breaker_codes() -> None:
    import socket as socket_module

    from fairwarn.errors import ScanNetworkError

    def unknown(host, port, family, socktype):
        raise socket_module.gaierror(socket_module.EAI_NONAME, "Name or service not known")

    with pytest.raises(ScanNetworkError) as raised:
        resolve_and_validate_public_ips("missing.example", 443, resolver=unknown)
    assert raised.value.failure_code == "dns_no_address"

    def servfail(host, port, family, socktype):
        raise socket_module.gaierror(socket_module.EAI_AGAIN, "Temporary failure")

    with pytest.raises(ScanNetworkError) as raised:
        resolve_and_validate_public_ips("flaky.example", 443, resolver=servfail)
    assert raised.value.failure_code == "dns_failure"

    def empty(host, port, family, socktype):
        return []

    with pytest.raises(ScanNetworkError) as raised:
        resolve_and_validate_public_ips("empty.example", 443, resolver=empty)
    assert raised.value.failure_code == "dns_no_address"


def test_resolver_timeout_is_classified_dns_timeout(monkeypatch) -> None:
    import time as time_module

    from fairwarn.errors import ScanNetworkError

    def slow(host, port, family, socktype):
        time_module.sleep(0.3)
        return [(socket.AF_INET, socktype, 0, "", ("8.8.8.8", port))]

    monkeypatch.setattr("fairwarn.collector.net_guard.socket.getaddrinfo", slow)
    with pytest.raises(ScanNetworkError) as raised:
        net_guard._resolve_with_timeout("slow.example", 443, 0.05)
    assert raised.value.failure_code == "dns_timeout"
