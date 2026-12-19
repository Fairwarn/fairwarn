import socket
import ssl
from datetime import UTC, datetime
from types import SimpleNamespace

import dns.exception
import dns.resolver
import httpx
import pytest

import fairwarn.collector as collector
from fairwarn.collector import dns_client, http_client, net_guard, tls_probe
from fairwarn.config import MAX_EVIDENCE_CHARS, TOTAL_SCAN_TIMEOUT_SECONDS
from fairwarn.errors import ScanDeadlineError, ScanInputError, ScanNetworkError, SsrfBlockedError
from fairwarn.models import DnsRecords, HttpHop, HttpResult, TlsInfo, sanitize_evidence

PUBLIC_IP = "8.8.8.8"
HOST = "shop.example.co.uk"
APEX = "example.co.uk"
EMPTY_DNS = DnsRecords((), (), (), (), (), (), (), ())


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail(f"Unexpected network call: {args!r} {kwargs!r}")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected)
    monkeypatch.setattr(socket, "socket", unexpected)
    monkeypatch.setattr(dns.resolver, "Resolver", unexpected)


class FakeSocket:
    def __init__(self, response: bytes, events: list) -> None:
        self.response = response
        self.events = events

    def connect(self, address):
        self.events.append(("connect", address))

    def settimeout(self, timeout):
        assert timeout > 0

    def send(self, data):
        self.events.append(("send", bytes(data)))
        return len(data)

    def recv(self, length):
        data, self.response = self.response[:length], self.response[length:]
        return data

    def close(self):
        pass

    def fileno(self):
        return -1

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def fake_network(monkeypatch, responses, addresses=None):
    events = []
    pending = iter(responses)
    ips = iter(addresses) if addresses is not None else None

    def resolve(host, port, family, socktype):
        events.append(("resolve", host, port))
        address = next(ips) if ips is not None else PUBLIC_IP
        return [(socket.AF_INET, socktype, 0, "", (address, port))]

    def new_socket(family, kind):
        assert family == socket.AF_INET
        assert kind == socket.SOCK_STREAM
        return FakeSocket(next(pending), events)

    def wrap(context, sock, *, server_hostname):
        events.append(("sni", server_hostname))
        return sock

    monkeypatch.setattr(net_guard.socket, "getaddrinfo", resolve)
    monkeypatch.setattr(net_guard.socket, "socket", new_socket)
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", wrap)
    return events


def test_gets_only_authorized_paths_and_pins_each_hop(monkeypatch):
    target = f"https://{HOST}/a//./page?x=%2f&x=+"
    redirected_host = "other.example.co.uk"
    responses = [
        (
            b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nSet-Cookie: no=forward\r\n"
            b"Location: https://other.example.co.uk/a//./next?z=%2b\r\n\r\n"
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 34\r\nSet-Cookie: a=one\r\n"
            b"Set-Cookie: a=two\r\n\r\n<script src='/reference'></script>"
        ),
    ]
    events = fake_network(monkeypatch, responses, [PUBLIC_IP, "1.1.1.1"])
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:4444")
    monkeypatch.setenv("SSL_CERT_FILE", "/missing")
    original_client = httpx.Client

    def client(**kwargs):
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        return original_client(**kwargs)

    monkeypatch.setattr(http_client.httpx, "Client", client)
    result = http_client.fetch_passive_get(target, max_bytes=8)
    assert result.status_code == 200
    assert result.body_text == "<script "
    assert result.body_truncated
    assert result.set_cookies == ("a=one", "a=two")
    assert [event for event in events if event[0] != "send"] == [
        ("resolve", HOST, 443),
        ("connect", (PUBLIC_IP, 443)),
        ("sni", HOST),
        ("resolve", redirected_host, 443),
        ("connect", ("1.1.1.1", 443)),
        ("sni", redirected_host),
    ]
    requests = [event[1] for event in events if event[0] == "send"]
    assert len(requests) == 2
    assert requests[0].startswith(b"GET /a//./page?x=%2f&x=+ HTTP/1.1\r\n")
    assert requests[1].startswith(b"GET /a//./next?z=%2b HTTP/1.1\r\n")
    for request, host in zip(requests, [HOST, redirected_host], strict=True):
        assert f"Host: {host}\r\n".encode() in request
        assert b"Accept-Encoding: identity\r\n" in request
        assert b"Cookie:" not in request


@pytest.mark.parametrize(
    ("location", "error"),
    [
        ("https://user@public.example/", SsrfBlockedError),
        ("//user@public.example/", SsrfBlockedError),
        ("https://public.example:444/", SsrfBlockedError),
        ("http://169.254.169.254/", SsrfBlockedError),
        ("file:///tmp/file", ScanInputError),
        ("https:///path", ScanInputError),
        ("/rebinding", SsrfBlockedError),
    ],
)
def test_rejects_redirect_before_connecting(monkeypatch, location, error):
    responses = [f"HTTP/1.1 302 Found\r\nLocation: {location}\r\n\r\n".encode()]
    events = fake_network(monkeypatch, responses, [PUBLIC_IP, "127.0.0.1"])
    with pytest.raises(error):
        http_client.fetch_passive_get(f"http://{HOST}/path")
    assert [event for event in events if event[0] == "connect"] == [("connect", (PUBLIC_IP, 80))]


def test_redirect_limit_counts_hops(monkeypatch):
    response = b"HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n"
    events = fake_network(monkeypatch, [response] * 2)
    result = http_client.fetch_passive_get(f"http://{HOST}/", max_hops=1)
    assert len(result.hops) == 2
    assert result.error == "Redirect limit reached"
    assert result.final_url is None
    assert result.status_code == 302
    assert sum(event[0] == "connect" for event in events) == 2


def test_does_not_decompress_server_body(monkeypatch):
    fake_network(
        monkeypatch,
        [b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nContent-Encoding: gzip\r\n\r\n"],
    )
    result = http_client.fetch_passive_get(f"http://{HOST}/")
    assert result.status_code == 200
    assert result.body_text == ""
    assert "unsupported content encoding" in result.error


@pytest.mark.parametrize("apex", [APEX, HOST, None])
def test_dns_queries_and_error_keys(monkeypatch, apex):
    calls = []

    def resolve(name, kind, *, lifetime, search):
        assert 0 < lifetime <= 5
        assert search is False
        calls.append((name, kind))
        if name.startswith("_dmarc."):
            raise dns.resolver.NoNameservers("SERVFAIL")
        if kind == "TXT":
            raise dns.exception.Timeout
        if kind == "MX":
            raise dns.resolver.NXDOMAIN
        if kind == "A":
            return [SimpleNamespace(to_text=lambda: PUBLIC_IP)]
        raise dns.resolver.NoAnswer

    monkeypatch.setattr(
        dns.resolver,
        "Resolver",
        lambda: SimpleNamespace(resolve=resolve, use_edns=lambda **kwargs: None),
    )
    records = dns_client.query_dns(HOST, apex)
    expected = [(HOST, kind) for kind in ("A", "AAAA", "MX", "TXT", "CAA")]
    if apex == APEX:
        expected.append((APEX, "CAA"))
    errors = [("txt", "timeout")]
    if apex:
        if apex != HOST:
            expected.append((apex, "TXT"))
        expected.append((f"_dmarc.{apex}", "TXT"))
        errors += [("apex_txt", "timeout"), ("dmarc_txt", "SERVFAIL")]
    expected.append((f"{APEX}.", "DNSKEY"))
    assert calls == expected
    assert records.a == (PUBLIC_IP,)
    assert records.mx == ()
    assert records.errors == tuple(errors)


def test_dns_joins_txt_fragments_and_reuses_apex(monkeypatch):
    def resolve(name, kind, **kwargs):
        if kind == "DNSKEY":
            raise dns.resolver.NoAnswer
        if kind == "TXT":
            return [SimpleNamespace(strings=(b"v=spf1", b" -all"))]
        return []

    monkeypatch.setattr(
        dns.resolver,
        "Resolver",
        lambda: SimpleNamespace(resolve=resolve, use_edns=lambda **kwargs: None),
    )
    records = dns_client.query_dns(HOST, HOST)
    assert records.apex_txt == records.txt == ("v=spf1 -all",)


def test_dns_resolver_configuration_error_is_partial_coverage(monkeypatch):
    def missing_resolver():
        raise dns.resolver.NoResolverConfiguration("no nameservers")

    monkeypatch.setattr(dns.resolver, "Resolver", missing_resolver)
    records = dns_client.query_dns(HOST, APEX)
    assert records.a == records.apex_txt == records.dmarc_txt == ()
    assert dict(records.errors)["apex_txt"] == "no nameservers"
    assert dict(records.errors)["dmarc_txt"] == "no nameservers"


def test_tls_fallback_stays_pinned(monkeypatch):
    events = fake_network(monkeypatch, [b"", b""])

    def wrap(context, sock, *, server_hostname):
        events.append(("sni", server_hostname))
        if context.verify_mode == ssl.CERT_REQUIRED:
            error = ssl.SSLCertVerificationError("expired")
            error.verify_message = "certificate has expired"
            error.verify_code = 10
            raise error
        return sock

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", wrap)
    monkeypatch.setattr(FakeSocket, "version", lambda self: "TLSv1.3", raising=False)
    monkeypatch.setattr(
        tls_probe,
        "_decode_peer_cert",
        lambda sock: {
            "notAfter": "Dec 16 12:00:00 2025 GMT",
            "subject": ((("commonName", "fallback.example"),),),
            "subjectAltName": (("DNS", "*.example.co.uk"),),
        },
    )
    tls = tls_probe.inspect_tls(HOST, validated_ip=PUBLIC_IP)
    assert tls == TlsInfo(
        "TLSv1.3",
        datetime(2025, 12, 16, 12, tzinfo=UTC),
        "fallback.example",
        ("*.example.co.uk",),
        True,
        "Certificate verification failed: certificate has expired",
        10,
        "certificate has expired",
    )
    assert events == [("connect", (PUBLIC_IP, 443)), ("sni", HOST)] * 2


def test_initial_https_and_tls_share_ip_and_http_rebind_is_blocked(monkeypatch):
    payload = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    events = fake_network(monkeypatch, [b"", payload], [PUBLIC_IP, "127.0.0.1"])
    monkeypatch.setattr(FakeSocket, "version", lambda self: "TLSv1.3", raising=False)
    monkeypatch.setattr(
        FakeSocket, "getpeercert", lambda self: {"subjectAltName": (("DNS", HOST),)}, raising=False
    )
    with pytest.raises(SsrfBlockedError):
        collector.collect_snapshot(HOST, dns_resolver=lambda *args: EMPTY_DNS)
    assert [event for event in events if event[0] != "send"] == [
        ("resolve", HOST, 443),
        ("connect", (PUBLIC_IP, 443)),
        ("sni", HOST),
        ("connect", (PUBLIC_IP, 443)),
        ("sni", HOST),
        ("resolve", HOST, 80),
    ]


def test_snapshot_preserves_http_probe_and_keeps_certificate_observation(monkeypatch):
    fake_network(monkeypatch, [])
    target = "https://host.unknown/page?a=%2f&b=+"
    checked_urls = []

    def fetch(url, **kwargs):
        checked_urls.append(url)
        return HttpResult(url, None, None, (), (), "", False, (), "connection failed")

    info = TlsInfo("TLSv1.3", None, "other.example", (), False, "certificate mismatch")
    when = datetime(2026, 12, 16, tzinfo=UTC)
    result = collector.collect_snapshot(
        target,
        now=lambda: when,
        dns_resolver=lambda *args: DnsRecords((), (), (), (), (), (), (), (("txt", "timeout"),)),
        http_fetcher=fetch,
        tls_inspector=lambda *args, **kwargs: info,
    )
    assert checked_urls == [target, "http://host.unknown/page?a=%2f&b=+"]
    assert result.scanned_at_utc == when
    assert result.tls == info
    assert result.apex_domain is None
    assert any("No known public suffix" in warning for warning in result.collection_warnings)
    assert "DNS txt: timeout" in result.collection_warnings
    assert "HTTP probe: connection failed" in result.collection_warnings


def test_network_error_when_all_connections_fail(monkeypatch):
    fake_network(monkeypatch, [])

    def fetch(url, **kwargs):
        return HttpResult(url, None, None, (), (), "", False, (), "connection failed")

    with pytest.raises(ScanNetworkError):
        collector.collect_snapshot(
            HOST,
            dns_resolver=lambda *args: EMPTY_DNS,
            http_fetcher=fetch,
            tls_inspector=lambda *args, **kwargs: TlsInfo(None, None, None, (), None, "timeout"),
        )


def test_shared_scan_deadline(monkeypatch):
    spent = 0
    budgets = []

    def resolve(host, port, timeout, *, clock, pacer):
        nonlocal spent
        budgets.append(timeout)
        spent += 5
        return (PUBLIC_IP,)

    def query(host, apex_domain, timeout):
        nonlocal spent
        budgets.append(timeout)
        spent += 5
        return EMPTY_DNS

    def tls(host, *, validated_ip, port, timeout):
        nonlocal spent
        assert validated_ip == PUBLIC_IP
        budgets.append(timeout)
        spent += 10
        return TlsInfo("TLSv1.3", None, None, (), True, None)

    def http(url, *, timeout, **kwargs):
        nonlocal spent
        assert url.startswith("https://")
        budgets.append(timeout)
        spent += 10
        return HttpResult(url, url, 200, (), (), "", False, (HttpHop(url, 200, None),), None)

    monkeypatch.setattr(collector, "_resolve_with_timeout", resolve)
    with pytest.raises(ScanDeadlineError):
        collector.collect_snapshot(
            HOST,
            dns_resolver=query,
            http_fetcher=http,
            tls_inspector=tls,
            clock=lambda: spent,
        )
    assert spent == TOTAL_SCAN_TIMEOUT_SECONDS == 30
    assert budgets == [5, 5, 10, 10]


def test_sanitize_evidence():
    controls = "".join(map(chr, [*range(9), *range(11, 32), 127]))
    bidi = "".join(map(chr, [*range(0x202A, 0x202F), *range(0x2066, 0x206A)]))
    assert sanitize_evidence(f"a{controls}\n\t{bidi}b") == "a\n\tb"
    assert sanitize_evidence("a" * MAX_EVIDENCE_CHARS) == "a" * MAX_EVIDENCE_CHARS
    truncated = sanitize_evidence("a" * (MAX_EVIDENCE_CHARS + 1))
    assert truncated.endswith("… (truncated)")
    assert len(truncated) == MAX_EVIDENCE_CHARS


def test_missing_der_certificate_is_handled():
    with pytest.raises(ValueError, match="did not provide"):
        tls_probe._decode_peer_cert(SimpleNamespace(getpeercert=lambda **kwargs: None))


def test_https_default_port_does_not_carry_to_http_probe(monkeypatch):
    monkeypatch.setattr(collector, "_resolve_with_timeout", lambda *args, **kwargs: (PUBLIC_IP,))
    urls = []

    def fetch(url, **kwargs):
        urls.append(url)
        return HttpResult(url, url, 200, (), (), "", False, (HttpHop(url, 200, None),), None)

    collector.collect_snapshot(
        "https://example.com:443/p?q=1",
        dns_resolver=lambda *args: EMPTY_DNS,
        tls_inspector=lambda *args, **kwargs: TlsInfo("TLSv1.3", None, None, (), True, None),
        http_fetcher=fetch,
    )
    assert urls == ["https://example.com:443/p?q=1", "http://example.com/p?q=1"]


@pytest.mark.parametrize("status", [403, 429, 503])
@pytest.mark.parametrize("https_status", [None, 200, "blocked"])
def test_snapshot_warns_about_blocked_responses(monkeypatch, status, https_status):
    fake_network(monkeypatch, [])

    def fetch(url, **kwargs):
        code = status if url.startswith("http:") or https_status == "blocked" else https_status
        if code is None:
            return HttpResult(url, None, None, (), (), "", False, (), "Connection refused")
        return HttpResult(url, url, code, (), (), "", False, (HttpHop(url, code, None),), None)

    result = collector.collect_snapshot(
        HOST,
        dns_resolver=lambda *args: EMPTY_DNS,
        http_fetcher=fetch,
        tls_inspector=lambda *args, **kwargs: TlsInfo("TLSv1.3", None, HOST, (), True, None),
    )
    warnings = " ".join(result.collection_warnings)
    assert f"HTTP probe returned HTTP {status} (likely WAF or bot block)" in warnings
    assert (f"HTTPS returned HTTP {status}" in warnings) is (https_status == "blocked")
    assert ("homepage header, cookie, and page checks were skipped" in warnings.lower()) is (
        https_status != 200
    )


@pytest.mark.parametrize(
    ("host", "apex"),
    [
        ("www.gov.uk", "gov.uk"),
        ("www.bbc.co.uk", "bbc.co.uk"),
        ("httpbin.org", "httpbin.org"),
        ("unknown.invalidtld", None),
    ],
)
def test_snapshot_queries_email_records_at_apex(monkeypatch, host, apex):
    fake_network(monkeypatch, [])
    calls = []

    def resolve(name, kind, **kwargs):
        if kind == "DNSKEY":
            raise dns.resolver.NoAnswer
        calls.append((name, kind))
        return []

    def fetch(url, **kwargs):
        return HttpResult(url, url, 200, (), (), "", False, (HttpHop(url, 200, None),), None)

    monkeypatch.setattr(
        dns.resolver,
        "Resolver",
        lambda: SimpleNamespace(resolve=resolve, use_edns=lambda **kwargs: None),
    )
    result = collector.collect_snapshot(
        host,
        http_fetcher=fetch,
        tls_inspector=lambda *args, **kwargs: TlsInfo("TLSv1.3", None, host, (), True, None),
    )
    assert result.apex_domain == apex
    expected = [(host, "TXT")]
    if apex:
        if apex != host:
            expected.append((apex, "TXT"))
        expected.append((f"_dmarc.{apex}", "TXT"))
    assert [(name, kind) for name, kind in calls if kind == "TXT"] == expected
    assert bool(result.collection_warnings) is (apex is None)


def test_duplicate_certificate_verification_warning_is_cleaned(monkeypatch):
    fake_network(monkeypatch, [])
    host = "info.cern.ch"
    reason = "certificate has expired"

    def fetch(url, **kwargs):
        if url.startswith("https:"):
            error = (
                f"[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: {reason}"
                " (_ssl.c:1029)"
            )
            return HttpResult(url, None, None, (), (), "", False, (), error)
        return HttpResult(url, url, 200, (), (), "", False, (HttpHop(url, 200, None),), None)

    result = collector.collect_snapshot(
        host,
        dns_resolver=lambda *args: EMPTY_DNS,
        http_fetcher=fetch,
        tls_inspector=lambda *args, **kwargs: TlsInfo(
            "TLSv1.3", None, host, (), True, f"Certificate verification failed: {reason}"
        ),
    )
    assert result.collection_warnings == (f"TLS: Certificate verification failed: {reason}",)


def synthetic_dns_answer(name, kind, owner=None, *, authenticated=False):
    response = dns.message.make_response(dns.message.make_query(name, kind))
    if authenticated:
        response.flags |= dns.flags.AD
    if owner:
        absolute = dns.name.from_text(name).to_text()
        if owner != absolute:
            response.answer.append(dns.rrset.from_text(absolute, 60, "IN", "CNAME", owner))
        rdata = '0 issue "example.com"' if kind == "CAA" else "257 3 8 AQID"
        response.answer.append(dns.rrset.from_text(owner, 60, "IN", kind, rdata))
    response = dns.message.from_wire(response.to_wire())
    question = response.question[0]
    return dns.resolver.Answer(question.name, question.rdtype, question.rdclass, response)


@pytest.mark.parametrize(
    ("outcome", "state", "reason"),
    [
        ("exact-owner", "answer", None),
        ("ad-nodata", "nodata", None),
        ("alias", "alias", "missing_observation"),
        ("nxdomain", "nxdomain", "missing_observation"),
        ("servfail", "error", "dns_error"),
        ("timeout", "error", "dns_error"),
    ],
)
def test_dnskey_query_state_uses_rrset_owner_and_ignores_ad(outcome, state, reason):
    from test_checks import snapshot

    from fairwarn.checks.registry import evaluate_checks

    def resolve(name, kind, **kwargs):
        if kind != "DNSKEY":
            raise dns.resolver.NoAnswer
        assert name == "example.co.uk."
        if outcome == "servfail":
            raise dns.resolver.NoNameservers("SERVFAIL")
        if outcome == "timeout":
            raise dns.exception.Timeout
        if outcome == "nxdomain":
            raise dns.resolver.NXDOMAIN
        owners = {"exact-owner": name, "alias": "elsewhere.net."}
        return synthetic_dns_answer(
            name, kind, owners.get(outcome), authenticated=outcome == "ad-nodata"
        )

    records = dns_client.query_dns(
        HOST,
        APEX,
        resolver_factory=lambda: SimpleNamespace(resolve=resolve, use_edns=lambda **kw: None),
    )
    assert records.dnskey_state == state
    assert bool(records.dnskey) is (outcome == "exact-owner")
    assert dict(records.errors).get("dnskey") == {"servfail": "SERVFAIL", "timeout": "timeout"}.get(
        outcome
    )
    run = evaluate_checks(snapshot(host=HOST, dns=records))
    assert run.check_coverage["missing-dnssec"].reason == reason
    emitted = [f.evidence for f in run.findings if f.id == "missing-dnssec"]
    assert emitted == (
        ["DNSKEY query for example.co.uk returned no DNSKEY answer."] if state == "nodata" else []
    )


def test_caa_accepts_answer_through_cname_at_original_query_name(monkeypatch):
    def resolve(name, kind, **kwargs):
        if kind != "CAA":
            raise dns.resolver.NoAnswer
        assert name == HOST
        return synthetic_dns_answer(name, kind, "elsewhere.net.")

    monkeypatch.setattr(
        dns.resolver,
        "Resolver",
        lambda: SimpleNamespace(resolve=resolve, use_edns=lambda **kw: None),
    )
    records = dns_client.query_dns(HOST, APEX)
    assert records.caa == ('0 issue "example.com"',)
    assert records.caa_state == "answer"


@pytest.mark.parametrize(
    ("answer", "expected_state", "expected_error"),
    [
        (dns.resolver.NoAnswer, "nodata", None),
        (dns.resolver.NXDOMAIN, "nxdomain", None),
        (dns.exception.Timeout, "error", "timeout"),
        (dns.resolver.NoNameservers("SERVFAIL"), "error", "SERVFAIL"),
    ],
)
def test_caa_collector_distinguishes_absence_from_lookup_failure(
    answer, expected_state, expected_error
):
    def resolve(name, kind, **kwargs):
        if kind == "CAA":
            raise answer
        raise dns.resolver.NoAnswer

    records = dns_client.query_dns(
        HOST,
        APEX,
        resolver_factory=lambda: SimpleNamespace(resolve=resolve, use_edns=lambda **kw: None),
    )
    assert records.caa_state == expected_state
    assert dict(records.errors).get("caa") == expected_error


@pytest.mark.parametrize("host", ["foo.unknownsuffix", "192.0.2.1", "co.uk"])
def test_dnskey_skips_hosts_without_registrable_names(host):
    from test_checks import snapshot

    from fairwarn.checks.registry import evaluate_checks

    def resolve(name, kind, **kwargs):
        assert kind != "DNSKEY"
        raise dns.resolver.NoAnswer

    records = dns_client.query_dns(
        host, None, resolver_factory=lambda: SimpleNamespace(resolve=resolve)
    )
    assert records.dnskey_state is None
    assert (
        evaluate_checks(snapshot(host=host, dns=records)).check_coverage["missing-dnssec"].reason
        == "no_apex"
    )


@pytest.mark.parametrize("spent", [4.5, 5])
def test_dnskey_stays_inside_shared_dns_deadline(spent):
    now = 0
    dnskey_lifetimes = []
    clients = []

    def resolve(name, kind, *, lifetime, search):
        nonlocal now
        if name == f"_dmarc.{APEX}":
            now += spent
        if kind == "DNSKEY":
            dnskey_lifetimes.append(lifetime)
        raise dns.resolver.NoAnswer

    def factory():
        client = SimpleNamespace(resolve=resolve, use_edns=lambda **kw: None)
        clients.append(client)
        return client

    records = dns_client.query_dns(HOST, APEX, resolver_factory=factory, clock=lambda: now)
    if spent < 5:
        assert dnskey_lifetimes == [0.5]
        assert records.dnskey_state == "nodata"
        assert len(clients) == 2
    else:
        assert dnskey_lifetimes == []
        assert records.dnskey_state == "error"
        assert dict(records.errors)["dnskey"] == "timeout"
        assert len(clients) == 1


def test_connect_failures_carry_typed_breaker_codes(monkeypatch):
    class RefusingSocket(FakeSocket):
        def __init__(self, error, events):
            super().__init__(b"", events)
            self.error = error

        def connect(self, address):
            self.events.append(("connect", address))
            raise self.error

    def resolve(host, port, family, socktype):
        return [(socket.AF_INET, socktype, 0, "", (PUBLIC_IP, port))]

    monkeypatch.setattr(net_guard.socket, "getaddrinfo", resolve)
    failures = (
        (TimeoutError("timed out"), "connect_timeout"),
        (OSError("refused"), "connect_failure"),
    )
    for error, code in failures:
        events = []
        monkeypatch.setattr(
            net_guard.socket,
            "socket",
            lambda family, kind, error=error, events=events: RefusingSocket(error, events),
        )
        result = http_client.fetch_passive_get(f"https://{HOST}/", timeout=2)
        assert result.status_code is None
        assert result.failure_code == code

    monkeypatch.setattr(
        net_guard.socket,
        "socket",
        lambda family, kind: RefusingSocket(TimeoutError("timed out"), events),
    )
    tls = tls_probe.inspect_tls(HOST, validated_ip=PUBLIC_IP, timeout=2)
    assert tls.protocol is None
    assert tls.failure_code == "connect_timeout"


def test_tls_certificate_failures_stay_out_of_the_breaker(monkeypatch):
    from test_collector import fake_network

    fake_network(monkeypatch, [b""])

    def rejecting_wrap(context, sock, *, server_hostname):
        raise ssl.SSLCertVerificationError("certificate verify failed: expired")

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", rejecting_wrap)
    result = http_client.fetch_passive_get(f"https://{HOST}/", timeout=2)
    assert result.status_code is None
    # HTTPX wraps handshake and certificate errors as connect errors, but the
    # breaker only counts the pinned TCP connect boundary.
    assert result.failure_code is None
    assert "certificate" in (result.error or "").lower()


def test_deadline_expiry_never_counts_as_a_connect_timeout(monkeypatch):
    from test_collector import fake_network

    events = fake_network(monkeypatch, [])
    ticks = {"n": 0}

    def expiring_clock():
        ticks["n"] += 1
        if ticks["n"] >= 4:  # the deadline passes right before the TCP connect
            return 10_000.0
        return 100.0

    result = http_client._fetch_passive_get(
        f"https://{HOST}/",
        timeout=5.0,
        max_hops=0,
        max_bytes=1024,
        initial_ip=PUBLIC_IP,
        clock=expiring_clock,
    )
    assert result.status_code is None
    # HTTPX maps pacing deadline expiry to its ConnectTimeout; it must not be
    # misclassified as a transport connect timeout.
    assert result.failure_code is None
    assert "deadline" in (result.error or "").lower()
    assert [event for event in events if event[0] == "connect"] == []


def test_total_no_response_assigns_a_breaker_code_only_when_all_branches_agree(monkeypatch):
    fake_network(monkeypatch, [])

    def fetch(url, **kwargs):
        return HttpResult(
            url, None, None, (), (), "", False, (), "Connection refused", "connect_failure"
        )

    def matching_tls(host, **kwargs):
        return TlsInfo(None, None, None, (), None, "timed out", failure_code="connect_failure")

    with pytest.raises(ScanNetworkError) as raised:
        collector.collect_snapshot(
            HOST,
            dns_resolver=lambda *args: EMPTY_DNS,
            http_fetcher=fetch,
            tls_inspector=matching_tls,
        )
    assert raised.value.failure_code == "connect_failure"

    def divergent_tls(host, **kwargs):
        return TlsInfo(None, None, None, (), None, "timed out", failure_code="connect_timeout")

    with pytest.raises(ScanNetworkError) as raised:
        collector.collect_snapshot(
            HOST,
            dns_resolver=lambda *args: EMPTY_DNS,
            http_fetcher=fetch,
            tls_inspector=divergent_tls,
        )
    assert raised.value.failure_code is None
