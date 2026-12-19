import ast
import socket
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from importlib.resources import files

import pytest

import fairwarn.checks.email as email
import fairwarn.checks.headers as headers
import fairwarn.checks.leaks as leaks
import fairwarn.checks.page as page
import fairwarn.checks.registry as registry
from fairwarn.checks.registry import (
    CHECK_MODULES,
    CHECK_REVISIONS,
    evaluate_checks,
    load_catalog,
    run_all_checks,
)
from fairwarn.errors import CheckEvaluationError
from fairwarn.models import (
    CheckAssessment,
    DnsRecords,
    HttpHop,
    HttpResult,
    PassiveSnapshot,
    TlsInfo,
)

SCANNED_AT = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
HOST = "shop.example"

GOOD_HEADERS = (
    ("content-type", "text/html; charset=utf-8"),
    ("strict-transport-security", "max-age=31536000; includeSubDomains"),
    ("content-security-policy", "default-src 'self'; frame-ancestors 'self'"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
    ("server", "cloudflare"),
    ("permissions-policy", "geolocation=()"),
)
GOOD_COOKIE = "sid=abc123; Secure; HttpOnly; SameSite=Lax"
CLEAN_BODY = "<html><body><p>Hello</p></body></html>"
CLEAN_DNS = DnsRecords(
    a=("93.184.216.34",),
    aaaa=(),
    mx=("10 mail.shop.example",),
    txt=(),
    apex_txt=("v=spf1 mx -all",),
    caa=(),
    dmarc_txt=("v=DMARC1; p=reject;",),
    errors=(),
)
EMPTY_DNS = DnsRecords((), (), (), (), (), (), (), ())

WAVE_ONE_IDS = {
    "missing-caa",
    "missing-dnssec",
    "missing-permissions-policy",
    "missing-sri",
    "insecure-form-action",
    "outdated-cms",
}
ALL_IDS = frozenset(
    {
        *WAVE_ONE_IDS,
        "https-unavailable",
        "http-no-https-redirect",
        "tls-cert-expired",
        "tls-cert-untrusted",
        "tls-cert-mismatch",
        "tls-cert-expiring",
        "tls-weak-version",
        "missing-hsts",
        "weak-hsts",
        "missing-csp",
        "missing-framing-protection",
        "missing-x-content-type-options",
        "missing-referrer-policy",
        "header-version-leak",
        "insecure-cookie-flags",
        "mixed-content-static",
        "cms-version-exposure",
        "missing-spf",
        "invalid-spf",
        "missing-dmarc",
        "weak-dmarc",
    }
)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail(f"Unexpected network call: {args!r} {kwargs!r}")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected)
    monkeypatch.setattr(socket, "socket", unexpected)


def good_tls(**overrides):
    defaults = dict(
        protocol="TLSv1.3",
        not_after_utc=SCANNED_AT + timedelta(days=90),
        subject_cn=HOST,
        san_dns=(HOST, f"*.{HOST}"),
        hostname_matches=True,
        error=None,
    )
    return TlsInfo(**{**defaults, **overrides})


def https(**overrides):
    defaults = dict(
        requested_url=f"https://{HOST}/",
        final_url=f"https://{HOST}/",
        status_code=200,
        headers=GOOD_HEADERS,
        set_cookies=(GOOD_COOKIE,),
        body_text=CLEAN_BODY,
        body_truncated=False,
        hops=(HttpHop(f"https://{HOST}/", 200, None),),
        error=None,
    )
    return HttpResult(**{**defaults, **overrides})


def probe(**overrides):
    defaults = dict(
        requested_url=f"http://{HOST}/",
        final_url=f"https://{HOST}/",
        status_code=301,
        headers=(),
        set_cookies=(),
        body_text="",
        body_truncated=False,
        hops=(
            HttpHop(f"http://{HOST}/", 301, f"https://{HOST}/"),
            HttpHop(f"https://{HOST}/", 200, None),
        ),
        error=None,
    )
    return HttpResult(**{**defaults, **overrides})


def snapshot(**overrides):
    defaults = dict(
        target_input=HOST,
        normalized_url=f"https://{HOST}/",
        host=HOST,
        apex_domain=HOST,
        scanned_at_utc=SCANNED_AT,
        dns=CLEAN_DNS,
        https=https(),
        http_probe=probe(),
        tls=good_tls(),
        collection_warnings=(),
    )
    return PassiveSnapshot(**{**defaults, **overrides})


def ids(findings):
    return [finding.id for finding in findings]


def headers_without(*names):
    dropped = {name.casefold() for name in names}
    return tuple((key, value) for key, value in GOOD_HEADERS if key.casefold() not in dropped)


def with_header(name, value):
    return tuple((key, value if key == name else old) for key, old in GOOD_HEADERS)


HTTP_SERVING = {
    "final_url": f"http://{HOST}/",
    "status_code": 200,
    "hops": (HttpHop(f"http://{HOST}/", 200, None),),
}
HTTP_FALLBACK = probe(**HTTP_SERVING)
BROKEN_HTTPS = https(
    failure_code="connect_failure",
    error="Connection refused",
    final_url=None,
    status_code=None,
    headers=(),
    set_cookies=(),
    body_text="",
    hops=(),
)
EXPIRED_TLS = good_tls(not_after_utc=SCANNED_AT - timedelta(days=1))
EXPIRING_TLS = good_tls(not_after_utc=SCANNED_AT + timedelta(days=15))
WEAK_TLS = good_tls(protocol="TLSv1.1")
MISMATCHED_TLS = good_tls(hostname_matches=False)
NO_HSTS = https(headers=headers_without("strict-transport-security"))
SHORT_HSTS = https(headers=with_header("strict-transport-security", "max-age=86400"))
NO_CSP = https(headers=headers_without("content-security-policy"))
NO_NOSNIFF = https(headers=headers_without("x-content-type-options"))
NO_REFERRER = https(headers=headers_without("referrer-policy"))
VERSIONED_SERVER = https(headers=with_header("server", "nginx/1.24.0 (Ubuntu)"))
FLAGLESS_COOKIE = https(set_cookies=("sid=1; Path=/",))
MIXED_PAGE = https(
    body_text='<html><script src="http://cdn.example/x.js"></script><body>hi</body></html>'
)
GENERATOR_PAGE = https(
    body_text=(
        '<html><head><meta name="generator" content="WordPress 6.4.2"></head><body>hi</body></html>'
    )
)
NO_SPF = replace(CLEAN_DNS, apex_txt=())
LOOSE_SPF = replace(CLEAN_DNS, apex_txt=("v=spf1 mx",))
NO_DMARC = replace(CLEAN_DNS, dmarc_txt=())
MONITORED_DMARC = replace(CLEAN_DNS, dmarc_txt=("v=DMARC1; p=none",))

TRIGGERS = [
    ("http-200-stays-on-http", ["http-no-https-redirect"], {"http_probe": HTTP_FALLBACK}),
    (
        "https-down-http-up",
        [
            "http-no-https-redirect",
            "https-unavailable",
            "missing-csp",
            "missing-framing-protection",
            "missing-permissions-policy",
            "missing-referrer-policy",
            "missing-x-content-type-options",
        ],
        {"https": BROKEN_HTTPS, "http_probe": HTTP_FALLBACK, "tls": None},
    ),
    (
        "untrusted-certificate",
        ["tls-cert-untrusted"],
        {"tls": good_tls(verify_code=18, verify_reason="self-signed certificate")},
    ),
    ("expired-certificate", ["tls-cert-expired"], {"tls": EXPIRED_TLS}),
    ("hostname-mismatch", ["tls-cert-mismatch"], {"tls": MISMATCHED_TLS}),
    ("certificate-expiring", ["tls-cert-expiring"], {"tls": EXPIRING_TLS}),
    ("weak-negotiated-protocol", ["tls-weak-version"], {"tls": WEAK_TLS}),
    ("no-hsts-header", ["missing-hsts"], {"https": NO_HSTS}),
    ("short-hsts-max-age", ["weak-hsts"], {"https": SHORT_HSTS}),
    ("no-csp-header", ["missing-csp", "missing-framing-protection"], {"https": NO_CSP}),
    ("no-x-content-type-options", ["missing-x-content-type-options"], {"https": NO_NOSNIFF}),
    ("no-referrer-policy", ["missing-referrer-policy"], {"https": NO_REFERRER}),
    ("server-version-header", ["header-version-leak"], {"https": VERSIONED_SERVER}),
    ("cookie-without-flags", ["insecure-cookie-flags"], {"https": FLAGLESS_COOKIE}),
    ("http-script-on-https-page", ["mixed-content-static"], {"https": MIXED_PAGE}),
    ("generator-meta-with-version", ["cms-version-exposure"], {"https": GENERATOR_PAGE}),
    ("no-spf-record", ["missing-spf"], {"dns": NO_SPF}),
    ("spf-without-policy", ["invalid-spf"], {"dns": LOOSE_SPF}),
    ("no-dmarc-record", ["missing-dmarc"], {"dns": NO_DMARC}),
    ("dmarc-p-none", ["weak-dmarc"], {"dns": MONITORED_DMARC}),
    (
        "caa-and-dnskey-nodata",
        ["missing-caa", "missing-dnssec"],
        {
            "host": "www.example.com",
            "dns": replace(CLEAN_DNS, caa_state="nodata", dnskey_state="nodata"),
        },
    ),
    (
        "permissions-policy-absent",
        ["missing-permissions-policy"],
        {"https": https(headers=headers_without("permissions-policy"))},
    ),
    (
        "third-party-script",
        ["missing-sri"],
        {
            "https": https(
                final_url="https://www.example.com/",
                body_text='<script src="//other.net/a"></script>',
            )
        },
    ),
    (
        "http-form",
        ["insecure-form-action"],
        {"https": https(body_text='<form action="http://shop.example/send"></form>')},
    ),
    (
        "eol-generator",
        ["outdated-cms"],
        {
            "tls": good_tls(not_after_utc=datetime(2027, 12, 17, tzinfo=UTC)),
            "scanned_at_utc": datetime(2026, 12, 17, tzinfo=UTC),
            "https": https(body_text='<meta name="generator" content="Drupal 7">'),
        },
    ),
]


def test_clean_site_emits_no_findings():
    assert run_all_checks(snapshot()) == ()


@pytest.mark.parametrize(("label", "expected", "overrides"), TRIGGERS, ids=[t[0] for t in TRIGGERS])
def test_triggers_emit_exactly_expected(label, expected, overrides):
    assert ids(run_all_checks(snapshot(**overrides))) == expected


def test_every_catalog_id_is_emitted_by_registered_checks():
    catalog = load_catalog()
    assert set(catalog) == ALL_IDS
    emitted = set()
    for _, expected, overrides in TRIGGERS:
        for finding in run_all_checks(snapshot(**overrides)):
            emitted.add(finding.id)
            meta = catalog[finding.id]
            assert (
                finding.title,
                finding.category,
                finding.severity,
                finding.whats_wrong,
                finding.what_could_happen,
                finding.fix_effort,
                finding.citations,
                finding.fix_package,
            ) == (
                meta.title,
                meta.category,
                meta.severity,
                meta.whats_wrong,
                meta.what_could_happen,
                meta.fix_effort,
                meta.citations,
                meta.fix_package,
            )
            assert finding.evidence
            assert all(char not in finding.evidence for char in "\x00\x07\x1f")
    assert emitted == ALL_IDS


def test_check_modules_binding():
    assert [fn.__name__ for fn in CHECK_MODULES] == [
        "check_tls",
        "check_headers",
        "check_leaks",
        "check_page",
        "check_email",
    ]


def test_findings_are_sorted_by_severity_then_id():
    headers = tuple(
        (key, "max-age=1000" if key == "strict-transport-security" else value)
        for key, value in headers_without("content-security-policy", "x-frame-options")
    )
    body = (
        '<html><head><meta name="generator" content="WordPress 6.4.2"></head><body>hi</body></html>'
    )
    result = run_all_checks(
        snapshot(
            https=https(headers=headers, body_text=body),
            dns=replace(CLEAN_DNS, apex_txt=()),
            tls=good_tls(not_after_utc=SCANNED_AT - timedelta(days=1)),
        )
    )
    assert ids(result) == [
        "tls-cert-expired",
        "missing-csp",
        "missing-framing-protection",
        "missing-spf",
        "cms-version-exposure",
        "weak-hsts",
    ]


def test_https_unavailable_evidence_and_http_requirement():
    result = run_all_checks(snapshot(https=BROKEN_HTTPS, http_probe=HTTP_FALLBACK, tls=None))
    finding = next(item for item in result if item.id == "https-unavailable")
    assert "Connection refused" in finding.evidence
    assert "HTTP GET succeeded with status 200" in finding.evidence
    dead_probe = probe(
        error="Connection refused", final_url=None, status_code=None, hops=(), body_text=""
    )
    assert run_all_checks(snapshot(https=BROKEN_HTTPS, http_probe=dead_probe, tls=None)) == ()


def test_certificate_verification_failure_routes_to_tls_cert_findings():
    cert_failed = https(
        error="[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: certificate has "
        "expired (_ssl.c:9927)",
        final_url=None,
        status_code=None,
        headers=(),
        set_cookies=(),
        body_text="",
        hops=(),
    )
    tls = good_tls(
        protocol="TLSv1.2",
        not_after_utc=SCANNED_AT - timedelta(days=1),
        subject_cn="other.example",
        san_dns=("other.example",),
        hostname_matches=False,
        error="Certificate verification failed: certificate has expired",
    )
    result = run_all_checks(snapshot(https=cert_failed, http_probe=HTTP_FALLBACK, tls=tls))
    assert ids(result) == [
        "http-no-https-redirect",
        "tls-cert-expired",
        "tls-cert-mismatch",
        "missing-csp",
        "missing-framing-protection",
        "missing-permissions-policy",
        "missing-referrer-policy",
        "missing-x-content-type-options",
    ]


def test_redirect_limit_probe_does_not_flag_missing_https_redirect():
    limited = probe(
        final_url=None,
        status_code=302,
        error="Redirect limit reached",
        hops=(HttpHop(f"http://{HOST}/", 302, f"http://{HOST}/next"),),
    )
    assert run_all_checks(snapshot(http_probe=limited)) == ()


@pytest.mark.parametrize(
    ("delta", "expected"),
    [
        (timedelta(days=-1), ["tls-cert-expired"]),
        (timedelta(hours=23), []),
        (timedelta(days=15), ["tls-cert-expiring"]),
        (timedelta(days=30), ["tls-cert-expiring"]),
        (timedelta(days=30, hours=12), ["tls-cert-expiring"]),
        (timedelta(days=31), []),
    ],
)
def test_tls_cert_expiry_windows(delta, expected):
    result = run_all_checks(snapshot(tls=good_tls(not_after_utc=SCANNED_AT + delta)))
    assert ids(result) == expected


def test_tls_cert_mismatch_evidence_names_host_and_names():
    result = run_all_checks(snapshot(tls=good_tls(hostname_matches=False)))
    finding = result[0]
    assert finding.confidence == "confirmed"
    assert f"Host {HOST}" in finding.evidence
    assert "CN shop.example" in finding.evidence
    assert f"*.{HOST}" in finding.evidence
    assert run_all_checks(snapshot(tls=good_tls(hostname_matches=None))) == ()


@pytest.mark.parametrize("protocol", ["SSLv3", "TLSv1", "TLSv1.1"])
def test_weak_negotiated_protocol_is_confirmed(protocol):
    result = run_all_checks(snapshot(tls=good_tls(protocol=protocol)))
    assert ids(result) == ["tls-weak-version"]
    assert result[0].confidence == "confirmed"
    assert result[0].evidence == f"Handshake negotiated {protocol}"


@pytest.mark.parametrize("protocol", ["TLSv1.2", "TLSv1.3"])
def test_modern_protocol_stays_silent(protocol):
    assert run_all_checks(snapshot(tls=good_tls(protocol=protocol))) == ()


@pytest.mark.parametrize(
    "error",
    [
        "[SSL: TLSV1_ALERT_PROTOCOL_VERSION] tlsv1 alert protocol version (_ssl.c:9927)",
        "[SSL: UNSUPPORTED_PROTOCOL] unsupported protocol (_ssl.c:9927)",
    ],
)
def test_version_alert_failure_is_likely(error):
    result = run_all_checks(snapshot(tls=good_tls(protocol=None, error=error)))
    assert ids(result) == ["tls-weak-version"]
    assert result[0].confidence == "likely"
    assert result[0].evidence == f"Handshake failed: {error}"


def test_unrelated_tls_error_stays_silent():
    result = run_all_checks(snapshot(tls=good_tls(error="[Errno 113] No route to host")))
    assert result == ()


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("max-age=15551999", ["weak-hsts"]),
        ("max-age=15552000", []),
        ("max-age = 86400", ["weak-hsts"]),
        ("max-age=31536000; includeSubDomains; preload", []),
    ],
)
def test_hsts_max_age_boundary(header, expected):
    result = run_all_checks(
        snapshot(https=https(headers=with_header("strict-transport-security", header)))
    )
    assert ids(result) == expected


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (200, ["missing-hsts"]),
        (302, ["missing-hsts"]),
        (404, []),
    ],
)
def test_missing_hsts_needs_2xx_or_3xx(status, expected):
    bare = https(
        status_code=status,
        headers=headers_without("strict-transport-security"),
        hops=(HttpHop(f"https://{HOST}/", status, None),),
    )
    assert ids(run_all_checks(snapshot(https=bare))) == expected


@pytest.mark.parametrize(
    ("frame_options", "csp", "expected"),
    [
        (None, None, ["missing-csp", "missing-framing-protection"]),
        ("DENY", None, ["missing-csp"]),
        ("SAMEORIGIN", None, ["missing-csp"]),
        ("allow-from https://partner.example", None, ["missing-csp", "missing-framing-protection"]),
        (None, "default-src 'self'; frame-ancestors 'none'", []),
        (None, "default-src 'self'", ["missing-framing-protection"]),
        ("deny", "default-src 'self'", []),
    ],
)
def test_framing_protection_matrix(frame_options, csp, expected):
    headers = headers_without("content-security-policy", "x-frame-options")
    if frame_options:
        headers += (("x-frame-options", frame_options),)
    if csp:
        headers += (("content-security-policy", csp),)
    assert ids(run_all_checks(snapshot(https=https(headers=headers)))) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, ["missing-x-content-type-options"]),
        ("nosniff", []),
        ("NOSNIFF", []),
        ("text/plain; charset=utf-8", ["missing-x-content-type-options"]),
    ],
)
def test_x_content_type_options_matrix(value, expected):
    headers = headers_without("x-content-type-options")
    if value:
        headers += (("x-content-type-options", value),)
    assert ids(run_all_checks(snapshot(https=https(headers=headers)))) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, ["missing-referrer-policy"]),
        ("no-referrer", []),
        ("strict-origin-when-cross-origin", []),
        ("unsafe-url", ["missing-referrer-policy"]),
        ("UNSAFE-URL", ["missing-referrer-policy"]),
    ],
)
def test_referrer_policy_matrix(value, expected):
    headers = headers_without("referrer-policy")
    if value:
        headers += (("referrer-policy", value),)
    assert ids(run_all_checks(snapshot(https=https(headers=headers)))) == expected


@pytest.mark.parametrize(
    ("server", "powered_by", "evidence_lines"),
    [
        ("nginx", None, []),
        ("cloudflare", None, []),
        ("nginx/1.24.0 (Ubuntu)", None, ["Server: nginx/1.24.0 (Ubuntu)"]),
        ("nginx", "PHP/8.2.1", ["X-Powered-By: PHP/8.2.1"]),
    ],
)
def test_header_version_leak_matrix(server, powered_by, evidence_lines):
    headers = tuple((key, value) for key, value in GOOD_HEADERS if key != "server")
    headers += (("server", server),)
    if powered_by:
        headers += (("x-powered-by", powered_by),)
    result = run_all_checks(snapshot(https=https(headers=headers)))
    if not evidence_lines:
        assert result == ()
    else:
        assert ids(result) == ["header-version-leak"]
        assert result[0].evidence == "\n".join(evidence_lines)


def test_version_leak_evidence_is_sanitized():
    headers = tuple((key, value) for key, value in GOOD_HEADERS if key != "server")
    headers += (("server", "nginx/1.2.3\x07\x00"),)
    result = run_all_checks(snapshot(https=https(headers=headers)))
    assert ids(result) == ["header-version-leak"]
    assert result[0].evidence == "Server: nginx/1.2.3"


@pytest.mark.parametrize(
    ("cookies", "expected"),
    [
        (("sid=1; Path=/",), ["insecure-cookie-flags"]),
        (("sid=1; Secure",), ["insecure-cookie-flags"]),
        (("sid=1; HttpOnly",), ["insecure-cookie-flags"]),
        (("sid=1; HttpOnly; SameSite=None",), ["insecure-cookie-flags"]),
        (("sid=1; Secure; HttpOnly; SameSite=Lax",), []),
        (("sid=1; secure; httponly",), []),
        (("ok=1; Secure; HttpOnly", "bad=2; Path=/"), ["insecure-cookie-flags"]),
    ],
)
def test_cookie_flags_matrix(cookies, expected):
    assert ids(run_all_checks(snapshot(https=https(set_cookies=cookies)))) == expected


def test_cookie_evidence_lists_offending_cookies():
    cookies = (
        "a=secret; Secure",
        "b=private; HttpOnly",
        "c=preference",
        "empty=; Secure",
        'quoted=""; Secure',
        "clearing=old; Max-Age=0; Expires=Wed, 01 Jan 2050 00:00:00 GMT",
        "negative=old; Max-Age=-1",
        "epoch=old; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        "nineties=old; Expires=Mon, 01 Jan 1990 00:00:00 GMT",
        "millennium=old; Expires=Sat, 01 Jan 2000 00:00:00 GMT",
        "recent=old; Expires=Sun, 31 May 2026 00:00:00 GMT",
    )
    result = run_all_checks(snapshot(https=https(set_cookies=cookies)))
    assert ids(result) == ["insecure-cookie-flags"]
    assert result[0].evidence.splitlines() == [
        "a=<redacted> (missing: HttpOnly)",
        "b=<redacted> (missing: Secure)",
        "c=<redacted> (missing: Secure, HttpOnly)",
    ]


def test_mixed_content_evidence_and_clean_variants():
    page = (
        '<html><head><link rel="stylesheet" href="http://css.example/a.css"></head><body>'
        '<script src="https://cdn.example/b.js"></script>'
        '<img src="http://pix.example/c.gif">'
        '<iframe src="//frames.example/d"></iframe></body></html>'
    )
    result = run_all_checks(snapshot(https=https(body_text=page)))
    assert ids(result) == ["mixed-content-static"]
    assert result[0].confidence == "likely"
    assert result[0].evidence == ("link: http://css.example/a.css\nimg: http://pix.example/c.gif")
    clean = (
        '<html><body><script src="https://cdn.example/b.js"></script>'
        '<iframe src="//frames.example/d"></iframe></body></html>'
    )
    assert run_all_checks(snapshot(https=https(body_text=clean))) == ()
    assert run_all_checks(snapshot(https=https(final_url=f"http://{HOST}/", body_text=page))) == ()


@pytest.mark.parametrize(
    ("rel", "expected"),
    [
        ("profile", False),
        ("", False),
        ("stylesheet", True),
        ("  SHORTCUT\tIcon  ", True),
    ],
)
def test_mixed_content_link_requires_fetchable_relation(rel, expected):
    url = "http://css.example/a.css" if expected else "http://gmpg.org/xfn/11"
    body = f'<link rel="{rel}" href="{url}">'
    run = evaluate_checks(snapshot(https=https(body_text=body)))

    assert ids(run.findings) == (["mixed-content-static"] if expected else [])
    assert run.check_coverage["mixed-content-static"].revision == 2
    if expected:
        assert run.findings[0].evidence == f"link: {url}"


def test_catalog_describes_referrer_defaults_and_receiver_dmarc_policy():
    catalog = load_catalog()
    referrer = catalog["missing-referrer-policy"]
    assert "browsers use their own defaults" in referrer.what_could_happen
    assert "strict-origin-when-cross-origin" in referrer.what_could_happen
    assert "still sends the site origin" in referrer.what_could_happen
    assert "may send full paths and query parameters" in referrer.what_could_happen

    dmarc = catalog["weak-dmarc"]
    assert "p=none" in dmarc.whats_wrong
    assert "no DMARC-based rejection or quarantine" in dmarc.whats_wrong
    assert "each receiver's local policy" in dmarc.whats_wrong
    assert "deliver failing mail" not in dmarc.whats_wrong
    assert "reviewing the reports" not in dmarc.fix_effort


def test_cms_version_exposure_triggers():
    page = (
        '<html><head><meta name="Generator" content="Drupal 10.2.3">'
        '<script src="https://shop.example/wp-includes/js/wp-embed.min.js?ver=6.4.2">'
        "</script></head><body></body></html>"
    )
    result = run_all_checks(snapshot(https=https(body_text=page)))
    assert ids(result) == ["cms-version-exposure"]
    assert result[0].confidence == "likely"
    assert "generator meta: Drupal 10.2.3" in result[0].evidence
    assert "wp-includes/js/wp-embed.min.js?ver=6.4.2" in result[0].evidence


@pytest.mark.parametrize(
    "page",
    [
        '<html><meta name="generator" content="WordPress"></html>',
        '<html><meta name="generator" content="Site Builder 2.0"></html>',
        '<html><script src="https://shop.example/wp-content/theme.css"></script></html>',
        '<html><script src="https://shop.example/theme.css?ver=1.2"></script></html>',
    ],
)
def test_cms_version_exposure_stays_silent(page):
    assert run_all_checks(snapshot(https=https(body_text=page))) == ()


@pytest.mark.parametrize(
    ("apex_txt", "expected"),
    [
        ((), ["missing-spf"]),
        (("v=spf1 mx -all",), []),
        (("v=spf10 -all",), ["missing-spf"]),
        (("site-verification=abc123",), ["missing-spf"]),
    ],
)
def test_missing_spf_matrix(apex_txt, expected):
    result = run_all_checks(snapshot(dns=replace(CLEAN_DNS, apex_txt=apex_txt)))
    assert ids(result) == expected


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=spf1 mx", ["invalid-spf"]),
        ("v=spf1 mx ~all", []),
        ("v=spf1 mx -all", []),
        ("v=spf1 mx ?all", []),
        ("v=spf1 mx +all", []),
        ("v=SPF1 Redirect=_spf.example.net", []),
        ("v=spf1 include:_spf.example.net", ["invalid-spf"]),
        ("v=spf1", ["invalid-spf"]),
    ],
)
def test_invalid_spf_matrix(record, expected):
    result = run_all_checks(snapshot(dns=replace(CLEAN_DNS, apex_txt=(record,))))
    assert ids(result) == expected


def test_multiple_spf_records_are_invalid():
    dns = replace(CLEAN_DNS, apex_txt=("v=spf1 mx -all", "v=spf1 include:_spf.example.net -all"))
    result = run_all_checks(snapshot(dns=dns))
    assert ids(result) == ["invalid-spf"]
    assert result[0].evidence.count("v=spf1") == 2


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=DMARC1; p=none", ["weak-dmarc"]),
        ("v=DMARC1;p=none", ["weak-dmarc"]),
        ("v=DMARC1; P=NONE", ["weak-dmarc"]),
        ("v=DMARC1; p=quarantine", []),
        ("v=DMARC1; p=reject", []),
        ("v=DMARC1; sp=none; p=reject", []),
        ("v=DMARC1", []),
    ],
)
def test_dmarc_matrix(record, expected):
    result = run_all_checks(snapshot(dns=replace(CLEAN_DNS, dmarc_txt=(record,))))
    assert ids(result) == expected


def test_missing_dmarc_evidence_names_the_lookup():
    result = run_all_checks(snapshot(dns=replace(CLEAN_DNS, dmarc_txt=())))
    assert ids(result) == ["missing-dmarc"]
    assert f"_dmarc.{HOST}" in result[0].evidence
    assert "(none)" in result[0].evidence


def test_apex_txt_error_suppresses_only_spf():
    dns = replace(CLEAN_DNS, apex_txt=(), dmarc_txt=(), errors=(("apex_txt", "timeout"),))
    assert ids(run_all_checks(snapshot(dns=dns))) == ["missing-dmarc"]


def test_dmarc_error_suppresses_only_dmarc():
    dns = replace(CLEAN_DNS, apex_txt=(), dmarc_txt=(), errors=(("dmarc_txt", "SERVFAIL"),))
    assert ids(run_all_checks(snapshot(dns=dns))) == ["missing-spf"]


def test_both_dns_errors_suppress_both_missing_records():
    dns = replace(
        CLEAN_DNS,
        apex_txt=(),
        dmarc_txt=(),
        errors=(("apex_txt", "timeout"), ("dmarc_txt", "SERVFAIL")),
    )
    assert run_all_checks(snapshot(dns=dns)) == ()


def test_unknown_apex_domain_skips_email_checks():
    assert run_all_checks(snapshot(dns=EMPTY_DNS, apex_domain=None)) == ()


class _FakeResource:
    def __init__(self, text):
        self.text = text

    def joinpath(self, name):
        return self

    def read_text(self, encoding=None):
        return self.text


def load_from_text(monkeypatch, text):
    monkeypatch.setattr(registry, "files", lambda package: _FakeResource(text))
    return registry.load_catalog()


def single_check_yaml(citations):
    return (
        "missing-spf:\n"
        "  check_name: SPF record presence\n"
        "  title: No SPF record\n"
        "  category: Email\n"
        "  severity: medium\n"
        "  whats_wrong: No SPF record.\n"
        "  what_could_happen: Spoofed mail.\n"
        "  fix_effort: Publish a record.\n"
        "  fix_package: email-auth\n"
        f"{citations}"
    )


def test_load_catalog_reads_through_importlib_resources(monkeypatch):
    calls = []
    real_files = registry.files

    def counting(package):
        calls.append(package)
        return real_files(package)

    monkeypatch.setattr(registry, "files", counting)
    catalog = registry.load_catalog()
    assert calls == ["fairwarn.checks"]
    assert set(catalog) == ALL_IDS


def test_catalog_yaml_is_a_packaged_resource():
    assert files("fairwarn.checks").joinpath("catalog.yaml").is_file()


def test_catalog_citations_are_https_only():
    for meta in load_catalog().values():
        assert meta.citations
        for citation in meta.citations:
            assert citation.url.startswith("https://")
            assert citation.label


def test_load_catalog_rejects_non_https_citation(monkeypatch):
    text = single_check_yaml(
        "  citations:\n    - label: RFC 7208\n      url: http://www.rfc-editor.org/rfc/rfc7208\n"
    )
    with pytest.raises(ValueError, match="https://"):
        load_from_text(monkeypatch, text)


def test_load_catalog_requires_citations(monkeypatch):
    with pytest.raises(ValueError, match="citation"):
        load_from_text(monkeypatch, single_check_yaml("  citations: []\n"))


def test_load_catalog_rejects_unknown_severity(monkeypatch):
    text = single_check_yaml(
        "  citations:\n    - label: RFC 7208\n      url: https://www.rfc-editor.org/rfc/rfc7208\n"
    ).replace("severity: medium", "severity: urgent")
    with pytest.raises(ValueError, match="severity"):
        load_from_text(monkeypatch, text)


def test_load_catalog_rejects_missing_field(monkeypatch):
    text = single_check_yaml(
        "  citations:\n    - label: RFC 7208\n      url: https://www.rfc-editor.org/rfc/rfc7208\n"
    ).replace("  fix_package: email-auth\n", "")
    with pytest.raises(ValueError, match="fix_package"):
        load_from_text(monkeypatch, text)


FORBIDDEN_ROOTS = frozenset(
    {
        "socket",
        "ssl",
        "httpx",
        "httpcore",
        "dns",
        "http",
        "requests",
        "urllib3",
        "aiohttp",
        "ftplib",
        "smtplib",
        "telnetlib",
        "poplib",
        "imaplib",
    }
)
FORBIDDEN_MODULES = FORBIDDEN_ROOTS | {"urllib.request"}
CHECK_SOURCES = {
    "__init__.py",
    "registry.py",
    "tls.py",
    "headers.py",
    "leaks.py",
    "page.py",
    "email.py",
    "cms.py",
    "dns.py",
    "packs.py",
}


def test_checks_have_zero_network_imports():
    sources = {
        entry.name: entry.read_text(encoding="utf-8")
        for entry in files("fairwarn.checks").iterdir()
        if entry.name.endswith(".py")
    }
    assert set(sources) == CHECK_SOURCES
    for name, text in sources.items():
        imported = set()
        for node in ast.walk(ast.parse(text, filename=name)):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
                imported.update(f"{node.module}.{alias.name}" for alias in node.names)
        leaked = {module for module in imported if module.split(".")[0] in FORBIDDEN_ROOTS}
        leaked |= imported & FORBIDDEN_MODULES
        leaked |= {module for module in imported if module.startswith("fairwarn.collector")}
        assert not leaked, f"{name} imports network modules: {sorted(leaked)}"


@pytest.mark.parametrize(
    ("code", "reason", "expected"),
    [
        (18, "self-signed certificate", True),
        (None, "unable to get local issuer certificate", True),
        (10, "certificate has expired", False),
        (62, "hostname mismatch", False),
        (None, "certificate has expired", False),
    ],
)
def test_untrusted_certificate(code, reason, expected):
    result = run_all_checks(snapshot(tls=good_tls(verify_code=code, verify_reason=reason)))
    assert ("tls-cert-untrusted" in ids(result)) is expected


@pytest.mark.parametrize("status", [403, 404, 429, 503])
def test_error_responses_are_not_assessed_as_homepages(status):
    body = GENERATOR_PAGE.body_text + MIXED_PAGE.body_text
    fields = dict(
        status_code=status,
        headers=(("server", "nginx/1.2"), ("strict-transport-security", "max-age=1")),
        set_cookies=("sid=private",),
        body_text=body,
    )
    blocked_probe = replace(HTTP_FALLBACK, **fields)
    assert run_all_checks(snapshot(https=https(**fields), http_probe=blocked_probe)) == ()
    assert run_all_checks(snapshot(https=BROKEN_HTTPS, http_probe=blocked_probe)) == ()


@pytest.mark.parametrize("hsts", [(), (("strict-transport-security", "max-age=1"),)])
def test_plain_http_homepage_gets_scheme_independent_checks(hsts):
    page = replace(
        HTTP_FALLBACK,
        headers=(("server", "Apache/2.4"), *hsts),
        body_text=GENERATOR_PAGE.body_text + MIXED_PAGE.body_text,
    )
    assert set(ids(run_all_checks(snapshot(https=BROKEN_HTTPS, http_probe=page)))) == {
        "http-no-https-redirect",
        "https-unavailable",
        "missing-csp",
        "missing-framing-protection",
        "header-version-leak",
        "missing-permissions-policy",
        "missing-referrer-policy",
        "missing-x-content-type-options",
        "cms-version-exposure",
    }


@pytest.mark.parametrize(
    "path",
    [
        "/wp-content/plugins/learndash/asset.js",
        "/wp-content/plugins/wordlift/wp-includes/js/asset.js",
        "/wp-includes/js/jquery/jquery.min.js",
        "/wp-includes/js/underscore.min.js",
        "/wp-includes/js/backbone.min.js",
        "/wp-includes/js/dist/vendor/lodash.min.js",
        "/wp-includes/js/moment.min.js",
        "/wp-includes/js/dist/vendor/react-dom.min.js",
        "/wp-includes/js/dist/vendor/wp-polyfill.min.js",
        "/asset.js?path=/wp-includes/js/core.js&x=1",
    ],
)
def test_library_and_plugin_versions_are_not_cms_versions(path):
    separator = "&" if "?" in path else "?"
    body = f'<script src="{path}{separator}ver=3.7.1"></script>'
    assert run_all_checks(snapshot(https=https(body_text=body))) == ()


@pytest.mark.parametrize(
    "path", ["/wp-includes/css/dashicons.min.css", "/wordpress/wp-includes/js/dist/blocks.min.js"]
)
def test_wordpress_core_asset_version_is_detected_without_generator(path):
    body = f'<link href="{path}?ver=6.4.2">'
    assert ids(run_all_checks(snapshot(https=https(body_text=body)))) == ["cms-version-exposure"]


def test_evaluate_checks_clean_site_assesses_every_check():
    run = evaluate_checks(
        snapshot(
            host="www.example.com",
            dns=replace(
                CLEAN_DNS, caa=("0 issue example.com",), dnskey=("key",), dnskey_state="answer"
            ),
            tls=good_tls(not_after_utc=datetime(2027, 12, 17, tzinfo=UTC)),
            scanned_at_utc=datetime(2026, 12, 17, tzinfo=UTC),
            https=https(
                body_text='<meta name="generator" name="description" content="WordPress 5.8.20">'
            ),
        )
    )
    assert run.findings == ()
    assert set(run.check_coverage) == ALL_IDS
    assert list(run.check_coverage) == sorted(ALL_IDS)
    assert all(entry.status == "assessed" for entry in run.check_coverage.values())
    assert all(
        entry.revision == CHECK_REVISIONS[check_id]
        for check_id, entry in run.check_coverage.items()
    )


def test_evaluate_checks_matches_run_all_checks():
    for _, _, overrides in TRIGGERS:
        assert evaluate_checks(snapshot(**overrides)).findings == run_all_checks(
            snapshot(**overrides)
        )


def test_emitted_findings_are_assessed_without_reason():
    for _, _, overrides in TRIGGERS:
        run = evaluate_checks(snapshot(**overrides))
        for check in run.findings:
            assert run.check_coverage[check.id] == CheckAssessment(
                CHECK_REVISIONS[check.id], "assessed", None
            )


def test_absent_hsts_skips_only_the_weak_hsts_absence_claim():
    run = evaluate_checks(snapshot(https=NO_HSTS))
    assert run.check_coverage["missing-hsts"].status == "assessed"
    assert run.check_coverage["weak-hsts"] == CheckAssessment(1, "skipped", "header_absent")


def test_present_hsts_assesses_both_hsts_checks():
    run = evaluate_checks(snapshot(https=SHORT_HSTS))
    assert run.check_coverage["missing-hsts"].status == "assessed"
    assert run.check_coverage["weak-hsts"].status == "assessed"


def test_unparseable_hsts_skips_the_weak_hsts_absence_claim():
    header = with_header("strict-transport-security", "prefetch")
    run = evaluate_checks(snapshot(https=https(headers=header)))
    assert run.check_coverage["missing-hsts"].status == "assessed"
    assert run.check_coverage["weak-hsts"] == CheckAssessment(1, "skipped", "unparseable_hsts")


_EXPECTED_REVISED_CHECKS = {"mixed-content-static": 2, "outdated-cms": 2, "missing-caa": 2}


def test_http_fallback_homepage_keeps_header_checks_but_not_hsts():
    run = evaluate_checks(snapshot(https=BROKEN_HTTPS, http_probe=HTTP_FALLBACK, tls=None))
    for check_id in ("missing-hsts", "weak-hsts", "mixed-content-static"):
        assert run.check_coverage[check_id] == CheckAssessment(
            _EXPECTED_REVISED_CHECKS.get(check_id, 1), "skipped", "non_https"
        )
    # The bare fallback probe carries no body, so page checks stay unassessed.
    for check_id in page.PAGE_CHECK_IDS:
        assert run.check_coverage[check_id].status == "skipped"
    for check_id in (
        "missing-csp",
        "missing-framing-protection",
        "header-version-leak",
        "insecure-cookie-flags",
    ):
        assert run.check_coverage[check_id].status == "assessed"
    assert run.check_coverage["https-unavailable"].status == "assessed"
    assert run.check_coverage["http-no-https-redirect"].status == "assessed"
    for check_id in ("tls-cert-expired", "tls-cert-mismatch", "tls-weak-version"):
        assert run.check_coverage[check_id] == CheckAssessment(1, "skipped", "missing_observation")


def test_failed_homepage_fetch_reports_collection_error():
    dead_probe = probe(
        error="Connection refused", final_url=None, status_code=None, hops=(), body_text=""
    )
    run = evaluate_checks(snapshot(https=BROKEN_HTTPS, http_probe=dead_probe, tls=None))
    for check_id in (*headers.HSTS_CHECK_IDS, *headers.HEADER_CHECK_IDS):
        assert run.check_coverage[check_id] == CheckAssessment(1, "error", "http_error")
    assert run.check_coverage["https-unavailable"] == CheckAssessment(1, "error", "http_error")


def test_blocked_homepage_reports_homepage_blocked():
    fields = dict(status_code=403, headers=(), set_cookies=(), body_text="")
    run = evaluate_checks(
        snapshot(https=https(**fields), http_probe=replace(HTTP_FALLBACK, **fields), tls=None)
    )
    for check_id in (
        *headers.HSTS_CHECK_IDS,
        *headers.HEADER_CHECK_IDS,
        *leaks.LEAK_CHECK_IDS,
        *page.PAGE_CHECK_IDS,
    ):
        assert run.check_coverage[check_id] == CheckAssessment(
            _EXPECTED_REVISED_CHECKS.get(check_id, 1), "error", "homepage_blocked"
        )


def test_redirect_limited_probe_reports_redirect_limit():
    limited = probe(
        final_url=None,
        status_code=302,
        error="Redirect limit reached",
        hops=(HttpHop(f"http://{HOST}/", 302, f"http://{HOST}/next"),),
    )
    run = evaluate_checks(snapshot(http_probe=limited))
    assert run.check_coverage["http-no-https-redirect"] == CheckAssessment(
        1, "error", "redirect_limit"
    )


def test_missing_probe_reports_no_response():
    run = evaluate_checks(snapshot(http_probe=None))
    assert run.check_coverage["http-no-https-redirect"] == CheckAssessment(
        1, "skipped", "no_response"
    )


def test_truncated_body_skips_page_checks_but_not_header_checks():
    truncated = https(body_text="<html>", body_truncated=True)
    run = evaluate_checks(snapshot(https=truncated))
    for check_id in page.PAGE_CHECK_IDS:
        assert run.check_coverage[check_id] == CheckAssessment(
            _EXPECTED_REVISED_CHECKS.get(check_id, 1), "skipped", "truncated_body"
        )
    assert run.check_coverage["missing-csp"].status == "assessed"
    assert run.check_coverage["insecure-cookie-flags"].status == "assessed"


def test_empty_body_skips_page_checks():
    run = evaluate_checks(snapshot(https=https(body_text="")))
    for check_id in page.PAGE_CHECK_IDS:
        assert run.check_coverage[check_id] == CheckAssessment(
            _EXPECTED_REVISED_CHECKS.get(check_id, 1), "skipped", "empty_body"
        )


def test_unknown_apex_skips_email_checks():
    run = evaluate_checks(snapshot(dns=EMPTY_DNS, apex_domain=None))
    for check_id in email.SPF_CHECK_IDS + email.DMARC_CHECK_IDS:
        assert run.check_coverage[check_id] == CheckAssessment(1, "skipped", "no_apex")


def test_dns_errors_mark_only_the_matching_checks():
    dns = replace(CLEAN_DNS, apex_txt=(), dmarc_txt=(), errors=(("apex_txt", "timeout"),))
    run = evaluate_checks(snapshot(dns=dns))
    for check_id in email.SPF_CHECK_IDS:
        assert run.check_coverage[check_id] == CheckAssessment(1, "error", "dns_error")
    for check_id in email.DMARC_CHECK_IDS:
        assert run.check_coverage[check_id].status == "assessed"


def test_tls_error_reserves_tls_error_for_trust_and_protocol_claims():
    # A verification failure does not discard usable expiry and hostname data.
    run = evaluate_checks(snapshot(tls=good_tls(error="[Errno 113] No route to host")))
    assert run.check_coverage["tls-cert-expired"].status == "assessed"
    assert run.check_coverage["tls-cert-expiring"].status == "assessed"
    assert run.check_coverage["tls-cert-mismatch"].status == "assessed"
    for check_id in ("tls-cert-untrusted", "tls-weak-version"):
        assert run.check_coverage[check_id] == CheckAssessment(1, "error", "tls_error")


def test_tls_error_marks_absent_observations_as_tls_error():
    failed = good_tls(
        error="[Errno 113] No route to host",
        not_after_utc=None,
        hostname_matches=None,
        protocol=None,
    )
    run = evaluate_checks(snapshot(tls=failed))
    for check_id in (
        "tls-cert-expired",
        "tls-cert-expiring",
        "tls-cert-mismatch",
        "tls-cert-untrusted",
        "tls-weak-version",
    ):
        assert run.check_coverage[check_id] == CheckAssessment(1, "error", "tls_error")


def test_partial_tls_observations_skip_absence_claims():
    run = evaluate_checks(snapshot(tls=good_tls(hostname_matches=None, not_after_utc=None)))
    missing = CheckAssessment(1, "skipped", "missing_observation")
    assert run.check_coverage["tls-cert-expired"] == missing
    assert run.check_coverage["tls-cert-expiring"] == missing
    assert run.check_coverage["tls-cert-mismatch"] == missing
    assert run.check_coverage["tls-cert-untrusted"].status == "assessed"
    assert run.check_coverage["tls-weak-version"].status == "assessed"


def test_coverage_wraps_unexpected_evaluator_failures(monkeypatch):
    def broken(snapshot_arg, catalog):
        raise ValueError("unexpected")

    patched = ((broken, email.email_coverage), *registry._CHECKS[1:])
    monkeypatch.setattr(registry, "_CHECKS", patched)
    with pytest.raises(CheckEvaluationError, match="check evaluation failed"):
        evaluate_checks(snapshot())


@pytest.mark.parametrize("status", [403, 200])
def test_http_probe_cannot_explain_an_https_read_timeout(status):
    timeout = replace(BROKEN_HTTPS, error="The read operation timed out", failure_code=None)
    fallback = replace(HTTP_FALLBACK, status_code=status)
    snap = snapshot(https=timeout, http_probe=fallback, tls=good_tls())
    assert snap.homepage_response is None
    coverage = evaluate_checks(snap).check_coverage
    for key in (*headers.HSTS_CHECK_IDS, "missing-sri"):
        assert (coverage[key].status, coverage[key].reason) == ("error", "http_error")


@pytest.mark.parametrize(
    ("response", "fallback", "tls"),
    [
        (https(status_code=403), HTTP_FALLBACK, good_tls()),
        (BROKEN_HTTPS, replace(HTTP_FALLBACK, status_code=403), None),
    ],
)
def test_homepage_403_reports_a_block(response, fallback, tls):
    snap = snapshot(https=response, http_probe=fallback, tls=tls)
    coverage = evaluate_checks(snap).check_coverage
    for key in (*headers.HSTS_CHECK_IDS, "missing-sri"):
        assert (coverage[key].status, coverage[key].reason) == ("error", "homepage_blocked")


def test_blocked_fallback_outranks_generic_https_failure():
    blocked = replace(HTTP_FALLBACK, status_code=403, headers=(), set_cookies=(), body_text="")
    run = evaluate_checks(snapshot(https=BROKEN_HTTPS, http_probe=blocked, tls=None))
    for check_id in (
        *headers.HSTS_CHECK_IDS,
        *headers.HEADER_CHECK_IDS,
        *leaks.LEAK_CHECK_IDS,
        *page.PAGE_CHECK_IDS,
    ):
        assert run.check_coverage[check_id] == CheckAssessment(
            _EXPECTED_REVISED_CHECKS.get(check_id, 1), "error", "homepage_blocked"
        )


def test_redirect_limited_fallback_outranks_generic_https_failure():
    limited = probe(
        final_url=None,
        status_code=302,
        error="Redirect limit reached",
        hops=(HttpHop(f"http://{HOST}/", 302, f"http://{HOST}/next"),),
    )
    run = evaluate_checks(snapshot(https=BROKEN_HTTPS, http_probe=limited, tls=None))
    for check_id in (
        *headers.HSTS_CHECK_IDS,
        *headers.HEADER_CHECK_IDS,
        *leaks.LEAK_CHECK_IDS,
        *page.PAGE_CHECK_IDS,
    ):
        assert run.check_coverage[check_id] == CheckAssessment(
            _EXPECTED_REVISED_CHECKS.get(check_id, 1), "error", "redirect_limit"
        )


def test_https_block_still_outranks_the_fallback():
    blocked_https = https(status_code=429, headers=(), set_cookies=(), body_text="", hops=())
    blocked_probe = replace(
        HTTP_FALLBACK, status_code=503, headers=(), set_cookies=(), body_text=""
    )
    run = evaluate_checks(snapshot(https=blocked_https, http_probe=blocked_probe, tls=None))
    for check_id in (*headers.HSTS_CHECK_IDS, *headers.HEADER_CHECK_IDS):
        assert run.check_coverage[check_id] == CheckAssessment(
            _EXPECTED_REVISED_CHECKS.get(check_id, 1), "error", "homepage_blocked"
        )


def test_page_parse_failure_records_parse_error_without_failing_the_scan(monkeypatch):
    class ExplodingParser:
        def __init__(self, *args, **kwargs):
            pass

        def feed(self, text):
            raise ValueError("malformed markup")

        def close(self):
            pass

    monkeypatch.setattr(page, "_PageParser", ExplodingParser)
    run = evaluate_checks(snapshot())
    emitted = [finding.id for finding in run.findings]
    assert "mixed-content-static" not in emitted
    assert "cms-version-exposure" not in emitted
    for check_id in page.PAGE_CHECK_IDS:
        assert run.check_coverage[check_id] == CheckAssessment(
            _EXPECTED_REVISED_CHECKS.get(check_id, 1), "error", "parse_error"
        )
    assert run.check_coverage["missing-csp"].status == "assessed"


SCAN_DAY = datetime(2026, 12, 17, tzinfo=UTC)
PUBLIC_HOME = "https://www.example.com/"


def page_run(body, *, date=SCAN_DAY, url=PUBLIC_HOME, truncated=False):
    return evaluate_checks(
        snapshot(
            scanned_at_utc=date,
            tls=good_tls(not_after_utc=date + timedelta(days=90)),
            https=https(final_url=url, body_text=body, body_truncated=truncated),
        )
    )


def by_id(run):
    return {item.id: item for item in run.findings}


@pytest.mark.parametrize(
    ("values", "missing"),
    [((), True), (("",), True), ((" \t ", ""), True), (("", "geolocation=()"), False)],
)
def test_permissions_policy_uses_nonblank_case_insensitive_values(values, missing):
    response_headers = headers_without("permissions-policy") + tuple(
        ("PeRmIsSiOnS-PoLiCy", value) for value in values
    )
    run = evaluate_checks(snapshot(https=https(headers=response_headers, body_truncated=True)))
    check = "missing-permissions-policy"
    assert run.check_coverage[check] == CheckAssessment(1, "assessed")
    assert (check in by_id(run)) is missing
    if missing:
        assert "Permissions-Policy" in by_id(run)[check].evidence
        assert "status 200" in by_id(run)[check].evidence


def test_new_homepage_checks_skip_mismatched_landing():
    run = evaluate_checks(
        snapshot(
            https=replace(BROKEN_HTTPS, final_url=PUBLIC_HOME),
            http_probe=replace(
                HTTP_FALLBACK,
                final_url="https://other.net/",
                body_text=(
                    '<meta name="generator" content="Drupal 7">'
                    '<script src="https://cdn.com/file"></script>'
                    '<form action="http://example.com/"></form>'
                ),
            ),
        )
    )
    for check in (
        "missing-permissions-policy",
        "missing-sri",
        "insecure-form-action",
        "outdated-cms",
    ):
        assert run.check_coverage[check] == CheckAssessment(
            _EXPECTED_REVISED_CHECKS.get(check, 1), "skipped", "missing_observation"
        )
        assert check not in by_id(run)


@pytest.mark.parametrize(
    ("markup", "expected"),
    [
        ('<script src="https://cdn.net/s" integrity=" "></script>', "finding"),
        ('<script src="https://cdn.net/s" integrity></script>', "finding"),
        ('<script src="https://cdn.net/s" integrity="anything"></script>', "assessed"),
        ('<script src="https://sub.example.com:8443/s"></script>', "assessed"),
        ('<script src="https://WWW.EXAMPLE.COM./s"></script>', "assessed"),
        (
            '<script src="https://cdn.net/s" '
            'type="APPLICATION/X-JAVASCRIPT; charset=utf-8"></script>',
            "finding",
        ),
        ('<script src="//cdn.net/s" type="MoDuLe"></script>', "finding"),
        ('<script src="//cdn.net/s" type="module;foo"></script>', "assessed"),
        ('<script src="//cdn.net/s" type="application/json"></script>', "assessed"),
        ('<link href="//cdn.net/s" rel="alternative&#9; StyleSheet">', "finding"),
        ('<link href="//cdn.net/s" rel="stylesheet modulepreload">', "assessed"),
        ('<link href="//cdn.net/s" rel="stylesheet&#160;alternative">', "assessed"),
        ('<script src="/first" src="//cdn.net/s"></script>', "assessed"),
        ('<link href="//cdn.net/first" href="/second" rel="stylesheet" rel="icon">', "finding"),
        ('<script src="//cdn.net/s" integrity="" integrity="foo"></script>', "finding"),
        ('<template><script src="//cdn.net/s"></script></template>', "assessed"),
        ('<noscript><link href="//cdn.net/s" rel="stylesheet"></noscript>', "assessed"),
        ('<base href="https://cdn.net/"><script src="/s"></script>', "assessed"),
        ('<base href="https://cdn.net/"><script src="?s"></script>', "assessed"),
        ('<base href="https://cdn.net/"><script src="#s"></script>', "assessed"),
        (
            '<script src="blob:https://cdn.net/s"></script><script src="data:a"></script>',
            "assessed",
        ),
        ('<script src="https://192.0.2.1/s"></script>', "unclassifiable_resource"),
        ('<script src="https://cdn.invalid/s"></script>', "unclassifiable_resource"),
        ('<script src="https://co.uk/s"></script>', "unclassifiable_resource"),
        ('<script src="https://cdn.net:/s"></script>', "unclassifiable_resource"),
        ('<script src="https://cdn.net:65536/s"></script>', "unclassifiable_resource"),
        ('<script src="https://u:p@cdn.net/s"></script>', "unclassifiable_resource"),
        ('<script src="https://cdn.net/s&#9;x"></script>', "unclassifiable_resource"),
        ('<script src="https://cdn.net/s\\x"></script>', "unclassifiable_resource"),
        ('<script src="https:///s"></script>', "unclassifiable_resource"),
        ('<script src="//[::1]junk/s"></script>', "unclassifiable_resource"),
        ('<script src="https://cdn.invalid/s" integrity="foo"></script>', "assessed"),
    ],
)
def test_sri_static_resource_scope(markup, expected):
    run = page_run(markup)
    if expected == "finding":
        assert by_id(run)["missing-sri"].confidence == "confirmed"
    else:
        assert "missing-sri" not in by_id(run)
    expected_entry = (
        CheckAssessment(1, "skipped", "unclassifiable_resource")
        if expected == "unclassifiable_resource"
        else CheckAssessment(1, "assessed")
    )
    assert run.check_coverage["missing-sri"] == expected_entry


@pytest.mark.parametrize(
    ("base", "scheme"),
    [
        ('<base href="http://elsewhere.org/">', "http"),
        ('<base href="http://example.com/" href="https://example.com/">', "http"),
        ('<base href=""> <base href="http://elsewhere.org/">', "https"),
        ('<base href="http://elsewhere.org:bad/">', "https"),
        ('<base href="http:elsewhere.org/">', "https"),
        ('<base href="data:hello">', "https"),
        ('<template><base href="http://elsewhere.org/"></template>', "https"),
        ('<base href="relative/path">', "https"),
    ],
)
def test_sri_first_base_and_url_evidence(base, scheme):
    run = page_run(base + '<script src=" //cdn.net/a?secret=x#fragment "></script>')
    assert by_id(run)["missing-sri"].evidence == f"script: {scheme}://cdn.net/a"


def test_sri_uses_landing_registrable_domain_and_idna():
    run = page_run(
        '<script src="//cdn.xn--bcher-kva.de/s"></script>'
        '<link rel="stylesheet" href="//example.com/a">',
        url="https://www.bücher.de/",
    )
    assert by_id(run)["missing-sri"].evidence == "link: https://example.com/a"
    run = page_run('<script src="//cdn.net/s"></script>', url="https://127.0.0.1/")
    assert run.check_coverage["missing-sri"].reason == "unclassifiable_resource"


@pytest.mark.parametrize(
    ("markup", "reason"),
    [
        ('<form action="/send"><button formaction="http://other.net/"></button></form>', None),
        ('<form action="//other.net/"></form><form action></form>', None),
        ('<form action="https://other.net/"></form><form></form>', None),
        ('<noscript><form action="http://other.net/"></form></noscript>', None),
        ('<form action="" action="http://other.net/"></form>', None),
        ('<form action="http://u:p@other.net/"></form>', "unclassifiable_resource"),
        ('<form action="http://other.net:bad/"></form>', "unclassifiable_resource"),
        ('<form action="http://other.net/&#10;foo"></form>', "unclassifiable_resource"),
        ('<form action="http:///send"></form>', "unclassifiable_resource"),
    ],
)
def test_form_actions_require_an_explicit_well_formed_http_url(markup, reason):
    run = page_run(markup)
    assert "insecure-form-action" not in by_id(run)
    assert run.check_coverage["insecure-form-action"] == CheckAssessment(
        1, "skipped" if reason else "assessed", reason
    )


def test_form_evidence_is_bounded_and_keeps_source_order():
    run = page_run(
        '<form method="get" action="  HTTP://other.net:8080/a?token=x#fragment  "></form>'
        '<form method="post" action="http://192.0.2.1/b"></form>'
        '<form method="dialog" action="http://other.net/c"></form>'
        '<form action="http://other.net/d"></form>'
    )
    finding = by_id(run)["insecure-form-action"]
    assert finding.evidence.splitlines() == [
        "form: http://other.net/a",
        "form: http://192.0.2.1/b",
        "form: http://other.net/c",
    ]


def test_truncated_page_keeps_only_supported_positive_observations(monkeypatch):
    markup = (
        '<script src="//cdn.net/relative"></script>'
        '<script src="https://cdn.net/absolute"></script>'
        '<form action="http://other.net/action"></form>'
        '<meta name="generator" content="Joomla! 3.10.11">'
    )
    monkeypatch.setattr(page, "MAX_BODY_BYTES", len(markup))
    run = page_run(markup + '<form action="http://other.net/outside"></form>')
    findings = by_id(run)
    assert (
        findings["missing-sri"].evidence == "script: https://cdn.net/absolute\n"
        "Note: Homepage body was truncated. Additional instances may appear later."
    )
    assert (
        findings["insecure-form-action"].evidence == "form: http://other.net/action\n"
        "Note: Homepage body was truncated. Additional instances may appear later."
    )
    assert "outdated-cms" not in findings
    assert run.check_coverage["outdated-cms"].reason == "truncated_body"
    run = page_run('<script src="//cdn.net/relative"></script>', truncated=True)
    assert "missing-sri" not in by_id(run)
    assert run.check_coverage["missing-sri"].reason == "truncated_body"
    assert run.check_coverage["insecure-form-action"].reason == "truncated_body"


def test_evaluation_parses_once_for_all_five_page_checks(monkeypatch):
    calls = []
    original = page._PageParser.feed

    def count(parser, data):
        calls.append(data)
        original(parser, data)

    monkeypatch.setattr(page._PageParser, "feed", count)
    markup = (
        '<meta name="generator" content="WordPress 5.8">'
        '<script src="http://cdn.net/file"></script>'
        '<form action="http://other.net/action"></form>'
    )
    run = page_run(markup)
    assert calls == [markup]
    assert by_id(run).keys() == set(page.PAGE_CHECK_IDS)


def test_new_page_parse_failure_precedes_truncation(monkeypatch):
    def fail(*args):
        raise ValueError("parse failed")

    monkeypatch.setattr(page._PageParser, "feed", fail)
    run = page_run("<p>example</p>", truncated=True)
    for check in ("missing-sri", "insecure-form-action", "outdated-cms"):
        assert run.check_coverage[check] == CheckAssessment(
            _EXPECTED_REVISED_CHECKS.get(check, 1), "error", "parse_error"
        )
    assert run.check_coverage["mixed-content-static"].reason == "truncated_body"


@pytest.mark.parametrize(
    ("generators", "days", "expected"),
    [
        (("WordPress 5.8",), 0, "outdated"),
        (("wOrDpReSs\t5.8.1",), 90, "outdated"),
        (("WordPress 5.8.1",), 91, "stale_cms_table"),
        (("WordPress 5.8.20",), 90, "reference"),
        (("WordPress 5.8.20",), 91, "stale_cms_table"),
        (("WordPress 5.8.20",), -1, "stale_cms_table"),
        (("Drupal 7",), 365, "end of life"),
        (("Drupal 7 (http://drupal.org)",), 365, "end of life"),
        (("Drupal 7 (https://www.drupal.org)",), 365, "end of life"),
        (("Drupal 7 (http://drupal.org.example)",), 0, "cms_version_unassessed"),
        (("Drupal 7 (http://drupal.org) beta",), 0, "cms_version_unassessed"),
        (("Joomla! 3 - Open Source Content Management",), 365, "end of life"),
        (("Joomla! - Open Source Content Management",), 0, "cms_version_unassessed"),
        (("Joomla! 3 (http://drupal.org)",), 0, "cms_version_unassessed"),
        (("WordPress 5.8 - Open Source Content Management",), 0, "cms_version_unassessed"),
        (("Drupal 7.0",), -1, "stale_cms_table"),
        (("Drupal 7.0",), 365, "end of life"),
        (("Joomla 3.10", " jOoMlA! 3.10 "), 365, "end of life"),
        (("Joomla 3",), 0, "end of life"),
        (("Joomla! 3.10.11",), 0, "end of life"),
        (("Joomla 3.10.0",), 0, "cms_version_unassessed"),
        (("WordPress 5.8.21",), 91, "cms_version_unassessed"),
        (("WordPress 5.8.0",), 0, "cms_version_unassessed"),
        (("WordPress 5",), 0, "cms_version_unassessed"),
        (("Drupal 7", "Joomla 3"), 0, "cms_version_unassessed"),
        (("WordPress 5.8", "WordPress 05.8"), 0, "cms_version_unassessed"),
        (("WordPress 5.8", "WordPress 5.8-beta"), 0, "cms_version_unassessed"),
        (("WordPress 5.8", "WordPress\n5.8"), 0, "cms_version_unassessed"),
        (("WordPress 5.8", "WordPress plugin 5.7"), 0, "outdated"),
        (("Plugin WordPress 5.8", "WordPress plugin 5.8"), 0, "cms_version_unassessed"),
        ((), 91, "cms_version_unassessed"),
    ],
)
def test_cms_declarations_and_freshness(generators, days, expected):
    body = "<p>Homepage</p>" + "".join(
        f'<meta name="generator" content="{value}">' for value in generators
    )
    run = page_run(body, date=SCAN_DAY + timedelta(days=days))
    check = "outdated-cms"
    if expected in {"outdated", "end of life", "reference"}:
        assert run.check_coverage[check] == CheckAssessment(2, "assessed")
        if expected == "reference":
            assert check not in by_id(run)
        else:
            finding = by_id(run)[check]
            assert finding.confidence == "likely"
            assert (
                f"Table dated 2026-12-17 lists it as {expected}. Source: https://"
                in finding.evidence
            )
    else:
        assert run.check_coverage[check] == CheckAssessment(2, "skipped", expected)
        assert check not in by_id(run)


def test_cms_exposure_asset_hints_do_not_establish_a_declaration():
    run = page_run('<script src="/wp-includes/js/wp-util.js?ver=5.8"></script>')
    assert "cms-version-exposure" in by_id(run)
    assert run.check_coverage["outdated-cms"].reason == "cms_version_unassessed"


@pytest.mark.parametrize(
    ("state", "values", "errors", "expected"),
    [
        ("nodata", (), (), "finding"),
        ("answer", ("0 issue example.net",), (), "assessed"),
        (None, ("0 issue example.net",), (), "assessed"),
        (None, (), (), "missing_observation"),
        ("nxdomain", (), (), "missing_observation"),
        ("error", (), (("caa", "SERVFAIL"),), "dns_error"),
        ("nodata", (), (("caa", "timeout"),), "dns_error"),
    ],
)
def test_caa_uses_host_scoped_observation(state, values, errors, expected):
    run = evaluate_checks(
        snapshot(
            host="www.example.com",
            dns=replace(CLEAN_DNS, caa_state=state, caa=values, errors=errors),
            https=https(final_url="https://elsewhere.net/"),
        )
    )
    check = "missing-caa"
    if expected == "finding":
        assert by_id(run)[check].evidence == "CAA query for www.example.com returned no CAA answer."
    else:
        assert check not in by_id(run)
    assert (
        run.check_coverage[check]
        == {
            "finding": CheckAssessment(2, "assessed"),
            "assessed": CheckAssessment(2, "assessed"),
            "missing_observation": CheckAssessment(2, "skipped", "missing_observation"),
            "dns_error": CheckAssessment(2, "error", "dns_error"),
        }[expected]
    )


@pytest.mark.parametrize(
    "mutation",
    [
        {"table_date": "20261217"},
        {"table_date": "2026-02-30"},
        {"unexpected": True},
        {"rows": []},
        {"rows": [{"product": "wordpress"}]},
        {
            "rows": [
                {
                    "product": "WordPress",
                    "version": [True],
                    "status": "eol",
                    "source": "https://example.com/",
                }
            ]
        },
        {
            "rows": [
                {
                    "product": "Drupal",
                    "version": [1, 2, 3, 4],
                    "status": "eol",
                    "source": "https://example.com/",
                }
            ]
        },
        {
            "rows": [
                {
                    "product": "Drupal",
                    "version": [10000],
                    "status": "eol",
                    "source": "https://example.com/",
                }
            ]
        },
        {
            "rows": [
                {
                    "product": "Drupal",
                    "version": [7],
                    "status": "unverified",
                    "source": "https://example.com/",
                }
            ]
        },
        {
            "rows": [
                {
                    "product": "Drupal",
                    "version": [7],
                    "status": "eol",
                    "source": "http://example.com/",
                }
            ]
        },
    ],
)
def test_invalid_cms_table_is_a_check_evaluation_error(mutation):
    import json

    from fairwarn.checks.cms import parse_cms_table

    resource = files("fairwarn.checks").joinpath("cms_versions.json")
    content = json.loads(resource.read_bytes())
    with pytest.raises(CheckEvaluationError):
        parse_cms_table(json.dumps(content | mutation).encode())


def test_cms_table_rejects_duplicates_and_oversized_input():
    import json

    from fairwarn.checks.cms import MAX_CMS_TABLE_BYTES, parse_cms_table

    resource = files("fairwarn.checks").joinpath("cms_versions.json")
    content = json.loads(resource.read_bytes())
    content["rows"].append(content["rows"][0])
    for raw in (
        json.dumps(content).encode(),
        b" " * (MAX_CMS_TABLE_BYTES + 1),
        b'{"table_date": "2026-12-17", "table_date": "2026-12-18", "rows": []}',
    ):
        with pytest.raises(CheckEvaluationError):
            parse_cms_table(raw)


def test_new_https_only_checks_skip_plain_http_but_cms_remains_assessable():
    run = page_run(
        '<meta name="generator" content="Drupal 7">'
        '<script src="https://cdn.net/s"></script>'
        '<form action="http://other.net/submit"></form>',
        url="http://example.com/",
    )
    assert "outdated-cms" in by_id(run)
    for check in ("missing-sri", "insecure-form-action"):
        assert check not in by_id(run)
        assert run.check_coverage[check] == CheckAssessment(1, "skipped", "non_https")


def test_wave_one_predicate_revisions():
    assert {check: registry.ACTIVE_REVISIONS[check] for check in WAVE_ONE_IDS} == {
        **dict.fromkeys(WAVE_ONE_IDS, 1),
        "missing-caa": 2,
        "outdated-cms": 2,
    }
    assert not WAVE_ONE_IDS.intersection(registry.LEGACY_V01_REVISIONS)


def test_catalog_has_neutral_check_names():
    catalog = load_catalog()
    assert set(catalog) == set(CHECK_REVISIONS)
    for meta in catalog.values():
        assert meta.check_name.strip()
        assert meta.check_name != meta.title
    assert (
        "This registrable domain is derived using the Public Suffix List "
        "and may differ from the DNS zone apex." in catalog["missing-dnssec"].whats_wrong
    )


@pytest.mark.parametrize(
    ("values", "unsafe"),
    [
        (("strict-origin, unsafe-url",), True),
        (("unsafe-url, strict-origin-when-cross-origin",), False),
        (("strict-origin", "unsafe-url"), True),
        (("unsafe-url", "strict-origin"), False),
        (("origin", " Unsafe-URL, unknown"), True),
    ],
)
def test_last_recognized_referrer_policy(values, unsafe):
    fields = headers_without("referrer-policy") + tuple(("Referrer-Policy", v) for v in values)
    findings = run_all_checks(snapshot(https=https(headers=fields)))
    assert ids(findings) == (["missing-referrer-policy"] if unsafe else [])
    if unsafe:
        assert findings[0].evidence == "Referrer-Policy: unsafe-url"


def test_sri_deduplicates_query_variants_before_capping():
    markup = "".join(
        f'<script src="https://www.googletagmanager.com/gtag/js?id={n}"></script>' for n in range(4)
    )
    assert (
        by_id(page_run(markup))["missing-sri"].evidence
        == "script: https://www.googletagmanager.com/gtag/js"
    )


def test_sri_counts_unique_resources_beyond_cap():
    markup = "".join(f'<script src="https://cdn{n}.net/a"></script>' for n in [3, 1, 3, 2, 5, 4, 4])
    assert by_id(page_run(markup))["missing-sri"].evidence.splitlines() == [
        "script: https://cdn3.net/a",
        "script: https://cdn1.net/a",
        "script: https://cdn2.net/a",
        "... and 2 more third-party resources without integrity attributes",
    ]


def test_truncated_stylesheet_is_unclassifiable():
    markup = '<link rel="stylesheet" href="//cdn.net/a.css">'
    response = replace(snapshot().https, body_text=markup, body_truncated=True)
    parsed = page.parse_homepage(response)
    assert page._sri_evidence(parsed, response.final_url) == ([], True)
    assert page_run(markup, truncated=True).check_coverage["missing-sri"].reason == "truncated_body"


def test_https_read_timeout_after_handshake_leaves_homepage_unassessed():
    from fairwarn.report import build_scan_report

    timeout = replace(BROKEN_HTTPS, error="The read operation timed out", failure_code=None)
    snap = snapshot(https=timeout, http_probe=HTTP_FALLBACK, tls=good_tls())
    run = evaluate_checks(snap)
    assert "https-unavailable" not in by_id(run)
    assert "http-no-https-redirect" in by_id(run)
    assert build_scan_report(snap, run).final_url is None
    for key in (
        "https-unavailable",
        *headers.HSTS_CHECK_IDS,
        "missing-sri",
        "mixed-content-static",
        "insecure-form-action",
    ):
        entry = run.check_coverage[key]
        assert (entry.status, entry.reason) == ("error", "http_error")


def test_unclassified_https_failure_without_handshake_keeps_http_fallback():
    failed = replace(BROKEN_HTTPS, failure_code=None)
    snap = snapshot(https=failed, http_probe=HTTP_FALLBACK, tls=None)
    assert snap.homepage_response is HTTP_FALLBACK
    assert "https-unavailable" in by_id(evaluate_checks(snap))


@pytest.mark.parametrize(
    ("product", "version", "tag"),
    [
        ("Drupal", (10,), "Drupal 10 (https://www.drupal.org)"),
        ("Joomla", (1, 5), "Joomla! 1.5 - Open Source Content Management"),
    ],
)
def test_stock_generator_matches_exact_table_row(product, version, tag):
    from fairwarn.checks.cms import CmsRow, CmsTable, match_cms

    row = CmsRow(product, version, "reference", "https://example.com/")
    table = CmsTable(SCAN_DAY, (row,))
    assert match_cms([tag], table, SCAN_DAY) == (row, None)
    assert match_cms([tag + " extra"], table, SCAN_DAY) == (None, "cms_version_unassessed")


@pytest.mark.parametrize(
    ("labels", "result", "expected_names"),
    [
        ("www.", "example.com", ("www.example.com", "example.com")),
        ("www.", "www.example.com", ("www.example.com",)),
        ("www.", "empty", ("www.example.com", "example.com")),
        ("www.", "nxdomain", ("www.example.com", "example.com")),
        ("www.shop.", "error", ("www.shop.example.com", "shop.example.com")),
        ("www.shop.", "shop.example.com", ("www.shop.example.com", "shop.example.com")),
        ("", "empty", ("example.com",)),
    ],
)
def test_caa_parent_lookup(labels, result, expected_names):
    from types import SimpleNamespace

    import dns.resolver

    from fairwarn.collector.dns_client import query_dns

    calls = []

    def resolve(name, kind, **kwargs):
        if kind == "CAA":
            calls.append(name)
            if name == result:
                return [SimpleNamespace(to_text=lambda: '0 issue "ca.example"')]
            if result == "error" and len(calls) == 2:
                raise dns.exception.Timeout
            if result == "nxdomain":
                raise dns.resolver.NXDOMAIN
        raise dns.resolver.NoAnswer

    host = labels + "example.com"
    records = query_dns(
        host,
        "example.com",
        resolver_factory=lambda: SimpleNamespace(resolve=resolve, use_edns=lambda **kw: None),
    )
    assert tuple(calls) == records.caa_query_names == expected_names
    assert records.caa_limit == "example.com"
    run = evaluate_checks(snapshot(host=host, dns=records))
    check = "missing-caa"
    if result in ("empty", "nxdomain"):
        assert (
            by_id(run)[check].evidence == f"No CAA answer for {', '.join(expected_names)}. "
            "Lookup stopped at the registrable domain (example.com)."
        )
    else:
        assert check not in by_id(run)
        if result == "error":
            assert run.check_coverage[check] == CheckAssessment(2, "error", "dns_error")
        else:
            assert records.caa_source == result
            assert records.caa == ('0 issue "ca.example"',)
            assert run.check_coverage[check] == CheckAssessment(2, "assessed")
