"""Property tests for the saved-report, brand, cookie, header and homepage parsers."""

import base64
import io
import json
import re
import tempfile
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from email.utils import format_datetime
from pathlib import Path
from typing import get_args
from unittest.mock import patch as mock_patch

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st
from PIL import Image, PngImagePlugin

import fairwarn.branding as branding
import fairwarn.checks.packs as packs_module
import fairwarn.checks.page as page
from fairwarn.branding import BrandProfile, load_brand
from fairwarn.checks.cms import HTML_WHITESPACE, load_cms_table
from fairwarn.checks.headers import header_values, parse_max_age
from fairwarn.checks.leaks import cookie_flag_evidence
from fairwarn.checks.packs import CheckPack, PackLeaf
from fairwarn.checks.page import ResourceRef, evaluate_page
from fairwarn.checks.registry import load_catalog
from fairwarn.config import (
    MAX_BODY_BYTES,
    MAX_BRAND_NAME_CHARS,
    MAX_PAGE_EVIDENCE_ITEMS,
    MAX_REPORT_BYTES,
    MAX_REPORT_DEPTH,
)
from fairwarn.errors import BrandError, PackError, ReportInputError
from fairwarn.models import (
    CheckAssessment,
    Citation,
    CoverageReason,
    DnsRecords,
    Finding,
    HttpHop,
    HttpResult,
    PassiveSnapshot,
    QuoteItem,
    QuoteSummary,
    ScanReport,
)
from fairwarn.pack_loader import parse_pack
from fairwarn.report_input import load_report

# Text that every prose field stores unchanged: no controls, surrogates or bidi marks.
PROSE_ALPHABET = st.characters(exclude_categories=("Cc", "Cs", "Cf"))
PROSE = st.text(PROSE_ALPHABET, max_size=40)
SCAN_DAY = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
HOME_URL = "https://www.example.com/"
CATALOG = load_catalog()
CMS_TABLE = load_cms_table()


def homepage(body, *, truncated=False):
    return HttpResult(
        requested_url=HOME_URL,
        final_url=HOME_URL,
        status_code=200,
        headers=(),
        set_cookies=(),
        body_text=body,
        body_truncated=truncated,
        hops=(HttpHop(HOME_URL, 200, None),),
        error=None,
    )


def page_snapshot(body, *, truncated=False):
    return PassiveSnapshot(
        target_input="www.example.com",
        normalized_url=HOME_URL,
        host="www.example.com",
        apex_domain="example.com",
        scanned_at_utc=SCAN_DAY,
        dns=DnsRecords(a=(), aaaa=(), mx=(), txt=(), apex_txt=(), caa=(), dmarc_txt=(), errors=()),
        https=homepage(body, truncated=truncated),
        http_probe=None,
        tls=None,
        collection_warnings=(),
    )


# ---------------------------------------------------------------------------
# load_report
# ---------------------------------------------------------------------------

FINDING_POOL = ("missing-hsts", "weak-hsts", "missing-csp")
EXTRA_COVERAGE_POOL = ("missing-referrer-policy", "missing-x-content-type-options")
CITATION_URLS = (
    "https://www.rfc-editor.org/rfc/rfc6797",
    "https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security",
)
PRICES = st.integers(0, 5000).map(lambda n: f"{n // 100}.{n % 100:02d}")
TIMEZONE_OFFSETS = st.sampled_from([timezone(timedelta(hours=hours)) for hours in range(-12, 13)])
TIMESTAMPS = st.datetimes(
    min_value=datetime(1900, 1, 1),
    max_value=datetime(2999, 12, 31, 23, 59, 59),
    timezones=TIMEZONE_OFFSETS,
)


@st.composite
def schema_two_reports(draw):
    findings = draw(
        st.lists(
            st.tuples(
                st.sampled_from(FINDING_POOL),
                PROSE,
                PROSE,
                PROSE,
                st.lists(
                    st.tuples(st.sampled_from(("RFC 6797", "MDN")), st.sampled_from(CITATION_URLS)),
                    max_size=2,
                ),
            ),
            max_size=3,
            unique_by=lambda item: item[0],
        )
    )
    extra_ids = draw(st.sets(st.sampled_from(EXTRA_COVERAGE_POOL), max_size=2))
    # Sorted iteration keeps the draw stream identical across PYTHONHASHSEED values.
    revisions = {
        check_id: draw(st.integers(1, 3)) for check_id in sorted(set(FINDING_POOL) | extra_ids)
    }
    coverage = {
        check_id: {"revision": revision, "status": "assessed", "reason": None}
        for check_id, revision in revisions.items()
    }
    for check_id in extra_ids:
        coverage[check_id] = {
            "revision": revisions[check_id],
            "status": "skipped",
            "reason": draw(st.sampled_from(get_args(CoverageReason))),
        }
    scanned_at = draw(TIMESTAMPS)
    quote = None
    if draw(st.booleans()):
        quote = {
            "currency": draw(st.sampled_from(("USD", "EUR", "JPY"))),
            "items": draw(
                st.lists(
                    st.fixed_dictionaries(
                        {
                            "package_id": st.sampled_from(("tls-hardening", "dns-hardening")),
                            "name": PROSE,
                            "summary": PROSE,
                            "price": st.one_of(st.none(), PRICES),
                            "finding_ids": st.lists(st.sampled_from(FINDING_POOL), max_size=2),
                        }
                    ),
                    max_size=2,
                )
            ),
            "subtotal": draw(PRICES),
            "has_unpriced": draw(st.booleans()),
        }
    payload = {
        "fairwarn_version": draw(st.sampled_from(("0.2.1", "0.3.0", "future"))),
        "target_url": "example.com",
        "final_url": draw(st.sampled_from((None, "https://example.com/"))),
        "scanned_at_utc": scanned_at.isoformat(),
        "passive_notice": draw(PROSE),
        "not_checked": draw(st.lists(PROSE, max_size=3)),
        "collection_warnings": draw(st.lists(PROSE, max_size=3)),
        "schema_version": 2,
        "check_coverage": coverage,
        "findings": [
            {
                "id": finding_id,
                "title": title,
                "category": "Headers",
                "severity": draw(st.sampled_from(("low", "medium", "high"))),
                "confidence": draw(st.sampled_from(("confirmed", "likely"))),
                "whats_wrong": wrong,
                "what_could_happen": impact,
                "fix_effort": "small",
                "evidence": draw(PROSE),
                "citations": [{"label": label, "url": url} for label, url in citations],
                "fix_package": "security-headers",
            }
            for finding_id, title, wrong, impact, citations in findings
        ],
        "quote": quote,
    }
    expected = ScanReport(
        payload["fairwarn_version"],
        "example.com",
        payload["final_url"],
        scanned_at,
        payload["passive_notice"],
        tuple(payload["not_checked"]),
        tuple(payload["collection_warnings"]),
        tuple(
            Finding(
                raw["id"],
                raw["title"],
                raw["category"],
                raw["severity"],
                raw["confidence"],
                raw["whats_wrong"],
                raw["what_could_happen"],
                raw["fix_effort"],
                raw["evidence"],
                tuple(Citation(item["label"], item["url"]) for item in raw["citations"]),
                raw["fix_package"],
            )
            for raw in payload["findings"]
        ),
        None
        if quote is None
        else QuoteSummary(
            quote["currency"],
            tuple(
                QuoteItem(
                    item["package_id"],
                    item["name"],
                    item["summary"],
                    None if item["price"] is None else Decimal(item["price"]),
                    tuple(item["finding_ids"]),
                )
                for item in quote["items"]
            ),
            Decimal(quote["subtotal"]),
            quote["has_unpriced"],
        ),
        2,
        {
            check_id: CheckAssessment(entry["revision"], entry["status"], entry["reason"])
            for check_id, entry in coverage.items()
        },
    )
    return payload, expected


@given(schema_two_reports())
def test_valid_schema_two_reports_round_trip(painted):
    payload, expected = painted
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "report.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        loaded = load_report(path)
    assert loaded == expected
    assert loaded.schema_version == 2
    assert list(loaded.check_coverage) == sorted(loaded.check_coverage)
    assert {finding.id for finding in loaded.findings} <= set(loaded.check_coverage)


@given(
    st.sampled_from(("duplicate_top", "duplicate_finding", "nonfinite_top", "nonfinite_quote")),
    st.sampled_from(("NaN", "Infinity", "-Infinity")),
)
def test_structured_corruptions_are_rejected(corruption, token):
    payload = {
        "fairwarn_version": "0.2.1",
        "target_url": "example.com",
        "final_url": "https://example.com/",
        "scanned_at_utc": "2026-01-01T00:00:00+00:00",
        "passive_notice": "notice",
        "not_checked": [],
        "collection_warnings": [],
        "schema_version": 2,
        "check_coverage": {"missing-hsts": {"revision": 1, "status": "assessed", "reason": None}},
        "findings": [
            {
                "id": "missing-hsts",
                "title": "HSTS is missing",
                "category": "Headers",
                "severity": "medium",
                "confidence": "confirmed",
                "whats_wrong": "wrong",
                "what_could_happen": "impact",
                "fix_effort": "small",
                "evidence": "evidence",
                "citations": [],
                "fix_package": "security-headers",
            }
        ],
        "quote": {"currency": "USD", "items": [], "subtotal": "0", "has_unpriced": False},
    }
    body = json.dumps(payload)
    if corruption == "duplicate_top":
        body = body[:-1] + ', "passive_notice": "again"}'
    elif corruption == "duplicate_finding":
        # Same ID twice so the rejection can only come from the duplicate-key guard.
        body = body.replace('"id": "missing-hsts"', '"id": "missing-hsts", "id": "missing-hsts"', 1)
    elif corruption == "nonfinite_quote":
        body = body.replace('"subtotal": "0"', f'"subtotal": {token}')
    else:
        body = body[:-1] + f', "future_field": {token}}}'
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "report.json"
        path.write_text(body, encoding="utf-8")
        with pytest.raises(ReportInputError):
            load_report(path)


@given(st.integers(MAX_REPORT_DEPTH - 3, MAX_REPORT_DEPTH + 2))
def test_depth_boundary_loads_only_inside_the_cap(depth):
    payload = {
        "fairwarn_version": "0.1.1",
        "target_url": "example.com",
        "final_url": None,
        "scanned_at_utc": "2026-01-01T00:00:00+00:00",
        "passive_notice": "notice",
        "not_checked": [],
        "collection_warnings": [],
        "findings": [],
        "quote": None,
    }
    head = json.dumps(payload)[:-1]
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "report.json"
        path.write_text(f'{head}, "future_field": {"[" * depth}{"]" * depth}}}', encoding="utf-8")
        if depth <= MAX_REPORT_DEPTH - 1:
            assert load_report(path).fairwarn_version == "0.1.1"
        else:
            with pytest.raises(ReportInputError, match="nesting"):
                load_report(path)


@given(st.integers(0, 60), st.sampled_from((b"\xff", b"\xfe", b"\x80")))
def test_invalid_utf8_bytes_are_rejected(position, byte):
    body = json.dumps(
        {
            "fairwarn_version": "0.2.1",
            "target_url": "example.com",
            "passive_notice": "notice " * 4,
        }
    ).encode()
    raw = body + byte + b"}" if position > len(body) else body[:position] + byte + body[position:]
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "report.json"
        path.write_bytes(raw)
        with pytest.raises(ReportInputError, match="UTF-8"):
            load_report(path)


def test_report_size_cap_boundary():
    payload = {
        "fairwarn_version": "0.2.1",
        "target_url": "example.com",
        "final_url": "https://example.com/",
        "scanned_at_utc": "2026-01-01T00:00:00+00:00",
        "passive_notice": "notice",
        "not_checked": [],
        "collection_warnings": [],
        "findings": [],
        "quote": None,
        "schema_version": 2,
        "check_coverage": {},
    }
    head = json.dumps(payload)[:-1] + ',"filler": "'
    filler = "a" * (MAX_REPORT_BYTES - len(head) - 2)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "report.json"
        path.write_text(head + filler + '"}', encoding="utf-8")
        assert path.stat().st_size == MAX_REPORT_BYTES
        assert load_report(path).fairwarn_version == "0.2.1"
        path.write_text(head + filler + 'a"}', encoding="utf-8")
        with pytest.raises(ReportInputError, match="size"):
            load_report(path)


# ---------------------------------------------------------------------------
# load_brand
# ---------------------------------------------------------------------------

BRAND_WORDS = st.text(alphabet="abcdeXZ019 -.", max_size=40).filter(lambda s: s.strip(" "))
LABELS = st.from_regex(r"[a-z]{1,8}", fullmatch=True)
HOSTNAMES = st.lists(LABELS, min_size=2, max_size=3).map(".".join)
HTTPS_CONTACTS = st.tuples(HOSTNAMES, st.from_regex(r"(/path[a-z]{0,8})?", fullmatch=True)).map(
    lambda parts: f"https://{parts[0]}{parts[1]}"
)
MAILTO_CONTACTS = st.from_regex(r"[a-z][a-z0-9+-]{0,10}", fullmatch=True).flatmap(
    lambda local: HOSTNAMES.map(lambda host: f"mailto:{local}@{host}")
)


@st.composite
def brand_payloads(draw):
    name = draw(BRAND_WORDS)
    contact = draw(st.one_of(st.none(), HTTPS_CONTACTS, MAILTO_CONTACTS))
    cta = draw(BRAND_WORDS) if contact is not None and draw(st.booleans()) else None
    footer = draw(st.one_of(st.none(), BRAND_WORDS))
    payload = {"name": name}
    if contact is not None:
        payload["contact_url"] = contact
    if cta is not None:
        payload["cta_label"] = cta
    if footer is not None:
        payload["footer_text"] = footer
    expected = BrandProfile(
        name.strip(" "),
        contact,
        cta.strip(" ") if cta is not None else ("Contact agency" if contact is not None else None),
        None,
        footer.strip(" ") if footer is not None else None,
    )
    return payload, expected


@given(brand_payloads())
def test_valid_brand_files_keep_declared_fields(painted):
    payload, expected = painted
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "studio.yaml"
        path.write_text(yaml.safe_dump(payload, width=4096), encoding="utf-8")
        assert load_brand(path) == expected


LONG_NAME = "a" * (MAX_BRAND_NAME_CHARS + 1)
INVALID_BRANDS = st.sampled_from(
    (
        "anchor: &a Studio\nname: *a\n",
        "name: &a Studio\n",
        "name: One\nname: Two\n",
        "name:\n  nested: true\n",
        f"name: {LONG_NAME}\n",
        "name: S\ntitle: Extra\n",
        "name: S\ncta_label: Talk\n",
        "name: S\ncontact_url: http://example.com/\n",
        "name: S\ncontact_url: ftp://example.com/\n",
        "name: S\ncontact_url: https://%zz.example.com/\n",
        "name: S\ncontact_url: mailto:bad local@example.com\n",
        "name: S\nlogo_path: ../logo.png\n",
    )
)


@given(INVALID_BRANDS)
def test_invalid_brand_files_are_rejected_without_logo_io(text):
    def fail(*args, **kwargs):
        raise AssertionError("rejected brand file still loaded its logo")

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\nnot-really-an-image")
        path = root / "studio.yaml"
        # Cases that carry their own logo_path keep a single path key, so their
        # rejection comes from path handling rather than the duplicate-key guard.
        prefix = "" if "logo_path:" in text else "logo_path: logo.png\n"
        path.write_text(prefix + text, encoding="utf-8")
        with mock_patch.object(branding, "_load_logo", fail), pytest.raises(BrandError):
            load_brand(path)


def png_bytes(size=(48, 16), color=(10, 20, 30)):
    buffer = io.BytesIO()
    Image.new("RGB", size, color).save(buffer, format="PNG")
    return buffer.getvalue()


def jpeg_bytes(size=(48, 16), color=(200, 10, 10)):
    buffer = io.BytesIO()
    Image.new("RGB", size, color).save(buffer, format="JPEG", quality=90)
    return buffer.getvalue()


def write_logo_brand(directory, data, name="logo.png"):
    root = Path(directory)
    (root / name).write_bytes(data)
    path = root / "studio.yaml"
    path.write_text(f"name: S\nlogo_path: {name}\n", encoding="utf-8")
    return path


@given(
    st.tuples(st.integers(1, 48), st.integers(1, 48)),
    st.sampled_from(("RGB", "L")),
    st.booleans(),
)
def test_generated_logos_reencode_to_canonical_images(size, mode, jpeg):
    seeded = Image.new(mode, size, (5, 6, 7) if mode == "RGB" else 5)
    buffer = io.BytesIO()
    if jpeg:
        exif = Image.Exif()
        exif[0x010E] = "seeded description"
        seeded.save(
            buffer, format="JPEG", quality=90, exif=exif.tobytes(), comment=b"seeded comment"
        )
    else:
        text = PngImagePlugin.PngInfo()
        text.add_text("Title", "seeded title")
        text.add_text("Description", "seeded description")
        seeded.save(buffer, format="PNG", pnginfo=text)
    # The inputs really carry metadata, so a pass-through loader cannot satisfy
    # the stripped-output assertions below.
    sample = Image.open(io.BytesIO(buffer.getvalue()))
    sample.load()
    if jpeg:
        assert sample.info.get("comment") == b"seeded comment"
        assert sample.getexif().get(0x010E) == "seeded description"
    else:
        assert sample.info.get("Title") == "seeded title"
        assert sample.info.get("Description") == "seeded description"
    with tempfile.TemporaryDirectory() as directory:
        path = write_logo_brand(directory, buffer.getvalue(), "logo.jpg" if jpeg else "logo.png")
        profile = load_brand(path)
    mime = "image/jpeg" if jpeg else "image/png"
    assert profile.logo_data_url.startswith(f"data:{mime};base64,")
    raw = base64.b64decode(profile.logo_data_url.split(",", 1)[1])
    image = Image.open(io.BytesIO(raw))
    image.load()
    assert image.format == ("JPEG" if jpeg else "PNG")
    assert image.size == size
    if jpeg:
        assert not {"exif", "comment", "icc_profile"}.intersection(image.info)
    else:
        assert image.info == {}


@st.composite
def truncated_logos(draw):
    jpeg = draw(st.booleans())
    data = jpeg_bytes() if jpeg else png_bytes()
    return jpeg, data[: draw(st.integers(0, len(data) - 1))]


@given(truncated_logos())
def test_truncated_logo_signatures_are_rejected(painted):
    jpeg, data = painted
    with tempfile.TemporaryDirectory() as directory:
        path = write_logo_brand(directory, data, "logo.jpg" if jpeg else "logo.png")
        with pytest.raises(BrandError):
            load_brand(path)


@st.composite
def length_mutated_pngs(draw):
    body = bytearray(png_bytes())
    offsets = []
    cursor = 8
    while cursor + 8 <= len(body):
        offsets.append(cursor)
        cursor += 12 + int.from_bytes(body[cursor : cursor + 4], "big")
    offset = offsets[draw(st.integers(0, len(offsets) - 1))]
    original = int.from_bytes(body[offset : offset + 4], "big")
    replacement = draw(
        st.sampled_from((0, 1, original - 1, original + 1, 0x7FFFFFFF)).filter(
            lambda value: value != original and value >= 0
        )
    )
    return bytes(body[:offset] + replacement.to_bytes(4, "big") + body[offset + 4 :])


@given(length_mutated_pngs())
def test_png_chunk_length_mutations_are_rejected(data):
    with tempfile.TemporaryDirectory() as directory:
        path = write_logo_brand(directory, data)
        with pytest.raises(BrandError):
            load_brand(path)


# ---------------------------------------------------------------------------
# Set-Cookie flags
# ---------------------------------------------------------------------------

COOKIE_NAMES = st.from_regex(r"[a-z]{1,6}", fullmatch=True)


@st.composite
def cookie_attributes(draw):
    parts = []
    state = {"secure": False, "httponly": False, "maxage": None, "expires_expired": False}
    for _ in range(draw(st.integers(0, 5))):
        kind = draw(st.sampled_from(("secure", "httponly", "maxage", "expires", "noise")))
        if kind == "secure":
            parts.append(draw(st.sampled_from(("Secure", "secure", "SECURE", "SeCuRe"))))
            state["secure"] = True
        elif kind == "httponly":
            parts.append(draw(st.sampled_from(("HttpOnly", "httponly", "HTTPONLY"))))
            state["httponly"] = True
        elif kind == "maxage":
            value = draw(st.integers(-(10**6), 10**6))
            key = draw(st.sampled_from(("Max-Age", "max-age", "MAX-AGE")))
            parts.append(f"{key}={value}")
            state["maxage"] = value
        elif kind == "expires":
            key = draw(st.sampled_from(("Expires", "expires")))
            mode = draw(st.sampled_from(("past", "future", "garbage")))
            if mode == "past":
                stamp = format_datetime(SCAN_DAY - timedelta(days=1), usegmt=True)
            elif mode == "future":
                stamp = format_datetime(SCAN_DAY + timedelta(days=1), usegmt=True)
            else:
                stamp = draw(st.sampled_from(("never", "", "Wed, 99 Zzz 2026 00:00:00 GMT")))
            parts.append(f"{key}={stamp}")
            state["expires_expired"] = mode == "past"
        else:
            key = draw(st.sampled_from(("SameSite", "Path", "Priority")))
            parts.append(f"{key}={draw(st.sampled_from(('Lax', '/', 'High')))}")
    return parts, state


@st.composite
def set_cookie_fields(draw):
    fields = []
    for _ in range(draw(st.integers(1, 4))):
        name = draw(COOKIE_NAMES)
        value = draw(st.sampled_from(("t", "abc123", "", '""')))
        parts, state = draw(cookie_attributes())
        raw = f"{name}={value}" + ("; " + "; ".join(parts) if parts else "")
        expired = state["expires_expired"] if state["maxage"] is None else state["maxage"] <= 0
        if value.strip() in {"", '""'} or expired:
            expected = None
        else:
            missing = [flag for flag in ("Secure", "HttpOnly") if not state[flag.casefold()]]
            expected = None if not missing else f"{name}=<redacted> (missing: {', '.join(missing)})"
        fields.append((raw, expected))
    return fields


@given(set_cookie_fields())
def test_cookie_flag_evidence_matches_missing_flag_oracle(fields):
    for raw, expected in fields:
        assert cookie_flag_evidence(raw, SCAN_DAY) == expected


# ---------------------------------------------------------------------------
# Header name matching and HSTS max-age grammar
# ---------------------------------------------------------------------------

HSTS_NAME = "strict-transport-security"
HSTS_CASES = (
    "strict-transport-security",
    "Strict-Transport-Security",
    "STRICT-TRANSPORT-SECURITY",
    "StRiCt-TrAnSpOrT-Security",
)
HSTS_DECOY_NAMES = (
    "strict-transport-security2",
    "x-strict-transport-security",
    "strict-transport-security-extra",
)
HSTS_NON_DIRECTIVES = ("maxage=60", "max-age", "maximum-age=9", "age=1", "session")
NOISE_HEADERS = (
    ("content-type", "text/html"),
    ("x-frame-options", "deny"),
    ("referrer-policy", "strict-origin"),
)


@st.composite
def hsts_values(draw):
    spelling = draw(st.sampled_from(("max-age", "Max-Age", "MAX-AGE")))
    spacing = draw(st.sampled_from(("=", " = ", "=\t", " =")))
    zeros = draw(st.sampled_from(("", "0", "00")))
    value = draw(st.integers(0, 10**9))
    prefix = draw(st.sampled_from(("", "includeSubDomains; ", "preload; ", "foo=bar; ")))
    suffix = draw(st.sampled_from(("", "; includeSubDomains", "; preload")))
    if draw(st.booleans()):
        return f"{prefix}{spelling}{spacing}{zeros}{value}{suffix}", int(f"{zeros}{value}")
    return f"{prefix}{draw(st.sampled_from(HSTS_NON_DIRECTIVES))}{suffix}", None


@st.composite
def header_sets(draw):
    entries = []
    for _ in range(draw(st.integers(0, 3))):
        raw, expected = draw(hsts_values())
        padding = draw(st.sampled_from(("", " ", "\t", " \t")))
        entries.append((draw(st.sampled_from(HSTS_CASES)), padding + raw, expected, True))
    for _ in range(draw(st.integers(0, 2))):
        entries.append(
            (
                draw(st.sampled_from(HSTS_DECOY_NAMES)),
                draw(st.from_regex(r"[a-z0-9; =]{0,20}", fullmatch=True)),
                None,
                False,
            )
        )
    for _ in range(draw(st.integers(0, 2))):
        entries.append(draw(st.sampled_from(NOISE_HEADERS)) + (None, False))
    return draw(st.permutations(entries))


@given(header_sets())
def test_header_values_and_max_age_match_structured_oracle(entries):
    response = HttpResult(
        requested_url=HOME_URL,
        final_url=HOME_URL,
        status_code=200,
        headers=tuple((name, value) for name, value, _, _ in entries),
        set_cookies=(),
        body_text="",
        body_truncated=False,
        hops=(),
        error=None,
    )
    expected = [value for _, value, _, is_target in entries if is_target]
    directives = [value for _, _, value, is_target in entries if is_target]
    assert header_values(response, HSTS_NAME) == expected
    assert parse_max_age(expected) == next(
        (value for value in directives if value is not None), None
    )


# ---------------------------------------------------------------------------
# Homepage markup parsing
# ---------------------------------------------------------------------------

SCRIPT_SRCS = (
    ("https://assets.example.com/app.js", "first"),
    ("https://cdn.other.net/widget.js", "third"),
    ("http://cdn.other.net/track.js", "http"),
    ("//cdn.other.net/lib.js", "scheme_rel"),
    ("/local/app.js", "relative"),
    ("data:text/javascript,run()", "other_scheme"),
    ("https://203.0.113.9/x.js", "ip"),
    ("https://cdn.other.net/a b.js", "malformed"),
)
LINK_HREFS = (
    ("https://assets.example.com/site.css", "first"),
    ("https://cdn.other.net/theme.css", "third"),
    ("http://cdn.other.net/old.css", "http"),
    ("//cdn.other.net/print.css", "scheme_rel"),
    ("/local/site.css", "relative"),
)
SCRIPT_TYPES = (
    (None, True),
    ("", True),
    ("module", True),
    ("text/javascript", True),
    ("TEXT/JavaScript", True),
    ("text/javascript; charset=utf-8", True),
    ("application/json", False),
)
INTEGRITIES = ("", "sha256-AAAA", "   ")
LINK_RELS = (
    "stylesheet",
    "Stylesheet",
    "alternate stylesheet",
    "stylesheet preload",
    " icon stylesheet",
    "prefetch",
)
FORM_ACTIONS = (
    ("http://cdn.other.net/submit", "ok"),
    ("http://www.example.com/submit", "ok"),
    ("https://cdn.other.net/submit", "https"),
    ("/submit", "relative"),
    ("", "empty"),
    ("//cdn.other.net/submit", "scheme_rel"),
    ("http://cdn other.net/x", "malformed"),
    ("http://me:pw@cdn.other.net/", "credentials"),
    ("http://cdn.other.net:65536/", "bad_port"),
    ("   http://cdn.other.net/s   ", "padded_ok"),
)
GENERATOR_CONTENTS = (
    "WordPress 5.8",
    "WordPress 5.8.1",
    "WordPress 5.8.20",
    "WordPress 5.9",
    "WordPress 5",
    "WordPress 5.8.0",
    "wordpress 5.8",
    "WordPress  5.8",
    "WordPress\t5.8",
    "Joomla! 3.10.11",
    "Joomla 3",
    "Drupal 7",
    "Drupal 7.0",
    "WordPress 05.8",
    "WordPress 5.8-beta",
    "WordPress 99999.1",
    "WordPress plugin 5.8",
    "Handmade CMS 1.0",
)
BASE_HREFS = ("http://elsewhere.org/", "https://elsewhere.org/", "/sub/", "", "javascript:x")
JUNK_MARKUP = ("<div", "<!-- open comment", "</p>", "< div>", "<?xml version='1.0'>")
CMS_PRODUCTS = {
    "wordpress": "WordPress",
    "drupal": "Drupal",
    "joomla": "Joomla",
    "joomla!": "Joomla",
}
CMS_ROWS = {
    ("WordPress", (5, 8)): ("outdated", "https://wordpress.org/download/releases/"),
    ("WordPress", (5, 8, 1)): ("outdated", "https://wordpress.org/download/releases/"),
    ("WordPress", (5, 8, 20)): ("reference", "https://wordpress.org/download/releases/"),
    ("Drupal", (7,)): ("eol", "https://www.drupal.org/psa-2025-01-06"),
    ("Drupal", (7, 0)): ("eol", "https://www.drupal.org/psa-2025-01-06"),
    ("Joomla", (3,)): ("eol", "https://docs.joomla.org/Joomla%21_CMS_versions/en"),
    ("Joomla", (3, 10)): ("eol", "https://docs.joomla.org/Joomla%21_CMS_versions/en"),
    ("Joomla", (3, 10, 11)): ("eol", "https://docs.joomla.org/Joomla%21_CMS_versions/en"),
}
VERSION_GRAMMAR = re.compile(r"(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){0,2}")
DECLARATION = re.compile(r"(\S+)(\s+)(\d.*)", re.DOTALL)
FETCHABLE_LINK_RELS = {
    "stylesheet",
    "icon",
    "apple-touch-icon",
    "preload",
    "prefetch",
    "manifest",
    "modulepreload",
}
IGNORED_LINK_RELS = FETCHABLE_LINK_RELS - {"stylesheet"}


@st.composite
def page_markups(draw):
    structure = {
        "resources": [],
        "form_actions": [],
        "cms_generators": [],
        "base_href": None,
        "refs": [],
        "generators_all": [],
    }
    fragments = []
    for _ in range(draw(st.integers(0, 8))):
        kind = draw(
            st.sampled_from(("script", "link", "form", "generator", "base", "iframe", "filler"))
        )
        inert = kind != "base" and draw(st.booleans())
        if kind == "script":
            src, src_kind = draw(st.sampled_from(SCRIPT_SRCS))
            script_type, qualifying = draw(st.sampled_from(SCRIPT_TYPES))
            integrity = draw(st.sampled_from(INTEGRITIES))
            attributes = [f'src="{src}"']
            if script_type is not None:
                attributes.append(f'type="{script_type}"')
            attributes.append(f'integrity="{integrity}"')
            if draw(st.booleans()):
                flipped = "sha256-AAAA" if integrity == "" else ""
                attributes.append(f'integrity="{flipped}"')
            if not inert and qualifying:
                structure["resources"].append(("script", src, src_kind, integrity))
            structure["refs"].append(("script", src, True))
            fragments.append(f"<script {' '.join(attributes)}></script>")
        elif kind == "link":
            href, href_kind = draw(st.sampled_from(LINK_HREFS))
            first_rel = draw(st.sampled_from(LINK_RELS))
            integrity = draw(st.sampled_from(INTEGRITIES))
            last_rel = first_rel
            attributes = [f'href="{href}"', f'rel="{first_rel}"']
            if draw(st.booleans()):
                second_rel = draw(st.sampled_from(("icon", "stylesheet")))
                if second_rel != first_rel:
                    attributes.append(f'rel="{second_rel}"')
                    last_rel = second_rel
            attributes.append(f'integrity="{integrity}"')
            tokens = set(first_rel.casefold().split())
            if not inert and "stylesheet" in tokens and not tokens.intersection(IGNORED_LINK_RELS):
                structure["resources"].append(("link", href, href_kind, integrity))
            fetchable = bool(set(last_rel.casefold().split()).intersection(FETCHABLE_LINK_RELS))
            structure["refs"].append(("link", href, fetchable))
            fragments.append(f"<link {' '.join(attributes)}>")
        elif kind == "form":
            action, action_kind = draw(st.sampled_from(FORM_ACTIONS))
            if not inert:
                structure["form_actions"].append((action, action_kind))
            fragments.append(f'<form action="{action}"></form>')
        elif kind == "generator":
            content = draw(st.sampled_from(GENERATOR_CONTENTS))
            name_case = draw(st.sampled_from(("generator", "Generator", "GENERATOR")))
            if not inert:
                structure["cms_generators"].append(content)
            structure["generators_all"].append(content)
            fragments.append(f'<meta name="{name_case}" content="{content}">')
        elif kind == "base":
            href = draw(st.sampled_from(BASE_HREFS))
            if structure["base_href"] is None:
                structure["base_href"] = href
            fragments.append(f'<base href="{href}">')
        elif kind == "iframe":
            structure["refs"].append(("iframe", "https://cdn.other.net/frame", True))
            fragments.append('<iframe src="https://cdn.other.net/frame"></iframe>')
        else:
            fragments.append(draw(st.sampled_from(("<p>text</p>", "<div></div>"))))
        if inert:
            fragments[-1] = f"<template>{fragments[-1]}</template>"
    fragments.append(draw(st.sampled_from(JUNK_MARKUP)))
    html = "".join(fragments)
    return f"<!doctype html><html><head>{html}</head><body></body></html>", structure


def sri_expected(resources, base_scheme, truncated):
    evidence = []
    unclassifiable = False
    for tag, url, kind, integrity in resources:
        if integrity.strip(HTML_WHITESPACE):
            continue
        effective = url
        if kind == "scheme_rel":
            if truncated:
                continue
            effective = f"{base_scheme}:{url}"
        if kind in ("third", "http", "scheme_rel"):
            line = f"{tag}: {effective}"
            if line not in evidence:
                evidence.append(line)
        elif kind in ("ip", "malformed"):
            unclassifiable = True
    overflow = len(evidence) - MAX_PAGE_EVIDENCE_ITEMS
    if overflow > 0:
        noun = "resource" if overflow == 1 else "resources"
        evidence[MAX_PAGE_EVIDENCE_ITEMS:] = [
            f"... and {overflow} more third-party {noun} without integrity attributes"
        ]
    return evidence, unclassifiable


def form_expected(actions):
    evidence = []
    unclassifiable = False
    for raw, kind in actions:
        url = raw.strip(HTML_WHITESPACE)
        if url[:7].lower() != "http://":
            continue
        if kind in ("ok", "padded_ok"):
            evidence.append(f"form: {url}")
            if len(evidence) == MAX_PAGE_EVIDENCE_ITEMS:
                break
        elif kind in ("malformed", "credentials", "bad_port"):
            unclassifiable = True
    return evidence, unclassifiable


def cms_expected(generators):
    declarations = set()
    for content in generators:
        declaration = DECLARATION.fullmatch(content.strip(HTML_WHITESPACE))
        if declaration is None:
            continue
        name, separator, version = declaration.groups()
        product = CMS_PRODUCTS.get(name.casefold())
        if product is None:
            continue
        if separator.strip(" \t") or not VERSION_GRAMMAR.fullmatch(version):
            return None, "cms_version_unassessed", None
        declarations.add((product, tuple(int(part) for part in version.split("."))))
    if len(declarations) != 1:
        return None, "cms_version_unassessed", None
    product, declared = declarations.pop()
    row = CMS_ROWS.get((product, declared))
    if row is None:
        return None, "cms_version_unassessed", None
    status, source = row
    if status == "reference":
        return (product, declared), None, None
    label = "end of life" if status == "eol" else "outdated"
    version = ".".join(map(str, declared))
    evidence = (
        f"Homepage declares {product} {version}. Table dated 2026-12-17 lists it as "
        f"{label}. Source: {source}."
    )
    return (product, declared), None, evidence


@given(page_markups(), st.booleans())
def test_homepage_findings_and_coverage_match_structural_oracle(markup, truncated):
    body, structure = markup
    findings, coverage = evaluate_page(page_snapshot(body, truncated=truncated), CATALOG, CMS_TABLE)
    parse_homepage_of(body, truncated)

    base_scheme = "http" if structure["base_href"] == "http://elsewhere.org/" else "https"
    sri_evidence, sri_unclassifiable = sri_expected(structure["resources"], base_scheme, truncated)
    form_evidence, form_unclassifiable = form_expected(structure["form_actions"])
    _, cms_reason, cms_evidence = cms_expected(structure["cms_generators"])

    expected_findings = []
    mixed = [
        f"{tag}: {url}"
        for tag, url, fetchable in structure["refs"]
        if fetchable and url.strip().casefold().startswith("http://")
    ]
    if mixed:
        expected_findings.append(("mixed-content-static", "\n".join(mixed)))
    exposed = [
        f"generator meta: {content}"
        for content in structure["generators_all"]
        if re.search(r"wordpress|drupal|joomla", content, re.IGNORECASE)
        and re.search(r"\d+\.\d+", content)
    ]
    if exposed:
        expected_findings.append(("cms-version-exposure", "\n".join(exposed)))
    if sri_evidence:
        expected_findings.append(("missing-sri", "\n".join(sri_evidence)))
    if form_evidence:
        expected_findings.append(("insecure-form-action", "\n".join(form_evidence)))
    if cms_evidence and not truncated:
        expected_findings.append(("outdated-cms", cms_evidence))
    if truncated:
        expected_findings = [
            (
                key,
                value
                + "\nNote: Homepage body was truncated. Additional instances may appear later.",
            )
            for key, value in expected_findings
        ]
    assert [(finding.id, finding.evidence) for finding in findings] == expected_findings

    body_status = "skipped" if truncated else "assessed"
    body_reason = "truncated_body" if truncated else None

    def gate(evidence, unclassifiable):
        if evidence:
            return CheckAssessment(1, "assessed", None)
        if unclassifiable and not truncated:
            return CheckAssessment(1, "skipped", "unclassifiable_resource")
        return CheckAssessment(1, body_status, body_reason)

    if truncated:
        cms_entry = CheckAssessment(1, "skipped", "truncated_body")
    elif cms_reason is not None:
        cms_entry = CheckAssessment(1, "skipped", cms_reason)
    else:
        cms_entry = CheckAssessment(1, "assessed", None)
    assert coverage == {
        "mixed-content-static": CheckAssessment(1, body_status, body_reason),
        "cms-version-exposure": CheckAssessment(1, body_status, body_reason),
        "missing-sri": gate(sri_evidence, sri_unclassifiable),
        "insecure-form-action": gate(form_evidence, form_unclassifiable),
        "outdated-cms": cms_entry,
    }


@given(page_markups())
def test_parsed_page_evidence_matches_structure(markup):
    body, structure = markup
    parsed = parse_homepage_of(body, False)
    assert list(parsed.resources) == [
        ResourceRef(tag, url, integrity.strip(HTML_WHITESPACE))
        for tag, url, _, integrity in structure["resources"]
    ]
    assert list(parsed.form_actions) == [raw for raw, _ in structure["form_actions"]]
    assert list(parsed.cms_generators) == structure["cms_generators"]
    assert parsed.base_href == structure["base_href"]
    assert parsed.truncated is False


def test_sri_evidence_keeps_only_the_first_capped_entries():
    fragments = "".join(
        f'<script src="https://cdn.other.net/app{n}.js"></script>'
        for n in range(1, MAX_PAGE_EVIDENCE_ITEMS + 2)
    )
    body = f"<!doctype html><html><head>{fragments}</head><body></body></html>"
    findings, coverage = evaluate_page(page_snapshot(body), CATALOG, CMS_TABLE)
    parse_homepage_of(body, False)
    expected = [
        f"script: https://cdn.other.net/app{n}.js" for n in range(1, MAX_PAGE_EVIDENCE_ITEMS + 1)
    ]
    assert [(finding.id, finding.evidence) for finding in findings] == [
        (
            "missing-sri",
            "\n".join(expected)
            + "\n... and 1 more third-party resource without integrity attributes",
        )
    ]
    assert coverage["missing-sri"] == CheckAssessment(1, "assessed", None)


def test_form_evidence_keeps_only_the_first_capped_entries():
    fragments = "".join(
        f'<form action="http://cdn.other.net/submit{n}"></form>'
        for n in range(1, MAX_PAGE_EVIDENCE_ITEMS + 2)
    )
    body = f"<!doctype html><html><head>{fragments}</head><body></body></html>"
    findings, coverage = evaluate_page(page_snapshot(body), CATALOG, CMS_TABLE)
    parse_homepage_of(body, False)
    expected = [
        f"form: http://cdn.other.net/submit{n}" for n in range(1, MAX_PAGE_EVIDENCE_ITEMS + 1)
    ]
    assert [(finding.id, finding.evidence) for finding in findings] == [
        ("insecure-form-action", "\n".join(expected))
    ]
    assert coverage["insecure-form-action"] == CheckAssessment(1, "assessed", None)


def parse_homepage_of(body, truncated):
    parsed = page.parse_homepage(homepage(body, truncated=truncated))
    assert parsed is not None
    return parsed


def test_adversarial_body_cap_counts_one_parse():
    calls = []
    real = page.parse_homepage

    def counting(response):
        calls.append(response)
        return real(response)

    filler = "x" * MAX_BODY_BYTES
    with mock_patch.object(page, "parse_homepage", counting):
        _, coverage = evaluate_page(page_snapshot(filler), CATALOG, CMS_TABLE)
    assert len(calls) == 1
    assert coverage["missing-sri"] == CheckAssessment(1, "assessed", None)
    assert coverage["outdated-cms"] == CheckAssessment(1, "skipped", "cms_version_unassessed")

    calls.clear()
    with mock_patch.object(page, "parse_homepage", counting):
        _, coverage = evaluate_page(page_snapshot(filler + "y"), CATALOG, CMS_TABLE)
    assert len(calls) == 1
    assert coverage["missing-sri"] == CheckAssessment(1, "skipped", "truncated_body")
    assert coverage["mixed-content-static"] == CheckAssessment(1, "skipped", "truncated_body")

    calls.clear()
    adversarial = '<a href="' * (MAX_BODY_BYTES // 10 + 1)
    with mock_patch.object(page, "parse_homepage", counting):
        findings, coverage = evaluate_page(
            page_snapshot(adversarial, truncated=True), CATALOG, CMS_TABLE
        )
    assert len(calls) == 1
    assert findings == []
    assert set(coverage.values()) == {CheckAssessment(1, "skipped", "truncated_body")}


# --- pack loader properties ------------------------------------------------


PACK_SCALARS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(-(10**6), 10**6),
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(st.characters(exclude_categories=("Cs",)), max_size=24),
)


def yaml_trees():
    return st.recursive(
        PACK_SCALARS,
        lambda children: st.one_of(
            st.lists(children, max_size=4),
            st.dictionaries(PACK_SCALARS, children, max_size=4),
        ),
        max_leaves=30,
    )


@given(yaml_trees())
def test_arbitrary_yaml_documents_give_a_pack_or_a_pack_error(tree):
    text = yaml.safe_dump(tree, allow_unicode=True)
    try:
        pack = parse_pack(text.encode("utf-8"), "property.yaml")
    except PackError:
        return
    assert isinstance(pack, CheckPack)
    assert pack.ref.namespace and pack.checks


MATCHER_CASES = [
    ("present", None),
    ("absent", None),
    ("equals", "abc"),
    ("not_equals", "abc"),
    ("contains", "bc"),
    ("not_contains", "bc"),
    ("prefix", "ab"),
    ("not_prefix", "ab"),
    ("suffix", "bc"),
    ("not_suffix", "bc"),
    ("one_of", ("a", "b")),
    ("not_one_of", ("a", "b")),
    ("count_gte", 1),
    ("count_lte", 2),
]

UP_MATCHERS = frozenset(
    {"present", "equals", "contains", "prefix", "suffix", "one_of", "count_gte"}
)


def matcher_oracle(matcher, value, values, ignore_case):
    if matcher == "present":
        return len(values) > 0
    if matcher == "absent":
        return len(values) == 0
    if matcher == "count_gte":
        return len(values) >= value
    if matcher == "count_lte":
        return len(values) <= value
    compared = values
    expected = value
    if ignore_case:
        compared = [entry.casefold() for entry in values]
        expected = (
            expected.casefold()
            if isinstance(expected, str)
            else tuple(item.casefold() for item in expected)
        )
    if matcher in ("equals", "not_equals"):
        hit = any(entry == expected for entry in compared)
    elif matcher in ("contains", "not_contains"):
        hit = any(expected in entry for entry in compared)
    elif matcher in ("prefix", "not_prefix"):
        hit = any(entry.startswith(expected) for entry in compared)
    elif matcher in ("suffix", "not_suffix"):
        hit = any(entry.endswith(expected) for entry in compared)
    else:
        options = set(expected)
        hit = any(entry in options for entry in compared)
    return hit if matcher in UP_MATCHERS else not hit


@given(
    st.sampled_from(MATCHER_CASES),
    st.lists(st.text(st.characters(exclude_categories=("Cs",)), max_size=12), max_size=4),
    st.booleans(),
)
def test_matcher_results_match_a_reference_oracle(case, values, ignore_case):
    matcher, value = case
    observed = tuple(values)
    leaf = PackLeaf("header", "x-foo", matcher, value, ignore_case)
    result = packs_module._matcher_result(leaf, observed)
    assert isinstance(result, bool)
    assert result == matcher_oracle(matcher, value, observed, ignore_case)
