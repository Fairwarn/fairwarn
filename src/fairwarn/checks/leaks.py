import re
from collections.abc import Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from fairwarn.checks import demote_absence_claims, homepage_issue, make_finding
from fairwarn.checks.headers import header_values
from fairwarn.models import CheckAssessment, CheckMeta, Finding, PassiveSnapshot

_VERSION_RE = re.compile(r"\d+\.\d+")
LEAK_CHECK_IDS = ("header-version-leak", "insecure-cookie-flags")


def check_leaks(snapshot: PassiveSnapshot, catalog: Mapping[str, CheckMeta]) -> list[Finding]:
    response = snapshot.homepage_response
    if response is None:
        return []
    findings = []

    versioned = []
    for name in ("server", "x-powered-by"):
        for value in header_values(response, name):
            if _VERSION_RE.search(value):
                versioned.append(f"{name.title()}: {value}")
    if versioned:
        findings.append(
            make_finding(catalog["header-version-leak"], "confirmed", "\n".join(versioned))
        )

    unflagged = [
        evidence
        for cookie in response.set_cookies
        if (evidence := cookie_flag_evidence(cookie, snapshot.scanned_at_utc)) is not None
    ]
    if unflagged:
        findings.append(
            make_finding(catalog["insecure-cookie-flags"], "confirmed", "\n".join(unflagged))
        )
    return findings


def leaks_coverage(snapshot: PassiveSnapshot) -> dict[str, CheckAssessment]:
    response = snapshot.homepage_response
    if response is None:
        reason = homepage_issue(snapshot)
        return {check_id: CheckAssessment(1, "error", reason) for check_id in LEAK_CHECK_IDS}
    coverage = {check_id: CheckAssessment(1, "assessed") for check_id in LEAK_CHECK_IDS}
    return demote_absence_claims(coverage, snapshot, response)


def cookie_flag_evidence(cookie: str, scanned_at: datetime) -> str | None:
    pair, *parts = cookie.split(";")
    name, separator, value = pair.partition("=")
    if not separator or not name.strip() or value.strip() in {"", '""'}:
        return None

    attributes = {}
    for part in parts:
        key, _, attribute_value = part.partition("=")
        attributes[key.strip().casefold()] = attribute_value.strip()
    max_age = attributes.get("max-age", "")
    if re.fullmatch(r"-?[0-9]+", max_age):
        if max_age.startswith("-") or not max_age.strip("0"):
            return None
    elif expires := attributes.get("expires"):
        try:
            expiry = parsedate_to_datetime(expires)
        except (TypeError, ValueError, OverflowError):
            pass
        else:
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=UTC)
            if expiry <= scanned_at:
                return None

    missing = [flag for flag in ("Secure", "HttpOnly") if flag.casefold() not in attributes]
    if not missing:
        return None
    return f"{name.strip()}=<redacted> (missing: {', '.join(missing)})"
