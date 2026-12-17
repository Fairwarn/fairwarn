import re
from collections.abc import Mapping, Sequence
from urllib.parse import urlsplit

from fairwarn.checks import (
    demote_absence_claims,
    homepage_absence_blocked,
    homepage_issue,
    make_finding,
)
from fairwarn.config import HSTS_MIN_MAX_AGE
from fairwarn.models import CheckAssessment, CheckMeta, Finding, HttpResult, PassiveSnapshot

_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}
_ABSENT = "(absent)"
HSTS_CHECK_IDS = ("missing-hsts", "weak-hsts")
HEADER_CHECK_IDS = (
    "missing-csp",
    "missing-framing-protection",
    "missing-x-content-type-options",
    "missing-referrer-policy",
    "missing-permissions-policy",
)


def check_headers(snapshot: PassiveSnapshot, catalog: Mapping[str, CheckMeta]) -> list[Finding]:
    response = snapshot.homepage_response
    if response is None:
        return []
    where = response.final_url or response.requested_url
    status = response.status_code
    findings = []

    if urlsplit(where).scheme == "https":
        hsts_values = header_values(response, "strict-transport-security")
        if not hsts_values:
            evidence = f"{where} (status {status}) sent no Strict-Transport-Security header"
            findings.append(make_finding(catalog["missing-hsts"], "confirmed", evidence))
        else:
            max_age = parse_max_age(hsts_values)
            if max_age is not None and max_age < HSTS_MIN_MAX_AGE:
                evidence = f"Strict-Transport-Security: {hsts_values[0]}"
                findings.append(make_finding(catalog["weak-hsts"], "confirmed", evidence))

    csp_values = header_values(response, "content-security-policy")
    if not csp_values:
        evidence = f"{where} (status {status}) sent no Content-Security-Policy header"
        findings.append(make_finding(catalog["missing-csp"], "confirmed", evidence))

    frame_options = header_values(response, "x-frame-options")
    protected = any(value.strip().casefold() in {"deny", "sameorigin"} for value in frame_options)
    protected = protected or has_frame_ancestors(csp_values)
    if not protected:
        evidence = "\n".join(
            [
                f"X-Frame-Options: {frame_options[0] if frame_options else _ABSENT}",
                f"Content-Security-Policy: {csp_values[0] if csp_values else _ABSENT}",
            ]
        )
        findings.append(make_finding(catalog["missing-framing-protection"], "confirmed", evidence))

    nosniff = header_values(response, "x-content-type-options")
    if not nosniff or all(value.strip().casefold() != "nosniff" for value in nosniff):
        evidence = (
            f"X-Content-Type-Options: {nosniff[0]}"
            if nosniff
            else f"{where} (status {status}) sent no X-Content-Type-Options header"
        )
        findings.append(
            make_finding(catalog["missing-x-content-type-options"], "confirmed", evidence)
        )

    referrer = header_values(response, "referrer-policy")
    policy = None
    for value in referrer:
        for token in value.split(","):
            candidate = token.strip().casefold()
            if candidate in _REFERRER_POLICIES:
                policy = candidate
    if not referrer or policy == "unsafe-url":
        evidence = (
            f"Referrer-Policy: {policy}"
            if referrer
            else f"{where} (status {status}) sent no Referrer-Policy header"
        )
        findings.append(make_finding(catalog["missing-referrer-policy"], "confirmed", evidence))
    if (
        response.final_url is not None
        and not homepage_absence_blocked(snapshot, response)
        and not any(value.strip(" \t") for value in header_values(response, "permissions-policy"))
    ):
        evidence = f"Homepage response (status {status}) sent no nonblank Permissions-Policy header"
        findings.append(make_finding(catalog["missing-permissions-policy"], "confirmed", evidence))
    return findings


def header_values(response: HttpResult, name: str) -> list[str]:
    return [value for key, value in response.headers if key.casefold() == name]


def headers_coverage(snapshot: PassiveSnapshot) -> dict[str, CheckAssessment]:
    response = snapshot.homepage_response
    if response is None:
        reason = homepage_issue(snapshot)
        return {
            check_id: CheckAssessment(1, "error", reason)
            for check_id in (*HSTS_CHECK_IDS, *HEADER_CHECK_IDS)
        }
    https_homepage = urlsplit(response.final_url or response.requested_url).scheme == "https"
    if not https_homepage:
        non_https = CheckAssessment(1, "skipped", "non_https")
        coverage = {check_id: non_https for check_id in HSTS_CHECK_IDS}
        coverage.update((check_id, CheckAssessment(1, "assessed")) for check_id in HEADER_CHECK_IDS)
        return demote_absence_claims(coverage, snapshot, response)

    coverage = {check_id: CheckAssessment(1, "assessed") for check_id in HEADER_CHECK_IDS}
    coverage["missing-hsts"] = CheckAssessment(1, "assessed")
    hsts_values = header_values(response, "strict-transport-security")
    if not hsts_values:
        coverage["weak-hsts"] = CheckAssessment(1, "skipped", "header_absent")
    elif parse_max_age(hsts_values) is None:
        coverage["weak-hsts"] = CheckAssessment(1, "skipped", "unparseable_hsts")
    else:
        coverage["weak-hsts"] = CheckAssessment(1, "assessed")
    return demote_absence_claims(coverage, snapshot, response)


def parse_max_age(values: Sequence[str]) -> int | None:
    for value in values:
        match = _MAX_AGE_RE.search(value)
        if match:
            return int(match.group(1))
    return None


def has_frame_ancestors(csp_values: Sequence[str]) -> bool:
    for value in csp_values:
        for directive in value.split(";"):
            name = directive.strip().split(maxsplit=1)
            if name and name[0].casefold() == "frame-ancestors":
                return True
    return False
