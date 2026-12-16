import re
from collections.abc import Mapping

from fairwarn.checks import make_finding
from fairwarn.checks.headers import header_values
from fairwarn.models import PassiveSnapshot

_VERSION_RE = re.compile(r"\d+\.\d+")


def check_leaks(snapshot: PassiveSnapshot, catalog: Mapping) -> list:
    response = snapshot.https
    if response.error is not None or response.status_code is None:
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

    # SameSite=None without Secure is already covered by the missing Secure flag.
    unflagged = [cookie for cookie in response.set_cookies if cookie_needs_flags(cookie)]
    if unflagged:
        findings.append(
            make_finding(catalog["insecure-cookie-flags"], "confirmed", "\n".join(unflagged))
        )
    return findings


def cookie_needs_flags(cookie: str) -> bool:
    attributes = [part.strip().casefold() for part in cookie.split(";")[1:]]
    secure = "secure" in attributes
    httponly = "httponly" in attributes
    return not secure or not httponly
