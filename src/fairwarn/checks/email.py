import re
from collections.abc import Mapping

from fairwarn.checks import make_finding
from fairwarn.models import PassiveSnapshot

_SPF_RE = re.compile(r"v=spf1(?:\s|$)", re.IGNORECASE)
_DMARC_RE = re.compile(r"v=DMARC1(?=$|[;\s])", re.IGNORECASE)
_MONITORED_RE = re.compile(r"(?:^|;)\s*p=none(?=$|[;\s])", re.IGNORECASE)
_ALL_MECHANISMS = frozenset({"-all", "~all", "?all", "+all"})


def check_email(snapshot: PassiveSnapshot, catalog: Mapping) -> list:
    if snapshot.apex_domain is None:
        return []
    errors = dict(snapshot.dns.errors)
    findings = []

    spf_records = [record for record in snapshot.dns.apex_txt if is_spf(record)]
    if "apex_txt" not in errors and not spf_records:
        evidence = f"apex {snapshot.apex_domain} TXT records: {join(snapshot.dns.apex_txt)}"
        findings.append(make_finding(catalog["missing-spf"], "confirmed", evidence))
    if len(spf_records) > 1 or (len(spf_records) == 1 and not spf_states_policy(spf_records[0])):
        evidence = f"SPF records on {snapshot.apex_domain}:\n" + "\n".join(spf_records)
        findings.append(make_finding(catalog["invalid-spf"], "confirmed", evidence))

    dmarc_records = [record for record in snapshot.dns.dmarc_txt if is_dmarc(record)]
    if "dmarc_txt" not in errors and not dmarc_records:
        evidence = f"_dmarc.{snapshot.apex_domain} TXT records: {join(snapshot.dns.dmarc_txt)}"
        findings.append(make_finding(catalog["missing-dmarc"], "confirmed", evidence))
    monitored = [record for record in dmarc_records if _MONITORED_RE.search(record)]
    if monitored:
        findings.append(make_finding(catalog["weak-dmarc"], "confirmed", "\n".join(monitored)))
    return findings


def is_spf(record: str) -> bool:
    return bool(_SPF_RE.match(record.strip()))


def is_dmarc(record: str) -> bool:
    return bool(_DMARC_RE.match(record.strip()))


def spf_states_policy(record: str) -> bool:
    lowered = record.casefold()
    return bool(_ALL_MECHANISMS & set(lowered.split())) or "redirect=" in lowered


def join(records: tuple[str, ...]) -> str:
    return "; ".join(records) if records else "(none)"
