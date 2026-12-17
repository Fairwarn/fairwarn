from collections.abc import Mapping

from fairwarn.checks import make_finding
from fairwarn.models import CheckAssessment, CheckMeta, Finding, PassiveSnapshot, registrable_domain


def evaluate_dns(
    snapshot: PassiveSnapshot, catalog: Mapping[str, CheckMeta]
) -> tuple[list[Finding], dict[str, CheckAssessment]]:
    records = snapshot.dns
    errors = dict(records.errors)
    name = registrable_domain(snapshot.host)
    findings = []
    coverage = {}
    for check_id, key, kind, query_name, state, values in (
        ("missing-caa", "caa", "CAA", snapshot.host, records.caa_state, records.caa),
        ("missing-dnssec", "dnskey", "DNSKEY", name, records.dnskey_state, records.dnskey),
    ):
        if key in errors or state == "error":
            entry = CheckAssessment(1, "error", "dns_error")
        elif query_name is None:
            entry = CheckAssessment(1, "skipped", "no_apex")
        elif state == "nodata":
            entry = CheckAssessment(1, "assessed")
            evidence = f"{kind} query for {query_name} returned no {kind} answer."
            findings.append(make_finding(catalog[check_id], "confirmed", evidence))
        elif values and (state == "answer" or (key == "caa" and state is None)):
            entry = CheckAssessment(1, "assessed")
        else:
            entry = CheckAssessment(1, "skipped", "missing_observation")
        coverage[check_id] = entry
    return findings, coverage
