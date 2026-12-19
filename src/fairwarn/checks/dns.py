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
        elif state == "nodata" or (
            key == "caa"
            and state == "nxdomain"
            and records.caa_query_names
            and records.caa_query_names[-1] == records.caa_limit
        ):
            entry = CheckAssessment(1, "assessed")
            evidence = f"{kind} query for {query_name} returned no {kind} answer."
            if key == "caa" and records.caa_limit:
                names = ", ".join(records.caa_query_names)
                evidence = (
                    f"No CAA answer for {names}. "
                    f"Lookup stopped at the registrable domain ({records.caa_limit})."
                )
            findings.append(make_finding(catalog[check_id], "confirmed", evidence))
        elif values and (state == "answer" or (key == "caa" and state is None)):
            entry = CheckAssessment(1, "assessed")
        else:
            entry = CheckAssessment(1, "skipped", "missing_observation")
        coverage[check_id] = entry
    return findings, coverage
