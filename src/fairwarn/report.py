"""Shared snapshot-to-report conversion and severity threshold helpers."""

from collections.abc import Sequence

from fairwarn import __version__
from fairwarn.models import (
    SEVERITY_RANK,
    CheckRun,
    Finding,
    PackRef,
    PassiveSnapshot,
    PriceCard,
    ScanReport,
    Severity,
)
from fairwarn.pricing import build_quote

PASSIVE_NOTICE = "This passive scan inspected public DNS, TLS and homepage responses only."
NOT_CHECKED = (
    "Subresources were not fetched and JavaScript was not executed.",
    "Login tests, hidden-path probing and exploitation were not performed; "
    "these require an authorized active test.",
)


def build_scan_report(
    snapshot: PassiveSnapshot,
    run: CheckRun,
    *,
    prices: PriceCard | None = None,
    packs: Sequence[PackRef] = (),
) -> ScanReport:
    findings = run.findings
    return ScanReport(
        __version__,
        snapshot.target_input,
        snapshot.https.final_url
        or (
            snapshot.http_probe.final_url
            if snapshot.http_probe and not snapshot.https_fetch_inconclusive
            else None
        ),
        snapshot.scanned_at_utc,
        PASSIVE_NOTICE,
        NOT_CHECKED,
        snapshot.collection_warnings,
        findings,
        build_quote(findings, prices) if prices else None,
        schema_version=2,
        check_coverage=run.check_coverage,
        packs=tuple(packs) or None,
    )


def breached(findings: Sequence[Finding], fail_on: Severity | None) -> bool:
    return bool(
        fail_on and any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[fail_on] for f in findings)
    )
