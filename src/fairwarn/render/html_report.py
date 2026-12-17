from dataclasses import replace
from importlib.resources import files
from urllib.parse import urlsplit

from jinja2 import Environment

from fairwarn.branding import BrandProfile
from fairwarn.checks.registry import load_catalog
from fairwarn.comparison import REASON_EXPLANATIONS, STATE_LABELS, comparison_note
from fairwarn.models import SEVERITY_RANK, ScanReport, sanitize_evidence


def _safe_citation(url: str) -> bool:
    try:
        parts = urlsplit(url)
        return (
            parts.scheme == "https"
            and bool(parts.hostname)
            and not parts.username
            and not parts.password
            and not any(ord(c) < 32 or ord(c) == 127 for c in url)
        )
    except ValueError:
        return False


def render_html(
    report: ScanReport,
    *,
    ai_context: str | None = None,
    brand: BrandProfile | None = None,
    print_layout: bool = False,
) -> str:
    template = (
        files("fairwarn.render.templates").joinpath("report.html.j2").read_text(encoding="utf-8")
    )
    env = Environment(autoescape=True)
    findings = [
        replace(
            f,
            evidence=sanitize_evidence(f.evidence),
            citations=tuple(c for c in f.citations if _safe_citation(c.url)),
        )
        for f in sorted(
            report.findings,
            key=lambda f: (-SEVERITY_RANK[f.severity], f.confidence != "confirmed", f.id),
        )
    ]
    counts = {
        severity: sum(f.severity == severity for f in findings)
        for severity in ("high", "medium", "low")
    }
    incomplete = [
        (check_id, entry.reason)
        for check_id, entry in sorted((report.check_coverage or {}).items())
        if entry.status != "assessed"
    ]
    catalog = load_catalog() if incomplete else {}
    incomplete_checks = [
        (
            catalog[check_id].check_name if check_id in catalog else check_id,
            check_id,
            REASON_EXPLANATIONS.get(reason, "") if reason else "",
        )
        for check_id, reason in incomplete
    ]
    if findings:
        high = counts["high"]
        gaps = len(findings) - high
        top = findings[0]
        priority = f"Fix {top.title} first"
        if top.id in {"missing-caa", "missing-dnssec"}:
            priority = f'Review "{top.title}" first'
        takeaway = (
            f"Found {high} high-priority {'issue' if high == 1 else 'issues'} and "
            f"{gaps} hardening {'gap' if gaps == 1 else 'gaps'} across passive checks. "
            f"{priority}"
        )
        if report.collection_warnings:
            takeaway += "; collection warnings below show where coverage was limited"
        if report.quote is not None and any(item.price is not None for item in report.quote.items):
            takeaway += "; a priced quote is included below"
        takeaway += "."
    elif incomplete:
        takeaway = "No findings in the checks that completed. Some checks could not be assessed."
    elif report.collection_warnings:
        takeaway = (
            "No findings were emitted for the checks that completed. "
            "See the collection warnings below for what could not be assessed."
        )
    else:
        takeaway = (
            "No issues detected across the passive checks that ran. "
            "Review the passive scope below for what requires an authorized active test."
        )
    if report.final_url is None and any(
        "Redirect limit reached" in warning for warning in report.collection_warnings
    ):
        takeaway = (
            "The homepage could not be assessed because the redirect limit was reached "
            "(possible redirect loop). " + takeaway
        )
    covered_titles = (
        {
            item.package_id: [f.title for f in findings if f.id in item.finding_ids]
            for item in report.quote.items
        }
        if report.quote is not None
        else {}
    )
    return env.from_string(template).render(
        report=report,
        ai_context=ai_context,
        brand=brand,
        print_layout=print_layout,
        findings=findings,
        counts=counts,
        takeaway=takeaway,
        incomplete_checks=incomplete_checks,
        covered_titles=covered_titles,
        comparison_states=STATE_LABELS,
        comparison_note=comparison_note,
    )
