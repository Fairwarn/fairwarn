from dataclasses import replace
from importlib.resources import files
from urllib.parse import urlsplit

from jinja2 import Environment

from fairwarn.branding import BrandProfile
from fairwarn.comparison import STATE_LABELS, comparison_note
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
    report: ScanReport, *, ai_context: str | None = None, brand: BrandProfile | None = None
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
    if findings:
        high = counts["high"]
        gaps = len(findings) - high
        takeaway = (
            f"Found {high} high-priority {'issue' if high == 1 else 'issues'} and "
            f"{gaps} hardening {'gap' if gaps == 1 else 'gaps'} across passive checks. "
            f"Fix {findings[0].title} first"
        )
        if report.collection_warnings:
            takeaway += "; collection warnings below show where coverage was limited"
        if report.quote is not None and any(item.price is not None for item in report.quote.items):
            takeaway += "; a priced quote is included below"
        takeaway += "."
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
        findings=findings,
        counts=counts,
        takeaway=takeaway,
        covered_titles=covered_titles,
        comparison_states=STATE_LABELS,
        comparison_note=comparison_note,
    )
