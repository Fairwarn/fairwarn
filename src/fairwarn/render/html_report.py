from dataclasses import replace
from importlib.resources import files
from urllib.parse import urlsplit

from jinja2 import Environment, select_autoescape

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


def render_html(report: ScanReport) -> str:
    template = (
        files("fairwarn.render.templates").joinpath("report.html.j2").read_text(encoding="utf-8")
    )
    env = Environment(autoescape=select_autoescape(["html", "j2"]))
    findings = [
        replace(
            f,
            evidence=sanitize_evidence(f.evidence),
            citations=tuple(c for c in f.citations if _safe_citation(c.url)),
        )
        for f in sorted(report.findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.id))
    ]
    counts = {
        severity: sum(f.severity == severity for f in findings)
        for severity in ("high", "medium", "low")
    }
    return env.from_string(template).render(report=report, findings=findings, counts=counts)
