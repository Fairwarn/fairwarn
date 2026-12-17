"""Render the batch index with autoescaped rows and a strict zero-JS CSP."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC
from importlib.resources import files
from typing import TYPE_CHECKING

from jinja2 import Environment

if TYPE_CHECKING:
    from fairwarn.batch import BatchResult, BatchSummary

STATUS_LABELS: Mapping[str, str] = {
    "complete": "Complete",
    "incomplete": "Incomplete",
    "failed": "Failed",
    "not_run": "Not run",
    "duplicate": "Duplicate",
}

# Fixed, operator-facing phrases; raw remote error strings never reach the index.
REASON_LABELS: Mapping[str, str] = {
    "invalid_target": "The target line was rejected during preflight.",
    "scan_failed": "The scan failed.",
    "output_failed": "The report file could not be written.",
    "circuit_open": "Not run: the batch stopped after repeated identical network failures.",
    "deadline": "Not run: the batch deadline was reached.",
    "interrupted": "Not run: the batch was interrupted.",
    "dns_timeout": "Failed: the address lookup timed out.",
    "dns_no_address": "Failed: no address was found for the name.",
    "dns_failure": "Failed: the address lookup failed.",
    "connect_timeout": "Failed: the connection timed out.",
    "connect_failure": "Failed: the connection failed.",
}


def _reason_text(row: BatchResult, links: Mapping[int, str | None]) -> str:
    if row.status == "duplicate" and row.duplicate_of is not None:
        return f"Duplicate of line {row.duplicate_of}."
    return REASON_LABELS.get(row.reason or "", "")


def _link(row: BatchResult, links: Mapping[int, str | None]) -> str | None:
    if row.report_name is not None:
        return row.report_name
    if row.duplicate_of is not None:
        return links.get(row.duplicate_of)
    return None


def render_batch_index(summary: BatchSummary) -> str:
    """Render the operator-facing index for one finished batch run."""
    template = (
        files("fairwarn.render.templates")
        .joinpath("batch_index.html.j2")
        .read_text(encoding="utf-8")
    )
    env = Environment(autoescape=True)
    links = {row.line: row.report_name for row in summary.rows}
    rows = [
        {
            "line": row.line,
            "display_url": row.display_url,
            "status": STATUS_LABELS[row.status],
            "report_name": _link(row, links),
            "breached": row.breached,
            "reason": _reason_text(row, links),
        }
        for row in summary.rows
    ]
    counts = {
        "complete": sum(row.status == "complete" for row in summary.rows),
        "incomplete": sum(row.status == "incomplete" for row in summary.rows),
        "failed": sum(row.status == "failed" for row in summary.rows),
        "not_run": sum(row.status == "not_run" for row in summary.rows),
        "duplicate": sum(row.status == "duplicate" for row in summary.rows),
    }
    return env.from_string(template).render(
        rows=rows,
        counts=counts,
        started_at_utc=summary.started_at_utc.astimezone(UTC).isoformat(),
        finished_at_utc=summary.finished_at_utc.astimezone(UTC).isoformat(),
    )
