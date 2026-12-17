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
    "collection_warning": "Collection warning",
    "truncated_body": "Response body truncated",
    "incomplete_coverage": "Incomplete check coverage",
    "invalid_target": "The target line was rejected during preflight.",
    "scan_failed": "The scan failed.",
    "output_failed": "The report file could not be written.",
    "dns_timeout": "Failed: the address lookup timed out.",
    "dns_no_address": "Failed: no address was found for the name.",
    "dns_failure": "Failed: the address lookup failed.",
    "connect_timeout": "Failed: the connection timed out.",
    "connect_failure": "Failed: the connection failed.",
}

# Batch stop reasons word themselves by row status: an admitted scan that hit
# the deadline or cancellation failed, while a row never admitted did not run.
STOP_REASON_LABELS: Mapping[str, str] = {
    "circuit_open": "the batch stopped after repeated identical network failures",
    "deadline": "the batch deadline was reached",
    "interrupted": "the batch was interrupted",
}


def _reason_text(row: BatchResult) -> str:
    if row.status == "duplicate" and row.duplicate_of is not None:
        return f"Duplicate of line {row.duplicate_of}."
    if row.reason is None:
        return ""
    if row.reason in STOP_REASON_LABELS:
        state = "Failed" if row.status == "failed" else "Not run"
        return f"{state}: {STOP_REASON_LABELS[row.reason]}."
    return REASON_LABELS.get(row.reason, "")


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
            "reason": _reason_text(row),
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
