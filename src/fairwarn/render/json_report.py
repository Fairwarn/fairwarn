import json
from dataclasses import asdict
from datetime import UTC, datetime
from decimal import Decimal

from fairwarn.models import SEVERITY_RANK, Finding, ScanReport


def render_json(report: ScanReport) -> str:
    data = asdict(report)
    for field in ("schema_version", "check_coverage", "comparison", "packs"):
        if data.get(field) is None:
            del data[field]
    data["scanned_at_utc"] = report.scanned_at_utc.astimezone(UTC).isoformat()
    data["findings"] = [
        _finding_json(f)
        for f in sorted(report.findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.id))
    ]
    return json.dumps(data, indent=2, ensure_ascii=False, default=_encode) + "\n"


def _finding_json(finding: Finding) -> dict[str, object]:
    item = asdict(finding)
    if item.get("source") == "builtin":
        # The writer omits the default, so a built-in-only report stays byte-identical
        # to the schema 2 output that predates packs.
        del item["source"]
    return item


def _encode(value: object) -> str:
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()
    raise TypeError(f"Cannot serialize {type(value).__name__}")
