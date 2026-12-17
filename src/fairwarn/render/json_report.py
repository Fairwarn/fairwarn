import json
from dataclasses import asdict
from datetime import UTC, datetime
from decimal import Decimal

from fairwarn.models import SEVERITY_RANK, ScanReport


def render_json(report: ScanReport) -> str:
    data = asdict(report)
    for field in ("schema_version", "check_coverage", "comparison"):
        if data.get(field) is None:
            del data[field]
    data["scanned_at_utc"] = report.scanned_at_utc.astimezone(UTC).isoformat()
    data["findings"] = [
        asdict(f) for f in sorted(report.findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.id))
    ]
    return json.dumps(data, indent=2, ensure_ascii=False, default=_encode) + "\n"


def _encode(value: object) -> str:
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()
    raise TypeError(f"Cannot serialize {type(value).__name__}")
