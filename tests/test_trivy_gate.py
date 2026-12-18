import json
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    ("image", "severity", "fixed", "allowed"),
    [
        ("expected", "MEDIUM", "1", True),
        ("other", "LOW", "", False),
        ("expected", "HIGH", "1", False),
        ("expected", "CRITICAL", "1", False),
        ("expected", "HIGH", "", True),
    ],
)
def test_gate(tmp_path: Path, image: str, severity: str, fixed: str, allowed: bool) -> None:
    digest = tmp_path / "core.digests.json"
    digest.write_text(json.dumps({"linux/arm64": {"config": "expected"}}))
    report = tmp_path / "report.json"
    issue = {"Severity": severity, "FixedVersion": fixed}
    report.write_text(
        json.dumps({"Metadata": {"ImageID": image}, "Results": [{"Vulnerabilities": [issue]}]})
    )
    script = Path(__file__).parents[1] / "scripts/trivy-gate"
    result = subprocess.run([script, digest, "linux/arm64", report], check=False)
    assert (result.returncode == 0) == allowed
