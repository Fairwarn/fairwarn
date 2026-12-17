import os
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile


def test_wheel_contains_loadable_cms_table(tmp_path):
    root = Path(__file__).resolve().parent.parent
    subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(tmp_path)],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    (wheel,) = tmp_path.glob("*.whl")
    with ZipFile(wheel) as archive:
        assert "fairwarn/checks/cms_versions.json" in archive.namelist()

    code = """
from datetime import date
from importlib.resources import files
from pathlib import Path
from fairwarn.checks.cms import load_cms_table
import fairwarn

assert Path(fairwarn.__file__).is_relative_to(Path(__import__("sys").argv[1]))
assert files("fairwarn.checks").joinpath("cms_versions.json").is_file()
table = load_cms_table()
assert table.table_date == date(2026, 12, 17)
assert len(table.rows) == 8
"""
    subprocess.run(
        [sys.executable, "-P", "-c", code, str(wheel)],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(wheel)},
        check=True,
        capture_output=True,
        text=True,
    )
