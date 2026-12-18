import re
from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).parents[1] / ".github/workflows"


def check_workflow(name: str, source: str) -> None:
    wf = yaml.safe_load(source)
    assert ("on" in wf) != (True in wf)
    triggers = wf.get("on", wf.get(True))
    assert "pull_request_target" not in triggers
    for job in wf["jobs"].values():
        for step in job["steps"]:
            action = step.get("uses", "")
            if action and not action.startswith("./"):
                assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", action), action
                assert re.search(re.escape(action) + r" +# v\d+\.\d+\.\d+\s*$", source, re.M)
            if action.startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False
        assert "permissions" in job
        if name in {"ci.yml", "audit.yml"}:
            assert "environment" not in job
            assert job["permissions"] == {"contents": "read"}
    assert wf["permissions"] == {}
    assert "OCI_REGISTRY" not in source and "OCI_RELEASE_FAIL_AFTER" not in source
    jobs = wf["jobs"]
    if name == "release.yml":
        assert jobs["publish"]["environment"]["name"] == "pypi"
        assert jobs["publish"]["permissions"] == {"id-token": "write"}
        assert jobs["build"]["permissions"] == {"contents": "read"}
    if name == "ci.yml":
        assert "docker" not in jobs
        assert jobs["dco"]["if"] == "github.event_name == 'pull_request'"
        assert jobs["dco"]["steps"][0]["with"]["fetch-depth"] == 0


@pytest.mark.parametrize("path", sorted(WORKFLOWS.glob("*.y*ml")))
def test_workflow(path: Path) -> None:
    check_workflow(path.name, path.read_text())


@pytest.mark.parametrize(
    "source",
    [
        """
name: Release

on:
  push:
    tags: ["v*"]

jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-python@v7
        with:
          python-version: "3.11"
      - run: python -m pip install '.[dev]'
      - run: ./scripts/check
      - run: test "${GITHUB_REF_NAME#v}" = "$(python -c 'import fairwarn;\
 print(fairwarn.__version__)')"
      - run: python -m build --no-isolation
      - uses: actions/upload-artifact@v7
        with:
          name: python-package-distributions
          path: dist/

  publish:
    needs: build
    runs-on: ubuntu-latest
    environment:
      name: pypi
      url: https://pypi.org/p/fairwarn
    permissions:
      id-token: write
    steps:
      - uses: actions/download-artifact@v8
        with:
          name: python-package-distributions
          path: dist/
      - uses: pypa/gh-action-pypi-publish@release/v1
"""
    ],
)
def test_reject_unpinned_release(source: str) -> None:
    with pytest.raises(AssertionError, match="actions/checkout@v7"):
        check_workflow("release.yml", source)
