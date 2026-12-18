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
    write = {"contents": "read", "packages": "write", "id-token": "write", "attestations": "write"}
    for line in source.splitlines():
        if "OCI_REGISTRY" in line or "OCI_RELEASE_FAIL_AFTER" in line:
            assert name == "ci.yml"
            assert re.fullmatch(
                r"OCI_REGISTRY: localhost:5000/fairwarn(-rebuild)?|"
                r"OCI_RELEASE_FAIL_AFTER=core scripts/oci-release push oci(-rebuild)? .+",
                line.strip(),
            )
    for key, job in wf["jobs"].items():
        environment = job.get("environment", "")
        if isinstance(environment, dict):
            environment = environment["name"]
        permissions = job["permissions"]
        writes_packages = permissions == "write-all" or (
            isinstance(permissions, dict) and permissions.get("packages") == "write"
        )
        if environment.lower() == "ghcr" or writes_packages:
            assert (name, key) in {
                ("release.yml", "docker-publish"),
                ("release-docker.yml", "recover"),
            }
        if key != "oci-rehearsal":
            assert "OCI_REGISTRY" not in str(job) and "OCI_RELEASE_FAIL_AFTER" not in str(job)
    assert "OCI_REGISTRY" not in str(wf.get("env"))
    assert "OCI_RELEASE_FAIL_AFTER" not in str(wf.get("env"))
    jobs = wf["jobs"]
    if name == "release.yml":
        assert jobs["publish"]["environment"]["name"] == "pypi"
        assert jobs["publish"]["permissions"] == {"id-token": "write"}
        assert jobs["build"]["permissions"] == {"contents": "read"}
        assert set(jobs) == {"build", "publish", "docker-build", "docker-publish"}
        assert jobs["docker-build"]["needs"] == ["build", "publish"]
        assert jobs["docker-build"]["permissions"] == {"contents": "read"}
        assert "environment" not in jobs["docker-build"]
        assert "environment" not in jobs["build"]
        assert jobs["docker-publish"]["needs"] == ["docker-build"]
        assert jobs["docker-publish"]["permissions"] == write
        assert jobs["docker-publish"]["environment"] == "ghcr"
    if name == "release-docker.yml":
        assert set(triggers) == {"workflow_dispatch"}
        assert set(triggers["workflow_dispatch"]["inputs"]["mode"]["options"]) == {
            "push-only",
            "attest-only",
            "rebuild",
        }
        assert set(jobs) == {"recover"}
        job = jobs["recover"]
        assert job["environment"] == "ghcr"
        assert job["permissions"] == write | {"actions": "read"}
        assert "github.ref == 'refs/heads/main'" in job["steps"][0]["run"]
        assert any(
            step.get("uses", "").startswith("actions/checkout@")
            and step["with"].get("path") == "src"
            and step["with"]["ref"] == "refs/tags/v${{ inputs.version }}"
            for step in job["steps"]
        )
        uploads = [
            step for step in job["steps"] if "actions/upload-artifact@" in step.get("uses", "")
        ]
        assert len(uploads) == 1 and uploads[0]["if"] == "inputs.mode == 'rebuild'"
        assert source.index("actions/upload-artifact@") < source.index("oci-release push")
    if name == "ci.yml":
        assert "docker" not in jobs
        assert {"docker-smoke", "oci-rehearsal"} <= jobs.keys()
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


def test_oci_destinations_and_scans() -> None:
    script = (WORKFLOWS.parents[1] / "scripts/oci-release").read_text()
    assert "OCI_REGISTRY=${OCI_REGISTRY:-ghcr.io/fairwarn/fairwarn}" in script
    assert ":latest" not in script
    assert re.findall(r"\btag=(\S+)", script) == ["$VERSION", "$VERSION-pdf;"]
    assert "ref=fairwarn:$tag" in script
    assert re.findall(r'"(oci:[^"]+)"', script) == ["oci:$layout:$ref"] * 2
    assert re.findall(r'docker://[^"]+', script) == [
        "docker://$OCI_REGISTRY:$tag",
        "docker://$OCI_REGISTRY@$digest",
        "docker://$OCI_REGISTRY:$tag",
        "docker://$OCI_REGISTRY:$tag",
    ]
    tls = script.split("if [[ $OCI_REGISTRY == localhost:5000/* ]]; then", 1)[1].split("fi", 1)[0]
    for flag in ("--tls-verify=false", "--dest-tls-verify=false"):
        assert script.count(flag) == tls.count(flag) == 1
    build = script.split("build() {")[1].split("\n}")[0]
    push = script.split("push() {")[1].split("\n}")[0]
    assert "docker://" not in build and "buildx" not in push
    assert re.search(
        r'for target in core pdf; do\s+select_target "\$target"\s+'
        r"for arch in amd64 arm64; do\s+.*?trivy image .*"
        r'--platform "linux/\$arch".*?\s+gate\s+done\s+done',
        build,
        re.S,
    )
    copies = [line for line in script.splitlines() if "skopeo copy" in line and "docker://" in line]
    assert len(copies) == 1 and copies[0] in push
    assert "skopeo copy --all --preserve-digests" in copies[0]
