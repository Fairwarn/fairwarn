import errno
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from fairwarn.outreach import write_outreach
from fairwarn.report_input import load_report

HEADER = "Target: example.com | Scanned at: 2026-01-02T00:00:00+00:00 | Fairwarn: 0.1.1\n\n"


@pytest.fixture
def report():
    return load_report(Path(__file__).parent / "fixtures" / "v0.1.1-after.json")


def test_outreach_writes_context_and_mode(tmp_path, report):
    path = tmp_path / "pitch.txt"
    write_outreach(path, report, "Hello café.\n")
    assert path.read_text(encoding="utf-8") == HEADER + "Hello café.\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("symlink", [False, True])
def test_outreach_refuses_existing_paths(tmp_path, report, symlink):
    path = tmp_path / "pitch.txt"
    if symlink:
        path.symlink_to(tmp_path / "missing")
    else:
        path.write_text("original")
    with pytest.raises(FileExistsError):
        write_outreach(path, report, "new")
    assert list(tmp_path.iterdir()) == [path]
    if symlink:
        assert path.is_symlink() and not path.exists()
    else:
        assert path.read_text() == "original"


@pytest.mark.parametrize("error", [NotImplementedError(), OSError(errno.EPERM, "no hard links")])
def test_outreach_cleans_up_when_atomic_publication_fails(tmp_path, report, monkeypatch, error):
    def unsupported(*args, **kwargs):
        raise error

    monkeypatch.setattr(os, "link", unsupported)
    with pytest.raises(OSError):
        write_outreach(tmp_path / "pitch.txt", report, "draft")
    assert list(tmp_path.iterdir()) == []


def test_outreach_fails_closed_without_no_follow(tmp_path, report, monkeypatch):
    monkeypatch.delattr(os, "O_NOFOLLOW")
    with pytest.raises(OSError):
        write_outreach(tmp_path / "pitch.txt", report, "draft")
    assert list(tmp_path.iterdir()) == []


def test_outreach_race_publishes_one_complete_draft(tmp_path, report):
    path = tmp_path / "pitch.txt"
    barrier = Barrier(2)

    def publish(draft):
        barrier.wait(timeout=5)
        try:
            write_outreach(path, report, draft)
        except FileExistsError:
            return False
        return True

    drafts = ("first" * 100, "second" * 100)
    with ThreadPoolExecutor(2) as executor:
        results = list(executor.map(publish, drafts))
    assert results.count(True) == 1
    assert path.read_text() == HEADER + drafts[results.index(True)] + "\n"
    assert list(tmp_path.iterdir()) == [path]
