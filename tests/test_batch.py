"""Offline batch tests: list preflight, scheduling, output ownership and the index."""

import hashlib
import os
import re
import signal
import threading
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import fairwarn.cli as cli
from fairwarn.batch import (
    BatchClock,
    BatchEntry,
    BatchResult,
    BatchSummary,
    load_batch_list,
    report_basename,
    run_batch,
    scan_target,
)
from fairwarn.collector.net_guard import normalize_target_url
from fairwarn.comparison import requested_target_key
from fairwarn.config import (
    MAX_BATCH_LIST_BYTES,
    MAX_BATCH_URL_BYTES,
    MAX_BATCH_URLS,
    TOTAL_SCAN_TIMEOUT_SECONDS,
)
from fairwarn.errors import FairwarnError, ScanDeadlineError, ScanNetworkError
from fairwarn.models import DnsRecords, HttpHop, HttpResult, PassiveSnapshot, TlsInfo
from fairwarn.output import BatchOutput, ProtectedInput

START = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)


class FakeClock:
    """Deterministic clock whose sleeps advance the same time base."""

    def __init__(self, start: float = 1_000.0) -> None:
        self.t = start
        self.wall = START

    def monotonic(self) -> float:
        return self.t

    def now(self) -> datetime:
        self.wall = self.wall + timedelta(seconds=1)
        return self.wall

    def sleep(self, seconds: float) -> None:
        self.t += seconds


def snapshot(target: str = "https://site.example/", *, warnings: tuple[str, ...] = ()):
    url, host, apex = normalize_target_url(target)
    https = HttpResult(
        url,
        url,
        200,
        (),
        (),
        "<html><body>hi</body></html>",
        False,
        (HttpHop(url, 200, None),),
        None,
    )

    return PassiveSnapshot(
        target,
        url,
        host,
        apex,
        START,
        DnsRecords((), (), (), (), (), (), (), ()),
        https,
        None,
        None,
        warnings,
    )


def clean_snapshot(target: str = "https://site.example.com/", *, warnings: tuple[str, ...] = ()):
    """A snapshot whose 27 checks all assess, so the batch row reads complete."""
    url, host, apex = normalize_target_url(target)
    body = (
        '<html><head><meta name="generator" content="WordPress 5.8.20"></head>'
        "<body><p>hi</p></body></html>"
    )
    headers = (
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("strict-transport-security", "max-age=31536000"),
        ("permissions-policy", "geolocation=()"),
        ("content-security-policy", "default-src 'none'"),
    )
    dns = DnsRecords((), (), (), (), (), (), (), (), "nodata", (), "nodata")
    https = HttpResult(url, url, 200, headers, (), body, False, (HttpHop(url, 200, None),), None)
    probe_url = f"http://{host}/"
    probe = HttpResult(
        probe_url,
        url,
        301,
        (("location", url),),
        (),
        "",
        False,
        (HttpHop(probe_url, 301, url),),
        None,
    )
    tls = TlsInfo("TLSv1.3", START + timedelta(days=200), host, (host,), True, None)
    return PassiveSnapshot(target, url, host, apex, START, dns, https, probe, tls, warnings)


class FakeScanner:
    """Records admissions and returns per-target snapshots or raises."""

    def __init__(self, outcomes: dict[str, object]) -> None:
        self.outcomes = outcomes
        self.calls: list[str] = []
        self.deadlines: dict[str, float] = {}
        self.lock = threading.Lock()
        self.active = 0
        self.max_active = 0
        self.on_call = None

    def __call__(self, target: str, *, deadline: float, clock: BatchClock, pacer: object):
        with self.lock:
            self.calls.append(target)
            self.deadlines[target] = deadline
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            hook = self.on_call
        if hook is not None:
            hook()
        try:
            outcome = self.outcomes[target]
            if isinstance(outcome, Exception):
                raise outcome
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome
        finally:
            with self.lock:
                self.active -= 1


def entries(*targets: str) -> tuple[BatchEntry, ...]:
    built = []
    keys: dict[str, int] = {}
    for number, target in enumerate(targets, start=1):
        normalized, _, _ = normalize_target_url(target)
        key = requested_target_key(target)
        first = keys.get(key)
        if first is not None:
            built.append(BatchEntry(number, target, normalized, first))
        else:
            keys[key] = number
            built.append(BatchEntry(number, target, normalized, None))
    return tuple(built)


def run(
    tmp_path: Path,
    scanner: FakeScanner,
    clock: FakeClock,
    entries_args: tuple[BatchEntry, ...],
    *,
    cancelled: threading.Event | None = None,
    fail_on: str | None = None,
    brand=None,
    prices=None,
    name: str = "out",
) -> BatchSummary:
    out_dir = tmp_path / name
    out_dir.mkdir(exist_ok=True)
    with BatchOutput(out_dir, ()) as output:
        return run_batch(
            entries_args,
            output=output,
            brand=brand,
            prices=prices,
            fail_on=fail_on,
            scanner=scanner,
            clock=BatchClock(clock.monotonic, clock.now, clock.sleep),
            pacer=None,
            cancelled=cancelled or threading.Event(),
        )


def written_reports(out_dir: Path) -> set[str]:
    return {name for name in os.listdir(out_dir) if name != "index.html"}


# --- list preflight -------------------------------------------------------


def write_list(tmp_path: Path, text: str, name: str = "clients.txt") -> Path:
    path = tmp_path / name
    path.write_bytes(text.encode("utf-8"))
    return path


def test_list_skips_comments_and_blanks_keeps_physical_lines(tmp_path):
    path = write_list(tmp_path, "\ufeff\n# note\n\n  example.com  \r\nother.example/path#frag\r\n")
    loaded, protected = load_batch_list(path)
    assert [entry.line for entry in loaded] == [4, 5]
    assert [entry.target for entry in loaded] == ["example.com", "other.example/path#frag"]
    assert loaded[0].normalized_url == "https://example.com/"
    assert "#frag" in loaded[1].target  # inline fragments survive preflight
    assert loaded[0].duplicate_of is None and loaded[1].duplicate_of is None
    assert protected.path == path.resolve()
    info = os.stat(path)
    assert protected.identity == (info.st_dev, info.st_ino)


def test_list_rejects_oversize_lists_and_url_byte_caps(tmp_path):
    path = write_list(tmp_path, "example.com\n" + "x.example\n" * MAX_BATCH_URLS)
    with pytest.raises(FairwarnError, match="more than 100"):
        load_batch_list(path)
    path = write_list(tmp_path, "https://example.com/" + "a" * MAX_BATCH_URL_BYTES)
    with pytest.raises(FairwarnError, match="2048 bytes"):
        load_batch_list(path)
    exactly = write_list(tmp_path, "https://example.com/" + "a" * 2028)
    loaded, _ = load_batch_list(exactly)
    assert len(loaded) == 1


def test_list_rejects_bad_utf8_and_oversize_file(tmp_path):
    path = tmp_path / "bad.txt"
    path.write_bytes(b"https://example.com/\xff\xfe\n")
    with pytest.raises(FairwarnError, match="UTF-8"):
        load_batch_list(path)
    path = write_list(tmp_path, "https://example.com/" + "a" * (MAX_BATCH_LIST_BYTES + 1))
    with pytest.raises(FairwarnError, match="size limit"):
        load_batch_list(path)


def test_bounded_reader_never_reads_past_the_cap_plus_one_byte(tmp_path, monkeypatch):
    from fairwarn import output as output_module

    path = write_list(tmp_path, "https://example.com/" + "a" * (MAX_BATCH_LIST_BYTES + 5))
    requested: list[int] = []
    total = {"bytes": 0}
    real_read = os.read

    def tracking_read(fd, size):
        requested.append(size)
        data = real_read(fd, size)
        total["bytes"] += len(data)
        return data

    monkeypatch.setattr(output_module.os, "read", tracking_read)
    with pytest.raises(FairwarnError, match="size limit"):
        load_batch_list(path)
    assert max(requested) == 65536
    assert requested[-1] == 1  # the last ask is the one remaining allowance byte
    assert total["bytes"] == MAX_BATCH_LIST_BYTES + 1


def test_list_rejects_empty_and_comment_only_lists(tmp_path):
    for text in ("", "\n\n", "# only a comment\n"):
        with pytest.raises(FairwarnError, match="no target URLs"):
            load_batch_list(write_list(tmp_path, text))


def test_list_rejects_non_regular_files(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(FairwarnError, match="regular file"):
        load_batch_list(fifo)


@pytest.mark.parametrize(
    "line",
    [
        "https://user:pass@site.example/",
        "https://@site.example/",
        "user:pass@site.example",
        "https://user@site.example/",
        "//user:pass@site.example/",
    ],
)
def test_list_preflight_rejects_credentialed_urls_as_invalid(tmp_path, line):
    loaded, _ = load_batch_list(write_list(tmp_path, line + "\nexample.com\n"))
    assert loaded[0].normalized_url is None
    assert loaded[1].normalized_url is not None


def test_list_marks_duplicates_by_canonical_target_key(tmp_path):
    loaded, _ = load_batch_list(
        write_list(tmp_path, "EXAMPLE.com\nexample.com:443\nexample.com/other\n")
    )
    assert loaded[0].duplicate_of is None
    assert loaded[1].duplicate_of == 1
    assert loaded[2].duplicate_of is None


# --- report file names ----------------------------------------------------


def test_report_basename_is_the_exact_sha256_of_the_normalized_target():
    first = BatchEntry(1, "example.com", normalize_target_url("example.com")[0], None)
    respelled = BatchEntry(2, "EXAMPLE.com/", normalize_target_url("EXAMPLE.com/")[0], 1)
    other = BatchEntry(3, "example.org", normalize_target_url("example.org")[0], None)
    name = report_basename(first)
    slug, digest = name.removesuffix(".html").rsplit("-", 1)
    assert slug == "example-com"
    assert digest == hashlib.sha256(b"https://example.com/").hexdigest()
    assert len(name.encode("utf-8")) == len(slug) + 1 + 64 + len(".html")
    assert report_basename(respelled) == name  # one normalized target, one file
    assert report_basename(other) != name


def test_report_basename_separates_distinct_targets_with_one_slug():
    first = BatchEntry(1, "q.example", "https://q.example/?a=1", None)
    second = BatchEntry(2, "q.example", "https://q.example/?a=2", None)
    assert first.normalized_url != second.normalized_url
    first_name, second_name = report_basename(first), report_basename(second)
    assert first_name != second_name
    assert first_name.removesuffix(".html").rsplit("-", 1)[0] == "q-example"
    assert second_name.removesuffix(".html").rsplit("-", 1)[0] == "q-example"


def test_report_basename_caps_the_full_slug_and_total_name_length():
    deep = BatchEntry(3, "x", normalize_target_url("host.example/" + "B/9/" * 400)[0], None)
    name = report_basename(deep)
    slug, digest = name.removesuffix(".html").rsplit("-", 1)
    assert len(slug) == 185
    assert re.fullmatch(r"[a-z0-9-]+", slug)
    assert len(digest) == 64
    assert len(name.encode("utf-8")) == 255
    assert name == f"{slug}-{digest}.html"


def test_report_basename_falls_back_to_site_for_an_empty_slug():
    entry = BatchEntry(4, "1.2.3.4", "https:///", None)
    assert report_basename(entry) == f"site-{hashlib.sha256(b'https:///').hexdigest()}.html"


# --- batch output ownership -----------------------------------------------


def test_batch_output_writes_exclusive_files_through_pinned_directory(tmp_path):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    with BatchOutput(out_dir, ()) as output:
        output.write_report("site.example-abc.html", b"<html></html>")
        output.write_index(b"<html>index</html>")
    report = out_dir / "site.example-abc.html"
    assert report.read_bytes() == b"<html></html>"
    assert (out_dir / "index.html").read_bytes() == b"<html>index</html>"
    for path in (report, out_dir / "index.html"):
        assert os.stat(path).st_mode & 0o777 == 0o600


def test_batch_output_refuses_preexisting_or_symlinked_index(tmp_path):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    (out_dir / "index.html").write_text("old", encoding="utf-8")
    with pytest.raises(FairwarnError, match="index.html"):
        BatchOutput(out_dir, ()).__enter__()
    (out_dir / "index.html").unlink()
    (tmp_path / "elsewhere").write_text("elsewhere", encoding="utf-8")
    os.symlink(tmp_path / "elsewhere", out_dir / "index.html")
    with pytest.raises(FairwarnError, match="index.html"):
        BatchOutput(out_dir, ()).__enter__()
    assert (tmp_path / "elsewhere").read_text(encoding="utf-8") == "elsewhere"


def test_batch_output_refuses_an_index_at_a_protected_input_path(tmp_path):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    target_list = out_dir / "index.html"
    target_list.write_text("example.com\n", encoding="utf-8")
    info = os.stat(target_list)
    protected = (ProtectedInput(target_list.resolve(), (info.st_dev, info.st_ino)),)
    moved_aside = tmp_path / "clients-moved.txt"
    os.rename(target_list, moved_aside)  # the operator moves the list after preflight
    with pytest.raises(FairwarnError, match="would overwrite input"):
        BatchOutput(out_dir, protected).__enter__()
    assert moved_aside.read_text(encoding="utf-8") == "example.com\n"
    assert not (out_dir / "index.html").exists()


def test_batch_output_transient_fstat_failure_unlinks_reservation_and_closes_fds(
    monkeypatch, tmp_path
):
    from fairwarn import output as output_module

    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    closed: list[int] = []
    failing: set[int] = set()
    real_fstat = os.fstat
    real_close = os.close

    def transient_failure(fd):
        if fd not in failing:  # the reservation's first identity lookup fails once
            failing.add(fd)
            raise OSError("transient identity lookup failure")
        return real_fstat(fd)

    def tracking_close(fd):
        closed.append(fd)
        return real_close(fd)

    monkeypatch.setattr(output_module.os, "fstat", transient_failure)
    monkeypatch.setattr(output_module.os, "close", tracking_close)
    with pytest.raises(OSError, match="transient identity lookup"):
        BatchOutput(out_dir, ()).__enter__()
    monkeypatch.undo()
    reserved_fd = failing.pop()
    # __exit__ never runs after a failed __enter__, so setup itself must have
    # released both held descriptors, the reservation's among them.
    assert len(closed) == 2 and reserved_fd in closed
    assert not (out_dir / "index.html").exists()  # cleanup verified and dropped it
    with BatchOutput(out_dir, ()) as retry:  # nothing blocks a later reservation
        retry.write_index(b"<html>retry</html>")
    assert (out_dir / "index.html").read_bytes() == b"<html>retry</html>"


def test_batch_output_persistent_fstat_failure_still_closes_both_descriptors(monkeypatch, tmp_path):
    from fairwarn import output as output_module

    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    closed: list[int] = []
    failing: set[int] = set()
    real_close = os.close

    def unavailable_fstat(fd):
        failing.add(fd)
        raise OSError("identity lookup unavailable")

    def tracking_close(fd):
        closed.append(fd)
        return real_close(fd)

    monkeypatch.setattr(output_module.os, "fstat", unavailable_fstat)
    monkeypatch.setattr(output_module.os, "close", tracking_close)
    output = BatchOutput(out_dir, ())
    with pytest.raises(OSError, match="identity lookup unavailable"):
        output.__enter__()
    monkeypatch.undo()
    reserved_fd = failing.pop()
    # Identity can never be established, so the reservation is left untouched,
    # but both held descriptors must close regardless.
    assert len(closed) == 2 and reserved_fd in closed
    assert output._index_fd is None and output._dir_fd is None
    assert (out_dir / "index.html").exists()


def test_batch_output_refuses_fifo_at_report_name(tmp_path):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    os.mkfifo(out_dir / "site.example-abc.html")
    with BatchOutput(out_dir, ()) as output:
        with pytest.raises(FairwarnError, match="already exists"):
            output.write_report("site.example-abc.html", b"<html></html>")


def test_batch_output_refuses_symlink_and_hard_link_report_names(tmp_path):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    target_list = tmp_path / "clients.txt"
    target_list.write_text("example.com\n", encoding="utf-8")
    identity = (os.stat(target_list).st_dev, os.stat(target_list).st_ino)
    protected = (ProtectedInput(target_list.resolve(), identity),)
    os.symlink(target_list, out_dir / "link-report.html")
    os.link(target_list, out_dir / "hard-report.html")
    with BatchOutput(out_dir, protected) as output:
        with pytest.raises(FairwarnError):
            output.write_report("link-report.html", b"<html></html>")
        with pytest.raises(FairwarnError):
            output.write_report("hard-report.html", b"<html></html>")
    assert target_list.read_text(encoding="utf-8") == "example.com\n"
    assert (out_dir / "link-report.html").is_symlink()


def test_batch_output_blocks_a_report_path_that_is_a_protected_input(tmp_path):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    inside = out_dir / "clients.txt"
    inside.write_text("example.com\n", encoding="utf-8")
    info = os.stat(inside)
    protected = (ProtectedInput(inside.resolve(), (info.st_dev, info.st_ino)),)
    with BatchOutput(out_dir, protected) as output:
        with pytest.raises(FairwarnError, match="would overwrite input"):
            output.write_report("clients.txt", b"data")
        with pytest.raises(FairwarnError, match="Invalid report file name"):
            output.write_report("../escape.html", b"data")
    assert inside.read_text(encoding="utf-8") == "example.com\n"


def test_batch_output_allows_a_report_name_matching_an_outside_input_basename(tmp_path):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    target_list = tmp_path / "clients.txt"
    target_list.write_text("example.com\n", encoding="utf-8")
    info = os.stat(target_list)
    protected = (ProtectedInput(target_list.resolve(), (info.st_dev, info.st_ino)),)
    with BatchOutput(out_dir, protected) as output:
        # The list lives outside the output directory, so its basename is no
        # collision: only the input's own resolved path is protected.
        output.write_report("clients.txt", b"<html></html>")
        output.write_index(b"<html>index</html>")
    assert target_list.read_text(encoding="utf-8") == "example.com\n"
    assert (out_dir / "clients.txt").read_bytes() == b"<html></html>"


def test_batch_output_writes_to_pinned_directory_after_ancestor_rename(tmp_path):
    parent = tmp_path / "parent"
    out_dir = parent / "reports"
    out_dir.mkdir(parents=True)
    moved = tmp_path / "moved"
    with BatchOutput(out_dir, ()) as output:
        os.rename(parent, moved)
        output.write_report("site.example-abc.html", b"<html></html>")
        output.write_index(b"<html>index</html>")
    assert (moved / "reports" / "site.example-abc.html").read_bytes() == b"<html></html>"
    assert (moved / "reports" / "index.html").read_bytes() == b"<html>index</html>"
    assert not (tmp_path / "parent").exists()


def test_batch_output_ignores_a_rebuilt_path_with_a_symlinked_report_name(tmp_path):
    parent = tmp_path / "parent"
    out_dir = parent / "reports"
    out_dir.mkdir(parents=True)
    vault = tmp_path / "vault"
    vault.mkdir()
    secret = vault / "secret.txt"
    secret.write_text("keep", encoding="utf-8")
    info = os.stat(secret)
    protected = (ProtectedInput(secret.resolve(), (info.st_dev, info.st_ino)),)
    moved = tmp_path / "moved"
    with BatchOutput(out_dir, protected) as output:
        os.rename(parent, moved)
        out_dir.mkdir(parents=True)  # the old pathname is rebuilt live
        os.symlink(secret, out_dir / "site.example-abc.html")
        # The basename is free in the pinned directory, so the write must land
        # there instead of consulting the rebuilt live path and its symlink.
        output.write_report("site.example-abc.html", b"<html></html>")
        output.write_index(b"<html>index</html>")
    assert (moved / "reports" / "site.example-abc.html").read_bytes() == b"<html></html>"
    assert (out_dir / "site.example-abc.html").is_symlink()
    assert secret.read_text(encoding="utf-8") == "keep"
    assert (moved / "reports" / "index.html").read_bytes() == b"<html>index</html>"


def test_batch_output_index_goes_to_retained_descriptor_not_a_swapped_path(tmp_path):
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    with BatchOutput(out_dir, ()) as output:
        os.unlink("index.html", dir_fd=output._dir_fd)
        swapped = os.open(
            "index.html", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=output._dir_fd
        )
        os.write(swapped, b"<html>decoy</html>")
        os.close(swapped)
        # The retained descriptor points at the now-unlinked reservation, so a
        # successful write_index must leave the swapped file untouched.
        output.write_index(b"<html>final</html>")
    assert (out_dir / "index.html").read_bytes() == b"<html>decoy</html>"


def test_batch_output_failed_index_write_unlinks_only_same_inode(tmp_path, monkeypatch):
    from fairwarn import output as output_module

    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    with BatchOutput(out_dir, ()) as broken:
        reserved = os.stat("index.html", dir_fd=broken._dir_fd, follow_symlinks=False)

        def failing_write(fd, data):
            raise OSError("disk went away")

        monkeypatch.setattr(output_module.os, "write", failing_write)
        with pytest.raises(OSError):
            broken.write_index(b"<html>partial</html>")
        monkeypatch.undo()
        current = os.stat("index.html", dir_fd=broken._dir_fd, follow_symlinks=False)
        assert (current.st_dev, current.st_ino) == (reserved.st_dev, reserved.st_ino)
    assert not (out_dir / "index.html").exists()

    with BatchOutput(out_dir, ()) as swapped:
        os.unlink("index.html", dir_fd=swapped._dir_fd)
        other = os.open(
            "index.html", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=swapped._dir_fd
        )
        os.write(other, b"<html>someone else</html>")
        os.close(other)
        monkeypatch.setattr(output_module.os, "write", failing_write)
        with pytest.raises(OSError):
            swapped.write_index(b"<html>partial</html>")
        monkeypatch.undo()
    assert (out_dir / "index.html").read_bytes() == b"<html>someone else</html>"


def test_batch_output_handles_short_and_failing_writes(tmp_path, monkeypatch):
    from fairwarn import output as output_module

    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    one_byte = {"calls": 0}
    real_write = os.write

    def short_write(fd, data):
        one_byte["calls"] += 1
        return real_write(fd, data[:1])  # emit a single byte per call

    monkeypatch.setattr(output_module.os, "write", short_write)
    with BatchOutput(out_dir, ()) as output:
        output.write_report("report.html", b"<html>" + b"x" * 20 + b"</html>")
    monkeypatch.undo()
    assert (out_dir / "report.html").read_bytes() == b"<html>" + b"x" * 20 + b"</html>"
    assert one_byte["calls"] == len(b"<html>" + b"x" * 20 + b"</html>")

    def zero_write(fd, data):
        return 0

    monkeypatch.setattr(output_module.os, "write", zero_write)
    with BatchOutput(out_dir, ()) as output:
        with pytest.raises(OSError, match="Short write"):
            output.write_report("broken.html", b"<html></html>")
    monkeypatch.undo()
    assert not (out_dir / "broken.html").exists()


# --- run_batch scheduling and exit precedence ------------------------------


def test_batch_runs_targets_and_writes_reports_in_source_order(tmp_path):
    clock = FakeClock()
    scanner = FakeScanner(
        {
            "a.example": clean_snapshot("https://a.example.com/"),
            "b.example": clean_snapshot("https://b.example.com/"),
        }
    )
    summary = run(tmp_path, scanner, clock, entries("a.example", "b.example"))
    assert scanner.calls == ["a.example", "b.example"]
    assert [row.status for row in summary.rows] == ["complete", "complete"]
    assert [row.line for row in summary.rows] == [1, 2]
    assert summary.exit_code == 0 and summary.stop_reason is None and summary.index_written
    out_dir = tmp_path / "out"
    names = written_reports(out_dir)
    assert len(names) == 2
    assert [row.report_name for row in summary.rows] == sorted(names)
    for row in summary.rows:
        assert row.report_name is not None and row.breached is False


def test_batch_failure_keeps_successful_reports_and_marks_reason(tmp_path):
    clock = FakeClock()
    scanner = FakeScanner(
        {
            "a.example": clean_snapshot("https://a.example.com/"),
            "b.example": ScanNetworkError(
                "Address lookup timed out for b.example", failure_code="dns_timeout"
            ),
            "c.example": RuntimeError("unexpected internal state"),
        }
    )
    summary = run(tmp_path, scanner, clock, entries("a.example", "b.example", "c.example"))
    assert [row.status for row in summary.rows] == ["complete", "failed", "failed"]
    assert summary.rows[1].reason == "dns_timeout"
    assert summary.rows[2].reason == "scan_failed"
    assert summary.rows[1].report_name is None and summary.rows[1].breached is False
    assert len(written_reports(tmp_path / "out")) == 1
    assert summary.exit_code == 2


def test_batch_invalid_target_rows_continue_execution(tmp_path):
    clock = FakeClock()
    scanner = FakeScanner({"a.example": clean_snapshot("https://a.example.com/")})
    plan = (
        BatchEntry(1, "https://user:pass@evil.example/", None, None),
        BatchEntry(2, "a.example", normalize_target_url("a.example")[0], None),
        BatchEntry(3, "no scheme at all?", None, None),
    )
    summary = run(tmp_path, scanner, clock, plan)
    assert scanner.calls == ["a.example"]
    assert [row.status for row in summary.rows] == ["failed", "complete", "failed"]
    assert all(row.reason == "invalid_target" for row in (summary.rows[0], summary.rows[2]))
    assert summary.exit_code == 2


def test_batch_duplicate_rows_copy_primary_link_without_scanning(tmp_path):
    clock = FakeClock()
    scanner = FakeScanner({"a.example": clean_snapshot("https://a.example.com/")})
    plan = (
        BatchEntry(1, "a.example", normalize_target_url("a.example")[0], None),
        BatchEntry(2, "EXAMPLE.com", normalize_target_url("EXAMPLE.com")[0], 1),
    )
    summary = run(tmp_path, scanner, clock, plan)
    assert scanner.calls == ["a.example"]
    assert [row.status for row in summary.rows] == ["complete", "duplicate"]
    assert summary.rows[1].breached is False
    assert summary.rows[1].report_name is None
    assert summary.rows[1].duplicate_of == 1
    index = (tmp_path / "out" / "index.html").read_text(encoding="utf-8")
    primary_name = report_basename(plan[0])
    assert index.count(f'href="{primary_name}"') == 2  # primary row plus the duplicate row
    assert summary.exit_code == 0


def test_batch_incomplete_rows_flag_collection_warnings(tmp_path):
    clock = FakeClock()
    scanner = FakeScanner(
        {"a.example": clean_snapshot("https://a.example.com/", warnings=("HTTPS: blocked",))}
    )
    summary = run(tmp_path, scanner, clock, entries("a.example"))
    assert summary.rows[0].status == "incomplete"
    assert "Collection warning" in (tmp_path / "out" / "index.html").read_text()
    assert summary.exit_code == 0


def test_batch_exit_precedence_failure_beats_breach_beats_success(tmp_path):
    clock = FakeClock()
    breached_run = FakeScanner({"a.example": clean_snapshot("https://a.example.com/")})
    summary = run(tmp_path, breached_run, clock, entries("a.example"), fail_on="low", name="out1")
    assert summary.exit_code == 1 and summary.rows[0].breached

    clock = FakeClock()
    mixed = FakeScanner(
        {
            "a.example": clean_snapshot("https://a.example.com/"),
            "b.example": ScanNetworkError("no response", failure_code="connect_failure"),
        }
    )
    summary = run(
        tmp_path, mixed, clock, entries("a.example", "b.example"), fail_on="low", name="out2"
    )
    assert summary.exit_code == 2

    clock = FakeClock()
    plain = FakeScanner({"a.example": clean_snapshot("https://a.example.com/")})
    summary = run(tmp_path, plain, clock, entries("a.example"), name="out3")
    assert summary.exit_code == 0


def test_batch_breaker_trips_after_three_identical_typed_failures(tmp_path):
    clock = FakeClock()
    outcomes = {
        f"site{i}.example": ScanNetworkError(
            f"Address lookup timed out for site{i}.example", failure_code="dns_timeout"
        )
        for i in range(3)
    }
    outcomes["good.example"] = clean_snapshot("https://good.example.com/")
    outcomes["last.example"] = clean_snapshot("https://last.example.com/")
    scanner = FakeScanner(outcomes)
    summary = run(
        tmp_path,
        scanner,
        clock,
        entries("site0.example", "site1.example", "site2.example", "good.example", "last.example"),
    )
    assert scanner.max_active <= 4
    assert [row.status for row in summary.rows] == [
        "failed",
        "failed",
        "failed",
        "complete",
        "not_run",
    ]
    assert summary.rows[4].reason == "circuit_open"
    assert summary.stop_reason == "circuit_open"
    assert summary.exit_code == 2


def test_batch_breaker_ignores_mixed_codes_and_resets_on_other_outcomes(tmp_path):
    clock = FakeClock()
    outcomes = {
        "site0.example": ScanNetworkError("t0", failure_code="dns_timeout"),
        "site1.example": ScanNetworkError("c1", failure_code="connect_timeout"),
        "site2.example": ScanNetworkError("t2", failure_code="dns_timeout"),
        "site3.example": ScanNetworkError("t3", failure_code="dns_timeout"),
        "good.example": clean_snapshot("https://good.example.com/"),
        "tail.example": clean_snapshot("https://tail.example.com/"),
    }
    scanner = FakeScanner(outcomes)
    summary = run(
        tmp_path,
        scanner,
        clock,
        entries(
            "site0.example",
            "site1.example",
            "site2.example",
            "site3.example",
            "good.example",
            "tail.example",
        ),
    )
    assert [row.status for row in summary.rows][-1] == "complete"
    assert summary.stop_reason is None


def test_batch_breaker_streak_resets_after_a_successful_scan(tmp_path):
    clock = FakeClock()
    outcomes = {
        "site0.example": ScanNetworkError("t0", failure_code="dns_timeout"),
        "site1.example": ScanNetworkError("c1", failure_code="connect_timeout"),
        "site2.example": ScanNetworkError("t2", failure_code="dns_timeout"),
        "site3.example": ScanNetworkError("t3", failure_code="dns_timeout"),
        "good.example": clean_snapshot("https://good.example.com/"),
        "tail.example": clean_snapshot("https://tail.example.com/"),
        "site4.example": ScanNetworkError("t4", failure_code="dns_timeout"),
        "site5.example": ScanNetworkError("t5", failure_code="dns_timeout"),
        "final.example": clean_snapshot("https://final.example.com/"),
    }
    scanner = FakeScanner(outcomes)
    summary = run(
        tmp_path,
        scanner,
        clock,
        entries(
            "site0.example",
            "site1.example",
            "site2.example",
            "site3.example",
            "good.example",
            "tail.example",
            "site4.example",
            "site5.example",
            "final.example",
        ),
    )
    # Two dns timeouts before a success, then two more after it: without the
    # reset the post-success pair would extend the old streak and trip the
    # breaker, leaving the final target unadmitted.
    statuses = [row.status for row in summary.rows]
    assert statuses == [
        "failed",
        "failed",
        "failed",
        "failed",
        "complete",
        "complete",
        "failed",
        "failed",
        "complete",
    ]
    assert scanner.calls[-1] == "final.example"
    assert summary.stop_reason is None
    assert summary.exit_code == 2


def test_batch_breaker_resets_on_invalid_rows(tmp_path):
    clock = FakeClock()
    outcomes = {
        f"site{i}.example": ScanNetworkError("t", failure_code="dns_timeout") for i in range(3)
    }
    outcomes["good.example"] = clean_snapshot("https://good.example.com/")
    scanner = FakeScanner(outcomes)
    plan = (
        BatchEntry(1, "site0.example", normalize_target_url("site0.example")[0], None),
        BatchEntry(2, "site1.example", normalize_target_url("site1.example")[0], None),
        BatchEntry(3, "https://bad@line.example/", None, None),
        BatchEntry(4, "site2.example", normalize_target_url("site2.example")[0], None),
        BatchEntry(5, "good.example", normalize_target_url("good.example")[0], None),
    )
    summary = run(tmp_path, scanner, clock, plan)
    assert summary.rows[4].status == "complete"
    assert summary.stop_reason is None
    assert summary.rows[2].reason == "invalid_target"


def test_batch_pre_cancellation_runs_nothing(tmp_path):
    clock = FakeClock()
    scanner = FakeScanner({"a.example": snapshot("https://a.example/")})
    cancelled = threading.Event()
    cancelled.set()
    summary = run(tmp_path, scanner, clock, entries("a.example", "b.example"), cancelled=cancelled)
    assert scanner.calls == []
    assert [row.status for row in summary.rows] == ["not_run", "not_run"]
    assert all(row.reason == "interrupted" for row in summary.rows)
    assert summary.stop_reason == "interrupted"
    assert summary.exit_code == 2 and summary.index_written


def test_batch_cancellation_mid_run_lets_admitted_wave_settle(tmp_path):
    clock = FakeClock()
    scanner = FakeScanner(
        {f"site{i}.example": clean_snapshot(f"https://site{i}.example.com/") for i in range(6)}
    )

    def cancel_after_two():
        if len(scanner.calls) >= 2:
            cancelled.set()

    cancelled = threading.Event()
    scanner.on_call = lambda: cancel_after_two()
    summary = run(
        tmp_path,
        scanner,
        clock,
        entries(*[f"site{i}.example" for i in range(6)]),
        cancelled=cancelled,
    )
    statuses = [row.status for row in summary.rows]
    assert statuses.count("complete") == 4  # the whole first wave settles
    assert statuses[4:] == ["not_run", "not_run"]
    assert summary.stop_reason == "interrupted"
    assert summary.exit_code == 2


def test_batch_cancellation_during_publication_exits_two_and_keeps_the_index(monkeypatch, tmp_path):
    clock = FakeClock()
    scanner = FakeScanner({"a.example": clean_snapshot("https://a.example.com/")})
    cancelled = threading.Event()

    import fairwarn.batch as batch_module

    original_render = batch_module.render_batch_index

    def rendering(summary):
        cancelled.set()  # interrupted while the index is being rendered
        return original_render(summary)

    monkeypatch.setattr(batch_module, "render_batch_index", rendering)
    summary = run(tmp_path, scanner, clock, entries("a.example"), cancelled=cancelled)
    monkeypatch.undo()
    # The cancellation lands after the last admission check but before the run
    # finishes, so it must still fail the run beside the completed index.
    assert summary.index_written
    assert (tmp_path / "out" / "index.html").exists()
    assert summary.stop_reason == "interrupted"
    assert summary.exit_code == 2
    assert summary.rows[0].status == "complete"


def test_cli_batch_sigint_during_output_cleanup_exits_two_and_keeps_the_index(
    monkeypatch, tmp_path, capsys
):
    list_file = write_list(tmp_path, "example.com\n")
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    scanner = FakeScanner({"example.com": snapshot("https://example.com/")})
    monkeypatch.setattr(cli, "scan_target", scanner)

    class SignalledOutput(BatchOutput):
        def __exit__(self, exc_type, exc, traceback):
            os.kill(os.getpid(), signal.SIGINT)  # a real Ctrl-C lands during cleanup
            return super().__exit__(exc_type, exc, traceback)

    monkeypatch.setattr(cli, "BatchOutput", SignalledOutput)
    # The scheduler finished clean, so the interrupt arrives between its return
    # and the CLI's handler restoration; the run must still exit 2.
    assert cli.main(["batch", str(list_file), "--out-dir", str(out_dir)]) == 2
    captured = capsys.readouterr()
    assert captured.out.strip() == str(out_dir / "index.html")
    assert (out_dir / "index.html").exists()


def test_batch_deadline_stops_scheduling(tmp_path):
    class ExpiringClock(FakeClock):
        """Runs out of budget right after run_batch computes its deadline."""

        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def monotonic(self) -> float:
            self.calls += 1
            if self.calls > 1:
                self.t += 5_000.0
            return self.t

    clock = ExpiringClock()
    scanner = FakeScanner(
        {f"site{i}.example": clean_snapshot(f"https://site{i}.example.com/") for i in range(2)}
    )
    summary = run(tmp_path, scanner, clock, entries("site0.example", "site1.example"))
    assert scanner.calls == []
    assert [row.status for row in summary.rows] == ["not_run", "not_run"]
    assert all(row.reason == "deadline" for row in summary.rows)
    assert summary.stop_reason == "deadline"
    assert summary.exit_code == 2


def test_batch_admits_at_most_four_concurrent_scans(tmp_path):
    clock = FakeClock()
    outcomes = {
        f"site{i}.example": clean_snapshot(f"https://site{i}.example.com/") for i in range(6)
    }
    scanner = FakeScanner(outcomes)
    first_wave = threading.Barrier(4)
    admitted = {"count": 0}

    def wait_for_wave():
        with scanner.lock:
            admitted["count"] += 1
            number = admitted["count"]
        if number <= 4:  # only the first wave fills the barrier
            first_wave.wait(timeout=10)

    scanner.on_call = wait_for_wave
    summary = run(tmp_path, scanner, clock, entries(*outcomes.keys()))
    assert scanner.max_active == 4
    assert summary.exit_code == 0


def test_batch_bounds_each_admission_by_the_scan_budget(tmp_path):
    clock = FakeClock(start=50_000.0)
    scanner = FakeScanner({"a.example": snapshot("https://a.example/")})
    run(tmp_path, scanner, clock, entries("a.example"))
    deadline = scanner.deadlines["a.example"]
    assert deadline == pytest.approx(clock.t + TOTAL_SCAN_TIMEOUT_SECONDS)


def test_batch_index_failure_returns_two_and_reports_the_reason(tmp_path):
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "index.html").write_text("pre-existing", encoding="utf-8")
    clock = FakeClock()
    scanner = FakeScanner({"a.example": snapshot("https://a.example/")})
    with pytest.raises(FairwarnError):
        run(tmp_path, scanner, clock, entries("a.example"))
    assert (out_dir / "index.html").read_text(encoding="utf-8") == "pre-existing"


# --- index rendering -------------------------------------------------------


def test_batch_index_escapes_targets_and_carries_no_scripts(tmp_path):
    clock = FakeClock()
    marked = "https://evil.example/<script>alert(1)</script>"
    scanner = FakeScanner({"a.example": snapshot("https://a.example/"), marked: snapshot(marked)})
    plan = (
        BatchEntry(1, "a.example", normalize_target_url("a.example")[0], None),
        BatchEntry(2, marked, normalize_target_url(marked)[0], None),
    )
    summary = run(tmp_path, scanner, clock, plan)
    html = (tmp_path / "out" / "index.html").read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert html.lower().count("<script") == 0
    assert 'http-equiv="Content-Security-Policy"' in html
    assert "frame-ancestors" not in html
    assert "default-src 'none'" in html
    for row in summary.rows:
        if row.report_name:
            assert f'href="{row.report_name}"' in html
    for href in ("http://", "https://a.example"):
        assert f'href="{href}' not in html


def test_batch_index_preserves_input_scheme_and_strips_display_controls(tmp_path):
    http_target = "http://info.cern.ch"
    marked_target = "https://other.example/a\u061c\u0085\u202eb?private=1#fragment"
    plan, _ = load_batch_list(write_list(tmp_path, f"{http_target}\n{marked_target}\n"))
    scanner = FakeScanner({entry.target: snapshot(entry.target) for entry in plan})
    summary = run(tmp_path, scanner, FakeClock(), plan)

    assert plan[0].normalized_url == "https://info.cern.ch/"
    assert plan[0].display_url == summary.rows[0].display_url == http_target
    assert plan[1].display_url == summary.rows[1].display_url == "https://other.example/ab"
    assert summary.rows[0].report_name == report_basename(plan[0])
    html = (tmp_path / "out" / "index.html").read_text(encoding="utf-8")
    assert '<td class="url">http://info.cern.ch</td>' in html
    assert '<td class="url">https://other.example/ab</td>' in html
    assert "https://info.cern.ch/" not in html
    assert "private=1" not in html and "#fragment" not in html


def test_batch_index_shows_counts_timestamps_and_exact_links(tmp_path):
    clock = FakeClock()
    scanner = FakeScanner(
        {
            "a.example": clean_snapshot("https://a.example.com/", warnings=("HTTPS: blocked",)),
            "b.example": clean_snapshot("https://b.example.com/"),
            "c.example": ScanNetworkError("boom", failure_code="connect_timeout"),
            "d.example": ScanDeadlineError("deadline passed mid-scan"),
        }
    )
    cancelled = threading.Event()

    def cancel_after_two():
        if len(scanner.calls) >= 2:
            cancelled.set()

    scanner.on_call = cancel_after_two
    plan = (
        BatchEntry(1, "a.example", normalize_target_url("a.example")[0], None),
        BatchEntry(2, "b.example", normalize_target_url("b.example")[0], None),
        BatchEntry(3, "c.example", normalize_target_url("c.example")[0], None),
        BatchEntry(4, "d.example", normalize_target_url("d.example")[0], None),
        BatchEntry(5, "https://bad@line.example/", None, None),
        BatchEntry(6, "B.EXAMPLE", normalize_target_url("B.EXAMPLE")[0], 2),
        BatchEntry(7, "f.example", normalize_target_url("f.example")[0], None),
    )
    summary = run(tmp_path, scanner, clock, plan, cancelled=cancelled)
    html = (tmp_path / "out" / "index.html").read_text(encoding="utf-8")
    statuses = [row.status for row in summary.rows]
    assert statuses == [
        "incomplete",  # admitted, collection warnings
        "complete",  # admitted, clean
        "failed",  # admitted, typed network failure
        "failed",  # admitted, hit the batch deadline
        "failed",  # rejected during preflight
        "duplicate",
        "not_run",  # never admitted after the interruption
    ]
    for label, count in (
        ("Complete", 1),
        ("Incomplete", 1),
        ("Failed", 3),
        ("Not run", 1),
        ("Duplicate", 1),
    ):
        assert f"<dt>{label}</dt><dd>{count}</dd>" in html
    assert f"Started {summary.started_at_utc.astimezone(UTC).isoformat()}" in html
    assert f"finished {summary.finished_at_utc.astimezone(UTC).isoformat()}" in html
    expected_links = [
        report_basename(plan[0]),
        report_basename(plan[1]),
        report_basename(plan[1]),  # the duplicate row repeats the primary link
    ]
    assert re.findall(r'href="([^"]+)"', html) == expected_links
    assert "Failed: the connection timed out." in html
    # An admitted scan that hit the deadline failed; it did not go "Not run".
    assert "Failed: the batch deadline was reached." in html
    assert "Not run: the batch was interrupted." in html
    assert "The target line was rejected during preflight." in html
    assert f"Duplicate of line {plan[1].line}." in html
    assert "raw remote" not in html and "boom" not in html


def test_batch_rows_are_frozen_results():
    result = BatchResult(1, "https://a.example/", "complete", "x.html", False, None, None)
    with pytest.raises(AttributeError):
        result.status = "failed"  # type: ignore[misc]


# --- CLI dispatch ----------------------------------------------------------


def test_cli_batch_scans_list_into_directory(monkeypatch, tmp_path):
    list_file = write_list(tmp_path, "example.com\n# comment\n\nEXAMPLE.com\nother.example\n")
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    scanner = FakeScanner(
        {
            "example.com": snapshot("https://example.com/"),
            "other.example": snapshot("https://other.example/"),
        }
    )
    monkeypatch.setattr(cli, "scan_target", scanner)
    code = cli.main(["batch", str(list_file), "--out-dir", str(out_dir)])
    assert code == 0
    assert scanner.calls == ["example.com", "other.example"]
    assert (out_dir / "index.html").exists()
    assert len(written_reports(out_dir)) == 2


def test_cli_batch_prints_index_path_and_exit_codes(monkeypatch, tmp_path, capsys):
    list_file = write_list(tmp_path, "example.com\n")
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    monkeypatch.setattr(cli, "scan_target", FakeScanner({"example.com": snapshot()}))
    assert cli.main(["batch", str(list_file), "--out-dir", str(out_dir)]) == 0
    out = capsys.readouterr().out
    assert out.strip() == str(out_dir / "index.html")


def test_cli_batch_rejects_missing_list_and_missing_directory(monkeypatch, tmp_path, capsys):
    list_file = write_list(tmp_path, "example.com\n")
    assert cli.main(["batch", str(tmp_path / "missing.txt"), "--out-dir", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "missing.txt" in captured.err
    assert cli.main(["batch", str(list_file), "--out-dir", str(tmp_path / "nope")]) == 2
    captured = capsys.readouterr()
    assert not captured.out and captured.err


def test_cli_batch_command_specific_options_are_usage_errors(tmp_path):
    list_file = write_list(tmp_path, "example.com\n")
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    for argv in (
        ["batch", str(list_file), "--out-dir", str(out_dir), "--format", "json"],
        ["batch", str(list_file), "--out-dir", str(out_dir), "--output", "x"],
        ["batch", str(list_file), "--out-dir", str(out_dir), "--ai"],
        ["scan", "example.com", "--out-dir", str(out_dir)],
        ["batch", str(list_file)],
    ):
        with pytest.raises(SystemExit):
            cli.main(argv)


def test_cli_batch_exit_two_on_invalid_targets_and_keeps_reports(monkeypatch, tmp_path, capsys):
    list_file = write_list(
        tmp_path, "https://user:pass@evil.example/\nexample.com\nnot a url at all?\n"
    )
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    scanner = FakeScanner({"example.com": snapshot("https://example.com/")})
    monkeypatch.setattr(cli, "scan_target", scanner)
    code = cli.main(["batch", str(list_file), "--out-dir", str(out_dir)])
    assert code == 2
    assert scanner.calls == ["example.com"]
    everything = (out_dir / "index.html").read_text(encoding="utf-8") + capsys.readouterr().err
    assert "user:pass" not in everything
    assert len(written_reports(out_dir)) == 1


def test_cli_batch_index_write_failure_exits_two_and_cleans_the_reservation(
    monkeypatch, tmp_path, capsys
):
    from fairwarn import output as output_module

    list_file = write_list(tmp_path, "example.com\n")
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    scanner = FakeScanner({"example.com": snapshot("https://example.com/")})
    monkeypatch.setattr(cli, "scan_target", scanner)
    real_write = os.write

    def failing_index_write(fd, data):
        if b"Fairwarn batch report" in bytes(data):  # the index, never a report
            raise OSError("disk went away")
        return real_write(fd, data)

    monkeypatch.setattr(output_module.os, "write", failing_index_write)
    code = cli.main(["batch", str(list_file), "--out-dir", str(out_dir)])
    monkeypatch.undo()
    captured = capsys.readouterr()
    assert code == 2
    assert "batch index" in captured.err  # the publication failure is reported
    assert captured.out.strip() == ""  # and no index path is announced
    assert scanner.calls == ["example.com"]
    assert len(written_reports(out_dir)) == 1  # the completed report stands
    assert not (out_dir / "index.html").exists()  # the reservation is cleaned up


def test_cli_batch_with_prices_brand_and_threshold(monkeypatch, tmp_path):
    import io

    from PIL import Image

    list_file = write_list(tmp_path, "example.com\n")
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    prices = tmp_path / "prices.yaml"
    prices.write_text(
        "currency: USD\npackages:\n  security-headers:\n"
        "    name: Headers\n    summary: Harden headers\n    price: '10'\n",
        encoding="utf-8",
    )
    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), (1, 2, 3)).save(buffer, format="PNG")
    (tmp_path / "logo.png").write_bytes(buffer.getvalue())
    brand = tmp_path / "studio.yaml"
    brand.write_text(
        "name: Studio Nome\ncontact_url: https://studio.example/contact\nlogo_path: logo.png\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        cli,
        "scan_target",
        FakeScanner({"example.com": snapshot()}),  # type: ignore[arg-type]
    )
    code = cli.main(
        [
            "batch",
            str(list_file),
            "--out-dir",
            str(out_dir),
            "--prices",
            str(prices),
            "--brand",
            str(brand),
            "--fail-on",
            "high",
        ]
    )
    assert code == 0
    reports = written_reports(out_dir)
    assert len(reports) == 1
    report = (out_dir / reports.pop()).read_text(encoding="utf-8")
    assert "Studio Nome" in report and "Harden headers" in report
    index = (out_dir / "index.html").read_text(encoding="utf-8")
    assert "Studio" not in index


def test_cli_batch_tracks_real_input_identities_into_output_protection(monkeypatch, tmp_path):
    import io

    from PIL import Image

    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    targets = ("a.example", "b.example", "c.example", "d.example")
    list_file = tmp_path / "roster.txt"
    list_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
    prices = tmp_path / "prices.yaml"
    prices.write_text(
        "currency: USD\npackages:\n  security-headers:\n"
        "    name: Headers\n    summary: Harden headers\n    price: '10'\n",
        encoding="utf-8",
    )
    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), (1, 2, 3)).save(buffer, format="PNG")
    (tmp_path / "logo-alias.png").write_bytes(buffer.getvalue())
    brand = tmp_path / "studio.yaml"
    brand.write_text(
        "name: Studio Nome\ncontact_url: https://studio.example/contact\n"
        "logo_path: logo-alias.png\n",
        encoding="utf-8",
    )
    # The inputs reach the CLI through hard links, so the identities it pins
    # must come from the files it actually read, not from assumed paths.
    list_alias = tmp_path / "roster-alias.txt"
    brand_alias = tmp_path / "studio-alias.yaml"
    os.link(list_file, list_alias)
    os.link(brand, brand_alias)
    sources = [list_alias, brand_alias, tmp_path / "logo-alias.png", prices]
    originals = {source: source.read_bytes() for source in sources}

    captured = {}

    class SpyOutput(BatchOutput):
        def __init__(self, directory, protected):
            captured["directory"] = directory
            captured["protected"] = tuple(protected)
            super().__init__(directory, protected)

    monkeypatch.setattr(cli, "BatchOutput", SpyOutput)
    scanner = FakeScanner({target: clean_snapshot(f"https://{target}.com/") for target in targets})
    monkeypatch.setattr(cli, "scan_target", scanner)
    # Every tracked input is hard-linked into the output directory under the
    # generated report name of one target, so each report write must refuse.
    names = {}
    for target, source in zip(targets, sources):
        entry = BatchEntry(0, target, normalize_target_url(target)[0], None)
        names[target] = report_basename(entry)
        os.link(source, out_dir / names[target])

    code = cli.main(
        [
            "batch",
            str(list_alias),
            "--out-dir",
            str(out_dir),
            "--brand",
            str(brand_alias),
            "--prices",
            str(prices),
        ]
    )
    assert code == 2
    assert sorted(scanner.calls) == sorted(targets)
    assert captured["directory"] == out_dir
    # The CLI pinned exactly the four files it read, by resolved path, and the
    # pinned identities are those files' real dev/inode pairs.
    pinned = {entry.path: entry.identity for entry in captured["protected"]}
    assert set(pinned) == {source.resolve() for source in sources}
    for source in sources:
        info = os.stat(source)
        assert pinned[source.resolve()] == (info.st_dev, info.st_ino)
    # Every colliding report stayed unwritten, and no input or link was harmed.
    assert written_reports(out_dir) == set(names.values())
    for target, source in zip(targets, sources):
        assert (out_dir / names[target]).read_bytes() == originals[source]
        assert source.read_bytes() == originals[source]


def test_scan_target_passes_batch_clock_and_remaining_budget():
    clock = FakeClock(start=500.0)
    seen = {}

    def fake_collect(target, *, now, total_timeout, clock, pacer):
        seen["total"] = total_timeout
        seen["now"] = now
        seen["clock"] = clock
        seen["pacer"] = pacer
        return snapshot()

    import fairwarn.batch as batch_module

    original = batch_module.collect_snapshot
    batch_module.collect_snapshot = fake_collect
    try:
        scan_target(
            "example.com",
            deadline=clock.monotonic() + 10.0,
            clock=BatchClock(clock.monotonic, clock.now, clock.sleep),
            pacer="pacer",
        )
    finally:
        batch_module.collect_snapshot = original
    assert seen["total"] == 10.0
    assert seen["clock"] == clock.monotonic and seen["pacer"] == "pacer"


def test_batch_summary_row_shapes_are_frozen_dataclasses():
    summary = BatchSummary(START, START, (), None, True, 0)
    with pytest.raises(AttributeError):
        summary.index_written = False  # type: ignore[misc]
    assert replace(summary, exit_code=2).exit_code == 2


@pytest.mark.parametrize(
    ("body", "truncated", "status", "reason"),
    [
        ("<p>Hi</p>", False, "complete", None),
        ("<p>Hi</p>", True, "incomplete", "Response body truncated"),
        (
            '<script src="https://192.0.2.1/app.js"></script>',
            False,
            "incomplete",
            "Incomplete check coverage",
        ),
    ],
)
def test_batch_conditional_skips_and_partial_coverage(tmp_path, body, truncated, status, reason):
    scan = clean_snapshot("https://a.example.com/")
    headers = tuple(pair for pair in scan.https.headers if pair[0] != "strict-transport-security")
    response = replace(scan.https, body_text=body, headers=headers, body_truncated=truncated)
    scanner = FakeScanner({"a.example": replace(scan, https=response)})
    summary = run(tmp_path, scanner, FakeClock(), entries("a.example"))
    assert summary.rows[0].status == status
    if reason:
        assert reason in (tmp_path / "out" / "index.html").read_text()
    else:
        assert summary.rows[0].reason is None
