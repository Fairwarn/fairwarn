"""Agency batch scanning: list preflight, bounded scheduling, and the index."""

import hashlib
import re
import threading
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Literal, Protocol, cast
from urllib.parse import urlsplit

from fairwarn.branding import BrandProfile
from fairwarn.checks.packs import CheckPack
from fairwarn.checks.registry import evaluate_checks
from fairwarn.collector import collect_snapshot
from fairwarn.collector.net_guard import normalize_target_url
from fairwarn.collector.pacing import BatchCancelledError, BatchClock, CollectionPacer
from fairwarn.comparison import TargetKey, requested_target_key
from fairwarn.config import (
    BATCH_IDENTICAL_NETWORK_ERROR_LIMIT,
    MAX_BATCH_CONCURRENCY,
    MAX_BATCH_LIST_BYTES,
    MAX_BATCH_SECONDS,
    MAX_BATCH_URL_BYTES,
    MAX_BATCH_URLS,
    TOTAL_SCAN_TIMEOUT_SECONDS,
)
from fairwarn.errors import (
    FairwarnError,
    ReportInputError,
    ScanDeadlineError,
    ScanInputError,
    ScanNetworkError,
    SsrfBlockedError,
)
from fairwarn.models import NetworkFailure, PackRef, PassiveSnapshot, PriceCard, Severity
from fairwarn.output import BatchOutput, ProtectedInput, read_bounded_regular_file
from fairwarn.render.batch_index import render_batch_index
from fairwarn.render.html_report import render_html
from fairwarn.report import breached, build_scan_report

BatchStatus = Literal["complete", "incomplete", "failed", "not_run", "duplicate"]
BatchReason = (
    Literal[
        "collection_warning",
        "truncated_body",
        "incomplete_coverage",
        "invalid_target",
        "scan_failed",
        "output_failed",
        "circuit_open",
        "deadline",
        "interrupted",
    ]
    | NetworkFailure
)
BatchStopReason = Literal["circuit_open", "deadline", "interrupted"]
_Outcome = tuple[PassiveSnapshot | None, Exception | None]

_URL_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE | re.ASCII)
_SLUG_FORBIDDEN = re.compile(r"[^a-z0-9]+")
_SLUG_MAX_CHARS = 185
_DISPLAY_CONTROLS = dict.fromkeys(
    [
        *range(0x20),
        *range(0x7F, 0xA0),
        0x061C,
        0x200E,
        0x200F,
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
    ]
)
_CONDITIONAL_SKIPS = {"header_absent", "cms_version_unassessed", "non_https"}
_NETWORK_CODES: frozenset[str] = frozenset(
    ("dns_timeout", "dns_no_address", "dns_failure", "connect_timeout", "connect_failure")
)


@dataclass(frozen=True)
class BatchEntry:
    line: int
    target: str  # trimmed input, private to batch
    normalized_url: str | None
    duplicate_of: int | None  # first occurrence's physical line

    @property
    def display_url(self) -> str | None:
        if self.normalized_url is None:
            return None
        # Keep the supplied spelling while omitting query and fragment values.
        return self.target.partition("#")[0].partition("?")[0].translate(_DISPLAY_CONTROLS)


@dataclass(frozen=True)
class BatchResult:
    line: int
    display_url: str | None
    status: BatchStatus
    report_name: str | None  # generated basename only
    breached: bool
    reason: BatchReason | None
    duplicate_of: int | None


@dataclass(frozen=True)
class BatchSummary:
    started_at_utc: datetime
    finished_at_utc: datetime
    rows: tuple[BatchResult, ...]
    stop_reason: BatchStopReason | None
    index_written: bool
    exit_code: Literal[0, 1, 2]
    index_error: str | None = None  # diagnostic for a failed index publication


class BatchScanner(Protocol):
    def __call__(
        self, target: str, *, deadline: float, clock: BatchClock, pacer: CollectionPacer
    ) -> PassiveSnapshot: ...


def _has_userinfo(candidate: str) -> bool:
    """True when the URL authority would carry credentials, even an empty pair."""
    target = candidate
    if target.startswith("//"):
        target = f"https:{target}"
    elif not _URL_SCHEME.match(target):
        target = f"https://{target}"
    try:
        parts = urlsplit(target)
    except ValueError:
        return False
    return "@" in parts.netloc


def load_batch_list(path: Path) -> tuple[tuple[BatchEntry, ...], ProtectedInput]:
    """Preflight one operator URL list into entries plus the read file's identity."""
    raw, protected = read_bounded_regular_file(path, MAX_BATCH_LIST_BYTES, "target list")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise FairwarnError(f"Invalid target list {path}: file is not valid UTF-8") from None
    if text.startswith("\ufeff"):
        text = text[1:]
    entries: list[BatchEntry] = []
    keys: dict[TargetKey, int] = {}
    count = 0
    for number, raw_line in enumerate(text.split("\n"), start=1):
        line = raw_line.removesuffix("\r").strip(" \t")
        if not line or line.startswith("#"):
            continue
        count += 1
        if count > MAX_BATCH_URLS:
            raise FairwarnError(
                f"Invalid target list {path}: more than {MAX_BATCH_URLS} target URLs"
            )
        if len(line.encode("utf-8")) > MAX_BATCH_URL_BYTES:
            raise FairwarnError(
                f"Invalid target list {path}: line {number} exceeds {MAX_BATCH_URL_BYTES} bytes"
            )
        if any(ord(char) < 32 or ord(char) == 127 for char in line) or _has_userinfo(line):
            entries.append(BatchEntry(number, line, None, None))
            continue
        try:
            normalized, _, _ = normalize_target_url(line)
            key = requested_target_key(line)
        except (ScanInputError, SsrfBlockedError, ReportInputError):
            entries.append(BatchEntry(number, line, None, None))
            continue
        first = keys.get(key)
        if first is not None:
            entries.append(BatchEntry(number, line, normalized, first))
        else:
            keys[key] = number
            entries.append(BatchEntry(number, line, normalized, None))
    if not entries:
        raise FairwarnError(f"Invalid target list {path}: no target URLs")
    return tuple(entries), protected


def report_basename(entry: BatchEntry) -> str:
    """Collision-resistant report file name for one normalized target."""
    if entry.normalized_url is None:
        raise FairwarnError("Rejected target lines have no report file")
    parts = urlsplit(entry.normalized_url)
    slug = _SLUG_FORBIDDEN.sub("-", (parts.hostname or "") + parts.path).strip("-")
    slug = slug[:_SLUG_MAX_CHARS] or "site"
    digest = hashlib.sha256(entry.normalized_url.encode("utf-8")).hexdigest()
    return f"{slug}-{digest}.html"


@dataclass(frozen=True)
class _PlanItem:
    kind: Literal["invalid", "duplicate", "scan"]
    entry: BatchEntry


def _failure_reason(exc: Exception) -> BatchReason:
    if isinstance(exc, ScanDeadlineError):
        return "deadline"
    if isinstance(exc, BatchCancelledError):
        return "interrupted"
    if isinstance(exc, ScanNetworkError) and exc.failure_code is not None:
        return exc.failure_code
    return "scan_failed"


def run_batch(
    entries: tuple[BatchEntry, ...],
    *,
    output: BatchOutput,
    brand: BrandProfile | None,
    prices: PriceCard | None,
    fail_on: Severity | None,
    scanner: BatchScanner,
    clock: BatchClock,
    pacer: CollectionPacer,
    cancelled: threading.Event,
    packs: tuple[CheckPack, ...] = (),
    pack_refs: Sequence[PackRef] = (),
) -> BatchSummary:
    """Schedule valid distinct targets in waves and publish the summary index."""
    started_at = clock.now()
    batch_deadline = clock.monotonic() + MAX_BATCH_SECONDS
    rows: dict[int, BatchResult] = {}
    plan: list[_PlanItem] = []
    for entry in entries:
        if entry.duplicate_of is not None:
            plan.append(_PlanItem("duplicate", entry))
        elif entry.normalized_url is None:
            plan.append(_PlanItem("invalid", entry))
        else:
            plan.append(_PlanItem("scan", entry))
    cursor = 0
    stop_reason: BatchStopReason | None = None
    streak_code: NetworkFailure | None = None
    streak = 0
    circuit_open = False

    def reset_streak() -> None:
        nonlocal streak, streak_code
        streak = 0
        streak_code = None

    def note_network_failure(code: NetworkFailure) -> None:
        nonlocal streak, streak_code, circuit_open
        if streak_code == code:
            streak += 1
        else:
            streak_code = code
            streak = 1
        if streak >= BATCH_IDENTICAL_NETWORK_ERROR_LIMIT:
            circuit_open = True

    def finish_scan(entry: BatchEntry, outcome: _Outcome) -> BatchResult:
        snapshot, exc = outcome
        display = entry.display_url
        if exc is not None:
            return BatchResult(
                entry.line, display, "failed", None, False, _failure_reason(exc), None
            )
        if snapshot is None:  # unreachable under the BatchScanner contract
            return BatchResult(entry.line, display, "failed", None, False, "scan_failed", None)
        try:
            run = evaluate_checks(snapshot, packs)
        except Exception:
            return BatchResult(entry.line, display, "failed", None, False, "scan_failed", None)
        try:
            report = build_scan_report(snapshot, run, prices=prices, packs=pack_refs)
            contents = render_html(report, brand=brand, packs=packs).encode("utf-8")
            name = report_basename(entry)
            output.write_report(name, contents)
        except Exception:
            return BatchResult(entry.line, display, "failed", None, False, "output_failed", None)
        reason: BatchReason | None = None
        for assessment in run.check_coverage.values():
            if assessment.status == "skipped" and assessment.reason in _CONDITIONAL_SKIPS:
                continue
            if assessment.reason == "truncated_body":
                reason = "truncated_body"
                break
            if assessment.status != "assessed":
                reason = "incomplete_coverage"
        if reason is None and snapshot.collection_warnings:
            reason = "collection_warning"
        return BatchResult(
            entry.line,
            display,
            "incomplete" if reason else "complete",
            name,
            breached(run.findings, fail_on),
            reason,
            None,
        )

    def commit(item: _PlanItem, outcome: _Outcome | None) -> None:
        entry = item.entry
        if item.kind == "invalid":
            rows[entry.line] = BatchResult(
                entry.line, None, "failed", None, False, "invalid_target", None
            )
            reset_streak()
            return
        if item.kind == "duplicate":
            rows[entry.line] = BatchResult(
                entry.line,
                entry.display_url,
                "duplicate",
                None,
                False,
                None,
                entry.duplicate_of,
            )
            return
        row = finish_scan(entry, cast(_Outcome, outcome))
        rows[entry.line] = row
        if row.status == "failed" and row.reason is not None and row.reason in _NETWORK_CODES:
            note_network_failure(cast(NetworkFailure, row.reason))
        else:
            reset_streak()

    def commit_through(last_line: int, outcomes: dict[int, _Outcome]) -> None:
        nonlocal cursor
        while cursor < len(plan) and plan[cursor].entry.line <= last_line:
            item = plan[cursor]
            outcome = outcomes.pop(item.entry.line, None)
            if item.kind == "scan" and outcome is None:
                return
            commit(item, outcome)
            cursor += 1

    def run_wave(wave: list[_PlanItem]) -> dict[int, _Outcome]:
        outcomes: dict[int, _Outcome] = {}

        def scan(item: _PlanItem) -> tuple[int, _Outcome]:
            entry = item.entry
            deadline = min(batch_deadline, clock.monotonic() + TOTAL_SCAN_TIMEOUT_SECONDS)
            try:
                snapshot = scanner(entry.target, deadline=deadline, clock=clock, pacer=pacer)
            except Exception as exc:
                return entry.line, (None, exc)
            return entry.line, (snapshot, None)

        with ThreadPoolExecutor(max_workers=len(wave)) as pool:
            futures = [pool.submit(scan, item) for item in wave]
            for future in futures:
                line, outcome = future.result()
                outcomes[line] = outcome
        return outcomes

    while True:
        if circuit_open:
            stop_reason = "circuit_open"
        elif cancelled.is_set():
            stop_reason = "interrupted"
        elif clock.monotonic() >= batch_deadline:
            stop_reason = "deadline"
        if stop_reason is not None:
            break
        while cursor < len(plan) and plan[cursor].kind != "scan":
            commit(plan[cursor], None)
            cursor += 1
        if cursor >= len(plan):
            break
        wave: list[_PlanItem] = []
        probe = cursor
        while probe < len(plan) and len(wave) < MAX_BATCH_CONCURRENCY:
            if plan[probe].kind == "scan":
                wave.append(plan[probe])
            probe += 1
        commit_through(wave[-1].entry.line, run_wave(wave))

    for item in plan[cursor:]:
        entry = item.entry
        if item.kind == "scan":
            rows[entry.line] = BatchResult(
                entry.line,
                entry.display_url,
                "not_run",
                None,
                False,
                stop_reason,
                None,
            )
        else:
            commit(item, None)

    ordered = tuple(rows[entry.line] for entry in entries)
    finished_at = clock.now()
    exit_code: Literal[0, 1, 2]
    if stop_reason is not None or any(row.status in ("failed", "not_run") for row in ordered):
        exit_code = 2
    elif any(row.breached for row in ordered):
        exit_code = 1
    else:
        exit_code = 0
    provisional = BatchSummary(started_at, finished_at, ordered, stop_reason, True, exit_code)
    try:
        output.write_index(render_batch_index(provisional).encode("utf-8"))
    except (FairwarnError, OSError) as exc:
        # The scans are done and their reports stand; only the summary index is
        # missing, so surface that instead of discarding the publication error.
        detail = exc.strerror if isinstance(exc, OSError) else None
        reason = detail or str(exc) or "could not write index.html"
        if stop_reason is None and cancelled.is_set():
            stop_reason = "interrupted"
        return BatchSummary(
            started_at,
            finished_at,
            ordered,
            stop_reason,
            False,
            2,
            f"Could not publish the batch index in {output.path}: {reason}",
        )
    if stop_reason is None and cancelled.is_set():
        # Cancellation observed during rendering or publication still fails the
        # run, and the completed index accompanies the exit.
        return replace(provisional, stop_reason="interrupted", exit_code=2)
    return provisional


def scan_target(
    target: str, *, deadline: float, clock: BatchClock, pacer: CollectionPacer
) -> PassiveSnapshot:
    """Production scanner: one bounded passive snapshot under the batch budget."""
    budget = min(deadline - clock.monotonic(), TOTAL_SCAN_TIMEOUT_SECONDS)
    if budget <= 0:
        raise ScanDeadlineError("Scan deadline expired")
    return collect_snapshot(
        target, now=clock.now, total_timeout=budget, clock=clock.monotonic, pacer=pacer
    )
