"""Batch pacing: canonical per-host and per-IP leases with bounded resolver slots."""

import threading
from collections.abc import Callable, Iterator
from concurrent.futures import Future
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv6Address, ip_address
from typing import Protocol

from fairwarn.config import (
    BATCH_DESTINATION_INTERVAL_SECONDS,
    BATCH_PACING_POLL_SECONDS,
    BATCH_RESOLVER_SLOTS,
)
from fairwarn.errors import FairwarnError, ScanDeadlineError


class BatchCancelledError(FairwarnError):
    def __init__(self) -> None:
        super().__init__("Batch scan was interrupted")


class ResolverWaitTimeout(TimeoutError):
    """The caller's deadline passed before its lookup could start.

    Waiting for a resolver slot or a host lease is pacing, not name
    resolution, so this timeout never counts as a DNS failure.
    """


@dataclass(frozen=True)
class BatchClock:
    """One shared time base for the collector, pacer and scheduler."""

    monotonic: Callable[[], float]
    now: Callable[[], datetime]
    sleep: Callable[[float], None]


class CollectionPacer(Protocol):
    def resolve(
        self, host: str, lookup: Callable[[], tuple[str, ...]], deadline: float
    ) -> tuple[str, ...]: ...

    def resolution(self, host: str, deadline: float) -> AbstractContextManager[None]: ...

    def destination(self, host: str, ip: str, deadline: float) -> AbstractContextManager[None]: ...


def canonical_host_key(host: str) -> str:
    return host.lower().removesuffix(".")


def canonical_ip_key(ip: str) -> str:
    address = ip_address(ip)
    mapped = address.ipv4_mapped if isinstance(address, IPv6Address) else None
    if mapped is not None:
        address = mapped
    return str(address)


class BatchPacer:
    """Enforce destination spacing for one batch run.

    Every website connection holds an exclusive lease on both its canonical
    hostname key and its canonical connected-IP key, with at least
    BATCH_DESTINATION_INTERVAL_SECONDS between consecutive lease starts on
    either key. System name resolution runs through a bounded dispatcher of
    BATCH_RESOLVER_SLOTS daemon slots and a single-flight host lease.
    """

    def __init__(self, clock: BatchClock, cancelled: threading.Event) -> None:
        self._clock = clock
        self._cancelled = cancelled
        self._slots = threading.Semaphore(BATCH_RESOLVER_SLOTS)
        self._lock = threading.Lock()
        self._next_start: dict[str, float] = {}
        self._busy: set[str] = set()

    def resolve(
        self, host: str, lookup: Callable[[], tuple[str, ...]], deadline: float
    ) -> tuple[str, ...]:
        """Run one system name resolution under a shared slot and host lease.

        The slot stays held until the underlying daemon call returns, even if
        the waiting caller times out first. A caller timeout while the worker
        is still waiting for its host lease raises ResolverWaitTimeout; only
        a timeout after the lookup itself has started reports a plain
        TimeoutError, which is the DNS failure the breaker may count.
        """
        self._acquire_slot(deadline)
        started = threading.Event()
        future: Future[tuple[str, ...]] = Future()

        def work() -> None:
            try:
                with self._lease((canonical_host_key(host),), deadline):
                    self._check(deadline)
                    started.set()
                    future.set_result(lookup())
            except BaseException as exc:  # noqa: BLE001 - forwarded to the caller
                future.set_exception(exc)
            finally:
                self._slots.release()

        threading.Thread(target=work, daemon=True).start()
        remaining = max(0.0, deadline - self._clock.monotonic())
        try:
            return future.result(timeout=remaining)
        except TimeoutError:
            if started.is_set():
                raise
            raise ResolverWaitTimeout(f"Timed out waiting for a resolver slot for {host}") from None

    def resolution(self, host: str, deadline: float) -> AbstractContextManager[None]:
        """Hold the host lease around one dnspython lookup group."""
        return self._lease((canonical_host_key(host),), deadline)

    def destination(self, host: str, ip: str, deadline: float) -> AbstractContextManager[None]:
        return self._lease((canonical_host_key(host), canonical_ip_key(ip)), deadline)

    def _check(self, deadline: float) -> None:
        if self._cancelled.is_set():
            raise BatchCancelledError
        if self._clock.monotonic() >= deadline:
            raise ScanDeadlineError("Batch pacing deadline expired")

    def _acquire_slot(self, deadline: float) -> None:
        while True:
            self._check(deadline)
            if self._slots.acquire(blocking=False):
                return
            self._clock.sleep(BATCH_PACING_POLL_SECONDS)

    @contextmanager
    def _lease(self, keys: tuple[str, ...], deadline: float) -> Iterator[None]:
        while True:
            self._check(deadline)
            wait = 0.0
            granted = False
            with self._lock:
                now = self._clock.monotonic()
                wait = max(
                    0.0, max((self._next_start.get(k, 0.0) for k in keys), default=now) - now
                )
                if wait <= 0 and not any(k in self._busy for k in keys):
                    for key in keys:
                        self._busy.add(key)
                        self._next_start[key] = now + BATCH_DESTINATION_INTERVAL_SECONDS
                    granted = True
            if granted:
                break
            # The mutex is released before sleeping; polls stay short so a
            # release by another worker is noticed quickly.
            self._clock.sleep(min(wait, BATCH_PACING_POLL_SECONDS) or BATCH_PACING_POLL_SECONDS)
        try:
            yield
        finally:
            with self._lock:
                for key in keys:
                    self._busy.discard(key)
