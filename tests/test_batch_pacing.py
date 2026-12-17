"""Offline pacing tests: canonical keys, lease spacing, and bounded resolver slots."""

import ssl
import threading
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta

import pytest

from fairwarn.collector import http_client, net_guard
from fairwarn.collector.pacing import (
    BatchCancelledError,
    BatchClock,
    BatchPacer,
    ResolverWaitTimeout,
    canonical_host_key,
    canonical_ip_key,
)
from fairwarn.config import BATCH_DESTINATION_INTERVAL_SECONDS, BATCH_PACING_POLL_SECONDS
from fairwarn.errors import ScanDeadlineError, ScanNetworkError, SsrfBlockedError

PUBLIC_IP = "8.8.8.8"
HOST = "shop.example.co.uk"


class FakeClock:
    """Sleep advances the same time base that monotonic reads."""

    def __init__(self, start: float = 1_000.0) -> None:
        self.t = start

    def monotonic(self) -> float:
        return self.t

    def now(self) -> datetime:
        return datetime(2026, 12, 17, tzinfo=UTC) + timedelta(seconds=self.t)

    def sleep(self, seconds: float) -> None:
        self.t += seconds


def pacer(clock: FakeClock | None = None, cancelled: threading.Event | None = None) -> BatchPacer:
    clock = clock or FakeClock()
    return BatchPacer(
        BatchClock(clock.monotonic, clock.now, clock.sleep), cancelled or threading.Event()
    )


def deadline(clock: FakeClock, seconds: float = 120.0) -> float:
    return clock.monotonic() + seconds


class ScriptedPacer:
    """CollectionPacer test double that records every pacing hook call."""

    def __init__(self, ips: tuple[str, ...] = ()) -> None:
        self.ips = list(ips)
        self.resolves: list[str] = []
        self.resolutions: list[str] = []
        self.destinations: list[tuple[str, str]] = []

    def resolve(self, host, lookup, deadline_):
        self.resolves.append(host)
        return (self.ips.pop(0) if self.ips else PUBLIC_IP,)

    def resolution(self, host, deadline_):
        self.resolutions.append(host)
        return nullcontext()

    def destination(self, host, ip, deadline_):
        self.destinations.append((host, ip))
        return nullcontext()


# --- canonical lease keys ---------------------------------------------------


def test_canonical_host_keys_fold_case_and_trailing_dots():
    assert canonical_host_key("Example.COM.") == "example.com"
    assert canonical_host_key("EXAMPLE.com") == canonical_host_key("example.com.")
    assert canonical_host_key("2001:4860::1") == "2001:4860::1"


def test_canonical_ip_keys_fold_ipv6_spellings_and_mapped_ipv4():
    assert canonical_ip_key("::ffff:8.8.8.8") == "8.8.8.8"
    assert canonical_ip_key("2001:0db8:0000:0000:0000:0000:0000:0001") == canonical_ip_key(
        "2001:db8::1"
    )
    assert canonical_ip_key("8.8.8.8") == "8.8.8.8"


# --- destination leases -----------------------------------------------------


def test_destination_lease_enforces_the_interval_between_starts_per_key():
    clock = FakeClock()
    paced = pacer(clock)
    with paced.destination("Example.COM.", "8.8.8.8", deadline(clock)):
        pass
    first = clock.t
    with paced.destination("example.com", "8.8.8.8", deadline(clock)):
        pass
    assert clock.t - first == pytest.approx(1.0)
    # The IP key and the host key both carry the spacing.
    after = clock.t
    with paced.destination("other.example", "8.8.8.8", deadline(clock)):
        pass
    assert clock.t - after == pytest.approx(1.0)


def test_destination_leases_on_independent_keys_start_immediately():
    clock = FakeClock()
    paced = pacer(clock)
    release = threading.Event()
    holder = threading.Event()

    def hold():
        with paced.destination("a.example", "1.1.1.1", deadline(clock, 60)):
            holder.set()
            release.wait(30)

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    assert holder.wait(30)
    started = clock.t
    with paced.destination("b.example", "2.2.2.2", deadline(clock, 60)):
        pass
    assert clock.t == started  # no sleep was needed
    release.set()
    thread.join(30)


@pytest.mark.parametrize(
    ("first", "first_ip", "second", "second_ip"),
    [
        # Same canonical host key; distinct IPs isolate the host collision.
        ("a.example", "1.1.1.1", "A.EXAMPLE.", "2.2.2.2"),
        # Same canonical IP key only; the hosts differ.
        ("c.example", "1.1.1.1", "d.example", "1.1.1.1"),
        # Same canonical IPv6 key only: pure spelling variants, distinct hosts,
        # and no IPv4 mapping involved.
        ("e.example", "2001:db8::1", "f.example", "2001:0db8:0000:0000:0000:0000:0000:0001"),
    ],
)
def test_shared_keys_serialize_across_spellings(first, first_ip, second, second_ip):
    clock = FakeClock()
    paced = pacer(clock)
    release = threading.Event()
    holder = threading.Event()

    def hold():
        with paced.destination(first, first_ip, deadline(clock, 60)):
            holder.set()
            release.wait(30)

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    assert holder.wait(30)
    with (
        pytest.raises(ScanDeadlineError),
        paced.destination(second, second_ip, clock.monotonic() + BATCH_PACING_POLL_SECONDS / 2),
    ):
        pass
    # Even after the destination interval has passed, the held lease keeps the
    # shared key busy: without the busy-key check the second lease would start
    # here, so this proves contention and not just spacing.
    clock.t += BATCH_DESTINATION_INTERVAL_SECONDS + 1.0
    with (
        pytest.raises(ScanDeadlineError),
        paced.destination(second, second_ip, clock.monotonic() + BATCH_PACING_POLL_SECONDS / 2),
    ):
        pass
    release.set()
    thread.join(30)
    with paced.destination(second, second_ip, deadline(clock)):
        pass


def test_destination_maps_ipv4_in_ipv6_spellings_onto_the_same_key():
    clock = FakeClock()
    paced = pacer(clock)
    release = threading.Event()
    holder = threading.Event()

    def hold():
        with paced.destination("a.example", "::ffff:1.1.1.1", deadline(clock, 60)):
            holder.set()
            release.wait(30)

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    assert holder.wait(30)
    with (
        pytest.raises(ScanDeadlineError),
        paced.destination(
            "b.example", "1.1.1.1", clock.monotonic() + BATCH_PACING_POLL_SECONDS / 2
        ),
    ):
        pass
    release.set()
    thread.join(30)


# --- bounded system resolver dispatch ---------------------------------------


def test_resolver_dispatcher_admits_at_most_four_concurrent_lookups():
    clock = FakeClock()
    paced = pacer(clock)
    barrier = threading.Barrier(4)
    active = {"n": 0, "max": 0}
    lock = threading.Lock()

    def lookup():
        with lock:
            active["n"] += 1
            active["max"] = max(active["max"], active["n"])
        try:
            barrier.wait(timeout=30)
        finally:
            with lock:
                active["n"] -= 1
        return (PUBLIC_IP,)

    results: list[object] = []
    errors: list[BaseException] = []

    def call(index: int) -> None:
        try:
            # Callers waiting for a slot keep advancing the shared fake clock,
            # so this deadline sits far beyond any spin they can cause. Deadline
            # expiry itself is covered by the dedicated expiry test below.
            results.append(paced.resolve(f"host{index}.example", lookup, 10**9))
        except BaseException as exc:  # pragma: no cover - collected below
            errors.append(exc)

    threads = [threading.Thread(target=call, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert errors == []
    assert len(results) == 8
    assert active["max"] == 4


def test_resolver_slot_is_held_until_the_daemon_call_returns():
    clock = FakeClock()
    paced = pacer(clock)
    far = 10**9
    gated_started = [threading.Event() for _ in range(3)]
    gates = [threading.Event() for _ in range(3)]

    def blocked_lookup(index):
        def lookup():
            gated_started[index].set()
            assert gates[index].wait(60)
            return (PUBLIC_IP,)

        return lookup

    blocked = [
        threading.Thread(
            target=paced.resolve,
            args=(f"blocked{index}.example", blocked_lookup(index), deadline(clock, far)),
            daemon=True,
        )
        for index in range(3)
    ]
    for thread in blocked:
        thread.start()
    for event in gated_started:
        assert event.wait(30)

    timed_out_started = threading.Event()
    release_lookup = threading.Event()
    caller_problems: list[BaseException] = []

    def slow_lookup():
        timed_out_started.set()
        assert release_lookup.wait(60)
        return (PUBLIC_IP,)

    def timed_out_caller():
        try:
            paced.resolve("timed.example", slow_lookup, clock.monotonic() + 0.5)
        except TimeoutError:
            return
        except BaseException as exc:  # pragma: no cover - recorded below
            caller_problems.append(exc)
            return
        caller_problems.append(AssertionError("the admitted caller did not time out"))

    caller = threading.Thread(target=timed_out_caller, daemon=True)
    caller.start()
    # The caller only counts as timed out once its lookup really started.
    assert timed_out_started.wait(30)
    caller.join(60)
    assert caller_problems == []
    # With the timed-out caller's blocked lookup, the dispatcher is now fully
    # saturated: every slot belongs to a started lookup that has not returned.
    if paced._slots.acquire(blocking=False):  # pragma: no cover - saturated above
        paced._slots.release()
        raise AssertionError("a resolver slot was free while four lookups were blocked")

    replacement_started = threading.Event()
    release_replacement = threading.Event()

    def replacement_lookup():
        replacement_started.set()
        assert release_replacement.wait(60)
        return (PUBLIC_IP,)

    replacement = threading.Thread(
        target=paced.resolve,
        args=("replacement.example", replacement_lookup, deadline(clock, far)),
        daemon=True,
    )
    replacement.start()
    # While the timed-out caller's lookup is still blocked on the same
    # dispatcher, its slot stays held and the replacement cannot start.
    threading.Event().wait(0.1)
    assert not replacement_started.is_set()
    if paced._slots.acquire(blocking=False):  # pragma: no cover - retained slot
        paced._slots.release()
        raise AssertionError("the slot was released before the blocked lookup returned")

    release_lookup.set()
    assert replacement_started.wait(30)
    release_replacement.set()
    for gate in gates:
        gate.set()
    for thread in (*blocked, replacement):
        thread.join(60)
        assert not thread.is_alive()


def test_resolve_wraps_the_lookup_in_the_host_lease_with_spacing():
    clock = FakeClock()
    paced = pacer(clock)
    first = paced.resolve("host.example", lambda: (PUBLIC_IP,), deadline(clock))
    spent = clock.t
    second = paced.resolve("HOST.example.", lambda: (PUBLIC_IP,), deadline(clock))
    assert first == second == (PUBLIC_IP,)
    assert clock.t - spent == pytest.approx(1.0)


# --- cancellation and deadlines ---------------------------------------------


def test_cancellation_stops_admission_without_running_lookups():
    cancelled = threading.Event()
    cancelled.set()
    clock = FakeClock()
    paced = pacer(clock, cancelled)
    with (
        pytest.raises(BatchCancelledError),
        paced.destination("a.example", "1.1.1.1", deadline(clock)),
    ):
        pass
    with pytest.raises(BatchCancelledError):
        paced.resolve(
            "a.example", lambda: pytest.fail("lookup after cancellation"), deadline(clock)
        )
    with pytest.raises(BatchCancelledError), paced.resolution("a.example", deadline(clock)):
        pass


def test_expired_deadline_never_starts_the_blocking_call():
    clock = FakeClock()
    clock.t -= 10.0
    paced = pacer(clock)

    def lookup():
        pytest.fail("lookup started after the pacing deadline")

    with pytest.raises(ScanDeadlineError):
        paced.resolve("a.example", lookup, clock.monotonic())
    with pytest.raises(ScanDeadlineError):
        with paced.destination("a.example", "1.1.1.1", clock.monotonic()):
            pass


class GatedClock(FakeClock):
    """Parks every pacer sleep on a real event so a worker can be held mid-wait."""

    def __init__(self) -> None:
        super().__init__()
        self.gate = threading.Event()

    def sleep(self, seconds: float) -> None:
        assert self.gate.wait(30)
        self.t += seconds


def test_lease_wait_timeout_never_counts_as_a_dns_timeout(monkeypatch):
    from test_collector import fake_network

    events = fake_network(monkeypatch, [])
    clock = GatedClock()
    paced = pacer(clock)
    release = threading.Event()
    holder = threading.Event()

    def hold():
        with paced.resolution(HOST, deadline(clock, 60)):
            holder.set()
            release.wait(30)

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    assert holder.wait(30)
    errors: list[BaseException] = []

    def call() -> None:
        try:
            net_guard._resolve_with_timeout(HOST, 443, 0.2, clock=clock.monotonic, pacer=paced)
        except BaseException as exc:  # noqa: BLE001 - inspected below
            errors.append(exc)

    caller = threading.Thread(target=call, daemon=True)
    caller.start()
    caller.join(60)
    # The caller gave up while its worker was still parked between lease polls,
    # before the resolver ran: pacing, not a DNS failure.
    assert isinstance(errors[0], ScanNetworkError)
    assert errors[0].failure_code is None
    assert [event for event in events if event[0] == "resolve"] == []
    assert [event for event in events if event[0] == "connect"] == []

    # Let the held worker finish so the run winds down cleanly.
    clock.gate.set()
    release.set()
    thread.join(30)
    assert not thread.is_alive()


def test_started_lookup_timeout_still_reports_a_plain_timeout():
    clock = FakeClock()
    paced = pacer(clock)
    started = threading.Event()
    release = threading.Event()
    problems: list[BaseException] = []

    def slow_lookup():
        started.set()
        assert release.wait(60)
        return (PUBLIC_IP,)

    def call() -> None:
        try:
            paced.resolve("slow.example", slow_lookup, clock.monotonic() + 0.2)
        except TimeoutError:
            return
        except BaseException as exc:  # pragma: no cover - recorded below
            problems.append(exc)
            return
        problems.append(AssertionError("the caller did not time out"))

    caller = threading.Thread(target=call, daemon=True)
    caller.start()
    assert started.wait(30)
    caller.join(60)
    # The lookup itself had begun, so this stays a TimeoutError for the
    # breaker-eligible dns_timeout path; ResolverWaitTimeout would be wrong.
    assert problems == []
    release.set()


def test_resolver_wait_timeout_is_a_distinct_pacer_error():
    clock = GatedClock()
    paced = pacer(clock)
    release = threading.Event()
    holder = threading.Event()

    def hold():
        with paced.resolution(HOST, deadline(clock, 60)):
            holder.set()
            release.wait(30)

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    assert holder.wait(30)
    started = threading.Event()

    def lookup():
        started.set()  # pragma: no cover - must never run
        return (PUBLIC_IP,)

    with pytest.raises(ResolverWaitTimeout):
        paced.resolve(HOST, lookup, clock.monotonic() + 0.2)
    assert not started.is_set()
    clock.gate.set()
    release.set()
    thread.join(30)
    assert not thread.is_alive()


# --- collector integration ---------------------------------------------------


def test_collect_snapshot_paces_resolution_dns_and_reports_scanner_hooks():
    from test_collector import EMPTY_DNS

    scripted = ScriptedPacer()
    clock = FakeClock()
    from fairwarn.collector import collect_snapshot
    from fairwarn.models import HttpHop, HttpResult, TlsInfo

    target = "https://paced.example/"
    url, _, _ = net_guard.normalize_target_url(target)

    def fetch(url_, **kwargs):
        return HttpResult(url_, url_, 200, (), (), "", False, (HttpHop(url_, 200, None),), None)

    collect_snapshot(
        target,
        now=clock.now,
        dns_resolver=lambda *args: EMPTY_DNS,
        http_fetcher=fetch,
        tls_inspector=lambda *args, **kwargs: TlsInfo("TLSv1.3", None, None, (), True, None),
        clock=clock.monotonic,
        pacer=scripted,
    )
    assert scripted.resolves == ["paced.example"]
    assert scripted.resolutions == ["paced.example"]


def test_http_hops_lease_their_own_host_and_ip(monkeypatch):
    from test_collector import fake_network

    responses = [
        (
            b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n"
            b"Location: https://redirected.example/next\r\n\r\n"
        ),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    ]
    fake_network(monkeypatch, responses, [PUBLIC_IP, "1.1.1.1"])
    scripted = ScriptedPacer(ips=(PUBLIC_IP, "1.1.1.1"))
    clock = FakeClock()
    result = http_client._fetch_passive_get(
        f"https://{HOST}/",
        timeout=30.0,
        max_hops=3,
        max_bytes=4096,
        clock=clock.monotonic,
        pacer=scripted,
    )
    assert result.status_code == 200
    assert scripted.resolves == [HOST, "redirected.example"]
    assert scripted.destinations == [(HOST, PUBLIC_IP), ("redirected.example", "1.1.1.1")]


def test_unvalidated_addresses_never_reach_a_destination_lease(monkeypatch):
    from test_collector import fake_network

    events = fake_network(monkeypatch, [], ["127.0.0.1"])
    clock = FakeClock()
    paced = pacer(clock)
    destinations = []
    original = paced.destination

    def recording(host, ip, deadline_):
        destinations.append((host, ip))
        return original(host, ip, deadline_)

    paced.destination = recording
    with pytest.raises(SsrfBlockedError):
        net_guard._resolve_with_timeout(HOST, 443, 30.0, clock=clock.monotonic, pacer=paced)
    assert destinations == []  # validation rejects the address before any lease or connect
    assert [event for event in events if event[0] == "connect"] == []


def test_fallback_certificate_handshakes_each_hold_a_lease(monkeypatch):
    from test_collector import FakeSocket, fake_network

    events = fake_network(monkeypatch, [b"", b""])

    def wrap(context, sock, *, server_hostname):
        if context.verify_mode == ssl.CERT_REQUIRED:
            error = ssl.SSLCertVerificationError("expired")
            error.verify_message = "certificate has expired"
            error.verify_code = 10
            raise error
        return sock

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", wrap)
    monkeypatch.setattr(FakeSocket, "version", lambda self: "TLSv1.3", raising=False)
    monkeypatch.setattr(
        "fairwarn.collector.tls_probe._decode_peer_cert",
        lambda sock: {"notAfter": "Dec 16 12:00:00 2026 GMT", "subject": (), "subjectAltName": ()},
    )
    scripted = ScriptedPacer()
    clock = FakeClock()
    from fairwarn.collector.tls_probe import inspect_tls

    info = inspect_tls(HOST, validated_ip=PUBLIC_IP, clock=clock.monotonic, pacer=scripted)
    assert info.failure_code is None
    assert scripted.destinations == [(HOST, PUBLIC_IP)] * 2
    assert [event for event in events if event[0] == "connect"] == [
        ("connect", (PUBLIC_IP, 443))
    ] * 2
