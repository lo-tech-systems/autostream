"""Tests for platform/bluetooth_loop.py's LoopBridge.

A fake ``idle_add`` stands in for GLib: it hands the scheduled callback to a
tiny worker thread so call_soon/call_sync exercise real cross-thread
scheduling and blocking without any real main loop or PyGObject involved.
"""
from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform",):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

import bluetooth_loop as loop_mod  # noqa: E402


class FakeLoop:
    """Runs scheduled callbacks on its own thread, one at a time, in
    submission order -- close enough to GLib's idle_add semantics (single
    dispatch thread, FIFO) for these tests without needing a real loop."""

    def __init__(self) -> None:
        self._queue: list = []
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self.thread_id: int = 0
        self._thread = threading.Thread(target=self._run, daemon=True, name="fake-loop")
        self._thread.start()

    def _run(self) -> None:
        self.thread_id = threading.get_ident()
        while not self._stop.is_set():
            self._wake.wait(timeout=0.05)
            self._wake.clear()
            with self._lock:
                pending, self._queue = self._queue, []
            for cb in pending:
                cb()

    def idle_add(self, cb) -> None:
        with self._lock:
            self._queue.append(cb)
        self._wake.set()

    def run_on_loop_thread(self, fn) -> None:
        """Test helper: block until the given fn has executed on the loop
        thread (used to make call-from-loop-thread assertions deterministic)."""
        done = threading.Event()

        def _wrapped():
            fn()
            done.set()

        self.idle_add(_wrapped)
        done.wait(timeout=2.0)

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)


@pytest.fixture()
def fake_loop():
    loop = FakeLoop()
    # Ensure the loop thread has started and recorded its identity before
    # any test uses it.
    deadline = time.monotonic() + 2.0
    while loop.thread_id == 0 and time.monotonic() < deadline:
        time.sleep(0.01)
    yield loop
    loop.stop()


def test_call_soon_executes_with_args(fake_loop):
    bridge = loop_mod.LoopBridge(idle_add=fake_loop.idle_add)
    seen = []
    done = threading.Event()

    def fn(a, b):
        seen.append((a, b))
        done.set()

    bridge.call_soon(fn, 1, 2)
    assert done.wait(timeout=2.0)
    assert seen == [(1, 2)]


def test_call_soon_swallows_exceptions(fake_loop):
    bridge = loop_mod.LoopBridge(idle_add=fake_loop.idle_add)

    def fn():
        raise ValueError("boom")

    # Must not raise here, and must not kill the fake loop thread.
    bridge.call_soon(fn)

    # Loop is still alive and can run further work afterwards.
    marker = threading.Event()
    bridge.call_soon(marker.set)
    assert marker.wait(timeout=2.0)


def test_call_sync_returns_value(fake_loop):
    bridge = loop_mod.LoopBridge(idle_add=fake_loop.idle_add)

    def fn(x):
        return x * 2

    assert bridge.call_sync(fn, 21) == 42


def test_call_sync_reraises_exception(fake_loop):
    bridge = loop_mod.LoopBridge(idle_add=fake_loop.idle_add)

    def fn():
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        bridge.call_sync(fn)


def test_call_sync_timeout(fake_loop):
    # idle_add that never actually schedules anything -> call_sync must
    # time out rather than hang forever.
    def dead_idle_add(cb):
        pass

    bridge = loop_mod.LoopBridge(idle_add=dead_idle_add)

    with pytest.raises(loop_mod.LoopCallTimeout) as exc:
        bridge.call_sync(lambda: None, timeout=0.1)
    assert exc.value.started is False


def test_a_call_the_loop_has_not_started_is_cancelled_and_never_runs():
    scheduled: list = []
    bridge = loop_mod.LoopBridge(idle_add=scheduled.append)
    ran: list = []

    with pytest.raises(loop_mod.LoopCallTimeout) as exc:
        bridge.call_sync(lambda: ran.append(1), timeout=0.05)

    assert exc.value.started is False
    assert len(scheduled) == 1
    assert scheduled[0]() is False
    assert ran == []


class _HandingLoop:
    """An idle_add that runs each callback on its own thread and returns
    only once the callback is inside its function (``inside`` set)."""

    def __init__(self, inside: threading.Event) -> None:
        self.inside = inside
        self.threads: list = []

    def __call__(self, callback) -> None:
        thread = threading.Thread(target=callback, daemon=True)
        self.threads.append(thread)
        thread.start()
        assert self.inside.wait(timeout=5.0)


def test_a_call_still_running_at_the_timeout_finishes_and_its_result_is_dropped():
    inside, release = threading.Event(), threading.Event()
    applied: list = []

    def fn():
        inside.set()
        assert release.wait(timeout=5.0)
        applied.append(1)
        return "late"

    loop = _HandingLoop(inside)
    bridge = loop_mod.LoopBridge(idle_add=loop)

    with pytest.raises(loop_mod.LoopCallTimeout) as exc:
        bridge.call_sync(fn, timeout=0.05)

    assert exc.value.started is True
    release.set()
    for thread in loop.threads:
        thread.join(timeout=5.0)
    assert applied == [1]


def test_a_late_failure_is_logged_once_its_caller_has_gone(caplog):
    inside, release = threading.Event(), threading.Event()

    def fn():
        inside.set()
        assert release.wait(timeout=5.0)
        raise ValueError("late")

    loop = _HandingLoop(inside)
    bridge = loop_mod.LoopBridge(idle_add=loop)

    with caplog.at_level("ERROR", logger="bluetooth_loop"):
        with pytest.raises(loop_mod.LoopCallTimeout):
            bridge.call_sync(fn, timeout=0.05)
        release.set()
        for thread in loop.threads:
            thread.join(timeout=5.0)

    records = [r for r in caplog.records if r.name == "bluetooth_loop"]
    assert len(records) == 1
    assert "after its caller gave up" in records[0].getMessage()
    assert records[0].exc_info is not None


class TestSyncCallTable:
    """``_SyncCall`` moved by the caller and the loop in each order."""

    def test_wait_first_cancels_and_the_loop_then_skips_it(self):
        ran: list = []
        call = loop_mod._SyncCall(lambda: ran.append(1), ())

        with pytest.raises(loop_mod.LoopCallTimeout) as exc:
            call.wait(0)

        assert exc.value.started is False
        assert call.state == "cancelled"
        assert call.run() is False
        assert ran == []

    def test_run_first_gives_the_caller_the_value(self):
        call = loop_mod._SyncCall(lambda: "value", ())

        assert call.run() is False
        assert call.wait(0) == "value"
        assert call.state == "done"

    def test_run_first_with_an_error_reraises_it_to_the_caller(self):
        def fn():
            raise ValueError("boom")

        call = loop_mod._SyncCall(fn, ())
        call.run()

        with pytest.raises(ValueError, match="boom"):
            call.wait(0)
        assert call.state == "done"

    def test_wait_while_running_abandons_the_call(self):
        inside, release = threading.Event(), threading.Event()

        def fn():
            inside.set()
            assert release.wait(timeout=5.0)
            return "late"

        call = loop_mod._SyncCall(fn, ())
        thread = threading.Thread(target=call.run, daemon=True)
        thread.start()
        assert inside.wait(timeout=5.0)

        with pytest.raises(loop_mod.LoopCallTimeout) as exc:
            call.wait(0)

        assert exc.value.started is True
        assert call.state == "abandoned"
        release.set()
        thread.join(timeout=5.0)
        assert call.state == "abandoned"


def test_call_sync_from_loop_thread_raises(fake_loop):
    bridge = loop_mod.LoopBridge(idle_add=fake_loop.idle_add)
    bridge.mark_loop_thread()  # pretend the current (test) thread is the loop

    with pytest.raises(RuntimeError):
        bridge.call_sync(lambda: None)


def test_assert_on_loop_before_marking_is_noop():
    bridge = loop_mod.LoopBridge(idle_add=lambda cb: None)
    # No loop thread marked yet -> must not raise from any thread.
    bridge.assert_on_loop()


def test_assert_on_loop_passes_on_loop_thread(fake_loop):
    bridge = loop_mod.LoopBridge(idle_add=fake_loop.idle_add)

    outcome = {}

    def check():
        try:
            bridge.assert_on_loop()
            outcome["ok"] = True
        except Exception as e:
            outcome["ok"] = False
            outcome["error"] = e

    # Mark from the loop thread itself, then assert from the loop thread.
    fake_loop.run_on_loop_thread(bridge.mark_loop_thread)
    fake_loop.run_on_loop_thread(check)
    assert outcome["ok"] is True


def test_assert_on_loop_fails_off_loop_thread(fake_loop):
    bridge = loop_mod.LoopBridge(idle_add=fake_loop.idle_add)
    fake_loop.run_on_loop_thread(bridge.mark_loop_thread)

    with pytest.raises(RuntimeError):
        bridge.assert_on_loop()


# ── RecoveryLog: "first success after failure" recovery WARNING ───────────
#
# Shared by the bluetooth daemon's retry loops (BlueZ adapter attach in
# bluetooth_service.py, loopback playback open in bluetooth_pump.py) so an
# operator reading WARN-level logs sees a failing condition clear, not just
# the failure stream that already logs at WARNING.

def test_recovery_log_silent_when_never_failed(caplog):
    log = loop_mod.RecoveryLog("thing")
    with caplog.at_level("WARNING", logger="root"):
        log.ok(100.0)
    assert caplog.records == []


def test_recovery_log_fail_then_ok_emits_one_warning(caplog):
    log = loop_mod.RecoveryLog("thing")
    log.fail(100.0)
    with caplog.at_level("WARNING", logger="root"):
        log.ok(104.0)
    assert len(caplog.records) == 1
    assert "thing recovered after 1 failure(s) (down for 4s)" in caplog.records[0].getMessage()


def test_recovery_log_counts_failures_since_first(caplog):
    log = loop_mod.RecoveryLog("thing")
    log.fail(100.0)
    log.fail(101.0)
    log.fail(102.0)
    with caplog.at_level("WARNING", logger="root"):
        log.ok(112.0)
    assert len(caplog.records) == 1
    msg = caplog.records[0].getMessage()
    assert "recovered after 3 failure(s) (down for 12s)" in msg


def test_recovery_log_resets_after_recovery(caplog):
    log = loop_mod.RecoveryLog("thing")
    log.fail(100.0)
    with caplog.at_level("WARNING", logger="root"):
        log.ok(101.0)
        log.ok(102.0)
        log.ok(103.0)
    assert len(caplog.records) == 1


def test_recovery_log_independent_incidents(caplog):
    log = loop_mod.RecoveryLog("thing")
    log.fail(100.0)
    with caplog.at_level("WARNING", logger="root"):
        log.ok(101.0)
    assert len(caplog.records) == 1
    caplog.clear()

    log.fail(200.0)
    with caplog.at_level("WARNING", logger="root"):
        log.ok(203.0)
    assert len(caplog.records) == 1
    assert "recovered after 1 failure(s) (down for 3s)" in caplog.records[0].getMessage()


class TestLogThrottle:
    def test_the_first_call_is_due_then_once_per_interval(self):
        t = loop_mod.LogThrottle(30.0)
        assert [t.due(n) for n in (100.0, 110.0, 129.9, 130.0, 131.0, 160.0)] == [
            True, False, False, True, False, True]

    def test_each_throttle_keeps_its_own_interval(self):
        a, b = loop_mod.LogThrottle(30.0), loop_mod.LogThrottle(30.0)
        assert a.due(0.0) and b.due(5.0) and not a.due(20.0) and not b.due(20.0)
