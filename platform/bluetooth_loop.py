#!/usr/bin/python3
"""bluetooth_loop.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

The single thread-crossing point between the GLib main loop thread (the only
thread allowed to touch dbus-python) and everything else (the control
socket's connection threads, callers running in tests). ``LoopBridge``
marshals a callable onto
the loop via ``GLib.idle_add`` and either returns immediately
(``call_soon``) or blocks the calling thread until it has run
(``call_sync``).
A ``call_sync`` that times out before the loop starts it is cancelled and
never runs; one the loop has started runs to the end and its result is
dropped. ``LoopCallTimeout.started`` says which.

``idle_add`` is accepted as a constructor argument (defaulting to
``GLib.idle_add``, imported lazily so this module stays importable without
PyGObject installed) so tests can supply a fake scheduler and exercise the
bridge without a real main loop running anywhere.

It also holds the two log helpers the daemon's modules share:
``RecoveryLog`` and ``LogThrottle``.

Threads: ``call_sync`` blocks its caller until the loop thread has run the
call or the timeout passes; in the daemon its callers are the control
socket's connection threads. A ``_SyncCall``'s lock is shared by the
caller and the loop thread, and only the loop thread runs the call.
``mark_loop_thread`` runs on the loop thread; after it, ``assert_on_loop``
raises on any other. The pump thread shares data with the loop under the
pump's own lock and makes no calls onto the loop. ``RecoveryLog`` and
``LogThrottle`` hold no lock: each instance is used by one thread at a
time. Owns no thread or timer; each idle callback it adds runs once.
Entry points: ``LoopBridge`` (``mark_loop_thread``, ``assert_on_loop``,
``call_sync``) and the two log helpers.
"""
from __future__ import annotations

import logging
import math
import threading
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

DEFAULT_CALL_TIMEOUT = 5.0


class RecoveryLog:
    """Emits one WARNING when a failing condition clears, so an operator
    reading WARN-level logs sees the recovery, not just the failure stream.

    Shared by the daemon's retry loops (BlueZ adapter attach, loopback
    playback open). A copy of ``RecoveryLog`` in core/autostream_runtime.py,
    kept the same by hand: the daemon must not import from core/.
    """

    def __init__(self, subject: str):
        self._subject = subject
        self._failing = False
        self._count = 0
        self._first_failure_at = 0.0

    def fail(self, now: float) -> None:
        if not self._failing:
            self._failing = True
            self._first_failure_at = now
        self._count += 1

    def ok(self, now: float) -> None:
        if self._failing:
            logger.warning(
                "%s recovered after %d failure(s) (down for %.0fs)",
                self._subject, self._count, now - self._first_failure_at)
        self._failing = False
        self._count = 0


class LogThrottle:
    """At most one log line per interval: ``due(now)`` is True, and starts
    a new interval, once *interval_s* has passed since it was last True
    (so the first call is always True). *now* is the caller's clock."""

    def __init__(self, interval_s: float) -> None:
        self._interval_s = interval_s
        self._last = -math.inf

    def due(self, now: float) -> bool:
        if now - self._last < self._interval_s:
            return False
        self._last = now
        return True


class LoopCallTimeout(Exception):
    """Raised by ``call_sync`` when the call has not finished within its
    timeout. ``started`` says whether the loop had begun it: if not, it
    never will; if so, it runs to the end and its result is dropped."""

    def __init__(self, message: str, *, started: bool = False) -> None:
        super().__init__(message)
        self.started = started


# A call_sync's states. The calling thread and the loop each move a call on
# under its lock, so exactly one of them decides what happens to a late one.
_CALL_WAITING = "waiting"        # scheduled; the loop has not started it
_CALL_RUNNING = "running"        # the loop is running it
_CALL_DONE = "done"              # finished; the caller takes the result
_CALL_CANCELLED = "cancelled"    # the caller gave up first; the loop skips it
_CALL_ABANDONED = "abandoned"    # the caller gave up while it ran; the result is dropped


class _SyncCall:
    """One ``call_sync`` in flight, shared by the calling thread and the
    loop thread."""

    def __init__(self, fn: Callable[..., Any], args: tuple) -> None:
        self._fn = fn
        self._args = args
        self._lock = threading.Lock()
        self._finished = threading.Event()
        self.state = _CALL_WAITING
        self._result: Any = None
        self._error: Optional[BaseException] = None

    def run(self) -> bool:
        """The idle callback, on the loop thread. Returns False: one shot."""
        with self._lock:
            if self.state != _CALL_WAITING:
                return False
            self.state = _CALL_RUNNING
        result: Any = None
        error: Optional[BaseException] = None
        try:
            result = self._fn(*self._args)
        except Exception as e:
            error = e
        with self._lock:
            abandoned = self.state == _CALL_ABANDONED
            if not abandoned:
                self.state = _CALL_DONE
            self._result, self._error = result, error
        self._finished.set()
        if abandoned and error is not None:
            logger.error("bluetooth_loop: a call_sync callback failed after its caller gave up",
                         exc_info=error)
        return False

    def wait(self, timeout: float) -> Any:
        """On the calling thread: the result, fn's error re-raised, or
        ``LoopCallTimeout`` once *timeout* has passed."""
        self._finished.wait(timeout=timeout)
        with self._lock:
            if self.state == _CALL_DONE:
                if self._error is not None:
                    raise self._error
                return self._result
            if self.state == _CALL_WAITING:
                self.state = _CALL_CANCELLED
                raise LoopCallTimeout(
                    f"bluetooth_loop: call_sync not started within {timeout}s; cancelled")
            self.state = _CALL_ABANDONED
            raise LoopCallTimeout(
                f"bluetooth_loop: call_sync still running after {timeout}s; its result is dropped",
                started=True)


class LoopBridge:
    """Marshals calls onto the GLib loop thread.

    The loop thread identity is not known at construction time (the loop
    hasn't started yet); call ``mark_loop_thread()`` once, from inside the
    loop, as the first thing it does. Before that call, ``assert_on_loop()``
    is a no-op -- this keeps unit tests that never start a real loop free to
    call it without special-casing.
    """

    def __init__(self, idle_add: Optional[Callable[..., Any]] = None) -> None:
        # GLib is imported lazily, on first actual use (not here), so
        # constructing a bridge stays safe on systems without PyGObject
        # (dev machines, the WSL test runner) -- matching every other lazy
        # GLib/dbus import point in this codebase.
        self._idle_add = idle_add
        self._loop_thread_id: Optional[int] = None

    def _get_idle_add(self) -> Callable[..., Any]:
        if self._idle_add is None:
            from gi.repository import GLib
            self._idle_add = GLib.idle_add
        return self._idle_add

    def mark_loop_thread(self) -> None:
        """Record the calling thread as the loop thread. Call this once,
        from inside the loop (e.g. the first line of the timeout/idle
        callback that starts everything else, or just before ``loop.run()``
        on the same thread)."""
        self._loop_thread_id = threading.get_ident()

    def assert_on_loop(self) -> None:
        """Raise if the current thread is not the marked loop thread. A
        no-op if the loop thread has not been marked yet (see class
        docstring)."""
        if self._loop_thread_id is None:
            return
        if threading.get_ident() != self._loop_thread_id:
            raise RuntimeError("bluetooth_loop: expected to be called on the loop thread")

    def call_soon(self, fn: Callable[..., Any], *args: Any) -> None:
        """Schedule ``fn(*args)`` to run on the loop thread and return
        immediately. The return value is discarded; an exception raised by
        ``fn`` is logged and swallowed -- it must never propagate back into
        GLib's dispatch loop, which would abort the process."""

        def _run() -> bool:
            try:
                fn(*args)
            except Exception:
                logger.exception("bluetooth_loop: unhandled error in call_soon callback")
            return False  # one-shot: do not re-arm

        self._get_idle_add()(_run)

    def call_sync(
        self, fn: Callable[..., Any], *args: Any, timeout: float = DEFAULT_CALL_TIMEOUT,
    ) -> Any:
        """Schedule ``fn(*args)`` on the loop thread and block the calling
        thread until it has run, returning its result (or re-raising its
        exception here, in the caller's thread).

        Calling this from the loop thread itself would deadlock -- the loop
        can never service the idle callback while it is blocked waiting for
        it -- so that case raises ``RuntimeError`` immediately instead of
        hanging. A call not finished within ``timeout`` raises
        ``LoopCallTimeout``: cancelled, so it never runs, if the loop had
        not started it; otherwise it runs to the end and its result is
        dropped.
        """
        if self._loop_thread_id is not None and threading.get_ident() == self._loop_thread_id:
            raise RuntimeError("bluetooth_loop: call_sync invoked from the loop thread would deadlock")

        call = _SyncCall(fn, args)
        self._get_idle_add()(call.run)
        return call.wait(timeout)
