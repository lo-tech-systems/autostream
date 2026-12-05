#!/usr/bin/python3
"""bluetooth_attach.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

The adapter attach machine of the autostream_bluetooth daemon: whether a
BlueZ adapter is in use, being attached, missing or refused, and when to
try again.

ABSENT: no adapter in use (none found yet, or it went: a dongle pulled, or
bluetoothd left the bus). BLOCKED: the last attempt reached BlueZ but a
step was refused (an rfkill block, an error from bluetoothd). Both are
retried from the daemon's 1 s tick every ADAPTER_RETRY_INTERVAL_SECONDS,
on the first tick after a loss, and at once when BlueZ announces an
adapter. An attempt that finds only adapters it may not use (radios on
the mini UART) ends ABSENT, with the reason its error carries, for the
status's ``adapter_refused``. ATTACHING: one attempt is in flight; nothing starts another.
ATTACHED: an adapter is in use.

The service runs an attempt (``bluetooth_commands.AttachAdapterOp``, every
step asynchronous); this machine says when to start one, hears how it
ended, and ignores the answer of an attempt it has given up on.

Threads: the daemon's GLib loop thread only. The tick, BlueZ's signals and
the attempt's replies all arrive there. Owns the attach state and the
retry time; no thread or timer of its own (the service's tick drives the
retry). Entry points: ``begin``, ``tick``, ``lost``, ``adapter_added``,
``blocked``, ``refused``, and the result callback each attempt is given.
"""
from __future__ import annotations

import logging
import time
from typing import Callable, Optional

import bluetooth_commands as cmd_mod
import bluetooth_loop as loop_mod

logger = logging.getLogger(__name__)

# How often the tick retries attaching while no adapter is in use.
ADAPTER_RETRY_INTERVAL_SECONDS = 30

# The attach machine's states.
ATTACH_ABSENT = "absent"        # no adapter in use; the tick retries
ATTACH_BLOCKED = "blocked"      # the last attempt was refused; the tick retries
ATTACH_ATTACHING = "attaching"  # an attempt is in flight
ATTACH_ATTACHED = "attached"    # an adapter is in use

# Its events.
EV_RETRY_DUE = "retry_due"      # daemon start, or the tick's interval has passed
EV_ADAPTER_ADDED = "adapter_added"  # BlueZ announced an adapter
EV_CONNECT_OK = "connect_ok"    # the attempt attached an adapter
EV_UNAVAILABLE = "unavailable"  # the attempt found no adapter to use
EV_FAULT = "fault"              # the attempt was refused at a step
EV_LOST = "lost"                # the adapter in use, or the one being attached, went

# An attempt's outcome as the machine's event.
_OUTCOME_EVENTS = {
    cmd_mod.ATTACH_OK: EV_CONNECT_OK,
    cmd_mod.ATTACH_UNAVAILABLE: EV_UNAVAILABLE,
    cmd_mod.ATTACH_FAULT: EV_FAULT,
}


class _Attempt:
    """One attach attempt. Remembers the state it started from, whose
    answer the status keeps while it runs."""

    def __init__(self, came_from: str) -> None:
        self.came_from = came_from


class AttachMachine:
    """Whether an adapter is in use, and when to try to attach one.

    ``start_attempt(on_result, is_stale)`` starts one attempt; it reports
    ``on_result(outcome, error)`` with one of ``bluetooth_commands``'
    ATTACH_* outcomes, and asks ``is_stale()`` before each step.
    ``on_attached()`` puts the attached adapter to use; ``on_detached()``
    tells the rest of the daemon that the adapter in use went.

    ``_ATTACH_TABLE`` maps (state, event) to a handler; a pair missing from
    it is ignored. Outcomes are taken only from the current attempt.
    """

    def __init__(
        self,
        *,
        start_attempt: Callable[
            [Callable[[str, Optional[Exception]], None], Callable[[], bool]], None],
        on_attached: Callable[[], None],
        on_detached: Callable[[], None],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.state = ATTACH_ABSENT
        self._start_attempt = start_attempt
        self._on_attached = on_attached
        self._on_detached = on_detached
        self._clock = clock
        self._attempt: Optional[_Attempt] = None
        # When the tick last started an attempt; None: at the next tick.
        self._last_retry: Optional[float] = None
        # Why the last finished attempt found no adapter it may use, or None.
        self._refused_reason: Optional[str] = None
        self._recovery = loop_mod.RecoveryLog("BlueZ adapter attach")

    # ---- entry points ----

    def begin(self) -> None:
        """Daemon start: the first attempt. It does not start the retry
        interval, so a failure is retried on the first tick."""
        self._handle(EV_RETRY_DUE)

    def tick(self) -> None:
        """The 1 s tick: with no adapter in use and no attempt in flight,
        start one once the interval has passed since the last."""
        if self.state not in (ATTACH_ABSENT, ATTACH_BLOCKED):
            return
        now = self._clock()
        if self._last_retry is not None and now - self._last_retry < ADAPTER_RETRY_INTERVAL_SECONDS:
            return
        self._last_retry = now
        self._handle(EV_RETRY_DUE)

    def lost(self) -> None:
        """BlueZ reports the adapter in use, or the one being attached,
        gone: a dongle pulled, or bluetoothd left the bus."""
        self._handle(EV_LOST)

    def adapter_added(self) -> None:
        """BlueZ announced an adapter (a dongle plugged in, or bluetoothd
        registering its adapters): with none in use and no attempt in
        flight, try at once rather than at the next retry."""
        self._handle(EV_ADAPTER_ADDED)

    def blocked(self) -> bool:
        """The status's ``adapter_blocked``: the last attempt was refused.
        While an attempt runs, the answer of the state it started from."""
        if self.state == ATTACH_ATTACHING:
            return self._attempt.came_from == ATTACH_BLOCKED
        return self.state == ATTACH_BLOCKED

    def refused(self) -> Optional[str]:
        """The status's ``adapter_refused``: the reason the last finished
        attempt found no adapter it may use (its error's ``reason``), or
        None. An attempt in flight keeps the last answer."""
        return self._refused_reason

    # ---- the table ----

    def _handle(self, event: str, error: Optional[Exception] = None) -> None:
        handler = _ATTACH_TABLE.get((self.state, event))
        if handler is not None:
            handler(self, error)

    def _result(self, attempt: _Attempt, outcome: str, error: Optional[Exception]) -> None:
        if attempt is self._attempt:
            self._handle(_OUTCOME_EVENTS[outcome], error)

    # ---- handlers ----

    def _start(self, _error) -> None:
        attempt = _Attempt(self.state)
        self._attempt = attempt
        self.state = ATTACH_ATTACHING
        try:
            self._start_attempt(
                lambda outcome, error: self._result(attempt, outcome, error),
                lambda: attempt is not self._attempt,
            )
        except Exception as e:
            self._result(attempt, cmd_mod.ATTACH_FAULT, e)

    def _attached(self, _error) -> None:
        self._attempt = None
        self._refused_reason = None
        self.state = ATTACH_ATTACHED
        self._on_attached()
        self._recovery.ok(self._clock())
        logger.info("bluetooth service: BlueZ adapter attached")

    def _unavailable(self, error) -> None:
        self._attempt = None
        self._refused_reason = getattr(error, "reason", None)
        self.state = ATTACH_ABSENT
        self._recovery.fail(self._clock())
        logger.warning(
            "bluetooth service: BlueZ adapter not available yet (%s); will retry every %ds",
            error, ADAPTER_RETRY_INTERVAL_SECONDS,
        )

    def _refused(self, error) -> None:
        self._attempt = None
        self._refused_reason = None
        self.state = ATTACH_BLOCKED
        self._recovery.fail(self._clock())
        logger.warning(
            "bluetooth service: BlueZ adapter present but could not be powered/prepared "
            "(rfkill block?): %s; will retry every %ds",
            error, ADAPTER_RETRY_INTERVAL_SECONDS,
        )

    def _gone(self, _error) -> None:
        """No adapter now, and no attempt: retried on the next tick."""
        self._attempt = None
        self.state = ATTACH_ABSENT
        self._last_retry = None

    def _detach(self, _error) -> None:
        self.state = ATTACH_ABSENT
        self._last_retry = None
        self._on_detached()


_ATTACH_TABLE: dict = {
    (ATTACH_ABSENT, EV_RETRY_DUE): AttachMachine._start,
    (ATTACH_BLOCKED, EV_RETRY_DUE): AttachMachine._start,
    (ATTACH_ABSENT, EV_ADAPTER_ADDED): AttachMachine._start,
    (ATTACH_BLOCKED, EV_ADAPTER_ADDED): AttachMachine._start,
    (ATTACH_BLOCKED, EV_LOST): AttachMachine._gone,
    (ATTACH_ATTACHING, EV_CONNECT_OK): AttachMachine._attached,
    (ATTACH_ATTACHING, EV_UNAVAILABLE): AttachMachine._unavailable,
    (ATTACH_ATTACHING, EV_FAULT): AttachMachine._refused,
    (ATTACH_ATTACHING, EV_LOST): AttachMachine._gone,
    (ATTACH_ATTACHED, EV_LOST): AttachMachine._detach,
}
