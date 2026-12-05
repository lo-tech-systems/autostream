#!/usr/bin/python3
"""bluetooth_commands.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

Multi-step BlueZ operations, and the queue that runs BlueZ work one job at
a time, all on the GLib loop thread via ``bluetooth_bluez.BluezClient``'s
async (reply_handler=/error_handler=) calls. One small class per chain,
with a named method per step rather than nested closures, so a traceback
(or a debugger) names an actual method instead of ``<lambda>`` three deep.

``BluezWork`` runs jobs in the order submitted, each starting once the last
has had its final reply, so calls that used to wait for each other keep
their order without the loop waiting for any of them. A job's ``Ticket``
ends it, and tells a late reply that it no longer matters.

The adopt op takes an ``is_stale`` predicate supplied by the
caller: polled before every step and before the final report, it lets the
service abandon an op whose outcome no longer matters (the window closed
under it, or the device was forgotten) without that stale result landing
late and being misattributed. This mirrors the state machine's own
``mac != adopting`` guard in ``on_adopt_result`` -- the difference is that
an op checks *before* doing further D-Bus work, rather than doing the work
and discarding the answer afterwards.

``AttachAdapterOp`` attaches an adapter for the attach machine
(``bluetooth_attach``), outside the queue: it must not wait behind session
work, nor hold it while bluetoothd starts.

Threads: the daemon's GLib loop thread only. Every op starts there and
every reply and error handler runs there; ``write_adapter_now``, the
synchronous shutdown writes, runs there too. Owns the work queue and its
tickets; no thread or timer. Entry points: ``BluezWork`` (``submit``,
``stop``, ``pending``), each op's ``start``, ``write_adapter_now``, and
the reply and error handlers BlueZ calls back.
"""
from __future__ import annotations

import collections
import logging
from typing import Callable, Optional

import bluetooth_bluez as bluez_mod
from bluetooth_window import ENTRY_PAIR, ENTRY_TRUST  # noqa: F401 (entry steps)

logger = logging.getLogger(__name__)


# The BlueZ work queue's states.
WORK_IDLE = "idle"            # nothing running
WORK_STARTING = "starting"    # a job's start is on the stack
WORK_RUNNING = "running"      # a job waits for BlueZ
WORK_STOPPED = "stopped"      # shut down; nothing more runs

# Its events.
WORK_SUBMIT = "submit"
WORK_DONE = "done"
WORK_STOP = "stop"


class Ticket:
    """One job's hold on the queue. ``done()`` ends the job; a second call,
    or one after the queue stopped, does nothing. ``stale()`` is True once
    the job has ended."""

    def __init__(self, work: "BluezWork") -> None:
        self._work = work

    def done(self) -> None:
        self._work._finished(self)

    def stale(self) -> bool:
        return self._work._current is not self

    def settle(self, handler: Callable) -> Callable:
        """*handler*, run only while the job is live, then ending the job
        even if it raises."""
        def run(*args) -> None:
            try:
                if not self.stale():
                    handler(*args)
            finally:
                self.done()
        return run


class BluezWork:
    """BlueZ jobs on the loop thread, one at a time, in the order submitted.

    A job is ``start(ticket)``: it issues its asynchronous call(s) and calls
    ``ticket.done()`` once its last reply or error has arrived, which may be
    before ``start`` returns (a call that failed at once). The next job
    starts then. Moved only by submissions and replies; no timer. A job
    must end its ticket on every path; nothing else restarts the queue.

    ``_WORK_TABLE`` maps (state, event) to a handler; a pair missing from it
    is ignored. WORK_STARTING lets a job that ends inside its own start hand
    back to the drain loop, so a run of jobs that fail at once never
    recurses.
    """

    def __init__(self) -> None:
        self.state = WORK_IDLE
        self._pending: collections.deque = collections.deque()
        self._current: Optional[Ticket] = None

    def submit(self, start: Callable[[Ticket], None]) -> None:
        self._handle(WORK_SUBMIT, start)

    def stop(self) -> None:
        """Drop what has not started and refuse what comes; a running job's
        ticket goes stale."""
        self._handle(WORK_STOP)

    def pending(self) -> bool:
        """True while a job is running or queued."""
        return self.state in (WORK_STARTING, WORK_RUNNING) or bool(self._pending)

    def _finished(self, ticket: Ticket) -> None:
        if ticket is self._current:
            self._handle(WORK_DONE)

    def _handle(self, event: str, *args) -> None:
        handler = _WORK_TABLE.get((self.state, event))
        if handler is not None:
            handler(self, *args)

    # ---- handlers ----

    def _queue(self, start) -> None:
        self._pending.append(start)

    def _queue_and_drain(self, start) -> None:
        self._pending.append(start)
        self._drain()

    def _drop(self, start) -> None:
        logger.debug("bluetooth: BlueZ work stopped; a job was dropped")

    def _end_in_start(self) -> None:
        self._current = None
        self.state = WORK_IDLE

    def _end_and_drain(self) -> None:
        self._current = None
        self.state = WORK_IDLE
        self._drain()

    def _shut(self) -> None:
        self._pending.clear()
        self._current = None
        self.state = WORK_STOPPED

    def _drain(self) -> None:
        while self.state == WORK_IDLE and self._pending:
            start = self._pending.popleft()
            ticket = Ticket(self)
            self._current = ticket
            self.state = WORK_STARTING
            try:
                start(ticket)
            except Exception:
                logger.exception("bluetooth: a BlueZ job failed to start")
                ticket.done()
            if self.state == WORK_STARTING:
                self.state = WORK_RUNNING


_WORK_TABLE: dict = {
    (WORK_IDLE, WORK_SUBMIT): BluezWork._queue_and_drain,
    (WORK_STARTING, WORK_SUBMIT): BluezWork._queue,
    (WORK_RUNNING, WORK_SUBMIT): BluezWork._queue,
    (WORK_STOPPED, WORK_SUBMIT): BluezWork._drop,
    (WORK_STARTING, WORK_DONE): BluezWork._end_in_start,
    (WORK_RUNNING, WORK_DONE): BluezWork._end_and_drain,
    (WORK_IDLE, WORK_STOP): BluezWork._shut,
    (WORK_STARTING, WORK_STOP): BluezWork._shut,
    (WORK_RUNNING, WORK_STOP): BluezWork._shut,
}


def _log_unset(label: str, failed: list) -> None:
    if failed:
        logger.debug("bluetooth adapter mode %s: not set: %s", label, "; ".join(failed))


class AdapterWritesOp:
    """Write a labelled sequence of Adapter1 properties in order, each once
    the last has been answered, and each on its own: a failed write is
    noted and the next is still made (the adapter may have gone mid-way).
    The failures are logged once, at debug, when the sequence ends; then
    ``on_done()``. A stale sequence stops where it is, silently."""

    def __init__(
        self,
        write_async: Callable[[str, object, Callable[[], None], Callable[[Exception], None]], None],
        label: str,
        writes: tuple,
        on_done: Callable[[], None],
        is_stale: Callable[[], bool],
    ) -> None:
        self._write_async = write_async
        self._label = label
        self._pending = list(writes)
        self._on_done = on_done
        self._is_stale = is_stale
        self._current: Optional[tuple] = None
        self._failed: list = []

    def start(self) -> None:
        self._next()

    def _next(self) -> None:
        if self._is_stale():
            return
        if not self._pending:
            _log_unset(self._label, self._failed)
            self._on_done()
            return
        self._current = self._pending.pop(0)
        name, value = self._current
        try:
            self._write_async(name, value, self._next, self._on_write_error)
        except Exception as e:
            self._on_write_error(e)

    def _on_write_error(self, error: Exception) -> None:
        self._failed.append(f"{self._current[0]} ({error})")
        self._next()


def write_adapter_now(write: Callable[[str, object], None], label: str, writes: tuple) -> None:
    """The same sequence written synchronously, for shutdown, when the loop
    will not run again to deliver replies. Never raises."""
    failed = []
    for name, value in writes:
        try:
            write(name, value)
        except Exception as e:
            failed.append(f"{name} ({e})")
    _log_unset(label, failed)


class PurgeDevicesOp:
    """Remove the Device1 objects BlueZ holds that are bonded (or not, as
    *bonded* asks) and not among *keep_macs*, one after another, then report
    ``on_done(removed)``. A failure to list them is ``on_error(e)``; a
    failure to remove one is logged and the next is taken. A stale op stops
    where it is, silently. *keep_macs* is a callable, read when the listing
    arrives, so a device accepted while the op waited is kept."""

    def __init__(
        self,
        client: "bluez_mod.BluezClient",
        keep_macs: Callable[[], set],
        bonded: bool,
        on_done: Callable[[int], None],
        on_error: Callable[[Exception], None],
        is_stale: Callable[[], bool],
    ) -> None:
        self._client = client
        self._keep_macs = keep_macs
        self._bonded = bonded
        self._on_done = on_done
        self._on_error = on_error
        self._is_stale = is_stale
        self._pending: list = []
        self._current: Optional[str] = None
        self._removed = 0

    def start(self) -> None:
        if self._is_stale():
            return
        try:
            self._client.stale_device_paths_async(
                self._keep_macs, self._bonded, self._on_listed, self._on_list_error)
        except Exception as e:
            self._on_list_error(e)

    def _on_list_error(self, error: Exception) -> None:
        if self._is_stale():
            return
        self._on_error(error)

    def _on_listed(self, paths: list) -> None:
        self._pending = list(paths)
        self._next()

    def _next(self) -> None:
        if self._is_stale():
            return
        if not self._pending:
            self._on_done(self._removed)
            return
        self._current = self._pending.pop(0)
        try:
            self._client.remove_object_async(self._current, self._on_removed, self._on_remove_error)
        except Exception as e:
            self._on_remove_error(e)

    def _on_removed(self) -> None:
        self._removed += 1
        self._next()

    def _on_remove_error(self, error: Exception) -> None:
        logger.debug("remove devices: failed to remove %s: %s", self._current, error)
        self._next()


class AdoptDeviceOp:
    """Adopt the device the user tapped: [pair ->] trust -> [connect ->]
    remove the previously-paired device (if different) -> report, as
    ``on_result(mac, success, error)``.

    ``entry`` picks where the chain starts. ``"pair"`` is a device found by
    scanning: it is paired, trusted and connected from here. ``"trust"`` is
    a device that already paired in by itself: it holds a bond and connects
    in on its own, so it only needs trusting.

    The new device is brought up *before* the old one is touched: if any of
    its steps fails, the previously-trusted device must remain paired and
    trusted rather than being stranded with BlueZ no longer bonding it -- so
    the old-device removal is the last step, run only once the new device is
    fully up. A failure removing the old device is logged and swallowed
    rather than failing the op: the new device is already usable by then. A
    Connect() failure, by contrast, *does* fail a ``"pair"`` op.
    """

    def __init__(
        self,
        client: "bluez_mod.BluezClient",
        mac: str,
        entry: str,
        old_mac: Optional[str],
        on_result: Callable[[str, bool, Optional[str]], None],
        is_stale: Callable[[], bool],
    ) -> None:
        self._client = client
        self._mac = mac
        self._entry = entry
        self._old_mac = old_mac
        self._on_result = on_result
        self._is_stale = is_stale

    def start(self) -> None:
        if self._is_stale():
            return
        if self._entry == ENTRY_TRUST:
            self._trust()
        else:
            self._client.pair_async(self._mac, self._on_paired, self._on_step_error)

    def _on_paired(self) -> None:
        if self._is_stale():
            return
        self._trust()

    def _trust(self) -> None:
        self._client.set_trusted_async(self._mac, True, self._on_trusted, self._on_step_error)

    def _on_trusted(self) -> None:
        if self._is_stale():
            return
        if self._entry == ENTRY_TRUST:
            self._remove_old()
        else:
            self._client.connect_async(self._mac, self._on_connected, self._on_step_error)

    def _on_connected(self) -> None:
        if self._is_stale():
            return
        self._remove_old()

    def _on_step_error(self, error: Exception) -> None:
        if self._is_stale():
            return
        self._on_result(self._mac, False, str(error))

    def _remove_old(self) -> None:
        if self._old_mac and self._old_mac != self._mac:
            self._client.remove_device_async(
                self._old_mac, self._on_old_removed, self._on_old_remove_error
            )
        else:
            self._report_success()

    def _on_old_removed(self) -> None:
        self._report_success()

    def _on_old_remove_error(self, error: Exception) -> None:
        logger.warning(
            "Failed to remove replaced device %s after adopting %s: %s",
            self._old_mac, self._mac, error,
        )
        self._report_success()

    def _report_success(self) -> None:
        if self._is_stale():
            return
        self._on_result(self._mac, True, None)


class RemoveDevicesOp:
    """Disconnect then remove each of a set of devices, one after another,
    then call ``on_done()`` once. Used when a pairing window closes, for the
    provisional devices nobody tapped.

    Tolerant throughout: a device that has already gone, or was never
    connected, is the goal state, so a failed Disconnect() still goes on to
    RemoveDevice(), and a failed RemoveDevice() is logged and the next device
    is taken. ``on_done`` always fires, so the window can always finish
    closing.
    """

    def __init__(
        self,
        client: "bluez_mod.BluezClient",
        macs,
        on_done: Callable[[], None],
    ) -> None:
        self._client = client
        self._pending = list(macs)
        self._on_done = on_done
        self._current: Optional[str] = None

    def start(self) -> None:
        self._next()

    def _next(self) -> None:
        if not self._pending:
            self._on_done()
            return
        self._current = self._pending.pop(0)
        try:
            self._client.disconnect_async(self._current, self._remove, self._on_disconnect_error)
        except Exception as e:
            self._on_disconnect_error(e)

    def _on_disconnect_error(self, error: Exception) -> None:
        logger.debug("Disconnect of %s before removal failed: %s", self._current, error)
        self._remove()

    def _remove(self) -> None:
        try:
            self._client.remove_device_async(self._current, self._on_removed, self._on_remove_error)
        except Exception as e:
            self._on_remove_error(e)

    def _on_removed(self) -> None:
        logger.info("Removed unconfirmed device %s", self._current)
        self._next()

    def _on_remove_error(self, error: Exception) -> None:
        logger.warning("Failed to remove unconfirmed device %s: %s", self._current, error)
        self._next()


# ---------------------------------------------------------------------------
# Attaching an adapter.
# ---------------------------------------------------------------------------

# How an attach attempt ended, as AttachAdapterOp reports it.
ATTACH_OK = "ok"                    # the adapter is powered and the agent registered
ATTACH_UNAVAILABLE = "unavailable"  # no adapter to use
ATTACH_FAULT = "fault"              # bluetoothd or the adapter refused a step


class AttachAdapterOp:
    """Attach a BlueZ adapter: ask the bus daemon who owns BlueZ's name
    [-> ask it to start bluetoothd -> ask again] -> find the adapter ->
    power off each radio on the mini UART that is powered -> power it on ->
    register the pairing agent -> make it the default -> report, as
    ``on_result(outcome, error)``.

    Every step is one asynchronous call answered on the loop, so the loop
    never waits for the bus daemon or for bluetoothd. The outcome is
    ATTACH_OK; ATTACH_UNAVAILABLE when a step failed with
    ``BluezUnavailable`` (no adapter found, or none it may use, after
    powering such radios off); else ATTACH_FAULT, whatever
    refused (bluetoothd not starting, the adapter not powering on, the
    agent refused). bluetoothd is asked to start at most once per op. A
    refused power-off is noted by the client and the attempt carries on. A
    stale op stops where it is, silently, and its late answers do nothing.
    """

    def __init__(
        self,
        client: "bluez_mod.BluezClient",
        agent_path: str,
        agent_capability: str,
        on_result: Callable[[str, Optional[Exception]], None],
        is_stale: Callable[[], bool],
    ) -> None:
        self._client = client
        self._agent_path = agent_path
        self._agent_capability = agent_capability
        self._on_result = on_result
        self._is_stale = is_stale
        self._asked_to_start = False
        # The radios still to power off, and the step after them.
        self._off: list = []
        self._then: Optional[Callable[[], None]] = None

    def start(self) -> None:
        if self._is_stale():
            return
        self._ask_owner()

    def _ask_owner(self) -> None:
        try:
            self._client.bluez_owner_async(self._on_owner, self._on_step_error)
        except Exception as e:
            self._on_step_error(e)

    def _on_owner(self, owner: str) -> None:
        if self._is_stale():
            return
        if owner:
            self._find()
        elif not self._asked_to_start:
            self._asked_to_start = True
            self._start_bluez()
        else:
            self._on_step_error(RuntimeError("org.bluez has no owner after it was started"))

    def _start_bluez(self) -> None:
        try:
            self._client.start_bluez_async(self._on_bluez_started, self._on_step_error)
        except Exception as e:
            self._on_step_error(e)

    def _on_bluez_started(self) -> None:
        if self._is_stale():
            return
        self._ask_owner()

    def _find(self) -> None:
        try:
            self._client.find_adapter_async(self._on_found, self._on_find_error)
        except Exception as e:
            self._on_find_error(e)

    def _on_found(self) -> None:
        if self._is_stale():
            return
        self._power_off_unusable(self._power_on)

    def _on_find_error(self, error: Exception) -> None:
        """Only radios on the mini UART: power them off, then report."""
        if self._is_stale():
            return
        if isinstance(error, bluez_mod.BluezAdapterUnusable):
            self._power_off_unusable(lambda: self._on_step_error(error))
        else:
            self._on_step_error(error)

    def _power_off_unusable(self, then: Callable[[], None]) -> None:
        self._off = self._client.unusable_powered()
        self._then = then
        self._power_off_next()

    def _power_off_next(self) -> None:
        if self._is_stale():
            return
        if not self._off:
            self._then()
            return
        path = self._off.pop(0)
        try:
            self._client.power_off_async(
                path, self._power_off_next, lambda e: self._power_off_failed(path, e))
        except Exception as e:
            self._power_off_failed(path, e)

    def _power_off_failed(self, path: str, error: Exception) -> None:
        if self._is_stale():
            return
        self._client.power_off_refused(path, error)
        self._power_off_next()

    def _power_on(self) -> None:
        try:
            self._client.power_on_async(self._on_powered, self._on_step_error)
        except Exception as e:
            self._on_step_error(e)

    def _on_powered(self) -> None:
        if self._is_stale():
            return
        try:
            self._client.register_agent_async(
                self._agent_path, self._agent_capability,
                self._on_registered, self._on_step_error,
            )
        except Exception as e:
            self._on_step_error(e)

    def _on_registered(self) -> None:
        if self._is_stale():
            return
        try:
            self._client.request_default_agent_async(
                self._agent_path, self._on_default, self._on_step_error,
            )
        except Exception as e:
            self._on_step_error(e)

    def _on_default(self) -> None:
        if self._is_stale():
            return
        self._on_result(ATTACH_OK, None)

    def _on_step_error(self, error: Exception) -> None:
        if self._is_stale():
            return
        if isinstance(error, bluez_mod.BluezUnavailable):
            self._on_result(ATTACH_UNAVAILABLE, error)
        else:
            self._on_result(ATTACH_FAULT, error)
