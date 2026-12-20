"""autostream_selfheal -- what self-heals the coordinator: the OwnTone hang
watchdog (a supervised restart when the pipe to the player is stuck) and the
output retry (the default speaker and the selection re-applied after a player
restart), published as the health part.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import logging
from dataclasses import replace
from typing import Optional

import autostream_intents as intents
import autostream_runtime as runtime
import autostream_state
from autostream_intents import Intent
from autostream_player_service import (
    config_airplay_mode_to_backend,
    list_outputs,
    reconcile_fifo_with_backend,
    retry_pending_format_reconcile,
)
from autostream_state import Origin
from autostream_state.outputs import get_authority
from autostream_sysutils import process_running, run_admin_cmd


# ── Self-heal status cache ───────────────────────────────────────────────────
# Exposed via /api/status (webui/browser/home_api.py) for observability; never
# authoritative for coordinator decisions (the hang watchdog's state lives on
# its own instance, which is coordinator-thread-only).

_health_writer = autostream_state.store().claim("health", "autostream_selfheal")


def _set_owntone_selfheal_state(**fields) -> None:
    _health_writer.update(lambda cur: replace(cur, **fields)).notify()


# ── OwnTone-hang watchdog (mechanism 2) ─────────────────────────────────────
#
# When the monitor daemon is deadlocked, the coordinator never enables
# outputs, OwnTone's buffer fills and it stops draining, and the FIFO writer
# keeps writing into a full pipe indefinitely (no data edge -- the writer
# never closes the FIFO), so OwnTone never notices anything is wrong and
# needs a manual restart. The daemon reports a top-level "fifo":
# {"stalled_seconds": float} block in get_status(): seconds since the FIFO
# writer last moved a byte into the pipe while a source wanted to write, 0.0
# when healthy. A reader that takes bytes, even slowly, is not stalled; a
# reader taking only a trickle would never read as stalled, which is not how
# OwnTone hangs (it stops reading entirely), so no rate floor is applied. This
# watchdog requests an OwnTone restart via the supervisor (autostream_admin
# restart-owntone, the same path the Web UI's owntone-setup restart button
# uses -- see webui/browser/owntone.py's _restart_owntone_worker) when
# the pipe is stuck long enough that OwnTone itself is very unlikely to
# recover unaided.
#
# owntone_reachable is deliberately part of the gate: a stalled FIFO write
# with OwnTone *unreachable* means OwnTone is down, which existing machinery
# (fifo_result.ok gating in _maybe_retry_owntone, reconcile_fifo_with_backend)
# already retries; this watchdog exists specifically for OwnTone being up but
# wedged on a stuck pipe consumer, so firing it when OwnTone cannot even be
# reached would be at best redundant and at worst issue a restart command to
# a backend that a moment later comes back on its own.
#
# The "fifo" block being absent entirely (old daemon binary, or a daemon that
# doesn't yet know about the field) disarms the watchdog silently -- no
# warnings, no restart -- for backward compatibility with older monitor
# binaries.
class OwntoneHangWatchdog:
    """Decides when a stuck OwnTone pipe consumer warrants a forced restart.

    Coordinator-thread only, pure decision logic (no I/O, no subprocess
    calls) so it is unit-testable with synthetic status sequences. The poll
    loop supplies an owntone_reachable_fn so the (cheap but non-zero cost)
    reachability probe is only ever made when the stall threshold has
    already been exceeded, not on every poll.

    A second trigger, maybe_fire_unresponsive, covers a player whose API stops
    answering while its process lives; both share one rate limit.
    """

    STALL_THRESHOLD_SECONDS = 20.0
    API_UNRESPONSIVE_SECONDS = 20.0
    RESTART_RATE_LIMIT_SECONDS = 600.0  # once per 10 minutes, hard

    def __init__(self) -> None:
        self._last_restart_at = float("-inf")  # never restarted yet: rate limit vacuously satisfied
        self.restart_count = 0

    def reset(self) -> None:
        self._last_restart_at = float("-inf")  # never restarted yet: rate limit vacuously satisfied
        self.restart_count = 0

    def maybe_fire(
        self,
        *,
        session_active: bool,
        fifo_status,
        now: float,
        owntone_reachable_fn,
    ) -> bool:
        """Returns True iff a restart should be requested now (and records
        the rate-limit bookkeeping for that decision -- callers must not
        call this speculatively without acting on a True result)."""
        if not session_active:
            return False
        if not isinstance(fifo_status, dict):
            return False  # absent block: old daemon binary, disarmed silently
        try:
            stalled_seconds = float(fifo_status.get("stalled_seconds", 0.0) or 0.0)
        except (TypeError, ValueError):
            return False
        if stalled_seconds <= self.STALL_THRESHOLD_SECONDS:
            return False
        if (now - self._last_restart_at) < self.RESTART_RATE_LIMIT_SECONDS:
            return False
        if not owntone_reachable_fn():
            # OwnTone is down, not hung -- existing owntone-down machinery
            # already handles recovery; this watchdog stands down.
            return False

        self._last_restart_at = now
        self.restart_count += 1
        return True

    def maybe_fire_unresponsive(self, *, session_active: bool, unresponsive_for: float,
                                now: float, owntone_alive_fn) -> bool:
        """The second trigger: the player's API has answered the output
        authority's reads with timeouts or 503s for API_UNRESPONSIVE_SECONDS
        during a session, while the owntone process is alive. A dead or
        restarting process is the service manager's to bring back, not ours.
        Shares the rate limit and the count with the FIFO trigger. As with
        maybe_fire, a True result must be acted on."""
        if not session_active:
            return False
        if unresponsive_for < self.API_UNRESPONSIVE_SECONDS:
            return False
        if (now - self._last_restart_at) < self.RESTART_RATE_LIMIT_SECONDS:
            return False
        if not owntone_alive_fn():
            return False
        self._last_restart_at = now
        self.restart_count += 1
        return True


def carry_forward_hang_watchdog(previous: "OwntoneHangWatchdog") -> "OwntoneHangWatchdog":
    """Build the hang watchdog for a new outer-loop pass, preserving the
    prior instance's restart-rate-limit state.

    A config reload re-enters the same startup code path as first process
    launch, which would otherwise hand back a brand-new watchdog with its
    10-minute restart rate limit vacuously satisfied -- permitting an
    immediate second forced OwnTone restart right after a reload, even if
    one had just fired moments before. That limit is a hard ceiling meant to
    survive a reload exactly as it already survives a monitor-daemon
    reconnect (which deliberately leaves this watchdog untouched); only the
    restart bookkeeping carries forward here, nothing else.
    """
    watchdog = OwntoneHangWatchdog()
    watchdog._last_restart_at = previous._last_restart_at
    watchdog.restart_count = previous.restart_count
    return watchdog


def _fire_owntone_hang_restart(base_url: str, stalled_seconds: float) -> None:
    """Background (non-blocking) autostream_admin restart-owntone request.

    Runs run_admin_cmd() via the process-wide task pool under the
    single-flight key "owntone-restart" -- the same "sudo -n
    autostream_admin restart-owntone" invocation the Web UI's owntone-setup
    restart button uses (webui/browser/owntone.py's
    _restart_owntone_worker) -- so the coordinator poll loop (0.5 s cadence)
    is never blocked on the up-to-20 s subprocess call. The output authority
    notices the restart on a later read and selects the speakers again; this
    function does not attempt to re-enable anything itself.

    This is a low-risk fit for the task pool:
    OwntoneHangWatchdog.maybe_fire() already rate-limits calls
    into this function to at most once per RESTART_RATE_LIMIT_SECONDS
    (600s), and this is the function's only call site, so the pool's
    single-flight guard is a defensive no-op in practice, never expected to
    actually reject a submission -- no code path today needs two concurrent
    restart-owntone calls in flight.
    """
    logging.warning(
        "OwnTone-hang watchdog: FIFO stalled for %.1fs with OwnTone reachable; "
        "requesting a supervised restart.",
        stalled_seconds,
    )
    _request_owntone_restart("OwnTone-hang watchdog")


def _fire_owntone_unresponsive_restart(unresponsive_for: float) -> None:
    """The API trigger's restart: the same supervised request as the FIFO one."""
    logging.warning(
        "OwnTone API watchdog: the player has not answered for %.0f s while its process is alive; "
        "requesting a supervised restart.",
        unresponsive_for,
    )
    _request_owntone_restart("OwnTone API watchdog")


def _request_owntone_restart(label: str) -> None:
    """Ask autostream_admin for restart-owntone on the task pool, under the
    single-flight key, and say who asked in the log lines."""

    def _worker() -> None:
        try:
            p = run_admin_cmd(["restart-owntone"], timeout=20.0)
            if p.returncode != 0:
                logging.error(
                    "%s: restart-owntone failed (rc=%s): %s",
                    label, p.returncode, (p.stderr or "").strip(),
                )
            else:
                logging.warning("%s: restart-owntone requested.", label)
        except Exception:
            logging.exception("%s: restart-owntone raised", label)

    if not runtime._task_pool.submit("owntone-restart", _worker):
        logging.debug(
            "%s: restart-owntone already in flight; skipping duplicate request.",
            label,
        )


def maybe_run_owntone_hang_watchdog(
    watchdog: "OwntoneHangWatchdog",
    status: dict,
    session_active: bool,
    owntone_base_url: str,
    now: float,
    unresponsive_for: float = 0.0,
) -> None:
    """Poll-loop wiring for OwntoneHangWatchdog: check, and act if it fires.

    unresponsive_for is how long the output authority's reads have been
    answered with timeouts or 503s only (0.0 when they are answered)."""
    fifo_status = status.get("fifo") if isinstance(status, dict) else None

    def _reachable() -> bool:
        if not owntone_base_url:
            return False
        if not autostream_state.store().snapshot().outputs.connected:
            return False
        if list_outputs(owntone_base_url, timeout=2).ok:
            return True
        # The player is not answering: the authority reads it now, so a spell
        # is measured from here rather than from its next safety read
        get_authority().request_read()
        return False

    should_fire = watchdog.maybe_fire(
        session_active=session_active,
        fifo_status=fifo_status,
        now=now,
        owntone_reachable_fn=_reachable,
    )
    should_fire_api = False
    if not should_fire:
        should_fire_api = watchdog.maybe_fire_unresponsive(
            session_active=session_active,
            unresponsive_for=unresponsive_for,
            now=now,
            owntone_alive_fn=lambda: process_running("owntone"),
        )
    _set_owntone_selfheal_state(
        watchdog_armed=isinstance(fifo_status, dict),
        watchdog_restart_count=watchdog.restart_count,
        watchdog_last_restart_at=watchdog._last_restart_at,
    )
    if should_fire_api:
        _fire_owntone_unresponsive_restart(unresponsive_for)
        return
    if not should_fire:
        return
    stalled_seconds = 0.0
    if isinstance(fifo_status, dict):
        try:
            stalled_seconds = float(fifo_status.get("stalled_seconds", 0.0) or 0.0)
        except (TypeError, ValueError):
            stalled_seconds = 0.0
    _fire_owntone_hang_restart(owntone_base_url, stalled_seconds)


# --------------------------------------------------------------------------- #
# Self-heal grouping                                                          #
# --------------------------------------------------------------------------- #
#
# OwntoneHangWatchdog / maybe_run_owntone_hang_watchdog / _fire_owntone_
# hang_restart (all defined immediately above) are free functions/classes,
# not AudioMonitor methods. SelfHeal gathers the self-heal mechanisms that
# the coordinator drives under one namespace so a reader has one place to look
# for "what self-heals this process": the hang watchdog and the output retry
# (the output authority itself re-selects speakers after a player restart).
# AudioMonitor._maybe_retry_owntone's substantive logic lives here as
# SelfHeal.maybe_retry_owntone() (self -> monitor); AudioMonitor keeps a
# thin one-line delegate under its original name so every existing call site
# (m._maybe_retry_owntone(...), patch.object(mon, "_maybe_retry_owntone"))
# keeps working exactly as before.
class SelfHeal:
    """Namespace grouping the coordinator's self-heal mechanisms: the hang
    watchdog and the OwnTone output retry. See module comment above."""

    HangWatchdog = OwntoneHangWatchdog

    maybe_run_hang_watchdog = staticmethod(maybe_run_owntone_hang_watchdog)

    @staticmethod
    def maybe_retry_owntone(
        monitor: "AudioMonitor",
        now: float,
        replay_origin: bool = False,
        monitor_status: Optional[dict] = None,
    ) -> None:
        """Periodically retry refreshing currently selected OwnTone outputs
        for one AudioMonitor. Same body as AudioMonitor._maybe_retry_owntone(),
        with `self` renamed to `monitor`, no logic change.

        *replay_origin* is True when this monitor's input is the current
        replay's origin_input: this input isn't "capturing" while
        replay plays its buffer, but it is still the session's audible
        source, so the retry must not bail out as if idle. Defaults to False
        so existing capture-driven call sites are unaffected.

        *monitor_status* is the poll loop's most recent client.get_status()
        result, if the caller has one in hand -- passed through to
        retry_pending_format_reconcile() below. Callers
        without a fresh status handy (e.g. the replay-session-start path)
        may omit it: a pending format retry just waits for the next call
        that does have one, which for the main poll-loop call site is at
        most one poll interval away.
        """
        if not monitor.is_capturing and not replay_origin:
            return
        if not monitor.owntone_base_url:
            return
        if monitor._owntone_enabled_ok:
            return
        if (now - monitor._owntone_last_attempt) < monitor.OWNTONE_RETRY_SECONDS:
            return
        monitor._owntone_last_attempt = now

        fifo_result = reconcile_fifo_with_backend(
            monitor.owntone_base_url,
            monitor.fifo_path,
            timeout=3.0,
            update_timeout_s=5.0,
            update_interval_s=2.0,
        )
        if not fifo_result.ok:
            monitor._owntone_recovery_log.fail(now)
            monitor._throttled_owntone_log(
                now,
                logging.WARNING,
                "Skipping OwnTone recovery while FIFO/backend reconciliation failed: %s",
                fifo_result.message or "reconcile failed",
            )
            return

        snap = autostream_state.store().snapshot().outputs
        if not snap.connected:
            monitor._owntone_recovery_log.fail(now)
            monitor._throttled_owntone_log(
                now,
                logging.WARNING,
                "Skipping OwnTone selected-output refresh: outputs API unavailable.",
            )
            return

        # The authority just confirmed owntone-mini is reachable -- exactly
        # the moment to retry a still-pending pipe-format reconcile, in case a
        # startup/reconnect-time partial save is still waiting for the
        # backend to come back. Cheap no-op (zero HTTP traffic) whenever
        # nothing is pending, so this costs nothing in the steady state.
        retry_pending_format_reconcile(monitor.owntone_base_url, monitor_status)

        for m in snap.default_members:
            if not m.placeholder:
                monitor.note_default_output_found(now, m)

        waiting = {u.id for u in snap.units if u.availability == "password"}
        for m in snap.default_members:
            if m.unit_id in waiting:
                monitor._default_pin_asked.add(m.key)
        if waiting:
            monitor._throttled_owntone_log(
                now,
                logging.INFO,
                "An output is waiting for a PIN; not auto-enabling the default output.",
            )
            return

        # The members still to be added this session. With nothing selected
        # and no silence chosen (a start the user's own select did not
        # survive), every member is tried.
        candidates = [m for m in snap.default_members if m.pending]
        if not snap.selected_units() and not snap.silence_chosen:
            candidates = list(snap.default_members)
        left = False
        for m in candidates:
            unit = snap.unit(m.unit_id)
            if m.placeholder or unit is None or unit.offline:
                monitor.note_default_missing(now, m)
                left = True
                continue
            if (unit.selected and unit.volume == m.volume and unit.reported is not None
                    and unit.reported.volume_percent == m.volume):
                continue
            if m.key in monitor._default_pin_asked:
                # It showed its PIN this session; the PIN given in the
                # prompt starts it. Another start would show a new PIN.
                monitor._throttled_owntone_log(
                    now, logging.INFO,
                    "Default output '%s' asked for a PIN this session; not starting it again.", m.name,
                )
                continue
            args = {"key": m.key, "volume": m.volume}
            offset_ms = monitor.owntone_output_offsets_ms.get(unit.id)
            if offset_ms is not None:
                args["offset_ms"] = int(offset_ms)
            mode = config_airplay_mode_to_backend(
                monitor.owntone_output_airplay_modes.get(unit.id))
            if mode:
                args["mode"] = mode
            reply = intents.submit(Intent("outputs.select_default", args, Origin.SESSION, "coordinator"))
            if not reply.ok:
                monitor._log_default_output_refusal(now, m, reply)
                if reply.error in ("pin_required", "pin_pending"):
                    monitor._default_pin_asked.add(m.key)
                else:
                    left = True
        if left:
            # A member that is missing or refused keeps the retry running
            # until it starts, the user changes the speakers, or the session
            # ends.
            monitor._throttled_owntone_log(
                now,
                logging.INFO,
                "No outputs selected during capture; default fallback not available yet.",
            )
            return
        monitor._owntone_recovery_log.ok(now)
        monitor._owntone_enabled_ok = True

    @staticmethod
    def note_outputs(monitor: Optional["AudioMonitor"], session_active: bool, now: float) -> None:
        """Called every coordinator cycle. When a session is active and the
        output authority has seen the player restart, re-arm the output retry
        (which re-runs the FIFO and format reconcile) and count it (the
        figures the status reply shows). The authority itself restores the
        selection."""
        if not session_active or monitor is None:
            return
        outputs = autostream_state.store().snapshot().outputs
        current = outputs.backend_restarts
        seen = monitor._outputs_restarts_seen
        monitor._outputs_restarts_seen = current
        was_ok = monitor._owntone_enabled_ok
        if was_ok and any(m.pending for m in outputs.default_members):
            # A tap on a default speaker's card after the fill was done.
            monitor._owntone_enabled_ok = False
            monitor._owntone_last_attempt = 0.0
        if seen is None or seen == current or not was_ok:
            return
        monitor._owntone_enabled_ok = False
        monitor._owntone_last_attempt = 0.0
        cur = autostream_state.store().snapshot().health
        _set_owntone_selfheal_state(
            reconcile_fired_count=cur.reconcile_fired_count + 1,
            reconcile_last_fired_at=now,
        )
        logging.warning("OwnTone restarted mid-session; its outputs are restored by the output reconcile.")
