"""dial_display_loop.py — DialDisplay's repaint loop and its timers.

A mixin, not a collaborator: these methods share the manager's lock and
state by design, so they stay methods of the one DialDisplay object
(dial_display.py), grouped here to keep each file to one concern. They
read and write these manager fields, all set up in DialDisplay.__init__:

    _backend_open, _controls, _core, _display_sleeping, _lock,
    _overlay_signal, _press_hold, _repaint_stop_event, _repeat_line,
    _repeat_screen, _screen, _timers

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import math
import time

from dial_display_controls import DEADLINE_PAD_S
from dial_values import clamp
from dial_display_support import WIFI_FLASH_HALF_PERIOD_S, ALERT_PULSE_STEP_S, BUSY_DOT_STEP_S


class _RepaintLoopMixin:
    # ---------------------------------------------------------------------------
    # 4. Repaint thread: loop and timers
    #
    # Thread: repaint.
    # Owns: _timers, _repaint_stop_event
    #
    # A dedicated thread, separate from the core's, so a touch-driven overlay update never waits
    # behind the fold cadence and never has to be dispatched from the touch thread itself. The timer
    # rows (deadline and fire methods) are lock-free: plain reads, and the one-shot clears noted on
    # each. The exception is _reveal_fire, which takes the lock for its compare-and-clear.
    # ---------------------------------------------------------------------------

    def _repaint_run(self) -> None:
        while not self._repaint_stop_event.is_set():
            # Wait no longer than the next moment something on screen must
            # change on its own (the replaying counter's next second, a
            # controls-hide window ending, the next frame of the artwork-tap
            # reveal), see _next_repaint_deadline().
            # Never longer than a second either way, so stop() and the
            # once-a-second housekeeping below are still noticed promptly
            # when nothing is scheduled.
            deadline = self._next_repaint_deadline()
            now = time.monotonic()
            timeout = 1.0 if deadline is None else clamp(deadline - now, 0.0, 1.0)
            signaled = self._overlay_signal.wait(timeout=timeout)
            if self._repaint_stop_event.is_set():
                break
            if not signaled:
                # Plain timeout — nothing to do beyond the timers' own
                # work, then go back to waiting. This periodic wake exists
                # only so stop() is noticed promptly even if no overlay
                # signal ever arrives.
                self._run_timers()
                continue
            self._repaint_once()

    def _repaint_once(self) -> None:
        """One wake of the repaint loop that something signalled."""
        # Coalesce: clear the event BEFORE doing any work. Any
        # set_overlay() call that lands after this clear() (including
        # one that lands while we are still repainting below, under
        # self._lock) leaves the event set again, so the next
        # iteration's wait() returns immediately — several rapid
        # signals that land before we get here collapse into this one
        # wake, and _display_locked() below always reads whatever the
        # NEWEST snapshot is at the moment it actually composes, not
        # whichever one triggered this particular wake.
        requested = self._overlay_signal.consume()
        # Fold in what the core has published. A wake that only the core
        # caused paints nothing unless that snapshot says something on
        # screen changed (the fold then paints, or asks for a repaint).
        self._apply_pending_snapshot()
        if not requested:
            return
        with self._lock:
            woke = self._repaint_current_locked()
        if woke:
            self._core.request_fold()

    def _run_timers(self) -> None:
        """The timeout branch: every timer's work, in row order, then one repaint request if any of
        them asked for one."""
        wake = False
        for timer in self._timers:
            if timer.fire():
                wake = True
        if wake:
            self._overlay_signal.set()

    def fire_timer_for_tests(self, name: str) -> None:
        """Test hook: run one timer's work, as the timeout branch does."""
        timer = {t.name: t for t in self._timers}[name]
        if timer.fire():
            self._overlay_signal.set()

    def _next_repaint_deadline(self) -> "float | None":
        """The earliest monotonic time something on screen must change on its own: the earliest
        deadline of the timers, in row order. None when nothing is scheduled, and the caller falls
        back to its own housekeeping cadence. Lock-free plain reads, the discipline
        _check_secondary_timeout() uses."""
        deadlines = []
        for timer in self._timers:
            due = timer.deadline()
            if due is not None:
                deadlines.append(due)
        return min(deadlines) if deadlines else None

    def _repeat_line_deadline(self) -> "float | None":
        """When the replaying counter next needs a paint: the repeat screen's line, while it is the
        screen showing. Lock-free plain reads of the core's published snapshot."""
        if self._screen == "repeat" and self._repeat_screen is not None:
            now = time.monotonic()
            return self._repeat_line.counter_due(self._repeat_record(self._repeat_screen.appliance_id), now)
        return None

    def _repeat_line_fire(self) -> bool:
        """Whether the repeat screen is due a recompose because the replaying counter's current
        second is not the one last painted. Due-ness is decided against the painted second, never
        against where in the second this wake landed, so a late wake or a status re-sync still
        paints the second owed, and a housekeeping wake with the painted second current forces no
        repaint. No HTTP call: the interpolation is local
        (dial_repeat_store.interpolated_position()) and the next fold corrects drift. False while
        the repeat screen is not showing."""
        if self._screen != "repeat":
            return False
        screen = self._repeat_screen
        if screen is None:
            return False
        now = time.monotonic()
        due = self._repeat_line.counter_due(self._repeat_record(screen.appliance_id), now)
        return due is not None and due <= now

    def _controls_hidden_deadline(self) -> "float | None":
        """When an artwork-tap hide window ends and the bands must come back."""
        return self._controls.hidden_deadline(time.monotonic())

    def _controls_hidden_fire(self) -> bool:
        """True exactly when an artwork-tap hide window (hide_controls()) has just ended, so the
        bands return without waiting for a touch or fold. One-shot: expire_hidden() resets the
        deadline to 0.0 (its "not hidden" value), so it does not re-signal every housekeeping tick.
        The repaint this wakes finds the controls back and starts the slide-in."""
        controls = self._controls
        return bool(controls.hidden_until and controls.expire_hidden(time.monotonic()))

    def _controls_shown_deadline(self) -> "float | None":
        """When a compact screen's own controls window ends and the bands
        must step aside."""
        return self._controls.shown_deadline(time.monotonic(), self._compact_tier())

    def _controls_shown_fire(self) -> bool:
        """True exactly when a compact screen's controls window (ControlsReveal.show_compact()) has
        just lapsed, so the bands step aside without waiting for a touch or fold. One-shot:
        expire_shown() resets the deadline to 0.0, the value _compact_controls_hidden() reads as
        hidden. False off the compact tier."""
        controls = self._controls
        return bool(controls.shown_until and controls.expire_shown(time.monotonic(), self._compact_tier()))

    def _wifi_flash_deadline(self) -> "float | None":
        """The idle screen's next flash boundary while it is flashing, so the
        repaint loop wakes onto it."""
        if not self._wifi_flashing():
            return None
        now = time.monotonic()
        half = WIFI_FLASH_HALF_PERIOD_S
        return (math.floor(now / half) + 1) * half + DEADLINE_PAD_S

    def _alert_pulsing(self) -> bool:
        """True while the main screen shows the mute cell's alert (muted, or everything paused):
        the only time the pulse is drawn and the loop has to wake for it. Lock-free plain reads (a
        stale read costs one extra repaint, which sends nothing when the frame is unchanged)."""
        return self._screen == "main" and any(self._alert()) and self._held_overlay(time.monotonic())

    def _idle_bell_pulsing(self) -> bool:
        """True while the idle screen shows the bell (in place of the settings cog), whose glyph
        pulses slowly at the alert's pace. Gated like the Wi-Fi flash: only on screen, with the
        backend open and the panel awake. Lock-free plain reads."""
        return (
            self._screen == "main" and self._core.snapshot().now_playing is None
            and self._backend_open and not self._display_sleeping
            and self._bell_badge() is not None
        )

    def _pulse_drawn(self) -> bool:
        """True while either slow pulse is on screen (the mute/pause alert, or the idle bell)."""
        return self._alert_pulsing() or self._idle_bell_pulsing()

    def _alert_pulse_deadline(self) -> "float | None":
        """The pulse's next step while it is drawn, so the repaint loop wakes onto it."""
        if not self._pulse_drawn():
            return None
        step = ALERT_PULSE_STEP_S
        return (math.floor(time.monotonic() / step) + 1) * step + DEADLINE_PAD_S

    def _busy_dots_showing(self) -> bool:
        """True while a screen with cycling dots is on (a busy card, or the restarting screen): the
        only time the loop has to wake for them. Plain reads (a stale read costs one extra repaint,
        which sends nothing when the frame is unchanged)."""
        if not self._backend_open or self._display_sleeping:
            return False
        if self._screen == "restarting":
            return True
        if self._screen != "settings_card" and self._warning_screen is None:
            return False
        card = self._screen_card()
        return card is not None and card.busy

    def _busy_dots_deadline(self) -> "float | None":
        """The dots' next step while they are on screen, so the repaint loop wakes onto it."""
        if not self._busy_dots_showing():
            return None
        return (math.floor(time.monotonic() / BUSY_DOT_STEP_S) + 1) * BUSY_DOT_STEP_S + DEADLINE_PAD_S

    def _list_scroll_deadline(self) -> "float | None":
        """When the next frame of a list's scroll slide, or its settled frame, is due."""
        return self._list_scroll.deadline(time.monotonic())

    def _list_scroll_fire(self) -> bool:
        """True while a list's scroll slide is running, and once more the moment it has ended, so
        the settled frame (with its separators) paints at once. One-shot at the end, by a
        compare-and-clear under self._lock, as _reveal_fire does."""
        scroll = self._list_scroll
        started = scroll.started_at
        if not started:
            return False
        if scroll.over(started, time.monotonic()):
            with self._lock:
                scroll.clear_if(started)
        return True

    def _reveal_deadline(self) -> "float | None":
        """When the next frame of a reveal slide, or its settled frame, is due."""
        return self._controls.reveal_deadline(time.monotonic())

    def _reveal_fire(self) -> bool:
        """True while a reveal slide is running, and once more the moment it has ended, so the
        settled frame paints at once. The loop's wait has already been sized onto the next frame.
        One-shot at the end: the slide's start is cleared by a compare-and-clear under self._lock
        (the loop does not hold it at this point), which leaves a slide the painters stamped since
        the start was read."""
        controls = self._controls
        started = controls.started_at
        if not started:
            return False
        if controls.slide_over(started, time.monotonic()):
            with self._lock:
                controls.clear_slide_if(started)
        return True

    def _press_hold_deadline(self) -> "float | None":
        """When a released press has been shown long enough for its tap's effect to land, so the
        loop wakes onto it (PressHold.deadline()). Lock-free plain reads."""
        due = self._press_hold.deadline()
        return None if due is None else due + DEADLINE_PAD_S

    def _press_hold_fire(self) -> bool:
        """Whether a released press is due to be taken down: the repaint this asks for folds the
        tap's held requests (_settle_press_locked()). False while the finger is still down or the
        press has not been shown yet."""
        due = self._press_hold.deadline()
        return due is not None and time.monotonic() >= due

    def _replay_timer_deadline(self, now: float) -> "float | None":
        """When the main page's replay timer line next needs a paint (_replay_timer_locked()), or
        None when no timer is on screen. Plain reads and lock-free plain writes, the same discipline
        as RepeatLine.arm(); reads the core's published snapshot."""
        if self._repeat_line.timer_id is None or self._screen != "main" or self._display_sleeping:
            return None
        return self._repeat_line.timer_deadline(now, self._repeat_record)

    def _replay_timer_next(self) -> "float | None":
        """The replay timer line's deadline at the current time."""
        return self._replay_timer_deadline(time.monotonic())

    def _replay_timer_fire(self) -> bool:
        """Whether the main page's replay timer line is due a repaint (see
        _replay_timer_deadline())."""
        now = time.monotonic()
        deadline = self._replay_timer_deadline(now)
        if deadline is not None and deadline <= now:
            self._repeat_line.timer_fired(now)
            return True
        return False
