"""dial_display_fold.py — DialDisplay's snapshot fold and its effects.

A mixin, not a collaborator: these methods share the manager's lock and
state by design, so they stay methods of the one DialDisplay object
(dial_display.py), grouped here to keep each file to one concern. They
read and write these manager fields, all set up in DialDisplay.__init__:

    _applied, _apply_lock, _backend, _backend_open, _compositor, _core,
    _current_rendered_image, _display_sleeping, _eq, _idle_started_at,
    _last_error, _last_error_at,
    _lock, _log_limiter, _output_detail, _outputs, _overlay_signal,
    _policy_of, _repeat_line, _repeat_screen, _screen, _screen_request,
    _showing, _source_artwork_key, _tick_shown_level

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import logging
import time


from dial_display_image import decode_artwork
from dial_display_state import (
    InfoValueAsk,
    ListScreenState,
    ScreenRequest,
    held_outputs,
    offerable,
    start_failure_hint,
)
from dial_core_state import PIN_ERRORS, paused_ids
from dial_core_effects import (
    OutputsEffect, RepeatEffect, StartFailureEffect, UpdateRefusedEffect, WifiSetupOutcomeEffect,
)
from dial_volume import (
    shown_muted,
    shown_volume,
)
from dial_display_support import (
    DISPLAY_IDLE_SLEEP_SECONDS,
    _LATE_PIN_OVER,
    _START_FAILURE_OVER,
    _repeat_layout_key,
    _ROW_SOURCES,
    IDLE_KEEP_WITH_FOCUS,
)


class _SnapshotFoldMixin:
    # ---------------------------------------------------------------------------
    # 8. Snapshot fold and effects
    #
    # Thread: repaint (or a test driver); never holds self._lock on entry.
    # Owns: _applied, _apply_lock, _tick_shown_level, _source_artwork_key, _current_rendered_image
    #
    # The core runs its fold on its own thread and publishes immutable snapshots; this view
    # folds each into the screen on the repaint thread. The effects the core queued (what a warning
    # source, a worker result or a volume reading means for a screen) are drained here and become
    # screen requests.
    # ---------------------------------------------------------------------------

    def _core_changed(self) -> None:
        """The core's subscriber callback. Only wakes the repaint thread to read the newest
        snapshot; never paints, never blocks."""
        self._overlay_signal.poke()

    def _apply_pending_snapshot(self) -> None:
        """Fold what the core has published since the last call into the
        screen: the warning effects its housekeeping queued, then the newest
        snapshot against the one last folded. Runs on the repaint thread
        (or whoever drives the poll by hand), never with self._lock held.
        A snapshot nothing on screen depends on costs a comparison and
        paints nothing."""
        with self._apply_lock:
            self._drain_effects()
            new = self._core.snapshot()
            prev = self._applied
            if new is prev:
                return
            self._applied = new
            if self._bell(new) != self._bell(prev):
                self._overlay_signal.set()
            self._follow_screen_data(prev, new)
            self._apply_snapshot(prev, new)

    def _drain_effects(self) -> None:
        """Turn what the core queued for this view (what its warning
        sources, worker results and volume readouts mean for a screen) into
        screen requests, oldest first. Each effect goes to exactly one
        caller. Takes none of this class's locks."""
        for effect in self._core.take_effects():
            if isinstance(effect, RepeatEffect):
                self._apply_repeat_outcome(effect.appliance_id, effect.outcome)
            elif isinstance(effect, OutputsEffect):
                self._apply_outputs_outcome(effect)
            elif isinstance(effect, WifiSetupOutcomeEffect):
                self._apply_wifi_setup_outcome(effect.outcome)
            elif isinstance(effect, UpdateRefusedEffect):
                self._apply_update_refused(effect.reason)
            elif isinstance(effect, StartFailureEffect):
                self._apply_start_failure(effect)
            else:
                self._apply_source_effects(effect)

    def _apply_source_effects(self, effects) -> None:
        """Turn what a source did to the warnings into screen requests, in
        the order it did it: a status reported present is requested if it
        is due (waking the panel when it just began and interrupts), one
        cleared closes its page. The update run's reboot phase shows the
        restarting screen. Lock-free."""
        for change in effects.changes:
            if change.active:
                self._request_due_status(wake=change.began)
            else:
                self._close_status_request(change.warning_id)
        if effects.restarting:
            self._screen_request = ScreenRequest("restarting")
        if effects.signal:
            self._overlay_signal.set()

    def _apply_repeat_outcome(self, appliance_id: str, outcome) -> None:
        """React to what a repeat transport result meant: a fold at once for
        an accepted replay the dial follows (and for any rejection), the
        compact tier's close of the repeat screen on the ack of its own
        Stop, and the replay timer. Lock-free."""
        if outcome.ok:
            if outcome.replay_accepted:
                # A replay the dial is following has just been accepted:
                # show it as playing until its session is folded, and fold
                # now rather than at the next interval.
                self._core.request_fold()
            if outcome.stop_acked:
                # This ok ack is for the Stop this appliance's repeat_stop_
                # tap() just sent — on the compact tier, close the repeat
                # screen back to the playing 2x2 immediately, rather than
                # waiting for it to time out or for the next poll to find
                # the appliance not playing. Off compact the repeat screen
                # simply stays. A rejected/transient Stop leaves
                # it too: only an ok ack pops it.
                if (
                    self._compact_tier() and self._screen == "repeat"
                    and self._repeat_screen is not None
                    and self._repeat_screen.appliance_id == appliance_id
                ):
                    self._screen_request = ScreenRequest("main")
            self._overlay_signal.set()
            return

        self._core.request_fold()

        if self._repeat_line.timer_id == appliance_id:
            # The replay did not start: nothing for the timer line to show.
            self._repeat_line.arm(None, time.monotonic())
            self._overlay_signal.set()

    def _apply_outputs_outcome(self, effect: OutputsEffect) -> None:
        """React to what an output request's outcome means for the screen:
        a speaker that wants a PIN gets the keypad (the pairing hint on the
        tiers without one, see _ask_for_pin), when its own page is the one up
        (or, for a request that came after the switch's reply, the speaker
        list or any speaker's page of that appliance). Every other outcome
        needs nothing here, since the fetch after the set already reconciles,
        and an open keypad reads each outcome itself. Lock-free."""
        if effect.outcome != "rejected" or effect.error not in PIN_ERRORS:
            return
        state, detail = self._outputs, self._output_detail
        if effect.late:
            if (
                self._screen in ("outputs", "output") and state is not None
                and state.appliance_id == effect.appliance_id
            ):
                self._ask_for_pin(state, _LATE_PIN_OVER)
            return
        if (
            self._screen == "output" and state is not None and detail is not None
            and state.appliance_id == effect.appliance_id and detail.output_id == effect.output_id
        ):
            self._ask_for_pin(state)

    def _apply_start_failure(self, effect: StartFailureEffect) -> None:
        """Show the notice on the value page when the screen is awake, follows
        the failure's appliance and shows the main screen or an output page.
        Lock-free, as _apply_outputs_outcome."""
        if self.is_sleeping() or effect.appliance_id != self._core.snapshot().focused_id():
            return
        self._screen_request = ScreenRequest(
            "info_value", InfoValueAsk(hint=start_failure_hint(effect.name, effect.reason), over=_START_FAILURE_OVER))
        self._overlay_signal.set()

    def _close_status_request(self, warning_id: str) -> None:
        """Close the page of a status that has ended, or drop a pending
        request for it. Lock-free."""
        desc = self._core.warnings.descriptor(warning_id)
        if desc is None or not desc.screen:
            return
        if self._screen == desc.screen:
            self._screen_request = ScreenRequest(self._policy_of(desc.screen).back_to)
        elif self._requested_screen() == desc.screen:
            self._screen_request = None

    def _follow_screen_data(self, prev, new) -> None:
        """What a change in the core's outputs, EQ, repeat state or update check means for the
        pages showing them: a repaint when one is up, the outputs list clamped to the rows it still has,
        and the per-output page sent back to the list when its output has gone. The repeat page
        repaints when its appliance's record changes what it draws, such as Armed after a tap,
        which the appliance confirms in a later push. Runs on the repaint thread (or whoever drives
        the fold), never with self._lock held."""
        if new.outputs != prev.outputs:
            with self._lock:
                state = self._outputs
                held = held_outputs(new, state)
                if held is not None and held.loaded:
                    rows = offerable(held.rows)
                    first = self._clamp_first(state.first, len(rows))
                    if first != state.first:
                        self._outputs = dataclasses.replace(state, first=first)
                    detail = self._output_detail
                    if (
                        detail is not None and self._screen == "output"
                        and not any(r.id == detail.output_id for r in rows)
                    ):
                        self._screen_request = ScreenRequest("outputs")
            if state is not None:
                self._overlay_signal.set()
            if self._screen == "main" and bool(paused_ids(new.outputs)) != bool(paused_ids(prev.outputs)):
                # Everything playing paused, or one of them playing again:
                # the mute cell's pause sign and its pulse come or go, and
                # with them the controls they hold up
                self._overlay_signal.set()
        if (new.outputs_request != prev.outputs_request and self._outputs is not None
                and self._screen in ("outputs", "output", "pin")):
            # The value a tap shows goes once the appliance's state has caught
            # up, which can come after the outputs themselves last changed;
            # the keypad shows each outcome of the request it answers
            self._overlay_signal.set()
        if new.eq != prev.eq and self._eq is not None:
            self._overlay_signal.set()
        if new.update_check != prev.update_check and self._screen == "settings_card":
            # The software update card shows each step of the check.
            self._overlay_signal.set()
        screen = self._repeat_screen
        if self._screen == "repeat" and screen is not None:
            if _repeat_layout_key(prev, screen.appliance_id) != _repeat_layout_key(new, screen.appliance_id):
                self._overlay_signal.set()

    def _apply_snapshot(self, prev, new) -> None:
        """What a snapshot means for the screen. Anything that makes the
        panel's frame is decided here or by the repaint it asks for; the core
        never touches the panel.

        A snapshot that records a pushed auth change confirming an appliance
        wakes a sleeping panel. A snapshot with a visible playing appliance
        (not refused, with an identity; unknown auth counts) resets the idle
        clock and wakes a sleeping panel, so playback alone wakes it. A
        snapshot that ends a poll tick (a new tick count) also carries the
        tick's effects: the screens a cleared focus closes, the transition
        frame between appliances, the artwork or logo, the selector and
        picker rows, and with nothing playing the idle clock and sleep. Other
        snapshots (a focus change, a reading, a warning) change what is read,
        not what is drawn, until a repaint asks. A panel that is asleep stays
        dark: nothing here paints for it."""
        if not new.polling:
            return
        if new.auth_promotions != prev.auth_promotions:
            # A pushed auth change confirmed an appliance (playing or not)
            # while this panel may be asleep: wake it, as a touch does.
            with self._lock:
                if self._display_sleeping:
                    self._idle_started_at = None
                    self._wake_locked()
        tick = new.tick if new.ticks != prev.ticks else None
        if tick is not None and tick.focus_cleared:
            self._close_screens_for_cleared_focus()
        if new.visible_playing:
            woke = False
            with self._lock:
                self._idle_started_at = None
                if self._display_sleeping:
                    self._wake_locked()
                    woke = True
            if woke:
                self._core.request_fold()
        if tick is None:
            return
        if new.visible_playing:
            self._apply_playing_tick(tick, new)
        else:
            self._apply_idle_tick(tick, new)

    def _close_screens_for_cleared_focus(self) -> None:
        """Close the screen showing when its policy says a cleared focus
        should pop it (the repeat screen was opened for that focus)."""
        if self._closes_on_focus_clear_of(self._screen):
            with self._lock:
                self._close_secondary_locked()

    def _apply_playing_tick(self, tick, new) -> None:
        """The end of a tick with something playing: the transition frame
        when the reporting appliance changed, the artwork (or the logo when
        there is none), and the rows."""
        self._maybe_show_transition(tick.previous_reporting_id)
        self._close_bound_screen_if_unfocused()
        if new.now_playing != tick.previous_now_playing:
            self._overlay_signal.set()
        # The volume and mute the screens show are read from the volume
        # worker's store at paint time, and a poll can change them (they
        # were set from somewhere else): ask for the repaint that shows it.
        playing = new.now_playing
        service = playing.service_name if playing is not None else None
        shown = (service, shown_volume(service), shown_muted(service))
        if shown != self._tick_shown_level:
            self._tick_shown_level = shown
            self._overlay_signal.set()
        if new.artwork is not None:
            self._show_artwork(new.artwork)
        else:
            self.show_logo()
        self._refresh_list_rows(new)
        if new.idle_affordance != tick.previous_idle_affordance:
            self._overlay_signal.set()

    def _apply_idle_tick(self, tick, new) -> None:
        """The end of a tick with nothing playing anywhere: the rows, what
        the open screen does about it, the idle clock and sleep, and the
        logo. A panel asleep, asleep by now, or showing a list stays as it
        is (a list's own timeout closes it)."""
        if new.idle_affordance != tick.previous_idle_affordance:
            self._overlay_signal.set()
        self._refresh_list_rows(new)

        with self._lock:
            # Each screen's own row says what a poll finding nothing
            # playing does to it: IDLE_KEEP screens (the two list
            # screens) are left alone — their own inactivity timeout
            # closes them; IDLE_KEEP_WITH_FOCUS (repeat) closes unless
            # an idle focus keeps it meaningful. A pending request for a
            # screen that defers sleep (an open_* call just ran on the
            # touch thread, the repaint thread has not applied it yet)
            # counts as open too, so this never clobbers a list that is
            # opening this very tick.
            list_open = self._defers_sleep_of(self._screen, self._requested_screen())
            current = self._policy_of(self._screen)
            if current.when_nothing_plays == IDLE_KEEP_WITH_FOCUS and not tick.idle_focus:
                self._close_secondary_locked()
            if not list_open:
                if self._idle_started_at is None:
                    self._idle_started_at = time.monotonic()
            else:
                # An open list counts as activity: never sleep out from
                # under it (its timeout returns to main first, after
                # which the idle-sleep clock restarts).
                self._idle_started_at = None
            if self._display_sleeping:
                # Stay dark — no repaint while asleep.
                return
            if (
                not list_open
                and time.monotonic() - self._idle_started_at >= DISPLAY_IDLE_SLEEP_SECONDS
            ):
                self._sleep_locked()
                return
        if list_open:
            return
        self._maybe_show_transition(tick.previous_reporting_id)
        self._close_bound_screen_if_unfocused()
        self.show_logo()

    def _refresh_list_rows(self, snapshot) -> None:
        """Rebuild the selector's and the replay picker's row lists from *snapshot* (selector_rows()
        and picker_rows() in dial_core_state hold the filters). Runs when a tick ends
        (_apply_snapshot), in both the playing and the idle branch, whether or not either screen is
        open, so opening one never waits for a fold. The touch thread never builds rows.

        The first row on screen is kept (clamped to the new row count) across each rebuild; only a
        fresh open resets it to 0 (_apply_screen_requests_locked)."""
        for screen, source in _ROW_SOURCES.items():
            rows = source(snapshot)
            attr = self._policy_of(screen).state_attr
            with self._lock:
                prev = getattr(self, attr)
                first, opened_at = self._carried_paging_locked(prev, len(rows))
                setattr(self, attr, ListScreenState(rows=rows, first=first, opened_at=opened_at))
                changed = prev is None or prev.rows != rows
            if changed and (self._screen == screen or self._requested_screen() == screen):
                # A rebuild that actually changed the rows must repaint even
                # with nothing else moving on screen — otherwise the list
                # can sit on its opening placeholder until a touch elsewhere
                # forces the next frame. Signalled outside the lock, like
                # every other _overlay_signal.set() site.
                self._overlay_signal.set()

    def _carried_paging_locked(self, prev, row_count: int) -> tuple[int, float]:
        """(first, opened_at) to keep across a row rebuild: the previous first
        row clamped to the new row count, and the previous opened_at, or (0, 0.0)
        when there was no previous state. Caller holds self._lock."""
        if prev is None:
            return 0, 0.0
        return self._clamp_first(prev.first, row_count), prev.opened_at

    def _maybe_show_transition(self, previous_reporting_id: "str | None") -> None:
        """Push a brief dark transition frame (_show_transition_locked()) when the core's reporting
        appliance changed this tick directly from one appliance to a different one. Call once the
        tick's reporting id is final, in either branch of _apply_snapshot. A no-op when it is
        unchanged, cleared, or was unset: a fresh start has no stale artwork to guard against, so it
        goes straight to that appliance's own logo or artwork."""
        reporting_id = self._core.snapshot().focus.reporting_id
        if (
            reporting_id is not None
            and previous_reporting_id is not None
            and reporting_id != previous_reporting_id
        ):
            with self._lock:
                self._show_transition_locked()

    def _close_bound_screen_if_unfocused(self) -> None:
        """Pop the screen showing if its policy says it is bound to an appliance (the outputs list,
        the per-output detail page) and that appliance is no longer the focused/reporting one this
        tick. self._screen and the bound state attribute are read lock-free (a stale read costs one
        extra tick, as in _check_secondary_timeout()); the close is applied under self._lock."""
        policy = self._policy_of(self._screen)
        if not policy.bound_to_appliance:
            return
        state = getattr(self, policy.state_attr)
        snap = self._core.snapshot()
        if state is not None and state.appliance_id != snap.focused_id():
            with self._lock:
                self._close_secondary_locked()

    def _show_artwork(self, artwork) -> None:
        """Draw the core's artwork: the picture already on screen or cached
        for this track when there is one, else decode and fit it
        (_apply_artwork)."""
        key = artwork.key
        with self._lock:
            if not (self._backend_open and self._backend is not None):
                return
            if key == self._source_artwork_key and self._showing == "artwork":
                logging.debug("dial display: unchanged artwork url reuse")
                return
            cached_reusable = (
                key == self._source_artwork_key and self._current_rendered_image is not None
            )
            if cached_reusable:
                was_showing = self._showing
                self._repaint_base_locked(self._current_rendered_image, idle_ok=False)
                self._showing = "artwork"
                if was_showing == "logo":
                    logging.info("dial display: showing artwork")
                return
        # Decoding and fitting follow in _apply_artwork().
        self._apply_artwork(artwork)

    def _apply_artwork(self, artwork) -> None:
        """Decode, fit and paint the core's artwork, or the logo when there is none. The decode and
        fit run outside the lock, so the HTTP thread can swap or close the backend underneath via
        update_config; the size re-check below, taken under the lock, is what makes that safe."""
        if artwork is None:
            self.show_logo()
            return
        key = artwork.key
        url_key = key[:12]      # the same short form _url_log_key gives the URL
        image = decode_artwork(artwork.data)
        if image is None:
            # Drop the undecodable bytes so the next poll downloads them
            # again: a truncated transfer then heals instead of repeating.
            self._core.clear_artwork(key)
            self._record_error("artwork_decode_failed")
            self._log_limiter.log(
                logging.WARNING, f"artwork_decode:{url_key}",
                "dial display: artwork decode failed (%s)", url_key,
            )
            self.show_logo()
            return

        width, height = self._active_panel_dims()
        # rotate/bgr are deferred to _display_locked() below (and to any
        # later cached-reuse push) — this call only produces the panel-
        # size, pre-rotate/BGR base that gets cached as
        # self._current_rendered_image.
        transformed = self._compositor.compose(
            image, width, height,
            rotate=False, bgr=False, is_artwork=True,
            metrics=self._layout_metrics_at(width, height),
        )

        with self._lock:
            if not (self._backend_open and self._backend is not None):
                return
            if transformed.size != self._active_panel_dims():
                # A screen_type or layout change raced with this
                # fetch/transform, which ran outside the lock against the
                # size active at the time — composed for a (now superseded)
                # size. Drop the stale-sized frame; the next poll recomposes
                # at the now-active size.
                logging.debug(
                    "dial display: dropping frame sized for a superseded backend"
                )
                return
            was_showing = self._showing
            self._repaint_base_locked(transformed, idle_ok=False)
            self._source_artwork_key = key
            self._current_rendered_image = transformed
            self._showing = "artwork"
            self._last_error = ""
            self._last_error_at = None

        logging.info("dial display: artwork replaced (%s)", url_key)
        if was_showing == "logo":
            logging.info("dial display: showing artwork")
