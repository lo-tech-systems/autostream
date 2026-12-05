"""dial_display_touch_entries.py — DialDisplay's touch-thread entries and
the plain-read helpers they share.

A mixin, not a collaborator: these methods share the manager's lock and
state by design, so they stay methods of the one DialDisplay object
(dial_display.py), grouped here to keep each file to one concern. They
read and write these manager fields, all set up in DialDisplay.__init__:

    _backend_open, _config, _controls, _core, _display_sleeping, _eq,
    _get_info_rows, _info, _info_gather_seq, _info_value, _info_value_hint,
    _info_value_hint_over, _info_value_index, _info_value_return, _layout,
    _lock, _mm_per_px, _noncomposited_generation, _output_detail,
    _output_open_id, _outputs, _outputs_return, _overlay_signal,
    _overlay_snapshot, _overlay_snapshot_lock, _page_request, _picker,
    _policy_of, _press_hold, _pressed, _repeat_close_reveal, _repeat_layout_shown,
    _repeat_line, _repeat_screen, _screen, _screen_request, _selector,
    _showing, _touch_activity_pending, _warnings_next, _warnings_page

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import threading
import time


from dial_button_layout import keypad_fits
from dial_display_views import ListLook, OverlayState
from dial_display_state import (
    ApplianceScreenState,
    INFO_PLACEHOLDER_ROWS,
    InfoRow,
    PIN_SPEAKER,
    held_outputs,
    needs_update_hint,
    offerable,
    clamp_first,
    window_slice,
    pairing_hint,
    unauthorised_hint,
)
from dial_core_state import AUTH_UNAUTHORIZED, OutputRow, paused_ids
from dial_mdns import appliance_display_name
from dial_touch_surfaces import (
    SURFACE_CARD_ROLES,
    SURFACE_HELD,
    SURFACE_HIDDEN,
    SURFACE_IDLE,
    SurfaceState,
)
from dial_layout_metrics import (
    CONTENT_COMPACT,
    LayoutMetrics,
    metrics_for,
)
from dial_touch_layout import (
    CARD_BUTTON_ZONES,
    CARD_ROLE_ZONES,
    TouchZone,
)
from dial_warning_page import action_for_role, card_roles

# The role each card role zone stands for (see dial_warning_page.role_of).
_ROLE_OF_ZONE = {zone: role for role, zone in CARD_ROLE_ZONES.items()}
from dial_volume import (
    shown_muted,
    shown_volume,
)
from dial_warnings import (
    ACTION_BACK, ACTION_CHECK, ACTION_CLOSE, ACTION_DONE, ACTION_NEXT, ACTION_RESTART, ACTION_UPDATE,
    ACTION_UPDATE_NOW, ACTION_WIFI_SETUP, ACTION_WIFI_SETUP_CANCEL,
)
from dial_display_support import _PAGE_ORDER, _HINT_OVER_DEFAULT, _card_surface


class _TouchEntriesMixin:
    # ---------------------------------------------------------------------------
    # 3. Touch-thread entries
    #
    # Thread: touch.
    # Owns: _screen_request, _page_request, _touch_activity_pending, _pressed, _repeat_close_reveal,
    #        _info_value_hint(_over), _info_value_index, _output_open_id, _warnings_next, _info_gather_seq,
    #        _overlay_snapshot (leaf lock)
    #
    # The rule: an entry writes plain fields and signals the repaint thread. It never takes
    # self._lock and does no I/O, because the lock can be held across a whole SPI push and a touch
    # must never wait behind one. The repaint thread folds the requests in under the lock
    # (section 5 of this file). Calls into the core go to its own request lane.
    #
    # Exceptions, each noted where it is defined: _gather_info runs on its own worker thread (and
    # takes the lock briefly), and open_info starts it.
    # ---------------------------------------------------------------------------

    def notify_touch_activity(self) -> None:
        """Tell the display that touch activity happened right now.

        Does what a snapshot with a visible playing appliance does (see _apply_snapshot): resets the
        idle countdown and, if asleep, wakes. It resets idle, it does not disable sleep: with
        nothing playing the next fold restarts the countdown, so a user who keeps touching for
        longer than DISPLAY_IDLE_SLEEP_SECONDS still sees the panel sleep.

        Takes NO lock: this runs on the touch thread, which must never block on self._lock (it can
        be held across a whole SPI push). The idle reset and wake are applied by the repaint thread
        (_apply_touch_activity_locked). Also reopens the compact tier's controls window
        (ControlsReveal.show_compact()), a plain float write that nothing reads on other tiers."""
        self._touch_activity_pending = True
        self._controls.show_compact(time.monotonic())
        self._overlay_signal.set()

    def is_sleeping(self) -> bool:
        """True while the panel is asleep. Takes NO lock: a plain attribute
        read for the touch thread, which must never block on self._lock. A
        stale read costs at most one harmless extra tick."""
        return self._display_sleeping

    def set_overlay(self, state: OverlayState) -> None:
        """Publish a new touch-overlay snapshot and signal the repaint thread to recompose and push
        it.

        Never touches self._lock (see LOCK ORDER in __init__): the write is one leaf-lock-guarded
        assignment at touch cadence, and the compose and SPI push happen later on the repaint
        thread. A visible overlay ends an artwork-tap hide window early (hide_controls()) and opens
        the compact tier's controls window (ControlsReveal.show_compact()), both plain float writes.
        It leaves any reveal slide alone: the repaint that finds the controls back turns a running
        slide-out around, or starts the slide-in (ControlsReveal.advance())."""
        if state.visible:
            self._controls.end_hide()
            self._controls.show_compact(time.monotonic())
        with self._overlay_snapshot_lock:
            self._overlay_snapshot = state
        self._overlay_signal.set()

    def persistent_overlay_shown(self) -> bool:
        """True while the display holds the controls overlay visible on its own: the held-overlay
        predicate (_held_overlay()), the backend open and the main screen showing. Plain attribute
        reads. The touch side reads it through touch_surface() once per loop, so a finger never arms
        against controls that are not drawn; when it turns False (idle, asleep, the setting off, a
        list open, an artwork-tap hide window) the touch side drops back to reveal-on-touch within
        one loop tick.

        The compact tier ignores always_show_controls: its controls show for a few seconds after a
        touch and then fade to bare artwork (_compact_controls_hidden()). The self._showing !=
        "noop" term covers the moment right after the panel is cleared, when the snapshot's
        now_playing may still be set but nothing is on screen."""
        return (
            self._held_overlay(time.monotonic())
            and self._backend_open
            and self._screen == "main"
        )

    def touch_surface(self) -> SurfaceState:
        """(surface, name_active, dots_active, outputs_active, bell_active) for
        dial_touch.TouchStateMachine.set_surface(), polled once per touch loop by TouchEventSource.
        Plain reads only, the same discipline as persistent_overlay_shown() and
        noncomposited_generation().

        name_active: a controllable appliance is shown (the snapshot carries a now_playing),
        whatever the number of authorised appliances. outputs_active: that appliance advertises
        dial_outputs. dots_active: it has an available repeat record. bell_active: the screen draws
        a bell with something to show. "idle" is reported whenever nothing is playing, so the corner
        glyphs are reachable on every idle dial; only the idle affordance decides whether
        IDLE_REPLAY acts. While the bands slide back in the surface is already the ordinary one, so
        a tap acts on a band as it arrives.

        A secondary screen's tuple is fixed by its policy row (ScreenPolicy.surface); a row that
        asks for the outputs zone still gates it on the snapshot's outputs_available. A row with
        ScreenPolicy.replay_surface reports that tuple exactly while its replaying layout is
        painted (self._repeat_layout_shown == "replaying").

        Two overrides come first. On the compact tier, once the controls window has lapsed
        (_compact_controls_hidden()), main and repeat report plain "hidden". The repeat screen's
        artwork-tap hide window reports "hidden" too, keeping the name, dots and outputs
        addressable: nothing is drawn to tap, so a touch brings the controls back and never actuates
        Restart, Stop or the dots."""
        snap = self._core.snapshot()
        if self._compact_controls_hidden() and self._screen in ("main", "repeat"):
            # (The corner bell is drawn only over playing artwork.)
            return SurfaceState(SURFACE_HIDDEN, False, False, False, (
                self._screen == "main" and snap.now_playing is not None and self._bell(snap).count > 0))
        if self._screen == "repeat" and self._controls.hidden(time.monotonic()):
            return SurfaceState(SURFACE_HIDDEN, True, snap.dots_active, snap.outputs_available, False)
        if self._screen == "warnings":
            # The card's surface is the one for its buttons: by role on the
            # tiers with round buttons, by count elsewhere.
            card = self._warnings_card(self._bell(snap))[1]
            return SurfaceState(self._card_surface_of(card), False, False, False, False)
        policy = self._policy_of(self._screen)
        if policy.state_attr in ("_warning_screen", "_settings_card") and self._layout_metrics().round_buttons:
            # A status page or settings card with buttons places them by role
            # on these tiers.
            card = self._screen_card()
            if card is not None and card.buttons:
                return SurfaceState(self._card_surface_of(card), False, False, False, False)
        if policy.surface is not None:
            if policy.replay_surface is not None and self._repeat_layout_shown == "replaying":
                s = policy.replay_surface
            else:
                s = policy.surface
            # The top band's bell is live on the screens that share it.
            bell = self._screen in ("repeat", "eq") and self._bell(snap).count > 0
            return SurfaceState(s[0], s[1], s[2], s[3] and snap.outputs_available, bell)
        bell = self._bell(snap).count > 0
        if snap.now_playing is None:
            return SurfaceState(SURFACE_IDLE, False, False, False, bell)
        name_active = True
        dots_active = snap.dots_active
        outputs_active = snap.outputs_available
        if self.persistent_overlay_shown():
            return SurfaceState(SURFACE_HELD, name_active, dots_active, outputs_active, bell)
        return SurfaceState(SURFACE_HIDDEN, name_active, dots_active, outputs_active, bell)

    def noncomposited_generation(self) -> int:
        """Current non-composited-state generation, bumped by _mark_noncomposited_locked() whenever
        the display clears or sleeps. The touch side polls it once per loop and, on a change, drops
        whatever overlay or zone geometry it relied on. A plain int read, no lock."""
        return self._noncomposited_generation

    def consume_repeat_close_reveal(self) -> bool:
        """Touch-thread-only read-and-clear of the one-shot flag cycle_pages() sets when a page
        closes via a DOTS tap. Setter and getter both run on the touch thread, so no lock is needed."""
        value = self._repeat_close_reveal
        self._repeat_close_reveal = False
        return value

    def hide_controls(self) -> None:
        """Touch-thread entry (an ARTWORK tap on the now-playing screen, or on the replay screen's
        artwork while a replay runs): hide the top and bottom bands for CONTROLS_HIDE_SECONDS. A
        plain float write plus a repaint signal.

        While the window holds, the overlay is not drawn whatever the touch snapshot says,
        persistent_overlay_shown() reads False and touch_surface() reports "hidden". A reveal tap
        ends the window early (set_overlay()); the loop wakes on its expiry (the controls_hidden
        timer). On the rich and large tiers the bands slide off and back (ControlsReveal.advance());
        the slide belongs to the painters and nothing is stamped here.

        A no-op off the two screens with artwork to reveal (main, and the repeat screen while a
        replay runs or its enable layout shows) and on the compact tier, which has no artwork zone
        to tap."""
        screen = self._screen
        if screen == "repeat":
            if not (self._repeat_replaying_lockfree() or self._repeat_layout_shown == "enable"):
                return
        elif screen != "main":
            return
        if self._compact_tier():
            return
        self._controls.hide(time.monotonic())
        self._overlay_signal.set()

    def open_selector(self) -> None:
        """Touch-thread entry (dial_touch_wiring's on_zone_tap, for a NAME tap)."""
        self._screen_request = "selector"
        self._overlay_signal.set()

    def close_list(self) -> None:
        """Touch-thread entry (dial_touch_wiring's on_zone_tap, for a LIST_BACK
        tap): pop back from whichever list-chassis screen is open — to its
        policy row's back_to, or for the outputs list to the main page it
        was opened from (see _back_target())."""
        self._request_back(self._screen)

    def list_page(self, delta: int) -> None:
        """Touch-thread entry (dial_touch_wiring's on_zone_tap, for a LIST_DOWN/
        LIST_UP tap): +1 for the next page, -1 for the previous, on
        whichever list-chassis screen is open. Clamped to the valid range
        by _apply_screen_requests_locked()."""
        self._page_request += delta
        self._overlay_signal.set()

    def selector_pick(self, index: int) -> None:
        """Touch-thread entry: a LIST_ROW tap while the appliance selector is open.

        Reads the last-published ListScreenState (a plain reference read, no lock). When *index* is
        within the current page, sets manual focus to that row's appliance, playing or idle. A row
        the appliance refused, or that needs an update, sets a hint instead and leaves the selector
        open beneath it. A stale index (the row vanished between paint and tap) is treated as back:
        no focus change, no error. Either way the selector closes unless a hint is shown."""
        selector = self._selector
        if selector is not None and selector.rows:
            page_rows = self._current_page_rows(selector)
            if 0 <= index < len(page_rows):
                row = page_rows[index]
                if row.needs_update or not row.authorized:
                    # An appliance that refused this dial, or runs another
                    # protocol, cannot be controlled: no focus change, and
                    # the selector stays open underneath a short hint whose
                    # back returns here.
                    self._info_value_hint = (
                        needs_update_hint(row.label) if row.needs_update
                        else unauthorised_hint(row.label))
                    self._screen_request = "info_value"
                    self._overlay_signal.set()
                    return
                if self._core.set_focus(row.appliance_id).reason == "unauthorized":
                    # The core knows something newer than the row: the
                    # appliance has refused this dial since the page was built.
                    self._info_value_hint = unauthorised_hint(row.label)
                    self._screen_request = "info_value"
                    self._overlay_signal.set()
                    return
        self.close_list()

    def list_row_tap(self, index: int) -> None:
        """Touch-thread entry (a LIST_ROW tap): routes to whichever list screen is open: the
        appliance selector (selector_pick), the replay picker (picker_pick), the outputs list
        (outputs_row_tap), the settings menu (settings_row_tap) or, on the compact tier only, the
        info page (info_row_tap). Off compact the info page's rows have no LIST_ROW geometry, so
        this is a no-op there."""
        if self._screen == "info":
            if self._compact_tier():
                self.info_row_tap(index)
            return
        if self._screen == "settings":
            self.settings_row_tap(index)
        elif self._screen == "picker":
            self.picker_pick(index)
        elif self._screen == "outputs":
            self.outputs_row_tap(index)
        else:
            self.selector_pick(index)

    def info_row_tap(self, index: int) -> None:
        """Touch-thread entry (a LIST_ROW tap on the compact info list): remember the tapped field's
        absolute position in InfoState.rows and request the value view, the outputs_row_tap() shape.
        A stale index is ignored and the list stays open: closing would pop past the list, since the
        info page has nothing to fall back to but main. Plain reads and writes, no lock, no I/O."""
        state = self._info
        if state is None or not state.rows:
            return
        page_rows = self._current_page_rows(state)
        if 0 <= index < len(page_rows):
            self._info_value_index = state.first + index
            self._screen_request = "info_value"
            self._overlay_signal.set()

    def cycle_pages(self) -> None:
        """Touch-thread entry (a DOTS tap): advance to the next available page, main -> repeat -> eq
        -> main, wrapping and skipping a page with nothing to show, so a dot never means two
        different pages.

        A true no-op (self._screen_request untouched) when starting from main, or from a screen
        outside the three-page set, and nothing is available to open. Leaving repeat or eq for main
        always fires, and arms self._repeat_close_reveal when the screen just left has
        close_reveals_overlay: the one-shot flag TouchEventSource._poll_surface() consumes to bring
        main back showing its volume overlay (dial_touch.TouchStateMachine.force_overlay_visible())."""
        current = self._screen if self._screen in _PAGE_ORDER else "main"
        leaving_page = current != "main"
        i = _PAGE_ORDER.index(current)
        for step in range(1, len(_PAGE_ORDER) + 1):
            candidate = _PAGE_ORDER[(i + step) % len(_PAGE_ORDER)]
            if candidate == "repeat" and self._repeat_page_available():
                self._screen_request = "repeat"
                self._overlay_signal.set()
                return
            if candidate == "eq" and self._core.snapshot().eq_available:
                if self._capable_target_lockfree("dial_eq") is not None:
                    self._screen_request = "eq"
                    self._overlay_signal.set()
                    return
            if candidate == "main":
                if leaving_page:
                    if self._policy_of(self._screen).close_reveals_overlay:
                        self._repeat_close_reveal = True
                    self._screen_request = "main"
                    self._overlay_signal.set()
                return

    def repeat_toggle_tap(self) -> None:
        """Touch-thread entry (dial_touch_wiring's on_zone_tap, for a REPEAT_PLAY
        tap): toggle arm/disarm — only meaningful in the enable layout
        (a live source recording/pending, or idle with the daemon still
        enabled); the replaying/hold layout's own geometry has no
        REPEAT_PLAY zone, and one that lands as the layout changes is a
        no-op. Enqueues on the core's request lane — no lock, no I/O on
        this thread."""
        found = self._repeat_tap_record()
        if found is None:
            return
        screen, rec = found
        if rec.state in ("recording", "pending", "idle"):
            self._core.set_repeat_armed(screen.appliance_id, not rec.armed)

    def repeat_start_tap(self) -> None:
        """Touch-thread entry (dial_touch_wiring's on_zone_tap, for a REPEAT_START
        tap): seek to 0 — restart a running replay, or start one from
        Hold. A no-op while fading out (the appliance would refuse it with
        "fading_out" anyway) or while a live source is recording."""
        found = self._repeat_tap_record()
        if found is None:
            return
        screen, rec = found
        if rec.state in ("replaying", "hold"):
            self._core.restart_replay(screen.appliance_id)

    def repeat_stop_tap(self) -> None:
        """Touch-thread entry (dial_touch_wiring's on_zone_tap, for a REPEAT_STOP
        tap): stop a running replay (fades out, lands in Hold, disarmed).
        A no-op outside Replaying — while fading out the button is drawn
        pressed and inert, and in Hold there is nothing to stop."""
        found = self._repeat_tap_record()
        if found is None:
            return
        screen, rec = found
        if rec.state == "replaying":
            self._core.stop_replay(screen.appliance_id)

    def set_pressed(self, zone, index=None) -> None:
        """Touch-thread entry: record the zone (and, for LIST_ROW, the row
        index) currently pressed on whatever screen is showing, or None
        when nothing is. One channel for every screen: each frame builder
        resolves it against its own surface geometry at compose time, so a
        zone that does not exist on the current screen simply draws
        nothing. Lock-free: plain writes plus a repaint signal, same
        discipline as notify_touch_activity().

        A zone of None is the release: the highlight is not dropped here but marked released, and
        the repaint thread takes it down once a frame has shown it (_settle_press_locked()), so a
        tap quicker than a frame still shows its press."""
        if zone is not None:
            self._press_hold.press()
            self._pressed = (zone, index)
        elif self._pressed is not None:
            self._press_hold.release()
        self._overlay_signal.set()

    def pop_secondary(self, screen: str) -> None:
        """Touch-thread entry: pop back to main if *screen* is the one
        currently open — used by the encoder and button paths so a
        physical nudge while the repeat screen is open returns to the
        volume readout on main. Lock-free request, exactly like
        close_list()."""
        if self._screen == screen:
            self._request_back(screen)

    def on_input(self, kind: str) -> None:
        """A physical input ("volume" for the encoder, "mute" for the
        button) was used. While the repeat screen is open it returns to the
        volume readout on main. Lock-free."""
        self.pop_secondary("repeat")

    def open_picker(self) -> None:
        """Touch-thread entry (dial_touch_wiring's on_zone_tap, for an IDLE_REPLAY
        tap). Refuses (plain bool read, no lock) when no replay is actually
        held — the corner glyphs are reachable on every idle dial (see
        _idle_chassis_due_locked), but a replay tap on a plain logo stays
        inert."""
        if not self._core.snapshot().idle_affordance:
            return
        self._screen_request = "picker"
        self._overlay_signal.set()

    def picker_pick(self, index: int) -> None:
        """Touch-thread entry: start replaying the tapped row's held
        recording from the beginning. A stale index (the row vanished
        between paint and tap) is treated as back, same as
        selector_pick(). The core sets a PENDING manual focus so the
        screen follows the appliance through the gap before its replay
        reaches the playing set; a rejected seek (source_active/
        no_recording, or any transport failure) clears it again when the
        core folds the reply."""
        picker = self._picker
        if picker is not None and picker.rows:
            page_rows = self._current_page_rows(picker)
            if 0 <= index < len(page_rows):
                row = page_rows[index]
                # Armed before the request goes, so a rejection the worker
                # reports at once finds the timer to drop.
                self._repeat_line.arm(row.appliance_id, time.monotonic())
                if not self._core.start_replay(row.appliance_id).accepted:
                    self._repeat_line.arm(None, time.monotonic())
        self.close_list()

    def open_info(self) -> None:
        """Touch-thread entry (the idle screen's IDLE_SETTINGS tap). Requests the info page and starts
        one bounded gather on its own daemon thread; the page paints at once with placeholder "-"
        values (_open_info_locked) and fills in when the gather lands (_gather_info()). Touches no
        lock and does no I/O itself: two plain writes, a signal and a thread start."""
        self._info_gather_seq += 1
        seq = self._info_gather_seq
        self._screen_request = "info"
        self._overlay_signal.set()
        threading.Thread(target=self._gather_info, args=(seq,), daemon=True, name="dial-info").start()

    def open_outputs(self) -> None:
        """Touch-thread entry (dial_touch_wiring's on_zone_tap, for an OUTPUTS
        tap): request the outputs list, which the core always holds for the
        focused appliance. Lock-free, like open_selector(); refuses (no
        request at all) when there is no focused/reporting appliance
        advertising the capability."""
        if self._capable_target_lockfree("dial_outputs") is None:
            return
        self._screen_request = "outputs"
        self._overlay_signal.set()

    def outputs_row_tap(self, index: int) -> None:
        """Touch-thread entry (a LIST_ROW tap while the outputs list is
        open): a row showing Paused is played again and the list stays
        open; any other row's output id is remembered and the detail page
        requested. A stale index (the row vanished between paint and tap) is
        treated as back, same as selector_pick()/picker_pick()."""
        state = self._outputs
        if state is not None and self._rows_of(state):
            page_rows = self._current_page_rows(state)
            if 0 <= index < len(page_rows):
                row = page_rows[index]
                if row.paused:
                    if self._core.resume_output(state.appliance_id, row.id).accepted:
                        self._overlay_signal.set()
                    return
                self._output_open_id = row.id
                self._screen_request = "output"
                self._overlay_signal.set()
                return
        self.close_list()

    def output_toggle_tap(self) -> None:
        """Touch-thread entry (OUTPUT_TOGGLE): enable this output at the
        appliance's own configured default volume (the dial sends no
        volume; see send_dial_outputs_set_post_json), or disable it,
        through the core's request lane. Shows the change at once via an
        optimistic override, held until the appliance's state catches up."""
        row = self._detail_row_lockfree()
        state = self._outputs
        if row is None or state is None:
            return
        keypad = self._keypad_tier()
        if not row.selected and row.needs_auth_key and not keypad:
            # Known to need pairing, which only the appliance's web UI can
            # do here: say so rather than send a request that will be refused.
            self._show_pairing_hint(state)
            return
        # Where the keypad is drawn a switch-on says so: one that needs a PIN
        # is answered pin_required with this dial holding the claim, and that
        # answer opens the keypad (_apply_outputs_outcome).
        if self._core.set_output(
            state.appliance_id, row.id, selected=not row.selected, pin_capable=keypad and not row.selected,
        ).accepted:
            self._overlay_signal.set()

    def output_volume_tap(self, delta: int) -> None:
        """Touch-thread entry (OUTPUT_UP/OUTPUT_DOWN, repeating): absolute
        volume = clamp(shown level + delta) for this output only — the
        appliance has no per-output delta API, only an absolute
        apply_output_mutation. A disabled output ignores the steppers (no
        level to step from)."""
        row = self._detail_row_lockfree()
        state = self._outputs
        if row is None or state is None:
            return
        if self._core.step_output_volume(state.appliance_id, row.id, delta).accepted:
            self._overlay_signal.set()

    def eq_step(self, control: str, delta: int) -> None:
        """Touch-thread entry (an EQ_BASS_* / EQ_TREBLE_* tap, repeating): absolute clamp(shown +
        delta, -6, +6) for *control* ("bass" or "treble"), the shape of output_volume_tap(); the
        appliance clamps again. The optimistic override shows at once and the worker's
        fetch-after-set reconciles it. A no-op when the EQ page is not open."""
        state = self._eq
        if state is None:
            return
        self._core.step_eq(state.appliance_id, control, delta)
        self._overlay_signal.set()

    def open_warnings(self) -> None:
        """Touch-thread entry (dial_touch_wiring's on_zone_tap, for a bell tap):
        request the warnings card. Two plain writes and a repaint signal."""
        self._screen_request = "warnings"
        self._overlay_signal.set()

    def card_button_tap(self, zone: "TouchZone") -> None:
        """Touch-thread entry (dial_touch_wiring's on_zone_tap, for a card's button
        zones): run the action of the cell tapped on the card the finger
        saw. A tap on a card that has closed, or whose entry has moved on,
        runs nothing. Plain writes plus a repaint signal; no lock, no I/O on
        this thread."""
        role = _ROLE_OF_ZONE.get(zone)
        cell = None if role is not None else CARD_BUTTON_ZONES.index(zone)
        if self._screen == "warnings":
            page = self._warnings_page
            bell = self._bell()
            if page is None:
                action = None
            else:
                action = page.action_for(role, bell) if role is not None else page.action_at(cell, bell)
            status_id = ""
        else:
            card = self._screen_card()
            if card is None:
                action = None
            elif role is not None:
                action = action_for_role(card.buttons, role)
            else:
                action = card.buttons[cell][1] if cell < len(card.buttons) else None
            status_id = card.status_id if card is not None else ""
        run = self._CARD_ACTIONS.get(action)
        if run is None:
            return
        run(self, status_id)
        self._overlay_signal.set()

    def _card_next(self, status_id: str) -> None:
        self._warnings_next = True

    def _card_close(self, status_id: str) -> None:
        # A status ends in the core; a warning is only put away here (the
        # bell keeps counting it).
        if status_id:
            self._core.close_status(status_id)
        self._screen_request = "main"

    def _card_restart(self, status_id: str) -> None:
        # Show "Restarting..." at once, then ask for the reboot.
        # request_reboot() does its I/O on its own short-lived thread and is
        # rate-gated, so a second tap inside the cooldown only re-shows the
        # screen. Never raises.
        self._screen_request = "restarting"
        self._core.request_dial_reboot()

    # A settings card's own actions (dial_display_settings has what they do).

    def _card_back(self, status_id: str) -> None:
        self._settings_card_back()

    def _card_check(self, status_id: str) -> None:
        self._settings_check()

    def _card_update(self, status_id: str) -> None:
        self._settings_update_confirm()

    def _card_update_now(self, status_id: str) -> None:
        self._settings_update_start()

    def _card_wifi_setup(self, status_id: str) -> None:
        self._settings_wifi_setup_start()

    def _card_wifi_setup_cancel(self, status_id: str) -> None:
        # The core tells the watcher on its own thread and puts the rejoining
        # note on the status; nothing here waits for it.
        self._core.request_wifi_setup_cancel()

    # What each card action does (see card_button_tap).
    _CARD_ACTIONS = {
        ACTION_NEXT: _card_next, ACTION_CLOSE: _card_close, ACTION_RESTART: _card_restart,
        ACTION_BACK: _card_back, ACTION_CHECK: _card_check, ACTION_UPDATE: _card_update,
        ACTION_UPDATE_NOW: _card_update_now,
        ACTION_WIFI_SETUP: _card_wifi_setup, ACTION_WIFI_SETUP_CANCEL: _card_wifi_setup_cancel,
        # Done leaves a card that only reports, as Back does from one.
        ACTION_DONE: _card_back,
    }

    def _card_surface_of(self, card) -> str:
        """A card's touch surface: by the roles its buttons fill on the tiers
        with round buttons, by their count elsewhere. Plain reads."""
        if card is None:
            return _card_surface(1)
        if self._layout_metrics().round_buttons:
            return SURFACE_CARD_ROLES[card_roles(card.buttons)]
        return _card_surface(len(card.buttons))

    # ---- lock-free helpers: plain reads and a request write, from the touch thread ----

    def _back_target(self, screen: str) -> str:
        """Where a back/close from *screen* goes: the outputs list returns
        to the main page that opened it (self._outputs_return, recorded by
        _open_outputs_locked()); the info page to the settings menu on the
        tiers that have one; every other screen to its policy row's
        back_to. Lock-free plain reads."""
        if screen == "outputs":
            return self._outputs_return
        if screen == "pin":
            return self._pin_back_to()
        if screen == "info" and self._settings_tier():
            # Opened from the settings menu, which these tiers have.
            return "settings"
        if screen == "info_value":
            view = self._info_value
            if view is not None and view.hint is not None:
                return self._info_value_return
        return self._policy_of(screen).back_to

    def _request_back(self, screen: str) -> None:
        """Lock-free request to leave *screen* for _back_target(screen)."""
        target = self._back_target(screen)
        self._screen_request = target
        self._overlay_signal.set()

    def _rows_per_page(self) -> int:
        """Rows per list page for the active screen: the density-aware count the repaint thread
        paints with (_layout_metrics()), so the touch-thread page slice and the painted page agree.
        Safe with or without self._lock."""
        return self._layout_metrics().rows_per_page

    def _list_step(self) -> int:
        """How many rows one up or down tap moves a list: the configured list_scroll_rows on the
        tiers whose lists scroll, else a whole page. Safe with or without self._lock."""
        if self._list_scrolls():
            return min(self._config.list_scroll_rows, self._rows_per_page())
        return self._rows_per_page()

    def _list_scrolls(self) -> bool:
        """Whether lists move by rows rather than whole pages (see clamp_first()): the tiers with
        round buttons. Plain reads."""
        return self._layout_metrics().round_buttons

    def _list_look(self) -> ListLook:
        """The round tiers' list look from the screen settings (see ListLook). Plain reads."""
        config = self._config
        return ListLook(
            ground_dim=config.list_background_dim / 100,
            card_alpha=round(255 * (100 - config.list_card_transparency) / 100),
        )

    def _clamp_first(self, first: int, row_count: int) -> int:
        """*first* clamped for a list of *row_count* rows on the current tier."""
        return clamp_first(first, row_count, self._rows_per_page(), self._list_scrolls())

    def _rows_of(self, state) -> tuple:
        """Every row of a list screen's *state*: its own for the selector, picker and info pages,
        the core's last fetched outputs (less those another appliance has taken) for the outputs
        list. Only the outputs list holds an ApplianceScreenState."""
        if isinstance(state, ApplianceScreenState):
            held = held_outputs(self._core.snapshot(), state)
            return offerable(held.rows) if held is not None else ()
        return state.rows

    def _current_page_rows(self, state) -> tuple:
        """The current page's slice of *state*'s rows (_rows_of()), for a ListScreenState, InfoState
        or ApplianceScreenState. Shared by the lock-free touch pick entries and the repaint-thread
        list builders so both agree on which rows are on screen. Takes no lock and writes nothing."""
        return window_slice(self._rows_of(state), state.first, self._rows_per_page())

    def _repeat_page_available(self) -> bool:
        """Whether the repeat page has anything to show: a controllable appliance (the snapshot
        carries a now_playing) whose focused/reporting id has an available repeat record. Plain
        reads of the newest snapshot."""
        snap = self._core.snapshot()
        if snap.now_playing is None:
            return False
        appliance_id = snap.focused_id()
        if not appliance_id:
            return False
        rec = self._repeat_record(appliance_id)
        return rec is not None and rec.available

    def _repeat_record(self, appliance_id: "str | None"):
        """The repeat record of *appliance_id* as the core last folded it,
        or None. A plain read of the published snapshot."""
        entry = self._core.snapshot().appliance(appliance_id) if appliance_id else None
        return entry.repeat if entry is not None else None

    def _repeat_replaying_lockfree(self) -> bool:
        """True while the repeat screen's own appliance is replaying right
        now, read the way repeat_stop_tap() reads it (plain reference of
        self._repeat_screen, the core's published snapshot): the only repeat
        layout with artwork behind its controls to reveal."""
        screen = self._repeat_screen
        if screen is None:
            return False
        rec = self._repeat_record(screen.appliance_id)
        return rec is not None and rec.available and rec.state == "replaying"

    def _repeat_tap_record(self) -> "tuple[ApplianceScreenState, object] | None":
        """The open repeat page and the repeat-store record of its
        appliance, or None when the page is not open or the record is
        absent or unavailable. Lock-free."""
        screen = self._repeat_screen
        if screen is None:
            return None
        rec = self._repeat_record(screen.appliance_id)
        if rec is None or not rec.available:
            return None
        return screen, rec

    def _focused_entry(self, snap):
        """The roster entry of the focused/reporting appliance in *snap*, or
        None when nothing is focused or it has dropped out of the roster.
        Plain reads."""
        appliance_id = snap.focused_id()
        return snap.appliance(appliance_id) if appliance_id else None

    def _capable_target_lockfree(self, capability: str):
        """The appliance entry the outputs or EQ screens act on: the focused/
        reporting appliance when it advertises *capability* ("dial_outputs"
        or "dial_eq") and is not confirmed unauthorized; else None. Plain
        reads of the newest snapshot, like the core's focus_volume_target().
        The compact-tier veto on EQ lives in the snapshot's eq_available
        (computed once per poll tick), not here."""
        entry = self._focused_entry(self._core.snapshot())
        if entry is None or entry.auth == AUTH_UNAUTHORIZED or not getattr(entry, capability):
            return None
        return entry

    def _detail_row_lockfree(self) -> "OutputRow | None":
        """The output the detail page is open for, read from the core's last
        fetched outputs (not the optimistic override — see
        output_toggle_tap()/output_volume_tap()). Plain reads, same
        discipline as _capable_target_lockfree()."""
        detail, state = self._output_detail, self._outputs
        if detail is None or state is None:
            return None
        return next((r for r in self._rows_of(state) if r.id == detail.output_id), None)

    def _show_pairing_hint(self, state, over: tuple[str, ...] = _HINT_OVER_DEFAULT) -> None:
        """Ask for the pairing hint over the screens in *over* (by default
        the selector and a speaker's page). Lock-free."""
        self._info_value_hint = pairing_hint(appliance_display_name(state.service_name))
        self._info_value_hint_over = over
        self._screen_request = "info_value"
        self._overlay_signal.set()

    def _ask_for_pin(self, state, over: tuple[str, ...] = _HINT_OVER_DEFAULT) -> None:
        """A speaker of the outputs screen *state* wants a PIN: the keypad
        over the screens in *over* on the tiers that draw it, the pairing
        hint elsewhere. Lock-free."""
        if self._keypad_tier():
            self._ask_for_keypad(PIN_SPEAKER, over)
        else:
            self._show_pairing_hint(state, over)

    def _keypad_tier(self) -> bool:
        """Whether this panel draws the PIN keypad: the tiers with round
        buttons, on a panel wide enough for its card and grid side by side
        (see dial_button_layout.keypad_fits). Plain-arithmetic read, safe
        from any thread."""
        return keypad_fits(self._layout_metrics())

    def _compact_tier(self) -> bool:
        """True while the resolved content tier is compact — the physically
        tiny 2x2 screens. Plain-arithmetic read, safe from any thread, same
        as _layout_metrics() itself."""
        return self._layout_metrics().content_tier == CONTENT_COMPACT

    def _slide_tier(self) -> bool:
        """Whether this panel animates the reveal: the round tiers, whose
        bands the chrome can slide off; the compact tier has no bands and
        hides and shows instantly. Plain-arithmetic read, safe from any
        thread."""
        return self._layout_metrics().round_buttons

    def _layout_metrics(self) -> LayoutMetrics:
        """LayoutMetrics for the panel size and its density. Pure arithmetic on
        plain attribute reads, safe from any thread with or without self._lock. The touch thread's
        page slicing and the repaint thread's compose both read this, so they cannot disagree about
        rows per page."""
        width, height = self._active_panel_dims()
        return self._layout_metrics_at(width, height)

    def _layout_metrics_at(self, width: int, height: int) -> LayoutMetrics:
        """LayoutMetrics for a *width* x *height* panel at its density."""
        return metrics_for(width, height, self._layout.layout, self._mm_per_px)

    # ---- any thread, plain reads ----

    def _held_overlay(self, now: float) -> bool:
        """The held-visible predicate _effective_overlay_locked() applies: always-show on (off
        compact), the compact tier's controls window open, or the mute cell's alert showing (muted,
        or everything paused, on any tier, so the state cannot be missed); a controllable appliance
        shown; the panel not cleared or asleep; and no artwork-tap hide window running. Plain reads,
        safe from any thread: the touch thread reaches it through persistent_overlay_shown()."""
        return (
            (
                (self._config.always_show_controls and not self._compact_tier())
                or (self._compact_tier() and not self._compact_controls_hidden())
                or any(self._alert())
            )
            and self._frame_controllable(self._core.snapshot())
            and not self._controls.hidden(now)
        )

    def _alert(self) -> "tuple[bool, bool]":
        """(muted, paused) for the appliance shown: its mute as the volume store shows it, and
        whether everything playing there is paused (paused_ids()), when the mute cell plays them
        again. Both False with nothing shown. Plain reads, safe from any thread."""
        snap = self._core.snapshot()
        if snap.now_playing is None:
            return False, False
        return bool(shown_muted(snap.now_playing.service_name)), bool(paused_ids(snap.outputs))

    def _frame_controllable(self, snap) -> bool:
        """Whether a controllable appliance is on screen: the snapshot carries a now_playing, the
        panel is not cleared and it is not asleep. Plain reads, safe from any thread."""
        return (
            snap.now_playing is not None
            and self._showing != "noop"
            and not self._display_sleeping
        )

    def _compact_controls_hidden(self) -> bool:
        """Compact tier only: True once the controls window (ControlsReveal.show_compact()) has
        lapsed or was never opened. A freshly shown compact screen starts hidden (bare artwork);
        controls appear only after a touch or reveal. Always False off the compact tier. Plain
        reads."""
        return self._compact_tier() and self._controls.compact_hidden(time.monotonic())

    def _readout(self, service_name: str) -> "tuple[str, int | None]":
        """The top band's display-only readout for the appliance
        *service_name*: its display name and its shown volume."""
        return appliance_display_name(service_name), shown_volume(service_name)

    def _pressed_zone(self):
        """The zone the finger is down on, or None. The touch thread clears
        _pressed at any moment, so it is read once."""
        pressed = self._pressed
        return pressed[0] if pressed is not None else None

    # ---- worker thread (one per open_info call) ----

    def _gather_info(self, seq: int) -> None:
        """Worker thread (one per open_info() call, never the touch thread): call the injected
        provider and fold the result in under self._lock in one assignment, with no I/O while the
        lock is held. Never raises: a missing or failing provider yields the placeholder rows. Drops
        a stale result: the page closed and reopened (seq no longer matches) or closed outright
        (self._info is None)."""
        try:
            if self._get_info_rows is not None:
                rows = tuple(InfoRow(label=label, value=value) for label, value in self._get_info_rows())
            else:
                rows = INFO_PLACEHOLDER_ROWS
        except Exception:
            rows = INFO_PLACEHOLDER_ROWS
        with self._lock:
            state = self._info
            if state is None or seq != self._info_gather_seq:
                return
            self._info = dataclasses.replace(state, rows=rows)
        self._overlay_signal.set()
