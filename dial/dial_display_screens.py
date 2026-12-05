"""dial_display_screens.py — DialDisplay's request folding and screen openers, under the lock.

A mixin, not a collaborator: these methods share the manager's lock and
state by design, so they stay methods of the one DialDisplay object
(dial_display.py), grouped here to keep each file to one concern. They
read and write these manager fields, all set up in DialDisplay.__init__:

    _backend_open, _controls, _core, _display_sleeping, _eq, _idle_started_at,
    _info, _info_value, _info_value_hint, _info_value_hint_over,
    _info_value_index, _lock, _output_detail,
    _output_open_id, _outputs, _overlay_signal,
    _page_request, _press_hold, _pressed, _repeat_line, _repeat_screen,
    _restarting, _screen, _screen_request, _touch_activity_pending, _warning_screen,
    _warnings_next, _warnings_page

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import time

from dial_display_state import (
    ApplianceScreenState,
    INFO_PLACEHOLDER_ROWS,
    InfoState,
    InfoValueState,
    ListScreenState,
    OutputDetailState,
    RestartingState,
    WarningScreenState,
    wrap_first,
)
from dial_warning_page import WarningsPageState
from dial_display_support import _PAGE_ORDER, _HINT_OVER_DEFAULT, _ROW_SOURCES


class _ScreenOpenersMixin:
    # ---------------------------------------------------------------------------
    # 5. Repaint thread: request folding and openers
    #
    # Thread: repaint, HTTP (under self._lock).
    # Owns: _screen and every state attribute
    # ---------------------------------------------------------------------------

    def _apply_touch_activity_locked(self) -> bool:
        """Apply a pending touch-activity notification. Caller holds self._lock; runs on the repaint
        thread.

        Returns True when this call woke the display from sleep; the caller then asks the core for a
        fold (core.request_fold()) AFTER releasing self._lock."""
        if not self._touch_activity_pending:
            return False
        self._touch_activity_pending = False
        self._idle_started_at = None
        policy = self._policy_of(self._screen)
        if policy.touch_extends_timeout:
            # Touch activity while this screen is open extends its own
            # inactivity timeout — see ScreenPolicy.touch_extends_timeout
            # and the _repaint_run timeout branch below.
            state = getattr(self, policy.state_attr)
            if state is not None:
                setattr(self, policy.state_attr, dataclasses.replace(state, opened_at=time.monotonic()))
        if self._display_sleeping:
            self._wake_locked()
            return True
        return False

    def _settle_press_locked(self) -> bool:
        """Take down a released press, or say it must stay up a little longer. A tap acts on
        release, so its requests are folded together with the press coming down: while a frame
        showing the press has not yet been on the panel for PRESS_MIN_SHOWN_S, this returns True
        and the caller folds nothing (whatever was requested keeps, the last request standing).
        Otherwise a released press is cleared here, before the requests apply, so it never carries
        onto the screen or card the tap opens. Nothing is held when no panel is open to show it
        or while the finger is still down. Caller holds self._lock; repaint thread only."""
        hold = self._press_hold
        if not hold.released:
            return False
        if self._pressed is not None and self._backend_open and hold.holding(time.monotonic()):
            return True
        self._pressed = None
        hold.clear()
        return False

    def _apply_screen_requests_locked(self) -> None:
        """Fold pending touch-thread requests (open_selector(), close_list(), list_page(),
        cycle_pages(), open_picker() and the rest) into self._screen and the per-screen state, via
        the screen policy table. The requested row's `open` decides whether the switch happens (it
        can refuse and leave the current screen showing); a switch clears the pressed channel; a
        pending page delta applies to the showing row when it is paged. A tap's requests wait for
        its press to have been shown (_settle_press_locked()). Caller holds self._lock; runs on
        the repaint thread only."""
        if self._settle_press_locked():
            return
        previous_screen = self._screen
        request = self._screen_request
        self._screen_request = None
        delta = self._page_request
        self._page_request = 0
        if self._warnings_next:
            self._warnings_next = False
            if self._warnings_page is not None:
                self._warnings_page = self._warnings_page.stepped(self._bell())

        if request is not None:
            opened = self._policy_of(request).open(self)
            if not opened and self._screen == previous_screen and self._policy_of(previous_screen).transient:
                if request == self._back_target(previous_screen):
                    # The screen it closes to has nothing to show any more.
                    self._close_secondary_locked()
            if (
                request in _PAGE_ORDER and previous_screen not in _PAGE_ORDER
                and self._policy_of(previous_screen).bound_to_appliance
            ):
                # A return from an appliance's own secondary screens (its
                # speakers) to a main page. That page may have nothing left
                # to show (the replay was dropped, the EQ capability went
                # away): fall back to main rather than leave the screen up.
                # When it opened, the screens the secondary one was reached
                # through go with it.
                if opened:
                    self._drop_chain_locked(previous_screen)
                elif self._screen == previous_screen:
                    self._close_secondary_locked()

        if self._screen != previous_screen:
            # A press on a zone the new screen shares with the old one
            # (e.g. DOTS/NAME/MUTE, shared between the main and repeat
            # screens) must not carry its wash onto the screen it opens.
            self._pressed = None
            # A screen the user just opened (repeat) or was returned to
            # (main after DOTS, or after a stop — see _apply_repeat_outcome())
            # shows its own controls for a fresh window on the compact
            # tier; a no-op off it.
            self._controls.show_compact(time.monotonic())
            # A hide window and any reveal slide belong to the screen they
            # started on; a screen change abandons both rather than
            # resuming them later. So does a list's scroll slide.
            self._controls.abandon()
            self._list_scroll.stop()
            left = self._policy_of(previous_screen)
            if left.transient:
                # Its state (the keypad's typed digits) never outlives it.
                setattr(self, left.state_attr, None)

        policy = self._policy_of(self._screen)
        if delta and policy.paged:
            active = getattr(self, policy.state_attr)
            if active is not None:
                row_count = len(self._rows_of(active))
                wanted = active.first + delta * self._list_step()
                if self._compact_tier():
                    new_first = wrap_first(wanted, row_count, self._rows_per_page())
                else:
                    new_first = self._clamp_first(wanted, row_count)
                if new_first != active.first:
                    if self._list_scrolls():
                        # Slide from wherever the list is drawn now (part-way
                        # through an earlier slide, or settled at its old
                        # first row) to the new first row.
                        now = time.monotonic()
                        shown = self._list_scroll.position(self._screen, active.first, now)
                        self._list_scroll.start(self._screen, active.first if shown is None else shown, now)
                    setattr(self, policy.state_attr, dataclasses.replace(active, first=new_first))

    def _drop_chain_locked(self, screen: str) -> None:
        """Clear the state of *screen* and of every screen it is reached
        through (each policy row's back_to, up to main): the speaker's page
        and the speakers list under it. Caller holds self._lock."""
        while screen != "main":
            policy = self._policy_of(screen)
            if policy.state_attr is not None:
                setattr(self, policy.state_attr, None)
            screen = policy.back_to

    def _check_secondary_timeout(self) -> None:
        """Close the screen showing after its own inactivity timeout
        (ScreenPolicy.inactivity_timeout_s; a screen with none is never closed from here). Runs as a
        timer row on the repaint thread's timeout wake, so it fires even when nothing signals a
        repaint.

        self._screen and the per-screen state are read lock-free: every write is under self._lock
        and a plain reference assignment, so a stale read costs at most one extra tick. The close
        itself is applied under the lock."""
        policy = self._policy_of(self._screen)
        if policy.inactivity_timeout_s is None:
            return
        state = getattr(self, policy.state_attr)
        if state is None:
            return
        if time.monotonic() - state.opened_at >= policy.inactivity_timeout_s:
            target = self._timeout_target(state)
            if target != "main":
                # Timing out of the outputs screens goes back to the main
                # page they were opened from, like closing the list does.
                if self._screen_request is None:
                    self._screen_request = target
                    self._overlay_signal.set()
                return
            with self._lock:
                self._close_secondary_locked()

    @staticmethod
    def _timeout_target(state) -> str:
        """The screen a screen goes to when its inactivity timeout lapses:
        main, except that the speakers list and a speaker's page go to the
        main page the list was opened from (their records hold it). Pure."""
        if isinstance(state, OutputDetailState):
            return state.page
        if isinstance(state, ApplianceScreenState):
            return state.back_to or "main"
        return "main"

    def _close_secondary_locked(self) -> None:
        """Pop to the main screen from any secondary screen. Caller holds self._lock. Called from
        request folding and the idle tick on the repaint thread, from sleep, disable and a backend
        swap (so a later wake never resumes on a stale secondary screen), when the focused appliance
        changes under a bound screen, and as the fallback for a stale selector_pick(), picker_pick()
        or outputs_row_tap() index.

        Every screen's state_attr is cleared from the policy table, so a screen added to the table
        is popped without a further edit."""
        self._screen = "main"
        for policy in self._policies():
            if policy.state_attr is not None:
                setattr(self, policy.state_attr, None)
        self._output_open_id = None
        self._pressed = None
        self._overlay_signal.set()

    def _open_main_locked(self) -> bool:
        """The "main" row's opener: pop to main."""
        self._close_secondary_locked()
        return True

    def _open_list_locked(self, screen: str, keep_page_on_return: bool = False) -> bool:
        """The opener of the row-list screen *screen* ("selector" or "picker"): open, or re-open, at
        the top with a restarted inactivity clock, with the rows of the core's current snapshot.
        Returning to the main screen clears every screen's state, and a tick rebuilds the rows only
        every few seconds when nothing changes, so the rows are not carried over: a list opened
        straight after a return would show its placeholder until the next tick. It does not clear
        another screen's state on a direct switch; _close_secondary_locked is the one place that
        does. With *keep_page_on_return*, a return from the unauthorised-row hint keeps the rows the
        tapped one was among."""
        attr = self._policy_of(screen).state_attr
        prev = getattr(self, attr)
        rows = _ROW_SOURCES[screen](self._core.snapshot())
        first = prev.first if (keep_page_on_return and self._screen == "info_value" and prev is not None) else 0
        setattr(self, attr, ListScreenState(rows=rows, first=first, opened_at=time.monotonic()))
        self._screen = screen
        return True

    def _open_info_locked(self) -> bool:
        """The info row's opener: open at once with whatever rows the last
        gather left (or the placeholders, on a fresh open), a restarted
        inactivity clock, and at the top — except when this is a return from
        the compact info page's own value view (self._screen ==
        "info_value"), which keeps the list where it was, so tapping back
        from a later page does not jump the list back to its first one. The actual data lands separately, from
        the daemon thread open_info() already started — see _gather_info()."""
        rows = self._info.rows if self._info is not None else INFO_PLACEHOLDER_ROWS
        first = self._info.first if (self._screen == "info_value" and self._info is not None) else 0
        self._info = InfoState(
            rows=rows, first=first, opened_at=time.monotonic(),
            back_to="settings" if self._settings_tier() else "",
        )
        self._screen = "info"
        return True

    def _open_info_value_locked(self) -> bool:
        """The compact info page's own drill-in opener: refuse (the list
        stays showing) when the info list is not open or the touch-chosen
        index (self._info_value_index, set by info_row_tap()) no longer
        names a row in it — either way self._info is left untouched, since
        the view is the list's child and its own back_to returns there.

        A pending hint (self._info_value_hint, from an unauthorised selector
        row, a speaker that needs pairing or one that could not start) opens
        the view over the screen it came from instead, only while one of the
        screens the hint named (self._info_value_hint_over) is showing; that
        screen's state is left untouched."""
        hint, self._info_value_hint = self._info_value_hint, None
        over, self._info_value_hint_over = self._info_value_hint_over, _HINT_OVER_DEFAULT
        if hint is not None:
            if self._screen not in over:
                return False
            self._info_value = InfoValueState(index=0, opened_at=time.monotonic(), hint=hint, back_to=self._screen)
            self._screen = "info_value"
            return True
        state, index = self._info, self._info_value_index
        self._info_value_index = None
        if self._screen != "info" or state is None or index is None or not (0 <= index < len(state.rows)):
            return False
        self._info_value = InfoValueState(index=index, opened_at=time.monotonic())
        self._screen = "info_value"
        return True

    def _open_repeat_locked(self) -> bool:
        """The repeat row's opener: open the page for the focused/reporting
        appliance in the newest snapshot's roster, or refuse (leaving the
        current screen in place) when there is none or it has dropped out
        of the roster. Caller holds self._lock."""
        entry = self._focused_entry(self._core.snapshot())
        if entry is None:
            return False
        screen = ApplianceScreenState(entry.appliance_id, entry.service_name, time.monotonic())
        # A fresh open re-anchors the counter: the first replaying frame
        # paints whatever second is current, never held against a value
        # painted before the screen was last closed.
        self._repeat_line.reset_counter()
        self._repeat_screen = screen
        self._screen = "repeat"
        return True

    def _open_eq_locked(self) -> bool:
        """The EQ row's opener: refuse when there is no focused/reporting
        appliance advertising the capability, or the current tier has no EQ
        page (see the snapshot's eq_available); otherwise open. The
        readings are the core's, which holds the last one while the page is
        watched, so a quick cycle away and back does not blank the bars."""
        if not self._core.snapshot().eq_available:
            return False
        entry = self._capable_target_lockfree("dial_eq")
        if entry is None:
            return False
        self._eq = ApplianceScreenState(entry.appliance_id, entry.service_name, time.monotonic())
        self._screen = "eq"
        return True

    def _open_outputs_locked(self) -> bool:
        """The outputs row's opener: refuse when there is no focused/
        reporting appliance advertising the capability (see
        _capable_target_lockfree()); otherwise open at the top. The rows are
        the core's, which holds the last fetched list while the screen is
        watched, so a quick close/reopen does not flash back to
        "Loading"."""
        entry = self._capable_target_lockfree("dial_outputs")
        if entry is None:
            return False
        if self._screen in _PAGE_ORDER:
            # Opened from one of the three main pages: close back to it.
            back_to = self._screen
        elif self._screen == "output" and self._outputs is not None:
            # Coming back up from the per-output detail page keeps the page
            # the list was first opened from.
            back_to = self._outputs.back_to
        else:
            back_to = "main"
        self._outputs = ApplianceScreenState(
            entry.appliance_id, entry.service_name, time.monotonic(), back_to=back_to,
        )
        self._screen = "outputs"
        return True

    def _open_output_locked(self) -> bool:
        """The per-output detail row's opener: refuse when the outputs
        list is not open or the touch-chosen row id (self._output_open_id,
        set by outputs_row_tap()) is no longer in its rows — either way the
        current screen (the outputs list) stays showing."""
        state, output_id = self._outputs, self._output_open_id
        self._output_open_id = None
        if output_id is None and self._screen in ("info_value", "pin") and self._output_detail is not None:
            # Back from a hint or the keypad that opened over this page: the
            # page's own state is still here, so show it again with a fresh
            # clock.
            output_id = self._output_detail.output_id
        if state is None or output_id is None or not any(r.id == output_id for r in self._rows_of(state)):
            return False
        self._output_detail = OutputDetailState(
            appliance_id=state.appliance_id, output_id=output_id, opened_at=time.monotonic(),
            page=state.back_to or "main",
        )
        self._screen = "output"
        return True

    def _open_status_locked(self, warning_id: str) -> bool:
        """Every status row's opener (bound per row with functools.partial
        in the policy table): refuse while the dial is restarting (that
        screen must stay until the reboot lands or times out) and while a
        higher-priority status is already up; otherwise open with a fresh
        clock. A page that is already showing this status is reopened in
        place (same screen, fresh clock). An interrupting status first pops
        whatever secondary screen is up (the warnings card included) and
        wakes a sleeping panel."""
        if self._screen == "restarting":
            return False
        warnings = self._core.warnings
        desc = warnings.descriptor(warning_id)
        if desc is None:
            return False
        showing = self._warning_screen
        showing_desc = warnings.descriptor(showing.warning_id) if showing is not None else None
        if (
            showing_desc is not None and showing.warning_id != warning_id
            and showing_desc.priority > desc.priority
            and warnings.is_active(showing.warning_id)
        ):
            return False
        if desc.interrupting:
            if self._screen != "main":
                self._close_secondary_locked()
            if self._display_sleeping:
                self._wake_locked()
                if self._screen_request == desc.screen:
                    self._screen_request = None
        self._warning_screen = WarningScreenState(warning_id=warning_id, opened_at=time.monotonic())
        self._screen = desc.screen
        return True

    def _open_warnings_locked(self) -> bool:
        """The warnings row's opener: the card of what the bell holds, on
        its first entry. Refused while the dial is restarting or a status
        page is up, and when the bell is empty."""
        if self._screen == "restarting" or self._warning_screen is not None:
            return False
        page = WarningsPageState.open(self._bell(), time.monotonic())
        if page is None:
            return False
        self._warnings_page = page
        self._screen = "warnings"
        return True

    def _open_restarting_locked(self) -> bool:
        """The restarting row's opener: always opens, and drops the warnings
        card's own state on the way (this is the one screen reached directly
        from it, and it never returns there)."""
        self._warning_screen = None
        self._warnings_page = None
        self._restarting = RestartingState(opened_at=time.monotonic())
        self._screen = "restarting"
        return True
