"""dial_display_settings.py — DialDisplay's settings menu and its cards, on
the tiers with round buttons.

A mixin, not a collaborator: these methods share the manager's lock and
state by design, so they stay methods of the one DialDisplay object
(dial_display.py), grouped here to keep each file to one concern. They
read and write these manager fields, all set up in DialDisplay.__init__:

    _core, _overlay_signal, _pressed, _screen,
    _screen_request, _settings, _settings_card, _settings_card_request,
    _wifi_setup_window_end

The menu ("settings") is a list screen of SETTINGS_ROWS, each a label and
what a tap on it opens, drawn with a chevron at every row's right; the PIN
row opens the keypad (dial_display_pin), which closes back to the menu. The
cards ("settings_card") are one screen whose state names a step; the table
of steps (_CARD_STEPS) gives each step its card, as the round warning card
draws it, and where Back goes. The software update card reads the core's
update check at every paint, so a check that lands while it is up shows at
once. Its buttons are card actions like any warning card's (see
_CARD_ACTIONS in dial_display_touch_entries).

The 1.8 inch and compact screens have no menu: their settings button opens
the info page directly.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import logging
import threading
import time
from typing import Callable, NamedTuple

from dial_core_state import (
    UPDATE_CHECK_AVAILABLE,
    UPDATE_CHECK_FAILED,
    UPDATE_CHECK_IDLE,
    UPDATE_CHECK_UP_TO_DATE,
    UpdateCheck,
)
from dial_display_state import (
    ListScreenState,
    SETTINGS_PIN_CHANGED,
    SETTINGS_PIN_FAILED,
    SETTINGS_PIN_SET,
    SETTINGS_RESTART,
    SETTINGS_UPDATE,
    SETTINGS_UPDATE_CONFIRM,
    SETTINGS_WIFI_SETUP,
    SettingsCardState,
    list_state_for,
)
from dial_display_views import ROW_MARK_CHEVRON, ListState
from dial_settings_text import (
    RESTART_CONFIRM_TITLE,
    SETTINGS_INFO_TEXT,
    SETTINGS_PIN_TEXT,
    SETTINGS_RESTART_TEXT,
    SETTINGS_TITLE,
    SETTINGS_UPDATE_TEXT,
    SETTINGS_WIFI_SETUP_TEXT,
    UPDATE_AVAILABLE_TEXT,
    UPDATE_CARD_TITLE,
    UPDATE_CHECK_BUTTON_TEXT,
    UPDATE_CONFIRM_BUTTON_TEXT,
    UPDATE_CONFIRM_TEXT,
    UPDATE_CONFIRM_TITLE,
    UPDATE_STARTING_TEXT,
    UPDATE_STATUS_TEXT,
    UPDATE_TO_BUTTON_TEXT,
    WIFI_SETUP_BUSY_TEXT,
    WIFI_SETUP_CONFIRM_TEXT,
    WIFI_SETUP_CONFIRM_TITLE,
    WIFI_SETUP_CONTINUE_TEXT,
    WIFI_SETUP_FAILED_TEXT,
    WIFI_SETUP_STARTING_TEXT,
    update_refused_line,
    update_version_line,
)
from dial_warning_page import Card
from dial_warning_text import CLOSE_TEXT, RESTART_TEXT
from dial_pin_text import (
    DIAL_PIN_CHANGED_TEXT,
    DIAL_PIN_DONE_TEXT,
    DIAL_PIN_SAVE_FAILED_DETAIL,
    DIAL_PIN_SAVE_FAILED_TEXT,
    DIAL_PIN_SET_DONE_TEXT,
)
from dial_core_effects import UpdateRefusedEffect, WifiSetupOutcomeEffect
from dial_network import CONTROL_BUSY, CONTROL_OK
from dial_warnings import (
    ACTION_BACK, ACTION_CHECK, ACTION_DONE, ACTION_RESTART, ACTION_UPDATE, ACTION_UPDATE_NOW, ACTION_WIFI_SETUP,
)

# How long a Continue the watcher accepted waits for the setup screen to take
# the card's place before the card says it did not happen.
WIFI_SETUP_START_WINDOW_S = 60.0


# ---- the menu ---------------------------------------------------------------

class SettingsRow(NamedTuple):
    """One row of the settings menu: its label, and what a tap on it opens
    (called with the display, on the touch thread)."""
    label: str
    opens: Callable


def _open_info(display) -> None:
    display.open_info()


def _open_update(display) -> None:
    # The core refuses a check while one runs or the last is recent enough
    # to reuse; either way the card shows what it holds.
    display._ask_for_settings_card(SETTINGS_UPDATE)
    display._core.check_for_update()


def _open_pin(display) -> None:
    # The keypad, to change the dial's PIN or set one (see dial_display_pin).
    display.open_dial_pin()


def _open_wifi_setup(display) -> None:
    display._ask_for_settings_card(SETTINGS_WIFI_SETUP)


def _open_restart(display) -> None:
    display._ask_for_settings_card(SETTINGS_RESTART)


# The menu, top to bottom.
SETTINGS_ROWS = (
    SettingsRow(SETTINGS_INFO_TEXT, _open_info),
    SettingsRow(SETTINGS_UPDATE_TEXT, _open_update),
    SettingsRow(SETTINGS_PIN_TEXT, _open_pin),
    SettingsRow(SETTINGS_WIFI_SETUP_TEXT, _open_wifi_setup),
    SettingsRow(SETTINGS_RESTART_TEXT, _open_restart),
)


# ---- the cards --------------------------------------------------------------

class _CardRequest(NamedTuple):
    """A settings card asked for on the touch thread (or by the update
    start's worker), for the opener to put up: the step, the note, whether
    a start is on its way, and whether it only replaces the card already up
    (a step on the same card) rather than opening one."""
    step: str
    note: str
    starting: bool
    in_place: bool


# The update card's one wide button for each state of the update check, as
# (label, action); the label may name the candidate. None while a check runs.
_UPDATE_BUTTONS = {
    UPDATE_CHECK_IDLE: (UPDATE_CHECK_BUTTON_TEXT, ACTION_CHECK),
    UPDATE_CHECK_UP_TO_DATE: (UPDATE_CHECK_BUTTON_TEXT, ACTION_CHECK),
    UPDATE_CHECK_FAILED: (UPDATE_CHECK_BUTTON_TEXT, ACTION_CHECK),
    UPDATE_CHECK_AVAILABLE: (UPDATE_TO_BUTTON_TEXT, ACTION_UPDATE),
}
_BACK = (CLOSE_TEXT, ACTION_BACK)


def _card(title: str, message: str, buttons: tuple, detail: str = "", severity: str = "",
          busy: bool = False) -> Card:
    return Card(title=title, message=message, source="", percent=None, buttons=buttons, detail=detail,
                severity=severity, busy=busy)


def _update_status(check: UpdateCheck) -> str:
    """The update card's status line for *check*."""
    if check.state == UPDATE_CHECK_AVAILABLE:
        return UPDATE_AVAILABLE_TEXT.format(version=check.candidate)
    return UPDATE_STATUS_TEXT.get(check.state, "")


def update_card(state: SettingsCardState, check: UpdateCheck) -> Card:
    """The software update card: the status line (or the note a refused
    start left, in the warning colour, or that a start is on its way), the
    installed version and channel under it, the round X and one wide
    button for what can be done next."""
    if state.starting:
        status, button = UPDATE_STARTING_TEXT, None
    else:
        status = state.note or _update_status(check)
        button = _UPDATE_BUTTONS.get(check.state)
    buttons = (_BACK,)
    if button is not None:
        buttons += ((button[0].format(version=check.candidate), button[1]),)
    return _card(UPDATE_CARD_TITLE, status, buttons, detail=update_version_line(check.installed, check.channel),
                 severity="warning" if state.note and not state.starting else "")


def update_confirm_card(state: SettingsCardState, check: UpdateCheck) -> Card:
    """The update's confirmation, on the same card."""
    return _card(UPDATE_CONFIRM_TITLE, UPDATE_CONFIRM_TEXT, (_BACK, (UPDATE_CONFIRM_BUTTON_TEXT, ACTION_UPDATE_NOW)))


def wifi_setup_card(state: SettingsCardState, check: UpdateCheck) -> Card:
    """The Wi-Fi setup confirmation: the question (or what the request is
    doing, or the note a refused one left, in the warning colour), the round X
    and one wide Continue. While the request is on its way the card has no
    buttons at all: the dial is about to leave the network, and there is
    nothing a tap could sensibly undo."""
    if state.starting:
        return _card(WIFI_SETUP_STARTING_TEXT, "", (), busy=True)
    return _card(WIFI_SETUP_CONFIRM_TITLE, state.note or WIFI_SETUP_CONFIRM_TEXT,
                 (_BACK, (WIFI_SETUP_CONTINUE_TEXT, ACTION_WIFI_SETUP)), severity="warning" if state.note else "")


def restart_card(state: SettingsCardState, check: UpdateCheck) -> Card:
    """The restart's confirmation: Restart runs the warning cards' restart."""
    return _card(RESTART_CONFIRM_TITLE, "", (_BACK, (RESTART_TEXT, ACTION_RESTART)))


def _pin_result(title: str, detail: str = "", severity: str = "") -> Callable:
    """The card that ends setting or changing the dial's PIN: what came of
    it, the round X as every settings card has, and one wide Done; both go
    back to the menu."""
    def card(state: SettingsCardState, check: UpdateCheck) -> Card:
        return _card(title, "", (_BACK, (DIAL_PIN_DONE_TEXT, ACTION_DONE)), detail=detail, severity=severity)
    return card


class CardStep(NamedTuple):
    """One step of the settings cards: its card, built from the card's state
    and the core's update check, and the step Back goes to on the same card
    (None: back to the menu)."""
    card: Callable
    back: "str | None"


_CARD_STEPS = {
    SETTINGS_UPDATE: CardStep(update_card, None),
    SETTINGS_UPDATE_CONFIRM: CardStep(update_confirm_card, SETTINGS_UPDATE),
    SETTINGS_RESTART: CardStep(restart_card, None),
    SETTINGS_WIFI_SETUP: CardStep(wifi_setup_card, None),
    SETTINGS_PIN_CHANGED: CardStep(_pin_result(DIAL_PIN_CHANGED_TEXT), None),
    SETTINGS_PIN_SET: CardStep(_pin_result(DIAL_PIN_SET_DONE_TEXT), None),
    SETTINGS_PIN_FAILED: CardStep(_pin_result(DIAL_PIN_SAVE_FAILED_TEXT, DIAL_PIN_SAVE_FAILED_DETAIL, "warning"), None),
}


class _SettingsMixin:
    # ---------------------------------------------------------------------------
    # 11. The settings menu and its cards
    #
    # Thread: touch (the taps), repaint (the effects drain, the Wi-Fi setup window timer, the openers
    # and painters, under self._lock). The update start's worker and the network helper's thread post
    # their outcomes to the core's effects queue and write nothing here.
    # Owns: _settings, _settings_card, _settings_card_request, _wifi_setup_window_end
    #
    # Only the touch thread and the repaint thread ask for a card (_settings_card_request, a plain
    # write) and the opener puts it up, as every other request. The repaint thread leaves a request
    # that names another screen alone, so a Back tapped as an outcome lands is not lost.
    # ---------------------------------------------------------------------------

    def open_settings(self) -> None:
        """Touch-thread entry (the idle screen's IDLE_SETTINGS tap): the
        settings menu on the tiers with round buttons, the info page
        elsewhere. Plain writes and a signal."""
        if not self._settings_tier():
            self.open_info()
            return
        self._screen_request = "settings"
        self._overlay_signal.set()

    def settings_row_tap(self, index: int) -> None:
        """Touch-thread entry (a LIST_ROW tap on the settings menu): open
        what the tapped row opens. A stale index is ignored and the menu
        stays. Plain reads."""
        state = self._settings
        if state is None:
            return
        page_rows = self._current_page_rows(state)
        if 0 <= index < len(page_rows):
            page_rows[index].opens(self)

    def _settings_tier(self) -> bool:
        """Whether this panel has the settings menu: the tiers with round
        buttons. Plain-arithmetic read, safe from any thread."""
        return self._layout_metrics().round_buttons

    def _ask_for_settings_card(self, step: str, note: str = "", starting: bool = False,
                               in_place: bool = False) -> None:
        """Ask for the settings card at *step*. Lock-free, like the other
        requests."""
        self._settings_card_request = _CardRequest(step, note, starting, in_place)
        self._screen_request = "settings_card"
        self._overlay_signal.set()

    # ---- the cards' actions (touch thread, from card_button_tap) ----

    def _settings_card_back(self) -> None:
        """Back: a confirmation to the card it asked from, a card to the
        menu."""
        state = self._settings_card
        back = _CARD_STEPS[state.step].back if state is not None else None
        if back is None:
            self._screen_request = "settings"
        else:
            self._ask_for_settings_card(back, in_place=True)

    def _settings_check(self) -> None:
        """Check for update: ask the core (which refuses while one runs or
        the last is fresh) and drop any note the card shows."""
        self._ask_for_settings_card(SETTINGS_UPDATE, in_place=True)
        self._core.check_for_update()

    def _settings_update_confirm(self) -> None:
        """Update to X: ask first, on the same card."""
        self._ask_for_settings_card(SETTINGS_UPDATE_CONFIRM, in_place=True)

    def _settings_update_start(self) -> None:
        """Update: start it on a short-lived thread (the core's start can
        take a few seconds, never on this one), showing that it is on its
        way meanwhile."""
        self._ask_for_settings_card(SETTINGS_UPDATE, starting=True, in_place=True)
        threading.Thread(target=self._run_update_start, daemon=True, name="dial-update-start").start()

    def _settings_wifi_setup_start(self) -> None:
        """Continue on the Wi-Fi setup card: ask the watcher for its setup
        hotspot (the core does it on a short-lived thread, never on this one),
        showing that it is on its way meanwhile. The setup screen takes the
        card's place when the poller sees the hotspot."""
        self._ask_for_settings_card(SETTINGS_WIFI_SETUP, starting=True, in_place=True)
        if not self._core.request_wifi_setup(self._on_wifi_setup_outcome):
            self._wifi_setup_note(WIFI_SETUP_BUSY_TEXT)

    # ---- outcomes from other threads, and the repaint thread's use of them ----

    def _on_wifi_setup_outcome(self, outcome: str) -> None:
        """How the request for the setup hotspot came to, from the network
        helper's thread with no lock held. Posted to the core's effects queue
        and nothing else: the repaint thread reads it (_apply_wifi_setup_outcome)
        and is the one that touches the screen's requests. Never raises."""
        self._core.post_effect(WifiSetupOutcomeEffect(outcome))

    def _apply_wifi_setup_outcome(self, outcome: str) -> None:
        """Repaint thread, from the effects drain. Queued: wait for the setup
        screen, and say it did not happen if it has not come in
        WIFI_SETUP_START_WINDOW_S (the _wifi_setup_window timer row).
        Otherwise say why now. Lock-free."""
        if outcome == CONTROL_OK:
            self._wifi_setup_window_end = time.monotonic() + WIFI_SETUP_START_WINDOW_S
            return
        self._wifi_setup_note(WIFI_SETUP_BUSY_TEXT if outcome == CONTROL_BUSY else WIFI_SETUP_FAILED_TEXT)

    def _wifi_setup_window_deadline(self) -> "float | None":
        """When the wait for the setup screen runs out; None when no queued
        request is waiting. Plain read."""
        return self._wifi_setup_window_end

    def _wifi_setup_window_fire(self) -> None:
        """The timer row's work: once the window has run out, end it and say
        the setup did not start, if the card is still waiting. Repaint thread."""
        end = self._wifi_setup_window_end
        if end is not None and time.monotonic() >= end:
            self._wifi_setup_window_end = None
            self._wifi_setup_note(WIFI_SETUP_FAILED_TEXT)

    def _wifi_setup_note(self, note: str) -> None:
        """Leave *note* on the Wi-Fi setup card, if that card is still showing
        a request on its way (it is not once the setup screen, or the person,
        has moved on). Repaint thread; plain reads and one request write."""
        if self._settings_card_in_play(SETTINGS_WIFI_SETUP):
            self._wifi_setup_window_end = None
            self._ask_for_settings_card(SETTINGS_WIFI_SETUP, note=note, in_place=True)

    def _settings_card_in_play(self, step: str) -> bool:
        """Whether the settings card at *step* is the one up (or just asked
        for) and showing a request on its way. A pending request for any
        other screen (the person tapped Back) says they have moved on, so the
        answer is no and their request stands. Plain reads."""
        pending = self._screen_request
        if pending is not None and pending != "settings_card":
            return False
        request = self._settings_card_request
        if pending is not None and request is not None:
            return request.step == step and request.starting
        shown = self._settings_card
        return self._screen == "settings_card" and shown is not None and shown.step == step and shown.starting

    def _run_update_start(self) -> None:
        """Start the update, on the worker thread. Once it runs the core's
        Updating card takes over the screen by itself; a refusal is posted to
        the core's effects queue for the repaint thread to put on the card
        (_apply_update_refused). Never raises."""
        try:
            result = self._core.start_update()
            accepted, reason = result.accepted, result.reason or ""
        except Exception:
            logging.debug("dial display: update start raised", exc_info=True)
            accepted, reason = False, ""
        if not accepted:
            self._core.post_effect(UpdateRefusedEffect(reason))

    def _apply_update_refused(self, reason: str) -> None:
        """Repaint thread, from the effects drain: leave the refusal's line
        on the update card, while that card is still waiting on the start.
        Lock-free."""
        if self._settings_card_in_play(SETTINGS_UPDATE):
            self._ask_for_settings_card(SETTINGS_UPDATE, note=update_refused_line(reason), in_place=True)

    # ---- repaint thread ----

    def _open_settings_locked(self) -> bool:
        """The menu's opener: at the top with a fresh clock. Caller holds
        self._lock."""
        self._settings = ListScreenState(rows=SETTINGS_ROWS, first=0, opened_at=time.monotonic())
        self._screen = "settings"
        return True

    def _open_settings_card_locked(self) -> bool:
        """The cards' opener: put up the card last asked for, with a fresh
        clock. A step on the same card (in_place) is refused once that card
        has gone. Caller holds self._lock."""
        request, self._settings_card_request = self._settings_card_request, None
        if request is None or (request.in_place and self._screen != "settings_card"):
            return False
        self._settings_card = SettingsCardState(
            step=request.step, note=request.note, starting=request.starting, opened_at=time.monotonic(),
        )
        self._screen = "settings_card"
        return True

    def _settings_card_shown(self) -> "Card | None":
        """The settings card on screen, from its state and the core's latest
        update check; None when none is up. Plain reads."""
        state = self._settings_card
        if state is None:
            return None
        return _CARD_STEPS[state.step].card(state, self._core.snapshot().update_check)

    def _build_settings_list_state_locked(self, metrics) -> ListState:
        """The compositor's ListState for the menu: its rows by label, each
        with a chevron, on the plain chassis as the info page is. Caller
        holds self._lock."""
        state = self._settings
        list_state = list_state_for(
            state, metrics.rows_per_page, "", lambda row: (row.label, False), pressed=self._pressed,
            scroll_pos=self._list_scroll_pos_locked(state),
        )
        return dataclasses.replace(list_state, title=SETTINGS_TITLE, plain_background=True,
                                   row_mark=ROW_MARK_CHEVRON)
