"""The settings menu on the tiers with round buttons: its rows and their
chevrons, where back goes, the software update card for each state of the
core's update check, its confirmation and the start off the touch thread,
the restart confirmation, the card actions, and the touch zones matching the
drawn buttons. The 1.8 inch and compact screens keep their settings button
opening the info page.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import sys
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("PIL.Image", reason="Pillow not installed")

REPO_ROOT = Path(__file__).parent.parent
for _p in (str(REPO_ROOT / "dial"), str(REPO_ROOT / "core")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dial_button_layout as bl
import dial_display_round_frames as round_frames
import dial_display_settings as settings
import dial_display_state as dds
from dial_display_support import BUSY_DOT_STEP_S
from dial_core_state import (
    UPDATE_CHECK_AVAILABLE, UPDATE_CHECK_CHECKING, UPDATE_CHECK_FAILED, UPDATE_CHECK_IDLE,
    UPDATE_CHECK_UP_TO_DATE, ActionResult, UpdateCheck,
)
from dial_display_views import ROW_MARK_CHEVRON, ROW_MARK_NONE, ROW_MARK_PLAY, WarningView
from dial_display_test_support import size_metrics
from dial_settings_text import (
    RESTART_CONFIRM_TITLE, SETTINGS_TITLE, UPDATE_CARD_TITLE, UPDATE_CONFIRM_TEXT, UPDATE_CONFIRM_TITLE,
    UPDATE_STARTING_TEXT,
)
from dial_test_support import FakeBackend, make_display
from dial_touch_layout import GEOMETRY_CARD_ROLES, GEOMETRY_LIST, TouchZone, hit_test, zone_rects_for
from dial_touch_surfaces import SURFACE_CARD_ROLES, SURFACE_INFO, SURFACE_SETTINGS
from dial_warning_page import card_roles
from dial_warnings import (
    ACTION_BACK, ACTION_CHECK, ACTION_RESTART, ACTION_UPDATE, ACTION_UPDATE_NOW, ACTION_WIFI_SETUP,
    ACTION_WIFI_SETUP_CANCEL,
)
from dial_test_support import metrics_at  # noqa: E402

RICH = metrics_at(320, 240, 0.1778, "medium")
CHECKED = UpdateCheck(UPDATE_CHECK_UP_TO_DATE, "0.8.0", "0.8.0", "stable", 100.0)
AVAILABLE = UpdateCheck(UPDATE_CHECK_AVAILABLE, "0.8.0", "0.8.1", "stable", 100.0)


def _display(tier="rich"):
    """An enabled display on the given tier, on the idle main screen."""
    if tier == "rich":
        fb = FakeBackend()
        fb.width, fb.height = 320, 240
        display, fb, gt = make_display(screen_type="ili9341_320x240", backend=fb, targets=[])
    elif tier == "compact":
        fb = FakeBackend()
        fb.width, fb.height = 240, 240
        display, fb, gt = make_display(screen_type="st7789_240x240", backend=fb, targets=[])
    else:
        # The 1.8 inch 160x128 panel, which can only draw the tiny layout.
        fb = FakeBackend()
        fb.width, fb.height = 160, 128
        display, fb, gt = make_display(screen_type="st7735s_160x128", backend=fb, targets=[])
    display.enable()
    return display


def _apply(display):
    with display._lock:
        display._apply_screen_requests_locked()


def _set_check(display, check):
    def mutate(state):
        state.update_check = check
    display.core._publish(mutate)


def _menu(display):
    display.open_settings()
    _apply(display)
    assert display._screen == "settings"
    return display


def _tap_row(display, label, check=ActionResult(True)):
    """Tap the menu row *label*; returns the mocked check_for_update."""
    index = [row.label for row in settings.SETTINGS_ROWS].index(label)
    per_page = display._rows_per_page()
    while index >= display._settings.first + per_page:      # the menu scrolls past its first page
        display.list_page(1)
        _apply(display)
    index -= display._settings.first
    with patch.object(display.core, "check_for_update", return_value=check) as asked:
        display.settings_row_tap(index)
    _apply(display)
    return asked


def _update_card(display, check=CHECKED):
    _set_check(display, check)
    _tap_row(_menu(display), "Software update")
    assert display._screen == "settings_card"
    return display


def _card(display):
    """The settings card the next paint draws."""
    return display._screen_card()


def _tap(display, zone):
    display.card_button_tap(zone)
    _apply(display)


# ---------------------------------------------------------------------------
# The menu
# ---------------------------------------------------------------------------

class TestMenu:
    def test_the_rows_in_order(self):
        assert [row.label for row in settings.SETTINGS_ROWS] == [
            "Info", "Software update", "Change or set PIN", "Wi-Fi setup", "Restart"]

    def test_the_settings_button_opens_the_menu(self):
        display = _menu(_display())
        assert display.touch_surface().surface == SURFACE_SETTINGS

    def test_the_menu_draws_its_rows_with_chevrons_on_the_plain_chassis(self):
        display = _menu(_display())
        with display._lock:
            state = display._build_settings_list_state_locked(display._layout_metrics())
        assert state.rows == (("Info", False), ("Software update", False), ("Change or set PIN", False),
                              ("Wi-Fi setup", False))
        assert state.title == SETTINGS_TITLE
        assert state.row_mark == ROW_MARK_CHEVRON and state.plain_background
        assert not state.has_prev and state.has_next     # five rows, four to a page

    def test_the_menu_paints(self):
        display = _menu(_display())
        with patch.object(display._compositor, "compose_list", wraps=display._compositor.compose_list) as compose:
            with display._lock:
                display._repaint_current_locked()
        state = compose.call_args[0][2]
        assert state.title == SETTINGS_TITLE and state.row_mark == ROW_MARK_CHEVRON

    def test_the_other_lists_keep_their_marks(self):
        display = _display()
        with display._lock:
            picker = display._build_row_list_state_locked("picker", 320, 240, metrics=RICH)
            selector = display._build_row_list_state_locked("selector", 320, 240, metrics=RICH)
        assert picker.row_mark == ROW_MARK_PLAY and selector.row_mark == ROW_MARK_NONE

    def test_the_menu_body_carries_the_chevron_mark(self):
        display = _menu(_display())
        with display._lock:
            state = display._build_settings_list_state_locked(display._layout_metrics())
        body = round_frames.list_frame(state, 320, 240, RICH, None).body
        assert body.mark == ROW_MARK_CHEVRON and body.title == SETTINGS_TITLE

    def test_each_drawn_row_is_its_touch_row(self):
        _, _, rows = bl.list_rows(320, RICH)
        for i, rect in enumerate(rows[:len(settings.SETTINGS_ROWS)]):
            entry = hit_test(GEOMETRY_LIST, (rect[0] + rect[2]) // 2, (rect[1] + rect[3]) // 2, 320, 240,
                             metrics=RICH)
            assert entry.zone == TouchZone.LIST_ROW and entry.index == i

    def test_x_closes_to_main(self):
        display = _menu(_display())
        display.close_list()
        _apply(display)
        assert display._screen == "main" and display._settings is None

    def test_a_stale_row_does_nothing(self):
        display = _menu(_display())
        display.settings_row_tap(7)
        _apply(display)
        assert display._screen == "settings"

    def test_the_menu_holds_off_sleep_and_times_out(self):
        policy = _display()._policy_of("settings")
        assert policy.defers_sleep and policy.paged and policy.back_to == "main"
        assert policy.inactivity_timeout_s is not None


class TestPinRow:
    def _service(self, pin):
        service = MagicMock()
        service.pin_set.return_value = bool(pin)
        service.wait.return_value = (0, None)
        service.panel_can_type.return_value = True
        return service

    @pytest.mark.parametrize("pin,purpose", [("1357", dds.PIN_DIAL_CHANGE), ("", dds.PIN_DIAL_SET)])
    def test_the_row_opens_the_keypad_for_the_dial_pin(self, pin, purpose):
        display = _menu(_display())
        display.set_pin_service(self._service(pin))
        _tap_row(display, "Change or set PIN")
        assert display._screen == "pin" and display._pin.purpose == purpose
        display.pin_close()
        _apply(display)
        assert display._screen == "settings"

    def test_without_a_pin_service_the_menu_stays(self):
        display = _menu(_display())
        _tap_row(display, "Change or set PIN")
        assert display._screen == "settings" and display._pin is None


class TestInfo:
    def test_info_opens_from_the_menu_and_goes_back_to_it(self):
        display = _menu(_display())
        _tap_row(display, "Info")
        assert display._screen == "info"
        assert display.touch_surface().surface == SURFACE_INFO
        display.close_list()
        _apply(display)
        assert display._screen == "settings"

    @pytest.mark.parametrize("tier", ["tiny_5x4", "compact"])
    def test_the_other_tiers_open_info_directly_and_go_back_to_main(self, tier):
        display = _display(tier)
        assert not display._settings_tier()
        display.open_settings()
        _apply(display)
        assert display._screen == "info" and display._settings is None
        display.close_list()
        _apply(display)
        assert display._screen == "main"

    @pytest.mark.parametrize("tier", ["tiny_5x4", "compact"])
    def test_the_other_tiers_draw_their_lists_as_before(self, tier):
        display = _display(tier)
        with display._lock:
            picker = display._build_row_list_state_locked("picker", 320, 240, metrics=display._layout_metrics())
            info = display._build_info_list_state_locked(320, 240, metrics=display._layout_metrics())
        assert picker.row_mark == ROW_MARK_PLAY and info.row_mark == ROW_MARK_NONE


# ---------------------------------------------------------------------------
# The software update card
# ---------------------------------------------------------------------------

def _state(**kw):
    return dds.SettingsCardState(**{"step": dds.SETTINGS_UPDATE, "note": "", "starting": False,
                                    "opened_at": 0.0, **kw})


class TestUpdateCardText:
    @pytest.mark.parametrize("check,status,button", [
        (UpdateCheck(UPDATE_CHECK_CHECKING, "0.8.0", "", "stable"), "Checking...", None),
        (CHECKED, "Up to date", ("Check for update", ACTION_CHECK)),
        (AVAILABLE, "0.8.1 is available", ("Update to 0.8.1", ACTION_UPDATE)),
        (UpdateCheck(UPDATE_CHECK_FAILED, "0.8.0", "", "beta"), "Could not check", ("Check for update", ACTION_CHECK)),
        (UpdateCheck(UPDATE_CHECK_IDLE), "", ("Check for update", ACTION_CHECK)),
    ])
    def test_each_state_of_the_check(self, check, status, button):
        card = settings.update_card(_state(), check)
        assert card.title == UPDATE_CARD_TITLE and card.message == status
        assert card.buttons[0][1] == ACTION_BACK
        assert card.buttons[1:] == ((button,) if button else ())
        assert card.source == "" and card.severity == ""

    def test_the_version_and_channel(self):
        assert settings.update_card(_state(), CHECKED).detail == "Version 0.8.0, stable"
        failed = UpdateCheck(UPDATE_CHECK_FAILED, "0.8.0-beta.2", "", "beta")
        assert settings.update_card(_state(), failed).detail == "Version 0.8.0-beta.2, beta"

    def test_no_version_line_before_a_check_has_said(self):
        assert settings.update_card(_state(), UpdateCheck(UPDATE_CHECK_CHECKING)).detail == ""

    def test_a_refusal_line_replaces_the_status_in_the_warning_colour(self):
        card = settings.update_card(_state(note="Try again in a moment"), AVAILABLE)
        assert card.message == "Try again in a moment" and card.severity == "warning"
        assert card.buttons[1] == ("Update to 0.8.1", ACTION_UPDATE)

    def test_a_start_on_its_way_offers_no_button(self):
        card = settings.update_card(_state(starting=True), AVAILABLE)
        assert card.message == UPDATE_STARTING_TEXT and card.buttons == (card.buttons[0],)

    def test_the_confirmation_and_the_restart_card(self):
        confirm = settings.update_confirm_card(_state(step=dds.SETTINGS_UPDATE_CONFIRM), AVAILABLE)
        assert (confirm.title, confirm.message) == (UPDATE_CONFIRM_TITLE, UPDATE_CONFIRM_TEXT)
        assert [a for _, a in confirm.buttons] == [ACTION_BACK, ACTION_UPDATE_NOW]
        assert confirm.buttons[1][0] == "Update"
        restart = settings.restart_card(_state(step=dds.SETTINGS_RESTART), AVAILABLE)
        assert restart.title == RESTART_CONFIRM_TITLE
        assert restart.buttons[1] == ("Restart", ACTION_RESTART)

    def test_back_draws_as_the_round_x(self):
        assert card_roles(settings.update_card(_state(), UpdateCheck(UPDATE_CHECK_CHECKING)).buttons) == "c"
        assert card_roles(settings.update_card(_state(), CHECKED).buttons) == "ca"


class TestUpdateCard:
    def test_opening_asks_the_core_for_a_check(self):
        display = _menu(_display())
        asked = _tap_row(display, "Software update")
        asked.assert_called_once_with()
        assert display._screen == "settings_card" and display._settings_card.step == dds.SETTINGS_UPDATE

    @pytest.mark.parametrize("reason", ["fresh", "checking"])
    def test_a_refused_check_still_opens_the_card(self, reason):
        display = _menu(_display())
        _tap_row(display, "Software update", check=ActionResult(False, reason))
        assert display._screen == "settings_card"

    def test_a_check_with_no_reusable_result_starts_on_the_real_core(self):
        display = _menu(_display())
        with patch.object(display.core._io, "spawn_check") as spawn:
            display.settings_row_tap(1)
        spawn.assert_called_once()
        assert display.core.snapshot().update_check.state == UPDATE_CHECK_CHECKING

    def test_the_card_follows_the_check(self):
        display = _update_card(_display(), UpdateCheck(UPDATE_CHECK_CHECKING, "0.8.0", "", "stable"))
        assert _card(display).message == "Checking..."
        display._apply_pending_snapshot()
        display._overlay_signal.clear()
        _set_check(display, AVAILABLE)
        display._apply_pending_snapshot()
        assert display._overlay_signal.is_set()
        assert _card(display).message == "0.8.1 is available"

    def test_a_check_elsewhere_does_not_repaint_another_screen(self):
        display = _menu(_display())
        display._apply_pending_snapshot()
        display._overlay_signal.clear()
        _set_check(display, AVAILABLE)
        display._apply_pending_snapshot()
        assert not display._overlay_signal.is_set()

    def test_the_card_paints_as_a_round_card(self):
        display = _update_card(_display(), AVAILABLE)
        with patch.object(display._compositor, "compose_warning",
                          wraps=display._compositor.compose_warning) as compose:
            with display._lock:
                display._repaint_current_locked()
        view = compose.call_args[0][2]
        assert view.title == UPDATE_CARD_TITLE and view.message == "0.8.1 is available"
        assert view.actions == (ACTION_BACK, ACTION_UPDATE) and view.source == ""

    def test_the_touch_surface_is_the_card_for_its_buttons(self):
        display = _update_card(_display(), AVAILABLE)
        assert display.touch_surface().surface == SURFACE_CARD_ROLES["ca"]
        _set_check(display, UpdateCheck(UPDATE_CHECK_CHECKING, "0.8.0", "0.8.1", "stable"))
        assert display.touch_surface().surface == SURFACE_CARD_ROLES["c"]

    def test_check_for_update_asks_again_and_drops_a_note(self):
        display = _update_card(_display(), CHECKED)
        display._settings_card = dataclasses.replace(display._settings_card, note="Try again in a moment")
        with patch.object(display.core, "check_for_update", return_value=ActionResult(True)) as asked:
            _tap(display, TouchZone.CARD_ACTION)
        asked.assert_called_once_with()
        assert display._screen == "settings_card" and display._settings_card.note == ""

    def test_x_goes_back_to_the_menu(self):
        display = _update_card(_display())
        _tap(display, TouchZone.CARD_CLOSE)
        assert display._screen == "settings" and display._settings_card is None

    def test_the_card_waits_longer_than_a_list_and_holds_off_sleep(self):
        display = _display()
        card, menu = display._policy_of("settings_card"), display._policy_of("settings")
        assert card.inactivity_timeout_s > menu.inactivity_timeout_s
        assert card.defers_sleep and card.touch_extends_timeout and card.transient

    def test_timing_out_goes_to_main(self):
        display = _update_card(_display())
        with patch("time.monotonic", return_value=time.monotonic() + 61):
            display._check_secondary_timeout()
        assert display._screen == "main"

    def test_an_update_starting_elsewhere_takes_over(self):
        display = _update_card(_display())
        display.core.warnings.set_active("update", reading=None)
        with display._lock:
            assert display._open_status_locked("update")
        assert display._screen == "update" and display._settings_card is None


class TestUpdateConfirmAndStart:
    def _confirm(self):
        display = _update_card(_display(), AVAILABLE)
        _tap(display, TouchZone.CARD_ACTION)
        assert display._settings_card.step == dds.SETTINGS_UPDATE_CONFIRM
        return display

    def test_update_to_asks_first_on_the_same_card(self):
        display = self._confirm()
        card = _card(display)
        assert (card.title, card.message) == (UPDATE_CONFIRM_TITLE, UPDATE_CONFIRM_TEXT)
        assert display.touch_surface().surface == SURFACE_CARD_ROLES["ca"]

    def test_x_on_the_confirmation_goes_back_to_the_update_card(self):
        display = self._confirm()
        _tap(display, TouchZone.CARD_CLOSE)
        assert display._screen == "settings_card" and display._settings_card.step == dds.SETTINGS_UPDATE

    def _start(self, display, result):
        """Tap Update with the core's start answering *result*; returns the
        thread the start ran on."""
        ran_on = []
        done = threading.Event()

        def start():
            ran_on.append(threading.current_thread())
            done.set()
            return result
        with patch.object(display.core, "start_update", side_effect=start):
            display.card_button_tap(TouchZone.CARD_ACTION)
            assert done.wait(2)
            for t in threading.enumerate():
                if t.name == "dial-update-start":
                    t.join(2)
        display._drain_effects()
        return ran_on[0]

    def test_update_starts_off_the_touch_thread(self):
        display = self._confirm()
        thread = self._start(display, ActionResult(True))
        assert thread is not threading.current_thread() and thread.name == "dial-update-start"
        _apply(display)
        state = display._settings_card
        assert state.step == dds.SETTINGS_UPDATE and state.starting and state.note == ""
        assert _card(display).message == UPDATE_STARTING_TEXT

    @pytest.mark.parametrize("reason,line", [
        ("in_progress", "An update is already running"),
        ("cooldown", "Try again in a moment"),
        ("scheduler_failed", "Could not start the update"),
        (None, "Could not start the update"),
    ])
    def test_a_refusal_shows_its_line(self, reason, line):
        display = self._confirm()
        _apply(display)
        self._start(display, ActionResult(False, reason))
        _apply(display)
        state = display._settings_card
        assert state.note == line and not state.starting
        card = _card(display)
        assert card.message == line and card.buttons[1] == ("Update to 0.8.1", ACTION_UPDATE)

    def test_a_refusal_after_the_card_has_gone_changes_nothing(self):
        display = self._confirm()
        _apply(display)

        def start():
            display._screen = "main"
            display._screen_request = None
            return ActionResult(False, "cooldown")
        with patch.object(display.core, "start_update", side_effect=start):
            display._run_update_start()
        display._drain_effects()
        assert display._screen_request is None

    def test_a_start_that_raises_is_a_refusal(self):
        display = self._confirm()
        display._ask_for_settings_card(dds.SETTINGS_UPDATE, starting=True, in_place=True)
        with patch.object(display.core, "start_update", side_effect=RuntimeError):
            display._run_update_start()
        display._drain_effects()
        _apply(display)
        assert display._settings_card.note == "Could not start the update"


class TestRestart:
    def _restart_card(self):
        display = _menu(_display())
        _tap_row(display, "Restart")
        assert display._screen == "settings_card" and display._settings_card.step == dds.SETTINGS_RESTART
        return display

    def test_the_confirmation_card(self):
        display = self._restart_card()
        card = _card(display)
        assert card.title == RESTART_CONFIRM_TITLE
        assert display.touch_surface().surface == SURFACE_CARD_ROLES["ca"]

    def test_x_cancels_back_to_the_menu(self):
        display = self._restart_card()
        with patch.object(display.core, "request_dial_reboot") as reboot:
            _tap(display, TouchZone.CARD_CLOSE)
        reboot.assert_not_called()
        assert display._screen == "settings"

    def test_restart_goes_through_the_one_restart_path(self):
        display = self._restart_card()
        with patch.object(display.core, "request_dial_reboot") as reboot:
            _tap(display, TouchZone.CARD_ACTION)
        reboot.assert_called_once_with()
        assert display._screen == "restarting"


class TestWifiSetupRow:
    TITLE, CONFIRM = "Switch to Wi-Fi setup mode", "to change network?"

    def _card_up(self):
        display = _menu(_display())
        _tap_row(display, "Wi-Fi setup")
        assert display._screen == "settings_card" and display._settings_card.step == dds.SETTINGS_WIFI_SETUP
        return display

    def test_the_row_sits_after_the_pin_and_before_restart(self):
        labels = [row.label for row in settings.SETTINGS_ROWS]
        assert labels.index("Change or set PIN") + 1 == labels.index("Wi-Fi setup") == labels.index("Restart") - 1

    def test_the_row_asks_first(self):
        display = self._card_up()
        card = _card(display)
        assert (card.title, card.message) == (self.TITLE, self.CONFIRM)
        assert [action for _, action in card.buttons] == [ACTION_BACK, ACTION_WIFI_SETUP]
        assert card.buttons[1][0] == "Continue" and card.severity == ""
        assert display.touch_surface().surface == SURFACE_CARD_ROLES["ca"]

    def test_x_goes_back_to_the_menu_and_asks_for_nothing(self):
        display = self._card_up()
        with patch.object(display.core, "request_wifi_setup") as asked:
            _tap(display, TouchZone.CARD_CLOSE)
        asked.assert_not_called()
        assert display._screen == "settings"

    def test_continue_asks_the_core_and_shows_it_is_on_its_way(self):
        display = self._card_up()
        with patch.object(display.core, "request_wifi_setup", return_value=True) as asked:
            _tap(display, TouchZone.CARD_ACTION)
        asked.assert_called_once()
        state = display._settings_card
        assert state.step == dds.SETTINGS_WIFI_SETUP and state.starting
        card = _card(display)
        assert (card.title, card.message, card.buttons) == ("Starting Wi-Fi setup mode", "", ())
        assert display._card_surface_of(card) == SURFACE_CARD_ROLES[""]

    def test_a_tap_on_the_starting_card_leaves_it_up(self):
        display = self._card_up()
        with patch.object(display.core, "request_wifi_setup", return_value=True):
            _tap(display, TouchZone.CARD_ACTION)
        _tap(display, TouchZone.CARD_CLOSE)
        assert display._settings_card is not None and display._settings_card.starting

    def test_only_the_starting_card_is_busy(self):
        display = self._card_up()
        assert not _card(display).busy
        with patch.object(display.core, "request_wifi_setup", return_value=True):
            _tap(display, TouchZone.CARD_ACTION)
        assert _card(display).busy
        assert not any(settings.update_card(dds.SettingsCardState(step=dds.SETTINGS_UPDATE, note="", starting=s,
                                                                   opened_at=0.0), CHECKED).busy
                       for s in (False, True))

    def test_the_dots_timer_runs_only_while_the_busy_card_is_up(self):
        display = self._card_up()
        display._overlay_signal.clear()
        assert display._busy_dots_deadline() is None
        display.fire_timer_for_tests("busy_dots")
        assert not display._overlay_signal.is_set()
        with patch.object(display.core, "request_wifi_setup", return_value=True):
            _tap(display, TouchZone.CARD_ACTION)
        with patch("dial_display_loop.time.monotonic", return_value=100.0):
            due = display._busy_dots_deadline()
        assert 100.0 < due <= 100.0 + BUSY_DOT_STEP_S + 0.01
        display.fire_timer_for_tests("busy_dots")
        assert display._overlay_signal.is_set()
        display._settings_card = None
        display._screen = "main"
        assert display._busy_dots_deadline() is None

    def test_the_dots_step_once_a_second(self):
        from dial_display_support import busy_dot
        assert BUSY_DOT_STEP_S == 1.0
        assert [busy_dot(t) for t in (0.1, 1.1, 2.1, 3.1)] == [0, 1, 2, 0]

    def test_the_painted_dot_follows_the_displays_clock(self):
        display = self._card_up()
        with patch.object(display.core, "request_wifi_setup", return_value=True):
            _tap(display, TouchZone.CARD_ACTION)
        views = []
        compose = display._compositor.compose_warning
        with patch.object(display._compositor, "compose_warning",
                          side_effect=lambda *a, **k: views.append(k.get("view", a[2] if len(a) > 2 else None))
                          or compose(*a, **k)):
            for now in (102.17, 103.17, 104.17, 105.17):
                with patch("dial_display_painters.time.monotonic", return_value=now):
                    with display._lock:
                        display._display_card_locked()
        lit = [v.dot_lit for v in views]
        assert len(lit) == 4 and sorted(set(lit[:3])) == [0, 1, 2] and lit[3] == lit[0]

    def test_the_dots_render_with_one_bright_at_each_phase(self):
        from PIL import ImageChops
        from dial_display_compositor import DialDisplayCompositor
        frames = []
        for lit in range(3):
            view = WarningView(title="Starting Wi-Fi setup mode", dot_lit=lit)
            frames.append(DialDisplayCompositor().compose_warning(320, 240, view, rotate=False, bgr=False,
                                                                  metrics=RICH).convert("RGB"))
        box = ImageChops.difference(frames[0], frames[1]).getbbox()
        assert box is not None
        # Only the dots' strip changes between phases, and it is under the text.
        assert ImageChops.difference(frames[0], frames[2]).getbbox()[1] == box[1]
        assert box[3] - box[1] <= bl.px(RICH, 8)
        y, gap = (box[1] + box[3]) // 2, bl.px(RICH, 14)
        for lit, frame in enumerate(frames):
            levels = [frame.getpixel((160 + (i - 1) * gap, y))[0] for i in range(3)]
            assert levels[lit] == 255
            assert all(v == 80 for i, v in enumerate(levels) if i != lit), levels
        # The text sits above the dots, and a card without them draws none.
        plain = DialDisplayCompositor().compose_warning(320, 240, WarningView(title="Starting Wi-Fi setup mode"),
                                                        rotate=False, bgr=False, metrics=RICH).convert("RGB")
        assert ImageChops.difference(plain, frames[0]).getbbox() is not None
        assert [plain.getpixel((160 + (i - 1) * gap, y))[0] for i in range(3)] == [plain.getpixel((160, y))[0]] * 3

    def test_continue_never_does_network_io_on_the_touch_thread(self):
        display = self._card_up()
        with patch("dial_network._loopback") as loopback, patch("dial_network.threading.Thread") as thread_cls:
            _tap(display, TouchZone.CARD_ACTION)
        loopback.assert_not_called()
        assert thread_cls.call_args.kwargs["name"] == "dial-wifi-control"

    def test_the_request_is_the_dial_networks_own_helper(self):
        display = self._card_up()
        with patch.object(display.core, "_wifi_setup", return_value=True) as asked:
            _tap(display, TouchZone.CARD_ACTION)
        assert asked.call_args.args[0] == display._on_wifi_setup_outcome

    @pytest.mark.parametrize("outcome,line", [
        ("busy", "Network busy. Try again in a moment."),
        ("failed", "Could not start Wi-Fi setup."),
    ])
    def test_a_refusal_shows_its_line_and_continue_comes_back(self, outcome, line):
        display = self._card_up()
        with patch.object(display.core, "request_wifi_setup", return_value=True):
            _tap(display, TouchZone.CARD_ACTION)
        display._on_wifi_setup_outcome(outcome)
        display._drain_effects()
        _apply(display)
        card = _card(display)
        assert card.message == line and card.severity == "warning"
        assert [a for _, a in card.buttons] == [ACTION_BACK, ACTION_WIFI_SETUP]
        assert not display._settings_card.starting

    def test_a_request_that_could_not_go_out_says_the_network_is_busy(self):
        display = self._card_up()
        with patch.object(display.core, "request_wifi_setup", return_value=False):
            _tap(display, TouchZone.CARD_ACTION)
        _apply(display)
        assert _card(display).message == "Network busy. Try again in a moment."

    def test_a_queued_request_waits_a_minute_then_says_it_did_not_happen(self):
        display = self._card_up()
        with patch.object(display.core, "request_wifi_setup", return_value=True):
            _tap(display, TouchZone.CARD_ACTION)
        with patch("dial_display_settings.time.monotonic", return_value=1000.0):
            display._on_wifi_setup_outcome("ok")
            display._drain_effects()
            assert display._wifi_setup_window_deadline() == 1060.0
        assert display._settings_card.starting            # nothing changes until the minute is up
        with patch("dial_display_settings.time.monotonic", return_value=1059.0):
            display.fire_timer_for_tests("wifi_setup_window")
        assert display._screen_request is None
        with patch("dial_display_settings.time.monotonic", return_value=1060.0):
            display.fire_timer_for_tests("wifi_setup_window")
        _apply(display)
        assert _card(display).message == "Could not start Wi-Fi setup."
        assert display._wifi_setup_window_deadline() is None

    def test_a_touch_request_made_as_the_minute_runs_out_is_not_lost(self):
        display = self._card_up()
        with patch.object(display.core, "request_wifi_setup", return_value=True):
            _tap(display, TouchZone.CARD_ACTION)
        display._on_wifi_setup_outcome("ok")
        display._drain_effects()
        display._wifi_setup_window_end = 0.0            # the minute is up
        display.open_settings()                         # a tap's request, not yet folded
        display.fire_timer_for_tests("wifi_setup_window")
        assert display._screen_request == "settings"
        _apply(display)
        assert display._screen == "settings"

    def test_an_outcome_posted_from_another_thread_touches_no_request(self):
        display = self._card_up()
        with patch.object(display.core, "request_wifi_setup", return_value=True):
            _tap(display, TouchZone.CARD_ACTION)
        _apply(display)
        worker = threading.Thread(target=display._on_wifi_setup_outcome, args=("busy",))
        worker.start()
        worker.join(2)
        assert display._screen_request is None and display._settings_card_request is None
        display._drain_effects()
        assert display._settings_card_request is not None

    def test_the_minute_changes_nothing_once_the_setup_screen_or_the_person_has_moved_on(self):
        display = self._card_up()
        with patch.object(display.core, "request_wifi_setup", return_value=True):
            _tap(display, TouchZone.CARD_ACTION)
        _apply(display)
        display._screen = "wifi_setup"                  # the setup screen took the card's place
        display._screen_request = None
        display._wifi_setup_note("Could not start Wi-Fi setup.")
        assert display._screen_request is None

    def test_the_minute_does_not_overwrite_another_card(self):
        display = self._card_up()
        with patch.object(display.core, "request_wifi_setup", return_value=True):
            _tap(display, TouchZone.CARD_ACTION)
        _tap(display, TouchZone.CARD_CLOSE)             # X back to the menu
        _tap_row(display, "Software update")
        display._wifi_setup_note("Could not start Wi-Fi setup.")
        _apply(display)
        assert display._settings_card.step == dds.SETTINGS_UPDATE

    def test_the_status_cancel_runs_the_cores_rejoin(self):
        display = _display()
        with patch.object(display.core, "request_wifi_setup_cancel") as cancel:
            display._CARD_ACTIONS[ACTION_WIFI_SETUP_CANCEL](display, "wifi_setup")
        cancel.assert_called_once_with()


@pytest.mark.parametrize("width,height,mm", [(320, 240, 0.1778), (480, 480, 0.15), (800, 480, 0.15)])
@pytest.mark.parametrize("state", [
    dds.SettingsCardState(dds.SETTINGS_WIFI_SETUP, "", False, 0.0),
    dds.SettingsCardState(dds.SETTINGS_WIFI_SETUP, "", True, 0.0),
    dds.SettingsCardState(dds.SETTINGS_WIFI_SETUP, "Network busy. Try again in a moment.", False, 0.0),
    dds.SettingsCardState(dds.SETTINGS_WIFI_SETUP, "Could not start Wi-Fi setup.", False, 0.0),
], ids=["confirm", "starting", "busy", "failed"])
def test_the_wifi_setup_card_text_fits_whole(state, width, height, mm):
    """The title and the message on at most two lines each, and all of it inside the card's text area,
    as the round card draws them."""
    from PIL import Image, ImageDraw
    import dial_display_render_round as rounds
    metrics = size_metrics(width, height, mm)
    card = settings.wifi_setup_card(state, CHECKED)
    draw = ImageDraw.Draw(Image.new("RGB", (width, height)))
    cb = bl.card_buttons(width, height, metrics, action=True)
    inner = cb.card[2] - cb.card[0] - 2 * bl.px(metrics, rounds._ROW_INSET)
    title_font = rounds._load_font(round(metrics.font_body * rounds._TITLE_SCALE))
    body_font = rounds._load_font(metrics.font_body)
    title = rounds._wrap_words(draw, card.title, title_font, inner)
    message = rounds._wrap_words(draw, card.message, body_font, inner)
    assert len(title) <= 2 and len(message) <= 2
    gap = bl.px(metrics, rounds._LINE_GAP)
    used = (len(title) * (title_font.size + gap)) + (len(message) * (body_font.size + gap))
    top = cb.close.rect[3] + bl.px(metrics, 4)
    assert used <= cb.foot - bl.px(metrics, 8) - top


class TestCardActions:
    def test_every_settings_action_is_in_the_one_table(self):
        display = _display()
        for action in (ACTION_BACK, ACTION_CHECK, ACTION_UPDATE, ACTION_UPDATE_NOW, ACTION_RESTART,
                       ACTION_WIFI_SETUP, ACTION_WIFI_SETUP_CANCEL):
            assert action in display._CARD_ACTIONS

    def test_a_tap_with_no_card_up_runs_nothing(self):
        display = _display()
        display._screen = "settings_card"
        display.card_button_tap(TouchZone.CARD_ACTION)
        assert display._screen_request is None


@pytest.mark.parametrize("check", [CHECKED, UpdateCheck(UPDATE_CHECK_CHECKING, "0.8.0", "", "stable")])
@pytest.mark.parametrize("step", [dds.SETTINGS_UPDATE, dds.SETTINGS_UPDATE_CONFIRM, dds.SETTINGS_RESTART])
def test_every_card_zone_is_the_button_drawn_for_it(step, check):
    card = settings._CARD_STEPS[step].card(_state(step=step), check)
    view = WarningView(title=card.title, message=card.message, buttons=tuple(lb for lb, _ in card.buttons),
                       actions=tuple(a for _, a in card.buttons))
    frame = round_frames.card_frame(view, 320, 240, RICH)
    entries = zone_rects_for(GEOMETRY_CARD_ROLES[card_roles(card.buttons)], 320, 240, metrics=RICH)
    assert sorted(b.rect for b in frame.buttons) == sorted(e.rect for e in entries)
