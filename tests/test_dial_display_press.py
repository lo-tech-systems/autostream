"""Tests for how long a released tap's highlight stays on the panel before the
tap's effect lands: PressHold on its own, then the display's folding of a
released press's requests (a screen change, a card moving in place, a page
turn), and what is not held (core- and timer-driven changes).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("PIL.Image", reason="Pillow not installed")

REPO_ROOT = Path(__file__).parent.parent
for _p in (str(REPO_ROOT / "dial"), str(REPO_ROOT / "core")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from dial_display_press import PRESS_MIN_SHOWN_S, PressHold  # noqa: E402
from dial_display_state import ScreenRequest  # noqa: E402
from dial_display_test_support import _fold, _view, picker_with_row, selector_display  # noqa: E402
from dial_network import LINK_CONNECTED, LINK_DOWN  # noqa: E402
from dial_sdhealth import STATUS_VALID, SdHealthView  # noqa: E402
from dial_test_support import (  # noqa: E402
    _FakeClock,
    _roster_entry,
    make_display,
    on_network_view,
    on_sd_health_view,
    open_warnings_page,
    patch_monotonic,
    tap_card,
)
from dial_touch_layout import CARD_BUTTON_ZONES, TouchZone  # noqa: E402

AID = "a" * 20


def _repaint(display) -> None:
    with display._lock:
        display._repaint_current_locked()


def _frames(display) -> int:
    return len(display._backend.displayed)


def _touch_up(display) -> None:
    """The finger lifts: what the touch thread does ahead of a tap's action."""
    display.set_pressed(None)


class TestPressHold:
    def test_a_press_still_down_is_never_held(self):
        hold = PressHold()
        hold.press()
        assert not hold.holding(0.0)
        assert hold.deadline() is None

    def test_a_released_press_is_held_until_a_frame_has_shown_it(self):
        hold = PressHold()
        hold.press()
        hold.release()
        assert hold.holding(100.0)
        assert hold.deadline() is None

    def test_it_is_held_for_the_minimum_after_the_frame_that_showed_it(self):
        hold = PressHold()
        hold.press()
        hold.frame_pushed(10.0)
        hold.release()
        assert hold.holding(10.0 + PRESS_MIN_SHOWN_S - 0.001)
        assert not hold.holding(10.0 + PRESS_MIN_SHOWN_S)
        assert hold.deadline() == 10.0 + PRESS_MIN_SHOWN_S

    def test_only_the_first_frame_counts(self):
        hold = PressHold()
        hold.press()
        hold.frame_pushed(10.0)
        hold.frame_pushed(11.0)
        hold.release()
        assert hold.deadline() == 10.0 + PRESS_MIN_SHOWN_S

    def test_a_new_press_forgets_the_last(self):
        hold = PressHold()
        hold.press()
        hold.frame_pushed(10.0)
        hold.release()
        hold.press()
        assert not hold.released
        hold.release()
        assert hold.holding(99.0)

    def test_clear_forgets_everything(self):
        hold = PressHold()
        hold.press()
        hold.frame_pushed(10.0)
        hold.release()
        hold.clear()
        assert not hold.released and not hold.holding(10.0) and hold.deadline() is None


class TestAQuickTapShowsItsPress:
    """A tap quicker than a frame: the release and the tap's own action are
    both in before the repaint thread has drawn anything of the press."""

    def test_the_screen_change_waits_for_a_frame_showing_the_press(self):
        display = selector_display()
        clock = _FakeClock()
        with patch_monotonic(clock):
            _repaint(display)
            before = _frames(display)
            display.set_pressed(TouchZone.NAME)
            _touch_up(display)
            display.open_selector()

            _repaint(display)
            assert display._screen == "main"
            assert display._pressed == (TouchZone.NAME, None)
            assert _frames(display) == before + 1   # the pressed frame went out
            assert display._requested_screen() == "selector"   # kept for later

            # Not long enough yet: still the press, still the old screen.
            clock.t += PRESS_MIN_SHOWN_S - 0.01
            _repaint(display)
            assert display._screen == "main" and display._pressed is not None

            clock.t += 0.02
            _repaint(display)
            assert display._screen == "selector"
            assert display._pressed is None

    def test_a_press_already_shown_long_enough_lets_the_change_through_at_once(self):
        display = selector_display()
        clock = _FakeClock()
        with patch_monotonic(clock):
            _repaint(display)
            display.set_pressed(TouchZone.NAME)
            _repaint(display)               # the pressed frame goes out
            clock.t += 1.0                  # the finger stays down a while
            _touch_up(display)
            display.open_selector()
            _repaint(display)
            assert display._screen == "selector"
            assert display._pressed is None

    def test_the_press_is_cleared_even_when_the_tap_changes_no_screen(self):
        display = selector_display()
        clock = _FakeClock()
        with patch_monotonic(clock):
            _repaint(display)
            display.set_pressed(TouchZone.MUTE)
            _touch_up(display)
            _repaint(display)
            assert display._pressed == (TouchZone.MUTE, None)    # shown first
            clock.t += PRESS_MIN_SHOWN_S + 0.001
            _repaint(display)
            assert display._pressed is None

    def test_the_hold_wakes_the_repaint_loop_when_it_is_due(self):
        display = selector_display()
        clock = _FakeClock()
        with patch_monotonic(clock):
            _repaint(display)
            assert display._next_repaint_deadline() is None or display._press_hold_deadline() is None
            display.set_pressed(TouchZone.NAME)
            _touch_up(display)
            _repaint(display)       # shown now
            due = display._press_hold_deadline()
            assert due is not None and due >= clock.t + PRESS_MIN_SHOWN_S

            display._overlay_signal.clear()
            display.fire_timer_for_tests("press_hold")
            assert not display._overlay_signal.is_set()    # not due yet
            clock.t += PRESS_MIN_SHOWN_S + 0.001
            display.fire_timer_for_tests("press_hold")
            assert display._overlay_signal.is_set()        # the repaint that applies it

    def test_the_last_request_wins(self):
        display, fb, gt = picker_with_row()
        clock = _FakeClock()
        with patch_monotonic(clock):
            _repaint(display)
            display.set_pressed(TouchZone.LIST_BACK)
            _touch_up(display)
            display.close_list()            # asks for main
            display.open_selector()         # then for the selector
            _repaint(display)
            assert display._screen == "picker"
            clock.t += PRESS_MIN_SHOWN_S + 0.001
            _repaint(display)
            assert display._screen == "selector"

    def test_a_second_press_during_the_hold_starts_a_hold_of_its_own(self):
        display = selector_display()
        clock = _FakeClock()
        with patch_monotonic(clock):
            _repaint(display)
            display.set_pressed(TouchZone.NAME)
            _touch_up(display)
            _repaint(display)
            display.set_pressed(TouchZone.DOTS)     # a new finger, before the hold ends
            clock.t += PRESS_MIN_SHOWN_S + 0.001
            _repaint(display)
            assert display._pressed == (TouchZone.DOTS, None)   # not taken down by the old release
            assert not display._press_hold.released


class TestWhatIsNotHeld:
    def test_a_core_driven_change_is_not_delayed(self):
        display = selector_display()
        clock = _FakeClock()
        with patch_monotonic(clock):
            _repaint(display)
            display._screen_request = ScreenRequest("selector")     # as a fold does
            _repaint(display)
            assert display._screen == "selector"

    def test_a_change_while_the_finger_is_still_down_is_not_held(self):
        display = selector_display()
        clock = _FakeClock()
        with patch_monotonic(clock):
            _repaint(display)
            display.set_pressed(TouchZone.NAME)      # down, not released
            display._screen_request = ScreenRequest("selector")
            _repaint(display)
            assert display._screen == "selector"
            assert display._pressed is None          # a screen change drops the press

    def test_nothing_is_held_without_a_panel_to_show_it(self):
        display = selector_display()
        clock = _FakeClock()
        with patch_monotonic(clock):
            _repaint(display)
            display.set_pressed(TouchZone.NAME)
            _touch_up(display)
            display.open_selector()
            display._backend_open = False
            _repaint(display)
            assert display._screen == "selector"
            assert display._pressed is None

    def test_a_failing_panel_does_not_hold_a_tap_back(self):
        display = selector_display()
        clock = _FakeClock()
        with patch_monotonic(clock):
            _repaint(display)
            display._backend.fail_display = True
            display.set_pressed(TouchZone.NAME)
            _touch_up(display)
            display.open_selector()
            _repaint(display)               # the frame fails, but was attempted
            clock.t += PRESS_MIN_SHOWN_S + 0.001
            _repaint(display)
            assert display._screen == "selector"


def _sd(percent):
    return SdHealthView(status=STATUS_VALID, percent=percent, check="passed", updated_at=1.0)


class TestACardMovingInPlace:
    """Next on the warnings card pages in place (the screen stays "warnings"):
    the press is shown on the button tapped, then the card changes."""

    def _card(self):
        display, fb, gt = make_display(
            targets=[], roster=[_roster_entry(auth="authorized", appliance_id=AID)])
        display.enable()
        display.fold_for_tests()
        _fold(display)
        on_network_view(display, _view(LINK_CONNECTED, bars=3))
        for _ in range(3):
            on_network_view(display, _view(LINK_DOWN))
        on_sd_health_view(display, _sd(15))
        open_warnings_page(display)
        return display

    def test_the_press_is_shown_on_the_card_it_was_tapped_on_then_the_card_moves(self):
        display = self._card()
        clock = _FakeClock()
        next_cell = 2    # Close, Restart, Next
        with patch_monotonic(clock):
            _repaint(display)
            first_page = display._warnings_page
            display.set_pressed(CARD_BUTTON_ZONES[next_cell])
            _touch_up(display)
            tap_card(display, next_cell)

            _repaint(display)
            assert display._warnings_page is first_page          # still the card tapped
            assert display._pressed == (CARD_BUTTON_ZONES[next_cell], None)
            assert display._warnings_next is True                # the tap waits

            clock.t += PRESS_MIN_SHOWN_S + 0.001
            _repaint(display)
            assert display._warnings_page is not first_page      # moved on
            assert display._warnings_next is False
            assert display._pressed is None                      # not carried to the new card

    def test_a_close_that_changes_the_screen_waits_the_same_way(self):
        display = self._card()
        clock = _FakeClock()
        with patch_monotonic(clock):
            _repaint(display)
            display.set_pressed(CARD_BUTTON_ZONES[0])
            _touch_up(display)
            tap_card(display, 0)                                 # Close
            _repaint(display)
            assert display._screen == "warnings"
            clock.t += PRESS_MIN_SHOWN_S + 0.001
            _repaint(display)
            assert display._screen == "main"
