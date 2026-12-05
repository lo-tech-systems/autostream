"""The PIN keypad on the tiers with round buttons: its layout and touch
table, its frame, when it opens in place of the pairing hint, its keys, and
how it closes; and setting or changing the dial's own PIN on it, step by
step.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import logging
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

Image = pytest.importorskip("PIL.Image", reason="Pillow not installed")

REPO_ROOT = Path(__file__).parent.parent
for _p in (str(REPO_ROOT / "dial"), str(REPO_ROOT / "core")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dial_button_layout as bl
import dial_core_effects
import dial_display_pin as dpin
import dial_display_state as dds
import dial_display_round_frames as round_frames
import dial_pin_guard as pg
import dial_pin_service as ps
from dial_config import DialConfig
from dial_core_state import PIN_LENGTH, OutputRow
from dial_display_compositor import DialDisplayCompositor
from dial_display_palette import ACCENT_RGB, BELL_CRITICAL_RGB
from dial_display_views import PinViewState
from dial_test_support import metrics_at
from dial_pin_text import (
    DIAL_PIN_CHANGE_TITLE, DIAL_PIN_CHANGED_TEXT, DIAL_PIN_CONFIRM_INSTRUCTION, DIAL_PIN_CURRENT_INSTRUCTION,
    DIAL_PIN_MISMATCH_TEXT, DIAL_PIN_NEW_INSTRUCTION, DIAL_PIN_SAVE_FAILED_TEXT, DIAL_PIN_SET_DONE_TEXT,
    DIAL_PIN_DONE_TEXT, DIAL_PIN_SAVE_FAILED_DETAIL, DIAL_PIN_SET_TITLE, DIAL_PIN_WEB_UI_TEXT,
    DIAL_PIN_WRONG_TEXT, PIN_BUSY_TEXT, PIN_SPEAKER_INSTRUCTION,
    pin_wait_line,
)
from dial_test_support import FakeBackend, _roster_entry, make_display, on_outputs_result, seed_outputs, set_roster
from dial_touch_layout import (
    GEOMETRY_PIN, PIN_DELETE_KEY, PIN_KEY_ZONES, PIN_KEYS, PIN_OK_KEY, TouchZone, hit_test, zone_rects_for,
)
from dial_touch_surfaces import SURFACE_PIN
from dial_warning_text import CLOSE_TEXT
from dial_warnings import ACTION_BACK, ACTION_DONE

RICH = metrics_at(320, 240, 0.1778, "medium")
LARGE = metrics_at(640, 480, 0.127, "medium")
AID = "a" * 20
PIN_REQUIRED = {"ok": False, "pin_required": True, "error": "Output requires PIN"}

# The keypad the owner approved, at 320x240.
COLS = (186, 240, 294)
ROWS = (31, 89, 147, 205)
COL_EDGES = (162, 213, 267, 320)
ROW_EDGES = (0, 60, 118, 176, 240)


# ---------------------------------------------------------------------------
# Layout and touch table
# ---------------------------------------------------------------------------

class TestKeypadLayout:
    def test_the_keys_sit_where_the_approved_layout_has_them(self):
        keypad = bl.keypad_buttons(320, 240, RICH)
        assert bl.button_d(RICH) == 46
        assert [key for key, _ in keypad.keys] == list(PIN_KEYS)
        for i, (key, placed) in enumerate(keypad.keys):
            c, r = i % 3, i // 3
            assert placed.rect == bl.circle(COLS[c], ROWS[r], 46), key
            assert placed.reach == (COL_EDGES[c], ROW_EDGES[r], COL_EDGES[c + 1], ROW_EDGES[r + 1]), key

    def test_the_card_title_and_text_boxes(self):
        keypad = bl.keypad_buttons(320, 240, RICH)
        assert keypad.card == (6, 6, 160, 234)
        assert keypad.close == bl.list_header(320, RICH).close
        assert keypad.title == (keypad.close.rect[2] + 8, keypad.close.rect[1], 154, keypad.close.rect[3])
        assert keypad.instruction == (18, 62, 148, 112)
        assert keypad.status == (16, 176, 150, 222)

    def test_four_boxes_centred_in_the_card(self):
        boxes = bl.keypad_boxes((6, 6, 160, 234), 4, RICH)
        assert boxes == ((18, 128, 46, 164), (52, 128, 80, 164), (86, 128, 114, 164), (120, 128, 148, 164))

    def test_the_touch_table_is_the_drawn_circles_and_their_cells(self):
        entries = zone_rects_for(GEOMETRY_PIN, 320, 240, metrics=RICH)
        keypad = bl.keypad_buttons(320, 240, RICH)
        assert entries[0].zone == TouchZone.PIN_CLOSE and entries[0].rect == keypad.close.rect
        assert [(e.zone, e.rect, e.reach) for e in entries[1:]] == [
            (PIN_KEY_ZONES[key], placed.rect, placed.reach) for key, placed in keypad.keys]

    @pytest.mark.parametrize("view", [
        PinViewState("Lounge", "x", "", 4),
        PinViewState("Lounge", "x", "1234", 4, ok_live=True, pressed=TouchZone.PIN_KEY_5),
    ])
    def test_every_zone_lights_exactly_the_circle_drawn_for_it(self, view):
        frame = round_frames.pin_frame(view, 320, 240, RICH)
        entries = zone_rects_for(GEOMETRY_PIN, 320, 240, metrics=RICH)
        assert [b.rect for b in frame.buttons] == [e.rect for e in entries]

    def test_the_cells_tile_the_keypad_side_with_one_key_each(self):
        for y in range(240):
            for x in range(162, 320):
                entry = hit_test(GEOMETRY_PIN, x, y, 320, 240, metrics=RICH)
                assert entry is not None and entry.zone in PIN_KEY_ZONES.values(), (x, y)

    def test_a_tap_on_a_key_centre_is_that_key(self):
        for i, key in enumerate(PIN_KEYS):
            entry = hit_test(GEOMETRY_PIN, COLS[i % 3], ROWS[i // 3], 320, 240, metrics=RICH)
            assert entry.zone == PIN_KEY_ZONES[key]

    def test_the_card_takes_no_touch_but_the_close(self):
        assert hit_test(GEOMETRY_PIN, 80, 146, 320, 240, metrics=RICH) is None
        assert hit_test(GEOMETRY_PIN, 20, 20, 320, 240, metrics=RICH).zone == TouchZone.PIN_CLOSE

    def test_the_large_tier_scales_the_same_layout(self):
        keypad = bl.keypad_buttons(640, 480, LARGE)
        small = bl.keypad_buttons(320, 240, RICH)
        scale = bl.unit(LARGE) / bl.unit(RICH)
        for (_, big), (_, ref) in zip(keypad.keys, small.keys):
            cx, cy = (big.rect[0] + big.rect[2]) / 2, (big.rect[1] + big.rect[3]) / 2
            assert abs(cx - (640 - (320 - (ref.rect[0] + ref.rect[2]) / 2) * scale)) <= 1
            assert abs(cy - (ref.rect[1] + ref.rect[3]) / 2 * scale) <= 1
            assert 0 <= big.rect[0] and big.rect[2] <= 640 and big.rect[3] <= 480
        assert keypad.keys[-1][1].reach[2:] == (640, 480)


# ---------------------------------------------------------------------------
# The frame and its card
# ---------------------------------------------------------------------------

def _faces(frame):
    """{zone: (lit, pressed)} for the keypad frame's keys, in PIN_KEYS order."""
    return {PIN_KEY_ZONES[key]: (b.faces[0].lit, b.pressed) for key, b in zip(PIN_KEYS, frame.buttons[1:])}


class TestPinFrame:
    def test_ok_is_lit_only_when_it_can_be_used(self):
        off = _faces(round_frames.pin_frame(PinViewState("T", "x", "123", 4), 320, 240, RICH))
        on = _faces(round_frames.pin_frame(PinViewState("T", "x", "1234", 4, ok_live=True), 320, 240, RICH))
        assert off[TouchZone.PIN_OK][0] is False and on[TouchZone.PIN_OK][0] is True
        assert off[TouchZone.PIN_KEY_1][0] is True

    def test_resting_keys_fade_and_a_press_on_them_does_not_light(self):
        view = PinViewState("T", "x", "", 4, keys_live=False, pressed=TouchZone.PIN_KEY_3)
        faces = _faces(round_frames.pin_frame(view, 320, 240, RICH))
        assert all(not lit for lit, _ in faces.values())
        assert faces[TouchZone.PIN_KEY_3] == (False, False)

    def test_a_press_lights_its_key(self):
        faces = _faces(round_frames.pin_frame(
            PinViewState("T", "x", "", 4, pressed=TouchZone.PIN_KEY_7), 320, 240, RICH))
        assert faces[TouchZone.PIN_KEY_7] == (True, True)
        assert not any(pressed for zone, (_, pressed) in faces.items() if zone != TouchZone.PIN_KEY_7)

    def test_the_close_lights_when_pressed(self):
        frame = round_frames.pin_frame(PinViewState("T", "x", "", 4, pressed=TouchZone.PIN_CLOSE), 320, 240, RICH)
        assert frame.buttons[0].pressed

    def test_the_body_carries_the_card(self):
        view = PinViewState("Lounge", PIN_SPEAKER_INSTRUCTION, "12", 4, line="Nope", failed=True)
        body = round_frames.pin_frame(view, 320, 240, RICH).body
        assert (body.title, body.label, body.digits, body.length, body.line, body.failed) == (
            "Lounge", PIN_SPEAKER_INSTRUCTION, "12", 4, "Nope", True)

    @pytest.mark.parametrize("failed,digits,colour", [
        (False, "", ACCENT_RGB),         # the next box to fill
        (True, "", BELL_CRITICAL_RGB),   # a refusal with nothing typed since
        (True, "5", None),               # typing again: the first box holds a digit
    ])
    def test_the_first_box_outline(self, failed, digits, colour):
        view = PinViewState("Lounge", PIN_SPEAKER_INSTRUCTION, digits, 4, line="x", failed=failed)
        img = DialDisplayCompositor().compose_pin(320, 240, view, rotate=False, bgr=False, metrics=RICH)
        assert img.size == (320, 240)
        pixel = img.getpixel((18, 146))
        if colour is None:
            assert pixel not in (ACCENT_RGB, BELL_CRITICAL_RGB)
        else:
            assert pixel == colour

    def test_composes_over_the_artwork_ground(self):
        base = Image.new("RGB", (320, 240), (200, 40, 40))
        view = PinViewState("Lounge", PIN_SPEAKER_INSTRUCTION, "", 4)
        img = DialDisplayCompositor().compose_pin(320, 240, view, rotate=False, bgr=False, metrics=RICH, base=base)
        plain = DialDisplayCompositor().compose_pin(320, 240, view, rotate=False, bgr=False, metrics=RICH)
        assert img.getpixel((300, 236)) != plain.getpixel((300, 236))


# ---------------------------------------------------------------------------
# The keypad on a display
# ---------------------------------------------------------------------------

def _display(tier="rich", screen="output", needs_auth_key=False, selected=False):
    """A display with the speakers of appliance AID held and the page of its
    speaker "1" (Lounge TV) up, or *screen*."""
    if tier == "rich":
        fb = FakeBackend()
        fb.width, fb.height = 320, 240
        display, fb, gt = make_display(screen_type="ili9341_320x240", backend=fb, targets=[])
    else:
        # The Small layout: no PIN keypad (it needs the Medium or Large card).
        display, fb, gt = make_display(screen_layout="small", targets=[])
    display.enable()
    display.core.set_field_for_tests("reporting_id", AID)
    set_roster(display, [_roster_entry(appliance_id=AID, dial_outputs=True)])
    with display._lock:
        assert display._open_outputs_locked()
    seed_outputs(display, (
        OutputRow(id="1", name="Lounge TV", selected=selected, volume=0, needs_auth_key=needs_auth_key),
        OutputRow(id="2", name="Patio", selected=False, volume=0),
    ), loaded=True)
    if screen == "output":
        display._output_detail = dds.OutputDetailState(appliance_id=AID, output_id="1", opened_at=time.monotonic())
    display._screen = screen
    return display


def _fold(display):
    display._apply_pending_snapshot()
    with display._lock:
        display._apply_screen_requests_locked()


def _switch_on(display):
    with patch("dial_core.DialCore._send") as send:
        display.output_toggle_tap()
    return send


def _reply(display, body):
    on_outputs_result(display, "set", AID, 200, body)
    _fold(display)


def _keypad(display):
    """The rich display with the keypad up for speaker "1"."""
    _switch_on(display)
    _reply(display, PIN_REQUIRED)
    assert display._screen == "pin"
    return display


def _type(display, keys):
    with patch("dial_core.DialCore._send") as send:
        for key in keys:
            display.pin_key_tap(key)
    return send


def _view(display):
    """The PinViewState the keypad's next paint draws."""
    with patch.object(display._compositor, "compose_pin", wraps=display._compositor.compose_pin) as compose:
        with display._lock:
            display._display_pin_locked()
    return compose.call_args[0][2] if compose.called else None


class TestKeypadOpens:
    def test_the_rich_tier_is_a_keypad_tier(self):
        display = _display()
        assert display._keypad_tier() and not _display(tier="base")._keypad_tier()

    def test_a_pin_required_switch_on_opens_the_keypad_on_the_speakers_page(self):
        display = _keypad(_display())
        assert display._pin.purpose == dds.PIN_SPEAKER and display._pin.digits == ""
        view = _view(display)
        assert (view.title, view.instruction, view.digits, view.length) == (
            "Lounge TV", PIN_SPEAKER_INSTRUCTION, "", PIN_LENGTH)
        assert view.keys_live and not view.ok_live and view.line == ""
        assert display.touch_surface().surface == SURFACE_PIN

    def test_the_base_tier_keeps_the_pairing_hint(self):
        display = _display(tier="base")
        _switch_on(display)
        _reply(display, PIN_REQUIRED)
        assert display._screen == "info_value"
        assert display._info_value.hint[0] == "Pair in Autostream"
        assert display._pin is None

    def test_every_switch_on_says_the_dial_can_show_a_keypad(self):
        send = _switch_on(_display())
        assert send.call_args[0][1].extra_body == {"pin_capable": True}

    def test_a_switch_off_does_not(self):
        send = _switch_on(_display(selected=True))
        assert send.call_args[0][1].extra_body is None

    def test_the_base_tier_never_says_so(self):
        send = _switch_on(_display(tier="base"))
        assert send.call_args[0][1].extra_body is None

    def test_a_speaker_known_to_need_a_pin_is_switched_on_rather_than_hinted(self):
        display = _display(needs_auth_key=True)
        send = _switch_on(display)
        send.assert_called_once()
        assert send.call_args[0][1].extra_body == {"pin_capable": True}
        assert display._screen_request is None
        _reply(display, PIN_REQUIRED)
        assert display._screen == "pin"

    def test_the_base_tier_still_hints_a_known_pin_speaker_without_sending(self):
        display = _display(tier="base", needs_auth_key=True)
        _switch_on(display).assert_not_called()
        _fold(display)
        assert display._screen == "info_value"

    def test_a_late_request_opens_over_the_speakers_list_and_closes_to_that_speaker(self):
        display = _display(screen="outputs")
        with patch("dial_core.DialCore._send"):
            display.core.set_output(AID, "1", selected=True, pin_capable=True)
        on_outputs_result(display, "set", AID, 200, PIN_REQUIRED)
        display._apply_outputs_outcome(dial_core_effects.OutputsEffect(
            AID, "1", "output_set", "rejected", "pin_required", 1.0, True))
        _fold(display)
        assert display._screen == "pin"
        assert display._output_detail.output_id == "1"
        assert display._back_target("pin") == "output"

    def test_the_keypad_does_not_open_over_another_screen(self):
        display = _display()
        _switch_on(display)
        display._screen = "eq"
        _reply(display, PIN_REQUIRED)
        assert display._screen == "eq" and display._pin is None

    def test_another_speakers_page_does_not_open_it(self):
        display = _display()
        _switch_on(display)
        display._output_detail = dds.OutputDetailState(appliance_id=AID, output_id="2", opened_at=time.monotonic())
        _reply(display, PIN_REQUIRED)
        assert display._screen == "output"


class TestKeypadKeys:
    def test_digits_fill_the_boxes_up_to_the_pin_length_and_delete_empties_the_last(self):
        display = _keypad(_display())
        _type(display, "12345")
        assert display._pin.digits == "1234"
        _type(display, [PIN_DELETE_KEY])
        assert display._pin.digits == "123"
        _type(display, [PIN_DELETE_KEY] * 5)
        assert display._pin.digits == ""

    def test_ok_does_nothing_until_every_box_is_filled(self):
        display = _keypad(_display())
        send = _type(display, ["4", "8", "2", PIN_OK_KEY])
        send.assert_not_called()
        assert display._pin.digits == "482"
        assert not _view(display).ok_live

    def test_ok_sends_the_pin_and_empties_the_boxes(self):
        display = _keypad(_display())
        _type(display, "4821")
        assert _view(display).ok_live
        send = _type(display, [PIN_OK_KEY])
        send.assert_called_once()
        appliance_id, intent, _token = send.call_args[0]
        assert appliance_id == AID
        assert (intent.name, intent.kind) == ("output.pin.submit", "output_pin")
        assert intent.args == {"id": "1", "pin": "4821", "selected": True}
        assert intent.extra_body == {"pin_capable": True}
        assert display._pin.digits == ""

    def test_while_the_pin_is_on_its_way_the_keys_rest(self):
        display = _keypad(_display())
        _type(display, "4821")
        _type(display, [PIN_OK_KEY])
        _fold(display)
        view = _view(display)
        assert (view.keys_live, view.ok_live, view.line, view.failed) == (False, False, PIN_BUSY_TEXT, False)
        _type(display, "12")
        assert display._pin.digits == ""

    def test_a_wrong_pin_says_so_in_red_with_the_boxes_empty(self):
        display = _keypad(_display())
        _type(display, [*"4821", PIN_OK_KEY])
        _reply(display, {"ok": False, "error": "pin_invalid"})
        assert display._screen == "pin"
        view = _view(display)
        assert view.failed and view.line and view.keys_live and view.digits == ""

    def test_a_new_outcome_drops_what_was_typed(self):
        display = _keypad(_display())
        _type(display, [*"4821", PIN_OK_KEY])
        _reply(display, {"ok": False, "error": "pin_invalid"})
        _type(display, "12")
        assert _view(display).digits == "12"
        # The request is answered another way (the speaker now shows a new
        # PIN): its key changes.
        held = display.core.snapshot().outputs_request

        def mutate(state):
            state.outputs_request = dataclasses.replace(held, error="pin_invalid_new")
        display.core._publish(mutate)
        _fold(display)
        assert _view(display).digits == ""

    def test_a_rate_limit_wait_rests_the_keys_and_counts_down(self):
        display = _keypad(_display())
        _type(display, [*"4821", PIN_OK_KEY])
        _reply(display, {"ok": False, "error": "rate_limited", "retry_after_s": 7})
        view = _view(display)
        assert not view.keys_live and not view.ok_live
        assert view.line == pin_wait_line(7)
        now = time.monotonic()
        deadline = display._pin_deadline()
        assert deadline is not None and now < deadline <= now + 1.1
        assert display._pin_fire() is False          # nothing has changed since the paint
        with patch("time.monotonic", return_value=deadline):
            assert display._pin_fire() is True       # a second has gone
            assert display._pin_fire() is False      # once per change
        with patch("time.monotonic", return_value=now + 8):
            view = _view(display)
        assert view.keys_live and view.line == ""

    def test_a_repaint_follows_each_outcome(self):
        display = _keypad(_display())
        _type(display, [*"4821", PIN_OK_KEY])
        display._overlay_signal.clear()
        on_outputs_result(display, "set", AID, 200, {"ok": False, "error": "pin_invalid"})
        assert display._overlay_signal.is_set()

    def test_keys_on_another_screen_do_nothing(self):
        display = _display()
        _type(display, "12")
        assert display._pin is None

    def test_the_pin_is_never_logged(self, caplog):
        caplog.set_level(logging.DEBUG)
        display = _keypad(_display())
        _type(display, [*"4821", PIN_OK_KEY])
        _reply(display, {"ok": False, "error": "pin_invalid"})
        _view(display)
        assert "4821" not in caplog.text


class TestKeypadCloses:
    def test_x_turns_the_request_away_and_returns_to_the_speakers_page(self):
        display = _keypad(_display())
        _type(display, "48")
        token = display.core.snapshot().outputs_request.requested_at
        display.pin_close()
        _fold(display)
        assert display._screen == "output" and display._output_detail.output_id == "1"
        assert display._pin is None
        assert display._pin_dismissed == token
        assert display._pin_reading(time.monotonic()) is None

    def test_x_only_turns_away_this_request(self):
        display = _keypad(_display())
        display.pin_close()
        _fold(display)
        _switch_on(display)
        _reply(display, PIN_REQUIRED)
        assert display._screen == "pin"

    def test_an_accepted_pin_closes_to_the_speakers_page(self):
        display = _keypad(_display())
        _type(display, [*"4821", PIN_OK_KEY])
        _reply(display, {"ok": True})
        assert _view(display) is None
        assert display._requested_screen() == "output"
        _fold(display)
        assert display._screen == "output" and display._pin is None

    def test_the_window_running_out_closes_it(self):
        display = _keypad(_display())
        until = display._pin_reading(time.monotonic()).wake_at
        assert display._pin_deadline() == pytest.approx(until, abs=0.01)
        with patch("time.monotonic", return_value=until + 1):
            assert display._pin_fire() is True
            with display._lock:
                display._repaint_current_locked()
            _fold(display)
        assert display._screen == "output"

    def test_focus_moving_closes_it(self):
        display = _keypad(_display())
        display.core.set_field_for_tests("reporting_id", "b" * 20)
        assert display._pin_reading(time.monotonic()) is None

    def test_a_close_whose_speaker_has_gone_goes_to_main(self):
        display = _keypad(_display())
        seed_outputs(display, (OutputRow(id="2", name="Patio", selected=False, volume=0),), loaded=True)
        display._screen = "pin"
        display.pin_close()
        _fold(display)
        assert display._screen == "main" and display._pin is None

    def test_the_panel_stays_awake_and_nothing_times_it_out(self):
        display = _keypad(_display())
        policy = display._policy_of("pin")
        assert policy.defers_sleep and policy.inactivity_timeout_s is None and policy.transient


# ---------------------------------------------------------------------------
# The dial's own PIN, set or changed from the settings menu
# ---------------------------------------------------------------------------

def _dial(pin="1357"):
    """The rich display on its settings menu, with a dial PIN service whose
    stored PIN is *pin*; returns (display, holder of the live config)."""
    pg.reset_for_tests()
    fb = FakeBackend()
    fb.width, fb.height = 320, 240
    display, fb, gt = make_display(screen_type="ili9341_320x240", backend=fb, targets=[])
    display.enable()
    holder = {"cfg": DialConfig(uuid="x", pin=pin)}

    def update(cfg):
        holder["cfg"] = cfg
    display.set_pin_service(ps.DialPinService(lambda: holder["cfg"], update))
    display.open_settings()
    _fold(display)
    assert display._screen == "settings"
    return display, holder


def _dial_keypad(pin="1357"):
    display, holder = _dial(pin)
    display.open_dial_pin()
    _fold(display)
    assert display._screen == "pin"
    return display, holder


def _ok(display, digits, save=None):
    """Type *digits* and OK, with the settings save recorded (or raising
    *save*); returns the saved configs."""
    saved = []
    with patch("dial_config.save_config", side_effect=save or saved.append):
        _type(display, [*digits, PIN_OK_KEY])
    return saved


class TestDialPinOpens:
    def test_with_a_pin_set_it_asks_for_the_current_one(self):
        display, _ = _dial_keypad()
        assert display._pin.purpose == dds.PIN_DIAL_CHANGE and display._pin.step == "current"
        view = _view(display)
        assert (view.title, view.instruction, view.digits, view.line) == (
            DIAL_PIN_CHANGE_TITLE, DIAL_PIN_CURRENT_INSTRUCTION, "", "")
        assert view.keys_live and not view.ok_live
        assert display._back_target("pin") == "settings"

    def test_with_none_set_it_starts_at_a_new_one(self):
        display, _ = _dial_keypad(pin="")
        assert display._pin.purpose == dds.PIN_DIAL_SET and display._pin.step == "new"
        view = _view(display)
        assert (view.title, view.instruction) == (DIAL_PIN_SET_TITLE, DIAL_PIN_NEW_INSTRUCTION)

    def test_without_a_service_nothing_opens(self):
        display, _ = _dial()
        display._pin_service = None
        display.open_dial_pin()
        _fold(display)
        assert display._screen == "settings" and display._pin is None

    def test_it_opens_only_over_the_menu(self):
        display, _ = _dial()
        display._screen = "main"
        display.open_dial_pin()
        _fold(display)
        assert display._screen == "main"


class TestDialPinSteps:
    def test_a_wrong_current_pin_says_so_and_stays(self):
        display, holder = _dial_keypad()
        assert _ok(display, "0000") == []
        assert display._pin.step == "current" and display._pin.digits == ""
        view = _view(display)
        assert (view.line, view.failed, view.keys_live) == (DIAL_PIN_WRONG_TEXT, True, True)
        assert holder["cfg"].pin == "1357"

    def test_the_right_current_pin_moves_to_a_new_one(self):
        display, _ = _dial_keypad()
        _ok(display, "1357")
        assert display._pin.step == "new"
        view = _view(display)
        assert (view.instruction, view.line, view.digits) == (DIAL_PIN_NEW_INSTRUCTION, "", "")

    def test_the_factory_pin_counts_early_after_boot(self, tmp_path, monkeypatch):
        pin_file = tmp_path / "pin.txt"
        pin_file.write_text("2468\n", encoding="utf-8")
        monkeypatch.setattr(ps, "FACTORY_PIN_PATHS", (str(pin_file),))
        monkeypatch.setattr(ps, "uptime_seconds", lambda: 60.0)
        display, _ = _dial_keypad()
        _ok(display, "2468")
        assert display._pin.step == "new"

    def test_a_new_pin_is_held_for_its_confirmation(self):
        display, _ = _dial_keypad()
        _ok(display, "1357")
        _ok(display, "4821")
        assert display._pin.step == "confirm" and display._pin.digits == ""
        assert _view(display).instruction == DIAL_PIN_CONFIRM_INSTRUCTION

    def test_a_mismatch_goes_back_to_a_new_pin_with_both_cleared(self):
        display, holder = _dial_keypad()
        _ok(display, "1357")
        _ok(display, "4821")
        assert _ok(display, "4822") == []
        assert (display._pin.step, display._pin.held, display._pin.digits) == ("new", "", "")
        view = _view(display)
        assert (view.instruction, view.line, view.failed) == (DIAL_PIN_NEW_INSTRUCTION, DIAL_PIN_MISMATCH_TEXT, True)
        assert holder["cfg"].pin == "1357"

    def test_a_match_saves_and_ends_on_the_changed_card_whose_done_returns_to_the_menu(self):
        display, holder = _dial_keypad()
        _ok(display, "1357")
        _ok(display, "4821")
        saved = _ok(display, "4821")
        assert [cfg.pin for cfg in saved] == ["4821"] and holder["cfg"].pin == "4821"
        assert display._requested_screen() == "settings_card"
        _fold(display)
        assert display._screen == "settings_card" and display._pin is None
        card = display._settings_card_shown()
        assert card.title == DIAL_PIN_CHANGED_TEXT
        assert card.buttons == ((CLOSE_TEXT, ACTION_BACK), (DIAL_PIN_DONE_TEXT, ACTION_DONE))
        display.card_button_tap(TouchZone.CARD_ACTION)
        _fold(display)
        assert display._screen == "settings"

    def test_setting_a_first_pin_ends_on_the_set_card(self):
        display, holder = _dial_keypad(pin="")
        _ok(display, "4821")
        _ok(display, "4821")
        assert holder["cfg"].pin == "4821"
        _fold(display)
        assert display._settings_card_shown().title == DIAL_PIN_SET_DONE_TEXT

    def test_a_failed_save_ends_on_the_failed_card(self):
        display, holder = _dial_keypad(pin="")
        _ok(display, "4821")
        _ok(display, "4821", save=OSError("read-only"))
        assert holder["cfg"].pin == ""
        _fold(display)
        card = display._settings_card_shown()
        assert (card.title, card.detail) == (DIAL_PIN_SAVE_FAILED_TEXT, DIAL_PIN_SAVE_FAILED_DETAIL)
        assert card.buttons == ((CLOSE_TEXT, ACTION_BACK), (DIAL_PIN_DONE_TEXT, ACTION_DONE))

    def test_every_transition_lands_on_a_step_of_the_change_purpose(self):
        steps = dpin._PIN_PURPOSES[dds.PIN_DIAL_CHANGE].steps
        for (step, _outcome), (after, _note, _hold) in dpin._DIAL_PIN_STEPS.items():
            assert step in dpin._DIAL_PIN_ACTS and after in steps
        assert set(dpin._PIN_PURPOSES[dds.PIN_DIAL_SET].steps) == set(steps) - {"current"}

    def test_the_digits_are_never_logged(self, caplog):
        caplog.set_level(logging.DEBUG)
        display, _ = _dial_keypad()
        for digits in ("0000", "1357", "4821", "4822", "4821", "4821"):
            _ok(display, digits)
        _view(display)
        for pin in ("0000", "1357", "4821", "4822"):
            assert pin not in caplog.text


class TestDialPinWaits:
    def test_a_back_off_rests_the_keys_and_counts_down(self):
        display, _ = _dial_keypad()
        for _ in range(pg.MAX_ATTEMPTS):
            _ok(display, "0000")
        view = _view(display)
        assert not view.keys_live and not view.ok_live
        assert view.line == pin_wait_line(pg.BACKOFF_BASE_S) and view.failed
        _type(display, "13")
        assert display._pin.digits == ""
        now = time.monotonic()
        deadline = display._pin_deadline()
        assert deadline is not None and now < deadline <= now + 1.1
        assert display._pin_fire() is False
        real_time = time.time()
        with patch("time.time", return_value=real_time + 1.0):
            assert display._pin_fire() is True
        with patch("time.time", return_value=real_time + pg.BACKOFF_BASE_S + 1):
            view = _view(display)
        assert view.keys_live and view.line == DIAL_PIN_WRONG_TEXT

    def test_a_network_back_off_does_not_hold_the_panel(self):
        display, _ = _dial_keypad()
        for _ in range(pg.MAX_ATTEMPTS):
            pg.authorise("10.0.0.2", "0000", "1357")
        assert _view(display).keys_live
        _ok(display, "1357")
        assert display._pin.step == "new"

    def test_a_longer_stored_pin_sends_to_the_web_ui_and_ok_stays_faded(self):
        display, holder = _dial_keypad(pin="12345678")
        _type(display, "1234")
        view = _view(display)
        assert view.line == DIAL_PIN_WEB_UI_TEXT and view.keys_live and not view.ok_live
        _ok(display, "")
        assert display._pin.step == "current" and display._pin.digits == "1234"
        assert holder["cfg"].pin == "12345678"

    def test_a_step_left_alone_closes_to_the_menu(self):
        display, _ = _dial_keypad()
        later = display._pin.stepped_at + dpin._STEP_TIMEOUT_S
        with patch("time.monotonic", return_value=later):
            assert display._pin_reading(later) is None
            assert _view(display) is None
        assert display._requested_screen() == "settings"


class TestDialPinCloses:
    @pytest.mark.parametrize("taps", [[], ["1357"], ["1357", "4821"]])
    def test_x_at_any_step_keeps_nothing_and_returns_to_the_menu(self, taps):
        display, holder = _dial_keypad()
        saved = []
        for digits in taps:
            saved += _ok(display, digits)
        _type(display, "48")
        display.pin_close()
        _fold(display)
        assert display._screen == "settings" and display._pin is None
        assert saved == [] and holder["cfg"].pin == "1357"


class TestFocusClear:
    """A cleared focus closes a speaker's keypad (its PIN belongs to the
    focused appliance) but never the dial's own PIN keypad."""

    @pytest.mark.parametrize("purpose,closes", [
        (dpin.PIN_SPEAKER, True), (dpin.PIN_DIAL_CHANGE, False), (dpin.PIN_DIAL_SET, False),
    ])
    def test_the_purpose_decides(self, purpose, closes):
        display, _fb, _gt = make_display(targets=[])
        display._pin = dds.PinScreenState(purpose=purpose, step="pin", digits="", key="", opened_at=0.0)
        assert display._closes_on_focus_clear_of("pin") is closes

    def test_other_screens_keep_their_policy(self):
        display, _fb, _gt = make_display(targets=[])
        assert display._closes_on_focus_clear_of("repeat") is display._policy_of("repeat").closes_on_focus_clear
