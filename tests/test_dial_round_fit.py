"""The round-button layouts at every proportion on every round panel: every
control stays inside the panel and clear of its neighbours, every text box
holds its text at the real font, the cards' text fits the room the buttons
leave it, and every screen composes.

The geometry comes from the one snapshot the Medium golden uses
(dial_round_snapshot_support), the text is measured with the real font, and
the pairs of zones that overlap on purpose are listed in _ALLOWED_OVERLAPS.
"""
from __future__ import annotations

import itertools
import sys
from pathlib import Path

import pytest

_DIAL = str(Path(__file__).parent.parent / "dial")
if _DIAL not in sys.path:
    sys.path.insert(0, _DIAL)

from PIL import Image, ImageDraw  # noqa: E402

import dial_button_layout as bl  # noqa: E402
import dial_display_render as render  # noqa: E402
import dial_display_views as views  # noqa: E402
from dial_core_state import PIN_LENGTH, UPDATE_CHECK_AVAILABLE, UpdateCheck  # noqa: E402
from dial_display_compositor import DialDisplayCompositor  # noqa: E402
from dial_display_draw import _load_font, _text_size  # noqa: E402
from dial_display_profiles import DISPLAY_PROFILES, mm_per_px_for_profile, mm_per_px_for_size  # noqa: E402
from dial_display_render_round import _block_height, _card_text_block, _card_text_box, _card_text_room  # noqa: E402
from dial_display_settings import restart_card, update_card, update_confirm_card, wifi_setup_card  # noqa: E402
from dial_display_state import (  # noqa: E402
    SETTINGS_RESTART, SETTINGS_UPDATE, SETTINGS_UPDATE_CONFIRM, SETTINGS_WIFI_SETUP, SettingsCardState)
from dial_layout_metrics import ROUND_PROPORTIONS, metrics_for  # noqa: E402
from dial_round_snapshot_support import ROUND_PANELS, raw_snapshot  # noqa: E402
from dial_touch_layout import _touch_reach_px  # noqa: E402
from dial_touch_zones import GEOMETRY_PIN, TouchZone as Z  # noqa: E402
from dial_warning_page import card_roles, status_card  # noqa: E402
from dial_warning_text import WARNING_DESCRIPTORS  # noqa: E402
from dial_warnings import ACTION_CLOSE, ACTION_RESTART  # noqa: E402

_CASES = [(panel, key) for panel in ROUND_PANELS for key in ROUND_PROPORTIONS]
_IDS = [f"{panel[0]}-{key}" for panel, key in _CASES]

# Where the PIN keypad is not drawn (its card and grid do not fit).
_KEYPAD_HIDDEN = {("320x240", "small"), ("480x320", "small")}

# Pairs of zones whose drawn rects overlap on purpose: the top band's bell
# slot over the name and the volume readout (the bell is listed first, so it
# wins where they meet), and the idle screen's one corner button listed as
# a bell and as the settings control (only one is live at a time). The
# background strips (the artwork, the idle replay area) lie under the
# controls and are not compared.
_ALLOWED_OVERLAPS = {
    frozenset(pair) for pair in (
        (Z.BAND_BELL, Z.NAME), (Z.BAND_BELL, Z.OUTPUTS), (Z.IDLE_BELL, Z.IDLE_SETTINGS),
    )
}
_BACKGROUND_ZONES = {Z.ARTWORK, Z.IDLE_REPLAY}

# Boxes that hold a control on purpose: the keypad's card has the round
# close in its corner, beside its title.
_HOLDS_CONTROL = {("keypad", "card", "close")}

_FIXED_LIST_TITLES = (
    views.SELECTOR_TITLE, views.PICKER_TITLE, views.OUTPUTS_TITLE, "Info", "Settings",
)
_WIDEST_READING = "88:88 / 88:88"


@pytest.fixture(params=_CASES, ids=_IDS)
def case(request):
    panel, key = request.param
    name, width, height, mm = panel
    metrics = metrics_for(width, height, key, mm)
    return name, key, width, height, metrics


@pytest.fixture
def snap(case):
    _name, _key, width, height, metrics = case
    return raw_snapshot(width, height, metrics)


def _inside(rect, width, height) -> bool:
    return (rect[0] >= 0 and rect[1] >= 0 and rect[2] <= width and rect[3] <= height
            and rect[0] < rect[2] and rect[1] < rect[3])


def _overlap(a, b) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


def _contains(outer, inner) -> bool:
    return outer[0] <= inner[0] and outer[1] <= inner[1] and outer[2] >= inner[2] and outer[3] >= inner[3]


def _text_w(text: str, size: int) -> int:
    measured = _text_size(ImageDraw.Draw(Image.new("RGB", (4, 4))), text, _load_font(size))
    return measured[0] if measured is not None else 0


def _title_size(metrics) -> int:
    return round(metrics.font_body * 19 / 18)


def _keypad_shown(name: str, key: str) -> bool:
    return (name, key) not in _KEYPAD_HIDDEN


# ---- the touch tables --------------------------------------------------------

class TestZoneTables:
    def test_every_rect_and_reach_is_inside_the_panel(self, case, snap):
        name, key, width, height, _metrics = case
        for geometry, entries in snap["geometry"].items():
            if geometry == GEOMETRY_PIN and not _keypad_shown(name, key):
                continue
            for entry in entries:
                assert _inside(entry.rect, width, height), (geometry, entry.zone, entry.rect)
                if entry.reach is not None:
                    assert _inside(entry.reach, width, height), (geometry, entry.zone, entry.reach)
                    assert _contains(entry.reach, entry.rect), (geometry, entry.zone)

    def test_drawn_rects_of_distinct_zones_do_not_overlap(self, case, snap):
        name, key, _w, _h, _m = case
        for geometry, entries in snap["geometry"].items():
            if geometry == GEOMETRY_PIN and not _keypad_shown(name, key):
                continue
            for a, b in itertools.combinations(entries, 2):
                if frozenset((a.zone, b.zone)) in _ALLOWED_OVERLAPS:
                    continue
                if a.zone in _BACKGROUND_ZONES or b.zone in _BACKGROUND_ZONES:
                    continue
                assert not _overlap(a.rect, b.rect), (geometry, a.zone, a.rect, b.zone, b.rect)


# ---- display-only boxes ------------------------------------------------------

def _wide_title(metrics):
    """The speaker page's and hints' title box, which runs to the margin."""
    box = bl.list_header(metrics.width, metrics).title
    return (box[0], box[1], metrics.width - bl.px(metrics, 6), box[3])


def _screens(snap, metrics):
    """Per screen: the drawn controls and the display-only boxes that must
    stay clear of them, each as {name: rect}."""
    header, rows = snap["list_header"], snap["list_rows"]
    out = snap["output_buttons"]
    repeat = snap["replaying_buttons"]
    eq = snap["eq_layout_for"]
    keypad = snap["keypad_buttons"]
    track_y = out.track[2]
    screens = {
        "list": (
            {"close": header.close.rect, "updown": header.updown},
            {"title": header.title, "card": rows[0]},
        ),
        "speaker": (
            {"close": out.header.close.rect, "down": out.down.rect, "up": out.up.rect},
            {"title": _wide_title(metrics), "switch_row": out.switch_row, "caption": out.caption,
             "track": (out.track[0], track_y - bl.px(metrics, 6), out.track[1], track_y + bl.px(metrics, 6))},
        ),
        "replaying": (
            {"restart": repeat.restart.rect, "stop": repeat.stop.rect},
            {"readout": repeat.readout},
        ),
        "eq": (
            {f"{name}_{side}": getattr(bar, side) for name, bar in (("bass", eq.bass), ("treble", eq.treble))
             for side in ("down", "up")},
            {f"{name}_{box}": getattr(bar, box) for name, bar in (("bass", eq.bass), ("treble", eq.treble))
             for box in ("caption", "track")},
        ),
    }
    for label, cb in (("card", snap["card_buttons"]), ("card_action", snap["card_buttons_action"])):
        controls = {"close": cb.close.rect, "next": cb.next.rect}
        if cb.action is not None:
            controls["action"] = cb.action.rect
        text_top = cb.close.rect[3] + bl.px(metrics, 4)
        screens[label] = (controls, {"bell": cb.bell, "text": (cb.card[0], text_top, cb.card[2], cb.foot)})
    if bl.keypad_fits(metrics):
        screens["keypad"] = (
            {"close": keypad.close.rect, **{f"key_{k}": placed.rect for k, placed in keypad.keys}},
            {"card": keypad.card, "title": keypad.title, "instruction": keypad.instruction,
             "status": keypad.status},
        )
    return screens


class TestDisplayBoxes:
    def test_boxes_lie_inside_the_panel_and_clear_of_the_controls(self, case, snap):
        _name, _key, width, height, metrics = case
        for screen, (controls, boxes) in _screens(snap, metrics).items():
            for box_name, box in boxes.items():
                assert _inside(box, width, height), (screen, box_name, box)
                for control_name, control in controls.items():
                    if (screen, box_name, control_name) in _HOLDS_CONTROL:
                        continue
                    assert not _overlap(box, control), (screen, box_name, box, control_name, control)

    def test_the_timer_readout_is_inside_the_panel_below_the_top_band(self, case, snap):
        _name, _key, width, height, metrics = case
        box = snap["timer_readout"]
        assert _inside(box, width, height)
        assert box[1] >= metrics.band_h

    def test_the_list_title_holds_the_longest_fixed_title_and_four_em_of_a_name(self, case, snap):
        name, _key, _w, _h, metrics = case
        box = snap["list_header"].title
        assert box[2] - box[0] >= 4 * _title_size(metrics)
        # At the body size, to which a title steps down before it is cut short.
        assert box[2] - box[0] >= max(_text_w(t, metrics.font_body) for t in _FIXED_LIST_TITLES)

    def test_the_captions_hold_five_em(self, case, snap):
        metrics = case[4]
        caption = snap["output_buttons"].caption
        assert caption[2] - caption[0] >= 5 * metrics.font_body
        eq = snap["eq_layout_for"]
        for bar in (eq.bass, eq.treble):
            assert bar.caption[2] - bar.caption[0] >= 5 * metrics.font_body

    def test_a_stretched_button_is_at_least_twice_its_height_wide(self, case, snap):
        stretched = {
            "updown": snap["list_header"].updown,
            "repeat_capsule": snap["repeat_capsule"].rect,
            "timer_readout": snap["timer_readout"],
            "replaying_readout": snap["replaying_buttons"].readout,
            "card_action": snap["card_buttons_action"].action.rect,
        }
        for name, rect in stretched.items():
            assert rect[2] - rect[0] >= 2 * (rect[3] - rect[1]), (name, rect)

    def test_the_replaying_readout_holds_the_widest_reading(self, case, snap):
        metrics = case[4]
        readout = snap["replaying_buttons"].readout
        need = _text_w(_WIDEST_READING, metrics.font_body) + 2 * bl.px(metrics, 8)
        assert readout[2] - readout[0] >= need

    def test_a_raised_readout_lies_in_the_artwork_strip_below_the_top_band(self, case, snap):
        _name, _key, width, height, metrics = case
        rb = snap["replaying_buttons"]
        if rb.readout[3] > rb.restart.rect[1]:
            pytest.skip("the readout sits between the buttons")
        assert rb.readout[1] >= metrics.band_h + _touch_reach_px(metrics)
        assert rb.readout[3] <= height - metrics.band_h
        assert rb.readout[0] >= 0 and rb.readout[2] <= width

    def test_the_repeat_capsule_holds_its_label_and_switch(self, case, snap):
        metrics = case[4]
        capsule = snap["repeat_capsule"].rect
        label_end = capsule[0] + bl.px(metrics, 20) + _text_w("Repeat Play", metrics.font_body)
        sw_w = bl.px(metrics, 24) * views_switch_aspect()
        switch_start = capsule[2] - bl.px(metrics, 16) - sw_w
        assert label_end <= switch_start

    def test_the_repeat_capsule_stays_inside_the_panel_margin(self, case, snap):
        _name, _key, width, _h, metrics = case
        capsule = snap["repeat_capsule"].rect
        assert capsule[0] >= bl.px(metrics, 6) and capsule[2] <= width - bl.px(metrics, 6)


def views_switch_aspect() -> float:
    from dial_display_draw import SWITCH_ASPECT
    return SWITCH_ASPECT


# ---- the offered table -------------------------------------------------------

class TestOfferedLayoutsAreChecked:
    """A round layout may be offered by a screen type only where it is one of
    the cases this check runs: the same panel size and density, and the same
    layout."""

    def test_every_offered_round_layout_is_a_checked_case(self):
        checked = {(w, h, round(mm, 4), key) for (_n, w, h, mm), key in _CASES}
        for profile in DISPLAY_PROFILES.values():
            for layout in profile.layouts:
                if layout == "tiny":
                    continue
                mm = round(mm_per_px_for_profile(profile), 4)
                assert (profile.width, profile.height, mm, layout) in checked, (profile.key, layout)

    def test_every_offered_round_layout_can_be_built(self):
        for profile in DISPLAY_PROFILES.values():
            for layout in profile.layouts:
                metrics_for(profile.width, profile.height, layout, mm_per_px_for_profile(profile))


# ---- the keypad's gate -------------------------------------------------------

class TestKeypadGate:
    def test_hidden_exactly_where_the_card_and_grid_do_not_fit(self, case):
        name, key, _w, _h, metrics = case
        assert bl.keypad_fits(metrics) == _keypad_shown(name, key)

    def test_never_on_a_tier_without_round_buttons(self):
        assert not bl.keypad_fits(metrics_for(160, 128, "tiny", 0.2231))
        assert not bl.keypad_fits(metrics_for(240, 240, "tiny", 0.0973))


# ---- the cards' text ---------------------------------------------------------

def _shipped_cards():
    """(name, title, message, detail, source, severity, roles): the card
    texts the dial shows, with the longest an appliance may send."""
    check = UpdateCheck(UPDATE_CHECK_AVAILABLE, "0.8.0", "0.8.1", "stable", 1.0)
    cards = []
    for name, build, step in (
        ("update", update_card, SETTINGS_UPDATE), ("update_confirm", update_confirm_card, SETTINGS_UPDATE_CONFIRM),
        ("restart", restart_card, SETTINGS_RESTART), ("wifi_confirm", wifi_setup_card, SETTINGS_WIFI_SETUP),
    ):
        card = build(SettingsCardState(step=step, note="", starting=False, opened_at=0.0), check)
        cards.append((name, card))
    for status_id in ("wifi_setup", "wifi_setup_recovery", "wifi_setup_first_run"):
        desc = next(d for d in WARNING_DESCRIPTORS if d.id == status_id)
        cards.append((status_id, status_card(desc, ("autostream-dial_1A2B", ""))))
    out = [(name, c.title, c.message, c.detail, c.source, c.severity, card_roles(c.buttons)) for name, c in cards]
    long_text = "Check the stylus and the belt soon, then run the calibration again to be sure. " * 2
    out += [
        ("appliance_max", "Turntable stylus worn out for good", long_text[:120], long_text[:120],
         "Turntable · 1 of 2", "warning", "can"),
        ("appliance_max_noaction", "Turntable stylus worn out for good", long_text[:120], long_text[:120],
         "Turntable · 1 of 2", "warning", "cn"),
        ("sd_health", "SD card failing", "4% of life left", "Replace it soon to keep your settings.",
         "This dial", "critical", "ca"),
    ]
    return out


class TestCardText:
    @pytest.mark.parametrize("card", _shipped_cards(), ids=lambda c: c[0])
    def test_the_text_block_fits_the_room_the_buttons_leave(self, case, card):
        _name, _key, width, height, metrics = case
        _label, title, message, detail, source, severity, roles = card
        body = views.Body(views.BODY_CARD, title=title, line=message, detail=detail, source=source,
                          severity=severity, card_roles=roles)
        cb = bl.card_buttons(width, height, metrics, action="a" in roles)
        box, room = _card_text_box(metrics, body, cb), _card_text_room(metrics, body, cb)
        draw = ImageDraw.Draw(Image.new("RGB", (width, height)))
        text_w = cb.card[2] - cb.card[0] - 2 * bl.px(metrics, 12)
        parts, gap = _card_text_block(draw, metrics, body, room, text_w)
        block = _block_height(parts, gap)
        assert block <= room, (room, block)
        # Centred on the box, the block clears the source line (or the foot).
        assert (box[1] + box[3]) / 2 + block / 2 <= cb.foot - bl.px(metrics, 28 if source else 0) + 1

    @pytest.mark.parametrize("which", ["starting", "reconnecting"])
    def test_the_busy_card_keeps_its_text_and_dots_inside_the_card(self, case, which):
        _name, _key, width, height, metrics = case
        if which == "starting":
            card = wifi_setup_card(SettingsCardState(step=SETTINGS_WIFI_SETUP, note="", starting=True, opened_at=0.0),
                                   UpdateCheck(UPDATE_CHECK_AVAILABLE, "0.8.0", "0.8.1", "stable", 1.0))
        else:
            desc = next(d for d in WARNING_DESCRIPTORS if d.id == "wifi_setup_reconnecting")
            card = status_card(desc, ("x", "reconnecting"))
        assert card.busy and card_roles(card.buttons) == ""
        body = views.Body(views.BODY_CARD, title=card.title, dot_lit=1, card_roles="")
        cb = bl.card_buttons(width, height, metrics, action=False)
        box, room = _card_text_box(metrics, body, cb), _card_text_room(metrics, body, cb)
        strip = bl.px(metrics, 24)
        draw = ImageDraw.Draw(Image.new("RGB", (width, height)))
        parts, gap = _card_text_block(draw, metrics, body, room - strip,
                                      cb.card[2] - cb.card[0] - 2 * bl.px(metrics, 12))
        # The title may wrap on a small panel, but it is whole and the block fits above the dots.
        assert " ".join(line for line, _font, _colour in parts) == card.title, parts
        block = _block_height(parts, gap)
        assert block <= room - strip
        dots_y = (box[1] + box[3] - strip) / 2 + block / 2 + bl.px(metrics, 16)
        assert dots_y + bl.px(metrics, 3) <= cb.foot

    def test_the_restarting_screens_dots_sit_under_its_word_inside_the_card(self, case):
        _name, _key, width, height, metrics = case
        if not metrics.round_buttons:
            pytest.skip("the compact tier draws no dots")
        gap, y = bl.px(metrics, 14), height // 2 + bl.px(metrics, 21)
        for lit in range(3):
            frame = DialDisplayCompositor().compose_restarting(
                width, height, lit, rotate=False, bgr=False, metrics=metrics).convert("RGB")
            levels = [frame.getpixel((width // 2 + (i - 1) * gap, y))[0] for i in range(3)]
            assert levels[lit] == 255 and all(v == 80 for i, v in enumerate(levels) if i != lit), levels
            assert y + bl.px(metrics, 3) < height - bl.px(metrics, 6)

    @pytest.mark.parametrize("status_id", ["wifi_setup", "wifi_setup_recovery", "wifi_setup_first_run"])
    def test_the_setup_cards_always_show_the_hotspot_name_in_full(self, case, status_id):
        _name, _key, width, height, metrics = case
        name = "autostream-dial_DDDD"  # the widest hex digits
        desc = next(d for d in WARNING_DESCRIPTORS if d.id == status_id)
        card = status_card(desc, (name, ""))
        roles = card_roles(card.buttons)
        body = views.Body(views.BODY_CARD, title=card.title, line=card.message, detail=card.detail,
                          severity=card.severity, card_roles=roles)
        cb = bl.card_buttons(width, height, metrics, action="a" in roles)
        draw = ImageDraw.Draw(Image.new("RGB", (width, height)))
        parts, _gap = _card_text_block(draw, metrics, body, _card_text_room(metrics, body, cb),
                                       cb.card[2] - cb.card[0] - 2 * bl.px(metrics, 12))
        lines = [line for line, _font, _colour in parts]
        assert name in lines, lines

    def test_a_card_that_fits_at_full_size_is_not_trimmed(self, case):
        _name, _key, width, height, metrics = case
        body = views.Body(views.BODY_CARD, title="Wi-Fi setup", line="autostream-dial_1A2B",
                          card_roles="c")
        cb = bl.card_buttons(width, height, metrics, action=False)
        draw = ImageDraw.Draw(Image.new("RGB", (width, height)))
        parts, _gap = _card_text_block(draw, metrics, body, _card_text_room(metrics, body, cb),
                                       cb.card[2] - cb.card[0] - 2 * bl.px(metrics, 12))
        assert parts[0][1].size == round(metrics.font_body * 20 / 18)


# ---- the name beside the bell ------------------------------------------------

class TestNameBesideBell:
    def _name_box(self, case, monkeypatch, bell):
        _name, _key, width, height, metrics = case
        seen = {}
        real = render._draw_top_band_content

        def spy(img, **kwargs):
            seen["name_rect"] = kwargs["name_rect"]
            return real(img, **kwargs)

        monkeypatch.setattr(render, "_draw_top_band_content", spy)
        layout = render.layout_for(width, height, metrics=metrics)
        header = views.Header(name="Turntable", volume=45, dots_filled=0, dots_count=2, bell=bell)
        render._draw_header(Image.new("RGB", (width, height)), layout, header, metrics)
        return seen["name_rect"], layout

    def test_the_name_ends_before_the_bell_slot_while_a_bell_shows(self, case, monkeypatch):
        metrics = case[4]
        name_rect, layout = self._name_box(case, monkeypatch, views.BellBadge("warning", 2))
        slot = bl.band_bell_slot(layout.volume_cluster, metrics)
        assert name_rect[2] <= min(layout.name[2], slot[0] - bl.px(metrics, 4))

    def test_without_a_bell_the_name_keeps_its_zone(self, case, monkeypatch):
        name_rect, layout = self._name_box(case, monkeypatch, None)
        assert name_rect == layout.name

    def test_a_name_zone_clear_of_the_slot_is_left_alone(self, case, monkeypatch):
        metrics = case[4]
        name_rect, layout = self._name_box(case, monkeypatch, views.BellBadge("warning", 2))
        slot = bl.band_bell_slot(layout.volume_cluster, metrics)
        if layout.name[2] <= slot[0] - bl.px(metrics, 4):
            assert name_rect == layout.name


# ---- every screen composes ---------------------------------------------------

def _compose_all(width, height, metrics):
    """Every body the round layouts draw, each composed once."""
    comp = DialDisplayCompositor()
    kw = dict(rotate=False, bgr=False, metrics=metrics)
    base = Image.new("RGB", (width, height), (60, 80, 100))
    bell = views.BellBadge("warning", 2)
    rows = tuple((f"Speaker {i}", i == 0, "", views.DEFAULT_MARK if i == 1 else "")
                 for i in range(metrics.rows_per_page))
    check = UpdateCheck(UPDATE_CHECK_AVAILABLE, "0.8.0", "0.8.1", "stable", 1.0)
    frames = {
        "playing": comp.compose(
            base, width, height, is_artwork=False, rotate=False, bgr=False, metrics=metrics,
            overlay=views.OverlayState(visible=True, muted=False, artist="An Artist", volume=42,
                                       name="Turntable", title="A Long Track Title", dots=True,
                                       album="An Album", eq_pages=True, bell=bell)),
        "playing_timer": comp.compose(
            base, width, height, is_artwork=False, rotate=False, bgr=False, metrics=metrics,
            overlay=None, timer_text="12:34 / 56:78", timer_alpha=1.0),
        "idle": comp.compose_idle(base, width, height, bell=bell, **kw),
        "list": comp.compose_list(
            width, height, views.ListState(rows=rows, title=views.SELECTOR_TITLE, has_next=True,
                                           row_mark=views.ROW_MARK_PLAY), base=base, **kw),
        "speaker": comp.compose_output(
            width, height, views.OutputViewState(name="Turntable", output_name="Lounge", selected=True,
                                                 level=45), **kw),
        "eq": comp.compose_eq(
            width, height, views.EqViewState(name="Turntable", bass_db=2, treble_db=3, loaded=True,
                                             volume=36), **kw),
        "hint": comp.compose_info_value(
            width, height, views.InfoValueView(label="Not authorised", value="Allow this dial in the web UI"),
            **kw),
        "repeat_enable": comp.compose_repeat(
            width, height, views.RepeatViewState(
                name="Turntable", layout="enable", armed=True, line="", start_enabled=False, stop_enabled=False,
                stop_pressed=False, volume=36, eq_pages=True), base=base, **kw),
        "repeat_replaying": comp.compose_repeat(
            width, height, views.RepeatViewState(
                name="Turntable", layout="replaying", armed=True, line="88:88 / 88:88", start_enabled=True,
                stop_enabled=True, stop_pressed=False, volume=36, eq_pages=True, counter_second=120),
            base=base, **kw),
        "starting": comp.compose_starting(width, height, **kw),
        "restarting": comp.compose_restarting(width, height, **kw),
    }
    if bl.keypad_fits(metrics):
        frames["pin"] = comp.compose_pin(
            width, height, views.PinViewState(
                title="Lounge TV", instruction="Enter the speaker's PIN", digits="48", length=PIN_LENGTH,
                line="", failed=False, ok_live=False), base=base, **kw)
    for label, title, message, detail, source, severity, roles in _shipped_cards():
        buttons = tuple({"c": "Close", "n": "Next", "a": "Restart"}[r] for r in "cna" if r in roles)
        actions = tuple({"c": ACTION_CLOSE, "n": "next", "a": ACTION_RESTART}[r] for r in "cna" if r in roles)
        frames[f"card_{label}"] = comp.compose_warning(
            width, height, views.WarningView(title=title, message=message, detail=detail, source=source,
                                             severity=severity, buttons=buttons, actions=actions), **kw)
    return frames


class TestEveryScreenComposes:
    def test_each_screen_composes_at_the_panel_size(self, case):
        _name, _key, width, height, metrics = case
        for label, image in _compose_all(width, height, metrics).items():
            assert image is not None, label
            assert image.size == (width, height), label
