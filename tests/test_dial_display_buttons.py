"""The round and stretched buttons (dial_display_buttons) and where they sit
(dial_button_layout).

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

Image = pytest.importorskip("PIL.Image", reason="Pillow not installed")

REPO_ROOT = Path(__file__).parent.parent
for _p in (str(REPO_ROOT / "dial"), str(REPO_ROOT / "core")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dial_button_layout as bl  # noqa: E402
from dial_display_buttons import ButtonSpec, buttons_for, draw_button  # noqa: E402
from dial_display_draw import (  # noqa: E402
    GLYPH_COG,
    GLYPH_MINUS,
    GLYPH_PLUS,
    GLYPH_WIFI,
    _glyph_tile,
)
from dial_display_views import (  # noqa: E402
    ROW_MARK_CHEVRON, ROW_MARK_PLAY, SHAPE_CAPSULE, SHAPE_CIRCLE, Button, ButtonFace,
)
from dial_test_support import legacy_metrics_for
from dial_touch_layout import layout_for  # noqa: E402

RICH = legacy_metrics_for(320, 240, 0.1778)
LARGE = legacy_metrics_for(640, 480, 0.127)
COMPACT_128 = legacy_metrics_for(128, 128, 0.2021)
COMPACT_240 = legacy_metrics_for(240, 240, 0.0973)


def _render(button: Button, base_rgb=(0, 0, 0), size=(120, 80), metrics=RICH) -> np.ndarray:
    img = Image.new("RGB", size, base_rgb)
    draw_button(img, button, metrics)
    return np.asarray(img, dtype=np.int32)


def _circle(faces=(ButtonFace(glyph=GLYPH_PLUS),), **kw) -> Button:
    return Button(SHAPE_CIRCLE, (30, 10, 76, 56), faces=faces, **kw)


def _capsule(**kw) -> Button:
    return Button(SHAPE_CAPSULE, (4, 20, 116, 60), dividers=(60,), **kw)


class TestTheButtonIsAlphaOver:
    """Drawn over black and over white, a button separates into the light
    it adds and how much of the base shows through; over any other base it
    must then be exactly add + keep * base (the reveal slide's and the alert
    pulse's contract), within LANCZOS rounding."""

    @pytest.mark.parametrize("button", [
        _circle(), _circle(pressed=True), _circle(alert=1.0), _circle(opacity=0.35),
        _capsule(), _capsule(pressed_span=(4, 60)),
    ])
    def test_any_base_is_add_plus_keep(self, button):
        black = _render(button, (0, 0, 0))
        white = _render(button, (255, 255, 255))
        keep = white - black
        for base in ((40, 90, 160), (200, 30, 10), (128, 128, 128)):
            got = _render(button, base)
            want = black + keep * np.array(base) / 255
            assert np.max(np.abs(got - want)) <= 2


class TestTheShape:
    def test_it_draws_inside_its_rect_plus_the_trace(self):
        b = _circle(faces=())
        drawn = np.argwhere(np.any(_render(b, (128, 128, 128)) != 128, axis=2))
        (y0, x0), (y1, x1) = drawn.min(axis=0), drawn.max(axis=0)
        assert x0 >= b.rect[0] - 1 and y0 >= b.rect[1] - 1
        assert x1 <= b.rect[2] and y1 <= b.rect[3]

    def test_the_corners_outside_the_circle_stay_untouched(self):
        img = _render(_circle(faces=()), (128, 128, 128))
        x0, y0 = 30, 10
        assert tuple(img[y0 + 1, x0 + 1]) == (128, 128, 128)

    def test_a_press_brightens_the_glass(self):
        plain = _render(_circle(faces=()), (0, 0, 0))
        pressed = _render(_circle(faces=(), pressed=True), (0, 0, 0))
        assert pressed[33, 53].sum() > plain[33, 53].sum()

    def test_a_pressed_span_lights_only_that_segment(self):
        plain = _render(_capsule(), (0, 0, 0))
        half = _render(_capsule(pressed_span=(4, 60)), (0, 0, 0))
        assert half[40, 30].sum() > plain[40, 30].sum()
        assert np.array_equal(half[:, 64:], plain[:, 64:])

    def test_the_alert_fills_the_glass_red(self):
        px = _render(_circle(faces=(), alert=1.0), (0, 0, 0))[33, 53]
        assert px[0] > 2 * px[1] and px[0] > 2 * px[2]

    def test_the_alert_blends_linearly_between_its_ends(self):
        # Linear up to the tile's 8-bit alpha and LANCZOS rounding; the pulse
        # itself blends its two ends and never draws a middle level.
        lo = _render(_circle(alert=0.0), (60, 60, 60))
        hi = _render(_circle(alert=1.0), (60, 60, 60))
        mid = _render(_circle(alert=0.5), (60, 60, 60))
        assert np.max(np.abs(mid - (lo + hi) / 2)) <= 4

    def test_opacity_zero_draws_nothing(self):
        assert np.all(_render(_circle(opacity=0.0), (90, 90, 90)) == 90)

    def test_an_unlit_face_is_fainter_than_a_lit_one(self):
        lit = _render(_circle(faces=(ButtonFace(glyph=GLYPH_PLUS),)), (0, 0, 0))
        unlit = _render(_circle(faces=(ButtonFace(glyph=GLYPH_PLUS, lit=False),)), (0, 0, 0))
        assert lit[33, 53].sum() > unlit[33, 53].sum()

    def test_a_button_running_off_the_panel_is_clipped_not_raised(self):
        img = Image.new("RGB", (40, 40), (0, 0, 0))
        draw_button(img, Button(SHAPE_CIRCLE, (-10, -10, 36, 36), faces=(ButtonFace(text="A"),)), RICH)
        assert img.size == (40, 40)


class TestPressedButtons:
    def test_the_matching_spec_is_pressed(self):
        specs = (ButtonSpec(_circle(), zone="mute"), ButtonSpec(_circle(), zone="up"))
        a, b = buttons_for(specs, "up")
        assert not a.pressed and b.pressed

    def test_a_segment_press_lights_only_its_span(self):
        spec = ButtonSpec(_capsule(), segments=(("list_up", None, (4, 60)), ("list_down", None, (60, 116))))
        (b,) = buttons_for((spec,), "list_down")
        assert b.pressed_span == (60, 116) and not b.pressed

    def test_nothing_pressed_leaves_every_button_as_given(self):
        specs = (ButtonSpec(_circle(), zone="mute"),)
        assert buttons_for(specs, None) == (specs[0].button,)


class TestTheNewGlyphs:
    @pytest.mark.parametrize("kind", [GLYPH_MINUS, GLYPH_PLUS, GLYPH_COG])
    def test_it_paints_inside_its_box(self, kind):
        alpha = np.asarray(_glyph_tile(kind, (), 40, 40, 4).getchannel("A"))
        assert alpha.max() > 200
        assert alpha[0, :].max() == alpha[-1, :].max() == alpha[:, 0].max() == alpha[:, -1].max() == 0

    def test_the_cog_has_a_hole(self):
        alpha = np.asarray(_glyph_tile(GLYPH_COG, (), 40, 40, 4).getchannel("A"))
        assert alpha[20, 20] == 0 and alpha[20, 20 + 7] > 200

    def test_a_tight_wifi_fills_its_box_height(self):
        alpha = np.asarray(_glyph_tile(GLYPH_WIFI, (3, (255, 255, 255), True), 35, 27, 4).getchannel("A"))
        rows = np.where(alpha.max(axis=1) > 40)[0]
        assert rows.min() <= 1 and rows.max() >= 25


class TestTheLayout:
    @pytest.mark.parametrize("metrics", [RICH, LARGE])
    def test_the_playing_buttons_and_their_trace_sit_inside_the_bottom_band(self, metrics):
        w, h = metrics.width, metrics.height
        band = layout_for(w, h, metrics=metrics).bottom_band
        for placed in bl.playing_buttons(w, h, metrics):
            x0, y0, x1, y1 = placed.rect
            assert y0 - 1 >= band[1] and y1 + 1 <= band[3]
            assert placed.reach[0] <= x0 and placed.reach[2] >= x1

    def test_the_playing_buttons_are_46_px_in_even_thirds_on_320x240(self):
        rects = [p.rect for p in bl.playing_buttons(320, 240, RICH)]
        assert [r[2] - r[0] for r in rects] == [46, 46, 46]
        assert [round((r[0] + r[2]) / 2) for r in rects] == [53, 160, 267]

    @pytest.mark.parametrize("metrics,d", [(COMPACT_128, 34), (COMPACT_240, 64), (RICH, 46)])
    def test_the_idle_corner_button_is_sized_for_the_panel(self, metrics, d):
        idle = bl.idle_buttons(metrics.width, metrics.height, metrics)
        assert idle.corner.rect[2] - idle.corner.rect[0] == d
        reach = idle.corner.reach
        assert reach[2] - reach[0] >= (metrics.touch_min_px or 0)

    def test_the_wifi_box_shares_the_corner_buttons_centre_line(self):
        idle = bl.idle_buttons(320, 240, RICH)
        r, wbox = idle.corner.rect, idle.wifi
        assert abs((r[1] + r[3]) / 2 - (wbox[1] + wbox[3]) / 2) <= 1
        assert wbox[3] - wbox[1] == 27 and wbox[2] <= 320

    def test_four_list_rows_fit_under_the_header(self):
        card, row_h, rows = bl.list_rows(320, RICH)
        assert len(rows) == 4 and row_h == 44 and card[3] <= 240
        assert rows[0][1] == bl.list_header(320, RICH).card_top

    def test_the_up_down_button_is_116_wide_and_split_in_two(self):
        header = bl.list_header(320, RICH)
        x0, _, x1, _ = header.updown
        assert x1 - x0 == 116 and header.up.rect[2] == header.down.rect[0] == header.divider_x
        assert header.up_cx == x0 + 20 + 6 and header.down_cx == x1 - 20 - 6

    def test_the_replaying_readout_leaves_16_px_either_side(self):
        rb = bl.replaying_buttons(320, 240, RICH)
        assert rb.readout[0] - rb.restart.rect[2] == 16 and rb.stop.rect[0] - rb.readout[2] == 16

    @pytest.mark.parametrize("action", [False, True])
    def test_a_card_fits_the_panel(self, action):
        cb = bl.card_buttons(320, 240, RICH, action=action)
        assert cb.card[3] <= 240 and (cb.action is None) == (not action)
        if action:
            # The card fills the panel and its action sits inside it, below the text.
            a = cb.action.rect
            assert cb.card[0] < a[0] and a[2] < cb.card[2] and a[3] < cb.card[3]
            assert cb.foot < a[1]
        else:
            assert cb.foot == cb.card[3]

    def test_the_speaker_page_volume_row_sits_inside_the_panel(self):
        ob = bl.output_buttons(320, 240, RICH)
        assert ob.down.rect[0] >= 0 and ob.up.rect[2] <= 320 and ob.up.rect[3] <= 240
        assert ob.track[0] < ob.track[1]

    def test_the_repeat_capsule_is_196_wide_in_the_bottom_band(self):
        placed = bl.repeat_capsule(320, 240, RICH)
        x0, y0, x1, y1 = placed.rect
        assert x1 - x0 == 196 and y0 >= 240 - 48 and y1 <= 240

    def test_the_repeat_capsule_keeps_its_width_when_the_panel_is_set_larger(self):
        # Set to 5 inches the band is capped below 48 px while the label's
        # text keeps its size, so the capsule must not narrow with the band.
        metrics = legacy_metrics_for(320, 240, mm_per_px=5.0 * 25.4 / 400, size_chosen=True)
        assert metrics.band_h < 48 and metrics.font_body == 18
        x0, y0, x1, y1 = bl.repeat_capsule(320, 240, metrics).rect
        assert x1 - x0 == 196 and y1 <= 240


class TestTouchAndDrawingAgree:
    """What the touch tables hit-test is what the screens draw: each round
    button's zone rect is its drawn circle (so only the circle lights) and
    its reach is the generous cell a finger may land in."""

    @pytest.mark.parametrize("metrics", [RICH, LARGE])
    def test_the_playing_zones_are_the_drawn_buttons(self, metrics):
        from dial_touch_layout import GEOMETRY_MAIN, TouchZone, zone_rects_for
        w, h = metrics.width, metrics.height
        entries = {e.zone: e for e in zone_rects_for(GEOMETRY_MAIN, w, h, metrics=metrics)}
        for zone, placed in zip((TouchZone.MUTE, TouchZone.DOWN, TouchZone.UP), bl.playing_buttons(w, h, metrics)):
            assert entries[zone].rect == placed.rect and entries[zone].reach == placed.reach

    @pytest.mark.parametrize("metrics", [RICH, LARGE])
    def test_the_eq_steppers_are_the_drawn_buttons_and_light_alone(self, metrics):
        from dial_display_round_frames import eq_frame
        from dial_display_views import EqViewState
        from dial_touch_layout import GEOMETRY_EQ, TouchZone, zone_rects_for
        w, h = metrics.width, metrics.height
        state = EqViewState(name="Turntable", bass_db=2, treble_db=-6, loaded=True, volume=30,
                            pressed=TouchZone.EQ_BASS_UP)
        frame = eq_frame(state, w, h, metrics, ())
        zones = [e for e in zone_rects_for(GEOMETRY_EQ, w, h, metrics=metrics) if e.zone.name.startswith("EQ_")]
        assert [b.rect for b in frame.buttons] == [e.rect for e in zones]
        assert [b.pressed for b in frame.buttons] == [False, True, False, False]
        assert frame.pressed == ()
        # Treble sits at its lower limit: its minus fades, its plus does not.
        assert [f.lit for b in frame.buttons for f in b.faces] == [True, True, False, True]


class TestTheIdleButton:
    """The idle screen on the tiers with round buttons: one round button top
    left (the settings cog, or the bell in its place while there is a
    warning) and the Wi-Fi glyph bare top right; nothing else is drawn."""

    @pytest.fixture(params=["rich", "compact128", "compact240"])
    def metrics(self, request):
        return {"rich": RICH, "compact128": COMPACT_128, "compact240": COMPACT_240}[request.param]

    def _idle(self, metrics, **kw):
        from dial_display_compositor import DialDisplayCompositor
        base = Image.new("RGB", (metrics.width, metrics.height), (14, 40, 65))
        return base, DialDisplayCompositor().compose_idle(
            base, metrics.width, metrics.height, rotate=False, bgr=False, metrics=metrics, wifi_bars=3, **kw)

    def test_only_the_corner_button_and_the_wifi_glyph_are_drawn(self, metrics):
        from dial_touch_layout import idle_layout_for
        from dial_display_views import BellBadge
        idle = idle_layout_for(metrics.width, metrics.height, metrics=metrics)
        for kw in ({}, {"bell": BellBadge("warning", 2)}):
            base, out = self._idle(metrics, **kw)
            diff = np.argwhere(np.any(np.asarray(out, dtype=np.int32) != np.asarray(base, dtype=np.int32), axis=2))
            c, wg = idle.corner, idle.wifi_glyph
            for y, x in diff:
                in_corner = c[0] - 1 <= x <= c[2] and c[1] - 1 <= y <= c[3]
                in_wifi = wg[0] <= x < wg[2] and wg[1] <= y < wg[3]
                assert in_corner or in_wifi

    def test_the_bell_takes_the_cogs_place(self, metrics):
        from dial_touch_layout import idle_layout_for
        from dial_display_views import BellBadge
        c = idle_layout_for(metrics.width, metrics.height, metrics=metrics).corner
        _, cog = self._idle(metrics)
        _, bell = self._idle(metrics, bell=BellBadge("warning", 2))
        assert cog.crop(c).tobytes() != bell.crop(c).tobytes()
        # The bell's orange shows inside the button.
        assert any(r > 150 and g < 140 and b < 100 for r, g, b in bell.crop(c).getdata())

    def test_the_bell_pulse_changes_only_its_button(self, metrics):
        from dial_display_compositor import _reset_render_caches
        from dial_display_views import BellBadge
        from dial_touch_layout import idle_layout_for
        _reset_render_caches()
        c = idle_layout_for(metrics.width, metrics.height, metrics=metrics).corner
        frames = [self._idle(metrics, bell=BellBadge("warning", 2), bell_level=lv)[1] for lv in (0.0, 0.5, 1.0)]
        cell = (max(0, c[0] - 1), max(0, c[1] - 1), c[2] + 1, c[3] + 1)

        def outside(img):
            masked = img.copy()
            masked.paste((0, 0, 0), cell)
            return masked.tobytes()
        assert len({outside(f) for f in frames}) == 1
        assert len({f.crop(cell).tobytes() for f in frames}) == 3

    def test_a_press_lights_the_cog(self, metrics):
        from dial_touch_layout import TouchZone, idle_layout_for
        c = idle_layout_for(metrics.width, metrics.height, metrics=metrics).corner
        _, plain = self._idle(metrics)
        _, pressed = self._idle(metrics, pressed=TouchZone.IDLE_SETTINGS)
        assert sum(sum(px) for px in pressed.crop(c).getdata()) > sum(sum(px) for px in plain.crop(c).getdata())


class TestTheRoundList:
    """The rich and large tiers' list: the header's round close and
    stretched up/down button over the rows in a card."""

    def _list(self, metrics=RICH, base=None, **kw):
        from dial_display_compositor import DialDisplayCompositor
        from dial_display_views import ListState
        return DialDisplayCompositor().compose_list(
            metrics.width, metrics.height, ListState(**kw), rotate=False, bgr=False, metrics=metrics, base=base)

    def test_a_next_page_lights_only_the_down_half(self):
        header = bl.list_header(320, RICH)
        rows = (("A", False), ("B", False))
        more = self._list(rows=rows, has_next=True)
        none = self._list(rows=rows)
        assert more.crop(header.down.rect).tobytes() != none.crop(header.down.rect).tobytes()
        assert more.crop(header.up.rect).tobytes() == none.crop(header.up.rect).tobytes()

    def test_the_playing_mark_is_the_accent_orange(self):
        from dial_display_views import PLAY_GLYPH
        _, _, rows = bl.list_rows(320, RICH)
        out = self._list(rows=(("Turntable", False, PLAY_GLYPH),))
        assert any(r > 200 and 80 < g < 140 and b < 80 for r, g, b in out.crop(rows[0]).getdata())

    def test_the_replay_picker_rows_carry_the_accent_play_mark(self):
        _, _, rows = bl.list_rows(320, RICH)
        state = (("Turntable", False, "18:42"),)
        marked = self._list(rows=state, row_mark=ROW_MARK_PLAY)
        plain = self._list(rows=state)
        mark = (rows[0][2] - 30, rows[0][1], rows[0][2], rows[0][3])
        assert any(r > 200 and 80 < g < 140 and b < 80 for r, g, b in marked.crop(mark).getdata())
        assert not any(r > 200 and 80 < g < 140 and b < 80 for r, g, b in plain.crop(mark).getdata())

    def test_the_settings_rows_carry_a_quiet_chevron_and_no_play_mark(self):
        _, _, rows = bl.list_rows(320, RICH)
        state = (("Software update", False),)
        marked = self._list(rows=state, row_mark=ROW_MARK_CHEVRON, plain_background=True)
        plain = self._list(rows=state, plain_background=True)
        x1 = rows[0][2]
        mark = (x1 - 22, rows[0][1], x1 - 6, rows[0][3])
        lit = [max(p) for p in marked.crop(mark).getdata()]
        assert max(lit) > max(max(p) for p in plain.crop(mark).getdata()) + 60
        # Drawn at 0.6 opacity: never the full glyph white, and never orange.
        assert max(lit) < 235
        assert not any(r > 200 and 80 < g < 140 and b < 80 for r, g, b in marked.crop(mark).getdata())
        # The rest of the row is untouched by the mark.
        rest = (rows[0][0], rows[0][1], x1 - 30, rows[0][3])
        assert marked.crop(rest).tobytes() == plain.crop(rest).tobytes()

    def test_a_pressed_row_lights_inside_the_card_only(self):
        from dial_touch_layout import TouchZone
        _, _, rows = bl.list_rows(320, RICH)
        rows_state = (("A", False), ("B", False))
        plain = self._list(rows=rows_state)
        pressed = self._list(rows=rows_state, pressed=(TouchZone.LIST_ROW, 1))
        assert pressed.crop(rows[1]).tobytes() != plain.crop(rows[1]).tobytes()
        assert pressed.crop(rows[0]).tobytes() == plain.crop(rows[0]).tobytes()

    def test_the_ground_is_the_artwork_blurred_and_dimmed_unless_plain(self):
        art = Image.new("RGB", (320, 240), (200, 120, 40))
        on_art = self._list(rows=(("A", False),), base=art)
        plain = self._list(rows=(("A", False),), base=art, plain_background=True)
        corner = (5, 235)
        assert on_art.getpixel(corner) != plain.getpixel(corner)
        assert sum(on_art.getpixel(corner)) < sum(art.getpixel(corner))

    def test_the_card_lets_the_artwork_show_through_only_over_artwork(self):
        from dial_display_round_frames import list_frame
        from dial_display_views import ListState
        _, _, rows = bl.list_rows(320, RICH)
        state = ListState(rows=(("A", False),))
        assert list_frame(state, 320, 240, RICH, Image.new("RGB", (320, 240)), 80).body.card_alpha == 80
        assert list_frame(state, 320, 240, RICH, None, 80).body.card_alpha is None
        # Two artworks differing only in colour: the see-through card
        # carries more of that difference than the plain card would.
        warm = self._list(rows=state.rows, base=Image.new("RGB", (320, 240), (220, 140, 40)))
        cool = self._list(rows=state.rows, base=Image.new("RGB", (320, 240), (40, 140, 220)))
        x, y = rows[0][2] - 12, (rows[0][1] + rows[0][3]) // 2
        assert abs(warm.getpixel((x, y))[0] - cool.getpixel((x, y))[0]) > 8

    def test_the_eq_page_sits_on_the_artwork_like_the_lists(self):
        from dial_display_compositor import DialDisplayCompositor
        from dial_display_views import EqViewState
        state = EqViewState(name="Turntable", bass_db=0, treble_db=0, loaded=True, volume=30)
        compose = lambda base: DialDisplayCompositor().compose_eq(  # noqa: E731
            320, 240, state, rotate=False, bgr=False, metrics=RICH, base=base)
        warm = compose(Image.new("RGB", (320, 240), (220, 140, 40)))
        plain = compose(None)
        corner = (5, 235)
        assert warm.getpixel(corner) != plain.getpixel(corner)
        assert warm.getpixel(corner)[0] > warm.getpixel(corner)[2]

    def test_the_header_shows_the_title(self):
        header = bl.list_header(320, RICH)
        titled = self._list(rows=(("A", False),), title="Speakers")
        bare = self._list(rows=(("A", False),))
        assert titled.crop(header.title).tobytes() != bare.crop(header.title).tobytes()


class TestTheSpeakerPage:
    """The rich and large tiers' speaker page: the list header, the switch
    row in a card, and the level bar between round minus and plus."""

    def _page(self, metrics=RICH, base=None, **kw):
        from dial_display_compositor import DialDisplayCompositor
        from dial_display_views import OutputViewState
        state = OutputViewState(**{"name": "Turntable", "output_name": "Lounge", "selected": True, "level": 45, **kw})
        return DialDisplayCompositor().compose_output(
            metrics.width, metrics.height, state, rotate=False, bgr=False, metrics=metrics, base=base)

    @pytest.mark.parametrize("metrics", [RICH, LARGE])
    def test_the_zones_are_the_drawn_controls(self, metrics):
        from dial_touch_layout import GEOMETRY_OUTPUT, TouchZone, zone_rects_for
        ob = bl.output_buttons(metrics.width, metrics.height, metrics)
        entries = {e.zone: e for e in zone_rects_for(GEOMETRY_OUTPUT, metrics.width, metrics.height, metrics=metrics)}
        assert entries[TouchZone.OUTPUT_BACK].rect == ob.header.close.rect
        assert entries[TouchZone.OUTPUT_DOWN].rect == ob.down.rect
        assert entries[TouchZone.OUTPUT_UP].rect == ob.up.rect
        assert entries[TouchZone.OUTPUT_TOGGLE].rect == ob.switch_row

    def test_off_fades_the_volume_controls_and_a_press_on_them_does_not_light(self):
        from dial_touch_layout import TouchZone
        ob = bl.output_buttons(320, 240, RICH)
        on = self._page()
        off = self._page(selected=False, level=None)
        assert sum(sum(p) for p in off.crop(ob.up.rect).getdata()) < sum(sum(p) for p in on.crop(ob.up.rect).getdata())
        pressed_off = self._page(selected=False, level=None, pressed=TouchZone.OUTPUT_UP)
        assert pressed_off.tobytes() == off.tobytes()

    def test_a_press_lights_the_plus_when_on(self):
        from dial_touch_layout import TouchZone
        ob = bl.output_buttons(320, 240, RICH)
        plain, pressed = self._page(), self._page(pressed=TouchZone.OUTPUT_UP)
        assert sum(sum(p) for p in pressed.crop(ob.up.rect).getdata()) > sum(sum(p) for p in plain.crop(ob.up.rect).getdata())

    def test_it_sits_on_the_blurred_artwork(self):
        art = Image.new("RGB", (320, 240), (200, 120, 40))
        assert self._page(base=art).getpixel((5, 235)) != self._page().getpixel((5, 235))


class TestTheRepeatPage:
    """The rich and large tiers' repeat page: one stretched "Repeat Play"
    button with its switch; while replaying, round Restart and Stop with the
    time in a readout between them."""

    def _view(self, **kw):
        from dial_display_views import RepeatViewState
        base = dict(name="Turntable", layout="enable", armed=True, line="", start_enabled=False,
                    stop_enabled=False, stop_pressed=False, volume=36, eq_pages=True)
        base.update(kw)
        return RepeatViewState(**base)

    def _compose(self, state, metrics=RICH):
        from dial_display_compositor import DialDisplayCompositor
        base = Image.new("RGB", (metrics.width, metrics.height), (90, 120, 140))
        return DialDisplayCompositor().compose_repeat(
            metrics.width, metrics.height, state, rotate=False, bgr=False, base=base, metrics=metrics)

    @pytest.mark.parametrize("metrics", [RICH, LARGE])
    def test_the_zones_are_the_drawn_buttons(self, metrics):
        from dial_touch_layout import GEOMETRY_REPEAT, GEOMETRY_REPEAT_REPLAY, TouchZone, zone_rects_for
        w, h = metrics.width, metrics.height
        enable = {e.zone: e for e in zone_rects_for(GEOMETRY_REPEAT, w, h, metrics=metrics)}
        assert enable[TouchZone.REPEAT_PLAY].rect == bl.repeat_capsule(w, h, metrics).rect
        replay = {e.zone: e for e in zone_rects_for(GEOMETRY_REPEAT_REPLAY, w, h, metrics=metrics)}
        rb = bl.replaying_buttons(w, h, metrics)
        assert replay[TouchZone.REPEAT_START].rect == rb.restart.rect
        assert replay[TouchZone.REPEAT_STOP].rect == rb.stop.rect

    def test_the_switch_follows_armed(self):
        capsule = bl.repeat_capsule(320, 240, RICH).rect
        on, off = self._compose(self._view(armed=True)), self._compose(self._view(armed=False))
        assert on.crop(capsule).tobytes() != off.crop(capsule).tobytes()

    def test_stop_held_during_its_fade_lights_only_its_circle(self):
        rb = bl.replaying_buttons(320, 240, RICH)
        kw = dict(layout="replaying", line="2:00 / 18:20", start_enabled=False, stop_enabled=True)
        plain = self._compose(self._view(**kw))
        held = self._compose(self._view(stop_pressed=True, **kw))
        x0, y0, x1, y1 = rb.stop.rect
        assert held.getpixel((x0 + 1, y0 + 1)) == plain.getpixel((x0 + 1, y0 + 1))
        cy = (y0 + y1) // 2
        assert sum(held.getpixel((x0 + 5, cy))) > sum(plain.getpixel((x0 + 5, cy)))

    def test_the_time_sits_in_the_readout_between_the_buttons(self):
        rb = bl.replaying_buttons(320, 240, RICH)
        kw = dict(layout="replaying", start_enabled=True, stop_enabled=True)
        a = self._compose(self._view(line="2:00 / 18:20", **kw))
        b = self._compose(self._view(line="9:59 / 18:20", **kw))
        box = _diff_box_of(a, b)
        assert box is not None
        assert box[0] >= rb.readout[0] and box[2] <= rb.readout[2] and box[1] >= rb.readout[1]


def _diff_box_of(a, b):
    d = np.argwhere(np.any(np.asarray(a, dtype=np.int32) != np.asarray(b, dtype=np.int32), axis=2))
    if not len(d):
        return None
    (y0, x0), (y1, x1) = d.min(axis=0), d.max(axis=0)
    return (int(x0), int(y0), int(x1) + 1, int(y1) + 1)


class TestTheRoundCards:
    """The rich and large tiers' warning and status cards: buttons placed
    by role (close top left, next top right, one wide action at the bottom)
    and chosen, and acted on, by role rather than by cell."""

    def test_roles_come_from_the_actions_in_a_fixed_order(self):
        from dial_warning_page import action_for_role, card_roles
        assert card_roles((("Next", "next"), ("Close", "close"))) == "cn"
        assert card_roles((("Close", "close"), ("Restart", "restart"))) == "ca"
        assert card_roles(()) == ""
        assert action_for_role((("Close", "close"), ("Restart", "restart")), "a") == "restart"
        assert action_for_role((("Close", "close"),), "n") is None

    @pytest.mark.parametrize("code", ["c", "cn", "ca", "cna"])
    def test_each_role_zone_is_its_drawn_button(self, code):
        from dial_touch_layout import CARD_ROLE_ZONES, GEOMETRY_CARD_ROLES, zone_rects_for
        cb = bl.card_buttons(320, 240, RICH, action="a" in code)
        placed = {"c": cb.close, "n": cb.next, "a": cb.action}
        entries = zone_rects_for(GEOMETRY_CARD_ROLES[code], 320, 240, metrics=RICH)
        assert [e.zone for e in entries] == [CARD_ROLE_ZONES[r] for r in code]
        assert [e.rect for e in entries] == [placed[r].rect for r in code]

    def test_a_pressed_close_lights_only_its_circle(self):
        from dial_display_compositor import DialDisplayCompositor
        from dial_display_views import WarningView
        from dial_touch_layout import TouchZone
        cb = bl.card_buttons(320, 240, RICH, action=False)
        view = dict(title="T", message="M", source="Turntable", severity="warning",
                    buttons=("Close",), actions=("close",))
        c = DialDisplayCompositor()
        plain = c.compose_warning(320, 240, WarningView(**view), rotate=False, bgr=False, metrics=RICH)
        pressed = c.compose_warning(320, 240, WarningView(pressed_zone=TouchZone.CARD_CLOSE, **view),
                                    rotate=False, bgr=False, metrics=RICH)
        x0, y0, x1, y1 = cb.close.rect
        assert sum(pressed.getpixel((x0 + 5, (y0 + y1) // 2))) > sum(plain.getpixel((x0 + 5, (y0 + y1) // 2)))
        assert pressed.crop((x1 + 2, 0, 320, 240)).tobytes() == plain.crop((x1 + 2, 0, 320, 240)).tobytes()

    def test_a_status_card_acts_by_role(self):
        from unittest.mock import patch
        from dial_test_support import FakeBackend, make_display
        from dial_touch_layout import TouchZone
        from dial_touch_surfaces import SURFACE_CARD_ROLES
        from dial_warning_page import Card
        fb = FakeBackend()
        fb.width, fb.height = 320, 240
        display, fb, gt = make_display(screen_type="ili9341_320x240", backend=fb, targets=[])
        display.enable()
        card = Card(title="No WiFi", message="", source="This Dial", percent=None,
                    buttons=(("Close", "close"), ("Restart", "restart")), status_id="nowifi")
        display._screen = "update_result"      # a status page
        with patch.object(display, "_status_card", return_value=card), \
                patch.object(display._core, "request_dial_reboot") as reboot:
            assert display.touch_surface().surface == SURFACE_CARD_ROLES["ca"]
            display.card_button_tap(TouchZone.CARD_ACTION)
        assert display._screen_request == "restarting"
        reboot.assert_called_once()
