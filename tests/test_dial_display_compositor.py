"""Tests for dial_display_compositor.py — stateless frame composition.

Covers rotate/bgr in isolation and combined, identity when neither is set,
the artwork-fit path (transform_artwork_for_panel runs and panel-fits a
non-panel-sized input), the logo path (already-sized base passes through
transforms only), statelessness, the inert overlay parameter, the zone-rect
helper, the frame pipeline, the fields a tier does not draw, the render
caches, and the compact tier's statelessness and whole-frame dim. The tests of
the drawing layers beneath it are in test_dial_display_views.py,
test_dial_display_draw.py, test_dial_display_render.py,
test_dial_display_render_compact.py and
test_dial_display_reveal.py; their shared helpers and fixture are in
dial_compositor_support.py.
"""
from __future__ import annotations

import contextlib
import dataclasses
import sys
from pathlib import Path

from unittest.mock import patch

import pytest

Image = pytest.importorskip("PIL.Image", reason="Pillow not installed")

REPO_ROOT = Path(__file__).parent.parent
_DIAL = str(REPO_ROOT / "dial")
_CORE = str(REPO_ROOT / "core")
for _p in (_DIAL, _CORE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from dial_display_views import (  # noqa: E402
    BG_BASE,
    BODY_NONE,
    BODY_NOW_PLAYING,
    Frame,
    InfoValueView,
    ListState,
    PLAY_GLYPH,
    OverlayState,
    RepeatViewState,
    WarningView,
    BellBadge,
    WIFI_OFF,
    WIFI_RED,
)
from dial_display_draw import (  # noqa: E402
    _glyph_tile,
    _halo_layer,
)
import dial_display_views  # noqa: E402
from dial_display_compositor import (  # noqa: E402
    DialDisplayCompositor,
    _compact_controls_frame,
    _BODY_RENDERERS,
    _compose_frame,
    _reset_font_cache,
)
from dial_display_compact_frames import _zone_rect  # noqa: E402
from dial_display_palette import OVERLAY_DIM_FACTOR  # noqa: E402
from dial_layout_metrics import metrics_for  # noqa: E402
from dial_touch_layout import (  # noqa: E402
    GEOMETRY_LIST,
    GEOMETRY_MAIN,
    GEOMETRY_REPEAT,
    GEOMETRY_REPEAT_REPLAY,
    TouchZone,
    zone_rects_for,
)
from dial_compositor_support import (
    PROFILE_PANELS,
    TINY_PANELS,
    _COMPACT_128,
    _COMPACT_240,
    _LARGE_METRICS,
    _RICH_METRICS,
    _TINY_128x160,
    _TINY_160x128,
    _marked_image,
    _repeat_state,
)
from dial_compositor_support import compositor  # noqa: F401
from dial_test_support import metrics_at  # noqa: E402

# Panel ids for the sweeps: "320x240-medium".
_PANEL_IDS = [f"{w}x{h}-{layout}" for w, h, _mm, layout in PROFILE_PANELS]


class TestRotateOnly:
    def test_rotate_true_rotates(self, compositor):
        img = _marked_image()
        result = compositor.compose(
            img, img.width, img.height,
            rotate=True, bgr=False, is_artwork=False, metrics=_TINY_160x128,
        )
        expected = img.transpose(Image.ROTATE_180)
        assert list(result.getdata()) == list(expected.getdata())

    def test_rotate_false_leaves_unrotated(self, compositor):
        img = _marked_image()
        result = compositor.compose(
            img, img.width, img.height,
            rotate=False, bgr=False, is_artwork=False, metrics=_TINY_160x128,
        )
        assert list(result.getdata()) == list(img.getdata())


class TestBgrOnly:
    def test_bgr_true_swaps_channels(self, compositor):
        img = _marked_image()
        result = compositor.compose(
            img, img.width, img.height,
            rotate=False, bgr=True, is_artwork=False, metrics=_TINY_160x128,
        )
        expected = Image.merge("RGB", img.split()[::-1])
        assert list(result.getdata()) == list(expected.getdata())

    def test_bgr_false_leaves_unswapped(self, compositor):
        img = _marked_image()
        result = compositor.compose(
            img, img.width, img.height,
            rotate=False, bgr=False, is_artwork=False, metrics=_TINY_160x128,
        )
        assert list(result.getdata()) == list(img.getdata())


class TestRotateAndBgrCombine:
    def test_both_apply_rotate_before_bgr_deterministically(self, compositor):
        img = _marked_image()
        result = compositor.compose(
            img, img.width, img.height,
            rotate=True, bgr=True, is_artwork=False, metrics=_TINY_160x128,
        )
        expected = img.transpose(Image.ROTATE_180)
        expected = Image.merge("RGB", expected.split()[::-1])
        assert list(result.getdata()) == list(expected.getdata())

    def test_result_is_deterministic_across_repeated_calls(self, compositor):
        img = _marked_image()
        first = compositor.compose(
            img, img.width, img.height,
            rotate=True, bgr=True, is_artwork=False, metrics=_TINY_160x128,
        )
        second = compositor.compose(
            img, img.width, img.height,
            rotate=True, bgr=True, is_artwork=False, metrics=_TINY_160x128,
        )
        assert list(first.getdata()) == list(second.getdata())


class TestNeitherIsIdentity:
    def test_already_panel_sized_base_passes_through_unchanged(self, compositor):
        img = _marked_image(size=(160, 128))
        result = compositor.compose(
            img, 160, 128,
            rotate=False, bgr=False, is_artwork=False, metrics=_TINY_160x128,
        )
        assert result.size == (160, 128)
        assert list(result.getdata()) == list(img.getdata())


class TestArtworkPath:
    def test_runs_transform_artwork_for_panel_and_fits_panel_size(self, compositor):
        # Source is not panel-sized — the compositor must run it through
        # transform_artwork_for_panel and come out panel-fitted.
        raw = Image.new("RGB", (300, 300), (10, 20, 30))
        result = compositor.compose(
            raw, 160, 128,
            rotate=False, bgr=False, is_artwork=True, metrics=_TINY_160x128,
        )
        assert result.size == (160, 128)

    def test_artwork_path_calls_transform_artwork_for_panel(self, compositor):
        """The compositor owns the panel-fit call — the manager hands it the
        raw decoded image and never fits it first."""
        raw = Image.new("RGB", (300, 300))
        sentinel = Image.new("RGB", (7, 7))
        calls = []

        def fake_transform(image, width, height, blur_radius=None):
            calls.append((image, width, height, blur_radius))
            return sentinel

        with patch("dial_display_compositor.transform_artwork_for_panel", fake_transform):
            result = compositor.compose(
                raw, 160, 128,
                rotate=False, bgr=False, is_artwork=True, metrics=_TINY_160x128,
            )
        # blur_radius is the metrics' own: 10 px at the 160x128 reference.
        assert calls == [(raw, 160, 128, 10)]
        assert result is sentinel


class TestLogoPath:
    def test_already_sized_base_only_gets_transforms(self, compositor):
        # is_artwork=False means the base (e.g. the logo, already loaded and
        # letterboxed by dial_display_image.load_logo) is passed through
        # untouched apart from rotate/bgr.
        logo = _marked_image(size=(160, 128))
        result = compositor.compose(
            logo, 160, 128,
            rotate=True, bgr=False, is_artwork=False, metrics=_TINY_160x128,
        )
        expected = logo.transpose(Image.ROTATE_180)
        assert list(result.getdata()) == list(expected.getdata())

    def test_logo_path_never_calls_transform_artwork_for_panel(self, compositor):
        logo = _marked_image(size=(160, 128))
        calls = []

        def fake_transform(image, width, height):
            calls.append((image, width, height))
            return image

        with patch("dial_display_compositor.transform_artwork_for_panel", fake_transform):
            compositor.compose(
                logo, 160, 128,
                rotate=False, bgr=False, is_artwork=False, metrics=_TINY_160x128,
            )
        assert calls == []


class TestStatelessness:
    def test_same_inputs_produce_same_output(self, compositor):
        img = _marked_image()
        first = compositor.compose(
            img, img.width, img.height,
            rotate=True, bgr=False, is_artwork=False, metrics=_TINY_160x128,
        )
        second = compositor.compose(
            img, img.width, img.height,
            rotate=True, bgr=False, is_artwork=False, metrics=_TINY_160x128,
        )
        assert list(first.getdata()) == list(second.getdata())

    def test_instance_holds_no_attributes_that_change_between_calls(self, compositor):
        before = dict(vars(compositor))
        compositor.compose(
            _marked_image(), 4, 4,
            rotate=True, bgr=True, is_artwork=False, metrics=_TINY_160x128,
        )
        compositor.compose(
            Image.new("RGB", (300, 300)), 160, 128,
            rotate=False, bgr=False, is_artwork=True, metrics=_TINY_160x128,
        )
        compositor.compose(
            Image.new("RGB", (_RICH_METRICS.width, _RICH_METRICS.height), (80, 80, 80)),
            _RICH_METRICS.width, _RICH_METRICS.height,
            rotate=False, bgr=False, is_artwork=False,
            overlay=OverlayState(visible=True, artist="Artist", title="Title", name="Kitchen"),
            metrics=_RICH_METRICS, reveal_progress=0.5,
        )
        after = dict(vars(compositor))
        assert before == after == {}

    def test_two_instances_behave_identically(self):
        img = _marked_image()
        a = DialDisplayCompositor()
        b = DialDisplayCompositor()
        result_a = a.compose(img, img.width, img.height, rotate=True, bgr=True, is_artwork=False, metrics=_TINY_160x128)
        result_b = b.compose(img, img.width, img.height, rotate=True, bgr=True, is_artwork=False, metrics=_TINY_160x128)
        assert list(result_a.getdata()) == list(result_b.getdata())

    def test_compose_list_same_inputs_produce_same_output(self, compositor):
        state = ListState(rows=(("CD Player", True), ("Kitchen", False)), has_prev=False, has_next=True)
        first = compositor.compose_list(160, 128, state, rotate=False, bgr=False, metrics=_TINY_160x128)
        second = compositor.compose_list(160, 128, state, rotate=False, bgr=False, metrics=_TINY_160x128)
        assert list(first.getdata()) == list(second.getdata())

    def test_compose_list_holds_no_attributes_that_change_between_calls(self, compositor):
        before = dict(vars(compositor))
        compositor.compose_list(160, 128, ListState(rows=(("A", False),)), rotate=False, bgr=False, metrics=_TINY_160x128)
        after = dict(vars(compositor))
        assert before == after == {}

    def test_compose_idle_holds_no_attributes_that_change_between_calls(self, compositor):
        before = dict(vars(compositor))
        base = Image.new("RGB", (160, 128), (32, 32, 32))
        compositor.compose_idle(base, 160, 128, rotate=False, bgr=False, metrics=_TINY_160x128)
        after = dict(vars(compositor))
        assert before == after == {}

    def test_compose_list_info_variant_holds_no_attributes_that_change_between_calls(self, compositor):
        # The read-only info variant (title + plain_background set) adds no
        # instance state either.
        before = dict(vars(compositor))
        state = ListState(
            rows=(("Dial name", False, "Kitchen"),), title="Info", plain_background=True,
        )
        compositor.compose_list(160, 128, state, rotate=False, bgr=False, metrics=_TINY_160x128)
        after = dict(vars(compositor))
        assert before == after == {}

    def test_compose_info_value_holds_no_attributes_that_change_between_calls(self, compositor):
        before = dict(vars(compositor))
        view = InfoValueView(label="IPv4", value="10.0.0.5")
        compositor.compose_info_value(240, 240, view, rotate=False, bgr=False, metrics=_COMPACT_240)
        after = dict(vars(compositor))
        assert before == after == {}

    def test_compose_info_value_same_inputs_produce_same_output(self, compositor):
        view = InfoValueView(label="IPv4", value="10.0.0.5")
        first = compositor.compose_info_value(240, 240, view, rotate=False, bgr=False, metrics=_COMPACT_240)
        second = compositor.compose_info_value(240, 240, view, rotate=False, bgr=False, metrics=_COMPACT_240)
        assert list(first.getdata()) == list(second.getdata())

    def test_compose_restarting_and_idle_hold_no_attributes_that_change_between_calls(self, compositor):
        before = dict(vars(compositor))
        base = Image.new("RGB", (160, 128), (32, 32, 32))
        compositor.compose_restarting(160, 128, rotate=False, bgr=False, metrics=_TINY_160x128)
        compositor.compose_starting(160, 128, rotate=False, bgr=False, metrics=_TINY_160x128)
        compositor.compose_idle(base, 160, 128, rotate=False, bgr=False, wifi_bars=2, wifi_style=WIFI_RED, metrics=_TINY_160x128)
        compositor.compose_idle(base, 160, 128, rotate=False, bgr=False, wifi_style=WIFI_OFF, metrics=_TINY_160x128)
        compositor.compose_idle(base, 160, 128, rotate=False, bgr=False, bell=BellBadge("critical", 3), metrics=_TINY_160x128)
        after = dict(vars(compositor))
        assert before == after == {}

    def test_compose_warning_holds_no_attributes_that_change_between_calls(self, compositor):
        before = dict(vars(compositor))
        compositor.compose_warning(
            160, 128,
            WarningView(title="One", buttons=("Close",)),
            rotate=False, bgr=False, metrics=_TINY_160x128,
        )
        compositor.compose_warning(
            240, 240,
            WarningView(title="Two", buttons=("Close", "Restart"), pressed=1),
            rotate=True, bgr=True, metrics=_COMPACT_240,
        )
        compositor.compose_warning(
            320, 240,
            WarningView(title="Three", message="detail", buttons=("A", "B", "C")),
            rotate=False, bgr=False, metrics=_RICH_METRICS,
        )
        after = dict(vars(compositor))
        assert before == after == {}


class TestOverlayInert:
    """overlay=None (or an OverlayState with visible=False) must remain a
    strict no-op — the regression guard for the pre-existing rotate/bgr
    behaviour now that the overlay is activated."""

    def test_overlay_none_is_a_no_op(self, compositor):
        img = _marked_image()
        without = compositor.compose(
            img, img.width, img.height,
            rotate=True, bgr=True, is_artwork=False, metrics=_TINY_160x128,
        )
        with_overlay = compositor.compose(
            img, img.width, img.height,
            rotate=True, bgr=True, is_artwork=False,
            overlay=None, metrics=_TINY_160x128,
        )
        assert list(without.getdata()) == list(with_overlay.getdata())

    def test_not_visible_overlay_is_a_no_op(self, compositor):
        img = _marked_image()
        without = compositor.compose(
            img, img.width, img.height,
            rotate=True, bgr=True, is_artwork=False, metrics=_TINY_160x128,
        )
        with_overlay = compositor.compose(
            img, img.width, img.height,
            rotate=True, bgr=True, is_artwork=False,
            overlay=OverlayState(visible=False), metrics=_TINY_160x128,
        )
        assert list(without.getdata()) == list(with_overlay.getdata())

    def test_default_overlay_state_is_not_visible(self):
        assert OverlayState().visible is False

    def test_overlay_accepted_on_artwork_path_too(self, compositor):
        raw = Image.new("RGB", (300, 300))
        result = compositor.compose(
            raw, 160, 128,
            rotate=False, bgr=False, is_artwork=True,
            overlay=OverlayState(visible=False), metrics=_TINY_160x128,
        )
        assert result.size == (160, 128)


# ---------------------------------------------------------------------------
# _zone_rect — the pressed-rect lookups' shared helper over the zone table.
# ---------------------------------------------------------------------------

# Both families: the compact 2x2 and the round tier's buttons.
_ZONE_RECT_METRICS = [_TINY_160x128, _RICH_METRICS]
_ZONE_RECT_IDS = ["tiny-160x128", "medium-320x240"]


@pytest.mark.parametrize("metrics", _ZONE_RECT_METRICS, ids=_ZONE_RECT_IDS)
class TestZoneRectHelper:
    @pytest.mark.parametrize("geometry", [GEOMETRY_MAIN, GEOMETRY_LIST, GEOMETRY_REPEAT])
    def test_returns_each_table_entrys_own_rect(self, geometry, metrics):
        w, h = metrics.width, metrics.height
        for entry in zone_rects_for(geometry, w, h, metrics=metrics):
            assert _zone_rect(geometry, entry.zone, entry.index, w, h, metrics=metrics) == entry.rect

    def test_stale_list_row_index_returns_none(self, metrics):
        assert _zone_rect(GEOMETRY_LIST, TouchZone.LIST_ROW, 99, metrics.width, metrics.height, metrics=metrics) is None

    def test_none_index_for_list_row_returns_none(self, metrics):
        assert _zone_rect(GEOMETRY_LIST, TouchZone.LIST_ROW, None, metrics.width, metrics.height, metrics=metrics) is None

    def test_zone_from_a_different_geometry_returns_none(self, metrics):
        # REPEAT_PLAY only ever appears in the repeat geometry's table.
        assert _zone_rect(GEOMETRY_MAIN, TouchZone.REPEAT_PLAY, None, metrics.width, metrics.height, metrics=metrics) is None

    def test_none_zone_returns_none(self, metrics):
        assert _zone_rect(GEOMETRY_MAIN, None, None, metrics.width, metrics.height, metrics=metrics) is None


# ---------------------------------------------------------------------------
# _compose_frame — the shared pipeline every screen frame is built from:
# background, dims, pressed wash, header, body, footer, then rotate/BGR.
# Exercised directly here (rather than only through the four public
# entry points above) so the dispatch tables and the pipeline's own
# invariants are pinned independently of any one screen's adapter.
# ---------------------------------------------------------------------------

class TestComposeFramePipeline:
    def test_every_body_kind_has_a_renderer(self):
        kinds = [value for name, value in vars(dial_display_views).items() if name.startswith("BODY_")]
        assert BODY_NONE in kinds and BODY_NOW_PLAYING in kinds
        for kind in kinds:
            assert kind in _BODY_RENDERERS

    def test_default_frame_renders_the_base_unchanged(self):
        size = (320, 240)
        base = Image.new("RGB", size, (12, 34, 56))
        result = _compose_frame(base, *size, Frame(BG_BASE), rotate=False, bgr=False, metrics=_RICH_METRICS)
        assert list(result.getdata()) == list(base.getdata())

    def test_pressed_rects_wash_exactly_those_rects_and_nothing_else(self):
        size = (320, 240)
        base = Image.new("RGB", size, (200, 150, 100))
        rect_a = (10, 10, 30, 30)
        rect_b = (50, 60, 70, 90)
        unpressed = _compose_frame(base, *size, Frame(BG_BASE), rotate=False, bgr=False, metrics=_RICH_METRICS)
        pressed = _compose_frame(
            base, *size, Frame(BG_BASE, pressed=(rect_a, rect_b)), rotate=False, bgr=False, metrics=_RICH_METRICS,
        )
        assert list(unpressed.crop(rect_a).getdata()) != list(pressed.crop(rect_a).getdata())
        assert list(unpressed.crop(rect_b).getdata()) != list(pressed.crop(rect_b).getdata())
        outside = (100, 100, 120, 120)
        assert list(unpressed.crop(outside).getdata()) == list(pressed.crop(outside).getdata())

    def test_rotate_applied_before_bgr(self):
        size = (4, 4)
        base = _marked_image(size)
        result = _compose_frame(base, *size, Frame(BG_BASE), rotate=True, bgr=True, metrics=_RICH_METRICS)
        expected = base.transpose(Image.ROTATE_180)
        expected = Image.merge("RGB", expected.split()[::-1])
        assert list(result.getdata()) == list(expected.getdata())

    def test_new_frame_does_not_mutate_the_caller_base(self):
        size = (320, 240)
        base = Image.new("RGB", size, (12, 34, 56))
        before = base.tobytes()
        _compose_frame(
            base, *size,
            Frame(BG_BASE, dim_top=True, dim_all=True, pressed=((0, 0, 10, 10),)),
            rotate=False, bgr=False, metrics=_RICH_METRICS,
        )
        assert base.tobytes() == before

    def test_new_frame_returns_a_distinct_object_from_the_base(self):
        size = (320, 240)
        base = Image.new("RGB", size, (1, 2, 3))
        result = _compose_frame(base, *size, Frame(BG_BASE), rotate=False, bgr=False, metrics=_RICH_METRICS)
        assert result is not base

    def test_highlights_wash_before_pressed_and_nowhere_else(self):
        size = (320, 240)
        base = Image.new("RGB", size, (16, 16, 16))
        rect = (10, 10, 30, 30)
        outside = (100, 100, 120, 120)

        highlighted = _compose_frame(base, *size, Frame(BG_BASE, highlights=(rect,)), rotate=False, bgr=False, metrics=_RICH_METRICS)
        assert highlighted.getpixel((15, 15)) == (36, 36, 36)
        assert highlighted.getpixel(outside[:2]) == (16, 16, 16)

        both = _compose_frame(
            base, *size, Frame(BG_BASE, highlights=(rect,), pressed=(rect,)), rotate=False, bgr=False, metrics=_RICH_METRICS,
        )
        assert both.getpixel((15, 15)) == (96, 96, 96)

        pressed_only = _compose_frame(base, *size, Frame(BG_BASE, pressed=(rect,)), rotate=False, bgr=False, metrics=_RICH_METRICS)
        assert pressed_only.getpixel((15, 15)) == (82, 82, 82)

# ---------------------------------------------------------------------------
# Fields a tier does not draw: the replay counter's second and the album
# line are read nowhere the layout has no place for them.
# ---------------------------------------------------------------------------

class TestUndrawnFields:
    @pytest.mark.parametrize("metrics", [_TINY_160x128, _RICH_METRICS], ids=["tiny-160x128", "medium-320x240"])
    def test_repeat_view_counter_second_defaults_to_none_and_is_not_drawn(self, compositor, metrics):
        width, height = metrics.width, metrics.height
        state = RepeatViewState(
            name="Kitchen", layout="replaying", armed=True, line="0:12 / 3:45",
            start_enabled=True, stop_enabled=True, stop_pressed=False,
        )
        assert state.counter_second is None
        a = compositor.compose_repeat(width, height, state, rotate=False, bgr=False, metrics=metrics)
        b = compositor.compose_repeat(
            width, height, dataclasses.replace(state, counter_second=12), rotate=False, bgr=False, metrics=metrics,
        )
        assert a.tobytes() == b.tobytes()

    @pytest.mark.parametrize("width,height,mm,layout", TINY_PANELS, ids=[f"{w}x{h}" for w, h, _mm, _l in TINY_PANELS])
    def test_album_ignored_on_the_compact_tier(self, compositor, width, height, mm, layout):
        # A tier with no album rect must render identically whether an
        # album string is set or not.
        metrics = metrics_at(width, height, mm, layout)
        base = _marked_image(size=(width, height))
        with_album = compositor.compose(
            base, width, height, rotate=False, bgr=False, is_artwork=False,
            overlay=OverlayState(visible=True, artist="Artist", title="Title", album="Album"),
            metrics=metrics,
        )
        without_album = compositor.compose(
            base, width, height, rotate=False, bgr=False, is_artwork=False,
            overlay=OverlayState(visible=True, artist="Artist", title="Title", album=""),
            metrics=metrics,
        )
        assert list(with_album.getdata()) == list(without_album.getdata())

    def test_album_ignored_on_the_rich_tier(self, compositor):
        width, height = _RICH_METRICS.width, _RICH_METRICS.height
        base = _marked_image(size=(width, height))
        with_album = compositor.compose(
            base, width, height, rotate=False, bgr=False, is_artwork=False,
            overlay=OverlayState(visible=True, artist="Artist", title="Title", album="Album"),
            metrics=_RICH_METRICS,
        )
        without_album = compositor.compose(
            base, width, height, rotate=False, bgr=False, is_artwork=False,
            overlay=OverlayState(visible=True, artist="Artist", title="Title", album=""),
            metrics=_RICH_METRICS,
        )
        assert list(with_album.getdata()) == list(without_album.getdata())


# ---------------------------------------------------------------------------
# Glyph-tile and halo-layer caches — both are memoised pure functions (the
# same footing as _load_font), so a cold render (empty cache), a warm render
# (second pass, everything a hit) and a render with the caches bypassed
# entirely (the memoised functions swapped for their own uncached originals)
# must all produce byte-identical frames. Covered over a corpus spanning
# every public compose entry point and a representative set of states, at
# every profile size, under both the normal font and the truetype-
# unavailable fallback face.
# ---------------------------------------------------------------------------

def _repeat_state_for_cache_tests(**overrides) -> RepeatViewState:
    base = dict(
        name="Kitchen", layout="enable", armed=False, line="",
        start_enabled=False, stop_enabled=False, stop_pressed=False,
        volume=None, pressed=None,
    )
    base.update(overrides)
    return RepeatViewState(**base)


def _render_cache_corpus(width, height, metrics):
    """Every distinct screen/state combination the glyph-tile and halo-layer
    caches can be exercised by: the main overlay (with/without dots, a
    pressed zone, a muted state, empty/short/long text), the appliance-
    selector list (row counts, a secondary-text row, the loop marker, paging
    states, a pressed row and a pressed bar zone), the repeat screen (both
    layouts, a pressed zone, the fade-out Stop wash) and the idle screen.
    Returns a list of
    (name, render(compositor) -> Image) pairs so the same corpus can be run
    cold, warm and with the caches bypassed. *metrics* is
    threaded through every render call the same way the display manager
    threads its own resolved LayoutMetrics through."""
    base = Image.new("RGB", (width, height), (200, 150, 100))
    logo = Image.new("RGB", (width, height), (32, 32, 32))
    long_text = "A Very Long Name Indeed Of Considerable Length" * 2

    cases = []

    def add_main(name, **overrides):
        state = dict(visible=True, artist="Artist", title="Title", volume=42, name="Kitchen")
        state.update(overrides)
        cases.append((
            f"main/{name}",
            lambda c, state=state: c.compose(
                base, width, height, rotate=False, bgr=False, is_artwork=False,
                overlay=OverlayState(**state), metrics=metrics,
            ),
        ))

    add_main("plain")
    add_main("dots", dots=True)
    add_main("pressed_down", pressed=TouchZone.DOWN)
    add_main("pressed_name", pressed=TouchZone.NAME)
    add_main("muted_true", muted=True)
    add_main("muted_false", muted=False)
    add_main("empty_text", artist="", title="")
    add_main("long_text", artist=long_text, title=long_text)
    add_main("album", album="Album Name")
    add_main("long_album", album=long_text)

    def add_list(name, state):
        cases.append((
            f"list/{name}",
            lambda c, state=state: c.compose_list(
                width, height, state, rotate=False, bgr=False, metrics=metrics,
            ),
        ))

    add_list("empty", ListState(rows=()))
    add_list("one_row", ListState(rows=(("CD Player", True),)))
    add_list("three_rows", ListState(rows=(("CD Player", True), ("Kitchen", False), ("Study", False))))
    add_list("secondary_text", ListState(rows=(("Kitchen", False, "42:10"),)))
    add_list("play_marker", ListState(rows=(("Kitchen", True, PLAY_GLYPH),)))
    add_list("play_marker_unchecked", ListState(rows=(("Kitchen", False, PLAY_GLYPH),)))
    add_list("mixed_markers", ListState(rows=(
        ("A", True), ("B", False, PLAY_GLYPH), ("C", True, PLAY_GLYPH),
    )))
    add_list("current_pressed", ListState(
        rows=(("CD Player", True), ("Kitchen", False), ("Study", False)),
        pressed=(TouchZone.LIST_ROW, 0),
    ))
    add_list("paging_both", ListState(rows=(("A", False),), has_prev=True, has_next=True))
    add_list("paging_none", ListState(rows=(("A", False),), has_prev=False, has_next=False))
    add_list("pressed_row", ListState(
        rows=(("CD Player", True), ("Kitchen", False), ("Study", False)),
        pressed=(TouchZone.LIST_ROW, 1),
    ))
    add_list("pressed_bar", ListState(rows=(("A", False),), pressed=(TouchZone.LIST_BACK, None)))

    def add_repeat(name, state, base_img=None):
        cases.append((
            f"repeat/{name}",
            lambda c, state=state, base_img=base_img: c.compose_repeat(
                width, height, state, rotate=False, bgr=False, base=base_img, metrics=metrics,
            ),
        ))

    add_repeat("enable_unarmed", _repeat_state_for_cache_tests(layout="enable", armed=False))
    add_repeat("enable_armed", _repeat_state_for_cache_tests(layout="enable", armed=True))
    add_repeat("enable_pressed", _repeat_state_for_cache_tests(layout="enable", pressed=TouchZone.REPEAT_PLAY))
    add_repeat("mute_pressed", _repeat_state_for_cache_tests(layout="enable", pressed=TouchZone.MUTE))
    add_repeat(
        "replaying",
        _repeat_state_for_cache_tests(
            layout="replaying", line="1:23 / 4:56", start_enabled=True, stop_enabled=True,
        ),
        base_img=base,
    )
    add_repeat(
        "replaying_stop_pressed",
        _repeat_state_for_cache_tests(
            layout="replaying", line="1:23 / 4:56", start_enabled=True, stop_enabled=True,
            stop_pressed=True,
        ),
        base_img=base,
    )

    cases.append((
        "idle",
        lambda c: c.compose_idle(logo, width, height, rotate=False, bgr=False, metrics=metrics),
    ))
    cases.append((
        "idle_down_grey",
        lambda c: c.compose_idle(logo, width, height, rotate=False, bgr=False, metrics=metrics, wifi_bars=0),
    ))
    cases.append((
        "idle_alarm",
        lambda c: c.compose_idle(
            logo, width, height, rotate=False, bgr=False, metrics=metrics, wifi_style=WIFI_RED,
        ),
    ))
    cases.append((
        "idle_bars3",
        lambda c: c.compose_idle(logo, width, height, rotate=False, bgr=False, metrics=metrics, wifi_bars=3),
    ))
    cases.append((
        "idle_off",
        lambda c: c.compose_idle(logo, width, height, rotate=False, bgr=False, metrics=metrics, wifi_style=WIFI_OFF),
    ))
    cases.append((
        "idle_bell",
        lambda c: c.compose_idle(
            logo, width, height, rotate=False, bgr=False, metrics=metrics, bell=BellBadge("critical", 12),
        ),
    ))
    cases.append((
        "warning_two",
        lambda c: c.compose_warning(
            width, height, WarningView(title="No WiFi", buttons=("Restart", "Close")),
            rotate=False, bgr=False, metrics=metrics,
        ),
    ))
    cases.append((
        "warning_two_pressed",
        lambda c: c.compose_warning(
            width, height, WarningView(title="No WiFi", buttons=("Restart", "Close"), pressed=0),
            rotate=False, bgr=False, metrics=metrics,
        ),
    ))
    cases.append((
        "warning_one",
        lambda c: c.compose_warning(
            width, height,
            WarningView(title="microSD card", message="15% life left, replace soon", buttons=("Close",)),
            rotate=False, bgr=False, metrics=metrics,
        ),
    ))
    cases.append((
        "warning_three_paged",
        lambda c: c.compose_warning(
            width, height,
            WarningView(title="Stylus wear", message="Over 450 hours", buttons=("Close", "Restart", "Next"),
                        source="Turntable \u00b7 1 of 2", pressed=2),
            rotate=False, bgr=False, metrics=metrics,
        ),
    ))
    cases.append((
        "restarting",
        lambda c: c.compose_restarting(width, height, rotate=False, bgr=False, metrics=metrics),
    ))
    cases.append((
        "starting",
        lambda c: c.compose_starting(width, height, rotate=False, bgr=False, metrics=metrics),
    ))

    return cases


class TestRenderCacheEquivalence:
    """Cold (caches cleared before the corpus runs), warm (a second full
    pass, so every tile and layer the corpus can produce is already cached)
    and bypassed (the memoised functions swapped for their own uncached
    `__wrapped__` originals) must render byte-identical output for every
    case — the whole point of memoising a pure function is that using the
    cache never changes what gets drawn."""

    @pytest.mark.parametrize("width,height,mm,layout", PROFILE_PANELS, ids=_PANEL_IDS)
    @pytest.mark.parametrize("no_font", [False, True], ids=["normal_font", "fallback_font"])
    def test_cold_warm_bypassed_are_byte_identical(self, width, height, mm, layout, no_font):
        compositor = DialDisplayCompositor()
        font_cm = (
            patch("dial_display_text.ImageFont.truetype", side_effect=OSError("no font"))
            if no_font else contextlib.nullcontext()
        )

        def render_all():
            return [(name, fn(compositor)) for name, fn in _render_cache_corpus(width, height, metrics_at(width, height, mm, layout))]

        try:
            with font_cm:
                _reset_font_cache()
                cold = render_all()
                warm = render_all()
                with patch("dial_display_draw._glyph_tile", _glyph_tile.__wrapped__), \
                     patch("dial_display_text._halo_layer", _halo_layer.__wrapped__):
                    bypassed = render_all()
        finally:
            _reset_font_cache()

        for (name, cold_img), (_, warm_img), (_, bypassed_img) in zip(cold, warm, bypassed):
            assert cold_img.tobytes() == warm_img.tobytes(), f"{name}: cold != warm"
            assert cold_img.tobytes() == bypassed_img.tobytes(), f"{name}: cold != bypassed"


# (size, metrics) pairs re-running the same corpus beyond the shipped panels:
# the large content tier (round buttons whose glyph tiles take a different
# supersample factor) and a portrait compact mounting.
_CONTENT_TIER_CACHE_CASES = [
    ((128, 160), _TINY_128x160),
    ((640, 480), _LARGE_METRICS),
]


class TestRenderCacheEquivalenceWithMetrics:
    """Same cold/warm/bypassed discipline as TestRenderCacheEquivalence,
    on panels beyond the shipped ones, each with its own LayoutMetrics."""

    @pytest.mark.parametrize("size,metrics", _CONTENT_TIER_CACHE_CASES)
    def test_cold_warm_bypassed_are_byte_identical(self, size, metrics):
        width, height = size
        compositor = DialDisplayCompositor()

        def render_all():
            return [(name, fn(compositor)) for name, fn in _render_cache_corpus(width, height, metrics=metrics)]

        try:
            _reset_font_cache()
            cold = render_all()
            warm = render_all()
            with patch("dial_display_draw._glyph_tile", _glyph_tile.__wrapped__), \
                 patch("dial_display_text._halo_layer", _halo_layer.__wrapped__):
                bypassed = render_all()
        finally:
            _reset_font_cache()

        for (name, cold_img), (_, warm_img), (_, bypassed_img) in zip(cold, warm, bypassed):
            assert cold_img.tobytes() == warm_img.tobytes(), f"{name}: cold != warm"
            assert cold_img.tobytes() == bypassed_img.tobytes(), f"{name}: cold != bypassed"


class TestPressedRectsFollowRenderedMetrics:
    """The pressed-rect lookup (_zone_rect, via _main_pressed_rects/
    _repeat_pressed_rects) must resolve against the SAME metrics the
    renderer drew with. Proven at a panel/density pair where the 12 mm band
    cap actually moves the top band away from where the shipped panel's
    density puts it (320x240 Medium at a coarser density than the shipped
    panel): if the pressed lookup ever fell back to another density's
    geometry, the wash would land on the wrong rect."""

    @staticmethod
    def _name_rect(geometry, metrics):
        return _zone_rect(geometry, TouchZone.NAME, None, metrics.width, metrics.height, metrics)

    def test_main_screen_name_press_washes_the_capped_rect(self, compositor):
        width, height = 320, 240
        metrics = metrics_for(width, height, "medium", 0.2778)
        shipped_rect = self._name_rect(GEOMETRY_MAIN, _RICH_METRICS)
        capped_rect = self._name_rect(GEOMETRY_MAIN, metrics)
        assert capped_rect != shipped_rect  # the cap actually moved it

        base_img = Image.new("RGB", (width, height), (100, 120, 140))
        unpressed = compositor.compose(
            base_img, width, height, rotate=False, bgr=False, is_artwork=False,
            overlay=OverlayState(visible=True, name="Kitchen"), metrics=metrics,
        )
        pressed = compositor.compose(
            base_img, width, height, rotate=False, bgr=False, is_artwork=False,
            overlay=OverlayState(visible=True, name="Kitchen", pressed=TouchZone.NAME), metrics=metrics,
        )
        assert list(unpressed.crop(capped_rect).getdata()) != list(pressed.crop(capped_rect).getdata())

    def test_repeat_screen_name_press_washes_the_capped_rect(self, compositor):
        width, height = 320, 240
        metrics = metrics_for(width, height, "medium", 0.2778)
        capped_rect = self._name_rect(GEOMETRY_REPEAT_REPLAY, metrics)
        assert capped_rect != self._name_rect(GEOMETRY_REPEAT_REPLAY, _RICH_METRICS)
        base_img = Image.new("RGB", (width, height), (100, 120, 140))

        def _state(**overrides):
            state = dict(
                name="Kitchen", layout="replaying", armed=True, line="0:10 / 1:00",
                start_enabled=True, stop_enabled=True, stop_pressed=False,
            )
            state.update(overrides)
            return RepeatViewState(**state)

        unpressed = compositor.compose_repeat(
            width, height, _state(), rotate=False, bgr=False, base=base_img, metrics=metrics,
        )
        pressed = compositor.compose_repeat(
            width, height, _state(pressed=TouchZone.NAME),
            rotate=False, bgr=False, base=base_img, metrics=metrics,
        )
        assert list(unpressed.crop(capped_rect).getdata()) != list(pressed.crop(capped_rect).getdata())


# ---------------------------------------------------------------------------
# The compact tier: physically tiny panels get a 2x2 grid instead of the
# round-button layouts — a whole-frame dim (Frame.dim_all) behind white
# dividers and white controls, with no name/readout anywhere. Pinned at both
# shipped compact sizes (240x240 at 1.3in, 128x128 at 1.44in).
# ---------------------------------------------------------------------------


class TestCompactStatelessness:
    def test_vars_empty_after_composing_every_compact_screen(self, compositor):
        metrics = _COMPACT_240
        base = Image.new("RGB", (metrics.width, metrics.height), (120, 130, 140))
        compositor.compose(
            base, metrics.width, metrics.height, rotate=False, bgr=False, is_artwork=False,
            overlay=OverlayState(visible=True, muted=True, dots=True), metrics=metrics,
        )
        compositor.compose_list(
            metrics.width, metrics.height,
            ListState(rows=(("Kitchen", True, "1:23"), ("Lounge", False, "4:56")), has_prev=True, has_next=True),
            rotate=False, bgr=False, metrics=metrics, base=base,
        )
        compositor.compose_repeat(
            metrics.width, metrics.height, _repeat_state(layout="enable", armed=True),
            rotate=False, bgr=False, metrics=metrics,
        )
        compositor.compose_repeat(
            metrics.width, metrics.height,
            _repeat_state(layout="replaying", line="0:10 / 1:00", start_enabled=True, stop_enabled=True),
            rotate=False, bgr=False, base=base, metrics=metrics,
        )
        assert vars(compositor) == {}


class TestCompactDimAll:
    @pytest.mark.parametrize("metrics", [_COMPACT_240, _COMPACT_128])
    def test_whole_panel_dimmed_outside_drawn_content(self, compositor, metrics):
        base_rgb = (200, 150, 100)
        base = Image.new("RGB", (metrics.width, metrics.height), base_rgb)
        result = compositor.compose(
            base, metrics.width, metrics.height, rotate=False, bgr=False, is_artwork=False,
            overlay=OverlayState(visible=True), metrics=metrics,
        )
        # (2, 2) is inside the tl cell but well clear of the centred dots
        # glyph box (57px/30px, centred) and the divider lines.
        expected = tuple(round(c * OVERLAY_DIM_FACTOR) for c in base_rgb)
        assert result.getpixel((2, 2)) == expected

    def test_playing_screen_dims_the_whole_panel_not_a_band(self):
        frame = _compact_controls_frame(OverlayState(visible=True), 240, 240, _COMPACT_240)
        assert frame.dim_all is True
        assert frame.dim_top is False
