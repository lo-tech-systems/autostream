"""The Tiny layout (the compact 2x2) on every panel that offers it: the 1.8 in
160x128 (and its 128x160 portrait mounting), the 1.44 in 128x128, the 1.3 in
240x240 and the 2.8 in 320x240 glass. Every touch table stays inside the
panel with no two controls overlapping, every control is a usable size, a tap
at the centre of a zone resolves to that zone, and every screen the layout
shows composes at the panel's size.

The EQ page and the PIN keypad are round-layout screens (the EQ is vetoed
on Tiny and the keypad is drawn only where its card and grid fit), and the
per-output page, which Tiny has no way to open, is a round-layout screen
too, so those three tables are not checked here.
"""
from __future__ import annotations

import itertools
import sys
from pathlib import Path

import pytest

_DIAL = str(Path(__file__).parent.parent / "dial")
if _DIAL not in sys.path:
    sys.path.insert(0, _DIAL)

from PIL import Image  # noqa: E402

import dial_display_views as views  # noqa: E402
from dial_compositor_support import TINY_PANELS  # noqa: E402
from dial_display_compositor import DialDisplayCompositor  # noqa: E402
from dial_layout_metrics import TOUCH_MIN_MM  # noqa: E402
from dial_test_support import metrics_at  # noqa: E402
from dial_touch_layout import (  # noqa: E402
    BELL_ZONES, _GEOMETRY_BUILDERS, GEOMETRY_EQ, GEOMETRY_IDLE, GEOMETRY_MAIN, GEOMETRY_OUTPUT, GEOMETRY_PIN, hit_test, idle_layout_for,
    zone_rects_for,
)
from dial_touch_zones import TouchZone as Z  # noqa: E402

# Every tiny panel, and the 1.8 in one mounted portrait.
_PANELS = TINY_PANELS + [(128, 160, 0.2231, "tiny")]
_IDS = [f"{w}x{h}" for w, h, _mm, _layout in _PANELS]
_NOT_ON_TINY = {GEOMETRY_EQ, GEOMETRY_PIN, GEOMETRY_OUTPUT}
_GEOMETRIES = [g for g in _GEOMETRY_BUILDERS if g not in _NOT_ON_TINY]

# Drawn rects that overlap on purpose: the dots cell's own bell, and the idle
# screen's one corner button listed as a bell and as the settings control.
# IDLE_REPLAY and the whole-panel artwork zones lie under the controls.
_ALLOWED_OVERLAPS = {frozenset((Z.DOTS_BELL, Z.DOTS)), frozenset((Z.IDLE_BELL, Z.IDLE_SETTINGS))}
_BACKGROUND_ZONES = {Z.ARTWORK, Z.IDLE_REPLAY}


@pytest.fixture(params=_PANELS, ids=_IDS)
def panel(request):
    width, height, mm, layout = request.param
    return width, height, mm, metrics_at(width, height, mm, layout)


def _inside(rect, width, height) -> bool:
    return (rect[0] >= 0 and rect[1] >= 0 and rect[2] <= width and rect[3] <= height
            and rect[0] < rect[2] and rect[1] < rect[3])


def _overlap(a, b) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


class TestTinyZoneTables:
    @pytest.mark.parametrize("geometry", _GEOMETRIES)
    def test_every_rect_and_reach_is_inside_the_panel(self, panel, geometry):
        width, height, _mm, metrics = panel
        for entry in zone_rects_for(geometry, width, height, metrics=metrics):
            assert _inside(entry.rect, width, height), (geometry, entry.zone, entry.rect)
            if entry.reach is not None:
                assert _inside(entry.reach, width, height), (geometry, entry.zone, entry.reach)

    @pytest.mark.parametrize("geometry", _GEOMETRIES)
    def test_drawn_rects_of_distinct_zones_do_not_overlap(self, panel, geometry):
        width, height, _mm, metrics = panel
        entries = zone_rects_for(geometry, width, height, metrics=metrics)
        for a, b in itertools.combinations(entries, 2):
            if frozenset((a.zone, b.zone)) in _ALLOWED_OVERLAPS:
                continue
            if a.zone in _BACKGROUND_ZONES or b.zone in _BACKGROUND_ZONES:
                continue
            assert not _overlap(a.rect, b.rect), (geometry, a.zone, a.rect, b.zone, b.rect)

    def test_the_cells_of_the_playing_grid_are_at_least_a_fingertip_in_the_short_direction(self, panel):
        # Each of the four cells of the 2x2 is well over the 8 mm floor on
        # every panel, whatever its aspect.
        width, height, mm, metrics = panel
        entries = {e.zone: e.rect for e in zone_rects_for(GEOMETRY_MAIN, width, height, metrics=metrics)
                   if e.zone in (Z.DOTS, Z.MUTE, Z.DOWN, Z.UP)}
        assert set(entries) == {Z.DOTS, Z.MUTE, Z.DOWN, Z.UP}
        for zone, (x0, y0, x1, y1) in entries.items():
            assert min(x1 - x0, y1 - y0) * mm >= TOUCH_MIN_MM, zone

    def test_the_idle_corner_button_reach_is_at_least_a_fingertip(self, panel):
        width, height, mm, metrics = panel
        corner = next(e for e in zone_rects_for(GEOMETRY_IDLE, width, height, metrics=metrics)
                      if e.zone == Z.IDLE_SETTINGS)
        x0, y0, x1, y1 = corner.touch_rect
        assert min(x1 - x0, y1 - y0) * mm >= TOUCH_MIN_MM


class TestTinyHitTests:
    @pytest.mark.parametrize("geometry", _GEOMETRIES)
    def test_the_centre_of_every_zone_resolves_to_it(self, panel, geometry):
        width, height, _mm, metrics = panel
        entries = zone_rects_for(geometry, width, height, metrics=metrics)
        for entry in entries:
            # The idle corner button is listed as the bell first, which wins
            # while a warning shows, and then as the settings control.
            if entry.zone in _BACKGROUND_ZONES or entry.zone in BELL_ZONES or entry.zone == Z.IDLE_SETTINGS:
                continue
            x0, y0, x1, y1 = entry.rect
            hit = hit_test(geometry, (x0 + x1) // 2, (y0 + y1) // 2, width, height, metrics=metrics)
            assert hit is not None and (hit.zone, hit.index) == (entry.zone, entry.index), (geometry, entry.zone)

    def test_the_playing_grid_covers_each_quarter_of_the_panel(self, panel):
        width, height, _mm, metrics = panel
        quarters = {
            (width // 4, height // 4): Z.DOTS, (3 * width // 4, height // 4): Z.MUTE,
            (width // 4, 3 * height // 4): Z.DOWN, (3 * width // 4, 3 * height // 4): Z.UP,
        }
        for (x, y), zone in quarters.items():
            hit = hit_test(GEOMETRY_MAIN, x, y, width, height, metrics=metrics)
            assert hit is not None and hit.zone == zone, (x, y)

    def test_the_whole_idle_panel_is_the_replay_zone_outside_the_corner(self, panel):
        width, height, _mm, metrics = panel
        hit = hit_test(GEOMETRY_IDLE, width // 2, height // 2, width, height, metrics=metrics)
        assert hit is not None and hit.zone == Z.IDLE_REPLAY
        x0, y0, x1, y1 = idle_layout_for(width, height, metrics=metrics).corner
        corner = hit_test(GEOMETRY_IDLE, (x0 + x1) // 2, (y0 + y1) // 2, width, height, metrics=metrics)
        assert corner is not None and corner.zone in (Z.IDLE_BELL, Z.IDLE_SETTINGS)


def _compose_all(width, height, metrics):
    """Every screen the Tiny layout shows, each composed once."""
    comp = DialDisplayCompositor()
    kw = dict(rotate=False, bgr=False, metrics=metrics)
    base = Image.new("RGB", (width, height), (60, 80, 100))
    bell = views.BellBadge("warning", 2)
    rows = (("Turntable", True, "42:10"), ("CD Player", False, "3:05"))
    frames = {
        "playing": comp.compose(
            base, width, height, is_artwork=False, overlay=views.OverlayState(
                visible=True, muted=False, dots=True, bell=bell), **kw),
        "playing_muted": comp.compose(
            base, width, height, is_artwork=False, overlay=views.OverlayState(
                visible=True, muted=True, dots=True), **kw),
        "resting_bell": comp.compose(
            base, width, height, is_artwork=False, overlay=views.OverlayState(visible=False, bell=bell), **kw),
        "idle": comp.compose_idle(base, width, height, bell=bell, **kw),
        "picker": comp.compose_list(width, height, views.ListState(rows=rows, has_next=True), base=base, **kw),
        "info": comp.compose_list(
            width, height, views.ListState(rows=(("Version", False),), title="Info", plain_background=True),
            base=base, **kw),
        "hint": comp.compose_info_value(
            width, height, views.InfoValueView(label="Wi-Fi", value="A rather long network name"), **kw),
        "repeat_enable": comp.compose_repeat(
            width, height, views.RepeatViewState(
                name="Turntable", layout="enable", armed=True, line="", start_enabled=False, stop_enabled=False,
                stop_pressed=False), base=base, **kw),
        "repeat_replaying": comp.compose_repeat(
            width, height, views.RepeatViewState(
                name="Turntable", layout="replaying", armed=True, line="12:34 / 56:78", start_enabled=True,
                stop_enabled=True, stop_pressed=False, counter_second=120), base=base, **kw),
        "starting": comp.compose_starting(width, height, **kw),
        "restarting": comp.compose_restarting(width, height, **kw),
    }
    for count in (0, 1, 2, 3):
        frames[f"warning_{count}"] = comp.compose_warning(
            width, height, views.WarningView(
                title="Technics stylus", message="Needs changing soon", source="Turntable", severity="warning",
                buttons=("Close", "Next", "Restart")[:count]), **kw)
    return frames


class TestTinyScreensCompose:
    def test_each_screen_composes_at_the_panel_size(self, panel):
        width, height, _mm, metrics = panel
        for label, image in _compose_all(width, height, metrics).items():
            assert image is not None, label
            assert image.size == (width, height), label
