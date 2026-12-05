"""dial_touch_layout.py — pure touch-zone geometry for the dial display.

This module computes the touch-zone rectangles (MUTE, DOWN, UP) and the
overlay band geometry for a given panel size, and answers hit-tests against
them. It has NO hardware imports and NO dependency on Pillow, the
compositor, or any I/O — it is arithmetic only, so it can be imported by
both:

  - the compositor (dial_display_compositor.py), to know where to draw the
    overlay bands, the artist text, the volume cluster and the zone glyphs,
    and
  - the touch session (dial_touch.py), to know which zone a raw touch
    coordinate landed in.

Both consumers MUST share this single source of truth for the geometry —
that is the entire reason this lives in its own module rather than being
duplicated. If the two ever disagreed about where a boundary sits, a user
could see one zone highlighted while a different zone actually responds to
the press.

COORDINATE SPACE: every function here works in COMPOSE-space — the same
(width, height) landscape space the compositor draws in, before the
rotate/BGR transforms in DialDisplayCompositor.compose() are applied. A
caller that receives raw touch coordinates from a rotated physical panel
must map them into compose-space (undo the rotation) before calling
hit_test(). This module knows nothing about rotation, panel drivers, or
physical mounting.

LAYOUT SELECTION: one band layout, used at every panel size — the layout is
aspect-independent, so there is no ratio threshold and no alternate shape to
select. The top and bottom `height // BAND_DIVISOR` rows are dimmed bands;
everything in between is left untouched. The top band splits into the NAME
zone (left — the appliance name; tap to open the appliance selector) and
the volume cluster (speaker glyph + master-volume number, right — this is
also the MUTE zone). The bottom band splits into DOWN (left half) and UP
(right half). The artist name, relocated to a centre-low line just above
the bottom band, is a non-actuating label with no touch zone of its own.
All panels in dial_display_profiles.py are mounted landscape and this
layout does not depend on their aspect ratio, so no other layout is
defined.

DEAD ZONES: every boundary between two adjacent controls carries a small
inert band (the "dead zone") on each side, so an imprecise tap near a
boundary hits neither neighbour rather than the wrong one. Two such
boundaries exist: between the NAME zone and the volume cluster (a gap of
2*margin, the same width used between DOWN and UP), and between DOWN and UP
themselves. The middle half of the panel (the rows strictly between the top
and bottom bands) is NOT a dead zone: it is the ARTWORK zone, a single tap
target covering the artist/title lines and the artwork around them — a tap
there hides the bands for a few seconds (see dial_display.hide_controls()).
The margin is 3px
at the 160x128 profile (the shipped panel) and scales with the panel's
short side using the same rule as dial_display_image._blur_radius_for —
margin = round(min(width, height) * 3 / 128) with a floor of 1px. This
keeps the dead-zone band feeling the same physical size across profiles
rather than shrinking to nothing on a big panel or ballooning on a small
one.

SURFACES: this module describes geometry for several hit-test geometries
(GEOMETRY_MAIN, GEOMETRY_LIST, GEOMETRY_REPEAT, GEOMETRY_IDLE, and others
below), never mixed. Each geometry's tappable rectangles live in one ordered table —
`zone_rects_for(geometry, width, height)` — that both `hit_test()` below
and the compositor's pressed-zone wash read, so the two can never disagree
about where a boundary sits. A few controls reach further for a finger than
they are drawn (see ZoneRect.reach): the top band's DOTS/NAME/OUTPUTS reach
down into the strip below the band by 1/TOUCH_REACH_BAND_DIVISOR of a band,
and every round button takes a touch across a generous cell around its
circle. Only hit_test() reads the reach; the wash, and a round button's
own lit look, stay on the drawn shape.

The MAIN geometry (`layout_for`, `zone_rects_for`) is the now-playing
screen: DOTS, NAME, OUTPUTS, MUTE, DOWN, UP, plus ARTWORK (the inter-band
strip, taps hide the bands) and the non-actuating artist and title labels.
DOTS is carved from the left of the NAME zone (whose x0 therefore starts
one band-height plus a 2*margin gap later than before); it opens the
repeat screen.

BELLS: the warning bell has four homes, each live only while the dial has a
warning to show (the touch state machine's one bell gate; a table lists a
bell ahead of whatever it overlaps, so it wins the overlap when live and the
neighbour keeps its tap when not). BAND_BELL sits at the right end of the
NAME zone, the band's full height and band_h * 3 / 4 wide
(band_bell_rect()), on every screen that shares the top band (main, repeat,
EQ); at the 160x128 reference that is (69, 0, 93, 32) over the name zone
(41, 0, 93, 32), and at 320x240 / 0.1778 mm per px it is (150, 0, 186, 48)
over (66, 0, 186, 48). DOTS_BELL is the right 34% of the compact playing
screen's dots quadrant, its full height (dots_bell_rect()): (76, 0, 114,
114) of the 240x240 compact quadrant (0, 0, 114, 114), (41, 0, 61, 61) of
the 128x128 one. IDLE_BELL and ARTWORK_BELL are both IdleLayout.info, the
corner square: (125, 3, 157, 35) at the 160x128 reference, (269, 6, 314, 51)
at 320x240 / 0.1778 mm per px. ARTWORK_BELL is the one entry of
GEOMETRY_ARTWORK_BELL, hit-tested alone while the artwork rests with no
controls drawn. The LIST geometry
(`list_layout_for`) is the appliance list (also reused,
unchanged, for the replay picker): LIST_ROW (one per visible row),
LIST_BACK, LIST_DOWN and LIST_UP. The REPEAT geometry
(`repeat_layout_for`) is the repeat screen: DOTS (reused,
pops back to main and reveals the main screen's volume overlay), NAME
(reused, opens the appliance selector), OUTPUTS (the volume readout, opens
the outputs list like the main screen — the repeat screen has no mute
control of its own), REPEAT_PLAY (the enable layout's arm/disarm row),
REPEAT_START, REPEAT_STOP, plus ARTWORK (the inter-band strip's remainder,
taps hide the bands while a replay runs). The IDLE geometry
(`idle_layout_for`) is the idle screen: IDLE_SETTINGS and
IDLE_BELL, two small corner squares listed first so they win the corners
they share with IDLE_REPLAY, which covers the whole panel below the top
band; IDLE_BELL is live only while the dial has a warning to show (see the
bell gate in dial_touch). GEOMETRY_INFO is the info page's own reading of
the LIST table with every LIST_ROW entry removed (its rows are display-only).
GEOMETRY_CARD1/2/3 are the warning and status cards' tables, one per button
count (CARD_BUTTON_0.. left to right); GEOMETRY_NONE is an empty table (the "Restarting..." screen has nothing
tappable at all). A
caller never mixes geometries — which one to hit-test against is decided
elsewhere
(dial_touch.TouchStateMachine.set_surface, which maps its own surface
strings onto these geometries many-to-one) — but `hit_test()` and
every per-geometry wrapper are pure functions of (x, y, width, height) and
are the ONLY hit-test functions any state machine calls.

MODULES: the zone values, geometry names, ZoneRect and the _split rule
(with its remainder policy) live one layer down in dial_touch_zones; the
compact tier's own layouts live in dial_touch_layout_compact. This module
builds the tables and re-exports both, so callers import from here.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from dataclasses import dataclass

from dial_layout_metrics import CONTENT_COMPACT, LayoutMetrics, metrics_for
from dial_button_layout import (
    band_bell_slot,
    card_buttons,
    eq_bass_drop,
    eq_button,
    idle_buttons,
    list_header,
    list_rows,
    output_buttons,
    playing_buttons,
    repeat_capsule,
    replaying_buttons,
)
from dial_touch_zones import (
    TouchZone,
    Rect,
    BELL_ZONES,
    CARD_BUTTON_ZONES,
    CARD_ROLE_CODES,
    CARD_ROLE_ZONES,
    GEOMETRY_CARD_ROLES,
    GEOMETRY_MAIN,
    GEOMETRY_LIST,
    GEOMETRY_REPEAT,
    GEOMETRY_REPEAT_REPLAY,
    GEOMETRY_IDLE,
    GEOMETRY_OUTPUT,
    GEOMETRY_INFO,
    GEOMETRY_INFO_VALUE,
    GEOMETRY_EQ,
    GEOMETRY_CARD1,
    GEOMETRY_CARD2,
    GEOMETRY_CARD3,
    GEOMETRY_ARTWORK_BELL,
    GEOMETRY_NONE,
    ZoneRect,
    _split,
)
from dial_touch_layout_compact import (
    InfoValueLayout,
    info_value_layout_for,
    CompactLayout,
    compact_layout_for,
    COMPACT_PICKER_LEFT_FRACTION,
    CompactPickerLayout,
    compact_picker_layout_for,
)

# Everything public, including what the lower touch-geometry modules define
# and this module re-exports so that callers keep importing from here.
__all__ = [
    "TouchZone",
    "Rect",
    "BELL_ZONES",
    "CARD_BUTTON_ZONES",
    "CARD_ROLE_CODES",
    "CARD_ROLE_ZONES",
    "GEOMETRY_CARD_ROLES",
    "GEOMETRY_MAIN",
    "GEOMETRY_LIST",
    "GEOMETRY_REPEAT",
    "GEOMETRY_REPEAT_REPLAY",
    "GEOMETRY_IDLE",
    "GEOMETRY_OUTPUT",
    "GEOMETRY_INFO",
    "GEOMETRY_INFO_VALUE",
    "GEOMETRY_EQ",
    "GEOMETRY_CARD1",
    "GEOMETRY_CARD2",
    "GEOMETRY_CARD3",
    "GEOMETRY_ARTWORK_BELL",
    "GEOMETRY_NONE",
    "ZoneRect",
    "InfoValueLayout",
    "info_value_layout_for",
    "CompactLayout",
    "compact_layout_for",
    "COMPACT_PICKER_LEFT_FRACTION",
    "CompactPickerLayout",
    "compact_picker_layout_for",
    "CLUSTER_WIDTH_NUMERATOR",
    "CLUSTER_WIDTH_DENOMINATOR",
    "TOUCH_REACH_BAND_DIVISOR",
    "BAND_BELL_NUMERATOR",
    "BAND_BELL_DENOMINATOR",
    "DOTS_BELL_WIDTH_PERCENT",
    "band_bell_rect",
    "dots_bell_rect",
    "zone_rects_for",
    "hit_test",
    "OverlayLayout",
    "RepeatLayout",
    "OutputLayout",
    "output_layout_for",
    "IdleLayout",
    "ListLayout",
    "WarningLayout",
    "warning_layout_for",
    "layout_for",
    "list_layout_for",
    "repeat_layout_for",
    "EqBarLayout",
    "EqLayout",
    "eq_layout_for",
    "idle_layout_for",
]

# The volume cluster (speaker glyph + number, the MUTE zone) takes this
# fraction of the panel width at the right of the top band.
CLUSTER_WIDTH_NUMERATOR = 2
CLUSTER_WIDTH_DENOMINATOR = 5


# How far a reaching control's touch rect extends past its drawn edge: this
# fraction (1/n) of the band height (see _band_reach).
TOUCH_REACH_BAND_DIVISOR = 3


def _touch_reach_px(metrics: "LayoutMetrics") -> int:
    return metrics.band_h // TOUCH_REACH_BAND_DIVISOR


# The top-band bell's share of the band height, as a width at the right end
# of the name zone.
BAND_BELL_NUMERATOR = 3
BAND_BELL_DENOMINATOR = 4
# The compact dots quadrant's bell takes this share of the quadrant's width,
# at its right.
DOTS_BELL_WIDTH_PERCENT = 34


def band_bell_rect(name: Rect, band_h: int) -> Rect:
    """The top-band bell: the band's full height, band_h * 3 / 4 wide, at the
    right end of the name zone (it overlaps that zone; the name is drawn
    shorter while the bell is)."""
    w = band_h * BAND_BELL_NUMERATOR // BAND_BELL_DENOMINATOR
    return (max(name[0], name[2] - w), 0, name[2], band_h)


def dots_bell_rect(quadrant: Rect) -> Rect:
    """The compact playing screen's bell: the right DOTS_BELL_WIDTH_PERCENT of
    the dots quadrant, its full height."""
    x0, y0, x1, y1 = quadrant
    return (x1 - (x1 - x0) * DOTS_BELL_WIDTH_PERCENT // 100, y0, x1, y1)


def _band_reach(rect: Rect, metrics: "LayoutMetrics") -> Rect:
    """A top-band control's touch rect: its own columns, from its top down
    to the band's lower edge plus the reach, so a finger landing just under
    the band still takes the control rather than the strip below."""
    return (rect[0], rect[1], rect[2], metrics.band_h + _touch_reach_px(metrics))


def zone_rects_for(
    geometry: str, width: int, height: int, metrics: "LayoutMetrics | None" = None,
) -> tuple[ZoneRect, ...]:
    """The ordered, tappable rectangles of *geometry* at this panel size —
    the single source both the hit-tests below and the compositor's
    pressed-zone wash read, so the two can never disagree about where a
    boundary sits. Order is hit-test order. Every rect here is a field of
    one of the *Layout dataclasses below; this function adds no geometry
    arithmetic of its own, only a view over them. metrics=None means
    metrics_for(width, height) — today's geometry. Raises KeyError for an
    unknown geometry (a programming error, never a runtime input)."""
    return _GEOMETRY_BUILDERS[geometry](width, height, metrics)


def _main_zone_rects(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> tuple[ZoneRect, ...]:
    if metrics is None:
        metrics = metrics_for(width, height)
    if metrics.content_tier == CONTENT_COMPACT:
        # The playing 2x2: pager dots top-left, mute top-right, minus/plus
        # along the bottom — no NAME (appliance selection is unreachable on
        # compact) and no ARTWORK strip (every cell is already a control).
        c = compact_layout_for(width, height, metrics=metrics)
        return (
            ZoneRect(TouchZone.DOTS_BELL, dots_bell_rect(c.tl)),
            ZoneRect(TouchZone.DOTS, c.tl),
            ZoneRect(TouchZone.MUTE, c.tr),
            ZoneRect(TouchZone.DOWN, c.bl),
            ZoneRect(TouchZone.UP, c.br),
        )
    layout = layout_for(width, height, metrics=metrics)
    if metrics.round_buttons:
        # Round mute, minus and plus, left to right: each lights only its
        # circle and takes a touch anywhere in its third of the band.
        mute, down, up = playing_buttons(width, height, metrics)
        footer = (
            ZoneRect(TouchZone.MUTE, mute.rect, reach=mute.reach),
            ZoneRect(TouchZone.DOWN, down.rect, reach=down.reach),
            ZoneRect(TouchZone.UP, up.rect, reach=up.reach),
        )
    else:
        footer = (
            ZoneRect(TouchZone.MUTE, layout.footer_mute),
            ZoneRect(TouchZone.DOWN, layout.footer_down),
            ZoneRect(TouchZone.UP, layout.footer_up),
        )
    return _top_band_rects(layout, metrics) + footer + (
        # Last: the bands' own zones above do not overlap this strip at
        # all, so the order only matters for readability, not correctness.
        ZoneRect(TouchZone.ARTWORK, layout.artwork),
    )


def _top_band_rects(layout, metrics: "LayoutMetrics") -> tuple[ZoneRect, ...]:
    """The top band's controls, shared by the main, repeat and EQ tables
    (any layout carrying dots/name/volume_cluster), each reaching below the
    band (see _band_reach). Listed first in every table so the reach wins
    over the artwork strip, repeat row or EQ steppers under it; the bell is
    listed ahead of the name it overlaps."""
    bell = (band_bell_slot(layout.volume_cluster, metrics) if metrics.round_buttons
            else band_bell_rect(layout.name, metrics.band_h))
    return (
        ZoneRect(TouchZone.BAND_BELL, bell, reach=_band_reach(bell, metrics)),
        ZoneRect(TouchZone.DOTS, layout.dots, reach=_band_reach(layout.dots, metrics)),
        ZoneRect(TouchZone.NAME, layout.name, reach=_band_reach(layout.name, metrics)),
        ZoneRect(TouchZone.OUTPUTS, layout.volume_cluster, reach=_band_reach(layout.volume_cluster, metrics)),
    )


def _list_zone_rects(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> tuple[ZoneRect, ...]:
    if metrics is None:
        metrics = metrics_for(width, height)
    if metrics.content_tier == CONTENT_COMPACT:
        # The replay picker: a title band over a 35/65 split — cancel and
        # "more" (next page, wrapping — see the manager's paging) in the
        # left column, the two visible rows in the right column. No LIST_UP:
        # compact never shows a previous-page control of its own — wrapping
        # makes one unnecessary.
        p = compact_picker_layout_for(width, height, metrics=metrics)
        return (
            ZoneRect(TouchZone.LIST_ROW, p.row0, 0),
            ZoneRect(TouchZone.LIST_ROW, p.row1, 1),
            ZoneRect(TouchZone.LIST_BACK, p.cancel),
            ZoneRect(TouchZone.LIST_DOWN, p.more),
        )
    layout = list_layout_for(width, height, metrics=metrics)
    rows = tuple(ZoneRect(TouchZone.LIST_ROW, rect, i) for i, rect in enumerate(layout.rows))
    if metrics.round_buttons:
        # The header's round close and the two halves of its stretched
        # up/down button, each lighting only its own shape.
        header = list_header(width, metrics)
        return (
            ZoneRect(TouchZone.LIST_BACK, header.close.rect, reach=header.close.reach),
            ZoneRect(TouchZone.LIST_UP, header.up.rect, reach=header.up.reach),
            ZoneRect(TouchZone.LIST_DOWN, header.down.rect, reach=header.down.reach),
        ) + rows
    return rows + (
        ZoneRect(TouchZone.LIST_BACK, layout.back),
        ZoneRect(TouchZone.LIST_DOWN, layout.down),
        ZoneRect(TouchZone.LIST_UP, layout.up),
    )


def _repeat_zone_rects(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> tuple[ZoneRect, ...]:
    if metrics is None:
        metrics = metrics_for(width, height)
    if metrics.content_tier == CONTENT_COMPACT:
        # The repeat screen's enable layout: the back control (the pager
        # dots, same as opening it) top-left, the "Repeat Play" row spanning
        # the full bottom row — no separate cancel. The top-right cell is
        # absent from the table (dead): No NAME/OUTPUTS either — appliance
        # selection and the volume readout are unreachable on compact.
        c = compact_layout_for(width, height, metrics=metrics)
        return (
            ZoneRect(TouchZone.DOTS, c.tl),
            ZoneRect(TouchZone.REPEAT_PLAY, c.bottom_row),
        )
    # The enable layout: the artwork between the bands, "Repeat Play" and
    # its switch in the bottom band. On the band tiers the switch's half of
    # the band toggles it and the label's half is dead; on the round tiers
    # they share one stretched button that reaches the whole band. An
    # artwork tap hides the bands.
    layout = repeat_layout_for(width, height, metrics=metrics)
    if metrics.round_buttons:
        capsule = repeat_capsule(width, height, metrics)
        toggle = ZoneRect(TouchZone.REPEAT_PLAY, capsule.rect, reach=capsule.reach)
    else:
        toggle = ZoneRect(TouchZone.REPEAT_PLAY, layout.toggle)
    return _top_band_rects(layout, metrics) + (
        toggle,
        ZoneRect(TouchZone.ARTWORK, layout.artwork),
    )


def _repeat_replay_zone_rects(
    width: int, height: int, metrics: "LayoutMetrics | None" = None,
) -> tuple[ZoneRect, ...]:
    """GEOMETRY_REPEAT_REPLAY: the repeat screen's OWN replaying-layout
    table. Off the compact tier: the top band, Restart and Stop in the two
    halves of the bottom band, and the artwork between (a tap there hides
    the bands while a replay runs; the display decides). Compact has its
    own 2x2: back top-left, time top-right (display-only — absent from the
    table), Restart bottom-left, Stop bottom-right."""
    if metrics is None:
        metrics = metrics_for(width, height)
    if metrics.content_tier == CONTENT_COMPACT:
        c = compact_layout_for(width, height, metrics=metrics)
        return (
            ZoneRect(TouchZone.DOTS, c.tl),
            ZoneRect(TouchZone.REPEAT_START, c.bl),
            ZoneRect(TouchZone.REPEAT_STOP, c.br),
        )
    layout = repeat_layout_for(width, height, metrics=metrics)
    if metrics.round_buttons:
        # Round Restart and Stop, each reaching its outer third of the band;
        # the time's readout between them takes no touch.
        rb = replaying_buttons(width, height, metrics)
        steppers = (
            ZoneRect(TouchZone.REPEAT_START, rb.restart.rect, reach=rb.restart.reach),
            ZoneRect(TouchZone.REPEAT_STOP, rb.stop.rect, reach=rb.stop.reach),
        )
    else:
        steppers = (
            ZoneRect(TouchZone.REPEAT_START, layout.start),
            ZoneRect(TouchZone.REPEAT_STOP, layout.stop),
        )
    return _top_band_rects(layout, metrics) + steppers + (
        ZoneRect(TouchZone.ARTWORK, layout.artwork),
    )


def _idle_zone_rects(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> tuple[ZoneRect, ...]:
    # The two corner squares first: on rich they dip a few pixels below
    # the top band into IDLE_REPLAY's own rect, and on compact IDLE_REPLAY
    # is the whole panel — either way they overlap it, and hit_test's
    # first-match order is what gives each square its corner while leaving
    # IDLE_REPLAY's own published rect untouched.
    layout = idle_layout_for(width, height, metrics=metrics)
    if layout.corner is not None:
        # One round button top left: the bell while there is a warning to
        # show (listed first, so it wins while live), else the settings cog.
        return (
            ZoneRect(TouchZone.IDLE_BELL, layout.corner, reach=layout.corner_reach),
            ZoneRect(TouchZone.IDLE_SETTINGS, layout.corner, reach=layout.corner_reach),
            ZoneRect(TouchZone.IDLE_REPLAY, layout.replay),
        )
    return (
        ZoneRect(TouchZone.IDLE_SETTINGS, layout.wifi),
        ZoneRect(TouchZone.IDLE_BELL, layout.info),
        ZoneRect(TouchZone.IDLE_REPLAY, layout.replay),
    )


def _info_zone_rects(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> tuple[ZoneRect, ...]:
    """GEOMETRY_INFO: on the compact tier, the list table unchanged — the
    same picker-shaped rows _list_zone_rects already returns there, now
    tappable (see info_row_tap()); off compact, the list table with every
    LIST_ROW entry removed — the info page's rows are dead at the geometry
    level there, so a press anywhere on one lands in no entry at all (no
    arm, no flash, no dispatch). Either way the controls (the header's or
    the bar's, or cancel/more) resolve exactly as they do on the list."""
    if metrics is None:
        metrics = metrics_for(width, height)
    if metrics.content_tier == CONTENT_COMPACT:
        return _list_zone_rects(width, height, metrics=metrics)
    return tuple(e for e in _list_zone_rects(width, height, metrics=metrics) if e.zone != TouchZone.LIST_ROW)


def _info_value_zone_rects(
    width: int, height: int, metrics: "LayoutMetrics | None" = None,
) -> tuple[ZoneRect, ...]:
    """GEOMETRY_INFO_VALUE: one entry, the whole panel, LIST_BACK — a tap
    anywhere on the compact info page's drill-in returns to the list.
    On the tiers with round buttons the screen is a hint, whose round close
    is what lights; a tap anywhere still closes it."""
    if metrics is None:
        metrics = metrics_for(width, height)
    if metrics.round_buttons:
        return (ZoneRect(TouchZone.LIST_BACK, list_header(width, metrics).close.rect, reach=(0, 0, width, height)),)
    return (ZoneRect(TouchZone.LIST_BACK, (0, 0, width, height)),)


def _output_zone_rects(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> tuple[ZoneRect, ...]:
    if metrics is None:
        metrics = metrics_for(width, height)
    if metrics.round_buttons:
        # The list header's round close and title (the appliance's name,
        # which opens the selector), the switch row's card, and the round
        # minus and plus either end of the level bar.
        ob = output_buttons(width, height, metrics)
        return (
            ZoneRect(TouchZone.OUTPUT_BACK, ob.header.close.rect, reach=ob.header.close.reach),
            ZoneRect(TouchZone.NAME, ob.header.title),
            ZoneRect(TouchZone.OUTPUT_TOGGLE, ob.switch_row),
            ZoneRect(TouchZone.OUTPUT_DOWN, ob.down.rect, reach=ob.down.reach),
            ZoneRect(TouchZone.OUTPUT_UP, ob.up.rect, reach=ob.up.reach),
        )
    layout = output_layout_for(width, height, metrics=metrics)
    return (
        ZoneRect(TouchZone.OUTPUT_BACK, layout.back),
        ZoneRect(TouchZone.NAME, layout.name),
        ZoneRect(TouchZone.OUTPUT_TOGGLE, layout.row),
        ZoneRect(TouchZone.OUTPUT_DOWN, layout.down),
        ZoneRect(TouchZone.OUTPUT_UP, layout.up),
    )


def _eq_zone_rects(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> tuple[ZoneRect, ...]:
    """GEOMETRY_EQ: the top band's DOTS/NAME/OUTPUTS (reused from the main
    surface, same rects layout_for() itself gives them) plus the bass and
    treble bars' own minus/plus steppers. The caption/track area between
    each bar's two controls is non-actuating -- there is no zone for it."""
    if metrics is None:
        metrics = metrics_for(width, height)
    layout = eq_layout_for(width, height, metrics=metrics)
    steppers = (
        (TouchZone.EQ_BASS_DOWN, layout.bass.down), (TouchZone.EQ_BASS_UP, layout.bass.up),
        (TouchZone.EQ_TREBLE_DOWN, layout.treble.down), (TouchZone.EQ_TREBLE_UP, layout.treble.up),
    )
    if metrics.round_buttons:
        # Each round stepper lights only its circle and reaches its square.
        return _top_band_rects(layout, metrics) + tuple(
            ZoneRect(zone, eq_button(square, metrics), reach=square) for zone, square in steppers)
    return _top_band_rects(layout, metrics) + tuple(ZoneRect(zone, square) for zone, square in steppers)


def _card_role_zone_rects(code: str):
    """The builder of a card's table on the tiers with round buttons, for
    the roles in *code*: the round close top left, the round next top right
    and the one wide action along the bottom, each lighting only its shape
    and reaching a generous cell. The message is display-only."""
    def build(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> tuple[ZoneRect, ...]:
        if metrics is None:
            metrics = metrics_for(width, height)
        cb = card_buttons(width, height, metrics, action="a" in code)
        placed = {"c": cb.close, "n": cb.next, "a": cb.action}
        return tuple(ZoneRect(CARD_ROLE_ZONES[r], placed[r].rect, reach=placed[r].reach) for r in code)
    return build


def _card_zone_rects(buttons: int):
    """The builder of a card's table for *buttons* cells: CARD_BUTTON_0..
    left to right. The message row is display-only."""
    def build(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> tuple[ZoneRect, ...]:
        cells = warning_layout_for(width, height, buttons, metrics=metrics).cells
        return tuple(ZoneRect(zone, cell) for zone, cell in zip(CARD_BUTTON_ZONES, cells))
    return build


def _artwork_bell_zone_rects(
    width: int, height: int, metrics: "LayoutMetrics | None" = None,
) -> tuple[ZoneRect, ...]:
    """GEOMETRY_ARTWORK_BELL: the idle screen's corner square."""
    return (ZoneRect(TouchZone.ARTWORK_BELL, idle_layout_for(width, height, metrics=metrics).info),)


def _none_zone_rects(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> tuple[ZoneRect, ...]:
    """GEOMETRY_NONE: nothing is tappable."""
    return ()


_GEOMETRY_BUILDERS = {
    GEOMETRY_MAIN: _main_zone_rects,
    GEOMETRY_LIST: _list_zone_rects,
    GEOMETRY_REPEAT: _repeat_zone_rects,
    GEOMETRY_REPEAT_REPLAY: _repeat_replay_zone_rects,
    GEOMETRY_IDLE: _idle_zone_rects,
    GEOMETRY_OUTPUT: _output_zone_rects,
    GEOMETRY_INFO: _info_zone_rects,
    GEOMETRY_INFO_VALUE: _info_value_zone_rects,
    GEOMETRY_EQ: _eq_zone_rects,
    GEOMETRY_CARD1: _card_zone_rects(1),
    GEOMETRY_CARD2: _card_zone_rects(2),
    GEOMETRY_CARD3: _card_zone_rects(3),
    **{GEOMETRY_CARD_ROLES[code]: _card_role_zone_rects(code) for code in CARD_ROLE_CODES},
    GEOMETRY_ARTWORK_BELL: _artwork_bell_zone_rects,
    GEOMETRY_NONE: _none_zone_rects,
}


def hit_test(
    geometry: str, x: int, y: int, width: int, height: int, metrics: "LayoutMetrics | None" = None,
    skip: "frozenset[TouchZone]" = frozenset(),
) -> "ZoneRect | None":
    """The first table entry of *geometry* whose touch rect (see
    ZoneRect.touch_rect) contains compose-space point (x, y), or None in a
    dead zone or outside the panel. Entries for zones in *skip* (controls
    the caller has switched off) are passed over, so a touch in a reach
    they would have taken falls through to whatever lies beneath. The one
    hit-test loop every per-geometry wrapper below is built from."""
    for entry in zone_rects_for(geometry, width, height, metrics=metrics):
        if entry.zone in skip:
            continue
        x0, y0, x1, y1 = entry.touch_rect
        if x0 <= x < x1 and y0 <= y < y1:
            return entry
    return None


@dataclass(frozen=True)
class OverlayLayout:
    """Full overlay geometry for one panel size — the single source of truth
    for both where the compositor dims/draws and where the touch zones sit.
    `dots`, `name`, `volume_cluster`, `down` and `up` are exactly the
    DOTS/NAME/MUTE/DOWN/UP zone rectangles the MAIN geometry holds; `artist`,
    `title`, `album` and the two band rectangles have no corresponding
    TouchZone because they never actuate. `album` is only populated on the
    content tier with room for it; elsewhere it is None and the renderer
    draws nothing there."""

    top_band: Rect        # full-width dim region, rows [0, band_h)
    bottom_band: Rect     # full-width dim region, rows [height-band_h, height)
    dots: Rect            # the two repeat-screen dots, left of the name (== DOTS zone)
    name: Rect            # appliance name, left part of top band (== NAME zone)
    artist: Rect          # centre-low text line, just above the bottom band (non-actuating)
    title: Rect           # track title line, directly above the artist line (non-actuating)
    volume_cluster: Rect  # glyph + number, right part of top band (== MUTE zone)
    down: Rect            # bottom band, left half (two-way; kept for the repeat/detail screens)
    up: Rect              # bottom band, right half (two-way; kept for the repeat/detail screens)
    divider_x: int        # x of the vertical divider centre in the bottom band (two-way split)
    album: Rect | None = None  # album line directly above the title (large tier only); None elsewhere, non-actuating
    # Three-way main footer: minus (== DOWN zone), plus (== UP zone), mute
    # (== MUTE zone) — left, middle and right thirds respectively. down/up/
    # divider_x above keep their two-way values for the repeat and output
    # detail screens, which still show only a minus/plus pair.
    footer_down: Rect | None = None      # bottom band, left third (minus, == DOWN zone)
    footer_up: Rect | None = None        # bottom band, middle third (plus, == UP zone)
    footer_mute: Rect | None = None      # bottom band, right third (== MUTE zone)
    footer_dividers: tuple[int, ...] = ()
    artwork: Rect = (0, 0, 0, 0)          # the inter-band strip (== ARTWORK zone)


@dataclass(frozen=True)
class RepeatLayout:
    """Full repeat-screen geometry for one panel size. `dots`, `name` and
    `volume_cluster` are the identical rectangles OverlayLayout uses (same
    geometry as the main screen's top band): the dots and the name label
    stay tappable here (== the DOTS/NAME zones); the volume cluster opens
    the outputs list, same as main (== the OUTPUTS zone in
    the REPEAT geometry). `row` is the full-width middle row (the
    per-output page's toggle row reuses it); `line` shares that same
    rectangle for the replaying layout's centred "m:ss / m:ss" position
    text. `start`/`stop` are exactly the DOWN/UP zone rectangles, relabelled
    Restart/Stop text glyphs for the replaying layout; `toggle` is the same
    right half of the bottom band, where the enable layout draws its
    "Repeat Play" switch (== the REPEAT_PLAY zone)."""

    dots: Rect
    name: Rect
    volume_cluster: Rect
    row: Rect
    line: Rect
    start: Rect
    stop: Rect
    toggle: Rect
    divider_x: int
    top_band: Rect
    bottom_band: Rect
    # The inter-band strip behind the replaying layout's line and gaps
    # (== the ARTWORK zone on this geometry off compact).
    artwork: Rect


@dataclass(frozen=True)
class OutputLayout:
    """Full per-output detail-page geometry for one panel size — the tiered
    repeat layout's own geometry, relabelled: `back` is the header's left
    chevron (== the OUTPUT_BACK zone, reusing the DOTS rect); `name` is the
    appliance name (== the NAME zone, reused from the main surface);
    `volume_cluster` is the header's speaker+digits readout, drawn but
    never hit-tested here (display-only, like the repeat screen's own);
    `row` is the full-width toggle row (== the OUTPUT_TOGGLE zone, the same
    rectangle the repeat screen's enable row uses); `down`/`up` are the
    two-way minus/plus rectangles (== the OUTPUT_DOWN/OUTPUT_UP zones,
    identical to the main surface's own two-way `down`/`up` — no per-output
    footer thirds, this page never mutes)."""

    back: Rect
    name: Rect
    volume_cluster: Rect
    row: Rect
    down: Rect
    up: Rect
    divider_x: int
    top_band: Rect
    bottom_band: Rect


def output_layout_for(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> OutputLayout:
    """Compute the per-output detail-page geometry for a *width* x *height*
    panel — the tiered repeat layout's own toggle row and two-way minus/
    plus, under the detail page's own field names."""
    if metrics is None:
        metrics = metrics_for(width, height)
    layout = layout_for(width, height, metrics=metrics)
    repeat = repeat_layout_for(width, height, metrics=metrics)
    return OutputLayout(
        back=layout.dots,
        name=layout.name,
        volume_cluster=layout.volume_cluster,
        row=repeat.row,
        down=layout.down,
        up=layout.up,
        divider_x=layout.divider_x,
        top_band=layout.top_band,
        bottom_band=layout.bottom_band,
    )


@dataclass(frozen=True)
class IdleLayout:
    """Idle-screen geometry: the actuating rect for the whole panel
    below the top band (`replay`, == the IDLE_REPLAY zone in the IDLE
    geometry) and the small top-right square (`info`), which holds the bell
    on resting artwork on every tier (ARTWORK_BELL).

    On the base tier `info` is also the idle screen's own bell (IDLE_BELL,
    opening the warnings card while the dial has one to show) and its
    mirror image top-left (`wifi`) is the Wi-Fi status glyph, a tap on
    which opens the info list (IDLE_SETTINGS). On the tiers with round
    buttons (rich, large and compact) the idle screen instead has one round
    button top left (`corner`, reaching `corner_reach`): the settings cog
    (IDLE_SETTINGS), or the bell in its place while there is a warning
    (IDLE_BELL); the Wi-Fi glyph sits bare top right in `wifi_glyph` and
    takes no touch."""

    replay: Rect
    info: Rect
    wifi: Rect = (0, 0, 0, 0)
    corner: "Rect | None" = None
    corner_reach: "Rect | None" = None
    wifi_glyph: "Rect | None" = None


@dataclass(frozen=True)
class ListLayout:
    """Full selector-screen geometry for one panel size — the single source
    of truth for both where the compositor draws the appliance list and
    where the selector's touch zones sit. `rows` are the LIST_ROW rectangles
    for the CURRENT page, top to bottom.

    On the base tier the list's navigation lives in a bottom bar, split
    three ways: `back`, `down` and `up` are exactly the LIST_BACK/LIST_DOWN/
    LIST_UP zone rectangles of the LIST geometry, and `bar` is the
    undivided band they live in. On the tiers with round buttons all four
    are None: the list's controls sit in a header above the rows (see
    dial_button_layout.list_header)."""

    rows: tuple[Rect, ...]   # rows_per_page rectangles, top to bottom
    row_h: int
    rows_per_page: int
    # bottom-bar chrome (base tier); None on the tiers with round buttons.
    bar: Rect | None                 # undivided band — back|down|up live here
    back: Rect | None                # bar, left third (== LIST_BACK zone)
    down: Rect | None                # bar, middle third (== LIST_DOWN zone)
    up: Rect | None                  # bar, right third (== LIST_UP zone)


@dataclass(frozen=True)
class WarningLayout:
    """A warning or status card with any number of button cells: a card (the
    whole panel on every tier) split into a full-width message row over
    `cells` (left to right), with the usual 2*margin dead gap between every
    pair of neighbours, a horizontal divider under the message row
    (divider_y) and a vertical divider between each neighbouring pair of
    cells (divider_xs, one fewer than the cells, drawn in the bottom row
    only). With no cells the message row is the whole card and there is no
    divider. Off the compact tier the cells are the playing screen's footer
    controls' height and source_band_h is the top bar's height (the source
    band across the top of the message row); on compact the cells take a
    third of the panel and source_band_h is None (the band is sized from
    its text)."""

    card: Rect
    message: Rect
    cells: tuple[Rect, ...]
    divider_y: "int | None"
    divider_xs: tuple[int, ...]
    source_band_h: "int | None" = None


def warning_layout_for(
    width: int, height: int, buttons: int, metrics: "LayoutMetrics | None" = None,
) -> WarningLayout:
    """The card geometry for *buttons* cells. The card is the whole panel on
    every tier. Off the compact tier the button row is the playing screen's
    footer row (band_h tall, at the bottom, one cell per button split across
    the width), the source band is the top bar's height (source_band_h =
    band_h) and the message row is what is left above the row, a margin
    short of it. On compact (which shares the 2x2 grid's columns for two
    cells) the message row is two thirds and the buttons one third, split
    with the same _split(total, margin, weights) rule every table here uses,
    and source_band_h is None. One cell spans the whole bottom row. No
    buttons is a notice on every tier: the message row is the whole card,
    with no cells, no dividers and no horizontal divider (divider_y is
    None). metrics=None means metrics_for(width, height)."""
    if metrics is None:
        metrics = metrics_for(width, height)
    m = metrics.margin
    card: Rect = (0, 0, width, height)
    count = max(0, int(buttons))
    if count == 0:
        return WarningLayout(card=card, message=card, cells=(), divider_y=None, divider_xs=())
    bands = _split(width, m, [1] * count)
    divider_xs = tuple((bands[i][1] + bands[i + 1][0]) // 2 for i in range(count - 1))
    if metrics.content_tier == CONTENT_COMPACT:
        (r0a, r0b), (r1a, r1b) = _split(height, m, [2, 1])
        return WarningLayout(
            card=card,
            message=(0, r0a, width, r0b),
            cells=tuple((a, r1a, b, r1b) for a, b in bands),
            divider_y=(r0b + r1a) // 2,
            divider_xs=divider_xs,
        )
    band_h = metrics.band_h
    return WarningLayout(
        card=card,
        message=(0, 0, width, height - band_h - m),
        cells=tuple((a, height - band_h + m, b, height) for a, b in bands),
        divider_y=height - band_h,
        divider_xs=divider_xs,
        source_band_h=band_h,
    )


def layout_for(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> OverlayLayout:
    """Compute the full overlay geometry for a *width* x *height* panel.

    m and band_h come from *metrics* (metrics_for(width, height) when None
    is passed — today's geometry). Bands are a plain floor-divide of the
    panel height (no dead-zone gap of their own — the artwork above and
    below them is the "gap"); the name/cluster split and the down/up split
    each carry the usual dead-zone margins. The artist line sits centre-low,
    directly above the bottom band, with no dead-zone gap of its own (it
    never actuates, so there is nothing to protect it from). See the module
    docstring for the exact arithmetic and the pinned 160x128 reference
    numbers.
    """
    if metrics is None:
        metrics = metrics_for(width, height)
    m = metrics.margin
    band_h = metrics.band_h
    top_band: Rect = (0, 0, width, band_h)
    bottom_band: Rect = (0, height - band_h, width, height)

    cluster_w = width * CLUSTER_WIDTH_NUMERATOR // CLUSTER_WIDTH_DENOMINATOR
    # Inset by m on the left and bottom so the pressed wash never touches the
    # band edge or the name area.
    volume_cluster: Rect = (width - cluster_w + m, 0, width, band_h - m)
    # DOTS is carved from the left of the name zone, square with the band
    # height, followed by the same 2m dead-zone gap the name/cluster split
    # already used — so this is a pure subdivision of the old name rect,
    # not a size change to the overall top band.
    dots_w = band_h
    dots: Rect = (m, 0, m + dots_w, band_h)
    # The gap between the name zone and cluster is 2m, the same dead-zone
    # width used between DOWN and UP. This is the same rectangle the artist
    # text occupied before it moved centre-low.
    name: Rect = (m + dots_w + 2 * m, 0, width - cluster_w - m, band_h)

    # Centre-low line, just above the bottom band — half the band height,
    # inset by m on each side. Non-actuating: no TouchZone, no dead-zone gap.
    artist_h = band_h // 2
    artist: Rect = (m, height - band_h - artist_h, width - m, height - band_h)
    # Track title sits one line directly above the artist, same height.
    title: Rect = (m, height - band_h - 2 * artist_h, width - m, height - band_h - artist_h)
    # One more line above the title, same height, where the tier has room for
    # it: the album name. None elsewhere, so the renderer draws nothing.
    album: Rect | None = (
        (m, height - band_h - 3 * artist_h, width - m, height - band_h - 2 * artist_h)
        if metrics.has_album_line else None
    )

    (dx0, dx1), (ux0, ux1) = _split(width, m, [1, 1])
    by0 = height - band_h + m
    down: Rect = (dx0, by0, dx1, height)
    up: Rect = (ux0, by0, ux1, height)
    divider_x = (dx1 + ux0) // 2

    # Three-way main footer: minus | plus | mute, left to right. Same band
    # row (by0..height) and the same dead-zone margin rule as the two-way
    # split above, just three equal thirds instead of two halves.
    (fdx0, fdx1), (fux0, fux1), (fmx0, fmx1) = _split(width, m, [1, 1, 1])
    footer_down: Rect = (fdx0, by0, fdx1, height)
    footer_up: Rect = (fux0, by0, fux1, height)
    footer_mute: Rect = (fmx0, by0, fmx1, height)
    footer_dividers = ((fdx1 + fux0) // 2, (fux1 + fmx0) // 2)

    # The inter-band strip: the whole width, rows strictly between the two
    # dimmed bands. A tap here hides them (see the ARTWORK zone) — it never
    # overlaps a real control (the bands own everything else), so it is
    # simply the panel with the bands themselves removed.
    artwork: Rect = (0, band_h, width, height - band_h)

    return OverlayLayout(
        top_band=top_band,
        bottom_band=bottom_band,
        dots=dots,
        name=name,
        artist=artist,
        title=title,
        volume_cluster=volume_cluster,
        down=down,
        up=up,
        divider_x=divider_x,
        album=album,
        footer_down=footer_down,
        footer_up=footer_up,
        footer_mute=footer_mute,
        footer_dividers=footer_dividers,
        artwork=artwork,
    )


def list_layout_for(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> ListLayout:
    """Compute the full selector-screen geometry for a *width* x *height*
    panel.

    On the base tier: rows_per_page rows tiling [0, height - bar_h), full
    width, plus a bottom bar split three ways (back|down|up) with the usual
    dead-zone margins. Row height equals the bar height (never below 32px on
    any shipped profile), which is what makes rows_per_page exactly 3 on
    every base-tier profile listed in dial_display_profiles.py.

    On the tiers with round buttons (rich and large): the rows sit in a card
    under a header holding the list's controls (a round close and a
    stretched up/down button, see dial_button_layout.list_header), so there
    is no bar.
    """
    if metrics is None:
        metrics = metrics_for(width, height)
    m = metrics.margin
    row_h = metrics.row_h
    rows_per_page = metrics.rows_per_page

    if metrics.round_buttons:
        # The rows sit in a card under a header (round close, title, the
        # stretched up/down button): see dial_button_layout. No bar.
        _card, _row_h, card_rows = list_rows(width, metrics)
        return ListLayout(rows=card_rows, row_h=row_h, rows_per_page=rows_per_page,
                          bar=None, back=None, down=None, up=None)

    bar_h = metrics.band_h
    rows = tuple((0, i * row_h, width, (i + 1) * row_h) for i in range(rows_per_page))
    (bx0, bx1), (dx0, dx1), (ux0, ux1) = _split(width, m, [1, 1, 1])
    by0 = height - bar_h + m
    return ListLayout(
        rows=rows, row_h=row_h, rows_per_page=rows_per_page,
        bar=(0, height - bar_h, width, height),
        back=(bx0, by0, bx1, height),
        down=(dx0, by0, dx1, height),
        up=(ux0, by0, ux1, height),
    )


def repeat_layout_for(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> RepeatLayout:
    """Compute the repeat-screen geometry for a *width* x *height* panel.
    `row` is a full-width strip of height 2*band_h (64px at the reference
    160x128 profile), centred vertically between the top and bottom bands
    — it exactly fills the gap between them, so the enable layout's row
    and the replaying layout's position line always tile the panel with
    no gap against either band.
    """
    if metrics is None:
        metrics = metrics_for(width, height)
    layout = layout_for(width, height, metrics=metrics)
    m = metrics.margin
    band_h = metrics.band_h
    side = band_h * 2
    cy = height // 2
    row: Rect = (m, cy - side // 2, width - m, cy + side // 2)
    return RepeatLayout(
        dots=layout.dots,
        name=layout.name,
        volume_cluster=layout.volume_cluster,
        row=row,
        line=row,
        start=layout.down,
        stop=layout.up,
        toggle=layout.up,
        divider_x=layout.divider_x,
        top_band=layout.top_band,
        bottom_band=layout.bottom_band,
        artwork=layout.artwork,
    )


@dataclass(frozen=True)
class EqBarLayout:
    """One bar row's geometry on the EQ page (bass or treble) — a
    band-high square stepper at each end, a caption (label left, dB right)
    in the upper half of the space between them, and a track (the dB scale
    line and its marker) in the lower half."""

    row: Rect        # the whole bar row
    down: Rect       # "-" (== EQ_*_DOWN)
    up: Rect         # "+" (== EQ_*_UP)
    caption: Rect    # upper half between the controls: label left, dB right
    track: Rect      # lower half between the controls: the track line and marker
    track_x0: int
    track_x1: int
    track_y: int
    centre_x: int


@dataclass(frozen=True)
class EqLayout:
    """Full EQ-page geometry for one panel size — rich/large only. `dots`,
    `name`, `volume_cluster` and `top_band` are exactly layout_for()'s own
    rectangles (the shared top band this page reuses, unchanged); `bass`
    and `treble` are the two bar rows filling the rest of the panel."""

    dots: Rect
    name: Rect
    volume_cluster: Rect
    top_band: Rect
    bass: EqBarLayout
    treble: EqBarLayout


def eq_layout_for(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> EqLayout:
    """Compute the EQ page's geometry: the shared top band (reused from
    layout_for(), unchanged) over two equal bar rows tiling the rest of the
    panel (_split's own dead-zone gap falls between them). Each bar's own
    controls are a band-high square at each end; the space between them
    splits into an upper caption half and a lower track half."""
    if metrics is None:
        metrics = metrics_for(width, height)
    layout = layout_for(width, height, metrics=metrics)
    m, band_h, pad = metrics.margin, metrics.band_h, metrics.pad
    (a0, a1), (b0, b1) = _split(height - band_h, m, [1, 1])
    # On the round tiers each bar's track runs level with the centres of its
    # round minus and plus, and the bass row sits a little lower than an
    # even split, to balance the space under the top band.
    level = metrics.round_buttons
    bass_drop = eq_bass_drop(metrics) if level else 0

    def bar(y0: int, y1: int) -> EqBarLayout:
        ctrl = band_h
        down: Rect = (m, y0, m + ctrl, y1)
        up: Rect = (width - m - ctrl, y0, width - m, y1)
        inner_x0, inner_x1 = down[2] + 2 * m, up[0] - 2 * m
        mid = (y0 + y1) // 2
        return EqBarLayout(
            row=(m, y0, width - m, y1), down=down, up=up,
            caption=(inner_x0, y0, inner_x1, mid), track=(inner_x0, mid, inner_x1, y1),
            track_x0=inner_x0 + pad, track_x1=inner_x1 - pad, track_y=mid if level else (mid + y1) // 2,
            centre_x=(inner_x0 + inner_x1) // 2,
        )

    return EqLayout(
        dots=layout.dots, name=layout.name, volume_cluster=layout.volume_cluster,
        top_band=layout.top_band,
        bass=bar(band_h + a0 + bass_drop, band_h + a1 + bass_drop), treble=bar(band_h + b0, band_h + b1),
    )


def idle_layout_for(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> IdleLayout:
    """Compute the idle-screen geometry: replay is the whole panel below the top band — or, on the
    compact tier (which has no top band of its own to exclude), the whole
    panel; info is an 8mm-floor square in the top-right corner (the
    fingertip floor wherever density is known, else a band-high square),
    reachable on every idle dial regardless of tier or replay availability;
    wifi is the identical square mirrored into the top-left corner."""
    if metrics is None:
        metrics = metrics_for(width, height)
    layout = layout_for(width, height, metrics=metrics)
    m = metrics.margin
    side = metrics.touch_min_px if metrics.touch_min_px is not None else metrics.band_h
    info: Rect = (width - m - side, m, width - m, m + side)
    wifi: Rect = (m, m, m + side, m + side)
    replay: Rect = (0, 0, width, height) if metrics.content_tier == CONTENT_COMPACT else (
        0, layout.top_band[3], width, height)
    if metrics.round_buttons or metrics.content_tier == CONTENT_COMPACT:
        buttons = idle_buttons(width, height, metrics)
        return IdleLayout(replay=replay, info=info, wifi=wifi, corner=buttons.corner.rect,
                          corner_reach=buttons.corner.reach, wifi_glyph=buttons.wifi)
    return IdleLayout(replay=replay, info=info, wifi=wifi)
