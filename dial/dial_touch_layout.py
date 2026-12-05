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
count (CARD_BUTTON_0.. left to right); GEOMETRY_PIN is the PIN keypad's (its
round X and twelve keys); GEOMETRY_NONE is an empty table (the "Restarting..." screen has nothing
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


from dial_layout_metrics import CONTENT_COMPACT, LayoutMetrics, metrics_for
from dial_button_layout import (
    band_bell_slot,
    card_buttons,
    eq_button,
    keypad_buttons,
    list_header,
    output_buttons,
    playing_buttons,
    repeat_capsule,
    replaying_buttons,
)
from dial_touch_geometry import (
    CLUSTER_WIDTH_NUMERATOR,
    CLUSTER_WIDTH_DENOMINATOR,
    OverlayLayout,
    RepeatLayout,
    OutputLayout,
    output_layout_for,
    IdleLayout,
    ListLayout,
    WarningLayout,
    warning_layout_for,
    layout_for,
    list_layout_for,
    repeat_layout_for,
    EqBarLayout,
    EqLayout,
    eq_layout_for,
    idle_layout_for,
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
    GEOMETRY_PIN,
    PIN_DELETE_KEY,
    PIN_KEYS,
    PIN_KEY_ZONES,
    PIN_OK_KEY,
    ZoneRect,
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
    "GEOMETRY_PIN",
    "PIN_DELETE_KEY",
    "PIN_KEYS",
    "PIN_KEY_ZONES",
    "PIN_OK_KEY",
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


def _pin_zone_rects(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> tuple[ZoneRect, ...]:
    """GEOMETRY_PIN: the keypad's round X, then its twelve keys, each
    lighting only its circle and reaching its whole cell of the grid (see
    keypad_buttons). The card on the left is display-only."""
    if metrics is None:
        metrics = metrics_for(width, height)
    keypad = keypad_buttons(width, height, metrics)
    return (ZoneRect(TouchZone.PIN_CLOSE, keypad.close.rect, reach=keypad.close.reach),) + tuple(
        ZoneRect(PIN_KEY_ZONES[key], placed.rect, reach=placed.reach) for key, placed in keypad.keys)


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
    GEOMETRY_PIN: _pin_zone_rects,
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

