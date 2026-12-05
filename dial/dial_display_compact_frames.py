"""dial_display_compact_frames.py -- the compact tier's frame builders:
each screen's state turned into a Frame of dimmed artwork and divided cells
(the round tiers' are in dial_display_round_frames), and the pressed-rect
lookups, shared by both, that resolve a touch against the same tables the
touch side hit-tests.

Pure functions of a view state and the panel's metrics; the compositor
picks one builder per screen and tier.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from dial_display_palette import (
    ALERT_ALPHA_HIGH,
    ALERT_RGB,
    ARMED_ROW_ALPHA,
    ARMED_ROW_RGB,
)
from dial_display_views import (
    BG_BASE,
    BG_CHASSIS,
    BODY_COMPACT_CONTROLS,
    BODY_COMPACT_LIST,
    BODY_COMPACT_REPLAY,
    BODY_COMPACT_TOGGLE,
    BODY_WARNING,
    Body,
    Frame,
    ListState,
    OverlayState,
    RepeatViewState,
    WarningView,
)
from dial_layout_metrics import LayoutMetrics
from dial_touch_layout import (
    GEOMETRY_EQ,
    GEOMETRY_LIST,
    GEOMETRY_MAIN,
    GEOMETRY_REPEAT,
    GEOMETRY_REPEAT_REPLAY,
    Rect,
    TouchZone,
    compact_layout_for,
    compact_picker_layout_for,
    warning_layout_for,
    zone_rects_for,
)


def _alert_washes(cell: Rect, alpha: int) -> tuple:
    return ((cell, ALERT_RGB, alpha),)


def _zone_rect(
    geometry: str, zone: "TouchZone | None", index: "int | None", width: int, height: int,
    metrics: "LayoutMetrics",
) -> "Rect | None":
    """The rect the touch layer would report for (zone, index) on
    *geometry*, or None when no such entry exists (a zone from another
    geometry, or a stale LIST_ROW index): nothing is washed. *metrics*
    resolves the same way zone_rects_for() resolves it, so a pressed rect
    is always looked up against the exact geometry a renderer drew — never
    a density-free approximation of it."""
    if zone is None:
        return None
    for entry in zone_rects_for(geometry, width, height, metrics=metrics):
        if entry.zone == zone and entry.index == index:
            return entry.rect
    return None


def _main_pressed_rects(
    pressed: "TouchZone | None", width: int, height: int, metrics: "LayoutMetrics",
) -> tuple[Rect, ...]:
    """The now-playing screen's pressed-rect lookup: a stale or unrecognised
    zone (e.g. one that belongs to a different geometry) washes nothing."""
    rect = _zone_rect(GEOMETRY_MAIN, pressed, None, width, height, metrics)
    return (rect,) if rect is not None else ()


def _compact_controls_frame(overlay: OverlayState, width: int, height: int, metrics: LayoutMetrics) -> Frame:
    """The compact tier's playing screen: dimmed base behind, the mute
    cell's solid alert wash when muted or paused (before the body's glyph
    draws over it — see _compose_frame's draw order; _pulse_frame fades
    it), pressed resolved against the compact MAIN table automatically
    (GEOMETRY_MAIN itself branches on the tier)."""
    c = compact_layout_for(width, height, metrics=metrics)
    return Frame(
        background=BG_BASE,
        dim_all=True,
        pressed=_main_pressed_rects(overlay.pressed, width, height, metrics),
        washes=_alert_washes(c.tr, ALERT_ALPHA_HIGH) if overlay.alert else (),
        header=None,
        body=Body(BODY_COMPACT_CONTROLS, paused=overlay.paused, dots_lit=overlay.dots, bell=overlay.bell),
    )


def _repeat_pressed_rects(
    state: RepeatViewState, width: int, height: int, metrics: "LayoutMetrics",
) -> tuple[Rect, ...]:
    """The repeat screen's pressed-rect lookup: a genuine touch first, then
    the fade-out-in-flight Stop wash layered on top of it when replaying —
    same order the two highlights are drawn in today. Resolved against
    GEOMETRY_REPEAT_REPLAY, rather than GEOMETRY_REPEAT, exactly when the
    replaying layout is showing (see dial_touch_layout.zone_rects_for)."""
    replaying = state.layout == "replaying"
    geometry = GEOMETRY_REPEAT_REPLAY if replaying else GEOMETRY_REPEAT
    rects = []
    rect = _zone_rect(geometry, state.pressed, None, width, height, metrics)
    if rect is not None:
        rects.append(rect)
    if replaying and state.stop_pressed:
        stop_rect = _zone_rect(geometry, TouchZone.REPEAT_STOP, None, width, height, metrics)
        if stop_rect is not None:
            rects.append(stop_rect)
    return tuple(rects)


def _compact_repeat_frame(state: RepeatViewState, width: int, height: int, metrics: LayoutMetrics) -> Frame:
    """The compact tier's repeat screen: dimmed base behind both of its own
    states (enable and replaying alike — the compact tier's own shared
    rendering discipline), no header (no NAME/OUTPUTS on compact), pressed
    resolved against
    whichever of GEOMETRY_REPEAT/GEOMETRY_REPEAT_REPLAY _repeat_pressed_
    rects picks for this state. While armed, the enable layout's "Repeat
    Play" row is lit (ARMED_ROW_ALPHA), under its dark label."""
    replaying = state.layout == "replaying"
    body = (
        Body(BODY_COMPACT_REPLAY, line=state.line, start_enabled=state.start_enabled, stop_enabled=state.stop_enabled)
        if replaying
        else Body(BODY_COMPACT_TOGGLE, armed=state.armed, label="Repeat Play")
    )
    lit = not replaying and state.armed
    return Frame(
        background=BG_BASE,
        dim_all=True,
        pressed=_repeat_pressed_rects(state, width, height, metrics),
        washes=((compact_layout_for(width, height, metrics=metrics).bottom_row, ARMED_ROW_RGB, ARMED_ROW_ALPHA),)
        if lit else (),
        header=None,
        body=body,
    )


def _eq_pressed_rects(
    pressed: "TouchZone | None", width: int, height: int, metrics: "LayoutMetrics",
) -> tuple[Rect, ...]:
    """The EQ page's pressed-rect lookup: a stale or unrecognised zone (one
    that belongs to a different geometry) washes nothing — the same
    _output_pressed_rects shape, minus the enabled/disabled gate (every EQ
    zone is always tappable once the page is open)."""
    rect = _zone_rect(GEOMETRY_EQ, pressed, None, width, height, metrics)
    return (rect,) if rect is not None else ()


def _warning_frame(view: WarningView, width: int, height: int, metrics: LayoutMetrics) -> Frame:
    """The flat chassis fill on every tier: the card is the whole panel, so
    it is opaque whatever the base image."""
    layout = warning_layout_for(width, height, buttons=len(view.buttons), metrics=metrics)
    return Frame(
        background=BG_CHASSIS,
        pressed=(
            (layout.cells[view.pressed],)
            if view.pressed is not None and 0 <= view.pressed < len(layout.cells) else ()
        ),
        header=None,
        body=Body(
            BODY_WARNING, title=view.title, line=view.message, buttons=view.buttons, percent=view.percent,
            source=view.source, severity=view.severity, detail=view.detail,
        ),
    )


def _list_pressed_rects(
    state: ListState, width: int, height: int, metrics: "LayoutMetrics",
) -> tuple[Rect, ...]:
    """The selector screen's pressed-rect lookup: a stale LIST_ROW index
    (the roster shrank between paint and tap) washes nothing rather than
    raising."""
    if state.pressed is None:
        return ()
    zone, index = state.pressed
    rect = _zone_rect(GEOMETRY_LIST, zone, index, width, height, metrics)
    return (rect,) if rect is not None else ()


def _compact_list_highlight_rects(rows: tuple, cells: tuple[Rect, Rect]) -> tuple[Rect, ...]:
    """The compact picker's own current-row wash: the same rule
    _list_highlight_rects() applies, over *cells* — the picker layout's own
    (row0, row1) rects — instead of list_layout_for()'s own row rects."""
    return tuple(cells[i] for i, row in enumerate(rows[:len(cells)]) if row[1])


def _compact_list_frame(state: ListState, width: int, height: int, metrics: LayoutMetrics) -> Frame:
    """The compact tier's replay picker (or, with state.plain_background,
    the read-only info page reusing this same layout): dimmed base behind
    (the manager's own current base image, passed through compose_list()'s
    *base*) for the picker, or a flat undimmed chassis for the info page
    (nothing to dim — it has no base image of its own); pressed and the
    current-row wash resolved against the picker's own title-band-plus-grid
    layout."""
    p = compact_picker_layout_for(width, height, metrics=metrics)
    return Frame(
        background=BG_CHASSIS if state.plain_background else BG_BASE,
        dim_all=not state.plain_background,
        pressed=_list_pressed_rects(state, width, height, metrics),
        highlights=_compact_list_highlight_rects(state.rows, (p.row0, p.row1)),
        header=None,
        body=Body(
            BODY_COMPACT_LIST, rows=state.rows, has_more=state.has_prev or state.has_next,
            title=state.title or "",
        ),
    )
