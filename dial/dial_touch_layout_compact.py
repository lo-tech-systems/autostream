"""dial_touch_layout_compact.py — the compact tier's own layouts: the 2x2
grid every compact screen is laid out on, the compact replay picker, and
the compact info page's drill-in.

Pure arithmetic like the rest of the touch geometry, built from _split in
dial_touch_zones. dial_touch_layout re-exports these, so callers keep
importing from there.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from dataclasses import dataclass

from dial_layout_metrics import LayoutMetrics, metrics_for
from dial_touch_zones import Rect, _split


@dataclass(frozen=True)
class InfoValueLayout:
    """The compact info page's drill-in: a small label band across the top
    (the same tight height the picker's own title band uses — font_body +
    pad) and the value rect below it, inset by the usual pad on the left,
    right and bottom."""

    label: Rect    # top band, full width, font_body + pad tall
    value: Rect    # everything below the label band, inset by pad each side


def info_value_layout_for(
    width: int, height: int, metrics: "LayoutMetrics | None" = None,
) -> InfoValueLayout:
    """Compute the compact info page's drill-in geometry for a *width* x
    *height* panel: the label band is exactly as tall as the picker's own
    title band; the value rect is everything below it, inset by pad on
    three sides (the label band already sits flush at the top). Pure and
    tier-agnostic, like every layout function here — only the compact tier
    ever opens the screen that reads it. metrics=None means
    metrics_for(width, height)."""
    if metrics is None:
        metrics = metrics_for(width, height)
    band_h = metrics.font_body + metrics.pad
    pad = metrics.pad
    return InfoValueLayout(label=(0, 0, width, band_h), value=(pad, band_h, width - pad, height))


@dataclass(frozen=True)
class CompactLayout:
    """The 2x2 grid every compact-tier screen is laid out on: four cells
    (tl/tr/bl/br), the two full-width rows those cells tile (top_row/
    bottom_row, used by screens that treat a row as one control rather than
    two), and the two divider-line positions between them. Which cells a
    given screen uses, and as which zones, is each geometry table's own
    business (see the compact branches of _main_zone_rects and friends,
    below) — this dataclass only describes the grid itself."""

    tl: Rect
    tr: Rect
    bl: Rect
    br: Rect
    top_row: Rect
    bottom_row: Rect
    divider_x: int
    divider_y: int


def compact_layout_for(width: int, height: int, metrics: "LayoutMetrics | None" = None) -> CompactLayout:
    """Compute the compact-tier 2x2 grid for a *width* x *height* panel: both
    axes are split independently with the same _split(total, margin, [1, 1])
    two-way rule the base tier's own DOWN/UP footer uses, so the grid is
    built from the one existing split primitive rather than a new rule of
    its own. metrics=None means metrics_for(width, height)."""
    if metrics is None:
        metrics = metrics_for(width, height)
    m = metrics.margin
    (x0, x1), (x2, x3) = _split(width, m, [1, 1])
    (y0, y1), (y2, y3) = _split(height, m, [1, 1])
    return CompactLayout(
        tl=(x0, y0, x1, y1), tr=(x2, y0, x3, y1),
        bl=(x0, y2, x1, y3), br=(x2, y2, x3, y3),
        top_row=(0, y0, width, y1), bottom_row=(0, y2, width, height),
        divider_x=(x1 + x2) // 2, divider_y=(y1 + y2) // 2,
    )


COMPACT_PICKER_LEFT_FRACTION = 0.35  # the controls column's share of the width


@dataclass(frozen=True)
class CompactPickerLayout:
    """The compact replay picker: a title band across the top, then a 2x2
    grid whose left column (COMPACT_PICKER_LEFT_FRACTION of the width) holds
    the cancel and "more" controls and whose right column holds the two
    visible replay targets."""

    title: Rect            # full width, rows [0, title_h)
    title_divider_y: int   # the white line under the title, centred here
    cancel: Rect            # left column, upper cell  (== LIST_BACK)
    more: Rect              # left column, lower cell  (== LIST_DOWN)
    row0: Rect              # right column, upper cell (== LIST_ROW 0)
    row1: Rect              # right column, lower cell (== LIST_ROW 1)
    divider_x: int          # the column line separating the two columns
    divider_y: int          # the line between the two grid rows


def compact_picker_layout_for(
    width: int, height: int, metrics: "LayoutMetrics | None" = None,
) -> CompactPickerLayout:
    """Compute the compact-tier replay picker's geometry: a tight title
    band (the label's own line height plus half a pad above and below) over
    a two-column grid, split left/right at COMPACT_PICKER_LEFT_FRACTION of
    the width with the usual 2*margin dead gap, and top/bottom with the same
    _split(total, margin, [1, 1]) rule the rest of the compact tier uses.
    The grid starts one dead margin below the title's own divider line, so a
    tap on that line hits nothing. metrics=None means metrics_for(width,
    height)."""
    if metrics is None:
        metrics = metrics_for(width, height)
    m = metrics.margin
    title_h = metrics.font_body + metrics.pad
    grid_y0 = title_h + m
    (r0a, r0b), (r1a, r1b) = _split(height - grid_y0, m, [1, 1])
    y0, y1, y2, y3 = grid_y0 + r0a, grid_y0 + r0b, grid_y0 + r1a, grid_y0 + r1b
    divider_x = round(width * COMPACT_PICKER_LEFT_FRACTION)
    lx1, rx0 = divider_x - m, divider_x + m
    return CompactPickerLayout(
        title=(0, 0, width, title_h), title_divider_y=title_h,
        cancel=(0, y0, lx1, y1), more=(0, y2, lx1, y3),
        row0=(rx0, y0, width, y1), row1=(rx0, y2, width, y3),
        divider_x=divider_x, divider_y=(y1 + y2) // 2,
    )
