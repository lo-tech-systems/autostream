"""dial_touch_geometry.py -- each screen's layout: where the top and bottom
bands, the artwork strip, the text lines and the rows of the lists and
cards sit.

Pure arithmetic, one layer under the touch tables (dial_touch_layout), which
build their zone entries from these layouts and re-export them, so callers
keep importing from there. The round buttons' own geometry is in
dial_button_layout; the compact tier's grids in dial_touch_layout_compact.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from dataclasses import dataclass

from dial_layout_metrics import CONTENT_COMPACT, LayoutMetrics
from dial_button_layout import eq_bass_drop, idle_buttons, list_rows
from dial_touch_zones import Rect, _split


CLUSTER_WIDTH_NUMERATOR = 2
CLUSTER_WIDTH_DENOMINATOR = 5



@dataclass(frozen=True)
class OverlayLayout:
    """Full overlay geometry for one panel size — the single source of truth
    for both where the compositor dims/draws and where the touch zones sit.
    `dots`, `name` and `volume_cluster` are exactly the DOTS/NAME/OUTPUTS
    zone rectangles the MAIN geometry holds; `artist`, `title`, `album` and
    the two band rectangles have no corresponding TouchZone because they
    never actuate. `album` is only populated on the content tier with room
    for it; elsewhere it is None and the renderer draws nothing there."""

    top_band: Rect        # full-width dim region, rows [0, band_h)
    bottom_band: Rect     # full-width dim region, rows [height-band_h, height)
    dots: Rect            # the two repeat-screen dots, left of the name (== DOTS zone)
    name: Rect            # appliance name, left part of top band (== NAME zone)
    artist: Rect          # centre-low text line, just above the bottom band (non-actuating)
    title: Rect           # track title line, directly above the artist line (non-actuating)
    volume_cluster: Rect  # glyph + number, right part of top band (== OUTPUTS zone)
    album: Rect | None = None  # album line directly above the title (large tier only); None elsewhere, non-actuating
    artwork: Rect = (0, 0, 0, 0)          # the inter-band strip (== ARTWORK zone)


@dataclass(frozen=True)
class RepeatLayout:
    """Full repeat-screen geometry for one panel size. `dots`, `name` and
    `volume_cluster` are the identical rectangles OverlayLayout uses (same
    geometry as the main screen's top band): the dots and the name label
    stay tappable here (== the DOTS/NAME zones); the volume cluster opens
    the outputs list, same as main (== the OUTPUTS zone in
    the REPEAT geometry)."""

    dots: Rect
    name: Rect
    volume_cluster: Rect
    top_band: Rect
    bottom_band: Rect
    # The inter-band strip (== the ARTWORK zone on this geometry).
    artwork: Rect


@dataclass(frozen=True)
class IdleLayout:
    """Idle-screen geometry: the actuating rect for the whole panel
    below the top band (`replay`, == the IDLE_REPLAY zone in the IDLE
    geometry) and the small top-right square (`info`), which holds the bell
    on resting artwork on every tier (ARTWORK_BELL).

    The idle screen has one round button top left (`corner`, reaching
    `corner_reach`): the settings cog (IDLE_SETTINGS), or the bell in its
    place while there is a warning (IDLE_BELL); the Wi-Fi glyph sits bare
    top right in `wifi_glyph` and takes no touch."""

    replay: Rect
    info: Rect
    corner: Rect
    corner_reach: Rect
    wifi_glyph: Rect


@dataclass(frozen=True)
class ListLayout:
    """Full list-screen geometry for one panel size on the round tiers —
    the single source of truth for both where the compositor draws the list
    and where its touch zones sit. `rows` are the LIST_ROW rectangles for
    the CURRENT page, top to bottom, in a card under the header holding the
    list's controls (see dial_button_layout.list_header)."""

    rows: tuple[Rect, ...]   # rows_per_page rectangles, top to bottom
    row_h: int
    rows_per_page: int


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
    width: int, height: int, buttons: int, metrics: "LayoutMetrics",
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
    None)."""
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


def layout_for(width: int, height: int, metrics: "LayoutMetrics") -> OverlayLayout:
    """Compute the full overlay geometry for a *width* x *height* panel.

    m and band_h come from *metrics* (the tier's own numbers). Bands are a
    plain floor-divide of the panel height (no dead-zone gap of their own —
    the artwork above and below them is the "gap"); the name/cluster split
    carries the usual dead-zone margin. The artist line sits centre-low,
    directly above the bottom band, with no dead-zone gap of its own (it
    never actuates, so there is nothing to protect it from). See the module
    docstring for the exact arithmetic and the pinned 160x128 reference
    numbers.
    """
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
        album=album,
        artwork=artwork,
    )


def list_layout_for(width: int, height: int, metrics: "LayoutMetrics") -> ListLayout:
    """Compute the full list-screen geometry for a *width* x *height*
    panel on the round tiers (rich and large): the rows sit in a card under
    a header holding the list's controls (a round close and a stretched
    up/down button, see dial_button_layout.list_header). The compact tier's
    picker has its own grid (compact_picker_layout_for).
    """
    _card, _row_h, card_rows = list_rows(width, metrics)
    return ListLayout(rows=card_rows, row_h=metrics.row_h, rows_per_page=metrics.rows_per_page)


def repeat_layout_for(width: int, height: int, metrics: "LayoutMetrics") -> RepeatLayout:
    """Compute the repeat-screen geometry for a *width* x *height* panel:
    the main screen's top band and artwork strip, unchanged.
    """
    layout = layout_for(width, height, metrics=metrics)
    return RepeatLayout(
        dots=layout.dots,
        name=layout.name,
        volume_cluster=layout.volume_cluster,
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
    """Full EQ-page geometry for one panel size — round tiers only. `dots`,
    `name`, `volume_cluster` and `top_band` are exactly layout_for()'s own
    rectangles (the shared top band this page reuses, unchanged); `bass`
    and `treble` are the two bar rows filling the rest of the panel."""

    dots: Rect
    name: Rect
    volume_cluster: Rect
    top_band: Rect
    bass: EqBarLayout
    treble: EqBarLayout


def eq_layout_for(width: int, height: int, metrics: "LayoutMetrics") -> EqLayout:
    """Compute the EQ page's geometry: the shared top band (reused from
    layout_for(), unchanged) over two equal bar rows tiling the rest of the
    panel (_split's own dead-zone gap falls between them). Each bar's own
    controls are a band-high square at each end; the space between them
    splits into an upper caption half and a lower track half."""
    layout = layout_for(width, height, metrics=metrics)
    m, band_h, pad = metrics.margin, metrics.band_h, metrics.pad
    (a0, a1), (b0, b1) = _split(height - band_h, m, [1, 1])
    # Each bar's track runs level with the centres of its round minus and
    # plus, and the bass row sits a little lower than an even split, to
    # balance the space under the top band.
    bass_drop = eq_bass_drop(metrics)

    def bar(y0: int, y1: int) -> EqBarLayout:
        ctrl = band_h
        down: Rect = (m, y0, m + ctrl, y1)
        up: Rect = (width - m - ctrl, y0, width - m, y1)
        inner_x0, inner_x1 = down[2] + 2 * m, up[0] - 2 * m
        mid = (y0 + y1) // 2
        return EqBarLayout(
            row=(m, y0, width - m, y1), down=down, up=up,
            caption=(inner_x0, y0, inner_x1, mid), track=(inner_x0, mid, inner_x1, y1),
            track_x0=inner_x0 + pad, track_x1=inner_x1 - pad, track_y=mid,
            centre_x=(inner_x0 + inner_x1) // 2,
        )

    return EqLayout(
        dots=layout.dots, name=layout.name, volume_cluster=layout.volume_cluster,
        top_band=layout.top_band,
        bass=bar(band_h + a0 + bass_drop, band_h + a1 + bass_drop), treble=bar(band_h + b0, band_h + b1),
    )


def idle_layout_for(width: int, height: int, metrics: "LayoutMetrics") -> IdleLayout:
    """Compute the idle-screen geometry: replay is the whole panel below the top band — or, on the
    compact tier (which has no top band of its own to exclude), the whole
    panel; info is a fingertip-floor (8 mm) square in the top-right corner,
    reachable on every idle dial regardless of tier or replay availability;
    the corner button and the Wi-Fi glyph's box come from
    dial_button_layout.idle_buttons."""
    layout = layout_for(width, height, metrics=metrics)
    m = metrics.margin
    side = metrics.touch_min_px
    info: Rect = (width - m - side, m, width - m, m + side)
    replay: Rect = (0, 0, width, height) if metrics.content_tier == CONTENT_COMPACT else (
        0, layout.top_band[3], width, height)
    buttons = idle_buttons(width, height, metrics)
    return IdleLayout(replay=replay, info=info, corner=buttons.corner.rect,
                      corner_reach=buttons.corner.reach, wifi_glyph=buttons.wifi)
