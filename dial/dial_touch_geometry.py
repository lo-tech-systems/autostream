"""dial_touch_geometry.py -- each screen's layout: where the band tiers'
bands, rows and controls sit, and the rows of the lists and cards on every
tier.

Pure arithmetic, one layer under the touch tables (dial_touch_layout), which
build their zone entries from these layouts and re-export them, so callers
keep importing from there. The round buttons' own geometry is in
dial_button_layout; the compact tier's grids in dial_touch_layout_compact.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from dataclasses import dataclass

from dial_layout_metrics import CONTENT_COMPACT, LayoutMetrics, metrics_for
from dial_button_layout import eq_bass_drop, idle_buttons, list_rows
from dial_touch_zones import Rect, _split


CLUSTER_WIDTH_NUMERATOR = 2
CLUSTER_WIDTH_DENOMINATOR = 5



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
