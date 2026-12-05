"""dial_layout_metrics.py -- the dial's physical scaling: one scale rule and
one LayoutMetrics bundle every size-dependent number is read from.

scale_px is the single rule that turns a pixel quantity defined at the
160x128 reference panel into the same proportion on any other. metrics_for
turns a panel size, its density and the chosen layout into a LayoutMetrics:
the content tier (tiny is the compact tier; small, medium and large are the
round tier at that layout's proportions) and every number that follows from
it. Arithmetic only: no hardware, no Pillow.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from dataclasses import dataclass
from math import ceil, floor

# Top and bottom bands each take this fraction of the panel height.
BAND_DIVISOR = 4

# ---------------------------------------------------------------------------
# Physical-size metrics: one scale rule, and one LayoutMetrics bundle every
# size-dependent number in the dial is read from.
# ---------------------------------------------------------------------------

REFERENCE_SHORT_SIDE = 128  # the 160x128 reference panel's short side


def scale_px(reference_px: int, width: int, height: int, floor: int) -> int:
    """Scale a pixel quantity defined at the 160x128 reference by the
    panel's short side, floored. The one rule every size-dependent pixel
    count in the dial derives from."""
    return max(floor, round(min(width, height) * reference_px / REFERENCE_SHORT_SIDE))


# Content tiers, decided by metrics_for() from the chosen layout. The tiny
# layout is the compact tier: a 2x2 of controls with no bands, a name or a
# volume readout, for panels without the pixels or glass for anything more.
# The small, medium and large layouts are the round tier, drawn with round
# buttons, and need a short side of at least RICH_MIN_SHORT_SIDE_PX; a panel
# of LARGE_MIN_SHORT_SIDE_PX or more takes the large tier's richer content.
# CONTENT_BASE is the classic band layout, reachable only through
# metrics_for_tier(), which no layout reaches.
CONTENT_COMPACT = "compact"
CONTENT_BASE = "base"
CONTENT_RICH = "rich"
CONTENT_LARGE = "large"

# The layout key metrics_for() accepts besides the ROUND_PROPORTIONS keys.
LAYOUT_TINY = "tiny"

RICH_MIN_SHORT_SIDE_PX = 200   # short side at/above which a round layout can be drawn
LARGE_MIN_SHORT_SIDE_PX = 400  # short side at/above which the large tier applies

TOUCH_MIN_MM = 8.0                # fingertip floor, resistive and capacitive alike
TOUCH_SHORT_BELOW_BAND_MM = 6.0   # a quarter-height band shorter than this is shorter than a comfortable control
BAND_MAX_MM = 12.0                # on rich/large panels, chrome stops growing past this physical band height

# Glyph supersample factor fed to _draw_glyph() in dial_display_draw —
# carried here because it is a property of the content tier, decided
# alongside every other tier-derived quantity. SUPERSAMPLE_DEFAULT is what
# every screen has always used; on the large tier the panel's own pixel
# density means a smaller supersample factor is already antialiased enough.
SUPERSAMPLE_DEFAULT = 4
SUPERSAMPLE_LARGE = 2

# Reference pixel quantities at 160x128 (short side 128) and their floors —
# (reference_px, floor) pairs fed to scale_px() by metrics_for() below.
MARGIN_PX_AT_REFERENCE = (3, 1)
DIVIDER_PX_AT_REFERENCE = (1, 1)
BLUR_RADIUS_AT_REFERENCE = (10, 0)
FONT_BODY_PX_AT_REFERENCE = (13, 8)
FONT_READOUT_PX_AT_REFERENCE = (15, 9)
PAD_PX_AT_REFERENCE = (4, 2)
ICON_GAP_PX_AT_REFERENCE = (3, 2)
HALO_STROKE_PX_AT_REFERENCE = (2, 1)
HALO_BLUR_PX_AT_REFERENCE = (2, 1)

# On the large content tier the scaled text, icon and halo stop growing past
# these pixel sizes: a panel with many times the pixels should carry more
# content, not the same content at a much bigger glyph size. Padding,
# margins, dividers and the artwork blur keep scaling linearly — they are
# about proportion, not legibility.
FONT_BODY_MAX_PX = 36
FONT_READOUT_MAX_PX = 44
HALO_MAX_PX = 3

# Text on the rich and large tiers scales from the large tier's own
# reference (36/44 px on a 480 px short side) rather than from the 160x128
# base, so a rich panel reads with the large tier's own proportions instead
# of base's own numbers scaled up; the large-tier caps above then coincide
# with this reference at short side 480.
FONT_BODY_PX_AT_LARGE_REFERENCE = (36, 480)
FONT_READOUT_PX_AT_LARGE_REFERENCE = (44, 480)
# Header and footer bands on the rich and large tiers take a fifth of the
# height (a quarter on base), still capped physically by BAND_MAX_MM.
BAND_DIVISOR_RICH = 5
ROUND_LIST_ROW_PX_AT_REFERENCE_BAND = 44 / 48


@dataclass(frozen=True)
class RoundProportions:
    """How the round-button tiers divide a panel: the band's share of its
    height, the list's rows, and the text's scale (a fraction, applied with
    floor(x + 0.5) so halves round up)."""

    key: str            # "small" | "medium" | "large"
    band_divisor: int   # band_h = height // band_divisor, still capped by BAND_MAX_MM
    rows_per_page: int  # rows of a list in a card under its header
    text_num: int
    text_den: int

    def scaled(self, size: int) -> int:
        """*size* scaled by the text fraction."""
        return floor(size * self.text_num / self.text_den + 0.5)


ROUND_PROPORTIONS = {
    "small": RoundProportions("small", 4, 3, 5, 4),
    "medium": RoundProportions("medium", BAND_DIVISOR_RICH, 4, 1, 1),
    "large": RoundProportions("large", 6, 5, 5, 6),
}
ROUND_PROPORTIONS_DEFAULT = "medium"


@dataclass(frozen=True)
class LayoutMetrics:
    """Every size-dependent number the overlay/list/repeat/idle layouts and
    the compositor need, computed once per compose from a panel size, its
    physical density and the chosen layout."""

    width: int
    height: int
    mm_per_px: float | None      # None only from metrics_for_tier(), for the classic layout
    content_tier: str            # CONTENT_COMPACT | CONTENT_BASE | CONTENT_RICH | CONTENT_LARGE
    band_mm: float | None        # (height // 4) * mm_per_px
    touch_min_px: int | None     # ceil(TOUCH_MIN_MM / mm_per_px)
    touch_short: bool            # band_mm known and below TOUCH_SHORT_BELOW_BAND_MM (informational)
    has_album_line: bool         # the now-playing body carries an album line above the title (large tier)
    supersample: int             # glyph tile supersample factor (see _draw_glyph in the compositor)
    margin: int                  # dead-zone margin
    band_h: int                  # header/footer height
    row_h: int                   # list row height
    rows_per_page: int
    divider_w: int
    blur_radius: int             # artwork backdrop blur
    font_body: int               # name, artist/title, list rows, repeat row label
    font_readout: int            # volume digits, repeat line, Restart/Stop
    icon: int                    # speaker glyph box (same reference as font_readout)
    pad: int
    icon_gap: int
    halo_stroke: int
    halo_blur: int
    # The rich and large tiers draw their controls as round and stretched
    # buttons in a familiar mobile style (dial_display_buttons, placed by
    # dial_button_layout) in place of dimmed bands with divided cells.
    round_buttons: bool = False
    # Which RoundProportions the round tiers were computed with; "medium"
    # on every other tier, where the proportions do not apply.
    proportions: str = ROUND_PROPORTIONS_DEFAULT


def metrics_for(width: int, height: int, layout: str, mm_per_px: float) -> LayoutMetrics:
    """Compute every size-dependent quantity for a *width* x *height* panel
    of pixel pitch *mm_per_px* showing *layout*.

    "tiny" is the compact tier, computed the same on any panel. "small",
    "medium" and "large" are the round tier at that layout's proportions,
    CONTENT_LARGE when the short side is at least LARGE_MIN_SHORT_SIDE_PX
    and CONTENT_RICH below that. A round layout on a panel whose short side
    is under RICH_MIN_SHORT_SIDE_PX raises ValueError, as does an unknown
    layout; configuration validation never lets either through.
    """
    short = min(width, height)
    if layout == LAYOUT_TINY:
        tier = CONTENT_COMPACT
        proportions = None
    elif layout in ROUND_PROPORTIONS:
        if short < RICH_MIN_SHORT_SIDE_PX:
            raise ValueError(f"layout {layout!r} needs a short side of {RICH_MIN_SHORT_SIDE_PX} px or more, not {short}")
        tier = CONTENT_LARGE if short >= LARGE_MIN_SHORT_SIDE_PX else CONTENT_RICH
        proportions = layout
    else:
        raise ValueError(f"unknown layout {layout!r}")
    return metrics_for_tier(width, height, tier, mm_per_px, proportions)


def metrics_for_tier(
    width: int, height: int, tier: str, mm_per_px: float | None, proportions: str | None = None,
) -> LayoutMetrics:
    """The metrics of a named content tier on a *width* x *height* panel.
    metrics_for() is the way to ask for a layout; this is the arithmetic
    beneath it, and the only way to build the classic CONTENT_BASE tier
    (which tolerates an unknown density, *mm_per_px* None).

    *proportions* (a ROUND_PROPORTIONS key; None means medium) sets the
    round tiers' band share, list rows and text scale, and is ignored on
    the other tiers.
    """
    content_tier = tier
    short = min(width, height)
    quarter = height // BAND_DIVISOR
    band_mm = quarter * mm_per_px if mm_per_px is not None else None
    touch_short = band_mm is not None and band_mm < TOUCH_SHORT_BELOW_BAND_MM

    touch_min_px = ceil(TOUCH_MIN_MM / mm_per_px) if mm_per_px else None
    has_album_line = content_tier == CONTENT_LARGE

    shares = ROUND_PROPORTIONS[proportions or ROUND_PROPORTIONS_DEFAULT]
    if content_tier in (CONTENT_BASE, CONTENT_COMPACT):
        band_h = quarter
        row_h = band_h
        # The compact tier's picker shows two rows (its own 2x2 geometry),
        # never the base tier's own row-count formula.
        rows_per_page = 2 if content_tier == CONTENT_COMPACT else (height - band_h) // row_h
        supersample = SUPERSAMPLE_DEFAULT
    else:
        # On a wider panel the chrome bands stop growing physically past
        # BAND_MAX_MM — past that point extra height buys nothing but empty
        # chrome. The header/footer bands take a fifth of the height here
        # (a quarter on base), still capped by BAND_MAX_MM.
        band_h = min(height // shares.band_divisor, ceil(BAND_MAX_MM / mm_per_px))
        # The list is a card of rows under a header with round buttons (see
        # dial_button_layout.list_header) rather than above a bottom bar.
        rows_per_page = shares.rows_per_page
        row_h = round(band_h * ROUND_LIST_ROW_PX_AT_REFERENCE_BAND)
        supersample = SUPERSAMPLE_LARGE if content_tier == CONTENT_LARGE else SUPERSAMPLE_DEFAULT

    if content_tier in (CONTENT_BASE, CONTENT_COMPACT):
        font_body = scale_px(FONT_BODY_PX_AT_REFERENCE[0], width, height, FONT_BODY_PX_AT_REFERENCE[1])
        font_readout = scale_px(FONT_READOUT_PX_AT_REFERENCE[0], width, height, FONT_READOUT_PX_AT_REFERENCE[1])
    else:
        # The rich and large tiers scale text from the large tier's own
        # reference (36/44px on a 480px short side) instead of the 160x128
        # base scaled up, so a rich panel reads with the large tier's own
        # proportions rather than a blown-up base one — the large tier's
        # own caps below then coincide with this reference at short side
        # 480.
        font_body = shares.scaled(round(short * FONT_BODY_PX_AT_LARGE_REFERENCE[0] / FONT_BODY_PX_AT_LARGE_REFERENCE[1]))
        font_readout = shares.scaled(round(short * FONT_READOUT_PX_AT_LARGE_REFERENCE[0] / FONT_READOUT_PX_AT_LARGE_REFERENCE[1]))
    icon = font_readout
    pad = scale_px(PAD_PX_AT_REFERENCE[0], width, height, PAD_PX_AT_REFERENCE[1])
    halo_stroke = scale_px(HALO_STROKE_PX_AT_REFERENCE[0], width, height, HALO_STROKE_PX_AT_REFERENCE[1])
    halo_blur = scale_px(HALO_BLUR_PX_AT_REFERENCE[0], width, height, HALO_BLUR_PX_AT_REFERENCE[1])
    if content_tier == CONTENT_LARGE:
        # More room buys more content, not bigger glyphs past a legible size.
        font_body = min(font_body, FONT_BODY_MAX_PX)
        font_readout = min(font_readout, FONT_READOUT_MAX_PX)
        icon = min(icon, FONT_READOUT_MAX_PX)
    if content_tier not in (CONTENT_BASE, CONTENT_COMPACT):
        # The halo is a fine stroke around the text, so it follows the
        # body font rather than the panel: HALO_MAX_PX at the large tier's
        # FONT_BODY_MAX_PX, proportionally less below it. The stroke rounds
        # down and the blur to nearest, which on a 320x240 panel (18 px
        # text, stroke 1, blur 2) matches the same frame composed at
        # 640x480 and box-averaged down to the panel.
        halo_ratio = font_body / FONT_BODY_MAX_PX
        halo_stroke = max(1, floor(HALO_MAX_PX * halo_ratio))
        halo_blur = max(1, round(HALO_MAX_PX * halo_ratio))


    return LayoutMetrics(
        width=width, height=height, mm_per_px=mm_per_px, content_tier=content_tier,
        band_mm=band_mm, touch_min_px=touch_min_px, touch_short=touch_short,
        has_album_line=has_album_line, supersample=supersample,
        margin=scale_px(MARGIN_PX_AT_REFERENCE[0], width, height, MARGIN_PX_AT_REFERENCE[1]),
        band_h=band_h, row_h=row_h, rows_per_page=rows_per_page,
        divider_w=scale_px(DIVIDER_PX_AT_REFERENCE[0], width, height, DIVIDER_PX_AT_REFERENCE[1]),
        blur_radius=scale_px(BLUR_RADIUS_AT_REFERENCE[0], width, height, BLUR_RADIUS_AT_REFERENCE[1]),
        font_body=font_body, font_readout=font_readout, icon=icon,
        pad=pad,
        icon_gap=scale_px(ICON_GAP_PX_AT_REFERENCE[0], width, height, ICON_GAP_PX_AT_REFERENCE[1]),
        halo_stroke=halo_stroke, halo_blur=halo_blur,
        round_buttons=content_tier in (CONTENT_RICH, CONTENT_LARGE),
        proportions=shares.key if content_tier in (CONTENT_RICH, CONTENT_LARGE) else ROUND_PROPORTIONS_DEFAULT,
    )
