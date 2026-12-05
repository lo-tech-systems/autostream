"""dial_display_draw.py -- the drawing primitives under the screen renderers.

The supersampled glyph-tile cache and the painters that fill it, and the
canvas primitives (dimming and wash rectangles, the new-frame background,
the rotate/BGR finish). The text primitives (fonts, measuring, fitting, the
halo and labels) live one layer down in dial_display_text; this module
re-exports them, so callers keep importing from here.

Drawing never raises: a glyph that fails to render simply does not appear.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import functools
import math

from PIL import Image, ImageDraw, ImageEnhance

from dial_appliance_warnings import SEVERITY_CRITICAL, SEVERITY_WARNING
from dial_display_palette import (
    GLYPH_RGB,
    PRESSED_FILL_RGB,
    PRESSED_FILL_ALPHA,
    ROW_HIGHLIGHT_RGB,
    ROW_HIGHLIGHT_ALPHA,
    LIST_BG_RGB,
    DIMMED_GLYPH_RGB,
    BELL_INFO_RGB,
    OVERLAY_DIM_FACTOR,
    BELL_WARNING_RGB,
    BELL_CRITICAL_RGB,
    SWITCH_RING_RGB,
)
from dial_display_views import BG_BASE, BellBadge
from dial_layout_metrics import LayoutMetrics
from dial_display_text import (
    _load_font,
    _text_size,
    _draw_text_safe,
    _truncate_to_width,
    _wrap_words,
    _cap_lines,
    _word_overflows,
    _fit_value_lines,
    _draw_text_with_halo,
    _halo_layer,
    _place_label,
    _draw_label,
    _draw_label_right,
    _draw_label_centered,
    ANCHOR_CENTRE,
    ANCHOR_LEFT,
    ANCHOR_RIGHT,
    draw_text,
    draw_text_in,
    line_height,
    rect_cy,
)

# Everything this module defines, plus the text primitives it re-exports from
# dial_display_text so that callers keep importing them from here.
__all__ = [
    "_load_font",
    "_text_size",
    "_draw_text_safe",
    "_truncate_to_width",
    "_wrap_words",
    "_cap_lines",
    "_word_overflows",
    "_fit_value_lines",
    "_draw_text_with_halo",
    "_halo_layer",
    "_place_label",
    "_draw_label",
    "_draw_label_right",
    "_draw_label_centered",
    "ANCHOR_CENTRE",
    "ANCHOR_LEFT",
    "ANCHOR_RIGHT",
    "draw_text",
    "draw_text_in",
    "line_height",
    "rect_cy",
    "_LANCZOS",
    "_BOX",
    "_GLYPH_SUPERSAMPLE",
    "_dim_rect",
    "_draw_wash",
    "_draw_pressed_highlight",
    "_draw_row_highlight",
    "_zone_center_and_span",
    "_draw_minus_glyph",
    "_draw_plus_glyph",
    "_draw_speaker_body",
    "_draw_speaker_glyph",
    "GLYPH_CHEVRON",
    "GLYPH_TWO_DOTS",
    "GLYPH_PAGE_DOTS",
    "GLYPH_SWITCH",
    "GLYPH_PLAY",
    "GLYPH_CROSS",
    "GLYPH_MUTE",
    "GLYPH_PAUSE",
    "GLYPH_SPEAKER",
    "GLYPH_RESTART",
    "GLYPH_STOP",
    "GLYPH_BELL",
    "GLYPH_WIFI",
    "GLYPH_MINUS",
    "GLYPH_PLUS",
    "GLYPH_COG",
    "_BELL_RGB",
    "_glyph_tile",
    "_draw_glyph",
    "_centred_box",
    "_draw_chevron",
    "_draw_play_glyph",
    "_draw_two_dots",
    "_draw_page_dots",
    "SWITCH_ASPECT",
    "_SWITCH_KNOB_INSET",
    "_draw_switch",
    "_draw_cross_glyph",
    "_MUTE_GLYPH_BOX_FRACTION",
    "_MUTE_SLASH_OFFSET",
    "_MUTE_SLASH_TOP_LEFT",
    "_MUTE_SLASH_BOTTOM_RIGHT",
    "_MUTE_GAP_BELOW",
    "_MUTE_GAP_ABOVE",
    "_MUTE_STROKE",
    "_draw_mute_glyph",
    "_draw_pause_glyph",
    "_draw_speaker_tile",
    "_draw_restart_glyph",
    "_draw_stop_glyph",
    "_draw_bell_glyph",
    "_draw_wifi_glyph",
    "_draw_minus_tile",
    "_draw_plus_tile",
    "_COG_TEETH",
    "_COG_RADIUS_FRACTION",
    "_COG_ROOT",
    "_COG_BODY",
    "_COG_HOLE",
    "_draw_cog_glyph",
    "_GLYPH_PAINTERS",
    "_tone",
    "_new_frame",
    "_finish",
    "_unfinish",
    "_draw_bell",
]

_LANCZOS = Image.Resampling.LANCZOS
_BOX = Image.Resampling.BOX


# Small glyphs (the selector's check mark and back/down/up chevrons) are
# drawn at this multiple of their target box size on a transparent layer,
# then downsampled with LANCZOS — antialiasing applied per glyph, not to
# the whole frame. See _draw_glyph().
_GLYPH_SUPERSAMPLE = 4


def _dim_rect(frame: Image.Image, rect: tuple[int, int, int, int]) -> None:
    """Dim *rect* of *frame* in place to OVERLAY_DIM_FACTOR of its original
    brightness, leaving every pixel outside the rect untouched. Used for the
    top and bottom bands only — the middle half of the panel keeps full
    artwork brightness."""
    region = frame.crop(rect)
    dimmed_region = ImageEnhance.Brightness(region).enhance(OVERLAY_DIM_FACTOR)
    frame.paste(dimmed_region, rect[:2])


def _draw_wash(image: Image.Image, rect: tuple[int, int, int, int], rgb, alpha: int) -> None:
    """Alpha-composite a translucent *rgb* wash at *alpha* over *rect*.
    Built and applied at *rect*'s own size only — the same crop/composite/
    paste shape _draw_text_with_halo() and _draw_glyph() use — so nothing
    outside the rectangle is even touched by the composite. The pressed
    highlight and the list's current-row wash are both this, at different
    strengths."""
    x0, y0, x1, y1 = rect
    w, h = x1 - x0, y1 - y0
    if w <= 0 or h <= 0:
        return
    wash_layer = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    ImageDraw.Draw(wash_layer).rectangle([0, 0, w - 1, h - 1], fill=(*rgb, alpha))
    region = image.crop(rect).convert("RGBA")
    composited = Image.alpha_composite(region, wash_layer).convert("RGB")
    image.paste(composited, (x0, y0))


def _draw_pressed_highlight(image: Image.Image, rect: tuple[int, int, int, int]) -> None:
    """The pressed-zone wash: _draw_wash at the press strength."""
    _draw_wash(image, rect, PRESSED_FILL_RGB, PRESSED_FILL_ALPHA)


def _draw_row_highlight(image: Image.Image, rect: tuple[int, int, int, int]) -> None:
    """The list's current-row wash: _draw_wash at the fainter row strength."""
    _draw_wash(image, rect, ROW_HIGHLIGHT_RGB, ROW_HIGHLIGHT_ALPHA)


def _zone_center_and_span(rect: tuple[int, int, int, int]) -> tuple[int, int, int]:
    """Return (center_x, center_y, glyph_radius) for a zone rectangle — the
    glyph is sized from the smaller of the zone's own width/height so it
    never overflows the (possibly non-square) zone rectangle."""
    x0, y0, x1, y1 = rect
    cx = (x0 + x1) // 2
    cy = (y0 + y1) // 2
    radius = max(2, min(x1 - x0, y1 - y0) // 4)
    return cx, cy, radius


def _draw_minus_glyph(draw: ImageDraw.ImageDraw, rect: tuple[int, int, int, int], color=GLYPH_RGB) -> None:
    cx, cy, r = _zone_center_and_span(rect)
    width = max(1, r // 3)
    draw.line([(cx - r, cy), (cx + r, cy)], fill=color, width=width)


def _draw_plus_glyph(draw: ImageDraw.ImageDraw, rect: tuple[int, int, int, int], color=GLYPH_RGB) -> None:
    cx, cy, r = _zone_center_and_span(rect)
    stroke = max(1, r // 3)
    draw.line([(cx - r, cy), (cx + r, cy)], fill=color, width=stroke)
    draw.line([(cx, cy - r), (cx, cy + r)], fill=color, width=stroke)


def _draw_speaker_body(draw: ImageDraw.ImageDraw, left, cy, r, color=GLYPH_RGB):
    """The speaker itself: a small rectangle (the driver) and the cone
    widening from it to the full height 2*r. *left* is the driver's left
    edge and *cy* the vertical centre. Returns the cone's right edge. The
    volume readout's icon and the mute cell's glyph both draw it, so the two
    always match."""
    body_w = max(2, r // 2)
    half_h = max(1, r // 2)
    draw.rectangle([left, cy - half_h, left + body_w, cy + half_h], fill=color)
    tip = left + body_w + r // 2
    draw.polygon(
        [(left + body_w, cy - half_h), (tip, cy - r), (tip, cy + r), (left + body_w, cy + half_h)],
        fill=color,
    )
    return tip


def _draw_speaker_glyph(
    draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int], muted: bool | None, color=GLYPH_RGB,
) -> None:
    """Draw a simple speaker glyph: a body (rectangle + triangle "cone") plus
    sound-wave arcs when unmuted, or a diagonal slash through the body when
    muted. Sized from a square *box* (the glyph's own bounding box, not a
    zone rectangle — see _draw_volume_cluster, which lays the icon box out
    to the left of or in place of the volume digits).

    muted=True -> muted variant (slash). muted=False -> unmuted variant
    (arcs). muted=None ("unknown" — nothing selected/playing, so there is no
    real mute state to report) also draws the unmuted variant: defaulting to
    "not muted" is the less alarming reading of an unknown state and avoids
    implying a mute the user never set.
    """
    x0, y0, x1, y1 = box
    cx = (x0 + x1) // 2
    cy = (y0 + y1) // 2
    r = max(2, min(x1 - x0, y1 - y0) // 2 - 1)
    stroke = max(1, r // 4)

    # The body sits left of centre so the wave/slash has room to the right.
    body_left = cx - r
    cone_tip_x = _draw_speaker_body(draw, body_left, cy, r, color)

    if muted:
        # Centred over the speaker body, not the glyph box: the body sits
        # left of centre so the sound waves have room, and a slash centred
        # on the box reads as trailing off to the right of it. Same length
        # and angle as a box-centred slash, just shifted left so its own
        # midpoint sits over the body's.
        body_cx = (body_left + cone_tip_x) // 2
        draw.line(
            [(body_cx - r, cy - r), (body_cx + r, cy + r)],
            fill=color,
            width=stroke,
        )
    else:
        # Sound-wave arcs to the right of the cone.
        for i in range(1, 3):
            offset = i * max(1, r // 2)
            box_arc = [
                cone_tip_x - r // 3,
                cy - offset,
                cone_tip_x + offset,
                cy + offset,
            ]
            draw.arc(box_arc, start=-45, end=45, fill=color, width=stroke)


# Kinds for _draw_glyph()'s tile cache — an opaque paint callback cannot be
# hashed as a cache key, so each small glyph identifies itself by one of
# these string constants plus a tuple of hashable parameters. See
# _GLYPH_PAINTERS (below the painter functions) and _glyph_tile().
GLYPH_CHEVRON = "chevron"              # params: (direction, lit)
GLYPH_TWO_DOTS = "two_dots"            # params: (filled,) or (filled, color)
GLYPH_PAGE_DOTS = "page_dots"          # params: (count, filled) or (count, filled, color)
GLYPH_SWITCH = "switch"                # params: (on,) — an on/off switch, drawn into its own (wide) box
GLYPH_PLAY = "play"                    # params: () — the selector's "playing" row marker
GLYPH_CROSS = "cross"                  # params: () — a back/close control
GLYPH_MUTE = "mute"                    # params: () or (color,) — the main screen's footer mute cell
GLYPH_PAUSE = "pause"                  # params: () — the mute cell while everything playing is paused
GLYPH_SPEAKER = "speaker"              # no params — the top band's volume readout icon
GLYPH_RESTART = "restart"              # params: (color,) — the compact tier's Restart control
GLYPH_STOP = "stop"                    # params: (color,) — the compact tier's Stop control
GLYPH_BELL = "bell"                    # params: (severity, count or None) — the warning bell
GLYPH_WIFI = "wifi"                    # params: (lit, color) or (lit, color, tight) — the idle screen's Wi-Fi status glyph
GLYPH_MINUS = "minus"                  # params: () — a round button's minus
GLYPH_PLUS = "plus"                    # params: () — a round button's plus
GLYPH_COG = "cog"                      # params: () — the idle screen's settings button

# The bell's fill by the worst severity it holds (an informational entry
# uses BELL_INFO_RGB).
_BELL_RGB = {
    SEVERITY_WARNING: BELL_WARNING_RGB,
    SEVERITY_CRITICAL: BELL_CRITICAL_RGB,
}


@functools.lru_cache(maxsize=48)
def _glyph_tile(kind: str, params: tuple, w: int, h: int, supersample: int):
    """The downsampled RGBA tile for one small glyph at one size: a
    transparent canvas at *supersample* times (w, h) is painted by the
    kind's entry in _GLYPH_PAINTERS, then downsampled with LANCZOS. A pure
    function of its arguments, memoised the same way _load_font() memoises a
    loaded font — see that function's statelessness note. Raises on a
    Pillow failure so nothing is cached for a failed paint; the caller
    (_draw_glyph) is responsible for swallowing that.
    """
    big_w, big_h = w * supersample, h * supersample
    big = Image.new("RGBA", (big_w, big_h), (0, 0, 0, 0))
    _GLYPH_PAINTERS[kind](ImageDraw.Draw(big), big_w, big_h, *params)
    return big.resize((w, h), _LANCZOS)


def _draw_glyph(
    frame: Image.Image, rect: tuple[int, int, int, int], kind: str, *params,
    supersample: int = _GLYPH_SUPERSAMPLE, alpha: float = 1.0,
) -> None:
    """Draw a small glyph antialiased into *rect*: *kind* plus *params*
    identifies a memoised, downsampled tile (see _glyph_tile()), rendered at
    _GLYPH_SUPERSAMPLE times *rect*'s size and downsampled with LANCZOS, then
    alpha-composited over the cropped frame region and pasted back. Used for
    the list's play marker and chevrons and the header's pager dots, whose
    diagonal strokes and curves would otherwise alias visibly at
    these small sizes — the same per-element (never whole-frame)
    antialiasing the halo helper above applies to text. Any Pillow failure,
    including one raised while painting a tile that therefore never gets
    cached, is swallowed here: a glyph that fails to render simply does not
    appear, never an exception. *alpha* (0..1) scales the glyph's opacity
    on top of its own antialiasing; the cached tile itself is never changed.
    *rect* may run past the frame's edges; the glyph is clipped to them.
    """
    x0, y0, x1, y1 = rect
    w, h = x1 - x0, y1 - y0
    if w <= 0 or h <= 0 or alpha <= 0.0:
        return
    try:
        tile = _glyph_tile(kind, tuple(params), w, h, supersample)
        if alpha < 1.0:
            tile = tile.copy()
            tile.putalpha(tile.getchannel("A").point(lambda v: round(v * alpha)))
        cx0, cy0 = max(0, x0), max(0, y0)
        cx1, cy1 = min(frame.width, x1), min(frame.height, y1)
        if cx0 >= cx1 or cy0 >= cy1:
            return
        if (cx0, cy0, cx1, cy1) != (x0, y0, x1, y1):
            tile = tile.crop((cx0 - x0, cy0 - y0, cx1 - x0, cy1 - y0))
            x0, y0, rect = cx0, cy0, (cx0, cy0, cx1, cy1)
        region = frame.crop(rect).convert("RGBA")
        composited = Image.alpha_composite(region, tile).convert("RGB")
        frame.paste(composited, (x0, y0))
    except Exception:
        pass


def _centred_box(rect: tuple[int, int, int, int], side: int) -> tuple[int, int, int, int]:
    """A *side*-by-*side* box centred within *rect* — used to draw a small
    glyph inside a much larger touch zone (the list bar's controls, the header's
    own back control) rather than stretching it across the whole zone, so
    the glyph's own size can shrink independently of the zone's own touch
    floor."""
    x0, y0, x1, y1 = rect
    cx, cy = (x0 + x1) // 2, (y0 + y1) // 2
    half = side // 2
    return (cx - half, cy - half, cx - half + side, cy - half + side)


def _draw_chevron(draw: ImageDraw.ImageDraw, w: int, h: int, direction: str, lit: bool) -> None:
    """A simple two-segment chevron (back/down/up) into a (w, h) canvas —
    see _draw_glyph. *lit*=False dims it to OVERLAY_DIM_FACTOR of the glyph
    colour, matching a disabled/no-more-pages affordance."""
    stroke = max(1, min(w, h) // 7)
    color = GLYPH_RGB if lit else tuple(round(c * OVERLAY_DIM_FACTOR) for c in GLYPH_RGB)
    cx, cy = w / 2, h / 2
    r = min(w, h) * 0.28
    if direction == "left":
        points = [(cx + r, cy - r), (cx - r, cy), (cx + r, cy + r)]
    elif direction == "right":
        points = [(cx - r, cy - r), (cx + r, cy), (cx - r, cy + r)]
    elif direction == "down":
        points = [(cx - r, cy - r), (cx, cy + r), (cx + r, cy - r)]
    else:  # "up"
        points = [(cx - r, cy + r), (cx, cy - r), (cx + r, cy + r)]
    draw.line(points, fill=color, width=stroke, joint="curve")


def _draw_play_glyph(draw: ImageDraw.ImageDraw, w: int, h: int) -> None:
    """A filled right-pointing triangle — the appliance selector's
    "playing" row marker. Same reach rule as _draw_chevron and
    _draw_cross_glyph (0.28 of the short side) so the list's glyphs read
    as one family; filled rather than stroked because a play mark is
    conventionally solid. Nudged right by a third of its reach so its
    centroid, not its bounding box, sits on the canvas centre — a
    box-centred triangle reads left-heavy. Rendered into a (w, h) canvas —
    see _draw_glyph."""
    r = min(w, h) * 0.28
    cx, cy = w / 2, h / 2
    s = r / 3
    draw.polygon(
        [(cx - r + s, cy - r), (cx - r + s, cy + r), (cx + r + s, cy)],
        fill=GLYPH_RGB,
    )


def _draw_two_dots(draw: ImageDraw.ImageDraw, w: int, h: int, filled: int, color=GLYPH_RGB) -> None:
    """Two small circles side by side, one of them (*filled*: 0 for the
    left one, 1 for the right) drawn solid and the other outlined — the
    main/repeat screen pager dots (also reused, dimmed when inert, as the
    compact tier's own repeat-quadrant glyph). Rendered into a (w, h)
    canvas — see _draw_glyph."""
    r = max(2, round(min(w, h) * 0.12))
    cy = h / 2.0
    gap = r * 3
    cx0 = w / 2.0 - gap / 2.0
    cx1 = w / 2.0 + gap / 2.0
    for i, cx in enumerate((cx0, cx1)):
        box = [cx - r, cy - r, cx + r, cy + r]
        if i == filled:
            draw.ellipse(box, fill=color)
        else:
            draw.ellipse(box, outline=color, width=max(1, r // 3))


def _draw_page_dots(draw: ImageDraw.ImageDraw, w: int, h: int, count: int, filled: int, color=GLYPH_RGB) -> None:
    """*count* small circles evenly spaced, one of them (*filled*) drawn
    solid and the rest outlined — generalises _draw_two_dots for a page
    count other than two (currently only 3, the EQ page's own third dot);
    a smaller radius (0.10 of the short side, against two-dot's 0.12) so
    three dots still fit the same band-high box. Rendered into a (w, h)
    canvas — see _draw_glyph."""
    r = max(2, round(min(w, h) * 0.10))
    cy = h / 2.0
    gap = r * 3
    start = w / 2.0 - gap * (count - 1) / 2.0
    for i in range(count):
        cx = start + gap * i
        box = [cx - r, cy - r, cx + r, cy + r]
        if i == filled:
            draw.ellipse(box, fill=color)
        else:
            draw.ellipse(box, outline=color, width=max(1, r // 3))


# An on/off switch's proportions, as the HD dial draws it: a 48 x 27 track
# with a knob 2.5 in from its ends.
SWITCH_ASPECT = 48 / 27
_SWITCH_KNOB_INSET = 2.5 / 27


def _draw_switch(draw: ImageDraw.ImageDraw, w: int, h: int, on: bool) -> None:
    """An on/off switch filling a (w, h) canvas (w = SWITCH_ASPECT * h).
    On: a white track with the knob at the right, white and ringed in
    SWITCH_RING_RGB so it stands out from the track. Off: a white outline
    track with a plain white knob at the left over a soft shadow. Drawn
    back to front onto the transparent canvas, each shape replacing what is
    under it — see _draw_glyph."""
    rad = h // 2
    line = max(2, round(h / 14))
    box = (0, 0, w - 1, h - 1)
    gap = h * _SWITCH_KNOB_INSET
    knob = h - 2 * gap
    x = (w - gap - knob) if on else gap
    if on:
        draw.rounded_rectangle(box, radius=rad, fill=GLYPH_RGB)
        draw.ellipse((x, gap, x + knob, gap + knob), fill=GLYPH_RGB, outline=SWITCH_RING_RGB, width=line)
        return
    draw.ellipse((x, gap + line, x + knob, gap + knob + line), fill=(0, 0, 0, 90))
    draw.rounded_rectangle(box, radius=rad, outline=GLYPH_RGB, width=line)
    draw.ellipse((x, gap, x + knob, gap + knob), fill=GLYPH_RGB)


def _draw_cross_glyph(draw: ImageDraw.ImageDraw, w: int, h: int) -> None:
    """Two diagonal strokes forming an X — a back/close control. Same
    stroke width and reach rules as _draw_chevron so the list's glyphs read
    as one family. Rendered into a (w, h) canvas —
    see _draw_glyph."""
    stroke = max(1, min(w, h) // 7)
    cx, cy = w / 2, h / 2
    r = min(w, h) * 0.28
    draw.line([(cx - r, cy - r), (cx + r, cy + r)], fill=GLYPH_RGB, width=stroke)
    draw.line([(cx - r, cy + r), (cx + r, cy - r)], fill=GLYPH_RGB, width=stroke)


# Fraction of the footer cell's short side the mute glyph's own bounding box
# occupies — generous, since this glyph is the cell's only content (no
# digits beside it, unlike the header's volume_cluster readout).
_MUTE_GLYPH_BOX_FRACTION = 0.56


# The mute glyph's slash, in units of the speaker's half-height r. It runs at
# 45 degrees through a point _MUTE_SLASH_OFFSET up and right of the speaker's
# centre, so it clips the driver's top corner: the speaker below it (driver
# and lower cone) stays a solid shape rather than a sliver along the cone's
# own 45-degree edge. From that point it reaches _MUTE_SLASH_TOP_LEFT up-left
# (to the top of the cone, above the driver) and further down-right. A gap
# is cut out of the speaker along both edges of the slash, _MUTE_GAP_BELOW
# strokes wide under it and _MUTE_GAP_ABOVE over it, so the line reads
# clearly where it crosses the speaker.
_MUTE_SLASH_OFFSET = 0.125
_MUTE_SLASH_TOP_LEFT = 0.75
_MUTE_SLASH_BOTTOM_RIGHT = 1.0
_MUTE_GAP_BELOW = 0.5
_MUTE_GAP_ABOVE = 0.5
# The slash's width, in units of r: a little lighter than the speaker
# readout's own strokes (r / 4), so with its gaps it does not crowd the
# speaker.
_MUTE_STROKE = 0.2


def _draw_mute_glyph(draw: ImageDraw.ImageDraw, w: int, h: int, color=GLYPH_RGB) -> None:
    """The main screen's own footer mute glyph: the speaker the volume
    readout shows (_draw_speaker_body) crossed by a slash, always — this
    cell IS the mute control, so there is no unmuted state for it to
    distinguish. Speaker and slash together are centred in the canvas.
    Rendered into a transparent (w, h) canvas — see _draw_glyph — which is
    what lets the gap round the slash be cut out of the speaker. Integer
    widths throughout: Pillow's stroke widths must be ints."""
    side = round(min(w, h) * _MUTE_GLYPH_BOX_FRACTION)
    r = max(2, side // 2 - 1)
    stroke = max(1, round(r * _MUTE_STROKE))
    a, b, o = _MUTE_SLASH_TOP_LEFT * r, _MUTE_SLASH_BOTTOM_RIGHT * r, _MUTE_SLASH_OFFSET * r
    # Laid out with the speaker's left edge and centre line at 0, then the
    # whole of speaker and slash centred in the canvas: the speaker spans
    # x 0..r, y -r..r, and the slash runs through (r/2 + o, -o).
    px, py = r / 2 + o, -o
    xs = (0, r, px - a, px + b)
    ys = (-r, r, py - a, py + b)
    left = round(w / 2 - (min(xs) + max(xs)) / 2)
    cy = round(h / 2 - (min(ys) + max(ys)) / 2)
    _draw_speaker_body(draw, left, cy, r, color)
    start = (left + px - a, cy + py - a)
    end = (left + px + b, cy + py + b)
    # The gap: a band from _MUTE_GAP_ABOVE strokes over the slash to
    # _MUTE_GAP_BELOW strokes under it, cleared to transparent, then the
    # slash drawn down its middle. Below is down-left, at right angles to it.
    band = stroke * (1 + _MUTE_GAP_ABOVE + _MUTE_GAP_BELOW)
    shift = stroke * (_MUTE_GAP_BELOW - _MUTE_GAP_ABOVE) / 2 / math.sqrt(2)
    draw.line([(start[0] - shift, start[1] + shift), (end[0] - shift, end[1] + shift)],
              fill=(0, 0, 0, 0), width=round(band))
    draw.line([start, end], fill=color, width=stroke)


def _draw_pause_glyph(draw: ImageDraw.ImageDraw, w: int, h: int) -> None:
    """The mute cell's pause sign while everything playing is paused: two
    upright bars, the same box as the mute glyph so the cell does not jump.
    Rendered into a (w, h) canvas — see _draw_glyph."""
    side = min(w, h) * _MUTE_GLYPH_BOX_FRACTION
    cx, cy = w / 2, h / 2
    bar = side * 0.28
    gap = side * 0.22
    top, bottom = cy - side * 0.42, cy + side * 0.42
    for x0 in (cx - gap / 2 - bar, cx + gap / 2):
        draw.rectangle([x0, top, x0 + bar, bottom], fill=GLYPH_RGB)


def _draw_speaker_tile(draw: ImageDraw.ImageDraw, w: int, h: int) -> None:
    """The top band's volume readout icon: _draw_speaker_glyph() filling a
    (w, h) canvas — see _draw_glyph."""
    _draw_speaker_glyph(draw, (0, 0, w, h), False)


def _draw_restart_glyph(draw: ImageDraw.ImageDraw, w: int, h: int, color=GLYPH_RGB) -> None:
    """The compact tier's Restart control: the conventional media-player
    "seek to start" icon ("|<<") — a vertical bar near the left edge of the
    glyph's own box, then two filled triangles beside it, both pointing
    left (apex on the left, base on the right), toward the bar. Rendered
    into a (w, h) canvas — see _draw_glyph."""
    short = min(w, h)
    r = short * 0.28
    cx, cy = w / 2, h / 2
    left = cx - r
    right = cx + r

    # The bar: a filled rectangle at the icon's own left edge.
    bar_w = max(2, round(short / 8))
    bar_h = 2 * r * 0.85
    bar_x0, bar_x1 = left, left + bar_w
    bar_y0, bar_y1 = cy - bar_h / 2, cy + bar_h / 2
    draw.rectangle([bar_x0, bar_y0, bar_x1, bar_y1], fill=color)

    # Two left-pointing triangles sharing the remaining width to the
    # icon's right edge, separated from the bar and from each other by the
    # same small gap.
    gap = max(1, bar_w / 2)
    area_x0 = bar_x1 + gap
    tri_w = (right - area_x0 - gap) / 2

    def _triangle(x0: float) -> None:
        draw.polygon(
            [(x0, cy), (x0 + tri_w, cy - bar_h / 2), (x0 + tri_w, cy + bar_h / 2)],
            fill=color,
        )

    _triangle(area_x0)
    _triangle(area_x0 + tri_w + gap)


def _draw_stop_glyph(draw: ImageDraw.ImageDraw, w: int, h: int, color=GLYPH_RGB) -> None:
    """The compact tier's Stop control: a filled square, reach 0.28 of the
    short side (side 0.56 of it), centred — the conventional "stop" glyph.
    Rendered into a (w, h) canvas — see _draw_glyph."""
    side = min(w, h) * 0.56
    cx, cy = w / 2, h / 2
    half = side / 2
    draw.rectangle([cx - half, cy - half, cx + half, cy + half], fill=color)


def _draw_bell_glyph(draw: ImageDraw.ImageDraw, w: int, h: int, severity: str, count: "int | None") -> None:
    """The warning bell: a filled bell (a dome over a flared rim, a knob on
    top, a clapper below) in the severity's colour with the number of
    entries in white across its body (9+ above nine), or no number when
    *count* is None. Drawn from shapes on a
    24-unit grid fitted to the canvas short side, so it reads identically
    across every font fallback. Rendered into a (w, h) canvas — see
    _draw_glyph."""
    u = min(w, h) / 24
    ox, oy = (w - 24 * u) / 2, (h - 24 * u) / 2

    def pt(x, y):
        return (ox + x * u, oy + y * u)

    colour = _BELL_RGB.get(severity, BELL_INFO_RGB)
    draw.ellipse([*pt(10.4, 1.6), *pt(13.6, 4.8)], fill=colour)
    draw.ellipse([*pt(5.2, 3.8), *pt(18.8, 17.4)], fill=colour)
    draw.polygon([pt(5.2, 10.6), pt(18.8, 10.6), pt(18.8, 15.0), pt(21.0, 17.2), pt(21.0, 18.6),
                  pt(3.0, 18.6), pt(3.0, 17.2), pt(5.2, 15.0)], fill=colour)
    draw.pieslice([*pt(9.4, 17.2), *pt(14.6, 22.8)], 0, 180, fill=colour)
    if count is None:
        return
    label = str(count) if count < 10 else "9+"
    box = (*pt(6.0, 6.4), *pt(18.0, 17.0))
    _draw_label_centered(draw, tuple(round(v) for v in box), label, _load_font(max(6, round(u * 9.5))))


def _draw_wifi_glyph(
    draw: ImageDraw.ImageDraw, w: int, h: int, lit: int, color=GLYPH_RGB, tight: bool = False,
) -> None:
    """The idle screen's Wi-Fi status glyph: a dot with three arcs fanning
    upward from it. The innermost *lit* arcs (0..3) and the dot are drawn in
    *color*; the rest in the dimmed glyph shade. lit=0 dims the dot as well,
    so "no link" reads as an entirely grey glyph, and the offline flash's
    red phase passes lit=3 with the alarm colour so every part turns red.

    Sized from the canvas short side S (the whole zone square, not a
    centred sub-box): outer arc radius 0.33 S, arc radii 0.42/0.71/1.00 of
    that, stroke 0.062 S, dot radius 0.78 of the stroke, dot centre at
    0.56 S from the top. The arcs span 222..318 degrees in Pillow's own
    clockwise-from-3-o'clock convention, i.e. a 96 degree fan centred
    straight up. Rendered into a (w, h) canvas — see _draw_glyph.

    tight=True sizes the glyph so what it paints fills the canvas height,
    from the top of the outer arc to the bottom of the dot, instead of
    sitting in a square zone with room around it: a box exactly as tall as
    a neighbouring glyph then draws a fan exactly that tall."""
    short = min(w, h)
    if tight:
        # The painted height is the outer arc's radius (Pillow strokes an
        # arc inwards from its box) plus the dot's radius, about 0.38 of
        # the square-zone short side.
        short = h / (0.33 + 0.78 * 0.062)
    cx = w / 2
    stroke = max(2, round(short * 0.062))
    outer_r = 0.33 * short
    dot_r = round(stroke * 0.78)
    # Tight: the outer arc's top edge on the canvas's top row.
    dot_cy = outer_r if tight else 0.56 * short
    dim = DIMMED_GLYPH_RGB
    for i, fraction in enumerate((0.42, 0.71, 1.00)):
        r = outer_r * fraction
        arc_color = color if i < lit else dim
        draw.arc([cx - r, dot_cy - r, cx + r, dot_cy + r], start=222, end=318, fill=arc_color, width=stroke)
    dot_color = color if lit > 0 else dim
    draw.ellipse([cx - dot_r, dot_cy - dot_r, cx + dot_r, dot_cy + dot_r], fill=dot_color)


def _draw_minus_tile(draw: ImageDraw.ImageDraw, w: int, h: int) -> None:
    """A round button's minus: a horizontal bar 0.44 of the short side
    long, with round ends. Rendered into a (w, h) canvas — see
    _draw_glyph."""
    s = min(w, h)
    half, stroke = s * 0.22, max(1, round(s * 0.075))
    cx, cy = w / 2, h / 2
    draw.line([(cx - half, cy), (cx + half, cy)], fill=GLYPH_RGB, width=stroke)
    for x in (cx - half, cx + half):
        draw.ellipse([x - stroke / 2, cy - stroke / 2, x + stroke / 2, cy + stroke / 2], fill=GLYPH_RGB)


def _draw_plus_tile(draw: ImageDraw.ImageDraw, w: int, h: int) -> None:
    """A round button's plus: the minus bar and the same bar upright."""
    _draw_minus_tile(draw, w, h)
    s = min(w, h)
    half, stroke = s * 0.22, max(1, round(s * 0.075))
    cx, cy = w / 2, h / 2
    draw.line([(cx, cy - half), (cx, cy + half)], fill=GLYPH_RGB, width=stroke)
    for y in (cy - half, cy + half):
        draw.ellipse([cx - stroke / 2, y - stroke / 2, cx + stroke / 2, y + stroke / 2], fill=GLYPH_RGB)


# The settings cog: eight teeth on a ring with a round hole, as fractions of
# its radius (0.30 of the short side).
_COG_TEETH = 8
_COG_RADIUS_FRACTION = 0.30
_COG_ROOT = 0.78
_COG_BODY = 0.66
_COG_HOLE = 0.36


def _draw_cog_glyph(draw: ImageDraw.ImageDraw, w: int, h: int) -> None:
    """The settings cog: a toothed ring (each tooth flat-topped, a quarter
    of its step wide) round a solid body with a round hole punched through
    to transparent. Rendered into a (w, h) canvas — see _draw_glyph."""
    r = min(w, h) * _COG_RADIUS_FRACTION
    cx, cy = w / 2, h / 2
    steps = _COG_TEETH * 4
    points = []
    for i in range(steps):
        a = 2 * math.pi * i / steps
        rad = r if i % 4 in (1, 2) else r * _COG_ROOT
        points.append((cx + rad * math.cos(a), cy + rad * math.sin(a)))
    draw.polygon(points, fill=GLYPH_RGB)
    body = r * _COG_BODY
    draw.ellipse([cx - body, cy - body, cx + body, cy + body], fill=GLYPH_RGB)
    hole = r * _COG_HOLE
    draw.ellipse([cx - hole, cy - hole, cx + hole, cy + hole], fill=(0, 0, 0, 0))


# Dispatch table for _glyph_tile()'s kinded paint step — built here, after
# every painter above is defined, and looked up by name at call time so its
# own position in the module relative to _glyph_tile()/_draw_glyph() (defined
# earlier, alongside the halo-text helper they mirror) does not matter.
_GLYPH_PAINTERS = {
    GLYPH_CHEVRON: _draw_chevron,
    GLYPH_TWO_DOTS: _draw_two_dots,
    GLYPH_PAGE_DOTS: _draw_page_dots,
    GLYPH_SWITCH: _draw_switch,
    GLYPH_PLAY: _draw_play_glyph,
    GLYPH_CROSS: _draw_cross_glyph,
    GLYPH_MUTE: _draw_mute_glyph,
    GLYPH_PAUSE: _draw_pause_glyph,
    GLYPH_SPEAKER: _draw_speaker_tile,
    GLYPH_RESTART: _draw_restart_glyph,
    GLYPH_STOP: _draw_stop_glyph,
    GLYPH_BELL: _draw_bell_glyph,
    GLYPH_WIFI: _draw_wifi_glyph,
    GLYPH_MINUS: _draw_minus_tile,
    GLYPH_PLUS: _draw_plus_tile,
    GLYPH_COG: _draw_cog_glyph,
}


def _tone(on) -> tuple:
    """The glyph colour for a control that is lit (*on*) or dimmed."""
    return GLYPH_RGB if on else DIMMED_GLYPH_RGB


def _new_frame(base, width: int, height: int, background: str) -> Image.Image:
    """Return a fresh (width, height) RGB image to draw a frame into — never
    the caller's own object, so the caller's base image is never mutated by
    what happens next. background == BG_BASE tries to use *base* (a copy of
    it, resized if it is not already panel-sized); anything else, or a base
    that turns out to be unusable, falls back to the flat chassis fill."""
    if background == BG_BASE and base is not None:
        try:
            img = base.convert("RGB")
            if img.size != (width, height):
                img = img.resize((width, height))
            return img
        except Exception:
            pass
    return Image.new("RGB", (width, height), LIST_BG_RGB)


def _finish(img: Image.Image, rotate: bool, bgr: bool) -> Image.Image:
    """Apply the rotate-then-BGR tail every screen shares, in that order.
    Returns *img* itself, unchanged, when neither flag is set."""
    if rotate:
        img = img.transpose(Image.ROTATE_180)
    if bgr:
        img = Image.merge("RGB", img.split()[::-1])
    return img


def _unfinish(img: Image.Image, rotate: bool, bgr: bool) -> Image.Image:
    """Undo _finish: the colour order first, then the rotation, so the
    frame reads as the viewer sees the panel. Returns *img* itself,
    unchanged, when neither flag is set."""
    if bgr:
        img = Image.merge("RGB", img.split()[::-1])
    if rotate:
        img = img.transpose(Image.ROTATE_180)
    return img


def _draw_bell(img: Image.Image, rect, bell: BellBadge, metrics: LayoutMetrics, fraction: float) -> None:
    """The bell glyph centred in *rect* at *fraction* of its short side."""
    side = round(min(rect[2] - rect[0], rect[3] - rect[1]) * fraction)
    _draw_glyph(img, _centred_box(rect, side), GLYPH_BELL, bell.severity, bell.count, supersample=metrics.supersample)
