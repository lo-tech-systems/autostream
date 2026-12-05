"""dial_display_text.py -- the text primitives under the screen renderers.

Fonts (DejaVu Sans with a fallback chain, memoised), safe text measuring and
drawing, truncating, wrapping and fitting, the per-element soft halo and
labels. dial_display_draw builds on these and re-exports them.

Drawing never raises. Every text draw or measure goes through
_draw_text_safe()/_text_size(), so the worst case is a frame with glyphs
but no text; see _load_font() for the font fallback chain. Text over
arbitrary artwork gets a per-element soft dark halo (_draw_text_with_halo()).

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import functools
import logging

from PIL import (
    Image,
    ImageDraw,
    ImageFilter,
    ImageFont,
)

from dial_display_palette import GLYPH_RGB, HALO_RGBA
from dial_layout_metrics import LayoutMetrics

_logger = logging.getLogger(__name__)

# DejaVu Sans, installed by the dial installer via fonts-dejavu-core (see
# installer/dial/helpers.sh install_image_packages()).
DEJAVU_SANS_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"


@functools.lru_cache(maxsize=32)
def _load_font(size: int):
    """Load DejaVu Sans at *size*, falling back in order: the system TTF,
    Pillow's built-in default font (sized when Pillow supports it, else
    unsized), then None meaning "text disabled". Never raises. Memoised per
    size: a font object is immutable and loading it is file I/O, so loading
    once per process is the right cost.

    Statelessness note: the compositor class itself holds no attributes and
    its output is a pure function of its inputs (see TestStatelessness).
    This cache is a memoised loader of an immutable resource, keyed only by
    size — two processes, two compositor instances, or a cleared cache all
    produce identical frames, so it does not violate that in spirit. Tests
    that need a clean slate call _reset_font_cache().
    """
    try:
        return ImageFont.truetype(DEJAVU_SANS_PATH, size)
    except Exception:
        _logger.warning(
            "dial overlay: DejaVu Sans TTF unavailable at %r, falling back "
            "to Pillow's default font", DEJAVU_SANS_PATH,
        )

    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        # Older Pillow: load_default() takes no size argument at all.
        try:
            return ImageFont.load_default()
        except Exception:
            pass
    except Exception:
        pass

    _logger.warning("dial overlay: Pillow's default font is unavailable; overlay text disabled")
    return None


def _text_size(
    draw: ImageDraw.ImageDraw, text: str, font
) -> tuple[int, int, tuple[int, int, int, int]] | None:
    """Measure *text* rendered in *font*: returns (width, height, bbox)
    where bbox is the raw draw.textbbox((0, 0), ...) result, or None if
    measurement raised. Guarded the same way as _draw_text_safe — a None
    here must make the caller skip that text element only, never propagate
    an exception out of compose()."""
    try:
        bbox = draw.textbbox((0, 0), text, font=font)
    except Exception:
        return None
    left, top, right, bottom = bbox
    return right - left, bottom - top, bbox


def _draw_text_safe(
    draw: ImageDraw.ImageDraw, xy: tuple[int, int], text: str, font, fill=GLYPH_RGB,
) -> bool:
    """Draw *text* at *xy* in *fill* (the glyph colour by default), guarded
    so a Pillow/font failure degrades to "no text drawn" rather than an
    exception escaping compose(). Returns True on success, False if the
    draw call raised. *fill* is overridable so a disabled repeat-screen
    label can be drawn dimmed without a separate code path."""
    try:
        draw.text(xy, text, font=font, fill=fill)
        return True
    except Exception:
        return False


ANCHOR_LEFT = "left"
ANCHOR_RIGHT = "right"
ANCHOR_CENTRE = "centre"


def rect_cy(rect: tuple[int, int, int, int]) -> int:
    """The row of pixels through the middle of *rect*."""
    return (rect[1] + rect[3]) // 2


def line_height(font, fallback_px: int) -> int:
    """The nominal height of a line in *font*: its size, or *fallback_px*
    for a font object that carries none (the bitmap fallback)."""
    return getattr(font, "size", fallback_px)


def _centred_start(pos: float, extent: int) -> int:
    """Where a span of *extent* pixels starts when centred on *pos*. An int
    *pos* names a pixel, so an odd extent leans toward the start; a float is
    a point between pixels and the start is rounded."""
    return pos - extent // 2 if isinstance(pos, int) else round(pos - extent / 2)


def draw_text(
    draw: ImageDraw.ImageDraw, text: str, font, x: float, cy: float, colour=GLYPH_RGB, anchor: str = ANCHOR_LEFT,
) -> "tuple[int, int] | None":
    """Draw *text* vertically centred on *cy*, anchored at *x* by its left
    edge, its right edge or its middle (ANCHOR_*), measuring the ink so the
    glyphs' own bearing does not shift it. Returns the (left, right) span
    drawn, or None when nothing was: a blank string, a missing font, or a
    Pillow failure."""
    measured = _text_size(draw, text, font) if text and font is not None else None
    if measured is None:
        return None
    w, h, (left, top, _, _) = measured
    x0 = round(x) if anchor == ANCHOR_LEFT else round(x - w) if anchor == ANCHOR_RIGHT else _centred_start(x, w)
    if not _draw_text_safe(draw, (x0 - left, _centred_start(cy, h) - top), text, font, fill=colour):
        return None
    return x0, x0 + w


def draw_text_in(
    draw: ImageDraw.ImageDraw, rect: tuple[int, int, int, int], text: str, font, colour=GLYPH_RGB,
    anchor: str = ANCHOR_CENTRE,
) -> "tuple[int, int] | None":
    """draw_text() on the row through *rect*'s middle, anchored at the
    rect's left edge, right edge or middle."""
    x = rect[0] if anchor == ANCHOR_LEFT else rect[2] if anchor == ANCHOR_RIGHT else (rect[0] + rect[2]) // 2
    return draw_text(draw, text, font, x, rect_cy(rect), colour, anchor)


def _truncate_to_width(draw: ImageDraw.ImageDraw, text: str, font, max_w: int) -> str:
    """Shorten *text* so it (plus an ASCII ellipsis when shortened) fits
    within *max_w* pixels in *font*. Returns the unmodified text when it
    already fits, the longest fitting prefix plus "..." when it needs
    shortening, or "" when nothing fits (not even one character plus the
    ellipsis). Uses the three-dot ASCII string, not U+2026, so the bitmap
    fallback font can render it too. A linear scan is fine here: artist
    strings are short and this runs at most once per repaint."""
    measured = _text_size(draw, text, font)
    if measured is not None and measured[0] <= max_w:
        return text

    for end in range(len(text) - 1, 0, -1):
        candidate = text[:end].rstrip() + "..."
        measured = _text_size(draw, candidate, font)
        if measured is not None and measured[0] <= max_w:
            return candidate
    return ""


def _wrap_words(draw: ImageDraw.ImageDraw, text: str, font, max_w: int) -> "tuple[str, ...]":
    """Greedy word-wrap of *text* into lines no wider than *max_w* pixels in
    *font* (measured by _text_size); a single token wider than *max_w* is
    broken by character. Always returns at least one line (the text itself
    when it has no words)."""
    def fits(s: str) -> bool:
        measured = _text_size(draw, s, font)
        return measured is not None and measured[0] <= max_w

    lines: list[str] = []
    current = ""
    for word in text.split():
        candidate = f"{current} {word}".strip()
        if fits(candidate):
            current = candidate
            continue
        if current:
            lines.append(current)
            current = ""
        if fits(word):
            current = word
            continue
        # word alone is wider than the area: break it by character.
        chunk = ""
        for ch in word:
            piece = chunk + ch
            if fits(piece) or not chunk:
                chunk = piece
            else:
                lines.append(chunk)
                chunk = ch
        current = chunk
    if current:
        lines.append(current)
    return tuple(lines) if lines else (text,)


def _word_overflows(draw: ImageDraw.ImageDraw, text: str, font, max_w: int) -> bool:
    """Whether any one word of *text* is wider than *max_w* in *font*, so
    wrapping would break it by character (a hotspot name is one word and
    must stay whole)."""
    for word in text.split():
        measured = _text_size(draw, word, font)
        if measured is not None and measured[0] > max_w:
            return True
    return False


def _cap_lines(
    draw: ImageDraw.ImageDraw, lines: "tuple[str, ...]", count: int, font, max_w: int,
) -> "tuple[str, ...]":
    """The first *count* of *lines*, the last one ellipsized with
    _truncate_to_width. The dropped remainder (if any) is folded back into
    the last kept line before truncating it, so _truncate_to_width always
    has more than fits and the ellipsis actually appears; a lone kept line
    that already fit on its own would otherwise come back unchanged."""
    kept = list(lines[:count])
    if kept:
        remainder = " ".join(lines[count:])
        tail = f"{kept[-1]} {remainder}".strip() if remainder else kept[-1]
        kept[-1] = _truncate_to_width(draw, tail, font, max_w)
    return tuple(kept)


def _fit_value_lines(
    draw: ImageDraw.ImageDraw, text: str, sizes: "tuple[int, ...]", rect: "tuple[int, int, int, int]",
) -> "tuple[tuple[str, ...], object]":
    """Fit *text* into *rect* (the compact info page's own value area — see
    InfoValueLayout.value) for the drill-in view: try each of *sizes* in
    turn, largest first — greedy word-wrap measured by _text_size, a single
    token wider than the area broken by character — and accept the first
    size whose wrapped block (line count * 1.2 * font size) fits the rect's
    height. When every size still overflows, the last size's lines are kept
    up to however many fit and the final one is ellipsized with
    _truncate_to_width, so something legible is always shown rather than
    spilling past the rect. Returns ((), None) when no size in *sizes* has a
    loadable font — the caller then draws nothing, the same
    degrade-gracefully discipline every text helper in this module follows.
    Pure: no state, no I/O beyond the *draw* measuring calls _text_size
    already makes safely."""
    max_w = rect[2] - rect[0]
    max_h = rect[3] - rect[1]

    last_lines: "tuple[str, ...]" = ()
    last_font = None
    last_size = None
    for size in sizes:
        font = _load_font(size)
        if font is None:
            continue
        lines = _wrap_words(draw, text, font, max_w)
        last_lines, last_font, last_size = lines, font, size
        line_h = size * 1.2
        if line_h > 0 and len(lines) * line_h <= max_h:
            return lines, font
    if last_font is None:
        return (), None
    line_h = last_size * 1.2
    max_lines = max(1, int(max_h // line_h)) if line_h > 0 else 1
    return _cap_lines(draw, last_lines, max_lines, last_font, max_w), last_font


def _draw_text_with_halo(
    frame: Image.Image,
    rect: tuple[int, int, int, int],
    text: str,
    font,
    metrics: LayoutMetrics,
    *,
    align: str = "left",
) -> None:
    """Draw *text* inside *rect* (left-aligned, or centred when
    align="center"), legible over arbitrary album art: a soft,
    Gaussian-blurred dark glow is composited behind the text before the
    text itself is drawn in the glyph colour. Used for the appliance name,
    album, title and artist lines (left-aligned) and the repeat screen's
    replaying-layout position line (centred, over its own artwork/logo base
    image) — see the module docstring's halo paragraph.

    A blank *text*, a missing *font*, truncation-to-nothing, or any Pillow
    failure while building the halo all degrade gracefully: the halo step
    is skipped/caught and the plain text still gets drawn (matching every
    other text helper's discipline of never letting a text failure escape
    compose()). The halo itself is confined strictly to *rect* — it is
    composited on a *rect*-sized layer and pasted back into *rect* only, so
    it can never bleed into a neighbouring zone.
    """
    if not text or font is None:
        return

    draw = ImageDraw.Draw(frame)
    pad = metrics.pad
    max_w = rect[2] - rect[0] - pad
    if max_w <= 0:
        return
    truncated = _truncate_to_width(draw, text, font, max_w)
    if not truncated:
        return

    measured = _text_size(draw, truncated, font)
    if measured is None:
        return
    text_w, text_h, bbox = measured
    left, top, _, _ = bbox
    cy = (rect[1] + rect[3]) // 2
    if align == "center":
        x = rect[0] + max(0, (rect[2] - rect[0] - text_w) // 2)
    else:
        x = rect[0] + pad
    y = cy - text_h // 2
    xy = (x - left, y - top)

    rect_w, rect_h = rect[2] - rect[0], rect[3] - rect[1]
    if rect_w > 0 and rect_h > 0:
        try:
            stroke = metrics.halo_stroke
            radius = metrics.halo_blur
            local_xy = (xy[0] - rect[0], xy[1] - rect[1])
            halo_layer = _halo_layer(truncated, font, local_xy, rect_w, rect_h, stroke, radius)
            region = frame.crop(rect).convert("RGBA")
            composited = Image.alpha_composite(region, halo_layer).convert("RGB")
            frame.paste(composited, (rect[0], rect[1]))
        except Exception:
            pass  # the halo is cosmetic only — fall through to plain text.

    _draw_text_safe(ImageDraw.Draw(frame), xy, truncated, font)


@functools.lru_cache(maxsize=16)
def _halo_layer(text: str, font, local_xy: tuple[int, int], w: int, h: int, stroke: int, radius: int):
    """The blurred, dark-glow layer drawn behind a piece of halo text: a
    pure function of the already-truncated text, the font object, the local
    position the text is drawn at within a (w, h) layer, the stroke width
    and the blur radius — memoised the same way _load_font() memoises a
    loaded font. Keying on the font object itself (rather than, say, its
    point size) means a font reload or a fallback to a different face is
    always a fresh key, never a stale hit.
    """
    layer = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    ImageDraw.Draw(layer).text(
        local_xy, text, font=font, fill=HALO_RGBA, stroke_width=stroke, stroke_fill=HALO_RGBA,
    )
    return layer.filter(ImageFilter.GaussianBlur(radius))


def _place_label(draw: ImageDraw.ImageDraw, rect: tuple[int, int, int, int], text: str, font, color, x_for):
    """Draw *text* vertically centred in *rect*, its left edge at
    x_for(rect, text_w), no halo and no truncation. Returns that left edge,
    or None when nothing could be measured (a blank string, a missing font
    or a Pillow failure): the same degrade-gracefully discipline as
    _draw_text_with_halo()."""
    measured = _text_size(draw, text, font) if text and font is not None else None
    if measured is None:
        return None
    span = draw_text(draw, text, font, x_for(rect, measured[0]), rect_cy(rect), color)
    return None if span is None else span[0]


def _draw_label(
    draw: ImageDraw.ImageDraw, rect: tuple[int, int, int, int], text: str, font, pad: int,
    color=GLYPH_RGB,
) -> None:
    """Draw *text* left-aligned inside *rect*, no halo — used on the flat
    dark repeat-screen background, where (unlike compose()'s overlay over
    arbitrary artwork) there is nothing behind the text to make illegible.
    Degrades to "no text drawn" on a blank string, a missing font,
    truncation-to-nothing, or any Pillow failure — the same discipline as
    _draw_text_with_halo()."""
    if not text or font is None:
        return
    max_w = rect[2] - rect[0] - pad
    if max_w <= 0:
        return
    truncated = _truncate_to_width(draw, text, font, max_w)
    _place_label(draw, rect, truncated, font, color, lambda r, w: r[0] + pad)


def _draw_label_right(
    draw: ImageDraw.ImageDraw, rect: tuple[int, int, int, int], text: str, font, pad: int,
    color=GLYPH_RGB,
) -> None:
    """Draw *text* right-aligned inside *rect*, no halo and no truncation —
    the right-aligned secondary-text path the EQ page's caption row (label
    left, dB right) uses. Same degrade-gracefully discipline as
    _draw_label()."""
    _place_label(draw, rect, text, font, color, lambda r, w: r[2] - pad - w)


def _draw_label_centered(
    draw: ImageDraw.ImageDraw, rect: tuple[int, int, int, int], text: str, font, color=GLYPH_RGB,
) -> None:
    """Draw *text* centred within *rect*, no halo — same degrade-gracefully
    discipline as _draw_label()."""
    _place_label(draw, rect, text, font, color, lambda r, w: (r[0] + r[2]) // 2 - w // 2)
