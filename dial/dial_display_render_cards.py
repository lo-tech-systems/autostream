"""dial_display_render_cards.py -- the card renderers: the warning and status
card (its source band, title, message, detail, progress bar and button
cells) and the centred one-line screens (starting, restarting).

Body renderers like the rest in dial_display_render, which lists them in
its dispatch table.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations


from PIL import Image, ImageDraw

from dial_display_draw import (
    GLYPH_BELL,
    _BELL_RGB,
    _cap_lines,
    _draw_glyph,
    _draw_label_centered,
    _load_font,
    _text_size,
    _truncate_to_width,
    _word_overflows,
    _wrap_words,
)
from dial_display_palette import (
    GLYPH_RGB,
    LOGO_BACKGROUND_RGB,
    DIVIDER_RGB,
    DIMMED_GLYPH_RGB,
    BELL_INFO_RGB,
)
from dial_display_views import Body
from dial_values import clamp_percent
from dial_layout_metrics import LayoutMetrics
from dial_touch_layout import warning_layout_for


# A warning card's small text size, as a fraction of the body size (never
# below the floor): the message when the row is short of room.
WARNING_SMALL_FONT_FRACTION = 0.8
WARNING_SMALL_FONT_FLOOR_PX = 9

# The rule under a warning's source band is this many times the divider width.
WARNING_RULE_WIDTH_FACTOR = 2

# The source band's bell is this share of the band height, but never shorter
# than this multiple of the band text's font size (on compact the band is
# only as tall as its text, and the bell should stand as tall as the text).
WARNING_BAND_BELL_FRACTION = 0.72
WARNING_BAND_BELL_FONT_FACTOR = 1.15


def _warning_band_text_span(rect: "tuple[int, int, int, int]", band_h: int) -> "tuple[int, int]":
    """The band's text span (left, right): the row between a square slot of
    band_h at each end. The bell sits in the right-hand slot and the left is
    left empty, so the source stays centred on the panel."""
    return rect[0] + band_h, rect[2] - band_h


def _plan_warning_band(
    draw: ImageDraw.ImageDraw, rect: "tuple[int, int, int, int]", body: Body, metrics: LayoutMetrics,
    fixed_band_h: "int | None" = None,
) -> "tuple[str, object, int, int] | None":
    """Lay out the source band across the top of *rect* (the card's message
    row) as (text, font, band height, rule height); None when the warning
    has no source, no font loads or the band and rule would not leave the
    row any room. The source is one line at body size, or at the largest
    smaller size (down to the floor) that holds it whole, and is
    ellipsized at the floor when even that is too wide; it is fitted to
    the span between the band's two end slots (see
    _warning_band_text_span), less the usual pad. *fixed_band_h* is
    the layout's source_band_h: off compact the band is the playing
    screen's top bar height, with the text centred in it; None (compact)
    sizes the band from the text. Pure: measuring calls only."""
    if not body.source:
        return None
    floor_px = min(metrics.font_body, WARNING_SMALL_FONT_FLOOR_PX)
    font = None
    max_w = 0
    band_h = fixed_band_h
    for px in range(metrics.font_body, floor_px - 1, -1):
        font = _load_font(px)
        if font is None:
            return None
        if fixed_band_h is None:
            band_h = round(px * 1.2)
        left, right = _warning_band_text_span(rect, band_h)
        max_w = right - left - 2 * metrics.pad
        measured = _text_size(draw, body.source, font)
        if measured is not None and measured[0] <= max_w:
            break
    text = _truncate_to_width(draw, body.source, font, max_w)
    rule_h = WARNING_RULE_WIDTH_FACTOR * metrics.divider_w
    if not text or band_h + rule_h >= rect[3] - rect[1]:
        return None
    return text, font, band_h, rule_h


def _plan_warning_text(
    draw: ImageDraw.ImageDraw, rect: "tuple[int, int, int, int]", body: Body, metrics: LayoutMetrics,
) -> "list[tuple[str, object, int, tuple]]":
    """Lay out a sourced warning's title and message in *rect* (what the
    card's message row has left under the source band) as (text, font,
    size, colour) lines, top to bottom. Text arrives from outside, so it is
    fitted rather than assumed short: the title is wrapped at readout size,
    then body size; the message at body size, then at the small size. The
    first combination that shows everything wins. When none does, the title
    (body size, or the small size in a very short row) keeps as many lines
    as the row allows, the last ellipsized, and the message (small size)
    gets the height that is left, ellipsized, or is dropped when there is
    none. Returns [] when no font loads or the row holds no line at all.
    A detail (body.detail) is tried first: at the small size, under the
    message with a gap of half a small line (an empty entry, so the drawer
    and the fit arithmetic count it like any line), and only if title,
    message and detail all fit whole on one rung of the ladder; it is never
    shortened. When it does not fit it is left out and the plan is what it
    would be without one. Pure: measuring calls only."""
    pad = metrics.pad
    max_w = rect[2] - rect[0] - 2 * pad
    max_h = rect[3] - rect[1]
    small_px = max(WARNING_SMALL_FONT_FLOOR_PX, round(metrics.font_body * WARNING_SMALL_FONT_FRACTION))
    body_px = metrics.font_body
    readout_px = metrics.font_readout
    fonts = {px: _load_font(px) for px in (small_px, body_px, readout_px)}
    if any(font is None for font in fonts.values()) or max_w <= 0:
        return []

    def fitted(title_px: int, message_px: int, extra: int = 0):
        title = _wrap_words(draw, body.title, fonts[title_px], max_w)
        message = _wrap_words(draw, body.line, fonts[message_px], max_w) if body.line else ()
        if _word_overflows(draw, body.line, fonts[message_px], max_w):
            return None
        if (len(title) * title_px + len(message) * message_px + extra) * 1.2 <= max_h:
            return title, message
        return None

    ladder = ((readout_px, body_px), (readout_px, small_px), (body_px, body_px), (body_px, small_px))
    if body.detail:
        detail = _wrap_words(draw, body.detail, fonts[small_px], max_w)
        gap = small_px // 2
        for title_px, message_px in ladder:
            shown = fitted(title_px, message_px, extra=len(detail) * small_px + gap)
            if shown is not None:
                title, message = shown
                out = [(line, fonts[title_px], title_px, GLYPH_RGB) for line in title]
                out.extend((line, fonts[message_px], message_px, GLYPH_RGB) for line in message)
                out.append(("", fonts[small_px], gap, GLYPH_RGB))
                out.extend((line, fonts[small_px], small_px, GLYPH_RGB) for line in detail)
                return out

    chosen = None
    for title_px, message_px in ladder:
        chosen = fitted(title_px, message_px)
        if chosen is not None:
            break
    if chosen is not None:
        title, message = chosen
    else:
        title_px, message_px = body_px, small_px
        if max_h < title_px * 1.2:
            title_px = small_px
        if max_h < title_px * 1.2:
            return []
        title = _wrap_words(draw, body.title, fonts[title_px], max_w)
        message = _wrap_words(draw, body.line, fonts[message_px], max_w) if body.line else ()
        title_n = min(len(title), int(max_h // (title_px * 1.2)))
        title = _cap_lines(draw, title, title_n, fonts[title_px], max_w)
        message_n = int((max_h - title_n * title_px * 1.2) // (message_px * 1.2))
        message = _cap_lines(draw, message, message_n, fonts[message_px], max_w) if message_n > 0 else ()
    out = [(line, fonts[title_px], title_px, GLYPH_RGB) for line in title]
    out.extend((line, fonts[message_px], message_px, GLYPH_RGB) for line in message)
    return out


def _draw_fitted_warning_text(
    draw: ImageDraw.ImageDraw, rect: "tuple[int, int, int, int]", body: Body, metrics: LayoutMetrics,
) -> None:
    """Draw _plan_warning_text()'s lines, one centred row each, the block
    centred vertically in *rect* and never above its top."""
    lines = _plan_warning_text(draw, rect, body, metrics)
    x0, y0, x1, y1 = rect
    top = max(y0, y0 + (y1 - y0 - sum(size * 1.2 for _, _, size, _ in lines)) / 2)
    for text, font, size, color in lines:
        row = (x0, int(round(top)), x1, int(round(top + size * 1.2)))
        if text:
            _draw_label_centered(draw, row, text, font, color)
        top += size * 1.2


def _draw_warning_band(
    img: Image.Image, rect: "tuple[int, int, int, int]", band: "tuple[str, object, int, int]",
    severity: str, metrics: LayoutMetrics,
) -> "tuple[int, int, int, int]":
    """Draw the source band at the top of *rect* (the logo's blue, with the
    source in white between two square end slots) and the dial's warning
    bell, without a number, in the severity's colour centred in the
    right-hand slot. The rule under the band is in the severity's colour,
    across the full width. Returns what is left of *rect* underneath for the
    title and message."""
    text, font, band_h, rule_h = band
    x0, y0, x1, y1 = rect
    draw = ImageDraw.Draw(img)
    draw.rectangle([x0, y0, x1 - 1, y0 + band_h - 1], fill=LOGO_BACKGROUND_RGB)
    side = min(band_h, max(round(band_h * WARNING_BAND_BELL_FRACTION), round(font.size * WARNING_BAND_BELL_FONT_FACTOR)))
    bell_x = x1 - band_h + (band_h - side) // 2
    bell_y = y0 + (band_h - side) // 2
    _draw_glyph(
        img, (bell_x, bell_y, bell_x + side, bell_y + side), GLYPH_BELL, severity, None,
        supersample=metrics.supersample,
    )
    left, right = _warning_band_text_span(rect, band_h)
    _draw_label_centered(draw, (left, y0, right, y0 + band_h), text, font, GLYPH_RGB)
    draw.rectangle(
        [x0, y0 + band_h, x1 - 1, y0 + band_h + rule_h - 1], fill=_BELL_RGB.get(severity, BELL_INFO_RGB),
    )
    return x0, y0 + band_h + rule_h, x1, y1


def _cell_label_font(draw: ImageDraw.ImageDraw, label: str, width: int, metrics: LayoutMetrics):
    """The body font, stepped down until *label* fits *width* (a three-button
    card on a small panel has cells too narrow for "Restart" at body size)."""
    size = metrics.font_body
    font = _load_font(size)
    while size > 6 and font is not None:
        measured = _text_size(draw, label, font)
        if measured is None or measured[0] <= width:
            break
        size -= 1
        font = _load_font(size)
    return font


def _body_warning(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """A warning or status card's content on every tier. With no message the title
    is centred in the whole message row at readout size; with one, the
    title takes the upper three fifths of the row and the message the
    rest at body size, stepped down when it is wider than the row (a hotspot
    name shows whole). Each button label is centred in its cell at body
    size. Then the crosshair: a horizontal line at divider_y across the
    card's full width, and one vertical line per gap between cells,
    spanning the bottom row only (the message row is never split). Off
    compact the bottom row is the playing screen's footer row, so the
    buttons match its controls in height; on compact a two-button page
    is exactly the 2x2's own bottom-row divider pattern. A one-button
    page has no vertical line at all. A page with no cells has no
    crosshair. With body.percent set, a progress bar takes the bottom
    quarter of the message row (a dimmed track from the card's inner left
    to right edge, a white fill to the percent) and the text is laid out
    in the rest of the row. With body.source set, the row opens with the
    source in white on a band in the logo's blue across its full width
    (off compact the playing screen's top bar height, on compact sized from
    the text) with a number-less bell at its right-hand end, a rule in the
    severity's colour under it, and the title over the message below that, wrapped
    and shrunk to fit (see _plan_warning_band and _plan_warning_text)."""
    layout = warning_layout_for(metrics.width, metrics.height, buttons=len(body.buttons), metrics=metrics)
    draw = ImageDraw.Draw(img)
    readout_font = _load_font(metrics.font_readout)
    mx0, my0, mx1, my1 = layout.message
    w = metrics.divider_w
    if body.percent is not None:
        zone = (my1 - my0) // 4
        bar_h = max(3, 2 * w)
        bar_y0 = my1 - zone // 2 - bar_h // 2
        x0, x1 = mx0 + metrics.pad, mx1 - metrics.pad
        fill_x1 = x0 + round((x1 - x0) * clamp_percent(body.percent) / 100)
        draw.rectangle([x0, bar_y0, x1 - 1, bar_y0 + bar_h - 1], fill=DIMMED_GLYPH_RGB)
        if fill_x1 > x0:
            draw.rectangle([x0, bar_y0, fill_x1 - 1, bar_y0 + bar_h - 1], fill=GLYPH_RGB)
        my1 -= zone
    if body.source:
        rect = (mx0, my0, mx1, my1)
        band = _plan_warning_band(draw, rect, body, metrics, layout.source_band_h)
        if band is not None:
            rect = _draw_warning_band(img, rect, band, body.severity, metrics)
        _draw_fitted_warning_text(draw, rect, body, metrics)
    elif body.line:
        split = my0 + (my1 - my0) * 3 // 5
        _draw_label_centered(draw, (mx0, my0, mx1, split), body.title, readout_font)
        line_font = _cell_label_font(draw, body.line, mx1 - mx0 - 2 * metrics.pad, metrics)
        _draw_label_centered(draw, (mx0, split, mx1, my1), body.line, line_font)
    else:
        _draw_label_centered(draw, (mx0, my0, mx1, my1), body.title, readout_font)
    for rect, label in zip(layout.cells, body.buttons):
        _draw_label_centered(draw, rect, label, _cell_label_font(draw, label, rect[2] - rect[0] - 2 * metrics.pad, metrics))
    if not layout.cells:
        return
    cx0, cy0, cx1, cy1 = layout.card
    draw.line([(cx0, layout.divider_y), (cx1 - 1, layout.divider_y)], fill=DIVIDER_RGB, width=w)
    for x in layout.divider_xs:
        draw.line([(x, layout.cells[0][1]), (x, cy1 - 1)], fill=DIVIDER_RGB, width=w)


def _body_centred_label(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """One string (body.line) centred on the whole panel at the readout
    size — the "Restarting..." and "Starting..." screens."""
    draw = ImageDraw.Draw(img)
    _draw_label_centered(draw, (0, 0, metrics.width, metrics.height), body.line, _load_font(metrics.font_readout))
