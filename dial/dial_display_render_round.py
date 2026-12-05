"""dial_display_render_round.py -- the body renderers of the rich and large
tiers' screens in a familiar mobile style: rounded cards of rows under a
header with round buttons, and message cards.

Body renderers like the rest (img, metrics, body), drawing in place onto the
frame the pipeline has prepared; the compositor merges this module's table
into dial_display_render's, so the band and compact tiers' renderers are
untouched. The buttons themselves are the frame's (dial_display_buttons);
these draw what sits between and under them: the header's title, the card,
its rows and their separators, and the row washes, clipped to the card's
rounded corners so a lit first or last row keeps the card's shape.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import functools

from PIL import Image, ImageDraw

import dial_button_layout as bl
from dial_display_draw import (
    GLYPH_BELL,
    GLYPH_CHEVRON,
    GLYPH_SWITCH,
    SWITCH_ASPECT,
    _draw_glyph,
    _draw_text_safe,
    _load_font,
    _text_size,
    _truncate_to_width,
    _wrap_words,
)
from dial_display_palette import (
    ACCENT_RGB,
    BELL_CRITICAL_RGB,
    BELL_WARNING_RGB,
    CARD_RGB,
    CARD_SEPARATOR_RGB,
    GLYPH_RGB,
    PRESSED_FILL_ALPHA,
    PRESSED_FILL_RGB,
    ROW_HIGHLIGHT_ALPHA,
    ROW_HIGHLIGHT_RGB,
    SECONDARY_TEXT_RGB,
    SPEAKER_OFF_OPACITY,
)
from dial_display_views import (
    BODY_CARD,
    BODY_LIST_CARD,
    BODY_MESSAGE_CARD,
    BODY_SPEAKER_CARD,
    BODY_STATUS_CARD,
    DEFAULT_MARK,
    NEEDS_UPDATE_TEXT,
    NOT_AUTHORISED_TEXT,
    PLAY_GLYPH,
    Body,
)
from dial_layout_metrics import LayoutMetrics

_SS = 4
# The card's opacity over its ground and its corner radius (reference px).
_CARD_ALPHA = 235
# A list's card over the artwork (appliances, speakers, replay picker) is
# lighter, so the blurred artwork shows through it.
_SEE_THROUGH_CARD_ALPHA = 150
_CARD_RADIUS = 10
# Rows: the text inset from the card's left, the separators' inset, the
# play mark's half-size and the default speaker's dot.
_ROW_INSET = 12
_PLAY_HALF = 7
_DOT_R = 3
# Text a dimmed (not authorised, needs an update) row draws in.
_DIM_ROW_RGB = (96, 96, 100)
_UNAVAILABLE = (NOT_AUTHORISED_TEXT, NEEDS_UPDATE_TEXT)


def _title_font(metrics: LayoutMetrics):
    return _load_font(round(metrics.font_body * 19 / 18))


@functools.lru_cache(maxsize=16)
def _rounded_mask(w: int, h: int, radius: int) -> Image.Image:
    """An antialiased rounded-rectangle mask of (w, h), memoised."""
    big = Image.new("L", (w * _SS, h * _SS), 0)
    ImageDraw.Draw(big).rounded_rectangle((0, 0, w * _SS - 1, h * _SS - 1), radius=radius * _SS, fill=255)
    return big.resize((w, h), Image.Resampling.LANCZOS)


def _over(img: Image.Image, rect, rgb, alpha: int, mask: "Image.Image | None" = None) -> None:
    """Composite a flat *rgb* at *alpha* over *rect* of *img*, through
    *mask* (rect-sized) when given: alpha-over, so linear in the base."""
    x0, y0, x1, y1 = rect
    if x1 <= x0 or y1 <= y0:
        return
    layer = Image.new("RGBA", (x1 - x0, y1 - y0), tuple(rgb) + (alpha,))
    if mask is not None:
        layer.putalpha(mask.point(lambda v: v * alpha // 255))
    region = img.crop(rect).convert("RGBA")
    img.paste(Image.alpha_composite(region, layer).convert("RGB"), (x0, y0))


def draw_card(img: Image.Image, rect, metrics: LayoutMetrics, alpha: int = _CARD_ALPHA) -> Image.Image:
    """The rounded dark card over *rect* at *alpha*; returns its mask
    (rect-sized)."""
    x0, y0, x1, y1 = rect
    mask = _rounded_mask(x1 - x0, y1 - y0, bl.px(metrics, _CARD_RADIUS))
    _over(img, rect, CARD_RGB, alpha, mask)
    return mask


def _wash_row(img, row, card, mask, rgb, alpha) -> None:
    """A wash over one row, clipped to the card's rounded mask."""
    sub = mask.crop((row[0] - card[0], row[1] - card[1], row[2] - card[0], row[3] - card[1]))
    _over(img, row, rgb, alpha, sub)


def _draw_title(img: Image.Image, metrics: LayoutMetrics, title: str, *, wide: bool = False) -> None:
    """The header's title beside its close button; *wide* runs it to the
    panel's right margin, for a header with no up/down button."""
    font = _title_font(metrics)
    if not title or font is None:
        return
    draw = ImageDraw.Draw(img)
    box = bl.list_header(metrics.width, metrics).title
    if wide:
        box = (box[0], box[1], metrics.width - bl.px(metrics, 6), box[3])
    text = _truncate_to_width(draw, title, font, box[2] - box[0])
    measured = _text_size(draw, text, font) if text else None
    if measured is None:
        return
    w, h, (left, top, _, _) = measured
    _draw_text_safe(draw, (box[0] - left, (box[1] + box[3]) // 2 - h // 2 - top), text, font, fill=GLYPH_RGB)


def _text_left(draw, rect, text, font, color, x) -> "int | None":
    """*text* vertically centred in *rect*, left edge at *x*; returns its
    right edge, or None when nothing could be drawn."""
    measured = _text_size(draw, text, font) if text and font is not None else None
    if measured is None:
        return None
    w, h, (left, top, _, _) = measured
    _draw_text_safe(draw, (x - left, (rect[1] + rect[3]) // 2 - h // 2 - top), text, font, fill=color)
    return x + w


def _text_right(draw, rect, text, font, color, x_right) -> "int | None":
    """*text* vertically centred in *rect*, right edge at *x_right*; returns
    its left edge, or None when nothing could be drawn."""
    measured = _text_size(draw, text, font) if text and font is not None else None
    if measured is None:
        return None
    w, h, (left, top, _, _) = measured
    _draw_text_safe(draw, (x_right - w - left, (rect[1] + rect[3]) // 2 - h // 2 - top), text, font, fill=color)
    return x_right - w


def _draw_play_mark(img: Image.Image, cx: float, cy: float, half: int) -> None:
    """The playing appliance's mark: a solid triangle in the accent orange,
    supersampled on its own small layer and composited."""
    x0, y0 = round(cx - half), round(cy - half)
    size = 2 * half + 2
    big = Image.new("RGBA", (size * _SS, size * _SS), (0, 0, 0, 0))
    c = (cx - x0) * _SS, (cy - y0) * _SS
    h = half * _SS
    ImageDraw.Draw(big).polygon([(c[0] - h * 0.7, c[1] - h), (c[0] - h * 0.7, c[1] + h), (c[0] + h, c[1])],
                                fill=ACCENT_RGB)
    tile = big.resize((size, size), Image.Resampling.LANCZOS)
    region = img.crop((x0, y0, x0 + size, y0 + size)).convert("RGBA")
    img.paste(Image.alpha_composite(region, tile).convert("RGB"), (x0, y0))


def _draw_row(img, metrics: LayoutMetrics, rect, row: tuple, chevron: bool) -> None:
    """One row: the label at the left; at the right a play mark, a value in
    secondary grey (smaller for an unavailable appliance's reason), a
    chevron for a row that opens something further; the default speaker's
    dot right after its label."""
    draw = ImageDraw.Draw(img)
    font = _load_font(metrics.font_body)
    small = _load_font(round(metrics.font_body * 14 / 18))
    label = row[0]
    secondary = row[2] if len(row) > 2 else ""
    mark = row[3] if len(row) > 3 else ""
    x0, y0, x1, y1 = rect
    cy = (y0 + y1) / 2
    inset = bl.px(metrics, _ROW_INSET)
    right = x1 - inset
    unavailable = secondary in _UNAVAILABLE
    if chevron:
        cx = x1 - bl.px(metrics, 14)
        side = bl.px(metrics, 14)
        _draw_glyph(img, (round(cx - side / 2), round(cy - side / 2), round(cx - side / 2) + side,
                          round(cy - side / 2) + side), GLYPH_CHEVRON, "right", True,
                    supersample=metrics.supersample, alpha=0.6)
        right = x1 - bl.px(metrics, 30)
    if secondary is PLAY_GLYPH:
        _draw_play_mark(img, x1 - bl.px(metrics, 18), cy, bl.px(metrics, _PLAY_HALF))
        draw = ImageDraw.Draw(img)
        right = x1 - bl.px(metrics, 34)
    elif isinstance(secondary, str) and secondary:
        left_edge = _text_right(draw, rect, secondary, small if unavailable else font, SECONDARY_TEXT_RGB, right)
        if left_edge is not None:
            right = left_edge - bl.px(metrics, 8)
    if not label or font is None:
        return
    dot_room = bl.px(metrics, 4 + 2 * _DOT_R) if mark == DEFAULT_MARK else 0
    text = _truncate_to_width(draw, label, font, right - (x0 + inset) - dot_room)
    end = _text_left(draw, rect, text, font, _DIM_ROW_RGB if unavailable else GLYPH_RGB, x0 + inset) if text else None
    if end is not None and mark == DEFAULT_MARK:
        r = bl.px(metrics, _DOT_R)
        cx = end + bl.px(metrics, 4) + r
        draw.ellipse([cx - r, cy - r, cx + r, cy + r], fill=ACCENT_RGB)


def _body_list_card(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """A list on the tiers with round buttons: the header's title, then the
    page's rows in a rounded card (as tall as the rows it holds), with thin
    separators inset from the left, the current row and any pressed row
    washed inside the card's shape."""
    _draw_title(img, metrics, body.title)
    card, row_h, rows = bl.list_rows(metrics.width, metrics)
    count = max(1, min(len(body.rows), len(rows)))
    card = (card[0], card[1], card[2], rows[count - 1][3])
    mask = draw_card(img, card, metrics, _SEE_THROUGH_CARD_ALPHA if body.see_through else _CARD_ALPHA)
    for i, row in enumerate(body.rows[:count]):
        if len(row) > 1 and row[1]:
            _wash_row(img, rows[i], card, mask, ROW_HIGHLIGHT_RGB, ROW_HIGHLIGHT_ALPHA)
        if body.pressed_index == i:
            _wash_row(img, rows[i], card, mask, PRESSED_FILL_RGB, PRESSED_FILL_ALPHA)
    draw = ImageDraw.Draw(img)
    inset = bl.px(metrics, _ROW_INSET)
    for i in range(1, count):
        y = rows[i][1]
        draw.line([(card[0] + inset, y), (card[2] - 1, y)], fill=CARD_SEPARATOR_RGB, width=1)
    for i, row in enumerate(body.rows[:count]):
        _draw_row(img, metrics, rows[i], row, body.chevrons)


def _body_message_card(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """A hint on the tiers with round buttons: the header's title (the
    hint's own), then its message wrapped and centred in a card filling the
    rest of the panel."""
    _draw_title(img, metrics, body.title, wide=True)
    top = bl.list_header(metrics.width, metrics).card_top
    side = bl.px(metrics, 6)
    card = (side, top, metrics.width - side, metrics.height - side)
    draw_card(img, card, metrics)
    font = _load_font(metrics.font_body)
    if not body.line or font is None:
        return
    draw = ImageDraw.Draw(img)
    lines = _wrap_words(draw, body.line, font, card[2] - card[0] - 2 * bl.px(metrics, 18))
    line_h = font.size + bl.px(metrics, 6) if hasattr(font, "size") else metrics.font_body + 6
    y = (card[1] + card[3]) / 2 - len(lines) * line_h / 2
    for line in lines:
        measured = _text_size(draw, line, font)
        if measured is not None:
            w, h, (left, t, _, _) = measured
            _draw_text_safe(draw, (round((card[0] + card[2]) / 2 - w / 2) - left, round(y + line_h / 2 - h / 2) - t),
                            line, font, fill=GLYPH_RGB)
        y += line_h


# The speaker page's level bar: the track's and its fill's thickness, and
# the knob's radius (reference px).
_TRACK_W = 2
_FILL_W = 5
_KNOB_R = 5
_TRACK_RGB = (110, 110, 114)


def _body_speaker_card(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """The speaker page: the header's title (the appliance's name), the
    speaker's name and its on/off switch in a one-row card, and the volume
    caption and level bar between the frame's round minus and plus. While
    the speaker is off (body.armed False) the volume caption and bar fade
    with the steppers."""
    ob = bl.output_buttons(metrics.width, metrics.height, metrics)
    _draw_title(img, metrics, body.title, wide=True)
    row = ob.switch_row
    draw_card(img, row, metrics)
    draw = ImageDraw.Draw(img)
    font = _load_font(metrics.font_body)
    inset = bl.px(metrics, _ROW_INSET)
    sw_h = bl.px(metrics, 24)
    sw_w = round(sw_h * SWITCH_ASPECT)
    cy = (row[1] + row[3]) // 2
    sw = (row[2] - inset - sw_w, cy - sw_h // 2, row[2] - inset, cy - sw_h // 2 + sw_h)
    if body.label and font is not None:
        text = _truncate_to_width(draw, body.label, font, sw[0] - (row[0] + inset) - inset)
        _text_left(draw, row, text, font, GLYPH_RGB, row[0] + inset)
    _draw_glyph(img, sw, GLYPH_SWITCH, body.armed, supersample=metrics.supersample)
    # The volume caption and bar, on their own layer so they fade together.
    layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
    ld = ImageDraw.Draw(layer)
    t0, t1, ty = ob.track
    if font is not None:
        _text_left(ld, ob.caption, "Volume", font, GLYPH_RGB + (255,), ob.caption[0])
        if body.percent is not None:
            _text_right(ld, ob.caption, str(body.percent), font, GLYPH_RGB + (255,), ob.caption[2])
    ld.line([(t0, ty), (t1, ty)], fill=_TRACK_RGB + (255,), width=bl.px(metrics, _TRACK_W))
    if body.percent is not None:
        fx = t0 + (t1 - t0) * max(0, min(100, body.percent)) / 100
        ld.line([(t0, ty), (fx, ty)], fill=GLYPH_RGB + (255,), width=bl.px(metrics, _FILL_W))
        r = bl.px(metrics, _KNOB_R)
        ld.ellipse([fx - r, ty - r, fx + r, ty + r], fill=GLYPH_RGB + (255,))
    if not body.armed:
        layer.putalpha(layer.getchannel("A").point(lambda v: round(v * SPEAKER_OFF_OPACITY)))
    img.paste(Image.alpha_composite(img.convert("RGBA"), layer).convert("RGB"), (0, 0))


# The card's text: the title's, the detail's and the source's sizes against
# the body font, the gaps (reference px), and the message's colour by
# severity (white for an informational card).
_TITLE_SCALE = 20 / 18
_DETAIL_SCALE = 15 / 18
_SEVERITY_RGB = {"warning": BELL_WARNING_RGB, "critical": BELL_CRITICAL_RGB}
_LINE_GAP = 6
_PROGRESS_H = 6


def _wrapped(draw, text, font, width, colour, max_lines):
    """(line, font, colour) for *text* wrapped to *width*, at most
    *max_lines* lines, the last cut with an ellipsis when it overflows."""
    if not text or font is None:
        return []
    lines = list(_wrap_words(draw, text, font, width))
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = _truncate_to_width(draw, lines[-1] + "…", font, width)
    return [(ln, font, colour) for ln in lines]


def _draw_centred_lines(img, parts, box, gap) -> None:
    """Draw (line, font, colour) *parts* centred in *box*, top to bottom."""
    draw = ImageDraw.Draw(img)
    heights = [(font.size if hasattr(font, "size") else 12) + gap for _, font, _ in parts]
    y = (box[1] + box[3]) / 2 - sum(heights) / 2
    for (line, font, colour), h in zip(parts, heights):
        measured = _text_size(draw, line, font)
        if measured is not None:
            w, th, (left, top, _, _) = measured
            _draw_text_safe(draw, (round((box[0] + box[2]) / 2 - w / 2) - left, round(y + h / 2 - th / 2) - top),
                            line, font, fill=colour)
        y += h


def _body_card(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """A warning or status card filling the panel (or down to its action
    button): the bell in its severity's colour at the top when the card is
    about something (it has a source), the title, the message in the
    severity's colour and the detail in grey, a progress bar when given, and
    the source in grey at the card's foot. The buttons are the frame's."""
    cb = bl.card_buttons(metrics.width, metrics.height, metrics, action="a" in body.card_roles)
    card = cb.card
    draw_card(img, card, metrics)
    draw = ImageDraw.Draw(img)
    if body.source:
        _draw_glyph(img, cb.bell, GLYPH_BELL, body.severity or "warning", None, supersample=metrics.supersample)
        _text_centre(draw, (card[0], card[3] - bl.px(metrics, 28), card[2], card[3] - bl.px(metrics, 4)),
                     body.source, _load_font(round(metrics.font_body * _DETAIL_SCALE)), SECONDARY_TEXT_RGB)
    top = cb.close.rect[3] + bl.px(metrics, 4)
    bottom = card[3] - bl.px(metrics, 30 if body.source else 8)
    if body.percent is not None:
        bottom -= bl.px(metrics, 36)
    width = card[2] - card[0] - 2 * bl.px(metrics, _ROW_INSET)
    body_font = _load_font(metrics.font_body)
    parts = (
        _wrapped(draw, body.title, _load_font(round(metrics.font_body * _TITLE_SCALE)), width, GLYPH_RGB, 2)
        + _wrapped(draw, body.line, body_font, width, _SEVERITY_RGB.get(body.severity, GLYPH_RGB), 2)
        + _wrapped(draw, body.detail, _load_font(round(metrics.font_body * _DETAIL_SCALE)), width,
                   SECONDARY_TEXT_RGB, 2)
    )
    _draw_centred_lines(img, parts, (card[0], top, card[2], bottom), bl.px(metrics, _LINE_GAP))
    if body.percent is not None:
        _draw_progress(img, metrics, card, bottom, body.percent)


def _draw_progress(img, metrics: LayoutMetrics, card, y_top: int, percent: int) -> None:
    """A rounded progress bar with its percentage under it."""
    draw = ImageDraw.Draw(img)
    x0, x1 = card[0] + bl.px(metrics, 24), card[2] - bl.px(metrics, 24)
    h = bl.px(metrics, _PROGRESS_H)
    y = y_top + bl.px(metrics, 8)
    draw.rounded_rectangle([x0, y, x1, y + h], radius=h // 2, fill=_TRACK_RGB)
    fx = x0 + (x1 - x0) * max(0, min(100, percent)) / 100
    if fx > x0 + h:
        draw.rounded_rectangle([x0, y, fx, y + h], radius=h // 2, fill=GLYPH_RGB)
    _text_centre(draw, (x0, y + h + bl.px(metrics, 4), x1, y + h + bl.px(metrics, 24)), f"{percent}%",
                 _load_font(round(metrics.font_body * _DETAIL_SCALE)), SECONDARY_TEXT_RGB)


def _text_centre(draw, rect, text, font, colour) -> None:
    measured = _text_size(draw, text, font) if text and font is not None else None
    if measured is None:
        return
    w, h, (left, top, _, _) = measured
    _draw_text_safe(draw, ((rect[0] + rect[2]) // 2 - w // 2 - left, (rect[1] + rect[3]) // 2 - h // 2 - top),
                    text, font, fill=colour)


# The starting and restarting screens' three quiet dots: their radius, gap
# and shades (reference px).
_DOT_SHADES = (255, 150, 80)


def _body_status_card(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """The starting and restarting screens: the word centred in a card
    filling the panel, over three quiet dots."""
    side = bl.px(metrics, 6)
    card = (side, side, metrics.width - side, metrics.height - side)
    draw_card(img, card, metrics)
    draw = ImageDraw.Draw(img)
    cx, cy = metrics.width // 2, metrics.height // 2
    font = _load_font(round(metrics.font_body * _TITLE_SCALE))
    _text_centre(draw, (card[0], cy - bl.px(metrics, 30), card[2], cy + bl.px(metrics, 10)), body.line, font, GLYPH_RGB)
    r, gap = bl.px(metrics, 3), bl.px(metrics, 14)
    for i, shade in enumerate(_DOT_SHADES):
        x = cx + (i - 1) * gap
        y = cy + bl.px(metrics, 21)
        draw.ellipse([x - r, y - r, x + r, y + r], fill=(shade, shade, shade))


_BODY_RENDERERS = {
    BODY_CARD: _body_card,
    BODY_STATUS_CARD: _body_status_card,
    BODY_SPEAKER_CARD: _body_speaker_card,
    BODY_LIST_CARD: _body_list_card,
    BODY_MESSAGE_CARD: _body_message_card,
}
