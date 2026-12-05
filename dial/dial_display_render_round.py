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
    _fit_value_lines,
    _load_font,
    _text_size,
    _truncate_to_width,
    _word_overflows,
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
    BODY_PIN_CARD,
    BODY_SPEAKER_CARD,
    BODY_STATUS_CARD,
    DEFAULT_MARK,
    NEEDS_UPDATE_TEXT,
    NOT_AUTHORISED_TEXT,
    PLAY_GLYPH,
    ROW_MARK_CHEVRON,
    ROW_MARK_PLAY,
    Body,
)
from dial_layout_metrics import LayoutMetrics

_SS = 4
# The card's opacity over its ground and its corner radius (reference px).
_CARD_ALPHA = 235
_CARD_RADIUS = 10
# Rows: the text inset from the card's left, the separators' inset, the
# play mark's half-size and the default speaker's dot.
_ROW_INSET = 12
_PLAY_HALF = 7
_DOT_R = 3
# A row's chevron: its size, its centre's inset from the row's right, the
# room it takes from the label, and its opacity (reference px).
_CHEVRON_SIZE = 14
_CHEVRON_RIGHT = 14
_CHEVRON_ROOM = 30
_CHEVRON_ALPHA = 0.6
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
    panel's right margin, for a header with no up/down button. A title too
    wide for its box at the title size is tried at the body size before it
    is cut short."""
    font = _title_font(metrics)
    if not title or font is None:
        return
    draw = ImageDraw.Draw(img)
    box = bl.list_header(metrics.width, metrics).title
    if wide:
        box = (box[0], box[1], metrics.width - bl.px(metrics, 6), box[3])
    for candidate in (font, _load_font(metrics.font_body)):
        measured = _text_size(draw, title, candidate) if candidate is not None else None
        if measured is not None and measured[0] <= box[2] - box[0]:
            font = candidate
            break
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


def _play_row_mark(img, metrics: LayoutMetrics, x1: int, cy: float) -> int:
    """The play mark at a row's right; returns where the row's text must end."""
    _draw_play_mark(img, x1 - bl.px(metrics, 18), cy, bl.px(metrics, _PLAY_HALF))
    return x1 - bl.px(metrics, 34)


def _chevron_row_mark(img, metrics: LayoutMetrics, x1: int, cy: float) -> int:
    """A quiet right chevron at a row's right (the row opens a page);
    returns where the row's text must end."""
    half = bl.px(metrics, _CHEVRON_SIZE) / 2
    cx = x1 - bl.px(metrics, _CHEVRON_RIGHT)
    _draw_glyph(img, (round(cx - half), round(cy - half), round(cx + half), round(cy + half)), GLYPH_CHEVRON,
                "right", True, supersample=metrics.supersample, alpha=_CHEVRON_ALPHA)
    return x1 - bl.px(metrics, _CHEVRON_ROOM)


# What each row mark (ListState.row_mark) draws at a row's right.
_ROW_MARKS = {ROW_MARK_PLAY: _play_row_mark, ROW_MARK_CHEVRON: _chevron_row_mark}


def _draw_row(img, metrics: LayoutMetrics, rect, row: tuple, row_mark: str) -> None:
    """One row: the label at the left; at the right the list's row mark (a
    play mark on every row of a list whose rows start something playing, a
    chevron on one whose rows open a page), the playing appliance's play
    mark, or a value in secondary grey (smaller for an unavailable
    appliance's reason); the default speaker's dot right after its label."""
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
    draw_mark = _ROW_MARKS.get(row_mark)
    if draw_mark is not None:
        right = draw_mark(img, metrics, x1, cy)
        draw = ImageDraw.Draw(img)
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
    mask = draw_card(img, card, metrics, _CARD_ALPHA if body.card_alpha is None else body.card_alpha)
    for i, row in enumerate(body.rows[:count]):
        if len(row) > 1 and row[1]:
            _wash_row(img, rows[i], card, mask, ROW_HIGHLIGHT_RGB, ROW_HIGHLIGHT_ALPHA)
        if body.pressed_index == i:
            _wash_row(img, rows[i], card, mask, PRESSED_FILL_RGB, PRESSED_FILL_ALPHA)
    draw = ImageDraw.Draw(img)
    inset = bl.px(metrics, _ROW_INSET)
    for i in range(1, count if body.separators else 0):
        y = rows[i][1]
        draw.line([(card[0] + inset, y), (card[2] - 1, y)], fill=CARD_SEPARATOR_RGB, width=1)
    for i, row in enumerate(body.rows[:count]):
        _draw_row(img, metrics, rows[i], row, body.mark)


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
    mask = draw_card(img, row, metrics)
    if body.pressed_index == 0:
        # The card is the one row: the same wash a list row gets.
        _wash_row(img, row, row, mask, PRESSED_FILL_RGB, PRESSED_FILL_ALPHA)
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


# How a card's text gives way when its block is taller than the room the
# card leaves it, tried in order until one fits: (title lines, message
# lines, detail lines, text scale). The detail goes first, then the
# message's second line, then every size steps down.
_CARD_FIT_STEPS = (
    (2, 2, 2, 1.0), (2, 2, 0, 1.0), (2, 1, 0, 1.0),
    (2, 1, 0, 0.9), (2, 1, 0, 0.8), (1, 1, 0, 0.8), (1, 1, 0, 0.7), (1, 1, 0, 0.6),
)


def _card_font(metrics: LayoutMetrics, ratio: float):
    """The body font at *ratio* of its size."""
    return _load_font(max(1, round(metrics.font_body * ratio)))


def _card_text_block(draw, metrics: LayoutMetrics, body: Body, room: int, width: int):
    """((line, font, colour) parts, gap) for a card's text, the first of the
    _CARD_FIT_STEPS whose block is no taller than *room* pixels and keeps
    every message word whole (the last when none does)."""
    for title_lines, message_lines, detail_lines, scale in _CARD_FIT_STEPS:
        parts = _wrapped(draw, body.title, _card_font(metrics, scale * _TITLE_SCALE), width, GLYPH_RGB, title_lines)
        if message_lines:
            parts += _wrapped(draw, body.line, _card_font(metrics, scale), width,
                              _SEVERITY_RGB.get(body.severity, GLYPH_RGB), message_lines)
        if detail_lines:
            parts += _wrapped(draw, body.detail, _card_font(metrics, scale * _DETAIL_SCALE), width,
                              SECONDARY_TEXT_RGB, detail_lines)
        gap = round(bl.px(metrics, _LINE_GAP) * scale)
        whole = not _word_overflows(draw, body.line, _card_font(metrics, scale), width)
        if whole and _block_height(parts, gap) <= room:
            break
    return parts, gap


def _block_height(parts, gap: int) -> int:
    """The height _draw_centred_lines gives *parts* spaced *gap* apart."""
    return sum((font.size if hasattr(font, "size") else 12) + gap for _, font, _ in parts)


def _card_text_box(metrics: LayoutMetrics, body: Body, cb) -> tuple:
    """The box a card's text block is centred in: under the close and next
    buttons, down to the source line (or the card's foot), less the progress
    bar when there is one."""
    top = cb.close.rect[3] + bl.px(metrics, 4)
    bottom = cb.foot - bl.px(metrics, 30 if body.source else 8)
    if body.percent is not None:
        bottom -= bl.px(metrics, 36)
    return (cb.card[0], top, cb.card[2], bottom)


def _card_text_room(metrics: LayoutMetrics, body: Body, cb) -> int:
    """How tall a card's text block may be, centred on the box above: it
    may reach the bottom of the close and next buttons (less a few pixels,
    for they sit in the card's corners and the text between them is not as
    wide) and down to the source line (or the card's foot), less the
    progress bar."""
    box = _card_text_box(metrics, body, cb)
    top = cb.close.rect[3] - bl.px(metrics, 4)
    bottom = cb.foot - bl.px(metrics, 28 if body.source else 0)
    if body.percent is not None:
        bottom -= bl.px(metrics, 36)
    centre = (box[1] + box[3]) / 2
    return max(0, int(2 * min(centre - top, bottom - centre)))


def _body_card(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """A warning or status card filling the panel (or down to its action
    button): the bell in its severity's colour at the top when the card is
    about something (it has a source), the title, the message in the
    severity's colour and the detail in grey, a progress bar when given, and
    the source in grey at the card's foot. The text gives way (detail, then
    the message's second line, then smaller sizes) when it is taller than
    the room between the buttons and the foot. The buttons are the frame's."""
    cb = bl.card_buttons(metrics.width, metrics.height, metrics, action="a" in body.card_roles)
    card = cb.card
    draw_card(img, card, metrics)
    draw = ImageDraw.Draw(img)
    if body.source:
        _draw_glyph(img, cb.bell, GLYPH_BELL, body.severity or "warning", None, supersample=metrics.supersample)
        _text_centre(draw, (card[0], cb.foot - bl.px(metrics, 28), card[2], cb.foot - bl.px(metrics, 4)),
                     body.source, _load_font(round(metrics.font_body * _DETAIL_SCALE)), SECONDARY_TEXT_RGB)
    box = _card_text_box(metrics, body, cb)
    room = _card_text_room(metrics, body, cb)
    if body.dot_lit is not None:
        # The dots take a strip under the text, which moves up to make room.
        strip = bl.px(metrics, _BUSY_STRIP)
        box = (box[0], box[1], box[2], box[3] - strip)
        room -= strip
    width = card[2] - card[0] - 2 * bl.px(metrics, _ROW_INSET)
    parts, gap = _card_text_block(draw, metrics, body, room, width)
    _draw_centred_lines(img, parts, box, gap)
    if body.dot_lit is not None:
        y = round((box[1] + box[3]) / 2 + _block_height(parts, gap) / 2) + bl.px(metrics, _BUSY_DOTS_BELOW)
        _draw_dots(draw, metrics, (card[0] + card[2]) // 2, y, body.dot_lit)
    if body.percent is not None:
        _draw_progress(img, metrics, card, box[3], body.percent)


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
# A card's busy dots: the strip under its text that the text makes room for,
# and how far under the text the dots' centres sit (reference px).
_BUSY_STRIP = 24
_BUSY_DOTS_BELOW = 16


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
    _draw_dots(draw, metrics, cx, cy + bl.px(metrics, 21), body.dot_lit)


def _draw_dots(draw, metrics: LayoutMetrics, cx: int, y: int, lit: "int | None") -> None:
    """Three dots centred on (*cx*, *y*): the quiet fade of the starting
    screen, or with *lit* the one bright and the other two dim."""
    r, gap = bl.px(metrics, 3), bl.px(metrics, 14)
    for i, fade in enumerate(_DOT_SHADES):
        shade = fade if lit is None else _DOT_SHADES[0] if i == lit else _DOT_SHADES[2]
        x = cx + (i - 1) * gap
        draw.ellipse([x - r, y - r, x + r, y + r], fill=(shade, shade, shade))


# The PIN keypad's card: the title's, instruction's, status line's and
# digits' sizes, the instruction's and status line's extra line spacing, the
# boxes' corner radius and fill, and an empty box's outline (reference px).
_PIN_TITLE_PX = 18
_PIN_TEXT_PX = 15
_PIN_DIGIT_PX = 20
_PIN_LINE_GAP = 4
_PIN_BOX_RADIUS = 6
_PIN_BOX_FILL = (22, 22, 25)
_PIN_BOX_EDGE = (90, 90, 96)


# A status line too long for its box at the text size runs on to the card's
# foot in the first of these sizes it fits (reference px), the last cut
# short when none does.
_PIN_FIT_PX = (14, 13, 12, 11)


def _centred_lines(draw, box, lines, font, colour, gap: int) -> None:
    """*lines* each centred in *box*'s width, the block centred on its
    height, *gap* apart beyond the font's size."""
    line_h = (font.size if hasattr(font, "size") else _PIN_TEXT_PX) + gap
    y = (box[1] + box[3]) // 2 - len(lines) * line_h // 2
    for line in lines:
        _text_centre(draw, (box[0], y, box[2], y + line_h), line, font, colour)
        y += line_h


def _centred_wrapped(img: Image.Image, box, text: str, font, colour, gap: int, room=None, metrics=None) -> None:
    """*text* wrapped to *box*'s width, each line centred in it and the
    block centred on its height. When the block is taller than *box* and a
    taller *room* is given, it is fitted into *room* instead at a smaller
    size (_PIN_FIT_PX)."""
    if not text or font is None:
        return
    draw = ImageDraw.Draw(img)
    lines = _wrap_words(draw, text, font, box[2] - box[0])
    if room is not None and len(lines) * (getattr(font, "size", _PIN_TEXT_PX) + gap) > box[3] - box[1]:
        lines, font = _fit_value_lines(draw, text, tuple(bl.px(metrics, s) for s in _PIN_FIT_PX), room)
        if font is None:
            return
        box, gap = room, round(getattr(font, "size", _PIN_TEXT_PX) * 0.2)
    _centred_lines(draw, box, lines, font, colour, gap)


def _body_pin_card(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """The PIN keypad under its keys: the card's wash over the whole panel
    (a card down the left only had an edge that read as a divider beside
    the keys), then in the left column the title beside the frame's round
    X, the instruction in grey, one box per digit (the next to fill
    outlined in orange, every one in red after a refusal until a digit is
    typed) and the status line under them, red for a refusal. The keys
    and the X are the frame's."""
    keypad = bl.keypad_buttons(metrics.width, metrics.height, metrics)
    card = keypad.card
    _over(img, (0, 0, metrics.width, metrics.height), CARD_RGB,
          _CARD_ALPHA if body.card_alpha is None else body.card_alpha)
    draw = ImageDraw.Draw(img)
    title_font = _load_font(bl.px(metrics, _PIN_TITLE_PX))
    if body.title and title_font is not None:
        box = keypad.title
        _text_left(draw, box, _truncate_to_width(draw, body.title, title_font, box[2] - box[0]), title_font,
                   GLYPH_RGB, box[0])
    text_font = _load_font(bl.px(metrics, _PIN_TEXT_PX))
    gap = bl.px(metrics, _PIN_LINE_GAP)
    _centred_wrapped(img, keypad.instruction, body.label, text_font, SECONDARY_TEXT_RGB, gap)
    digit_font = _load_font(bl.px(metrics, _PIN_DIGIT_PX))
    refused = body.failed and not body.digits
    for i, box in enumerate(bl.keypad_boxes(card, body.length, metrics)):
        if refused:
            edge, width = BELL_CRITICAL_RGB, 2
        elif i == len(body.digits):
            edge, width = ACCENT_RGB, 2
        else:
            edge, width = _PIN_BOX_EDGE, 1
        draw.rounded_rectangle(box, radius=bl.px(metrics, _PIN_BOX_RADIUS), fill=_PIN_BOX_FILL, outline=edge,
                               width=width)
        if i < len(body.digits):
            _text_centre(draw, box, body.digits[i], digit_font, GLYPH_RGB)
    status = keypad.status
    room = (status[0], status[1] - bl.px(metrics, 6), status[2], card[3] - bl.px(metrics, 4))
    _centred_wrapped(img, status, body.line, text_font, BELL_CRITICAL_RGB if body.failed else SECONDARY_TEXT_RGB,
                     gap, room=room, metrics=metrics)


_BODY_RENDERERS = {
    BODY_CARD: _body_card,
    BODY_STATUS_CARD: _body_status_card,
    BODY_SPEAKER_CARD: _body_speaker_card,
    BODY_LIST_CARD: _body_list_card,
    BODY_MESSAGE_CARD: _body_message_card,
    BODY_PIN_CARD: _body_pin_card,
}
