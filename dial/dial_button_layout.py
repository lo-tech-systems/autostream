"""dial_button_layout.py -- where the rich and large tiers' round and
stretched buttons sit: the one source of their geometry.

Pure arithmetic like the rest of the touch geometry. Each function returns,
for one screen, the drawn rect of every button and the larger rect a finger
may land in (its reach), so the compositor draws exactly what the touch
tables (dial_touch_layout) hit-test, and only the drawn shape ever lights.
Heights, button sizes and vertical pitches scale from the tier's band
height: unit(metrics) is one pixel on a 320x240 panel (band 48 px) and grows
with the band on larger or taller-banded layouts. Widths that stretch
across the panel use span() instead, which grows with the band but never
takes a larger share of the panel's width than it does at 320x240.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from typing import NamedTuple

from dial_layout_metrics import CONTENT_COMPACT, LayoutMetrics
from dial_touch_zones import PIN_KEYS, Rect, _split

# The reference band height every number below is drawn at (320x240).
_REFERENCE_BAND_PX = 48
# The body text's size at that reference.
_REFERENCE_FONT_PX = 18


def unit(metrics: LayoutMetrics) -> float:
    """One reference pixel at this tier's scale."""
    return metrics.band_h / _REFERENCE_BAND_PX


def px(metrics: LayoutMetrics, value: float) -> int:
    """*value* reference pixels at this tier's scale, rounded."""
    return round(value * unit(metrics))


_REFERENCE_WIDTH_PX = 320


def span(metrics: LayoutMetrics, value: float) -> int:
    """*value* reference pixels of width: grows with the band like px(), but
    never takes a larger share of the panel's width than it does at 320x240,
    so a tall band on a narrow panel cannot crowd out the controls beside
    it."""
    return min(px(metrics, value), round(value * metrics.width / _REFERENCE_WIDTH_PX))


def text_unit(metrics: LayoutMetrics) -> float:
    """One reference pixel of a width that holds text. The band stops growing
    past its physical cap while the body text keeps its size, so on a panel
    set larger than it is the band shrinks under the same text; a width that
    holds text follows whichever of the two is larger."""
    return max(unit(metrics), metrics.font_body / _REFERENCE_FONT_PX)


def button_d(metrics: LayoutMetrics) -> int:
    """A round button's diameter: two pixels short of the band, so the
    button and its trace sit inside the band the reveal slide moves."""
    return metrics.band_h - 2


def card_side(metrics: LayoutMetrics) -> int:
    """The gap between a card and the panel's side edge: 6 px."""
    return px(metrics, 6)


def corner_inset(metrics: LayoutMetrics) -> int:
    """How far in from the panel's corner the close button and the round
    idle button sit, and the inset of a warning card, whose own corner the
    close button shares: 4 px."""
    return px(metrics, 4)


def row_height(metrics: LayoutMetrics) -> int:
    """A list row's, and the speaker page's switch row's, height: 44 px."""
    return px(metrics, 44)


def switch_height(metrics: LayoutMetrics) -> int:
    """The on/off switch's height wherever one is drawn: 24 px."""
    return px(metrics, 24)


def panel_card(width: int, height: int, inset: int, top: "int | None" = None) -> Rect:
    """A card filling the panel, *inset* in from every edge (or from *top*
    down)."""
    return (inset, inset if top is None else top, width - inset, height - inset)


def circle(cx: float, cy: float, d: int) -> Rect:
    """The bounding box of a *d*-wide circle centred on (cx, cy)."""
    x0, y0 = round(cx - d / 2), round(cy - d / 2)
    return (x0, y0, x0 + d, y0 + d)


def _grown(rect: Rect, minimum: "int | None") -> Rect:
    """*rect* grown evenly about its centre to at least *minimum* each way
    (the touch floor), never shrunk."""
    if not minimum:
        return rect
    x0, y0, x1, y1 = rect
    gx = max(0, minimum - (x1 - x0))
    gy = max(0, minimum - (y1 - y0))
    return (x0 - gx // 2, y0 - gy // 2, x1 + gx - gx // 2, y1 + gy - gy // 2)


def _inside(rect: Rect, width: int, height: int) -> Rect:
    """*rect* moved (not shrunk) so it lies inside the panel, as far as it
    fits."""
    x0, y0, x1, y1 = rect
    dx = -x0 if x0 < 0 else min(0, width - x1)
    dy = -y0 if y0 < 0 else min(0, height - y1)
    return (x0 + dx, y0 + dy, x1 + dx, y1 + dy)


class Placed(NamedTuple):
    """One button: the drawn rect and the rect a touch lands in."""
    rect: Rect
    reach: Rect


# ---- playing screen ---------------------------------------------------------

def playing_buttons(width: int, height: int, metrics: LayoutMetrics) -> tuple[Placed, Placed, Placed]:
    """Mute (or pause), minus and plus, left to right in even thirds of
    the bottom band, each centred in its third and reaching the whole third
    (less the usual dead-zone gaps between them)."""
    d = button_d(metrics)
    band_y0 = height - metrics.band_h
    cy = band_y0 + metrics.band_h / 2
    thirds = _split(width, metrics.margin, [1, 1, 1])
    out = []
    for (a, b), cx in zip(thirds, (width / 6, width / 2, 5 * width / 6)):
        out.append(Placed(circle(cx, cy, d), (a, band_y0, b, height)))
    return tuple(out)


def timer_readout(width: int, metrics: LayoutMetrics) -> Rect:
    """The replay timer's readout under the top band, at the right."""
    x1, y0 = width - card_side(metrics), metrics.band_h + card_side(metrics)
    return (x1 - span(metrics, 132), y0, x1, y0 + px(metrics, 34))


# ---- bass and treble -------------------------------------------------------

def eq_button(square: Rect, metrics: LayoutMetrics) -> Rect:
    """A bar's round minus or plus, centred in the band-high square that is
    its reach."""
    return circle((square[0] + square[2]) / 2, (square[1] + square[3]) / 2, button_d(metrics))


def eq_bass_drop(metrics: LayoutMetrics) -> int:
    """How much lower than an even split the bass row sits on the round
    tiers (8 px at 320x240)."""
    return px(metrics, 8)


# ---- idle screen ------------------------------------------------------------

# The compact panels' idle button diameter by panel short side (1.44in
# 128x128 and 1.3in 240x240); any other compact size scales from the
# smaller one's proportion.
_COMPACT_IDLE_D = {128: 34, 240: 64}
_COMPACT_IDLE_FRACTION = 34 / 128
# The Wi-Fi fan's height as a fraction of the button diameter (the bell's
# painted height inside a button).
WIFI_HEIGHT_FRACTION = 27 / 46


class IdleButtons(NamedTuple):
    corner: Placed      # the top-left button: the settings cog, or the bell while there is a warning
    wifi: Rect          # the bare Wi-Fi glyph's box, top right, on the same centre line


def idle_buttons(width: int, height: int, metrics: LayoutMetrics) -> IdleButtons:
    """The idle screen's top-left button and the Wi-Fi glyph box opposite.
    On the compact tier the button is sized for the panel (34 px at 128,
    64 px at 240); elsewhere it is the tier's round button."""
    if metrics.content_tier == CONTENT_COMPACT:
        short = min(width, height)
        d = _COMPACT_IDLE_D.get(short, round(short * _COMPACT_IDLE_FRACTION))
        inset = max(2, round(d * 4 / 46))
    else:
        d = button_d(metrics)
        inset = corner_inset(metrics)
    c = inset + d / 2
    rect = circle(c, c, d)
    reach = _inside(_grown(rect, metrics.touch_min_px), width, height)
    wifi_h = round(d * WIFI_HEIGHT_FRACTION)
    wifi_w = round(wifi_h * 1.3)
    wx = width - inset - d / 2
    wifi = (round(wx - wifi_w / 2), round(c - wifi_h / 2), round(wx - wifi_w / 2) + wifi_w, round(c - wifi_h / 2) + wifi_h)
    return IdleButtons(Placed(rect, reach), wifi)


# ---- list screens (and the hint and speaker detail headers) -----------------

class ListHeader(NamedTuple):
    close: Placed       # round close button, top left
    title: Rect         # the title's text box, between close and the up/down button
    updown: Rect        # the stretched up/down button, top right
    up: Placed          # its left half (previous page)
    down: Placed        # its right half (next page)
    divider_x: int
    up_cx: float        # the up chevron's centre
    down_cx: float
    card_top: int       # where the content card starts below the header


def close_circle(metrics: LayoutMetrics) -> Rect:
    """The round close button's circle, top left: the one place and size
    every round screen (lists, hints, speaker detail, PIN keypad, cards)
    draws it, a 40 px circle 4 px in from the panel's corner."""
    inset, d = corner_inset(metrics), px(metrics, 40)
    return circle(inset + d / 2, inset + d / 2, d)


def close_placed(metrics: LayoutMetrics, right: int, height: int) -> Placed:
    """The close button with its reach: the panel's corner out to *right*
    and down to *height*."""
    return Placed(close_circle(metrics), (0, 0, right, height))


def next_circle(width: int, metrics: LayoutMetrics) -> Rect:
    """The card's round next button: the close circle mirrored to the top
    right."""
    close = close_circle(metrics)
    return (width - close[2], close[1], width - close[0], close[3])


def list_header(width: int, metrics: LayoutMetrics) -> ListHeader:
    """The header the rich-tier lists, hints and speaker detail share: a
    40 px round close button, the title beside it and a 116 x 40 stretched
    up/down button at the right (its width and the title's gaps are spans),
    its chevrons 6 px in from the end-cap centres. Each control reaches the
    full header height."""
    inset, d = corner_inset(metrics), px(metrics, 40)
    close = close_circle(metrics)
    header_h = inset + d + px(metrics, 4)
    x1 = width - inset
    x0 = x1 - span(metrics, 116)
    updown = (x0, inset, x1, inset + d)
    mid = (x0 + x1) // 2
    r = d / 2
    return ListHeader(
        close=close_placed(metrics, close[2] + px(metrics, 6), header_h),
        title=(close[2] + span(metrics, 10), inset, x0 - span(metrics, 6), inset + d),
        updown=updown,
        up=Placed((x0, inset, mid, inset + d), (x0 - px(metrics, 6), 0, mid, header_h)),
        down=Placed((mid, inset, x1, inset + d), (mid, 0, width, header_h)),
        divider_x=mid,
        up_cx=x0 + r + px(metrics, 6),
        down_cx=x1 - r - px(metrics, 6),
        card_top=inset + d + px(metrics, 8),
    )


def list_rows(width: int, metrics: LayoutMetrics) -> tuple[Rect, Rect, tuple[Rect, ...]]:
    """The list card under the header and its rows: (card, row_h box, rows),
    metrics.rows_per_page rows of 44 px (reference) inside a card inset 6 px
    from the panel's sides."""
    header = list_header(width, metrics)
    x0, x1 = card_side(metrics), width - card_side(metrics)
    row_h = row_height(metrics)
    top = header.card_top
    count = metrics.rows_per_page
    rows = tuple((x0, top + i * row_h, x1, top + (i + 1) * row_h) for i in range(count))
    return (x0, top, x1, top + count * row_h), row_h, rows


# ---- speaker detail ---------------------------------------------------------

class OutputButtons(NamedTuple):
    header: ListHeader
    switch_row: Rect     # the one-row card holding the speaker's name and its switch
    down: Placed
    up: Placed
    track: tuple[int, int, int]   # (x0, x1, y): the level bar between the buttons
    caption: Rect        # "Volume" and the level above the track


def output_buttons(width: int, height: int, metrics: LayoutMetrics) -> OutputButtons:
    """The speaker detail page: the list header, the switch row card under
    it, and the volume row near the bottom: round minus and plus at the
    panel's sides with the level bar between them and its caption above."""
    header = list_header(width, metrics)
    x0, x1 = card_side(metrics), width - card_side(metrics)
    row = (x0, header.card_top, x1, header.card_top + row_height(metrics))
    d = button_d(metrics)
    cy = height - px(metrics, 62)
    left, right = x0 + d / 2, x1 - d / 2
    down = circle(left, cy, d)
    up = circle(right, cy, d)
    t0, t1 = down[2] + px(metrics, 12), up[0] - px(metrics, 12)
    caption = (t0, round(cy) - px(metrics, 34), t1, round(cy) - px(metrics, 10))
    reach_top = row[3] + px(metrics, 4)
    return OutputButtons(
        header=header, switch_row=row,
        down=Placed(down, (0, reach_top, width // 2 - metrics.margin, height)),
        up=Placed(up, (width // 2 + metrics.margin, reach_top, width, height)),
        track=(t0, t1, round(cy)), caption=caption,
    )


# ---- repeat and replaying ---------------------------------------------------

def repeat_capsule(width: int, height: int, metrics: LayoutMetrics) -> Placed:
    """The repeat page's one stretched button ("Repeat Play" and its
    switch), centred in the bottom band; it reaches the whole band. Its
    width follows the label's text (see text_unit), kept inside the panel."""
    d = button_d(metrics)
    w = min(round(196 * text_unit(metrics)), width - 2 * card_side(metrics))
    cy = height - metrics.band_h / 2
    x0, y0 = round(width / 2 - w / 2), round(cy - d / 2)
    return Placed((x0, y0, x0 + w, y0 + d), (0, height - metrics.band_h, width, height))


class ReplayingButtons(NamedTuple):
    restart: Placed
    stop: Placed
    readout: Rect        # the time, in a stretched readout between them or, when too wide for that, a row up


# The replaying time's widest reading and DejaVu Sans's advance of each of
# its characters as a fraction of the font size, for the touch side, which
# has no font: the drawing measures the real text; this decides whether the
# readout fits between the buttons.
_READOUT_WIDEST = "88:88 / 88:88"
_READOUT_ADVANCE = {":": 0.34, "/": 0.34, " ": 0.32}


def replaying_readout_width(metrics: LayoutMetrics) -> int:
    """The width the replaying time's readout needs: the widest reading at
    the body font, plus 8 px of padding each side."""
    em = sum(_READOUT_ADVANCE.get(ch, _DIGIT_ADVANCE) for ch in _READOUT_WIDEST)
    return round(em * metrics.font_body) + 2 * px(metrics, 8)


def replaying_buttons(width: int, height: int, metrics: LayoutMetrics) -> ReplayingButtons:
    """Restart and Stop just outside the bottom band's outer thirds' centres
    (10 px further out), with the time's readout filling the space between
    them less a 16 px gap either side. When the widest reading does not fit
    there, the readout is its own capsule centred a row up (its foot 8 px
    above the band) and Restart and Stop sit at the outer thirds' centres.
    Restart and Stop reach the outer thirds of the band."""
    d = button_d(metrics)
    band_y0 = height - metrics.band_h
    cy = band_y0 + metrics.band_h / 2
    out = span(metrics, 10)
    restart = _inside(circle(width / 6 - out, cy, d), width, height)
    stop = _inside(circle(5 * width / 6 + out, cy, d), width, height)
    gap = span(metrics, 16)
    readout = (restart[2] + gap, stop[1], stop[0] - gap, stop[3])
    need = replaying_readout_width(metrics)
    if readout[2] - readout[0] < need:
        restart = circle(width / 6, cy, d)
        stop = circle(5 * width / 6, cy, d)
        x0, y1 = round((width - need) / 2), band_y0 - px(metrics, 8)
        readout = (x0, y1 - d, x0 + need, y1)
    thirds = _split(width, metrics.margin, [1, 1, 1])
    return ReplayingButtons(
        restart=Placed(restart, (thirds[0][0], band_y0, thirds[0][1], height)),
        stop=Placed(stop, (thirds[2][0], band_y0, thirds[2][1], height)),
        readout=readout,
    )


# ---- warning and status cards -----------------------------------------------

class CardButtons(NamedTuple):
    card: Rect
    close: Placed
    next: Placed
    bell: Rect           # the severity bell's box, centred at the top of the card
    action: "Placed | None"
    foot: int            # where the card's text ends: above the action button, else the card's foot


def card_buttons(width: int, height: int, metrics: LayoutMetrics, *, action: bool) -> CardButtons:
    """A warning or status card filling the panel: a 40 px round close at
    the card's top left and a matching next button at its top right, the
    bell centred between them, and, when *action*, a wide stretched button
    along the bottom inside the card."""
    inset = corner_inset(metrics)
    d = button_d(metrics)
    act = None
    bottom = height - inset
    foot = bottom
    if action:
        margin = px(metrics, 8)
        a = (inset + margin, bottom - margin - d, width - inset - margin, bottom - margin)
        act = Placed(a, (0, a[1] - px(metrics, 4), width, height))
        foot = a[1] - px(metrics, 10)
    close = close_circle(metrics)
    nxt = next_circle(width, metrics)
    reach_h = close[3] + px(metrics, 8)
    side = px(metrics, 28)
    bell = (round(width / 2 - side / 2), px(metrics, 16), round(width / 2 - side / 2) + side, px(metrics, 16) + side)
    return CardButtons(
        card=panel_card(width, height, inset),
        close=close_placed(metrics, width // 3, reach_h),
        next=Placed(nxt, (width - width // 3, 0, width, reach_h)),
        bell=bell,
        action=act,
        foot=foot,
    )


# ---- PIN keypad -------------------------------------------------------------

# The card on the left: its right edge, and where its text sits (reference
# px): the instruction's band, the boxes' centre line and their size and
# gap, and the status line's band.
_KEYPAD_CARD_RIGHT = 160
_KEYPAD_INSTRUCTION_Y = (62, 112)
_KEYPAD_BOX_CY = 146
_KEYPAD_BOX_W, _KEYPAD_BOX_H, _KEYPAD_BOX_GAP = 28, 36, 6
_KEYPAD_STATUS_Y = (176, 222)
# The keys' grid on the right: the right column's centre in from the panel's
# right edge, the columns' pitch, the top row's centre and the rows' pitch.
_KEYPAD_RIGHT_CX = 26
_KEYPAD_COL_PITCH = 54
_KEYPAD_TOP_CY = 31
_KEYPAD_ROW_PITCH = 58


def keypad_fits(metrics: LayoutMetrics) -> bool:
    """Whether the keypad's card and grid, both laid out in 320 reference
    px of width, fit this panel without overlapping."""
    return metrics.round_buttons and metrics.width >= px(metrics, _REFERENCE_WIDTH_PX)


class Keypad(NamedTuple):
    card: Rect          # the card on the left: title, instruction, boxes and status line
    close: Placed       # the list header's round close, top left
    title: Rect         # the title's text box, right of the close
    instruction: Rect   # the instruction's box, wrapped and centred
    status: Rect        # the status line's box under the digit boxes
    keys: tuple[tuple[str, Placed], ...]   # (key, its circle and cell), as PIN_KEYS orders them


def keypad_buttons(width: int, height: int, metrics: LayoutMetrics) -> Keypad:
    """The PIN keypad: a card down the left holding the title beside the
    list header's round close, the instruction, the digit boxes and a status
    line; on the right a three by four grid of round keys (the tier's round
    button), each reaching its whole cell, the cells meeting halfway between
    the keys and running to the panel's edges and the card."""
    d = button_d(metrics)
    side = card_side(metrics)
    card = (side, side, px(metrics, _KEYPAD_CARD_RIGHT), height - side)
    close = list_header(width, metrics).close
    cols = tuple(width - px(metrics, _KEYPAD_RIGHT_CX + _KEYPAD_COL_PITCH * (2 - c)) for c in range(3))
    rows = tuple(px(metrics, _KEYPAD_TOP_CY + _KEYPAD_ROW_PITCH * r) for r in range(4))
    col_edges = (card[2] + px(metrics, 2), *((a + b) // 2 for a, b in zip(cols, cols[1:])), width)
    row_edges = (0, *((a + b) // 2 for a, b in zip(rows, rows[1:])), height)
    keys = tuple(
        (key, Placed(circle(cols[i % 3], rows[i // 3], d),
                     (col_edges[i % 3], row_edges[i // 3], col_edges[i % 3 + 1], row_edges[i // 3 + 1])))
        for i, key in enumerate(PIN_KEYS)
    )
    return Keypad(
        card=card,
        close=close,
        title=(close.rect[2] + px(metrics, 8), close.rect[1], card[2] - px(metrics, 6), close.rect[3]),
        instruction=(card[0] + px(metrics, 12), px(metrics, _KEYPAD_INSTRUCTION_Y[0]),
                     card[2] - px(metrics, 12), px(metrics, _KEYPAD_INSTRUCTION_Y[1])),
        status=(card[0] + px(metrics, 10), px(metrics, _KEYPAD_STATUS_Y[0]),
                card[2] - px(metrics, 10), px(metrics, _KEYPAD_STATUS_Y[1])),
        keys=keys,
    )


def keypad_boxes(card: Rect, length: int, metrics: LayoutMetrics) -> tuple[Rect, ...]:
    """The keypad's *length* digit boxes, side by side and centred in *card*
    on the boxes' line."""
    w, h, gap = px(metrics, _KEYPAD_BOX_W), px(metrics, _KEYPAD_BOX_H), px(metrics, _KEYPAD_BOX_GAP)
    cy = px(metrics, _KEYPAD_BOX_CY)
    x = (card[0] + card[2]) // 2 - (length * w + (length - 1) * gap) // 2
    return tuple((x + i * (w + gap), cy - h // 2, x + i * (w + gap) + w, cy + h // 2) for i in range(length))


# ---- the top band's warning bell --------------------------------------------

# On the round tiers the bell sits in the top band just left of the volume
# readout's speaker icon, this far from it, at this share of the band.
BAND_BELL_GAP = 9
_BAND_BELL_SIDE_FRACTION = 0.6
# DejaVu Sans's digit advance as a fraction of the font size, for the touch
# side, which has no font: where the speaker icon lands for a readout of
# each width.
_DIGIT_ADVANCE = 0.64


def band_bell_box(x_icon: int, cluster: Rect, metrics: LayoutMetrics) -> Rect:
    """The bell's box, drawn just left of a speaker icon whose left edge is
    *x_icon*, centred on the icon (the volume cluster's centre line)."""
    side = round(metrics.band_h * _BAND_BELL_SIDE_FRACTION)
    x1 = x_icon - px(metrics, BAND_BELL_GAP)
    cy = (cluster[1] + cluster[3]) // 2
    return (x1 - side, cy - side // 2, x1, cy - side // 2 + side)


def band_bell_slot(cluster: Rect, metrics: LayoutMetrics) -> Rect:
    """The top band's bell zone on the round tiers: every place the bell
    can be drawn, from beside a three-digit readout to beside a bare icon,
    the band's full height. The drawing measures the digits; this estimates
    them, so it spans the whole range rather than guess one width."""
    def x_icon(digits: int) -> int:
        text_w = round(digits * _DIGIT_ADVANCE * metrics.font_readout)
        gap = metrics.icon_gap if digits else 0
        return cluster[2] - metrics.pad - text_w - gap - metrics.icon
    return (band_bell_box(x_icon(3), cluster, metrics)[0], 0,
            band_bell_box(x_icon(0), cluster, metrics)[2], metrics.band_h)
