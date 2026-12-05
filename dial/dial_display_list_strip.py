"""dial_display_list_strip.py -- a round-tier list caught mid-scroll.

While a list scrolls, its rows slide through the card a few pixels a frame.
Rather than compose every frame in full, the screen without its rows (the
ground, the header and the empty card, with no separators while it moves)
is composed once, and every row of the list is drawn once into a tall
strip, twice: over black and over white. From the two, each pixel's own
light (add) and how much of whatever is behind it shows through (keep) are
known, as the reveal slide's layers are. A frame is then the static screen
with a card-high window of the strip laid over the card,
add + keep * behind / 255, through the card's rounded corners. Both are
memoised, so a frame is numpy arithmetic on the card's pixels only, and the
panel's change-region transmit sends only what moved.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses

import numpy as np
from PIL import Image

import dial_button_layout as bl
from dial_display_palette import ROW_HIGHLIGHT_ALPHA, ROW_HIGHLIGHT_RGB
from dial_display_render_round import _CARD_RADIUS, _draw_row, _over, _rounded_mask

_strip_memo = None    # (key, add, keep)
_static_memo = None   # (key, ground, image, behind, mask)


def _card_and_rows(width: int, metrics):
    """(card rect a full page tall, row height, rows per page)."""
    card, row_h, rows = bl.list_rows(width, metrics)
    return (card[0], card[1], card[2], rows[-1][3]), row_h, len(rows)


def _strip(rows: tuple, metrics, plays: bool, width: int, row_h: int):
    """Every row drawn top to bottom as (add, keep) uint16 arrays."""
    global _strip_memo
    key = (rows, metrics.width, metrics.height, plays, width, row_h)
    memo = _strip_memo
    if memo is not None and memo[0] == key:
        return memo[1], memo[2]
    over = []
    for bg in ((0, 0, 0), (255, 255, 255)):
        img = Image.new("RGB", (width, len(rows) * row_h), bg)
        for i, row in enumerate(rows):
            rect = (0, i * row_h, width, (i + 1) * row_h)
            if len(row) > 1 and row[1]:
                _over(img, rect, ROW_HIGHLIGHT_RGB, ROW_HIGHLIGHT_ALPHA)
            _draw_row(img, metrics, rect, row, plays)
        over.append(np.asarray(img, dtype=np.uint16))
    black, white = over
    add, keep = black, white - black
    _strip_memo = (key, add, keep)
    return add, keep


def _static(state, metrics, ground, card, per: int, list_frame, compose):
    """The screen without its rows, as an image, the card's pixels as a
    uint16 array, and the card's rounded mask as one too."""
    global _static_memo
    key = (state.title, state.has_prev, state.has_next, state.pressed, state.plain_background,
           metrics.width, metrics.height, card)
    memo = _static_memo
    if memo is not None and memo[0] == key and memo[1] is ground:
        return memo[2], memo[3], memo[4]
    # A header button's press stays lit; a row's (it carries an index) has no
    # row to light on the empty card.
    pressed = state.pressed if state.pressed is None or state.pressed[1] is None else None
    empty = dataclasses.replace(state, rows=(("", False),) * per, scroll=None, pressed=pressed)
    frame = list_frame(empty, ground)
    frame = dataclasses.replace(frame, body=dataclasses.replace(frame.body, separators=False))
    image = compose(frame)
    behind = np.asarray(image, dtype=np.uint16)[card[1]:card[3], card[0]:card[2]]
    mask = np.asarray(_rounded_mask(card[2] - card[0], card[3] - card[1], bl.px(metrics, _CARD_RADIUS)),
                      dtype=np.uint16)[..., None]
    _static_memo = (key, ground, image, behind, mask)
    return image, behind, mask


def scrolling_frame(state, metrics, ground, list_frame, compose) -> "Image.Image | None":
    """The list *state* drawn mid-scroll at state.scroll.pos rows from its
    top, unfinished (no rotate or colour order yet). *list_frame*(state,
    ground) builds the list's Frame and *compose*(frame) composes it over
    the ground, so the static screen is the compositor's own. None when the
    list does not fill the card (it cannot scroll), and the caller draws it
    settled."""
    card, row_h, per = _card_and_rows(metrics.width, metrics)
    rows = state.scroll.rows
    if len(rows) <= per:
        return None
    image, behind, mask = _static(state, metrics, ground, card, per, list_frame, compose)
    add, keep = _strip(rows, metrics, state.row_plays, card[2] - card[0], row_h)
    height = card[3] - card[1]
    offset = min(max(0, round(state.scroll.pos * row_h)), add.shape[0] - height)
    window = add[offset:offset + height] + keep[offset:offset + height] * behind // 255
    out = (window * mask + behind * (255 - mask)) // 255
    frame = image.copy()
    frame.paste(Image.fromarray(out.astype(np.uint8), "RGB"), card[:2])
    return frame


def reset() -> None:
    """Drop the memoised strip and static screen (test hook, with the other caches)."""
    global _strip_memo, _static_memo
    _strip_memo = None
    _static_memo = None
