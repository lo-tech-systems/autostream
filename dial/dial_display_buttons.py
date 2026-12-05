"""dial_display_buttons.py -- the round and stretched buttons of the rich and
large tiers, in a familiar mobile style.

Every button on those tiers is a Button (dial_display_views) and is drawn
here, by draw_button(), so the look lives in one place: see-through grey
glass, a soft shade (light at the top fading out by the middle, dark growing
to the bottom), a thin ring brighter at the top and bottom than at the
sides, and a half-pixel black trace just outside the ring. A press lights the
glass and flips the shade; the mute/pause alert fills it red; a faded button
(a speaker's volume while it is off) scales everything down together. A
readout (the replay time) is a Button with only a text face and no touch
zone: it is drawn exactly the same way.

The chrome (everything but the faces) comes from a memoised RGBA tile per
shape, size and state, painted at the tier's supersample factor and reduced
with LANCZOS, then alpha-composited over the frame. Every step is alpha-over,
so a frame of buttons stays linear in the pixels behind it: the reveal
slide's layers and the alert pulse's two-end blend (see the compositor) hold
for buttons as for everything else.

buttons_for() is the one place a screen's button specs meet the pressed
zone the touch side reported, so no screen builds its own press logic.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import functools
from typing import NamedTuple

import numpy as np
from PIL import Image, ImageDraw

from dial_display_draw import _draw_glyph, _draw_text_safe, _load_font, _text_size
from dial_display_palette import (
    ALERT_RGB,
    BUTTON_ALERT_ALPHA_HIGH,
    BUTTON_DIVIDER_RGBA,
    BUTTON_FILL_RGBA,
    BUTTON_PRESSED_FILL_RGBA,
    BUTTON_RING_ALPHA,
    BUTTON_SHADE_BOTTOM_ALPHA,
    BUTTON_SHADE_TOP_ALPHA,
    BUTTON_TRACE_RGB,
    BUTTON_UNLIT_ALPHA,
    GLYPH_RGB,
)
from dial_display_views import SHAPE_CAPSULE, Button, ButtonFace
from dial_layout_metrics import LayoutMetrics

_LANCZOS = Image.Resampling.LANCZOS

# The trace sits this far outside the shape (in panel pixels), so a tile
# carries this margin on every side.
_TRACE_PX = 0.5
_TILE_PAD = 1
# A glyph face's box, as a fraction of the button's height, unless the face
# gives its own size.
_GLYPH_FRACTION = 0.9
# Alert and opacity are quantised for the tile cache: two pulse ends and a
# handful of fades are all a screen ever asks for, but a stray float must
# never grow the cache without bound.
_LEVELS = 64


class ButtonSpec(NamedTuple):
    """One button a screen offers, before the press is known: the Button to
    draw and the (zone, index) whose press lights it. A stretched button
    with segments that act separately lists one (zone, index, span) per
    segment in *segments*; the press then lights only that segment."""

    button: Button
    zone: object = None
    index: "int | None" = None
    segments: tuple = ()


def buttons_for(specs, pressed_zone, pressed_index=None) -> tuple[Button, ...]:
    """The Buttons to draw for *specs* with (pressed_zone, pressed_index)
    pressed: the matching button, or the matching segment of a stretched
    one, gets its pressed look; every other button is drawn as given."""
    out = []
    for spec in specs:
        button = spec.button
        if pressed_zone is not None:
            if spec.zone == pressed_zone and spec.index == pressed_index:
                button = dataclasses.replace(button, pressed=True)
            else:
                for zone, index, span in spec.segments:
                    if zone == pressed_zone and index == pressed_index:
                        button = dataclasses.replace(button, pressed_span=span)
                        break
        out.append(button)
    return tuple(out)


def _quantise(value: float) -> int:
    return max(0, min(_LEVELS, round(value * _LEVELS)))


def _shape_mask(size, box, radius, ss):
    """An L mask of a circle or capsule *box* (x0, y0, x1, y1 at tile scale)
    with end-cap *radius*."""
    mask = Image.new("L", size, 0)
    d = ImageDraw.Draw(mask)
    x0, y0, x1, y1 = box
    if x1 - x0 <= 2 * radius + 1:
        d.ellipse(box, fill=255)
    else:
        d.ellipse((x0, y0, x0 + 2 * radius, y1), fill=255)
        d.ellipse((x1 - 2 * radius, y0, x1, y1), fill=255)
        d.rectangle((x0 + radius, y0, x1 - radius, y1), fill=255)
    return mask


def _ring_weight(size, box, radius) -> np.ndarray:
    """Per pixel, how bright the ring is there: +1 at the top and bottom,
    -1 at the sides, following -cos(2 theta) round each end cap, where
    theta is the angle from that cap's centre; along a capsule's straight
    run the ring is at the top or bottom, so +1."""
    w, h = size
    x0, y0, x1, y1 = box
    ys, xs = np.mgrid[0:h, 0:w].astype(np.float32) + 0.5
    cy = (y0 + y1) / 2
    cxl, cxr = x0 + radius, x1 - radius
    cx = np.clip(xs, cxl, cxr)
    theta = np.arctan2(ys - cy, xs - cx)
    straight = (xs > cxl) & (xs < cxr)
    return np.where(straight, 1.0, -np.cos(2 * theta)).astype(np.float32)


@functools.lru_cache(maxsize=64)
def _button_tile(
    shape: str, w: int, h: int, ss: int, pressed: bool, span: "tuple[int, int] | None",
    alert_q: int, opacity_q: int, dividers: tuple,
) -> Image.Image:
    """The chrome of one button, (w + 2 * _TILE_PAD) x (h + 2 * _TILE_PAD),
    the shape's box offset by _TILE_PAD. *span* (tile-local x, unpadded)
    limits the pressed look to one segment; *dividers* are tile-local x
    positions. A pure function of its arguments, memoised like
    _glyph_tile()."""
    pad = _TILE_PAD
    size = ((w + 2 * pad) * ss, (h + 2 * pad) * ss)
    box = (pad * ss, pad * ss, (pad + w) * ss, (pad + h) * ss)
    radius = h * ss / 2 if shape == SHAPE_CAPSULE else min(w, h) * ss / 2
    opacity = opacity_q / _LEVELS
    tile = Image.new("RGBA", size, (0, 0, 0, 0))

    def over(rgb, alpha_mask: np.ndarray):
        a = np.clip(alpha_mask * opacity, 0, 255).astype(np.uint8)
        layer = Image.new("RGBA", size, rgb + (0,))
        layer.putalpha(Image.fromarray(a, "L"))
        tile.alpha_composite(layer)

    inner = np.asarray(_shape_mask(size, box, radius, ss), dtype=np.float32) / 255
    t = round(_TRACE_PX * ss)
    outer_box = (box[0] - t, box[1] - t, box[2] + t, box[3] + t)
    outer = np.asarray(_shape_mask(size, outer_box, radius + t, ss), dtype=np.float32) / 255
    # The trace: the ring of the shape grown by half a pixel, solid black.
    over(BUTTON_TRACE_RGB, np.clip(outer - inner, 0, 1) * 255)
    # The glass, and the pressed segment's brighter glass.
    lit = np.zeros(inner.shape, dtype=np.float32)
    if pressed:
        lit[:] = 1
    elif span is not None:
        lit[:, (pad + span[0]) * ss:(pad + span[1]) * ss] = 1
    fill = BUTTON_FILL_RGBA
    over(fill[:3], inner * (1 - lit) * fill[3])
    pressed_fill = BUTTON_PRESSED_FILL_RGBA
    over(pressed_fill[:3], inner * lit * pressed_fill[3])
    # The alert: red glass under the shade, ring and faces.
    if alert_q:
        over(ALERT_RGB, inner * (alert_q / _LEVELS) * BUTTON_ALERT_ALPHA_HIGH)
    # The soft shade: white at the top fading out by the middle, black
    # growing to the bottom; flipped (dark at the top) where pressed.
    rows = np.linspace(0.0, 1.0, box[3] - box[1], dtype=np.float32)
    light = np.clip(1 - rows / 0.5, 0, 1) * BUTTON_SHADE_TOP_ALPHA          # top half, fading down
    dark = np.clip((rows - 0.5) / 0.5, 0, 1) * BUTTON_SHADE_BOTTOM_ALPHA    # bottom half, growing down
    white = np.zeros(inner.shape, dtype=np.float32)
    black = np.zeros(inner.shape, dtype=np.float32)
    white[box[1]:box[3], :] = (light[:, None] * (1 - lit[box[1]:box[3], :])
                               + light[::-1, None] * lit[box[1]:box[3], :])
    black[box[1]:box[3], :] = (dark[:, None] * (1 - lit[box[1]:box[3], :])
                               + dark[::-1, None] * lit[box[1]:box[3], :])
    over((255, 255, 255), inner * white)
    over((0, 0, 0), inner * black)
    # The ring: one pixel inside the edge, white, then brightened at the top
    # and bottom and darkened at the sides.
    in_box = (box[0] + ss, box[1] + ss, box[2] - ss, box[3] - ss)
    ring = np.clip(inner - np.asarray(_shape_mask(size, in_box, max(1, radius - ss), ss),
                                      dtype=np.float32) / 255, 0, 1)
    over((255, 255, 255), ring * BUTTON_RING_ALPHA)
    weight = _ring_weight(size, box, radius)
    over((255, 255, 255), ring * np.clip(weight, 0, 1) * BUTTON_RING_ALPHA)
    over((0, 0, 0), ring * np.clip(-weight, 0, 1) * BUTTON_RING_ALPHA)
    # Segment dividers: thin lines inset from the top and bottom.
    if dividers:
        layer = Image.new("RGBA", size, (0, 0, 0, 0))
        d = ImageDraw.Draw(layer)
        inset = round(h * ss * 0.22)
        rgba = BUTTON_DIVIDER_RGBA[:3] + (round(BUTTON_DIVIDER_RGBA[3] * opacity),)
        for x in dividers:
            xs = (pad + x) * ss
            d.line([(xs, box[1] + inset), (xs, box[3] - inset)], fill=rgba, width=ss)
        tile.alpha_composite(layer)
    return tile.resize((w + 2 * pad, h + 2 * pad), _LANCZOS)


def draw_button(img: Image.Image, button: Button, metrics: LayoutMetrics) -> None:
    """Draw *button* onto *img* in place: its chrome tile, then its faces.
    Never raises: a Pillow failure leaves the frame as it was for that
    button, the same discipline as every other drawing step."""
    x0, y0, x1, y1 = button.rect
    w, h = x1 - x0, y1 - y0
    if w <= 0 or h <= 0 or button.opacity <= 0.0:
        return
    try:
        span = None
        if button.pressed_span is not None:
            span = (button.pressed_span[0] - x0, button.pressed_span[1] - x0)
        tile = _button_tile(
            button.shape, w, h, metrics.supersample, button.pressed, span,
            _quantise(button.alert), _quantise(button.opacity),
            tuple(x - x0 for x in button.dividers),
        )
        _composite(img, tile, x0 - _TILE_PAD, y0 - _TILE_PAD)
    except Exception:
        return
    for face in button.faces:
        _draw_face(img, button, face, metrics)


def _composite(img: Image.Image, tile: Image.Image, x: int, y: int) -> None:
    """Alpha-composite *tile* onto *img* at (x, y), clipped to the frame."""
    cx0, cy0 = max(0, x), max(0, y)
    cx1, cy1 = min(img.width, x + tile.width), min(img.height, y + tile.height)
    if cx0 >= cx1 or cy0 >= cy1:
        return
    part = tile.crop((cx0 - x, cy0 - y, cx1 - x, cy1 - y))
    region = img.crop((cx0, cy0, cx1, cy1)).convert("RGBA")
    img.paste(Image.alpha_composite(region, part).convert("RGB"), (cx0, cy0))


def face_alpha(face: ButtonFace, button: Button) -> float:
    """A face's opacity: its own alpha, faded when unlit, times the
    button's own opacity."""
    return face.alpha * (1.0 if face.lit else BUTTON_UNLIT_ALPHA) * button.opacity


def _draw_face(img: Image.Image, button: Button, face: ButtonFace, metrics: LayoutMetrics) -> None:
    x0, y0, x1, y1 = button.rect
    h = y1 - y0
    cx = face.centre_x if face.centre_x is not None else (x0 + x1) / 2
    cy = (y0 + y1) / 2
    alpha = face_alpha(face, button)
    if face.glyph is not None:
        side = face.size or round(h * _GLYPH_FRACTION)
        width = round(side * face.aspect)
        box = (round(cx - width / 2), round(cy - side / 2), round(cx - width / 2) + width, round(cy - side / 2) + side)
        _draw_glyph(img, box, face.glyph, *face.params, supersample=metrics.supersample, alpha=alpha)
    elif face.text:
        draw_text_face(img, face.text, cx, cy, face.size or metrics.font_body, alpha, left=face.align_left)


def draw_text_face(img: Image.Image, text: str, cx: float, cy: float, size: int, alpha: float,
                   color=GLYPH_RGB, left: bool = False) -> None:
    """*text* centred on (cx, cy), or starting at cx when *left*, at
    *alpha*, drawn on its own layer and composited (alpha-over, so it stays
    linear in what is behind it)."""
    font = _load_font(size)
    if font is None or alpha <= 0.0 or not text:
        return
    measured = _text_size(ImageDraw.Draw(img), text, font)
    if measured is None:
        return
    tw, th, (bx, top, _, _) = measured
    x, y = (round(cx) if left else round(cx - tw / 2)), round(cy - th / 2)
    layer = Image.new("RGBA", (tw + 2, th + 2), (0, 0, 0, 0))
    _draw_text_safe(ImageDraw.Draw(layer), (1 - bx, 1 - top), text, font,
                    fill=tuple(color) + (round(255 * alpha),))
    try:
        _composite(img, layer, x - 1, y - 1)
    except Exception:
        pass
