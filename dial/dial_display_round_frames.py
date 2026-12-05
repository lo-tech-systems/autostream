"""dial_display_round_frames.py -- the round tiers' frame builders (small,
medium and large layouts): each screen's state turned into a Frame whose
controls are round and stretched buttons in a familiar mobile style.

The compositor picks these over the compact tier's builders, once per
screen, whenever the metrics say the tier draws round buttons
(LayoutMetrics.round_buttons). Every button comes from dial_button_layout (where it
sits, the same rects the touch tables hit-test) and buttons_for() (whether
the touch side reports it pressed); a button draws its own press, so these
frames list no pressed rect for one.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses

from PIL import Image, ImageDraw, ImageFilter

import dial_button_layout as bl
from dial_display_buttons import ButtonSpec, buttons_for, draw_button
from dial_display_draw import (
    GLYPH_BELL,
    GLYPH_CHEVRON,
    GLYPH_COG,
    GLYPH_CROSS,
    GLYPH_MINUS,
    GLYPH_MUTE,
    GLYPH_PAUSE,
    GLYPH_PLUS,
    GLYPH_RESTART,
    GLYPH_STOP,
    GLYPH_SWITCH,
    SWITCH_ASPECT,
    _load_font,
    _text_size,
)
from dial_display_palette import ALERT_ALPHA_LOW, GLYPH_RGB, SPEAKER_OFF_OPACITY
from dial_display_render import eq_steps_open
from dial_display_views import (
    BG_BASE,
    DEFAULT_LIST_LOOK,
    BG_CHASSIS,
    BODY_EQ_TRACKS,
    BODY_CARD,
    BODY_IDLE_WIFI,
    BODY_LIST_CARD,
    BODY_NONE,
    BODY_MESSAGE_CARD,
    BODY_NOW_PLAYING,
    BODY_PIN_CARD,
    BODY_SPEAKER_CARD,
    BODY_STATUS_CARD,
    SHAPE_CAPSULE,
    SHAPE_CIRCLE,
    Body,
    Button,
    ButtonFace,
    Frame,
    EqViewState,
    Header,
    InfoValueView,
    ListState,
    OutputViewState,
    OverlayState,
    PinViewState,
    RepeatViewState,
    WarningView,
)
from dial_layout_metrics import LayoutMetrics
from dial_touch_layout import eq_layout_for, idle_layout_for
from dial_warning_page import ROLE_ACTION, ROLE_CLOSE, ROLE_NEXT, role_of
from dial_touch_zones import PIN_DELETE_KEY, PIN_KEY_ZONES, PIN_OK_KEY, Rect, TouchZone

# The alert's see-through end, as a fraction of the solid red glass: the
# same share of solid the compact tier's alert wash has at its low end.
_ALERT_LOW = ALERT_ALPHA_LOW / 255

# The playing screen's buttons, left to right, and the zone each acts for.
_PLAYING_ZONES = (TouchZone.MUTE, TouchZone.DOWN, TouchZone.UP)


def playing_specs(overlay: OverlayState, width: int, height: int, metrics: LayoutMetrics) -> tuple[ButtonSpec, ...]:
    """Mute (pause while everything playing is paused), minus and plus, in
    the bottom band's thirds. The mute button's glass fills red while muted
    or paused (the compositor's pulse fades it)."""
    mute, down, up = bl.playing_buttons(width, height, metrics)
    return (
        ButtonSpec(Button(SHAPE_CIRCLE, mute.rect, faces=(ButtonFace(glyph=GLYPH_PAUSE if overlay.paused else GLYPH_MUTE),),
                          alert=1.0 if overlay.alert else 0.0), TouchZone.MUTE),
        ButtonSpec(Button(SHAPE_CIRCLE, down.rect, faces=(ButtonFace(glyph=GLYPH_MINUS),)), TouchZone.DOWN),
        ButtonSpec(Button(SHAPE_CIRCLE, up.rect, faces=(ButtonFace(glyph=GLYPH_PLUS),)), TouchZone.UP),
    )


def playing_frame(overlay: OverlayState, width: int, height: int, metrics: LayoutMetrics, top_pressed) -> Frame:
    """The now-playing screen: the dimmed top band as on every tier, the
    title lines over the artwork, and round mute, minus and plus floating
    over the artwork in the bottom band (which is no longer dimmed: the
    reveal slide moves the buttons alone). *top_pressed* are the pressed
    rects of the top band's own controls, which are not buttons."""
    pressed_zone = overlay.pressed
    return Frame(
        background=BG_BASE,
        dim_top=True,
        pressed=() if pressed_zone in _PLAYING_ZONES else top_pressed,
        header=Header(
            name=overlay.name, volume=overlay.volume,
            dots_filled=0 if overlay.dots else None,
            dots_count=3 if overlay.eq_pages else 2, bell=overlay.bell,
        ),
        body=Body(BODY_NOW_PLAYING, title=overlay.title, artist=overlay.artist, album=overlay.album),
        buttons=buttons_for(playing_specs(overlay, width, height, metrics), pressed_zone),
    )


_EQ_ZONES = (TouchZone.EQ_BASS_DOWN, TouchZone.EQ_BASS_UP, TouchZone.EQ_TREBLE_DOWN, TouchZone.EQ_TREBLE_UP)


def eq_frame(state: EqViewState, width: int, height: int, metrics: LayoutMetrics, top_pressed,
             ground=None) -> Frame:
    """The bass and treble page: the shared top band, each bar's caption
    and track level with its round minus and plus, which fade while the
    value has not loaded or at the range's limit. *ground* is the image
    behind it (the blurred, dimmed artwork) or None for a plain chassis."""
    layout = eq_layout_for(width, height, metrics=metrics)
    specs = []
    for bar, value, (down_zone, up_zone) in (
        (layout.bass, state.bass_db, _EQ_ZONES[:2]), (layout.treble, state.treble_db, _EQ_ZONES[2:]),
    ):
        can_down, can_up = eq_steps_open(value)
        specs.append(ButtonSpec(Button(SHAPE_CIRCLE, bl.eq_button(bar.down, metrics),
                                       faces=(ButtonFace(glyph=GLYPH_MINUS, lit=can_down),)), down_zone))
        specs.append(ButtonSpec(Button(SHAPE_CIRCLE, bl.eq_button(bar.up, metrics),
                                       faces=(ButtonFace(glyph=GLYPH_PLUS, lit=can_up),)), up_zone))
    return Frame(
        background=BG_BASE if ground is not None else BG_CHASSIS,
        dim_top=True,
        pressed=() if state.pressed in _EQ_ZONES else top_pressed,
        header=Header(name=state.name, volume=state.volume, dots_filled=2, dots_count=3, bell=state.bell),
        body=Body(BODY_EQ_TRACKS, bass_db=state.bass_db, treble_db=state.treble_db),
        buttons=buttons_for(specs, state.pressed),
    )


# The idle bell's pulse fades its glyph (never its button) to this opacity
# at the see-through end.
_IDLE_BELL_LOW = 0.4


def idle_frame(width: int, height: int, metrics: LayoutMetrics, *, wifi_bars: int, wifi_style: str,
               bell, pressed=None) -> Frame:
    """The idle screen on the tiers with round buttons (rich, large and
    compact): the logo with one round button top left, the settings cog or
    the bell in its place while there is a warning, and the Wi-Fi glyph
    bare top right."""
    layout = idle_layout_for(width, height, metrics=metrics)
    corner = layout.corner
    d = corner[2] - corner[0]
    if bell is None:
        spec = ButtonSpec(Button(SHAPE_CIRCLE, corner, faces=(ButtonFace(glyph=GLYPH_COG, size=d),)),
                          TouchZone.IDLE_SETTINGS)
    else:
        face = ButtonFace(glyph=GLYPH_BELL, params=(bell.severity, bell.count), size=round(d * 0.66))
        spec = ButtonSpec(Button(SHAPE_CIRCLE, corner, faces=(face,)), TouchZone.IDLE_BELL)
    return Frame(
        background=BG_BASE,
        body=Body(BODY_IDLE_WIFI, wifi_bars=wifi_bars, wifi_style=wifi_style),
        buttons=buttons_for((spec,), pressed),
    )


def idle_bell_ends(frame: Frame, width: int, height: int, metrics: LayoutMetrics) -> "tuple[Rect, Frame]":
    """The region the idle bell's pulse changes (its button), and *frame*
    with the bell's glyph at the pulse's see-through end."""
    corner = idle_layout_for(width, height, metrics=metrics).corner
    cell = (max(0, corner[0] - 1), max(0, corner[1] - 1), min(width, corner[2] + 1), min(height, corner[3] + 1))
    low = dataclasses.replace(frame, buttons=tuple(
        dataclasses.replace(b, faces=tuple(dataclasses.replace(f, alpha=_IDLE_BELL_LOW) for f in b.faces))
        for b in frame.buttons
    ))
    return cell, low


# The header's glyphs as a share of its 40 px controls' height: the close
# cross, and the up/down chevrons.
_CROSS_FRACTION = 0.6
_CHEVRON_FRACTION = 0.5


def list_frame(state: ListState, width: int, height: int, metrics: LayoutMetrics, ground,
               card_alpha: int = DEFAULT_LIST_LOOK.card_alpha) -> Frame:
    """A list (appliances, speakers, replay picker, info): the header's
    round close, title and stretched up/down button over the page's rows in
    a card. *ground* is the panel-sized image behind it (the blurred,
    dimmed artwork) or None for a plain chassis (the info page)."""
    header = bl.list_header(width, metrics)
    zone, index = state.pressed if state.pressed is not None else (None, None)
    side = round(header.close.rect[3] - header.close.rect[1])
    chevron, cross = round(side * _CHEVRON_FRACTION), round(side * _CROSS_FRACTION)
    specs = (
        ButtonSpec(Button(SHAPE_CIRCLE, header.close.rect, faces=(ButtonFace(glyph=GLYPH_CROSS, size=cross),)),
                   TouchZone.LIST_BACK),
        ButtonSpec(
            Button(SHAPE_CAPSULE, header.updown, dividers=(header.divider_x,), faces=(
                ButtonFace(glyph=GLYPH_CHEVRON, params=("up", True), centre_x=header.up_cx, size=chevron,
                           lit=state.has_prev),
                ButtonFace(glyph=GLYPH_CHEVRON, params=("down", True), centre_x=header.down_cx, size=chevron,
                           lit=state.has_next),
            )),
            segments=((TouchZone.LIST_UP, None, (header.up.rect[0], header.up.rect[2])),
                      (TouchZone.LIST_DOWN, None, (header.down.rect[0], header.down.rect[2]))),
        ),
    )
    return Frame(
        background=BG_BASE if ground is not None else BG_CHASSIS,
        body=Body(BODY_LIST_CARD, rows=state.rows, title=state.title or "", mark=state.row_mark,
                  pressed_index=index if zone == TouchZone.LIST_ROW else None,
                  card_alpha=card_alpha if ground is not None else None),
        buttons=buttons_for(specs, zone, index),
    )


def hint_frame(view: InfoValueView, width: int, height: int, metrics: LayoutMetrics, pressed=None) -> Frame:
    """A hint (not authorised, pair in Autostream): the list header's round
    close and the hint's title over its message in a card."""
    header = bl.list_header(width, metrics)
    side = round(header.close.rect[3] - header.close.rect[1])
    spec = ButtonSpec(Button(SHAPE_CIRCLE, header.close.rect,
                             faces=(ButtonFace(glyph=GLYPH_CROSS, size=round(side * _CROSS_FRACTION)),)),
                      TouchZone.LIST_BACK)
    return Frame(
        background=BG_CHASSIS,
        body=Body(BODY_MESSAGE_CARD, title=view.label, line=view.value),
        buttons=buttons_for((spec,), pressed),
    )


# The list ground: the artwork blurred this far (reference px) and dimmed
# this much toward black. Memoised per base image, as the reveal's shrunk
# base is, so a press flash or a page turn never blurs again. The blur's
# radius follows the metrics, so they are part of the key.
_GROUND_BLUR = 16
_ground_memo: "tuple | None" = None


def list_ground(base, width: int, height: int, metrics: LayoutMetrics,
                dim: float = DEFAULT_LIST_LOOK.ground_dim):
    """*base* (the panel-sized artwork or logo) blurred and darkened by *dim*
    (0 none, 1 black), as the list's quiet ground; None when there is no
    base."""
    global _ground_memo
    if base is None:
        return None
    memo = _ground_memo
    if memo is not None and memo[0] is base and memo[1] == (width, height, dim, metrics):
        return memo[2]
    try:
        img = base.convert("RGB")
        if img.size != (width, height):
            img = img.resize((width, height))
        img = img.filter(ImageFilter.GaussianBlur(bl.px(metrics, _GROUND_BLUR)))
        ground = Image.blend(img, Image.new("RGB", (width, height)), dim)
    except Exception:
        return None
    _ground_memo = (base, (width, height, dim, metrics), ground)
    return ground


def reset_ground() -> None:
    """Drop the memoised list ground (test hook, with the other caches)."""
    global _ground_memo
    _ground_memo = None


# A speaker's minus and plus, faded (SPEAKER_OFF_OPACITY) and inert while
# the speaker is off.
_OUTPUT_STEPPERS = (TouchZone.OUTPUT_DOWN, TouchZone.OUTPUT_UP)


def output_frame(state: OutputViewState, width: int, height: int, metrics: LayoutMetrics, ground=None) -> Frame:
    """The speaker page: the list header's round close and the appliance's
    name, the speaker's name and switch in a card, and its volume as a level
    bar with round minus and plus either end, all faded (and the steppers
    inert) while the speaker is off."""
    ob = bl.output_buttons(width, height, metrics)
    fade = 1.0 if state.selected else SPEAKER_OFF_OPACITY
    side = ob.header.close.rect[3] - ob.header.close.rect[1]
    specs = (
        ButtonSpec(Button(SHAPE_CIRCLE, ob.header.close.rect,
                          faces=(ButtonFace(glyph=GLYPH_CROSS, size=round(side * _CROSS_FRACTION)),)),
                   TouchZone.OUTPUT_BACK),
        ButtonSpec(Button(SHAPE_CIRCLE, ob.down.rect, faces=(ButtonFace(glyph=GLYPH_MINUS),), opacity=fade),
                   TouchZone.OUTPUT_DOWN),
        ButtonSpec(Button(SHAPE_CIRCLE, ob.up.rect, faces=(ButtonFace(glyph=GLYPH_PLUS),), opacity=fade),
                   TouchZone.OUTPUT_UP),
    )
    pressed = None if (state.pressed in _OUTPUT_STEPPERS and not state.selected) else state.pressed
    return Frame(
        background=BG_BASE if ground is not None else BG_CHASSIS,
        body=Body(BODY_SPEAKER_CARD, title=state.name, label=state.output_name, armed=state.selected,
                  percent=state.level, pressed_index=0 if state.pressed == TouchZone.OUTPUT_TOGGLE else None),
        buttons=buttons_for(specs, pressed),
    )


# The PIN keypad's faces as a share of a key's diameter: a digit, delete,
# OK and the round X's cross.
_PIN_DIGIT_FRACTION = 0.46
_PIN_DELETE_FRACTION = 0.42
_PIN_OK_FRACTION = 0.36
_PIN_CROSS_FRACTION = 0.4
_PIN_DELETE_GLYPH = "⌫"


def _pin_face(key: str, d: int, lit: bool) -> ButtonFace:
    """A keypad key's face: its digit, the erase-left sign, or "OK"."""
    if key == PIN_DELETE_KEY:
        return ButtonFace(text=_PIN_DELETE_GLYPH, size=round(d * _PIN_DELETE_FRACTION), lit=lit)
    if key == PIN_OK_KEY:
        return ButtonFace(text="OK", size=round(d * _PIN_OK_FRACTION), lit=lit)
    return ButtonFace(text=key, size=round(d * _PIN_DIGIT_FRACTION), lit=lit)


def pin_frame(view: PinViewState, width: int, height: int, metrics: LayoutMetrics, ground=None,
              card_alpha: int = DEFAULT_LIST_LOOK.card_alpha) -> Frame:
    """The PIN keypad: the list header's round X over the card's wash, a
    column down the left holding the title, the instruction, the digit
    boxes and the status line,
    and the three by four grid of round keys on the right. The digits and
    delete fade (and take no press) while the keys are not live; OK is lit
    only when it can be used. *ground* is the image behind it (the blurred,
    dimmed artwork) or None for a plain chassis."""
    keypad = bl.keypad_buttons(width, height, metrics)
    d = bl.button_d(metrics)
    specs = [ButtonSpec(Button(SHAPE_CIRCLE, keypad.close.rect,
                               faces=(ButtonFace(glyph=GLYPH_CROSS, size=round(d * _PIN_CROSS_FRACTION)),)),
                        TouchZone.PIN_CLOSE)]
    for key, placed in keypad.keys:
        lit = view.ok_live if key == PIN_OK_KEY else view.keys_live
        specs.append(ButtonSpec(Button(SHAPE_CIRCLE, placed.rect, faces=(_pin_face(key, d, lit),)),
                                PIN_KEY_ZONES[key]))
    inert = {z for k, z in PIN_KEY_ZONES.items() if not (view.ok_live if k == PIN_OK_KEY else view.keys_live)}
    return Frame(
        background=BG_BASE if ground is not None else BG_CHASSIS,
        body=Body(BODY_PIN_CARD, title=view.title, label=view.instruction, line=view.line, digits=view.digits,
                  length=view.length, failed=view.failed, card_alpha=card_alpha if ground is not None else None),
        buttons=buttons_for(specs, None if view.pressed in inert else view.pressed),
    )


_REPEAT_ZONES = (TouchZone.REPEAT_PLAY, TouchZone.REPEAT_START, TouchZone.REPEAT_STOP)
# The repeat page's stretched button: the label's inset from its left end,
# and the switch's height and inset from its right end (reference px).
_REPEAT_LABEL_INSET = 20
_REPEAT_SWITCH_H = 24
_REPEAT_SWITCH_INSET = 16
# Restart's and Stop's glyph boxes as a share of their buttons.
_TRANSPORT_FRACTION = 0.8


def repeat_frame(state: RepeatViewState, width: int, height: int, metrics: LayoutMetrics, top_pressed) -> Frame:
    """The repeat page. Before a replay: "Repeat Play" and its on/off switch
    in one stretched button at the bottom. While replaying: round Restart
    and Stop with the time in a readout between them, or a row up when it
    is too wide for that (Stop held lit while its fade-out runs). Both float over the artwork under the top band; the
    reveal slides them away with it."""
    if state.layout == "replaying":
        rb = bl.replaying_buttons(width, height, metrics)
        side = round((rb.restart.rect[3] - rb.restart.rect[1]) * _TRANSPORT_FRACTION)
        specs = (
            ButtonSpec(Button(SHAPE_CIRCLE, rb.restart.rect, faces=(ButtonFace(
                glyph=GLYPH_RESTART, params=(GLYPH_RGB,), size=side, lit=state.start_enabled),)),
                TouchZone.REPEAT_START),
            ButtonSpec(Button(SHAPE_CIRCLE, rb.stop.rect, pressed=state.stop_pressed, faces=(ButtonFace(
                glyph=GLYPH_STOP, params=(GLYPH_RGB,), size=side, lit=state.stop_enabled),)),
                TouchZone.REPEAT_STOP),
            ButtonSpec(Button(SHAPE_CAPSULE, rb.readout, faces=(ButtonFace(text=state.line),))),
        )
    else:
        capsule = bl.repeat_capsule(width, height, metrics).rect
        sw_h = bl.px(metrics, _REPEAT_SWITCH_H)
        sw_w = sw_h * SWITCH_ASPECT
        specs = (ButtonSpec(Button(SHAPE_CAPSULE, capsule, faces=(
            ButtonFace(text="Repeat Play", centre_x=capsule[0] + bl.px(metrics, _REPEAT_LABEL_INSET), align_left=True),
            ButtonFace(glyph=GLYPH_SWITCH, params=(state.armed,), size=sw_h, aspect=SWITCH_ASPECT,
                       centre_x=capsule[2] - bl.px(metrics, _REPEAT_SWITCH_INSET) - sw_w / 2),
        )), TouchZone.REPEAT_PLAY),)
    return Frame(
        background=BG_BASE,
        dim_top=True,
        pressed=() if state.pressed in _REPEAT_ZONES else top_pressed,
        header=Header(name=state.name, volume=state.volume, dots_filled=1,
                      dots_count=3 if state.eq_pages else 2, bell=state.bell),
        body=Body(BODY_NONE),
        buttons=buttons_for(specs, state.pressed),
    )


def card_frame(view: WarningView, width: int, height: int, metrics: LayoutMetrics) -> Frame:
    """A warning or status card filling the panel: a round close top left
    and, when another warning follows, a round next top right, the bell
    in its severity's colour between them, the text, and one wide button
    along the bottom only for a real action (Restart). A card with no
    buttons (an update in progress) has none."""
    roles = "".join(sorted({role_of(a) for a in view.actions}, key="cna".index))
    cb = bl.card_buttons(width, height, metrics, action=ROLE_ACTION in roles)
    side = cb.close.rect[3] - cb.close.rect[1]
    specs = []
    if ROLE_CLOSE in roles:
        specs.append(ButtonSpec(Button(SHAPE_CIRCLE, cb.close.rect, faces=(
            ButtonFace(glyph=GLYPH_CROSS, size=round(side * _CROSS_FRACTION)),)), TouchZone.CARD_CLOSE))
    if ROLE_NEXT in roles:
        specs.append(ButtonSpec(Button(SHAPE_CIRCLE, cb.next.rect, faces=(
            ButtonFace(glyph=GLYPH_CHEVRON, params=("right", True), size=round(side * _CHEVRON_FRACTION)),)),
            TouchZone.CARD_NEXT))
    if ROLE_ACTION in roles:
        label = next(lb for lb, a in zip(view.buttons, view.actions) if role_of(a) == ROLE_ACTION)
        specs.append(ButtonSpec(Button(SHAPE_CAPSULE, cb.action.rect, faces=(ButtonFace(text=label),)),
                                TouchZone.CARD_ACTION))
    return Frame(
        background=BG_CHASSIS,
        body=Body(BODY_CARD, title=view.title, line=view.message, detail=view.detail, source=view.source,
                  severity=view.severity, percent=view.percent, card_roles=roles, dot_lit=view.dot_lit),
        buttons=buttons_for(specs, view.pressed_zone),
    )


def status_frame(text: str, dot_lit: "int | None" = None) -> Frame:
    """The starting and restarting screens: the word over three quiet dots
    in a card filling the panel; nothing to tap."""
    return Frame(background=BG_CHASSIS, body=Body(BODY_STATUS_CARD, line=text, dot_lit=dot_lit))


def alert_cell(width: int, height: int, metrics: LayoutMetrics) -> Rect:
    """The region the mute/pause alert changes: the mute button and its
    trace."""
    x0, y0, x1, y1 = bl.playing_buttons(width, height, metrics)[0].rect
    return (max(0, x0 - 1), max(0, y0 - 1), min(width, x1 + 1), min(height, y1 + 1))


def alert_low(frame: Frame) -> Frame:
    """*frame* with its alert button at the pulse's see-through end."""
    return dataclasses.replace(frame, buttons=tuple(
        dataclasses.replace(b, alert=_ALERT_LOW) if b.alert > 0 else b for b in frame.buttons
    ))


def draw_timer_readout(img: Image.Image, text: str, alpha: float, metrics: LayoutMetrics) -> Image.Image:
    """The replay timer in a readout under the top band at the right, drawn
    like a button (see dial_display_buttons) and faded in or out at *alpha*.
    The readout grows leftwards when the time is wider than its usual size.
    Returns a new image; never raises (a failure returns *img*)."""
    try:
        x0, y0, x1, y1 = bl.timer_readout(img.width, metrics)
        font = _load_font(metrics.font_body)
        measured = _text_size(ImageDraw.Draw(img), text, font) if font is not None else None
        if measured is not None:
            x0 = min(x0, x1 - measured[0] - bl.px(metrics, 28))
        out = img.copy()
        draw_button(out, Button(SHAPE_CAPSULE, (max(0, x0), y0, x1, y1), faces=(ButtonFace(text=text),),
                                opacity=max(0.0, min(1.0, alpha))), metrics)
        return out
    except Exception:
        return img
