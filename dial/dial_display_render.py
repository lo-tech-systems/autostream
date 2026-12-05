"""dial_display_render.py -- the screen renderers.

What each body kind draws, the header and the corner bell. A body renderer
takes (img, metrics, body) and draws in place onto the frame the
compositor's pipeline has prepared. The dispatch table, _BODY_RENDERERS, is
keyed by the kind constants in dial_display_views. An unrecognised kind is a
programming error and is left to raise.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from PIL import Image, ImageDraw

from dial_display_draw import (
    GLYPH_CHEVRON,
    GLYPH_CROSS,
    GLYPH_MUTE,
    GLYPH_PAGE_DOTS,
    GLYPH_PAUSE,
    GLYPH_RESTART,
    GLYPH_SPEAKER,
    GLYPH_STOP,
    GLYPH_TWO_DOTS,
    GLYPH_WIFI,
    _LANCZOS,
    _MUTE_GLYPH_BOX_FRACTION,
    _centred_box,
    _draw_bell,
    _draw_glyph,
    _draw_label,
    _draw_label_centered,
    _draw_label_right,
    _draw_minus_glyph,
    _draw_plus_glyph,
    _draw_text_safe,
    _draw_text_with_halo,
    _fit_value_lines,
    _load_font,
    _text_size,
    _tone,
    _truncate_to_width,
)
from dial_display_palette import (
    ARMED_LABEL_RGB,
    GLYPH_RGB,
    DIVIDER_RGB,
    DIMMED_GLYPH_RGB,
    ALARM_RGB,
    CORNER_DISC_RGBA,
)
from dial_display_views import (
    BODY_CENTRED_LABEL,
    BODY_COMPACT_CONTROLS,
    BODY_COMPACT_LIST,
    BODY_COMPACT_REPLAY,
    BODY_COMPACT_TOGGLE,
    BODY_EQ_TRACKS,
    BODY_IDLE_WIFI,
    BODY_INFO_VALUE,
    BODY_NONE,
    BODY_NOW_PLAYING,
    BODY_WARNING,
    Body,
    Header,
    NEEDS_UPDATE_TEXT,
    NOT_AUTHORISED_TEXT,
    WIFI_GREY,
    WIFI_OFF,
    WIFI_RED,
)
from dial_eq_model import EQ_BASS_TREBLE_LIMIT_DB
from dial_values import clamp
from dial_layout_metrics import LayoutMetrics
from dial_touch_layout import (
    CompactLayout,
    CompactPickerLayout,
    compact_layout_for,
    compact_picker_layout_for,
    eq_layout_for,
    dots_bell_rect,
    idle_layout_for,
    info_value_layout_for,
    layout_for,
)
from dial_button_layout import band_bell_box, band_bell_slot, px
from dial_display_render_cards import _body_warning, _body_centred_label


# Fraction of a compact cell's own short side a cell's centred glyph box
# occupies (0.5): 57px at the 240x240 reference, 30px at 128x128. Minus/
# plus are the one exception — they are drawn straight onto the cell rect
# via the existing _draw_minus_glyph/_draw_plus_glyph, which derive their
# own reach from the rect's own size.
_COMPACT_GLYPH_FRACTION = 0.5

# A second, smaller glyph-box fraction for the replay picker's cancel and
# "more" cells only — the whole point of moving them into the picker's own
# narrower left column is that they read as secondary controls next to the
# two visible targets, not as full-size quadrant glyphs. Every other compact
# cell keeps _COMPACT_GLYPH_FRACTION.
_COMPACT_SMALL_GLYPH_FRACTION = 0.4

# The playing screen's mute (or pause) cell: the speaker is drawn at
# _MUTE_GLYPH_BOX_FRACTION of its glyph box, so the box is sized for the
# speaker to stand as tall as the plus beside it (half the cell's short
# side, see _zone_center_and_span).
_COMPACT_MUTE_HEIGHT_FRACTION = 0.5

# The replay picker's own title-bar text.
_COMPACT_PICKER_TITLE = "Replay"


def _draw_top_band_content(
    frame: Image.Image,
    *,
    dots_rect,
    dots_filled: int | None,
    name_rect,
    name_text: str,
    volume_cluster_rect,
    volume: int | None,
    metrics: LayoutMetrics,
    dots_count: int = 2,
) -> None:
    """Draw the top band's pager dots, appliance name and mute/volume
    readout into *frame* in place — the piece of the top band shared by the
    main screen's now-playing overlay and the repeat screen's own top band.
    The name is drawn plain: it always sits over the dimmed top band, which
    gives it enough contrast without the soft halo the artist/title lines
    need over undimmed album art.

    Caller is responsible for dimming the band (and drawing any
    pressed-zone highlight) before calling this, same discipline as every
    other draw-onto-frame helper here — text/glyphs always land on top of
    both. dots_rect=None (or dots_filled=None) omits the dots entirely —
    used when the caller's overlay snapshot says they should not be drawn.
    dots_count selects the two-dot glyph (any value other than 3) or the
    three-dot page glyph (exactly 3) — see Header.dots_count.

    The header speaker is never slashed on any screen — mute has one home,
    the main screen's own mute button and wash.
    Returns the speaker icon's left edge.
    """
    name_font = _load_font(metrics.font_body)
    volume_font = _load_font(metrics.font_readout)

    draw = ImageDraw.Draw(frame)
    x_icon = _draw_volume_cluster(frame, volume_cluster_rect, volume, volume_font, metrics)
    pad = metrics.pad
    _draw_label(draw, name_rect, name_text, name_font, pad)
    if dots_rect is not None and dots_filled is not None:
        if dots_count == 3:
            _draw_glyph(frame, dots_rect, GLYPH_PAGE_DOTS, 3, dots_filled, supersample=metrics.supersample)
        else:
            _draw_glyph(frame, dots_rect, GLYPH_TWO_DOTS, dots_filled, supersample=metrics.supersample)
    return x_icon


def _draw_volume_cluster(
    frame: Image.Image,
    rect: tuple[int, int, int, int],
    volume: int | None,
    font,
    metrics: LayoutMetrics,
) -> None:
    """Draw the volume readout inside *rect* (the top band's volume cluster,
    == the OUTPUTS zone on the main screen): the speaker glyph, right aligned, and — when both a
    *volume* number and a usable *font* are available — the volume digits to
    its left. *metrics* carries the panel's scale-derived padding, icon-to-
    digits gap and icon size (not the rect's own size) — all read from the
    same reference axis every other overlay dimension uses.

    volume=None or font=None draws the glyph alone, right aligned — always
    safe, since _load_font() never raises and this function never assumes a
    font is present. The glyph goes through _draw_glyph() at the tier's
    supersample factor, so its cone and arcs are antialiased like every
    other small glyph rather than drawn straight onto the frame. Returns
    the icon's left edge (the round tiers' bell sits just left of it).
    """
    draw = ImageDraw.Draw(frame)
    pad = metrics.pad
    gap = metrics.icon_gap
    icon = metrics.icon
    cy = (rect[1] + rect[3]) // 2

    x_icon = rect[2] - pad - icon
    if volume is not None and font is not None:
        text = str(volume)
        measured = _text_size(draw, text, font)
        if measured is not None:
            text_w, text_h, bbox = measured
            left, top, _, _ = bbox
            x_text = rect[2] - pad - text_w
            if _draw_text_safe(draw, (x_text - left, cy - text_h // 2 - top), text, font):
                x_icon = x_text - gap - icon

    icon_box = (x_icon, cy - icon // 2, x_icon + icon, cy - icon // 2 + icon)
    _draw_glyph(frame, icon_box, GLYPH_SPEAKER, supersample=metrics.supersample)
    return x_icon

# The corner bell on resting artwork sits on a dark translucent disc
# (CORNER_DISC_RGBA); this is the bell's share of the disc. The bell's share
# of its zone in the compact dots quadrant is _DOTS_BELL_FRACTION.
_CORNER_BELL_FRACTION = 0.62
_DOTS_BELL_FRACTION = 0.85


def _draw_header(img: Image.Image, layout, header: Header, metrics: LayoutMetrics) -> None:
    name_rect = layout.name
    if header.bell is not None:
        # The bell sits by the volume readout. Its slot can reach into the
        # name's box when the band is tall (Small), so the name ends short
        # of it rather than run under the bell.
        slot = band_bell_slot(layout.volume_cluster, metrics)
        name_rect = (*name_rect[:2], min(name_rect[2], slot[0] - px(metrics, 4)), name_rect[3])
    x_icon = _draw_top_band_content(
        img,
        dots_rect=layout.dots if header.dots_filled is not None else None,
        dots_filled=header.dots_filled,
        dots_count=header.dots_count,
        name_rect=name_rect, name_text=header.name,
        volume_cluster_rect=layout.volume_cluster,
        volume=header.volume,
        metrics=metrics,
    )
    if header.bell is not None:
        _draw_bell(img, band_bell_box(x_icon, layout.volume_cluster, metrics), header.bell, metrics, 1.0)


def _body_none(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    pass


def _wifi_glyph_args(body: Body) -> "tuple[int, tuple] | None":
    """(lit, colour) for the Wi-Fi glyph as body.wifi_style says, or None
    for WIFI_OFF (no glyph at all: the base shows through untouched)."""
    style = body.wifi_style
    if style == WIFI_OFF:
        return None
    if style == WIFI_RED:
        return 3, ALARM_RGB
    if style == WIFI_GREY:
        return 0, GLYPH_RGB
    return clamp(int(body.wifi_bars), 0, 3), GLYPH_RGB


def _body_idle_wifi(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """The idle screen's Wi-Fi glyph: bare top right, sized to fill its
    box's height (the bell's height). WIFI_SIGNAL lights body.wifi_bars (0..3)
    arcs, 0 drawing the whole glyph dimmed; WIFI_GREY dims every part;
    WIFI_RED paints every part in alarm red; WIFI_OFF draws no glyph at all,
    so the flash's blank half really is blank. An unrecognised style is
    treated as WIFI_SIGNAL. The round button top left is the frame's."""
    wifi = _wifi_glyph_args(body)
    box = idle_layout_for(metrics.width, metrics.height, metrics=metrics).wifi_glyph
    if wifi is not None and box is not None:
        _draw_glyph(img, box, GLYPH_WIFI, *wifi, True, supersample=metrics.supersample)


def _body_now_playing(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    layout = layout_for(metrics.width, metrics.height, metrics=metrics)
    font = _load_font(metrics.font_body)
    if layout.album is not None:
        _draw_text_with_halo(img, layout.album, body.album, font, metrics)
    _draw_text_with_halo(img, layout.title, body.title, font, metrics)
    _draw_text_with_halo(img, layout.artist, body.artist, font, metrics)


def _row_text_color(secondary) -> tuple:
    """The text colour of a list row: dimmed when its secondary text is the
    selector's "not authorised" or "needs an update" label, the plain glyph
    colour otherwise."""
    return _tone(secondary not in (NOT_AUTHORISED_TEXT, NEEDS_UPDATE_TEXT))


# ---------------------------------------------------------------------------
# Compact-tier (2x2) body renderers. Every one of them draws straight onto
# the compact_layout_for() grid — the four cells plus the two divider
# lines, always drawn last so they sit on top of any glyph's own edges —
# rather than layout_for()'s band rects, which the compact screens never
# use for drawing.
# ---------------------------------------------------------------------------


def _compact_glyph_box(rect: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """A glyph box centred within *rect*, sized at _COMPACT_GLYPH_FRACTION
    of its own short side — the compact tier's one glyph-sizing rule,
    shared by every compact cell/row except minus/plus (which are drawn
    straight onto the cell rect by the existing _draw_minus_glyph/_draw_
    plus_glyph, which derive their own reach from the rect's own size)."""
    x0, y0, x1, y1 = rect
    side = round(min(x1 - x0, y1 - y0) * _COMPACT_GLYPH_FRACTION)
    return _centred_box(rect, side)


def _compact_mute_glyph_box(rect: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """The playing screen's mute or pause glyph box, centred within *rect*
    and sized so the speaker is as tall as the plus (and minus) cells'
    glyphs rather than the smaller _compact_glyph_box size."""
    x0, y0, x1, y1 = rect
    side = round(min(x1 - x0, y1 - y0) * _COMPACT_MUTE_HEIGHT_FRACTION / _MUTE_GLYPH_BOX_FRACTION)
    return _centred_box(rect, side)


def _compact_small_glyph_box(rect: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """A smaller glyph box than _compact_glyph_box's, sized at
    _COMPACT_SMALL_GLYPH_FRACTION of *rect*'s own short side — used only for
    the replay picker's cancel and "more" cells, which sit in a narrower
    column beside the two visible targets and read better at a size smaller
    than every other compact cell's own glyph."""
    x0, y0, x1, y1 = rect
    side = round(min(x1 - x0, y1 - y0) * _COMPACT_SMALL_GLYPH_FRACTION)
    return _centred_box(rect, side)


def _draw_compact_picker_dividers(img: Image.Image, layout: "CompactPickerLayout", metrics: LayoutMetrics) -> None:
    """The replay picker's own white divider lines, drawn last so they sit
    on top of any glyph's own edges: the line under the title band (full
    width), the line between the two grid rows (full width), and the column
    line separating the controls from the two targets — drawn only from the
    title line down to the bottom edge, since it never crosses the title
    band itself."""
    draw = ImageDraw.Draw(img)
    w = metrics.divider_w
    draw.line(
        [(0, layout.title_divider_y), (metrics.width - 1, layout.title_divider_y)], fill=DIVIDER_RGB, width=w,
    )
    draw.line([(0, layout.divider_y), (metrics.width - 1, layout.divider_y)], fill=DIVIDER_RGB, width=w)
    draw.line(
        [(layout.divider_x, layout.title_divider_y), (layout.divider_x, metrics.height - 1)],
        fill=DIVIDER_RGB, width=w,
    )


def _draw_compact_dividers(
    img: Image.Image, layout: "CompactLayout", metrics: LayoutMetrics, *, vertical: str,
) -> None:
    """The compact tier's own white divider lines, drawn last so they sit
    on top of any glyph's own edges. The horizontal line at divider_y,
    spanning the full width, is always drawn; *vertical* selects how much
    of the line at divider_x is drawn: "full" (both rows — the playing 2x2
    and the repeat screen's replaying layout, now its own 2x2), "top" (the
    top row only — the repeat screen's enable layout, whose bottom row is a
    single full-width toggle strip), "bottom" (the bottom row only) or
    "none" (neither row has a vertical divider)."""
    draw = ImageDraw.Draw(img)
    w = metrics.divider_w
    draw.line([(0, layout.divider_y), (metrics.width - 1, layout.divider_y)], fill=DIVIDER_RGB, width=w)
    if vertical == "full":
        draw.line([(layout.divider_x, 0), (layout.divider_x, metrics.height - 1)], fill=DIVIDER_RGB, width=w)
    elif vertical == "top":
        y1 = layout.top_row[3]
        draw.line([(layout.divider_x, 0), (layout.divider_x, y1 - 1)], fill=DIVIDER_RGB, width=w)
    elif vertical == "bottom":
        y0 = layout.bottom_row[1]
        draw.line([(layout.divider_x, y0), (layout.divider_x, metrics.height - 1)], fill=DIVIDER_RGB, width=w)


def _body_compact_controls(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """The compact tier's playing screen: pager dots (dimmed when there is
    no repeat record to open), mute (the pause sign while everything
    playing is paused; the alert wash under it is a Frame.washes entry,
    drawn before this body runs), minus and plus."""
    c = compact_layout_for(metrics.width, metrics.height, metrics=metrics)
    ss = metrics.supersample
    dots_color = _tone(body.dots_lit)
    _draw_glyph(img, _compact_glyph_box(c.tl), GLYPH_TWO_DOTS, 0, dots_color, supersample=ss)
    if body.bell is not None:
        _draw_bell(img, dots_bell_rect(c.tl), body.bell, metrics, _DOTS_BELL_FRACTION)
    _draw_glyph(img, _compact_mute_glyph_box(c.tr), GLYPH_PAUSE if body.paused else GLYPH_MUTE, supersample=ss)
    draw = ImageDraw.Draw(img)
    _draw_minus_glyph(draw, c.bl)
    _draw_plus_glyph(draw, c.br)
    _draw_compact_dividers(img, c, metrics, vertical="full")


def _draw_compact_list_row(
    img: Image.Image, cell: tuple[int, int, int, int], row: tuple, font, pad: int,
) -> None:
    """One compact-picker row: the label centred in the cell's upper half,
    the secondary "m:ss" string (when it is a plain string — the compact
    picker never carries the appliance-selector's PLAY_GLYPH sentinel)
    centred in the lower half. A row with no secondary (the compact info
    page's own names-only rows) has no lower half to share the cell with, so
    its label is centred on the whole cell instead — the picker's own rows
    always carry "m:ss", so their placement is unchanged. No halo: the whole
    compact frame is already dimmed by Frame.dim_all."""
    x0, y0, x1, y1 = cell
    mid = (y0 + y1) // 2
    upper = (x0, y0, x1, mid)
    lower = (x0, mid, x1, y1)
    secondary = row[2] if len(row) > 2 else ""
    has_secondary = isinstance(secondary, str) and bool(secondary)
    label_rect = upper if has_secondary else cell
    draw = ImageDraw.Draw(img)
    max_w = x1 - x0 - 2 * pad
    color = _row_text_color(secondary)
    label = row[0]
    if label and font is not None and max_w > 0:
        text = _truncate_to_width(draw, label, font, max_w)
        _draw_label_centered(draw, label_rect, text, font, color)
    if has_secondary and font is not None and max_w > 0:
        text = _truncate_to_width(draw, secondary, font, max_w)
        _draw_label_centered(draw, lower, text, font, color)


def _body_compact_list(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """The compact tier's replay picker (or, for the info page, its own
    read-only variant): a tight title bar across the top, horizontally
    centred — the picker's own "Replay" when body.title is unset, else
    body.title (the info page's "Info") — then a 35/65 split — cancel
    top-left and "more" (lit when a second page exists — the compact tier
    wraps rather than clamping, see the manager's own paging) bottom-left,
    both drawn at the picker's own smaller glyph size; the two visible rows
    (current-row highlighting is a Frame.highlights entry, drawn before this
    body runs) fill the right column."""
    p = compact_picker_layout_for(metrics.width, metrics.height, metrics=metrics)
    draw = ImageDraw.Draw(img)
    _draw_label_centered(draw, p.title, body.title or _COMPACT_PICKER_TITLE, _load_font(metrics.font_body))
    row_font = _load_font(metrics.font_body)
    pad = metrics.pad
    for cell, row in zip((p.row0, p.row1), body.rows):
        _draw_compact_list_row(img, cell, row, row_font, pad)
    ss = metrics.supersample
    _draw_glyph(img, _compact_small_glyph_box(p.cancel), GLYPH_CROSS, supersample=ss)
    _draw_glyph(img, _compact_small_glyph_box(p.more), GLYPH_CHEVRON, "down", body.has_more, supersample=ss)
    _draw_compact_picker_dividers(img, p, metrics)


def _body_compact_toggle(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """The compact tier's repeat-enable screen: the back control (second
    dot lit) top-left, "Repeat Play" centred on the full bottom row, the
    whole row its control — no separate cancel; the top-right cell is left
    empty. While armed the row is lit (a Frame.washes entry, drawn before
    this body) and the label dark on it; disarmed, the label is white on
    the dimmed artwork."""
    c = compact_layout_for(metrics.width, metrics.height, metrics=metrics)
    _draw_glyph(img, _compact_glyph_box(c.tl), GLYPH_TWO_DOTS, 1, GLYPH_RGB, supersample=metrics.supersample)
    color = ARMED_LABEL_RGB if body.armed else GLYPH_RGB
    _draw_label_centered(ImageDraw.Draw(img), c.bottom_row, body.label, _load_font(metrics.font_body), color)
    _draw_compact_dividers(img, c, metrics, vertical="top")


def _body_compact_replay(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """The compact tier's repeat-replaying screen, its own 2x2: the back
    control (second dot lit) top-left, the position-only time (never the
    duration — the manager's own "m:ss / m:ss" line, split before " / ")
    top-right with a halo, Restart
    bottom-left and Stop bottom-right, each dimmed when its own action is
    not currently accepted."""
    c = compact_layout_for(metrics.width, metrics.height, metrics=metrics)
    ss = metrics.supersample
    _draw_glyph(img, _compact_glyph_box(c.tl), GLYPH_TWO_DOTS, 1, GLYPH_RGB, supersample=ss)
    font = _load_font(metrics.font_readout)
    position = body.line.split(" / ", 1)[0] if body.line else body.line
    _draw_text_with_halo(img, c.tr, position, font, metrics, align="center")
    start_color = _tone(body.start_enabled)
    stop_color = _tone(body.stop_enabled)
    _draw_glyph(img, _compact_glyph_box(c.bl), GLYPH_RESTART, start_color, supersample=ss)
    _draw_glyph(img, _compact_glyph_box(c.br), GLYPH_STOP, stop_color, supersample=ss)
    _draw_compact_dividers(img, c, metrics, vertical="full")


def _body_info_value(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """The compact info page's own drill-in: the field's name small in the
    top label band, its value large and centred in the rect below —
    word-wrapped (or, for one over-wide token, character-split) at
    font_readout when it does not fit on one line, shrunk to font_body when
    it still does not, and ellipsized as a last resort — see
    _fit_value_lines(). Never raises: a missing font or a measuring failure
    simply leaves that element undrawn, the same discipline every text
    helper in this module follows."""
    layout = info_value_layout_for(metrics.width, metrics.height, metrics=metrics)
    draw = ImageDraw.Draw(img)
    _draw_label_centered(draw, layout.label, body.label, _load_font(metrics.font_body))
    font_readout = _load_font(metrics.font_readout)
    lines, font = _fit_value_lines(draw, body.line, (metrics.font_readout, metrics.font_body), layout.value)
    if not lines or font is None:
        return
    size = metrics.font_readout if font is font_readout else metrics.font_body
    line_h = size * 1.2
    x0, y0, x1, y1 = layout.value
    top = y0 + (y1 - y0 - len(lines) * line_h) / 2
    for i, line in enumerate(lines):
        row_rect = (x0, int(round(top + i * line_h)), x1, int(round(top + (i + 1) * line_h)))
        _draw_label_centered(draw, row_rect, line, font)


def _eq_caption_text(value: "int | None") -> str:
    """The dB caption a bar's right side shows: "-" while unloaded, else a
    signed whole-dB reading ("+2 dB", "0 dB", "-3 dB")."""
    if value is None:
        return "-"
    return f"{value:+d} dB" if value != 0 else "0 dB"


def _draw_eq_track(img: Image.Image, bar, label: str, value: "int | None", metrics: LayoutMetrics) -> None:
    """One EQ bar row's caption (label left, dB right) and track: the
    dimmed line with a white centre tick, a white fill from centre to the
    marker when the value is known, and the marker disc itself."""
    draw = ImageDraw.Draw(img)
    font = _load_font(metrics.font_body)
    pad = metrics.pad
    _draw_label(draw, bar.caption, label, font, pad)
    _draw_label_right(draw, bar.caption, _eq_caption_text(value), font, pad)

    w = metrics.divider_w
    draw.line([(bar.track_x0, bar.track_y), (bar.track_x1, bar.track_y)], fill=DIMMED_GLYPH_RGB, width=w)
    draw.line(
        [(bar.centre_x, bar.track_y - 2 * w), (bar.centre_x, bar.track_y + 2 * w)], fill=GLYPH_RGB, width=w,
    )
    if value is not None:
        marker_x = bar.centre_x + round(value * (bar.track_x1 - bar.centre_x) / EQ_BASS_TREBLE_LIMIT_DB)
        x0, x1 = sorted((bar.centre_x, marker_x))
        draw.line([(x0, bar.track_y), (x1, bar.track_y)], fill=GLYPH_RGB, width=3 * w)
        r = max(3, pad // 2)
        draw.ellipse([marker_x - r, bar.track_y - r, marker_x + r, bar.track_y + r], fill=GLYPH_RGB)


def eq_steps_open(value: "int | None") -> tuple[bool, bool]:
    """Whether a bar's minus and plus can step: not while the value has not
    loaded, and not past the range's own limit."""
    if value is None:
        return False, False
    return value > -EQ_BASS_TREBLE_LIMIT_DB, value < EQ_BASS_TREBLE_LIMIT_DB


def _body_eq_tracks(img: Image.Image, metrics: LayoutMetrics, body: Body) -> None:
    """The round tiers' EQ body: the bass and treble captions and tracks
    alone, with no divider; the steppers are the frame's round buttons."""
    layout = eq_layout_for(metrics.width, metrics.height, metrics=metrics)
    _draw_eq_track(img, layout.bass, "Bass", body.bass_db, metrics)
    _draw_eq_track(img, layout.treble, "Treble", body.treble_db, metrics)


_BODY_RENDERERS = {
    BODY_NONE: _body_none,
    BODY_EQ_TRACKS: _body_eq_tracks,
    BODY_IDLE_WIFI: _body_idle_wifi,
    BODY_NOW_PLAYING: _body_now_playing,
    BODY_COMPACT_CONTROLS: _body_compact_controls,
    BODY_COMPACT_LIST: _body_compact_list,
    BODY_COMPACT_TOGGLE: _body_compact_toggle,
    BODY_COMPACT_REPLAY: _body_compact_replay,
    BODY_INFO_VALUE: _body_info_value,
    BODY_WARNING: _body_warning,
    BODY_CENTRED_LABEL: _body_centred_label,
}


def _with_corner_bell(image, overlay, metrics: LayoutMetrics):
    """Resting artwork: *image* itself when there is no bell (the frame is
    the bare base), otherwise a copy with the bell on a dark translucent
    disc in the corner square (IdleLayout.info)."""
    if overlay is None or overlay.bell is None:
        return image
    frame = image.copy()
    x0, y0, x1, y1 = idle_layout_for(image.width, image.height, metrics=metrics).info
    w, h, ss = x1 - x0, y1 - y0, metrics.supersample
    disc = Image.new("RGBA", (w * ss, h * ss), (0, 0, 0, 0))
    ImageDraw.Draw(disc).ellipse([0, 0, w * ss - 1, h * ss - 1], fill=CORNER_DISC_RGBA)
    disc = disc.resize((w, h), _LANCZOS)
    frame.paste(Image.alpha_composite(frame.crop((x0, y0, x1, y1)).convert("RGBA"), disc).convert("RGB"), (x0, y0))
    _draw_bell(frame, (x0, y0, x1, y1), overlay.bell, metrics, _CORNER_BELL_FRACTION)
    return frame
