"""The small SPI dial's screens, drawn with the dial's own compositor.

Frames are built the way the display manager builds them: the cover is fitted
to the panel (the blurred-backdrop transform), then the compositor draws the
screen over it. The rich layout is a 320x240 panel and the compact layout a
240x240 one, each with the physical size the profile defaults to, so the
renderer picks the same layout it does on the real panel.

Every screen the dial can show is drawn once per layout where it exists there.
Each picture is saved scaled up 2x with nearest-neighbour for print: the rich
layout in spi-dial/ and the compact layout in spi-dial/compact/, one file per
screen.
"""
from __future__ import annotations

import dataclasses
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
for _p in (str(HERE), str(REPO_ROOT / "dial"), str(REPO_ROOT / "core")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from PIL import Image  # noqa: E402

import dial_display_compositor as comp  # noqa: E402
import dial_display_views as views  # noqa: E402
from covers import render_cover  # noqa: E402
from dial_display_image import load_logo  # noqa: E402
from dial_display_profiles import panel_layout_for  # noqa: E402
from dial_core_state import PIN_LENGTH, UPDATE_CHECK_AVAILABLE, UPDATE_CHECK_CHECKING, UpdateCheck  # noqa: E402
from dial_display_settings import (  # noqa: E402
    SETTINGS_ROWS, restart_card, update_card, update_confirm_card, wifi_setup_card)
from dial_display_state import (  # noqa: E402
    SETTINGS_RESTART, SETTINGS_UPDATE, SETTINGS_UPDATE_CONFIRM, SETTINGS_WIFI_SETUP, SettingsCardState)
from dial_warning_page import status_card  # noqa: E402
from dial_settings_text import SETTINGS_TITLE  # noqa: E402
from dial_layout_metrics import CONTENT_COMPACT, metrics_for  # noqa: E402
from dial_pin_text import PIN_SPEAKER_INSTRUCTION, PIN_WRONG_NEW_TEXT  # noqa: E402
from dial_touch_layout import list_layout_for  # noqa: E402
from autostream_sysutils import SD_LEVEL_FAILING, sd_card_text  # noqa: E402
from dial_warning_bell import DIAL_SOURCE  # noqa: E402
from dial_warnings import ACTION_CLOSE, ACTION_NEXT, ACTION_RESTART, ACTION_WIFI_SETUP_CANCEL  # noqa: E402
from dial_warning_text import (  # noqa: E402
    CANCEL_TEXT, CLOSE_TEXT, NEXT_TEXT, NOWIFI_MESSAGE_TEXT, RESTART_TEXT, UPDATE_FAILED_TEXT, UPDATE_PHASE_TEXT,
    UPDATED_TEXT, UPDATING_TEXT, WARNING_DESCRIPTORS)
from music import BY_KEY  # noqa: E402

LOGO = REPO_ROOT / "images" / "autostream-logo-centred-dark.png"
REPLAY_LOGO = REPO_ROOT / "images" / "autostream-logo-replay-dark.png"

# variant -> display profile
VARIANTS = {"rich": "ili9341_320x240", "compact": "st7789_240x240"}

# What the Info page reads on a showcase dial.
INFO_ROWS = (
    ("WiFi", "HomeNet"), ("Signal", "Strong"), ("IPv4", "192.168.1.42"),
    ("Dial name", "Lounge dial"), ("Firmware", "0.8.0"), ("Disk free", "21.4 GB"), ("SD health", "96%"),
)

# What the software update card reads on a showcase dial.
_UPDATE_AVAILABLE = UpdateCheck(UPDATE_CHECK_AVAILABLE, "0.8.0", "0.8.1", "stable", 1.0)
_UPDATE_CHECKING = UpdateCheck(UPDATE_CHECK_CHECKING, "0.8.0", "", "stable", 0.0)


class Panel:
    """One panel's size and layout metrics. *layout* (a layout the panel
    offers; None is its default) says which layout is drawn."""

    def __init__(self, variant, layout=None):
        panel = panel_layout_for(SimpleNamespace(screen_type=VARIANTS[variant], screen_layout=layout))
        self.variant = variant
        self.width, self.height = panel.width, panel.height
        self.metrics = metrics_for(panel.width, panel.height, panel.layout, panel.mm_per_px)
        self.compact = self.metrics.content_tier == CONTENT_COMPACT
        self.rows_per_page = list_layout_for(self.width, self.height, metrics=self.metrics).rows_per_page
        self.compositor = comp.DialDisplayCompositor()

    def artwork_base(self, track):
        """The cover fitted to the panel, as the manager caches it."""
        return self.compositor.compose(
            render_cover(track), self.width, self.height, rotate=False, bgr=False, is_artwork=True,
            metrics=self.metrics)

    def logo_base(self, replay=False):
        return load_logo(str(REPLAY_LOGO if replay else LOGO), self.width, self.height)

    def kw(self):
        return dict(rotate=False, bgr=False, metrics=self.metrics)


def now_playing(panel, track, volume, muted=False, controls=True, timer=None, bell=None, paused=False):
    overlay = views.OverlayState(
        visible=controls, muted=muted, artist=track.artist, volume=volume, name=track.appliance,
        title=track.title, dots=True, album=track.album, eq_pages=not panel.compact, bell=bell,
        paused=paused)
    extra = {"timer_text": timer} if timer else {}
    return panel.compositor.compose(
        panel.artwork_base(track), panel.width, panel.height, is_artwork=False, overlay=overlay,
        **panel.kw(), **extra)


def idle(panel, replay=False, wifi_bars=3, wifi_style=views.WIFI_SIGNAL, bell=None):
    return panel.compositor.compose_idle(
        panel.logo_base(replay), panel.width, panel.height, wifi_bars=wifi_bars,
        wifi_style=wifi_style, bell=bell, **panel.kw())


def selector(panel, unauthorised=False):
    rows = [("Turntable", True, views.PLAY_GLYPH), ("CD Player", False), ("Tape Deck", False)]
    if unauthorised:
        rows[2] = ("Tape Deck", False, views.NOT_AUTHORISED_TEXT)
    return panel.compositor.compose_list(
        panel.width, panel.height, views.ListState(rows=tuple(rows)),
        base=panel.artwork_base(BY_KEY["folk"]), **panel.kw())


def hint(panel, title, text):
    return panel.compositor.compose_info_value(
        panel.width, panel.height, views.InfoValueView(label=title, value=text), **panel.kw())


def outputs(panel, page=0):
    rooms = (("Lounge", True, 45, True), ("Kitchen", True, 30, False), ("Dining Room", False, 25, False),
             ("Bedroom", False, 20, False), ("Study", True, 38, False), ("Patio", False, 30, False))
    per = panel.rows_per_page
    chosen = rooms[page * per:page * per + per]
    rows = tuple((n, False, str(v) if on else "", views.DEFAULT_MARK if default else "")
                 for n, on, v, default in chosen)
    state = views.ListState(rows=rows, has_prev=page > 0, has_next=(page + 1) * per < len(rooms))
    return panel.compositor.compose_list(
        panel.width, panel.height, state, base=panel.artwork_base(BY_KEY["folk"]), **panel.kw())


def output_detail(panel, selected=True):
    view = views.OutputViewState(
        name="Turntable", output_name="Lounge" if selected else "Bedroom", selected=selected,
        level=45 if selected else None)
    return panel.compositor.compose_output(panel.width, panel.height, view, **panel.kw())


def speaker_pin(panel, digits="", line="", failed=False):
    """The PIN keypad over a speaker's page (the round-button layouts only)."""
    view = views.PinViewState(
        title="Lounge TV", instruction=PIN_SPEAKER_INSTRUCTION, digits=digits, length=PIN_LENGTH,
        line=line, failed=failed, ok_live=len(digits) == PIN_LENGTH)
    return panel.compositor.compose_pin(
        panel.width, panel.height, view, base=panel.artwork_base(BY_KEY["folk"]), **panel.kw())


def settings_menu(panel):
    """The settings menu's first page (the round-button layouts only)."""
    per_page = panel.metrics.rows_per_page
    state = views.ListState(
        rows=tuple((row.label, False) for row in SETTINGS_ROWS[:per_page]), title=SETTINGS_TITLE,
        plain_background=True, row_mark=views.ROW_MARK_CHEVRON, has_next=len(SETTINGS_ROWS) > per_page)
    return panel.compositor.compose_list(panel.width, panel.height, state, **panel.kw())


def settings_card(panel, build, step, check):
    """A settings card (the round-button layouts only), as the dial builds it."""
    card = build(SettingsCardState(step=step, note="", starting=False, opened_at=0.0), check)
    view = views.WarningView(
        title=card.title, message=card.message, detail=card.detail, severity=card.severity,
        buttons=tuple(label for label, _ in card.buttons), actions=tuple(action for _, action in card.buttons))
    return panel.compositor.compose_warning(panel.width, panel.height, view, **panel.kw())


def equaliser(panel):
    view = views.EqViewState(name="Turntable", bass_db=2, treble_db=3, loaded=True, volume=36)
    return panel.compositor.compose_eq(panel.width, panel.height, view, **panel.kw())


def repeat_enable(panel, armed=True):
    view = views.RepeatViewState(
        name="Turntable", layout="enable", armed=armed, line="", start_enabled=False,
        stop_enabled=False, stop_pressed=False, volume=36, eq_pages=not panel.compact)
    return panel.compositor.compose_repeat(
        panel.width, panel.height, view, base=panel.artwork_base(BY_KEY["folk"]), **panel.kw())


def repeat_replaying(panel):
    view = views.RepeatViewState(
        name="Turntable", layout="replaying", armed=True, line="2:00 / 18:20", start_enabled=True,
        stop_enabled=True, stop_pressed=False, volume=36, eq_pages=not panel.compact,
        counter_second=120)
    return panel.compositor.compose_repeat(
        panel.width, panel.height, view, base=panel.artwork_base(BY_KEY["folk"]), **panel.kw())


def replay_picker(panel):
    rows = (("Turntable", False, "18:42"), ("CD Player", False, "42:10"))
    return panel.compositor.compose_list(
        panel.width, panel.height, views.ListState(rows=rows),
        base=panel.artwork_base(BY_KEY["classical"]), **panel.kw())


def info_list(panel, page=0):
    per = panel.rows_per_page
    rows = INFO_ROWS[page * per:page * per + per]
    to_row = (lambda r: (r[0], False)) if panel.compact else (lambda r: (r[0], False, r[1]))
    state = views.ListState(
        rows=tuple(to_row(r) for r in rows), has_prev=page > 0,
        has_next=(page + 1) * per < len(INFO_ROWS), title="Info", plain_background=True)
    return panel.compositor.compose_list(panel.width, panel.height, state, **panel.kw())


# Each card button's action by its label, as the dial's own cards pair them
# (the round-button layouts place the buttons by what they do).
_ACTION_OF = {
    CLOSE_TEXT: ACTION_CLOSE, NEXT_TEXT: ACTION_NEXT, RESTART_TEXT: ACTION_RESTART,
    CANCEL_TEXT: ACTION_WIFI_SETUP_CANCEL,
}


def warning(panel, view):
    view = dataclasses.replace(view, actions=tuple(_ACTION_OF[label] for label in view.buttons))
    return panel.compositor.compose_warning(
        panel.width, panel.height, view, **panel.kw())


def nowifi(panel):
    return warning(panel, views.WarningView(
        title=NOWIFI_MESSAGE_TEXT, buttons=(CLOSE_TEXT, RESTART_TEXT), source=DIAL_SOURCE,
        severity="warning"))


def sdhealth(panel):
    title, message, detail = sd_card_text(SD_LEVEL_FAILING, 4)
    return warning(panel, views.WarningView(
        title=title, message=message, detail=detail, buttons=(CLOSE_TEXT,), source=DIAL_SOURCE,
        severity="critical"))


def updating(panel):
    return warning(panel, views.WarningView(
        title=UPDATING_TEXT, message=UPDATE_PHASE_TEXT["packages"], percent=45))


def updated(panel):
    return warning(panel, views.WarningView(
        title=UPDATED_TEXT, message="Version 0.8.0", buttons=(CLOSE_TEXT,)))


def update_failed(panel):
    return warning(panel, views.WarningView(
        title=UPDATE_FAILED_TEXT, message="Restored 0.7.0", buttons=(CLOSE_TEXT,)))


def wifi_setup(panel, status_id):
    """The Wi-Fi setup screen for one of its three kinds, as the dial builds it from the status."""
    desc = next(d for d in WARNING_DESCRIPTORS if d.id == status_id)
    card = status_card(desc, ("autostream-dial_1A2B", ""))
    return warning(panel, views.WarningView(
        title=card.title, message=card.message, detail=card.detail, severity=card.severity,
        buttons=tuple(label for label, _ in card.buttons), actions=tuple(action for _, action in card.buttons)))


def appliance_warning(panel, paged=False):
    """An appliance's warning on the warnings card: Close alone, or Close | Next
    with the entry's place among the bell's entries."""
    return warning(panel, views.WarningView(
        title="Turntable stylus", message="Change now", detail="Played 450.0 h of its 400 h life.",
        buttons=(CLOSE_TEXT, NEXT_TEXT) if paged else (CLOSE_TEXT,),
        source="Turntable · 1 of 2" if paged else "Turntable", severity="warning"))


def screens(panel):
    """(name, image) pairs for one panel; the names are file-name stems. On the
    compact layout the appliance list, the speakers, the equaliser and the
    replay timer are not reachable (see _main_zone_rects in dial_touch_layout),
    and the info page's single-field view exists on that layout only."""
    jazz = BY_KEY["jazz"]
    rich = not panel.compact
    out = [
        ("starting", panel.compositor.compose_starting(panel.width, panel.height, **panel.kw())),
        ("updating", updating(panel)),
        ("updated", updated(panel)),
        ("update-failed", update_failed(panel)),
        ("restarting", panel.compositor.compose_restarting(panel.width, panel.height, **panel.kw())),
        ("no-wifi", nowifi(panel)),
        ("wifi-setup", wifi_setup(panel, "wifi_setup")),
        ("wifi-setup-recovery", wifi_setup(panel, "wifi_setup_recovery")),
        ("wifi-setup-first-run", wifi_setup(panel, "wifi_setup_first_run")),
        ("sd-health", sdhealth(panel)),
        ("appliance-warning", appliance_warning(panel)),
        ("appliance-warning-paged", appliance_warning(panel, paged=True)),
        ("idle", idle(panel)),
        ("idle-warnings", idle(panel, bell=views.BellBadge("warning", 2))),
        ("idle-critical", idle(panel, bell=views.BellBadge("critical", 1))),
        ("idle-replay-available", idle(panel, replay=True)),
        ("idle-wifi-connecting", idle(panel, wifi_bars=0, wifi_style=views.WIFI_GREY)),
        ("idle-wifi-lost", idle(panel, wifi_bars=0, wifi_style=views.WIFI_RED)),
        ("now-playing", now_playing(panel, jazz, 42)),
        ("now-playing-muted", now_playing(panel, jazz, 42, muted=True)),
        ("now-playing-paused", now_playing(panel, jazz, 42, paused=True)),
        ("now-playing-artwork-only", now_playing(panel, jazz, 42, controls=False)),
        ("now-playing-warnings", now_playing(panel, jazz, 42, bell=views.BellBadge("warning", 2))),
        ("now-playing-critical", now_playing(panel, jazz, 42, bell=views.BellBadge("critical", 1))),
        ("now-playing-artwork-only-warnings", now_playing(
            panel, jazz, 42, controls=False, bell=views.BellBadge("warning", 2))),
    ]
    if rich:
        out.append(("now-playing-replay-timer", now_playing(panel, jazz, 42, timer="2:00 / 18:20")))
    if rich:
        out += [
            ("appliances", selector(panel)),
            ("appliances-unauthorised", selector(panel, unauthorised=True)),
            ("not-authorised-hint", hint(
                panel, views.NOT_AUTHORISED_TEXT, "Allow this dial in Tape Deck's web UI (Setup, Dials)")),
            ("pair-hint", hint(panel, views.PAIR_IN_AUTOSTREAM_TEXT, "Enter the PIN in Turntable's web UI")),
            ("speakers", outputs(panel)),
            ("speaker-detail", output_detail(panel)),
            ("speaker-detail-off", output_detail(panel, selected=False)),
            ("equaliser", equaliser(panel)),
        ]
    if panel.metrics.round_buttons:
        out += [
            ("speaker-pin", speaker_pin(panel, digits="48")),
            ("speaker-pin-wrong", speaker_pin(panel, line=PIN_WRONG_NEW_TEXT, failed=True)),
            ("settings", settings_menu(panel)),
            ("software-update", settings_card(panel, update_card, SETTINGS_UPDATE, _UPDATE_AVAILABLE)),
            ("software-update-checking", settings_card(panel, update_card, SETTINGS_UPDATE, _UPDATE_CHECKING)),
            ("software-update-confirm", settings_card(
                panel, update_confirm_card, SETTINGS_UPDATE_CONFIRM, _UPDATE_AVAILABLE)),
            ("wifi-setup-confirm", settings_card(panel, wifi_setup_card, SETTINGS_WIFI_SETUP, _UPDATE_AVAILABLE)),
            ("restart-confirm", settings_card(panel, restart_card, SETTINGS_RESTART, _UPDATE_AVAILABLE)),
        ]
    out += [
        ("repeat-enable", repeat_enable(panel)),
        ("repeat-enable-off", repeat_enable(panel, armed=False)),
        ("replaying", repeat_replaying(panel)),
        ("replay-picker", replay_picker(panel)),
        ("info-list", info_list(panel)),
        ("info-list-more", info_list(panel, 1)),
    ]
    if panel.compact:
        out.append(("info-value", hint(panel, *INFO_ROWS[2])))
    return out


def save(images, folder: Path):
    """Write each image at 2x, nearest-neighbour; returns the paths written."""
    folder.mkdir(parents=True, exist_ok=True)
    written = []
    for name, image in images:
        path = folder / f"{name}.png"
        image.resize((image.width * 2, image.height * 2), Image.NEAREST).save(path, optimize=True)
        written.append(path)
    return written


# The screens drawn again at the other round-button layouts, to show how the
# buttons change with the size.
SIZE_SCREENS = ("idle", "now-playing", "appliances", "repeat-enable", "replaying", "settings")


def capture(folder: Path) -> list:
    """Write the rich layout (Medium) to <folder>/spi-dial, the compact layout
    to <folder>/spi-dial/compact, and a few screens at the Small and Large
    layouts to <folder>/spi-dial/small and <folder>/spi-dial/large."""
    base = folder / "spi-dial"
    written = []
    for variant, target in (("rich", base), ("compact", base / "compact")):
        written += save(screens(Panel(variant)), target)
    for layout in ("small", "large"):
        shots = [(name, image) for name, image in screens(Panel("rich", layout)) if name in SIZE_SCREENS]
        written += save(shots, base / layout)
    return written
