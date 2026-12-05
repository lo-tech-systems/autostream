"""dial_hd_state.py: the HD dial's state, built from a core snapshot.

build_parts() turns a CoreSnapshot (plus the dial's own panel and settings,
the warning descriptors and the clock readings it is handed) into the two
parts the HD page's state route and event stream send: `dial`, what the dial
itself knows, and `focused`, the focused appliance's own parts. No I/O, no
locks and no clock reads: everything that varies is an argument, so the same
input is the same output, which is what the golden tests and the offline
preview rely on.

The `dial` part carries nothing the page does not draw. Artwork is a local key and URL
(never the appliance's own URL), appliances are shown by id and display
name, and appliance-supplied text arrives already cleaned by the core and is
capped again here so one pathological reply cannot bloat the stream.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from autostream_eq_bands import OUTPUT_PEQ_BANDS
from dial_config import BRIGHTNESS_DEFAULT, BRIGHTNESS_MAX, SLEEP_AFTER_CHOICES_S, SLEEP_AFTER_DEFAULT_S
from dial_core_state import (
    AUTH_AUTHORIZED, AUTH_UNAUTHORIZED, PIN_LENGTH, awaiting_pin, paused_ids, pin_line, pin_prompt, pin_window_end,
)
from dial_display_views import NEEDS_UPDATE_TEXT, NOT_AUTHORISED_TEXT
from dial_peer_view import outputs_state
from dial_pin_text import PIN_BUSY_TEXT, PIN_WAIT_TEXT
from dial_refusal_text import DIAL_REFUSAL_TEXT
from dial_repeat_store import REPEAT_LAYOUTS
from dial_settings_text import (
    RESTART_CONFIRM_TITLE,
    UPDATE_AVAILABLE_TEXT,
    UPDATE_CHECK_BUTTON_TEXT,
    UPDATE_CONFIRM_BUTTON_TEXT,
    UPDATE_CONFIRM_TEXT,
    UPDATE_CONFIRM_TITLE,
    UPDATE_STARTING_TEXT,
    UPDATE_STATUS_TEXT,
    UPDATE_TO_BUTTON_TEXT,
    WIFI_SETUP_CONFIRM_TEXT,
    WIFI_SETUP_CONFIRM_TITLE,
    WIFI_SETUP_CONTINUE_TEXT,
    WIFI_SETUP_FAILED_TEXT,
    WIFI_SETUP_STARTING_TEXT,
)
from dial_values import clamp_percent, int_or_none
from dial_warning_bell import appliance_bell, descriptor_map, dial_bell
from dial_warning_text import RESTART_TEXT, WIFI_SETUP_STATUS_IDS
from dial_warnings import ACTION_CLOSE

# What the page posts to end a status card (a warning card is put away in the
# page and posts nothing).
STATUS_CLOSE_ACTION = "status_close"

# The version of the `dial` part, bumped for a change in its shape. The page does
# not check it: it is there for whoever reads the stream.
DIAL_PART_VERSION = 6

# The appliance's own parts the `focused` part passes through; the page reads
# nothing else of the appliance's state.
FOCUSED_PART_NAMES = ("session", "repeat", "track", "inputs", "outputs", "eq")

# No string in the body is longer than this many characters.
STRING_MAX = 200

# Where the page fetches the held artwork from, by key.
ARTWORK_PATH = "/api/v1/artwork/"

# The blurred backdrop of the held artwork hangs off the artwork's own path.
BACKDROP_SUFFIX = "/backdrop"

_REPLAYING_STATES = ("replaying", "fading_out")

# The words the page shows that the small screen shows too, so that both say
# them the same way: what a refused request says, how an appliance row names
# the two states the dial words, and the software update, Restart and Wi-Fi
# setup rows and cards. {version} is the release the update check found.
TEXTS = {
    "refusals": DIAL_REFUSAL_TEXT,
    "appliance": {"not_authorised": NOT_AUTHORISED_TEXT, "needs_update": NEEDS_UPDATE_TEXT},
    "software": {
        "check_status": UPDATE_STATUS_TEXT,
        "available": UPDATE_AVAILABLE_TEXT,
        "check_button": UPDATE_CHECK_BUTTON_TEXT,
        "update_button": UPDATE_TO_BUTTON_TEXT,
        "starting": UPDATE_STARTING_TEXT,
        "update_card": {
            "title": UPDATE_CONFIRM_TITLE, "message": UPDATE_CONFIRM_TEXT, "button": UPDATE_CONFIRM_BUTTON_TEXT,
        },
        "restart_card": {"title": RESTART_CONFIRM_TITLE, "button": RESTART_TEXT},
        "wifi_card": {
            "title": WIFI_SETUP_CONFIRM_TITLE, "message": WIFI_SETUP_CONFIRM_TEXT,
            "button": WIFI_SETUP_CONTINUE_TEXT,
        },
        "wifi_starting": WIFI_SETUP_STARTING_TEXT,
        "wifi_failed": WIFI_SETUP_FAILED_TEXT,
    },
}

# The output equaliser's six filters, in the order of the appliance's band
# values: the page draws the response curve from them.
EQ_BANDS = tuple(
    {"id": band["key"][:-3], "type": band["type"], "hz": band["freq_hz"], "q": band["q"]}
    for band in OUTPUT_PEQ_BANDS
)

# What the page's replay row shows for each repeat state: its controls left
# to right, and what its timer reads (nothing, the recording's length from
# zero, or the replay's position) and whether it is dimmed. Which of the
# controls can be used is the small screen's rule (REPEAT_LAYOUTS); recording
# and pending offer the arm switch alone, and it is always usable.
_PLAY_ROW = ("play", "stop", "counter")
_REPLAY_ROW = ("restart", "stop", "counter")
_REPLAY_ROWS = {
    "idle": (_PLAY_ROW, "none", True),
    "recording": (("arm",), "none", False),
    "pending": (("arm",), "none", False),
    "hold": (_PLAY_ROW, "length", False),
    "replaying": (_REPLAY_ROW, "position", False),
    "fading_out": (_REPLAY_ROW, "position", True),
}


def _text(value: Any) -> str:
    """*value* as a string no longer than STRING_MAX, "" for None."""
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return value[:STRING_MAX]


def _round(value: Any, places: int = 1) -> float:
    try:
        return round(float(value), places)
    except (TypeError, ValueError, OverflowError):
        return 0.0


def _call(fn, argument):
    """What a descriptor's text function says for *argument*, None when it
    has none or raises."""
    if fn is None:
        return None
    try:
        return fn(argument)
    except Exception:
        return None


# ---- the parts ---------------------------------------------------------------


def _dial_block(snapshot) -> dict:
    info = snapshot.dial
    return {
        "name": info.name,
        "version": info.version,
        "uuid": info.uuid,
        "address": info.ip,
        "inputs": list(info.inputs),
        "volume_scope": info.volume_scope,
        "mute_scope": info.mute_scope,
    }


def _replay_row(state: str) -> dict | None:
    """The replay row for a repeat *state*, None for a state that has none."""
    if state not in _REPLAY_ROWS:
        return None
    controls, time, dim = _REPLAY_ROWS[state]
    _, start_enabled, stop_enabled, stop_pressed = REPEAT_LAYOUTS[state]
    live = {"arm"}
    if start_enabled:
        live.add("restart" if "restart" in controls else "play")
    if stop_enabled and not stop_pressed:
        live.add("stop")
    return {"controls": list(controls), "usable": [c for c in controls if c in live], "time": time, "dim": dim}


def _repeat_block(record) -> dict | None:
    if record is None:
        return None
    position = record.position_seconds
    # What the listener hears trails the reported position by the
    # appliance's audio start buffer; the page's timer follows this figure.
    # The position is the reported one, as of observed_at, and a replay's can
    # be below zero, so whoever carries it on to a later time stops it at zero
    # only then.
    heard = position - record.latency_seconds
    if record.state != "replaying":
        heard = max(0.0, heard)
    return {
        "available": record.available,
        "state": record.state,
        "armed": record.armed,
        "recording_s": _round(record.recording_seconds),
        "position_s": _round(heard),
        "duration_s": _round(record.duration_seconds),
        "latency_s": _round(record.latency_seconds),
        "row": _replay_row(record.state),
        # When the appliance last reported this record (the core's clock); the
        # page compares it with a request's changed_at to know a report is newer.
        "observed_at": _round(record.observed_at, 3),
    }


def _entry_block(entry) -> dict:
    return {
        "key": entry.key, "source": entry.source, "severity": entry.severity,
        "title": entry.title, "message": entry.message, "detail": entry.detail,
        "actions": list(entry.actions),
    }


def _bell_block(bell) -> dict:
    """A bell as the page lists it: its worst severity (None when empty) and
    its entries in order."""
    return {"severity": bell.severity, "entries": [_entry_block(e) for e in bell.entries]}


def _appliance_block(a) -> dict:
    return {
        "id": a.appliance_id,
        "name": a.name,
        "auth": a.auth,
        "playing": bool(a.playing),
        "replaying": a.repeat is not None and a.repeat.state in _REPLAYING_STATES,
        # An appliance that answered with a refusal, or that runs another
        # protocol than this dial's, is reachable; its auth and update_needed
        # say the rest.
        "reachable": a.status_error is None or a.status_error in ("unauthorized", "protocol"),
        "repeat": _repeat_block(a.repeat),
        "warnings": [_entry_block(e) for e in appliance_bell(a).entries],
        "webui": f"{a.webui_scheme}://{a.webui_host}:{a.webui_port}/" if a.webui_host else "",
        "update_needed": a.status_error == "protocol",
    }


def _paused_ids(peer) -> list:
    """The speakers a resume would restart, as the small screen's mute button
    takes them (see dial_core_state.paused_ids): from the focused appliance's
    own outputs."""
    if peer is None:
        return []
    return list(paused_ids(outputs_state(peer.peer_id, peer.parts)))


def _focus_block(snapshot) -> dict:
    focus = snapshot.focus
    return {
        "appliance_id": snapshot.focused_id(),
        "manual": focus.manual_id is not None,
        "pending": focus.pending is not None,
        "idle": bool(focus.idle_focus),
        "paused_ids": _paused_ids(snapshot.focused_peer),
    }


def _artwork_block(snapshot) -> dict | None:
    artwork = snapshot.artwork
    if artwork is None:
        return None
    url = ARTWORK_PATH + artwork.key
    return {"key": artwork.key, "url": url, "backdrop_url": url + BACKDROP_SUFFIX}


def _request_block(held, now: float) -> dict | None:
    if held is None:
        return None
    window_end = pin_window_end(held)
    return {
        "appliance_id": held.appliance_id,
        "kind": held.kind,
        "state": held.state,
        "error": held.error,
        "output_id": held.output_id,
        "retry_after_s": held.retry_after_s,
        # An opaque identity for the page to remember a dismissal by; never drawn.
        "requested_at": held.requested_at,
        # When the request reached its current state, on the same clock.
        "changed_at": _round(held.changed_at, 3),
        "awaiting_pin": awaiting_pin(held, now),
        # Absolute times on the body's "now" clock: when a rate-limit wait
        # ends, and when an outcome stops being answered on the screen (null
        # for a request that takes no PIN).
        "retry_until": _round(held.changed_at + held.retry_after_s, 3),
        "awaiting_until": None if window_end is None else _round(window_end, 3),
    }


def _pin_prompt_block(snapshot, now: float) -> dict | None:
    """The keypad the core would show for the outputs request, or None. The
    page keeps its own dismissal (by `token`) and counts the window and any
    wait down on its own clock, so the block carries the absolute times and
    the wait's wording rather than the seconds left; `line` is what the
    keypad says once any wait is over."""
    held = snapshot.outputs_request
    prompt = pin_prompt(held, snapshot.focused_id(), None, now)
    if prompt is None:
        return None
    return {
        "appliance_id": prompt.appliance_id,
        "output_id": prompt.output_id,
        "token": prompt.token,
        "key": prompt.key,
        "busy": prompt.busy,
        "line": pin_line(held, 0)[0],
        "until": None if prompt.until is None else _round(prompt.until, 3),
        "wait_until": _round(prompt.wait_until, 3),
        "length": PIN_LENGTH,
        "busy_text": PIN_BUSY_TEXT,
        "wait_text": PIN_WAIT_TEXT,
    }


def _card_progress(value) -> int | None:
    value = int_or_none(value)
    return None if value is None else clamp_percent(value)


def _status_block(snapshot, descriptors: dict) -> dict | None:
    """The status the page shows by itself (an update running or finished),
    or None. It closes by asking the core; a warning is put away in the page
    and has no card here."""
    state = next((s for s in snapshot.warnings if s.active and s.id == snapshot.due_status_id), None)
    descriptor = descriptors.get(state.id) if state is not None else None
    if descriptor is None:
        return None
    return {
        "id": state.id,
        # The dial's own Wi-Fi setup screen: the page's wait for it ends here.
        "wifi_setup": state.id in WIFI_SETUP_STATUS_IDS,
        "severity": descriptor.severity(state.reading),
        "title": _call(descriptor.title_text, state.reading) or descriptor.title,
        "message": _call(descriptor.message_text, state.reading) or "",
        "detail": _call(descriptor.detail_text, state.reading) or "",
        "progress": _card_progress(_call(descriptor.progress, state.reading)),
        "busy": descriptor.busy,
        "buttons": [
            {"label": b.label, "action": STATUS_CLOSE_ACTION if b.action == ACTION_CLOSE else b.action}
            for b in descriptor.buttons
        ],
    }


def _network_block(view) -> dict | None:
    if view is None:
        return None
    return {"link": view.link, "ssid": view.ssid, "signal": view.signal, "bars": view.bars}


def _sd_health_block(view) -> dict | None:
    if view is None:
        return None
    return {"status": view.status, "percent": view.percent}


def _update_block(view) -> dict | None:
    if view is None or not view.status:
        return None
    return {
        "status": view.status,
        "phase": view.phase,
        "percent": view.percent,
        "tag": view.tag,
        "previous_tag": view.previous_tag,
        "rolled_back": bool(view.rolled_back),
    }


def _update_check_block(check) -> dict:
    """The latest check for a newer release of the dial's own software, as the
    pull-down's Software update row shows it."""
    return {
        "state": check.state, "installed": check.installed, "candidate": check.candidate,
        "channel": check.channel, "checked_at": _round(check.checked_at, 3),
    }


def _panel_block(panel: "Mapping | None", settings: "Mapping | None") -> dict:
    panel = panel or {}
    settings = settings or {}

    def pick(key, default):
        if key in panel:
            return panel[key]
        return settings.get(key, default)

    return {
        "asleep": bool(panel.get("asleep", False)),
        "brightness": pick("brightness", BRIGHTNESS_DEFAULT),
        "sleep_after_s": pick("sleep_after_s", SLEEP_AFTER_DEFAULT_S),
        "sleep_choices": list(SLEEP_AFTER_CHOICES_S),
        "brightness_max": BRIGHTNESS_MAX,
        "backlight": _text(panel.get("backlight", "none")),
        "kiosk": bool(panel.get("kiosk", False)),
    }


def _recovery_block(recovery) -> dict:
    if isinstance(recovery, Mapping):
        active = recovery.get("active", False)
        confirmed = recovery.get("confirmed", False)
    elif recovery:
        active, confirmed = recovery[0], recovery[1]
    else:
        active = confirmed = False
    return {"active": bool(active), "confirmed": bool(confirmed)}


def _power_block(snapshot) -> dict:
    held = snapshot.power
    return {"state": held.state, "changed_at": _round(held.changed_at, 3)}


def _capped(value):
    """*value* with every string cut to STRING_MAX characters."""
    if isinstance(value, str):
        return value[:STRING_MAX]
    if isinstance(value, dict):
        return {k: _capped(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_capped(v) for v in value]
    return value


def _start_failure_block(snapshot) -> dict | None:
    """The raised "could not start" notice, or None."""
    held = snapshot.start_failure
    if held is None:
        return None
    return {"appliance_id": held.appliance_id, "key": held.key, "unit_id": held.unit_id,
            "name": held.name, "reason": held.reason, "raised_at": _round(held.raised_at, 3)}


# ---- the two parts ------------------------------------------------------------


def _dial_part(
    snapshot, *, descriptors: "Mapping | Iterable | None" = None, panel: "Mapping | None" = None,
    settings: "Mapping | None" = None, recovery=None, now: float = 0.0,
) -> dict:
    """The part about the dial itself, with none of the appliance's own parts
    and no reading that moves with the clock, so it changes only when
    something in it does. A replaying record's position is the reported one,
    as of its observed_at.

    *descriptors* are the warning descriptors by id (or an iterable of them),
    the dial's own and any registered for appliances. *panel* is the panel's
    view (asleep, brightness, sleep_after_s, backlight) and *settings* the
    dial's screen settings, which fill in what the panel does not say.
    *recovery* is (active, confirmed) or a mapping with those keys. *now* is
    the monotonic time (the request deadlines are readings on it)."""
    descriptors = descriptor_map(descriptors)
    appliances = [
        _appliance_block(a)
        for a in snapshot.appliances
        if a.appliance_id and a.auth in (AUTH_AUTHORIZED, AUTH_UNAUTHORIZED)
    ]
    focus = _focus_block(snapshot)
    focus["reporting_id"] = snapshot.focus.reporting_id
    body = {
        "v": DIAL_PART_VERSION,
        "started": snapshot.ticks > 0,
        "polling": bool(snapshot.polling),
        "dial": _dial_block(snapshot),
        "focus": focus,
        "appliances": appliances,
        "artwork": _artwork_block(snapshot),
        "transport": _request_block(snapshot.transport, now),
        "outputs_request": _request_block(snapshot.outputs_request, now),
        "pin_prompt": _pin_prompt_block(snapshot, now),
        "start_failure": _start_failure_block(snapshot),
        "bell": _bell_block(dial_bell(snapshot, descriptors)),
        "status": _status_block(snapshot, descriptors),
        "network": _network_block(snapshot.network),
        "sd_health": _sd_health_block(snapshot.sd_health),
        "update": _update_block(snapshot.update),
        "update_check": _update_check_block(snapshot.update_check),
        "panel": _panel_block(panel, settings),
        "recovery": _recovery_block(recovery),
        "power": _power_block(snapshot),
        "eq_bands": list(EQ_BANDS),
        "texts": TEXTS,
    }
    return _capped(body)


def _focused_part(peer) -> dict | None:
    """The focused appliance's snapshot as the core folded it, limited to the
    parts the page reads and passed through as the appliance sent them."""
    if peer is None:
        return None
    return {
        "id": peer.peer_id,
        "boot": peer.boot,
        "version": peer.version,
        "reachable": bool(peer.reachable),
        "access": peer.access,
        "parts": {name: peer.parts[name] for name in FOCUSED_PART_NAMES if name in peer.parts},
    }


def build_parts(
    snapshot, *, descriptors: "Mapping | Iterable | None" = None, panel: "Mapping | None" = None,
    settings: "Mapping | None" = None, recovery=None, now: float = 0.0,
) -> dict:
    """The two parts of the page's state, {"dial": ..., "focused": ... | None}.
    Both come from the one *snapshot*: the focused part is the appliance
    snapshot the core folded into it, never a live read, so the roster and the
    focus always agree. Arguments as for _dial_part."""
    return {
        "dial": _dial_part(
            snapshot, descriptors=descriptors, panel=panel, settings=settings, recovery=recovery,
            now=now,
        ),
        "focused": _focused_part(snapshot.focused_peer),
    }
