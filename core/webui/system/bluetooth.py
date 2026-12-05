#!/usr/bin/env python3
"""webui/system/bluetooth.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

Bluetooth input endpoints.

Contents:
  - send_bluetooth_status_json         -- GET /api/bluetooth/status
  - send_bluetooth_pair_window_json    -- GET /api/bluetooth/pair_window
  - send_bluetooth_*_post_json         -- the Bluetooth POST endpoints
"""

from __future__ import annotations

from __future__ import annotations

import logging


from autostream_bluetooth_client import BluetoothClient
from autostream_bluetooth_facts import (
    bluetooth_installed,
    bluetooth_onboard_enabled,
    bluetooth_services_enabled,
    onboard_radio_refused,
    read_boot_config,
)
from autostream_bluetooth_presentation import (
    BLUETOOTH_BUSY_TEXT,
    BLUETOOTH_ENABLE_REFUSED_TEXT,
    bluetooth_card_view,
    onboard_refused_text,
)
from autostream_bluetooth_protocol import (
    ERR_BUSY,
    ERR_INVALID_BUFFER_MS,
    ERR_NO_WINDOW,
    ERR_UNKNOWN_DEVICE,
    ERR_WINDOW_ADOPTING,
    ERR_WINDOW_CLOSING,
    MAC_RE,
    MAX_BUFFER_MS,
    MIN_BUFFER_MS,
)
from autostream_config import BLUETOOTH_INPUT_INDEX, audio_section_name
from autostream_intents import Intent, submit
from autostream_state import Origin
from autostream_sysutils import bt_onboard_set
from webui import common

# -----------------------------------------------------------------------------
# Bluetooth input — thin translations onto BluetoothClient plus the
# sysutils enable/disable/onboard wrappers.  The pairing/forget
# handlers below return {"ok": false, "error": "bluetooth_unavailable"}
# (tunneled through send_browser_api_error as a semantic 503, following the
# same pattern as send_network_status_json) when the subsystem isn't
# installed, the daemon socket is absent, or the daemon reply is malformed
# -- callers never see a bare exception.
# A daemon that replies busy is a retryable 503 "busy" with the message.
# -----------------------------------------------------------------------------

_BLUETOOTH_WINDOW_ALLOWED_ACTIONS = frozenset({"start", "stop"})
_BLUETOOTH_SERVICES_ALLOWED_ACTIONS = frozenset({"enable", "disable"})
_BLUETOOTH_SERVICES_MESSAGES = {
    ("enable", True): "Bluetooth services enabled.",
    ("disable", True): "Bluetooth services disabled.",
    ("enable", False): "Failed to enable Bluetooth services.",
    ("disable", False): "Failed to disable Bluetooth services.",
}
# The reply when the subsystem is not installed, the daemon does not answer,
# or its reply cannot be used.
_UNAVAILABLE = "bluetooth_unavailable"


def _send_busy(handler) -> None:
    """The daemon did not finish the request in time: it may still take
    effect, and the next status or poll shows whether it did."""
    common.send_browser_api_error(
        handler, 503, ERR_BUSY, retryable=True, extra={"message": BLUETOOTH_BUSY_TEXT},
    )


def _is_busy(result) -> bool:
    return isinstance(result, dict) and result.get("error") == ERR_BUSY


def send_bluetooth_status_json(handler, state) -> None:
    """GET /api/bluetooth/status -- install/enable/onboard flags + daemon status.

    Always returns HTTP 200 with ``ok: true`` -- the daemon being down
    (expected whenever services are disabled) is reported as ``daemon:
    null``, not as a request failure, so the Bluetooth card can render its
    disabled state from a single successful poll rather than special-casing
    an error response.

    When installed, attempts a live daemon query first (freshest); falls
    back to the cache populated by the webui's background scan loop
    (``WebUIState.get_bluetooth_status``) if the live query fails.

    Also returns a ``ui`` object: the Bluetooth card's view of the same
    ``daemon`` status and board facts (``bluetooth_card_view``), which the
    Setup page's render also uses, so the card cannot disagree between
    the first render and this poll. The page's script shows it as given. A
    daemon that replies busy is treated as one that does not answer.
    """
    installed = bluetooth_installed()
    boot_config = read_boot_config() if installed else None
    services_enabled = bluetooth_services_enabled() if installed else False
    onboard_enabled = bluetooth_onboard_enabled(config_text=boot_config) if installed else False
    onboard_refused = onboard_radio_refused(config_text=boot_config) if installed else None

    daemon = None
    if installed:
        try:
            daemon = BluetoothClient().status()
        except Exception:
            daemon = None
        if not isinstance(daemon, dict) or daemon.get("ok") is not True:
            cached = state.get_bluetooth_status() if state is not None else None
            daemon = cached if isinstance(cached, dict) and cached.get("ok") is True else None

    view = bluetooth_card_view(
        daemon, services_enabled=services_enabled, onboard_enabled=onboard_enabled,
        onboard_refused=onboard_refused,
    )
    common.send_json(handler, 200, {
        "ok": True,
        "installed": installed,
        "services_enabled": services_enabled,
        "onboard_enabled": onboard_enabled,
        # Why the onboard radio may not be turned on here, as a reason code, or null.
        "onboard_refused": onboard_refused,
        "daemon": daemon,
        "ui": view,
    })


def send_bluetooth_pair_window_json(handler, state=None) -> None:
    """GET /api/bluetooth/pair_window -- the pairing screen's poll.

    One round trip to the daemon that is both the window's heartbeat (the
    daemon closes the window when these stop for thirty seconds) and its
    list. There is no separate heartbeat route, and this process keeps no
    window state, so a short WebUI restart is invisible to the window. A
    daemon that replies busy is a retryable 503 ``busy`` carrying the
    message.
    """
    if not bluetooth_installed():
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    result = BluetoothClient().window_poll()
    if _is_busy(result):
        _send_busy(handler)
        return
    if not isinstance(result, dict) or result.get("ok") is not True:
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    common.send_json(handler, 200, result)


def send_bluetooth_pair_window_post_json(handler, json_obj) -> None:
    """POST /api/bluetooth/pair_window {"action": "start"|"stop"}.

    ``start`` opens the window (or attaches to one already open); a daemon
    still cleaning up the last window replies ``window_closing``, surfaced
    as a 409 for the screen to retry on its next poll. ``stop`` is best
    effort and always succeeds when the daemon answers: a window that has
    already closed is the goal state. Anything else is a 503
    ``bluetooth_unavailable``. A daemon that replies busy is a retryable
    503 ``busy`` carrying the message.
    """
    if not bluetooth_installed():
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    if not isinstance(json_obj, dict):
        common.send_browser_api_error(handler, 400, "JSON object required")
        return
    action = json_obj.get("action")
    extra = set(json_obj.keys()) - {"action", "csrf_token"}
    if action not in _BLUETOOTH_WINDOW_ALLOWED_ACTIONS or extra:
        common.send_browser_api_error(handler, 400, "Invalid action")
        return

    client = BluetoothClient()
    result = client.window_start() if action == "start" else client.window_stop()
    if _is_busy(result):
        _send_busy(handler)
        return
    if not isinstance(result, dict):
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    error = result.get("error")
    if result.get("ok") is True or (action == "stop" and error == ERR_NO_WINDOW):
        common.send_json(handler, 200, {"ok": True, "action": action})
        return
    if error == ERR_WINDOW_CLOSING:
        common.send_browser_api_error(handler, 409, ERR_WINDOW_CLOSING)
        return
    common.send_browser_api_error(handler, 503, _UNAVAILABLE)


# Daemon refusals of a tap -> HTTP status. Anything else is a 503.
_BLUETOOTH_PAIR_ERRORS = {
    ERR_WINDOW_ADOPTING: 409,
    ERR_NO_WINDOW: 409,
    ERR_UNKNOWN_DEVICE: 404,
}


def send_bluetooth_pair_post_json(handler, json_obj) -> None:
    """POST /api/bluetooth/pair {"address": <mac>} -- the user's tap on an
    entry in the pairing window's list; server-side MAC validation.

    This only means the daemon has *started* adopting the device; the
    outcome arrives through ``GET /api/bluetooth/pair_window``. A tap while
    another is running is a 409 ``window_adopting``, a tap with no window
    open a 409 ``no_window``, and a device no longer in the list a 404
    ``unknown_device``. A daemon that replies busy is a retryable 503
    ``busy`` carrying the message.
    """
    if not bluetooth_installed():
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    if not isinstance(json_obj, dict):
        common.send_browser_api_error(handler, 400, "JSON object required")
        return
    address = json_obj.get("address")
    extra = set(json_obj.keys()) - {"address", "csrf_token"}
    if not isinstance(address, str) or not MAC_RE.match(address) or extra:
        common.send_browser_api_error(handler, 400, "Invalid address")
        return

    result = BluetoothClient().pair(address)
    if _is_busy(result):
        _send_busy(handler)
        return
    if not isinstance(result, dict):
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    if result.get("ok") is not True:
        error = str(result.get("error") or "")
        status = _BLUETOOTH_PAIR_ERRORS.get(error)
        if status is not None:
            common.send_browser_api_error(handler, status, error)
        else:
            common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return

    common.send_json(handler, 200, {"ok": True})


def send_bluetooth_forget_post_json(handler) -> None:
    """POST /api/bluetooth/forget: RemoveDevice + clear daemon state. A
    daemon that replies busy is a retryable 503 ``busy`` carrying the
    message."""
    if not bluetooth_installed():
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    result = BluetoothClient().forget()
    if _is_busy(result):
        _send_busy(handler)
        return
    if not isinstance(result, dict) or result.get("ok") is not True:
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    common.send_json(handler, 200, {"ok": True})


def send_bluetooth_services_post_json(handler, state, json_obj) -> None:
    """POST /api/bluetooth/services {"action": "enable"|"disable"}.

    The services switch is input 3's enable, so this is a settings apply of
    ``audio3.enabled``: one path for this route and the input card's
    switch. Its live effect switches the services and reloads the inputs;
    a switch that fails leaves the flag as it was and is reported here.
    Disabling implicitly stops any active stream -- that is handled inside
    the systemd unit stop, not here. Turning Bluetooth on where the board's
    only radio is on the mini UART is refused with its own message. Closed
    action set, extra keys rejected.
    """
    if not bluetooth_installed():
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    if not isinstance(json_obj, dict):
        common.send_browser_api_error(handler, 400, "JSON object required")
        return
    action = json_obj.get("action")
    extra = set(json_obj.keys()) - {"action", "csrf_token"}
    if action not in _BLUETOOTH_SERVICES_ALLOWED_ACTIONS or extra:
        common.send_browser_api_error(handler, 400, "Invalid action")
        return

    enable = action == "enable"
    reply = submit(Intent(
        "settings.apply",
        {"changes": ((f"{audio_section_name(BLUETOOTH_INPUT_INDEX)}.enabled", enable),)},
        Origin.USER, "webui", context=state))
    outcomes = reply.result.get("outcomes") if reply.ok else None
    outcome = outcomes[0] if outcomes else {}
    ok = bool(outcome.get("live"))
    message = _BLUETOOTH_SERVICES_MESSAGES[(action, ok)]
    # A refusal carries the sentence the user should read.
    if not ok and outcome.get("live_error") == BLUETOOTH_ENABLE_REFUSED_TEXT:
        message = BLUETOOTH_ENABLE_REFUSED_TEXT
    if not reply.ok:
        logging.warning("send_bluetooth_services_post_json: %s failed: %s", action, reply.error)
    common.send_json(handler, 200, {"ok": ok, "message": message})


def send_bluetooth_onboard_post_json(handler, json_obj) -> None:
    """POST /api/bluetooth/onboard {"enabled": bool}.

    Edits ``dtoverlay=disable-bt`` in config.txt via ``bt_onboard_set()``.
    When config.txt changed, ``reboot_required: true`` tells the frontend
    to drive the existing reboot holding-page flow; a request that changed
    nothing has no ``reboot_required``. This handler does not reboot.

    Turning the radio on is refused on a board whose power hardware leaves
    it on the mini UART (``onboard_radio_refused``), so the API cannot do
    what the Setup card does not offer. Turning it off is always allowed.
    """
    if not bluetooth_installed():
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    if not isinstance(json_obj, dict):
        common.send_browser_api_error(handler, 400, "JSON object required")
        return
    enabled = json_obj.get("enabled")
    extra = set(json_obj.keys()) - {"enabled", "csrf_token"}
    if not isinstance(enabled, bool) or extra:
        common.send_browser_api_error(handler, 400, "Invalid enabled value")
        return

    refused = onboard_radio_refused() if enabled else None
    if refused:
        common.send_json(handler, 200, {"ok": False, "message": onboard_refused_text(refused)})
        return

    try:
        ok, message, reboot_required = bt_onboard_set(enabled)
    except Exception as e:
        logging.exception("send_bluetooth_onboard_post_json: bt_onboard_set failed")
        common.send_json(handler, 200, {"ok": False, "message": str(e)})
        return
    resp: dict = {"ok": bool(ok), "message": str(message)}
    if ok and reboot_required:
        resp["reboot_required"] = True
    common.send_json(handler, 200, resp)


def send_bluetooth_buffer_post_json(handler, json_obj) -> None:
    """POST /api/bluetooth/buffer {"buffer_ms": int} -- daemon configure passthrough.

    Server-side range validation (100-500 ms, matching the card's slider)
    happens before ever touching the daemon; the daemon's own
    ``invalid_buffer_ms`` rejection (defence in depth) is surfaced as 400
    too. An unreachable daemon is a 503 ``bluetooth_unavailable``. A daemon
    that replies busy is a retryable 503 ``busy`` carrying the message.
    """
    if not bluetooth_installed():
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    if not isinstance(json_obj, dict):
        common.send_browser_api_error(handler, 400, "JSON object required")
        return
    buffer_ms = json_obj.get("buffer_ms")
    extra = set(json_obj.keys()) - {"buffer_ms", "csrf_token"}
    if (
        isinstance(buffer_ms, bool)
        or not isinstance(buffer_ms, int)
        or not (MIN_BUFFER_MS <= buffer_ms <= MAX_BUFFER_MS)
        or extra
    ):
        common.send_browser_api_error(handler, 400, ERR_INVALID_BUFFER_MS)
        return

    result = BluetoothClient().configure(buffer_ms)
    if _is_busy(result):
        _send_busy(handler)
        return
    if not isinstance(result, dict):
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    if result.get("ok") is not True:
        if result.get("error") == ERR_INVALID_BUFFER_MS:
            common.send_browser_api_error(handler, 400, ERR_INVALID_BUFFER_MS)
            return
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    common.send_json(handler, 200, {"ok": True, "buffer_ms": buffer_ms})


def send_bluetooth_discoverable_post_json(handler, json_obj) -> None:
    """POST /api/bluetooth/discoverable {"enabled": bool} -- the "Always
    discoverable" switch, a daemon configure passthrough.

    A non-bool value is a 400 ``invalid_enabled``; an unreachable or
    refusing daemon is a 503 ``bluetooth_unavailable``. A daemon that
    replies busy is a retryable 503 ``busy`` carrying the message.
    """
    if not bluetooth_installed():
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    if not isinstance(json_obj, dict):
        common.send_browser_api_error(handler, 400, "JSON object required")
        return
    enabled = json_obj.get("enabled")
    extra = set(json_obj.keys()) - {"enabled", "csrf_token"}
    if not isinstance(enabled, bool) or extra:
        common.send_browser_api_error(handler, 400, "invalid_enabled")
        return

    result = BluetoothClient().configure(always_discoverable=enabled)
    if _is_busy(result):
        _send_busy(handler)
        return
    if not isinstance(result, dict) or result.get("ok") is not True:
        common.send_browser_api_error(handler, 503, _UNAVAILABLE)
        return
    common.send_json(handler, 200, {"ok": True, "always_discoverable": enabled})

# -----------------------------------------------------------------------------
# Route-table adapters
# -----------------------------------------------------------------------------


def _route_post_bluetooth_pair_window(handler, state, body_str):
    send_bluetooth_pair_window_post_json(handler, common._route_post_json_obj(handler))


def _route_post_bluetooth_pair(handler, state, body_str):
    send_bluetooth_pair_post_json(handler, common._route_post_json_obj(handler))


def _route_post_bluetooth_forget(handler, state, body_str):
    send_bluetooth_forget_post_json(handler)


def _route_post_bluetooth_services(handler, state, body_str):
    send_bluetooth_services_post_json(handler, state, common._route_post_json_obj(handler))


def _route_post_bluetooth_onboard(handler, state, body_str):
    send_bluetooth_onboard_post_json(handler, common._route_post_json_obj(handler))


def _route_post_bluetooth_buffer(handler, state, body_str):
    send_bluetooth_buffer_post_json(handler, common._route_post_json_obj(handler))


def _route_post_bluetooth_discoverable(handler, state, body_str):
    send_bluetooth_discoverable_post_json(handler, common._route_post_json_obj(handler))
