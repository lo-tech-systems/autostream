"""dial_network.py — the dial's own view of its Wi-Fi link, own thread.

Polls the local Wi-Fi watcher's loopback status endpoint every
NETWORK_POLL_INTERVAL_S, classifies the device state into a link verdict
(connected / down / ignored / unknown), takes the joined SSID and the
configured one from the watcher's snapshot, grades the signal from the
kernel's own reading (/proc/net/wireless, through the shared grading), and
hands the resulting immutable NetworkView to the display manager (on_view,
wired to DialCore.on_network_view by dial_main.py). The latest view is also
kept here for lock-free reads (latest()), which is how the info page learns
the link, the SSIDs and the signal without spawning anything.

While a network screen is shown (the SPI info page, or an HD page connected
to the event stream; see set_screen_shown_source()) the worker also wakes
every SIGNAL_SHOWN_S to re-read the signal file alone, and hands on a new
view only when the grade or the bars changed. The watcher itself is still
polled every NETWORK_POLL_INTERVAL_S: it publishes no faster than that.

The worker thread never touches dial_display.DialDisplay._lock; the
callback is called with no lock held. Nothing here ever raises out of the
loop: a failed read yields an UNKNOWN view rather than a down one, so a
single missed poll can never flash the icon or raise the prompt.

While the watcher is in setup mode (its hotspot is up) the view also carries a
SetupView: the hotspot's name, whether a network is saved and why the hotspot
is up. request_fast_poll() asks the worker to poll every few seconds for a
while, so a change the person has just asked for shows promptly.

request_setup() and request_setup_cancel() ask the watcher to put up its
setup hotspot, or to leave it and rejoin the saved network, the same way: one
request at a time, on a short-lived thread, the outcome reported to a callback
and the poller sped up for the time the change takes.

request_reboot() asks the local offline-recovery CGI for a full OS reboot,
fire-and-forget on its own short-lived thread, rate-gated so a double tap
cannot queue two reboots. request_shutdown() asks the privileged helper for
a graceful power-off the same way, one request at a time.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import http.client
import json
import logging
import threading
import time
from dataclasses import dataclass
from typing import Callable

import dial_admin
from autostream_wifi_signal import (
    SIGNAL_NORMAL,
    SIGNAL_STRONG,
    SIGNAL_WEAK,
    grade_from_dbm,
    read_levels_dbm,
    word_for_grade,
)
from dial_values import parse_json_object, read_text_or

# The watcher publishes at most every 15 s; polling faster than that can
# only ever re-read the same snapshot, whether or not anything is shown.
NETWORK_POLL_INTERVAL_S = 15.0
# While a network screen is shown, the signal file (one read, no request)
# is re-read this often.
SIGNAL_SHOWN_S = 5.0
# One bounded loopback round trip per poll.
NETWORK_REQUEST_TIMEOUT_S = 4.0
# The snapshot is a few KB (a handful of adapters); the cap only stops a
# misbehaving responder from tying the worker up on an unbounded body.
_MAX_RESPONSE_BYTES = 256 * 1024

WATCHER_HOST = "127.0.0.1"
WATCHER_PORT = 9080
WATCHER_STATUS_PATH = "/network_status"
WATCHER_TOKEN_PATH = "/run/autostream/wifi-control.token"
WATCHER_TOKEN_HEADER = "X-Autostream-Wifi-Control"

# After a request that changes the watcher's mode, the worker polls this
# often until the window the request named has passed.
FAST_POLL_INTERVAL_S = 2.0

# The watcher's control endpoint: a queued action, which wakes the watcher
# and runs within a second or so.
WATCHER_CONTROL_PATH = "/network_control"
# How long the poller runs fast after a request the watcher accepted: the
# change itself takes several seconds (longer for a rejoin), and these
# windows leave room for a watcher that is busy with another change first.
SETUP_FAST_POLL_S = 60.0
SETUP_CANCEL_FAST_POLL_S = 90.0

# What a control request came to, reported to its callback.
CONTROL_OK = "ok"          # queued
CONTROL_BUSY = "busy"      # the watcher is already changing the network
CONTROL_FAILED = "failed"  # anything else

# The offline recovery page's reboot action, served by the dial's own
# nginx on port 80 and performed by the privileged helper. Same-origin
# guard: the CGI accepts a POST with this header and no Origin header.
REBOOT_HOST = "127.0.0.1"
REBOOT_PORT = 80
REBOOT_PATH = "/offline/reboot"
REBOOT_REQUEST_TIMEOUT_S = 4.0
# A second Restart tap inside this window is ignored: the first reboot is
# already on its way, and the helper's own delay means the box is still up
# for a few seconds after it is asked.
REBOOT_COOLDOWN_S = 60.0

# The privileged helper's power-off verb is run through the dial's own sudo
# grant. The helper waits a few seconds before powering off, so the dial's
# reply has gone out by then.
SHUTDOWN_REQUEST_TIMEOUT_S = 15.0
# How long a power-off the helper has scheduled may take to end this process
# (the helper's own delay, the timer's granularity, the services stopping).
SHUTDOWN_EXPECTED_S = 20.0

# Link verdicts, derived from the watcher's device.state.
LINK_CONNECTED = "connected"   # online, degraded
LINK_DOWN = "down"             # offline, recovering
LINK_IGNORED = "ignored"       # setup_mode, reboot_pending: neither flash nor prompt
LINK_UNKNOWN = "unknown"       # no snapshot yet, a failed read, or an unexpected value

# The watcher's device.state while its setup hotspot is up.
SETUP_STATE = "setup_mode"

_CONNECTED_STATES = frozenset(("online", "degraded"))
_DOWN_STATES = frozenset(("offline", "recovering"))
_IGNORED_STATES = frozenset(("setup_mode", "reboot_pending"))

# Signal category -> number of lit arcs on the idle screen's wifi glyph.
_BARS_FOR_CATEGORY = {SIGNAL_WEAK: 1, SIGNAL_NORMAL: 2, SIGNAL_STRONG: 3}


@dataclass(frozen=True)
class SetupView:
    """The watcher's setup hotspot, as one poll saw it.

    ssid: the hotspot's name ("" when it is not known yet).
    configured: whether a Wi-Fi network is saved on the dial.
    reason: why the hotspot is up, the watcher's own word for its purpose
      (first_run, explicit_reconfigure, manual, boot_recovery,
      usb_loss_recovery), "" when it is not given.
    """

    ssid: str = ""
    configured: bool = False
    reason: str = ""


@dataclass(frozen=True)
class NetworkView:
    """One poll's worth of link state, immutable.

    link: one of the LINK_* verdicts.
    bars: lit arcs for the idle icon, 0..3 — 0 unless link is connected.
    ssid: the joined SSID as the watcher reports it ("" if none).
    signal: the coarse category label ("" if none).
    setup: the setup hotspot's details while the watcher is in setup mode,
      else None.
    updated_at: time.monotonic() when this view was built.
    ifname: the primary interface the signal is read for ("" if none).
    configured_ssid: the saved network's SSID, joined or not ("" if none).
    """

    link: str = LINK_UNKNOWN
    bars: int = 0
    ssid: str = ""
    signal: str = ""
    updated_at: float = 0.0
    setup: "SetupView | None" = None
    ifname: str = ""
    configured_ssid: str = ""


UNKNOWN_VIEW = NetworkView()

_latest: NetworkView = UNKNOWN_VIEW
_on_view = None
_on_tick = None
_stop_event = threading.Event()
# Set to cut the worker's wait short (a fast-poll request, or a stop).
_wake_event = threading.Event()
_fast_poll_until = 0.0
# A fast-poll request asks for a watcher poll at the next wake.
_poll_due = False
# () -> whether a screen showing the link is up; None: never.
_screen_shown_source = None

_reboot_lock = threading.Lock()
_last_reboot_monotonic: "float | None" = None

_shutdown_lock = threading.Lock()
_shutdown_pending = False

_control_lock = threading.Lock()
_control_pending = False


def classify_device_state(state) -> str:
    """The watcher's device.state -> a LINK_* verdict. Pure. Anything that
    is not one of the known strings (including the pre-publish "unknown"
    placeholder) is LINK_UNKNOWN, never LINK_DOWN."""
    if not isinstance(state, str):
        return LINK_UNKNOWN
    if state in _CONNECTED_STATES:
        return LINK_CONNECTED
    if state in _DOWN_STATES:
        return LINK_DOWN
    if state in _IGNORED_STATES:
        return LINK_IGNORED
    return LINK_UNKNOWN


def _setup_from_snapshot(snapshot: dict) -> SetupView:
    """The setup hotspot's details from a snapshot in setup mode. Pure;
    missing or mistyped fields give the empty values."""
    device = snapshot.get("device")
    hotspot = snapshot.get("hotspot")
    device = device if isinstance(device, dict) else {}
    hotspot = hotspot if isinstance(hotspot, dict) else {}
    ssid = hotspot.get("ssid")
    reason = hotspot.get("reason")
    return SetupView(
        ssid=ssid if isinstance(ssid, str) else "",
        configured=device.get("wifi_configured") is True,
        reason=reason if isinstance(reason, str) else "",
    )


def bars_for_category(category: str) -> int:
    """Weak/Normal/Strong -> 1/2/3; anything else -> 0. Pure."""
    return _BARS_FOR_CATEGORY.get(category, 0)


def latest() -> NetworkView:
    """The most recent view — a plain reference read, safe from any
    thread. UNKNOWN_VIEW until the first poll lands."""
    return _latest


def start_network_worker(*, on_view=None, on_tick=None) -> None:
    """Start the background poll thread. on_view(view) is called after
    every poll with no lock held; on_tick(now) is called after that on the
    same thread, a housekeeping hook for slow readers that piggyback on
    this cadence rather than owning a thread (dial_sdhealth.tick). Either
    callback raising is swallowed by the loop, never allowed to kill the
    thread."""
    global _on_view, _on_tick
    _on_view = on_view
    _on_tick = on_tick
    _stop_event.clear()
    _wake_event.clear()
    threading.Thread(target=_worker, daemon=True, name="network-worker").start()


def stop_network_worker() -> None:
    """Test hook: end the loop at its next wake."""
    _stop_event.set()
    _wake_event.set()


def request_fast_poll(seconds: float, now: "float | None" = None) -> None:
    """Poll every FAST_POLL_INTERVAL_S for the next *seconds* (a window
    already running is only ever extended), starting with an immediate poll.
    Sets an event and writes a number: safe from the touch thread."""
    global _fast_poll_until, _poll_due
    if now is None:
        now = time.monotonic()
    _fast_poll_until = max(_fast_poll_until, now + seconds)
    _poll_due = True
    _wake_event.set()


def set_screen_shown_source(source) -> None:
    """Tell the worker how to ask whether a screen showing the link is up:
    *source* is a zero-arg callable (None: never shown). Called once at
    startup; the worker calls it from its own thread every wake."""
    global _screen_shown_source
    _screen_shown_source = source


def _screen_shown() -> bool:
    source = _screen_shown_source
    if source is None:
        return False
    try:
        return bool(source())
    except Exception:
        return False


def _poll_interval(now: float) -> float:
    """How long the worker waits before its next poll."""
    return FAST_POLL_INTERVAL_S if now < _fast_poll_until else NETWORK_POLL_INTERVAL_S


def _wait_until(next_poll: float, shown: bool) -> None:
    """Sleep to the next poll (or the next signal read while a network
    screen is shown), or less when a request wakes the worker."""
    timeout = max(0.0, next_poll - time.monotonic())
    if shown:
        timeout = min(timeout, SIGNAL_SHOWN_S)
    _wake_event.wait(timeout)
    _wake_event.clear()


def _read_token() -> str:
    return read_text_or(WATCHER_TOKEN_PATH)


def _loopback(method: str, host: str, port: int, path: str, *, timeout: float, headers: dict,
              body: "bytes | None" = None) -> "tuple[int, bytes] | None":
    """One request to a local service: (status, body up to the response
    cap), or None on any transport failure. Never follows a redirect."""
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            if body is None:
                conn.request(method, path, headers=headers)
            else:
                conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.read(_MAX_RESPONSE_BYTES)
        finally:
            conn.close()
    except Exception:
        return None


def _fetch_snapshot() -> "dict | None":
    """GET the watcher's status snapshot over loopback with the per-boot
    token. None on any failure: no token, a connection/timeout error, a
    non-200 status, a non-JSON or non-object body, or ok not true."""
    token = _read_token()
    if not token:
        return None
    reply = _loopback(
        "GET", WATCHER_HOST, WATCHER_PORT, WATCHER_STATUS_PATH,
        timeout=NETWORK_REQUEST_TIMEOUT_S, headers={WATCHER_TOKEN_HEADER: token},
    )
    if reply is None:
        return None
    status, raw = reply
    if status != 200:
        return None
    try:
        parsed = parse_json_object(raw.decode("utf-8"))
    except Exception:
        return None
    if parsed.get("ok") is not True:
        return None
    return parsed


def _text(value) -> str:
    return value if isinstance(value, str) else ""


def _local_category(ifname: str) -> str:
    """The signal category of *ifname* from the kernel's own reading, or ""
    when there is none (no row, a raw quality unit, no file)."""
    if not ifname:
        return ""
    try:
        dbm = read_levels_dbm().get(ifname)
    except Exception:
        return ""
    return word_for_grade(grade_from_dbm(dbm)) if dbm is not None else ""


def _signal_category(device: dict, ifname: str, previous: "NetworkView | None") -> str:
    """The category for a connected link: the dial's own reading, else the
    grade the watcher published, else (both silent, link still connected)
    the category the last view showed."""
    category = _local_category(ifname)
    if not category:
        published = device.get("primary_signal")
        grade = published.get("grade") if isinstance(published, dict) else ""
        category = word_for_grade(_text(grade))
    if not category and previous is not None and previous.link == LINK_CONNECTED:
        category = previous.signal
    return category


def _view_from_snapshot(snapshot: "dict | None", now: float,
                        previous: "NetworkView | None" = None) -> NetworkView:
    """Build the view for one poll. The signal is read only for a connected
    link: there is nothing to grade while offline."""
    device = snapshot.get("device") if isinstance(snapshot, dict) else None
    device = device if isinstance(device, dict) else {}
    state = device.get("state")
    link = classify_device_state(state)
    ifname = _text(device.get("primary_ifname"))
    ssid, signal, bars = "", "", 0
    if link == LINK_CONNECTED:
        ssid = _text(device.get("primary_ssid"))
        category = _signal_category(device, ifname, previous)
        bars = bars_for_category(category)
        signal = category if bars else ""
    setup = _setup_from_snapshot(snapshot) if state == SETUP_STATE and link == LINK_IGNORED else None
    return NetworkView(
        link=link, bars=bars, ssid=ssid, signal=signal, updated_at=now, setup=setup,
        ifname=ifname, configured_ssid=_text(device.get("configured_ssid")),
    )


def poll_once(now: "float | None" = None) -> NetworkView:
    """One poll: fetch, classify, publish as latest(). Never raises."""
    global _latest
    if now is None:
        now = time.monotonic()
    try:
        view = _view_from_snapshot(_fetch_snapshot(), now, _latest)
    except Exception:
        view = NetworkView(updated_at=now)
    _latest = view
    return view


def refresh_signal(now: "float | None" = None) -> "NetworkView | None":
    """Re-grade the latest view's signal from the signal file alone (no
    request to the watcher). Publishes and returns a new view only when the
    category or the bars changed, else None, so an unchanged reading never
    reaches the display or the HD page. Never raises."""
    global _latest
    if now is None:
        now = time.monotonic()
    view = _latest
    if view.link != LINK_CONNECTED:
        return None
    try:
        category = _local_category(view.ifname) or view.signal
    except Exception:
        return None
    bars = bars_for_category(category)
    signal = category if bars else ""
    if (signal, bars) == (view.signal, view.bars):
        return None
    view = dataclasses.replace(view, signal=signal, bars=bars, updated_at=now)
    _latest = view
    return view


def _deliver(view: NetworkView) -> None:
    if _on_view is not None:
        try:
            _on_view(view)
        except Exception:
            logging.debug("dial network: on_view callback raised", exc_info=True)


def _worker() -> None:
    """Poll the watcher every interval (sooner on a fast-poll request), and
    between polls re-read the signal every SIGNAL_SHOWN_S while a network
    screen is shown."""
    global _poll_due
    next_poll = 0.0
    while not _stop_event.is_set():
        now = time.monotonic()
        if _poll_due or now >= next_poll:
            _poll_due = False
            _deliver(poll_once())
            if _on_tick is not None:
                try:
                    _on_tick(time.monotonic())
                except Exception:
                    logging.debug("dial network: on_tick callback raised", exc_info=True)
            now = time.monotonic()
            next_poll = now + _poll_interval(now)
            shown = _screen_shown()
        else:
            shown = _screen_shown()
            if shown:
                refreshed = refresh_signal(now)
                if refreshed is not None:
                    _deliver(refreshed)
        _wait_until(next_poll, shown)


def _reboot_allowed(now: float) -> bool:
    """Reserve the reboot slot, refusing a second request inside
    REBOOT_COOLDOWN_S of the first — reserved before the request is sent
    so two taps racing each other cannot both pass."""
    global _last_reboot_monotonic
    with _reboot_lock:
        last = _last_reboot_monotonic
        if last is not None and (now - last) < REBOOT_COOLDOWN_S:
            return False
        _last_reboot_monotonic = now
        return True


def _post_reboot() -> "int | None":
    """POST the reboot action to the local recovery endpoint. Returns the
    HTTP status (302 on success) or None on a transport failure. Never
    raises. Never follows the redirect — the box is about to go down."""
    reply = _loopback(
        "POST", REBOOT_HOST, REBOOT_PORT, REBOOT_PATH, timeout=REBOOT_REQUEST_TIMEOUT_S, body=b"",
        headers={"X-Requested-With": "XMLHttpRequest", "Content-Length": "0"},
    )
    return None if reply is None else reply[0]


def _reboot_thread() -> None:
    status = _post_reboot()
    if status in (302, 200):
        logging.info("dial network: reboot requested (status %s)", status)
    else:
        logging.warning("dial network: reboot request failed (status %s)", status)


def request_reboot(now: "float | None" = None) -> bool:
    """Ask for a full OS reboot, fire-and-forget: reserves the cooldown
    slot and starts a short-lived daemon thread for the request. Returns
    False (and does nothing) while the cooldown holds. Does no I/O on the
    calling thread, so it is safe from the touch thread. Never raises."""
    if now is None:
        now = time.monotonic()
    try:
        if not _reboot_allowed(now):
            logging.warning("dial network: reboot refused — cooldown active")
            return False
        threading.Thread(target=_reboot_thread, daemon=True, name="dial-reboot").start()
        return True
    except Exception:
        logging.debug("dial network: request_reboot raised", exc_info=True)
        return False


def _post_control(action: str) -> str:
    """POST *action* to the watcher's control endpoint: CONTROL_OK when it
    queued it, CONTROL_BUSY when another change is in hand (409), else
    CONTROL_FAILED. Never raises."""
    token = _read_token()
    if not token:
        return CONTROL_FAILED
    body = json.dumps({"action": action}).encode("utf-8")
    reply = _loopback(
        "POST", WATCHER_HOST, WATCHER_PORT, WATCHER_CONTROL_PATH, timeout=NETWORK_REQUEST_TIMEOUT_S, body=body,
        headers={
            WATCHER_TOKEN_HEADER: token, "Content-Type": "application/json", "Content-Length": str(len(body)),
        },
    )
    if reply is None:
        return CONTROL_FAILED
    if reply[0] == 200:
        return CONTROL_OK
    return CONTROL_BUSY if reply[0] == 409 else CONTROL_FAILED


def _control_thread(action: str, fast_poll_s: float, on_outcome: Callable[[str], None]) -> None:
    """Post the action, speed the poller up when it was queued, free the slot
    and report the outcome with no lock held."""
    global _control_pending
    try:
        outcome = _post_control(action)
    except Exception:
        outcome = CONTROL_FAILED
    if outcome == CONTROL_OK:
        request_fast_poll(fast_poll_s)
    else:
        logging.warning("dial network: %s request not queued (%s)", action, outcome)
    with _control_lock:
        _control_pending = False
    try:
        on_outcome(outcome)
    except Exception:
        logging.debug("dial network: control outcome callback raised", exc_info=True)


def _request_control(action: str, fast_poll_s: float, on_outcome: Callable[[str], None]) -> bool:
    global _control_pending
    try:
        with _control_lock:
            if _control_pending:
                logging.warning("dial network: %s refused - a request is already in hand", action)
                return False
            _control_pending = True
        threading.Thread(
            target=_control_thread, args=(action, fast_poll_s, on_outcome), daemon=True, name="dial-wifi-control",
        ).start()
        return True
    except Exception:
        logging.debug("dial network: control request raised", exc_info=True)
        with _control_lock:
            _control_pending = False
        return False


def request_setup(on_outcome: Callable[[str], None]) -> bool:
    """Ask the watcher to switch to its setup hotspot. Returns False (and does
    nothing) while an earlier request is in hand. Does no I/O on the calling
    thread. *on_outcome* gets CONTROL_OK, CONTROL_BUSY or CONTROL_FAILED from
    the request's own thread, with no lock held. Never raises."""
    return _request_control("start_setup", SETUP_FAST_POLL_S, on_outcome)


def request_setup_cancel(on_outcome: Callable[[str], None]) -> bool:
    """Ask the watcher to leave its setup hotspot and rejoin the saved
    network (it keeps the hotspot up if it cannot). Same shape as
    request_setup()."""
    return _request_control("reconnect_saved", SETUP_CANCEL_FAST_POLL_S, on_outcome)


def _shutdown_thread(on_outcome: Callable[[bool], None]) -> None:
    """Run the helper's power-off verb and report a request that did not
    happen. The helper returning 0 only means the power-off is scheduled; the
    one sign it happened is this process dying, so it is given
    SHUTDOWN_EXPECTED_S to do so. A request that did not go through, or did
    not take effect, frees the slot so the person can ask again, and is
    reported through *on_outcome* (a success is never reported: there is no
    one left to tell)."""
    global _shutdown_pending
    try:
        done = dial_admin.run_admin(
            "poweroff", no_prompt=True, capture=True, timeout=SHUTDOWN_REQUEST_TIMEOUT_S,
        )
        ok = done.returncode == 0
    except Exception:
        ok = False
    if ok:
        logging.info("dial network: shutdown requested")
        threading.Event().wait(SHUTDOWN_EXPECTED_S)
        logging.warning("dial network: shutdown did not happen")
    else:
        logging.warning("dial network: shutdown request failed")
    with _shutdown_lock:
        _shutdown_pending = False
    try:
        on_outcome(False)
    except Exception:
        logging.debug("dial network: shutdown outcome callback raised", exc_info=True)


def request_shutdown(on_outcome: Callable[[bool], None]) -> bool:
    """Ask for a graceful power-off, fire-and-forget: starts a short-lived
    daemon thread for the request. Returns False (and does nothing) while an
    earlier request is still in hand. Does no I/O on the calling thread.
    *on_outcome* is called from that thread, with no lock held, only with
    False when the power-off did not happen. Never raises."""
    global _shutdown_pending
    try:
        with _shutdown_lock:
            if _shutdown_pending:
                logging.warning("dial network: shutdown refused - already requested")
                return False
            _shutdown_pending = True
        threading.Thread(
            target=_shutdown_thread, args=(on_outcome,), daemon=True, name="dial-shutdown",
        ).start()
        return True
    except Exception:
        logging.debug("dial network: request_shutdown raised", exc_info=True)
        with _shutdown_lock:
            _shutdown_pending = False
        return False
