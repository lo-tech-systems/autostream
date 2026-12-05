#!/usr/bin/python3
"""bluetooth_socket.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

Unix-domain socket JSON control API for the autostream_bluetooth daemon.
One JSON request per connection, one JSON
reply; same trust model as the monitor's control socket (filesystem
permissions on ``/run/autostream-bluetooth/bluetooth.sock``, mode 0660) — the
PIN-gated webui process is the sole client. The socket lives in its own
RuntimeDirectory (rather than the shared ``/run/autostream``) so the unit
never needs to chown/touch a directory another service owns.

Structure mirrors ``dial/dial_control.py`` (ThreadingMixIn over a Unix
stream server, a pure ``dispatch()`` parse/validate/route function callable
without a real socket, MAC validated server-side on ``pair``). The exact
request/reply shapes below are the pinned contract the webui client
(``core/autostream_bluetooth_client.py``, owned separately) is written
against — do not change field names without updating that client. Status
additionally reports the configured audio buffer (``buffer_ms``), the
selected adapter's bus kind (``adapter_kind``), the always-discoverable
option, the daemon's log level and the pump's feed, servo and counter
fields; ``configure`` sets the audio buffer and/or the always-discoverable
option, validated server-side exactly like ``pair``'s MAC, and
``set_log_level`` sets the daemon's log level.

Pairing is one window: ``window_start`` opens it, ``window_poll`` is both
the pairing screen's heartbeat and its list, ``pair`` is the user's tap on
an entry, and ``window_stop`` closes it.
"""
from __future__ import annotations

import json
import logging
import os
import re
import socket
import socketserver
import stat
import sys
import threading
from typing import Any, Callable, Optional

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import bluetooth_loop as loop_mod

logger = logging.getLogger(__name__)

DEFAULT_SOCKET_PATH = "/run/autostream-bluetooth/bluetooth.sock"
SOCKET_MODE = 0o660
REQUEST_MAX_BYTES = 4096
CLIENT_TIMEOUT = 2.0
# How long the serve loop waits between checks for stop(). A connection
# wakes it at once, so this bounds only how long stop() takes.
SERVE_POLL_INTERVAL_S = 1.0

# Every call this module makes into the service/state machine crosses onto
# the loop thread via the bridge; this is the one timeout for all of them --
# generous relative to any single D-Bus call, but still bounded so a wedged
# loop surfaces as internal_error rather than hanging the client forever.
BRIDGE_CALL_TIMEOUT = 10.0

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")

_AF_UNIX = getattr(socket, "AF_UNIX", None)


class _UnixStreamServer(socketserver.TCPServer):
    address_family = _AF_UNIX if _AF_UNIX is not None else socket.AF_INET


class _ThreadingUnixStreamServer(socketserver.ThreadingMixIn, _UnixStreamServer):
    daemon_threads = True


# cmd -> allowed request keys (including "cmd" itself).
_ALLOWED_KEYS: dict[str, frozenset] = {
    "status":       frozenset({"cmd"}),
    "window_start": frozenset({"cmd"}),
    "window_stop":  frozenset({"cmd"}),
    "window_poll":  frozenset({"cmd"}),
    "pair":         frozenset({"cmd", "mac"}),
    "forget":       frozenset({"cmd"}),
    "configure":    frozenset({"cmd", "buffer_ms", "always_discoverable"}),
    "set_log_level": frozenset({"cmd", "level"}),
}

LOG_LEVELS = frozenset({"debug", "info", "warning", "error"})

# The pump's status fields, forwarded with these defaults when a server
# implementation does not report them.
_PUMP_STATUS_DEFAULTS = {
    "feed": "idle",
    "level_ms": None,
    "target_ms": None,
    "backlog_ms": 0,
    "stalls": 0,
    "underruns": 0,
    "open_xruns": 0,
    "capture_overruns": 0,
    "backlog_skips": 0,
    "late_drops": 0,
    "late_dropped_ms": 0,
    "stalled_for_ms": None,
    "servo": "off",
    "servo_ppm": 0.0,
    "source_ppm": None,
    "servo_drain_ms": 0,
    "rate_shift": None,
    "servo_disabled_reason": None,
    "pump_error": None,
}

# Window machine replies -> the pinned error strings the webui maps to HTTP
# statuses. Any reply not listed is passed through as it is.
_WINDOW_ERRORS = {
    "closing": "window_closing",
    "adopting": "window_adopting",
}

# Default surfaced when a server implementation predates buffer_ms (kept in
# sync with bluetooth_service.DEFAULT_BUFFER_MS; not imported to avoid a
# cycle — this module has no dependency on the state-machine layer).
_DEFAULT_BUFFER_MS = 300

# Default surfaced when a server implementation predates the version key
# (kept in sync with bluetooth_service.BLUETOOTH_SERVICE_VERSION; not
# imported for the same reason as _DEFAULT_BUFFER_MS above).
_DEFAULT_VERSION = "0.7.1"


def _ok(**kwargs) -> dict:
    return {"ok": True, **kwargs}


def _err(error: str) -> dict:
    return {"ok": False, "error": error}


def _call(server: "BluetoothControlServer", fn: Callable[..., Any], *args) -> Any:
    """Marshal one call into the service onto the loop thread via the
    bridge, blocking this (socket) thread for the result. The one point
    where the control-socket thread reaches into the state machine --
    every handler below goes through this rather than calling ``fn``
    directly, so a wedged loop surfaces as ``LoopCallTimeout`` (handled by
    ``dispatch``'s catch-all) instead of a direct cross-thread dbus-python
    call."""
    return server.bridge.call_sync(fn, *args, timeout=BRIDGE_CALL_TIMEOUT)


# ---------------------------------------------------------------------------
# Request handler
# ---------------------------------------------------------------------------

class _ControlHandler(socketserver.BaseRequestHandler):
    """Handle one client connection: read one request, send one response."""

    def handle(self) -> None:
        server: BluetoothControlServer = self.server.bluetooth_control_server  # type: ignore[attr-defined]
        conn: socket.socket = self.request

        try:
            conn.settimeout(CLIENT_TIMEOUT)
        except OSError:
            return

        buf = b""
        try:
            while True:
                chunk = conn.recv(256)
                if not chunk:
                    break  # client disconnected
                buf += chunk
                if b"\n" in buf:
                    break
                if len(buf) > REQUEST_MAX_BYTES:
                    break
        except (OSError, TimeoutError):
            return

        response = dispatch(buf, server)
        try:
            line = json.dumps(response, separators=(",", ":")) + "\n"
            conn.sendall(line.encode("utf-8"))
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass


def dispatch(raw: bytes, server: "BluetoothControlServer") -> dict:
    """Parse one newline-delimited JSON request and dispatch it.

    Pure apart from calling into *server*'s injected callables, so it is
    directly unit-testable against a fake server without a real socket
    (mirrors ``dial_control._dispatch``).
    """
    if len(raw) > REQUEST_MAX_BYTES and b"\n" not in raw[:REQUEST_MAX_BYTES + 1]:
        return _err("request_too_large")

    newline_pos = raw.find(b"\n")
    if newline_pos < 0:
        return _err("invalid_request")
    if newline_pos >= REQUEST_MAX_BYTES:
        return _err("request_too_large")

    line = raw[:newline_pos]
    tail = raw[newline_pos + 1:]
    if tail.strip():
        return _err("invalid_request")

    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError:
        return _err("invalid_json")

    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return _err("invalid_json")

    if not isinstance(obj, dict):
        return _err("invalid_request")

    cmd = obj.get("cmd")
    if not isinstance(cmd, str):
        return _err("invalid_request")
    if cmd not in _ALLOWED_KEYS:
        return _err("unknown_cmd")

    allowed = _ALLOWED_KEYS[cmd]
    extra = sorted(k for k in obj if k not in allowed)
    if extra:
        return _err("unexpected_field")

    try:
        return _HANDLERS[cmd](obj, server)
    except Exception:
        logger.exception("bluetooth control: internal error handling cmd %r", cmd)
        return _err("internal_error")


def _window_reply(reply: Optional[str]) -> dict:
    """A window command's reply: None is success, anything else an error."""
    if reply is None:
        return _ok()
    return _err(_WINDOW_ERRORS.get(reply, reply))


def _handle_window_start(obj: dict, server: "BluetoothControlServer") -> dict:
    return _window_reply(_call(server, server.window_start))


def _handle_window_stop(obj: dict, server: "BluetoothControlServer") -> dict:
    return _window_reply(_call(server, server.window_stop))


def _handle_window_poll(obj: dict, server: "BluetoothControlServer") -> dict:
    snap = _call(server, server.window_poll)
    return _ok(
        state=str(snap.get("state", "idle")),
        remaining_s=snap.get("remaining_s"),
        devices=list(snap.get("devices") or []),
        adopting=snap.get("adopting"),
        last_close=snap.get("last_close"),
        last_error=snap.get("last_error"),
    )


def _handle_forget(obj: dict, server: "BluetoothControlServer") -> dict:
    _call(server, server.forget)
    return _ok()


def _handle_status(obj: dict, server: "BluetoothControlServer") -> dict:
    st = _call(server, server.get_status)
    reply = _ok(
        adapter_present=bool(st.get("adapter_present", False)),
        paired=st.get("paired"),
        link=st.get("link", "disconnected"),
        streaming=bool(st.get("streaming", False)),
        scanning=bool(st.get("scanning", False)),
        pump_source_active=bool(st.get("pump_source_active", False)),
        loopback_held=bool(st.get("loopback_held", False)),
        loopback_locked_out=bool(st.get("loopback_locked_out", False)),
        buffer_ms=int(st.get("buffer_ms", _DEFAULT_BUFFER_MS)),
        adapter_kind=st.get("adapter_kind"),
        adapter_blocked=bool(st.get("adapter_blocked", False)),
        version=str(st.get("version") or _DEFAULT_VERSION),
        window_state=str(st.get("window_state") or "idle"),
        held=st.get("held"),
        always_discoverable=bool(st.get("always_discoverable", False)),
        log_level=str(st.get("log_level") or "info"),
    )
    for key, default in _PUMP_STATUS_DEFAULTS.items():
        reply[key] = st.get(key, default)
    # Transport-conditional fields: the daemon includes these only while an
    # A2DP transport is active (the negotiated codec name and sample rate),
    # so the wire envelope forwards them on the same terms rather than
    # inventing placeholder values for the idle case.
    for key in ("codec", "sample_rate"):
        if key in st:
            reply[key] = st[key]
    return reply


def _handle_pair(obj: dict, server: "BluetoothControlServer") -> dict:
    mac = obj.get("mac")
    if not isinstance(mac, str) or not MAC_RE.match(mac):
        return _err("invalid_mac")
    # The tap: the outcome arrives through window_poll. The error strings
    # are pinned: the webui maps window_adopting and no_window to HTTP 409
    # and unknown_device to 404.
    return _window_reply(_call(server, server.pair, mac))


def _handle_configure(obj: dict, server: "BluetoothControlServer") -> dict:
    # Type-shape check of each key present here (mirrors the MAC-regex check
    # in _handle_pair()); the range check and the empty request are the
    # server's, so each failure maps to one pinned error string.
    changes = {k: v for k, v in obj.items() if k != "cmd"}
    if "buffer_ms" in changes:
        buffer_ms = changes["buffer_ms"]
        if not isinstance(buffer_ms, int) or isinstance(buffer_ms, bool):
            return _err("invalid_buffer_ms")
    if "always_discoverable" in changes and not isinstance(changes["always_discoverable"], bool):
        return _err("invalid_always_discoverable")
    reply = _call(server, server.configure, changes)
    if reply is None:
        return _ok()
    return _err(str(reply))


def _handle_set_log_level(obj: dict, server: "BluetoothControlServer") -> dict:
    level = obj.get("level")
    if not isinstance(level, str) or level not in LOG_LEVELS:
        return _err("invalid_level")
    if not _call(server, server.set_log_level, level):
        return _err("invalid_level")
    return _ok()


_HANDLERS: dict[str, Callable[[dict, "BluetoothControlServer"], dict]] = {
    "status": _handle_status,
    "window_start": _handle_window_start,
    "window_stop": _handle_window_stop,
    "window_poll": _handle_window_poll,
    "pair": _handle_pair,
    "forget": _handle_forget,
    "configure": _handle_configure,
    "set_log_level": _handle_set_log_level,
}


# ---------------------------------------------------------------------------
# BluetoothControlServer
# ---------------------------------------------------------------------------

class BluetoothControlServer:
    """Unix-domain socket control API for the running autostream_bluetooth
    daemon. Callbacks are injected so the socket/protocol layer has no direct
    dependency on the state machine or bluez client.

    Parameters
    ----------
    get_status: () -> dict with adapter_present, paired ({mac,name}|None),
        link, streaming, scanning, pump_source_active, buffer_ms,
        adapter_kind ("usb"|"onboard"|"unknown"|None), version (daemon
        version string), window_state, held ({mac}|None),
        always_discoverable, log_level, and the pump's fields (see
        _PUMP_STATUS_DEFAULTS).
    window_start: () -> None on success, else a reply code ("closing" while
        the last window is still cleaning up, "no_adapter").
    window_stop: () -> None, or "no_window".
    window_poll: () -> dict {state, remaining_s, devices, adopting,
        last_close, last_error}; also records the heartbeat.
    pair: (mac: str) -> None once the tap's op has started, else
        "no_window", "unknown_device" or "adopting".
    forget: () -> None.
    configure: (changes: dict) -> None once every key given (buffer_ms,
        100..500 inclusive; always_discoverable, a bool) is accepted and
        persisted, else the pinned error string the client receives:
        "invalid_buffer_ms", "invalid_always_discoverable" or
        "invalid_request" (nothing to change).
    set_log_level: (level: str) -> bool, False for a level the daemon does
        not know (reported as "invalid_level").
    bridge: the ``LoopBridge`` every one of the callables above is marshaled
        through -- this thread (the control-socket thread) never calls them
        directly, only via ``bridge.call_sync()``, so dbus-python and the
        state machine are touched exclusively from the loop thread.
    socket_path: Unix socket path; defaults to DEFAULT_SOCKET_PATH.
    """

    def __init__(
        self,
        *,
        get_status: Callable[[], dict],
        window_start: Callable[[], Optional[str]],
        window_stop: Callable[[], Optional[str]],
        window_poll: Callable[[], dict],
        pair: Callable[[str], Optional[str]],
        forget: Callable[[], None],
        configure: Callable[[dict], Optional[str]],
        set_log_level: Callable[[str], bool],
        bridge: "loop_mod.LoopBridge",
        socket_path: str = DEFAULT_SOCKET_PATH,
    ) -> None:
        self.bridge = bridge
        self.get_status = get_status
        self.window_start = window_start
        self.window_stop = window_stop
        self.window_poll = window_poll
        self.pair = pair
        self.forget = forget
        self.configure = configure
        self.set_log_level = set_log_level
        self.socket_path = socket_path

        self._server: Optional[_ThreadingUnixStreamServer] = None
        self._thread: Optional[threading.Thread] = None
        self._started = False
        self._stopped = False
        self._lock = threading.Lock()
        # Device + inode recorded after bind for safe unlink on shutdown.
        self._sock_dev: Optional[int] = None
        self._sock_ino: Optional[int] = None

    def start(self) -> None:
        """Bind the socket and start the server thread.

        Raises RuntimeError if called more than once, or if AF_UNIX is
        absent. Raises OSError if the socket path already exists as a
        non-socket file.
        """
        if _AF_UNIX is None:
            raise RuntimeError(
                "AF_UNIX is not available on this platform; "
                "the bluetooth control socket requires a Unix socket"
            )

        with self._lock:
            if self._started:
                raise RuntimeError("BluetoothControlServer.start() called twice")
            self._started = True

        path = self.socket_path
        directory = os.path.dirname(path) or "."
        os.makedirs(directory, exist_ok=True)

        # Stale socket cleanup: remove only an existing Unix socket.
        try:
            st = os.lstat(path)
            if stat.S_ISSOCK(st.st_mode):
                os.unlink(path)
                logger.info("bluetooth control: removed stale socket %s", path)
            else:
                raise OSError(f"bluetooth control: path exists and is not a socket: {path!r}")
        except FileNotFoundError:
            pass

        # bind() creates the socket file honouring the process umask, and a
        # chmod() immediately after bind() leaves a window (however small)
        # where the socket exists at the wrong mode (TOCTOU). Narrow that
        # window to zero by setting a umask that
        # produces SOCKET_MODE directly for the bind's own creation; the
        # chmod below is kept as belt-and-braces in case umask handling ever
        # differs across platforms/socket implementations.
        prior_umask = os.umask(0o117)  # 0o777 & ~0o660 == 0o117
        try:
            server = _ThreadingUnixStreamServer(path, _ControlHandler)
        finally:
            os.umask(prior_umask)
        server.bluetooth_control_server = self  # type: ignore[attr-defined]

        # Belt-and-braces: apply the explicit mode in case the umask above
        # did not fully determine it (e.g. an already-existing path reused).
        try:
            os.chmod(path, SOCKET_MODE)
        except OSError as e:
            logger.warning("bluetooth control: chmod %s failed: %s", path, e)

        try:
            st2 = os.stat(path)
            self._sock_dev = st2.st_dev
            self._sock_ino = st2.st_ino
        except OSError:
            pass

        self._server = server

        t = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": SERVE_POLL_INTERVAL_S},
            daemon=True,
            name="bt-control",
        )
        self._thread = t
        t.start()
        logger.info("bluetooth control: listening on %s", path)

    def stop(self) -> None:
        """Shut down the server and remove the socket file. Safe to call
        before start() and idempotent after stop()."""
        with self._lock:
            if self._stopped:
                return
            self._stopped = True

        server = self._server
        if server is None:
            return

        try:
            server.shutdown()
            server.server_close()
        except Exception as e:
            logger.warning("bluetooth control: error during shutdown: %s", e)

        self._unlink_socket()

    def _unlink_socket(self) -> None:
        """Remove the socket only when it is still our socket (same device +
        inode) — a replaced/stale socket at the same path is left alone."""
        path = self.socket_path
        try:
            st = os.lstat(path)
            if not stat.S_ISSOCK(st.st_mode):
                return
            if self._sock_dev is not None and self._sock_ino is not None:
                if st.st_dev != self._sock_dev or st.st_ino != self._sock_ino:
                    logger.debug(
                        "bluetooth control: socket at %s was replaced; not removing", path
                    )
                    return
            os.unlink(path)
            logger.info("bluetooth control: removed socket %s", path)
        except FileNotFoundError:
            pass
        except OSError as e:
            logger.warning("bluetooth control: could not remove socket %s: %s", path, e)
