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
without a real socket, MAC validated server-side on ``pair``). The command
names, their fields, the error strings and the reply keys are in
``bluetooth_protocol.py``, which the web UI copies
(``core/autostream_bluetooth_protocol.py``). ``configure`` sets the audio
buffer and/or the always-discoverable option and ``set_log_level`` the
daemon's log level; the state machine checks both requests' values, and
its refusal is the error the client receives.

Pairing is one window: ``window_start`` opens it, ``window_poll`` is both
the pairing screen's heartbeat and its list, ``pair`` is the user's tap on
an entry, and ``window_stop`` closes it.

Threads: ``start()`` and ``stop()`` run on the daemon's GLib loop thread.
``start()`` starts the ``bt-control`` thread, which accepts connections;
each connection is served on its own short-lived thread
(``socketserver.ThreadingMixIn``), which runs ``_ControlHandler.handle``
and ``dispatch``. Those threads never call the service directly: a
command makes at most one call, through ``_call``
(``LoopBridge.call_sync``) onto the loop thread, and a call not finished
in time is answered busy. ``_lock`` guards only the started and stopped
flags. Owns the listening socket, the accept thread and the connection
threads. ``stop()`` ends the accept thread; a connection thread still
waiting is a daemon thread, is not joined, and answers busy. Entry
points: ``BluetoothControlServer.start`` and ``stop``,
``_ControlHandler.handle``, and ``dispatch``, which is pure apart from its
calls through the bridge.
"""
from __future__ import annotations

import json
import logging
import os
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
import bluetooth_protocol as proto_mod

logger = logging.getLogger(__name__)

SOCKET_MODE = 0o660
REQUEST_MAX_BYTES = 4096
CLIENT_TIMEOUT = 2.0
# How long the serve loop waits between checks for stop(). A connection
# wakes it at once, so this bounds only how long stop() takes.
SERVE_POLL_INTERVAL_S = 1.0

# Every call this module makes into the service crosses onto the loop
# thread via the bridge and waits at most this long, under the client's own
# limit, so the client always gets the answer. A call the loop has not
# started by then never runs; one it has started finishes and its result is
# dropped. Either way the reply is busy, and the next status shows the
# outcome. A command makes one such call, which is what keeps its reply
# inside the limit.
BRIDGE_CALL_TIMEOUT = proto_mod.REPLY_WITHIN_S

_AF_UNIX = getattr(socket, "AF_UNIX", None)


class _UnixStreamServer(socketserver.TCPServer):
    address_family = _AF_UNIX if _AF_UNIX is not None else socket.AF_INET


class _ThreadingUnixStreamServer(socketserver.ThreadingMixIn, _UnixStreamServer):
    daemon_threads = True


# cmd -> allowed request keys (including "cmd" itself).
_ALLOWED_KEYS: dict[str, frozenset] = {
    cmd: frozenset({"cmd", *fields}) for cmd, fields in proto_mod.REQUEST_FIELDS.items()
}


def _ok(**kwargs) -> dict:
    return {"ok": True, **kwargs}


def _err(error: str) -> dict:
    return {"ok": False, "error": error}


def _call(server: "BluetoothControlServer", fn: Callable[..., Any], *args) -> Any:
    """Marshal one call into the service onto the loop thread via the
    bridge, blocking this connection's thread for the result. The one point
    where a connection's thread reaches into the state machine --
    every handler below goes through this rather than calling ``fn``
    directly, so a slow loop surfaces as ``LoopCallTimeout``, which
    ``dispatch`` answers with busy, instead of a direct cross-thread
    dbus-python call."""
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
        return _err(proto_mod.ERR_REQUEST_TOO_LARGE)

    newline_pos = raw.find(b"\n")
    if newline_pos < 0:
        return _err(proto_mod.ERR_INVALID_REQUEST)
    if newline_pos >= REQUEST_MAX_BYTES:
        return _err(proto_mod.ERR_REQUEST_TOO_LARGE)

    line = raw[:newline_pos]
    tail = raw[newline_pos + 1:]
    if tail.strip():
        return _err(proto_mod.ERR_INVALID_REQUEST)

    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError:
        return _err(proto_mod.ERR_INVALID_JSON)

    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return _err(proto_mod.ERR_INVALID_JSON)

    if not isinstance(obj, dict):
        return _err(proto_mod.ERR_INVALID_REQUEST)

    cmd = obj.get("cmd")
    if not isinstance(cmd, str):
        return _err(proto_mod.ERR_INVALID_REQUEST)
    if cmd not in _ALLOWED_KEYS:
        return _err(proto_mod.ERR_UNKNOWN_CMD)

    allowed = _ALLOWED_KEYS[cmd]
    extra = sorted(k for k in obj if k not in allowed)
    if extra:
        return _err(proto_mod.ERR_UNEXPECTED_FIELD)

    try:
        return _HANDLERS[cmd](obj, server)
    except loop_mod.LoopCallTimeout as e:
        logger.warning("bluetooth control: cmd %r busy: %s", cmd, e)
        return _err(proto_mod.ERR_BUSY)
    except Exception:
        logger.exception("bluetooth control: internal error handling cmd %r", cmd)
        return _err(proto_mod.ERR_INTERNAL)


def _window_reply(reply: Optional[str]) -> dict:
    """A window command's reply: None is success, anything else is the
    error string itself."""
    if reply is None:
        return _ok()
    return _err(reply)


def _handle_window_start(obj: dict, server: "BluetoothControlServer") -> dict:
    return _window_reply(_call(server, server.window_start))


def _handle_window_stop(obj: dict, server: "BluetoothControlServer") -> dict:
    return _window_reply(_call(server, server.window_stop))


def _handle_window_poll(obj: dict, server: "BluetoothControlServer") -> dict:
    snap = _call(server, server.window_poll)
    return _ok(**{key: snap[key] for key in proto_mod.WINDOW_POLL_KEYS})


def _handle_forget(obj: dict, server: "BluetoothControlServer") -> dict:
    _call(server, server.forget)
    return _ok()


def _handle_status(obj: dict, server: "BluetoothControlServer") -> dict:
    st = _call(server, server.get_status)
    reply = _ok(**{key: st[key] for key in proto_mod.STATUS_KEYS})
    # The daemon reports the transport's codec and sample rate only while
    # one is active, and the reply carries them on the same terms.
    for key in proto_mod.STATUS_TRANSPORT_KEYS:
        if key in st:
            reply[key] = st[key]
    return reply


def _handle_pair(obj: dict, server: "BluetoothControlServer") -> dict:
    mac = obj.get("mac")
    if not isinstance(mac, str) or not proto_mod.MAC_RE.match(mac):
        return _err(proto_mod.ERR_INVALID_MAC)
    # The tap: the outcome arrives through window_poll. The error strings
    # are pinned: the webui maps window_adopting and no_window to HTTP 409
    # and unknown_device to 404.
    return _window_reply(_call(server, server.pair, mac))


def _handle_configure(obj: dict, server: "BluetoothControlServer") -> dict:
    # The state machine checks every value; its refusal is the error
    # string the client receives.
    changes = {k: v for k, v in obj.items() if k != "cmd"}
    reply = _call(server, server.configure, changes)
    if reply is None:
        return _ok()
    return _err(str(reply))


def _handle_set_log_level(obj: dict, server: "BluetoothControlServer") -> dict:
    # The state machine knows the levels; a refused one is invalid_level.
    if not _call(server, server.set_log_level, obj.get("level")):
        return _err(proto_mod.ERR_INVALID_LEVEL)
    return _ok()


_HANDLERS: dict[str, Callable[[dict, "BluetoothControlServer"], dict]] = {
    proto_mod.CMD_STATUS: _handle_status,
    proto_mod.CMD_WINDOW_START: _handle_window_start,
    proto_mod.CMD_WINDOW_STOP: _handle_window_stop,
    proto_mod.CMD_WINDOW_POLL: _handle_window_poll,
    proto_mod.CMD_PAIR: _handle_pair,
    proto_mod.CMD_FORGET: _handle_forget,
    proto_mod.CMD_CONFIGURE: _handle_configure,
    proto_mod.CMD_SET_LOG_LEVEL: _handle_set_log_level,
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
    get_status: () -> dict holding every key of
        ``bluetooth_protocol.STATUS_KEYS``, and ``codec`` and
        ``sample_rate`` while a transport is active.
    window_start: () -> None on success, else an error string
        ("window_closing" while the last window is still cleaning up,
        "no_adapter").
    window_stop: () -> None, or "no_window".
    window_poll: () -> dict {state, remaining_s, devices, adopting,
        last_close, last_error}; also records the heartbeat.
    pair: (mac: str) -> None once the tap's op has started, else
        "no_window", "unknown_device" or "window_adopting".
    forget: () -> None.
    configure: (changes: dict) -> None once every key given (buffer_ms
        within MIN_BUFFER_MS..MAX_BUFFER_MS; always_discoverable, a bool)
        is accepted and persisted, else the error string the client
        receives: "invalid_buffer_ms", "invalid_always_discoverable" or
        "invalid_request" (nothing to change). The values are checked
        there and nowhere else.
    set_log_level: (level) -> bool, False for anything but one of the
        protocol's log levels (reported as "invalid_level"). Checked
        there and nowhere else.
    bridge: the ``LoopBridge`` every one of the callables above is marshaled
        through -- a connection's thread never calls them
        directly, only via ``bridge.call_sync()``, so dbus-python and the
        state machine are touched exclusively from the loop thread. A call
        that does not finish within BRIDGE_CALL_TIMEOUT is answered with
        "busy".
    socket_path: Unix socket path; defaults to the protocol's DEFAULT_SOCKET_PATH.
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
        socket_path: str = proto_mod.DEFAULT_SOCKET_PATH,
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
