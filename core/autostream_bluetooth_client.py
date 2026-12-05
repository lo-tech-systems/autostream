#!/usr/bin/env python3
"""autostream_bluetooth_client.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

Thin client for the optional ``autostream_bluetooth`` peer service's
Unix-socket JSON API.

Mirrors ``core.autostream_core.MonitorClient``'s connect / bounded-timeout /
quiet-failure shape, but the daemon's wire contract is "one JSON request per
connection" rather than MonitorClient's long-lived session: each public
method here opens a fresh socket, writes one newline-terminated JSON
request, reads one newline-terminated JSON reply, and closes -- there is no
persistent connection state to manage between calls.  Any failure (socket
absent, daemon down, timeout, malformed reply) is swallowed and surfaced as
``None`` so callers (the relabel hook, the web routes, the background
status loop) can degrade gracefully without daemon-specific error handling.

Also hosts the pinned wire/ALSA constants shared between the coordinator,
the configuration and the web UI, and ``classify_loopback_hw()``, the small
amount of loopback-hw-string classification logic built directly on those
constants:

  - ``BLUETOOTH_CAPTURE_DEVICE`` / ``BLUETOOTH_PLAYBACK_DEVICE`` -- the two
    sides of the ``snd-aloop`` pseudo-device; the capture side is input 3's
    fixed device.
  - ``classify_loopback_hw()`` -- which side a device string is, so neither
    can be listed or saved as a wired input's device.

The unprivileged fact-checks (``bluetooth_installed()`` /
``bluetooth_services_enabled()`` / ``bluetooth_onboard_enabled()``) and the
presentation-string builders (``bluetooth_paired_row_text()`` /
``bluetooth_input_fragment_text()``) that used to live in this module have moved
to ``autostream_bluetooth_facts.py`` and
``autostream_bluetooth_presentation.py`` respectively -- unprivileged reads
and pure string formatting are not socket-adapter I/O. They are
re-imported and re-exported here so existing
``from autostream_bluetooth_client import ...`` call sites keep working
unchanged.
"""

from __future__ import annotations

import json
import logging
import os
import socket
from typing import Optional

from autostream_bluetooth_facts import (  # noqa: F401 -- re-exported for existing importers
    bluetooth_installed,
    bluetooth_onboard_enabled,
    bluetooth_services_enabled,
    onboard_radio_refused,
    read_boot_config,
)
from autostream_bluetooth_presentation import (  # noqa: F401 -- re-exported for existing importers
    bluetooth_input_fragment_text,
    bluetooth_paired_row_text,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Pinned constants -- shared between the daemon, the coordinator relabel
# hook, and the web UI, so they must stay in lock-step with the socket unit,
# modprobe.d config, and the daemon's own copies.
# ---------------------------------------------------------------------------

DEFAULT_SOCKET_PATH = "/run/autostream-bluetooth/bluetooth.sock"

# Client-side fallback for the About page's per-service version display,
# used whenever the daemon can't be queried directly (disabled/stopped/never
# started). Kept in sync with the daemon's own copy
# (platform/bluetooth_service.py's BLUETOOTH_SERVICE_VERSION) -- both must
# be bumped together.
BLUETOOTH_SERVICE_VERSION = "0.7.1"

# The platform log level mapped to the daemon's four levels.
BLUETOOTH_LOG_LEVELS = {
    "fatal": "error",
    "log": "warning",
    "warning": "warning",
    "info": "info",
    "debug": "debug",
    "spam": "debug",
}

# ALSA loopback card id, fixed at install time via modprobe.d.
BLUETOOTH_CARD_ID = "ASBT"

# The two loopback subdevices: DEV=0 is the playback side the pump feeds,
# DEV=1 is the capture side the monitor opens.  Both are hw:-prefixed and
# pass the monitor's existing capture-device enumeration/validation
# unchanged -- only classify_loopback_hw() (below) treats them specially.
BLUETOOTH_PLAYBACK_DEVICE = f"hw:CARD={BLUETOOTH_CARD_ID},DEV=0"
BLUETOOTH_CAPTURE_DEVICE = f"hw:CARD={BLUETOOTH_CARD_ID},DEV=1"


def get_bluetooth_socket_path() -> str:
    """Return the configured autostream_bluetooth socket path.

    Overridable via ``AUTOSTREAM_BLUETOOTH_SOCKET`` (mirrors
    ``get_monitor_socket_path()``'s ``AUTOSTREAM_MONITOR_SOCKET`` pattern),
    which is also how tests point the client at a scratch socket.
    """
    return (
        os.environ.get("AUTOSTREAM_BLUETOOTH_SOCKET", "").strip()
        or DEFAULT_SOCKET_PATH
    )


def classify_loopback_hw(hw: str) -> Optional[str]:
    """Return ``"playback"``/``"capture"`` for an ASBT loopback hw string, else None.

    Matches on the card id substring rather than full-string equality so
    minor formatting differences in how ALSA renders the hint name (case,
    subdevice suffix) don't let the loopback through as a wired device.
    """
    upper = (hw or "").upper()
    if f"CARD={BLUETOOTH_CARD_ID}" not in upper:
        return None
    if "DEV=0" in upper:
        return "playback"
    if "DEV=1" in upper:
        return "capture"
    return None



class BluetoothClient:
    """Thin wrapper around the autostream_bluetooth Unix domain socket.

    Unlike ``MonitorClient``, there is no persistent connection to manage:
    every public method opens a short-lived socket, sends one JSON command,
    reads one JSON reply, and closes.  This matches the daemon's "one JSON
    request per connection" wire contract and keeps failure handling trivial
    -- a dead/absent daemon simply yields ``None`` from every call.
    """

    DEFAULT_SOCKET_PATH = DEFAULT_SOCKET_PATH
    TIMEOUT = 2.0  # seconds; every call is bounded so a dead daemon can't hang callers

    def __init__(self, socket_path: Optional[str] = None) -> None:
        self._socket_path = socket_path or get_bluetooth_socket_path()

    # ── Low-level request/reply ─────────────────────────────────────────────

    def _request(self, cmd: dict) -> Optional[dict]:
        """Send one JSON command; return the parsed reply dict, or None on any failure."""
        sock: Optional[socket.socket] = None
        cmd_name = cmd.get("cmd")
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.TIMEOUT)
            sock.connect(self._socket_path)
            sock.sendall((json.dumps(cmd) + "\n").encode("utf-8"))

            buf = b""
            while b"\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    logger.debug(
                        "BluetoothClient: command %r got EOF with no reply", cmd_name,
                    )
                    return None
                buf += chunk

            line = buf.split(b"\n", 1)[0]
            parsed = json.loads(line)
            if not isinstance(parsed, dict):
                logger.warning(
                    "BluetoothClient: command %r returned non-object response", cmd_name,
                )
                return None
            return parsed
        except socket.timeout:
            logger.debug("BluetoothClient: command %r timed out", cmd_name)
            return None
        except OSError as e:
            # Includes "no such file" (daemon/socket absent) -- expected and
            # quiet whenever the Bluetooth service isn't running.
            logger.debug("BluetoothClient: command %r failed: %s", cmd_name, e)
            return None
        except (json.JSONDecodeError, ValueError) as e:
            logger.warning("BluetoothClient: command %r bad JSON reply: %s", cmd_name, e)
            return None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    # ── Commands ─────────────────────────────────────────────────────────

    def status(self) -> Optional[dict]:
        return self._request({"cmd": "status"})

    def window_start(self) -> Optional[dict]:
        return self._request({"cmd": "window_start"})

    def window_stop(self) -> Optional[dict]:
        return self._request({"cmd": "window_stop"})

    def window_poll(self) -> Optional[dict]:
        return self._request({"cmd": "window_poll"})

    def pair(self, mac: str) -> Optional[dict]:
        return self._request({"cmd": "pair", "mac": mac})

    def forget(self) -> Optional[dict]:
        return self._request({"cmd": "forget"})

    def configure(self, buffer_ms: Optional[int] = None,
                  always_discoverable: Optional[bool] = None) -> Optional[dict]:
        """Send only the settings given (``configure(300)`` still sets the
        buffer alone)."""
        cmd: dict = {"cmd": "configure"}
        if buffer_ms is not None:
            cmd["buffer_ms"] = buffer_ms
        if always_discoverable is not None:
            cmd["always_discoverable"] = always_discoverable
        return self._request(cmd)

    def set_log_level(self, level: str) -> Optional[dict]:
        return self._request({"cmd": "set_log_level", "level": level})


def forward_log_level_to_bluetooth(platform_level: str) -> Optional[bool]:
    """Best-effort: set the daemon's log level from the platform level.
    None when the Bluetooth input is not installed, else whether the daemon
    took it. Never raises."""
    if not bluetooth_installed():
        return None
    level = BLUETOOTH_LOG_LEVELS.get(str(platform_level or "").strip().lower())
    if level is None:
        logger.warning("forward_log_level_to_bluetooth: unknown platform level %r", platform_level)
        return False
    reply = BluetoothClient().set_log_level(level)
    return bool(reply and reply.get("ok"))
