#!/usr/bin/python3
"""bluetooth_protocol.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

The control socket's wire contract for the autostream_bluetooth daemon:
the version, the socket path, the commands and their fields, the error
strings, the log levels, the MAC pattern, the audio buffer's limits and
default, the reply keys, and the window and device names the replies
carry. Constants only, and it imports nothing from this package, so every
daemon module may import it.

The web UI's copy is core/autostream_bluetooth_protocol.py (the daemon
never imports core/, and core never imports platform/). Below the
docstring the two files are the same text, and
tests/test_bluetooth_protocol_contract.py fails on any difference, so a
change is made in both at once.

Threads: none; constants only, read from every daemon thread. Owns the
wire contract; no entry points.
"""
from __future__ import annotations

import re

# The daemon's version: the status reply's "version", and what the About
# page shows while the daemon is not running.
BLUETOOTH_SERVICE_VERSION = "0.7.2"

DEFAULT_SOCKET_PATH = "/run/autostream-bluetooth/bluetooth.sock"

# A command's time limits. The daemon answers within REPLY_WITHIN_S, with
# ERR_BUSY when it could not finish the command by then; the client waits
# CLIENT_WAIT_S, long enough for that answer to reach it.
REPLY_WITHIN_S = 1.5
CLIENT_WAIT_S = 2.0

# One JSON request per connection: {"cmd": <command>, <field>: <value>}.
CMD_STATUS = "status"
CMD_WINDOW_START = "window_start"
CMD_WINDOW_STOP = "window_stop"
CMD_WINDOW_POLL = "window_poll"
CMD_PAIR = "pair"
CMD_FORGET = "forget"
CMD_CONFIGURE = "configure"
CMD_SET_LOG_LEVEL = "set_log_level"

# The fields each command may carry besides "cmd"; any other is refused.
REQUEST_FIELDS = {
    CMD_STATUS: (),
    CMD_WINDOW_START: (),
    CMD_WINDOW_STOP: (),
    CMD_WINDOW_POLL: (),
    CMD_PAIR: ("mac",),
    CMD_FORGET: (),
    CMD_CONFIGURE: ("buffer_ms", "always_discoverable"),
    CMD_SET_LOG_LEVEL: ("level",),
}

# A refusal is {"ok": false, "error": <one of these>}.
ERR_REQUEST_TOO_LARGE = "request_too_large"
ERR_INVALID_REQUEST = "invalid_request"    # also: configure with nothing to change
ERR_INVALID_JSON = "invalid_json"
ERR_UNKNOWN_CMD = "unknown_cmd"
ERR_UNEXPECTED_FIELD = "unexpected_field"
ERR_INTERNAL = "internal_error"
ERR_INVALID_MAC = "invalid_mac"
ERR_INVALID_BUFFER_MS = "invalid_buffer_ms"
ERR_INVALID_ALWAYS_DISCOVERABLE = "invalid_always_discoverable"
ERR_INVALID_LEVEL = "invalid_level"
ERR_NO_ADAPTER = "no_adapter"
ERR_NO_WINDOW = "no_window"
ERR_UNKNOWN_DEVICE = "unknown_device"
ERR_WINDOW_CLOSING = "window_closing"      # the last window is still cleaning up
ERR_WINDOW_ADOPTING = "window_adopting"    # another tap's device is being paired
ERR_BUSY = "busy"                          # not finished in time; the next status shows the outcome

# The levels set_log_level takes and the status reports.
LOG_LEVEL_DEBUG = "debug"
LOG_LEVEL_INFO = "info"
LOG_LEVEL_WARNING = "warning"
LOG_LEVEL_ERROR = "error"
LOG_LEVEL_NAMES = (LOG_LEVEL_DEBUG, LOG_LEVEL_INFO, LOG_LEVEL_WARNING, LOG_LEVEL_ERROR)

# A Bluetooth address as the commands take it: AA:BB:CC:DD:EE:FF, either case.
MAC_PATTERN = r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$"
MAC_RE = re.compile(MAC_PATTERN)

# The audio buffer in milliseconds: configure's inclusive range, and the
# value used until someone chooses one.
DEFAULT_BUFFER_MS = 300
MIN_BUFFER_MS = 100
MAX_BUFFER_MS = 500

# The pump's feed fields before the playback has opened. The pump reports
# its configured buffer as target_ms.
FEED_IDLE_STATUS = {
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
}

# The pump's status fields: the feed's, then the servo's and the pump's error.
PUMP_STATUS_KEYS = (
    "feed", "level_ms", "target_ms", "backlog_ms", "stalls", "underruns",
    "open_xruns", "capture_overruns", "backlog_skips", "late_drops",
    "late_dropped_ms", "stalled_for_ms", "servo", "servo_ppm", "source_ppm",
    "servo_drain_ms", "rate_shift", "servo_disabled_reason", "pump_error",
)

# The status reply's keys after "ok", in reply order. Every reply has every one.
STATUS_KEYS = (
    "adapter_present", "paired", "link", "streaming", "scanning",
    "pump_source_active", "loopback_held", "loopback_locked_out", "buffer_ms",
    "adapter_kind", "adapter_blocked", "adapter_refused", "version", "window_state",
    "held", "always_discoverable", "log_level",
) + PUMP_STATUS_KEYS

# After those, only while an A2DP transport is active: its codec and sample rate.
STATUS_TRANSPORT_KEYS = ("codec", "sample_rate")

# window_poll's reply keys after "ok", in reply order.
WINDOW_POLL_KEYS = ("state", "remaining_s", "devices", "adopting", "last_close", "last_error")

# The pairing window's states: the status's window_state, window_poll's state.
WINDOW_IDLE = "idle"
WINDOW_OPEN = "open"
WINDOW_ADOPTING = "adopting"
WINDOW_CLOSING = "closing"

# The states of the devices window_poll lists.
DEVICE_FOUND = "found"
DEVICE_PROVISIONAL = "provisional"
DEVICE_CONFIRMING = "confirming"
DEVICE_PAIRED = "paired"

# Why the last window closed: window_poll's last_close reason.
REASON_PAIRED = "paired"
REASON_CANCEL = "cancel"
REASON_LIMIT = "limit"
REASON_NO_HEARTBEAT = "no_heartbeat"
REASON_ADAPTER_LOST = "adapter_lost"
REASON_FORGET = "forget"

# Why no adapter is in use although BlueZ has one: the status's
# adapter_refused. The only adapter is a radio on the mini UART.
ADAPTER_REFUSED_MINI_UART = "mini_uart"
