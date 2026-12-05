#!/usr/bin/python3
"""wifi_txpower.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

Transmit power of the built-in Wi-Fi radio, for the Autostream Wi-Fi watcher.

The level (low, medium or high) is a preference persisted in the network state
file.  Two places apply it:

  * the NetworkManager dispatcher ``99-wlan-fix``, on every interface up, which
    reads the level from the state file and carries the same table; and
  * the watcher, through ``BuiltinRadioPower`` here, when the level changes and
    once at startup, so a change takes effect without waiting for the radio to
    reconnect.

USB adapters are never touched: only adapters the watcher classifies as
built-in are passed in.  The setup hotspot never runs below medium, so a
low setting cannot make the recovery hotspot hard to reach; the dispatcher
applies the same floor.

``BuiltinRadioPower`` also reads back the power the radio actually reports,
at most once per interval, so the WebUI can show what the driver did with the
request (the chip may clamp it).  Every command is bounded by a timeout.
"""
from __future__ import annotations

import logging
import re
from typing import Callable, Optional

import autostream_wifi_network as wifi_net

logger = logging.getLogger(__name__)

# Minimum seconds between two read-backs of the reported power.
DEFAULT_READ_INTERVAL = 30.0

# Per-command bound in seconds.
COMMAND_TIMEOUT = 3.0

# The lowest level the setup hotspot runs at.
HOTSPOT_FLOOR = "medium"

_TXPOWER_RE = re.compile(r"^\s*txpower\s+(-?\d+(?:\.\d+)?)\s*dBm", re.M)


def level_dbm(level: str) -> int:
    """Whole dBm for *level*, or for the default when *level* is unknown."""
    mbm = wifi_net.TXPOWER_LEVELS_MBM.get(level,
                                          wifi_net.TXPOWER_LEVELS_MBM[wifi_net.DEFAULT_TXPOWER])
    return mbm // 100


def effective_level(level: str, hotspot: bool) -> str:
    """The level to apply: *level*, raised to the floor while the hotspot runs."""
    if level not in wifi_net.TXPOWER_LEVELS_MBM:
        level = wifi_net.DEFAULT_TXPOWER
    floor = wifi_net.TXPOWER_LEVELS_MBM[HOTSPOT_FLOOR]
    if hotspot and wifi_net.TXPOWER_LEVELS_MBM[level] < floor:
        return HOTSPOT_FLOOR
    return level


def parse_txpower_dbm(text: str) -> Optional[float]:
    """Return the power in ``iw dev <ifname> info`` output, or None."""
    m = _TXPOWER_RE.search(text or "")
    if not m:
        return None
    try:
        return float(m.group(1))
    except ValueError:
        return None


class BuiltinRadioPower:
    """Applies a level to the built-in radios and reads back what they report.

    ``run`` is a ``run_cmd``-style callable returning an object with
    ``returncode``, ``stdout`` and ``stderr``; ``iw`` is the resolved binary
    path (None disables everything here); ``builtin_ifnames()`` returns the
    interface names of the built-in radios, normally just ``wlan0``.
    """

    def __init__(self, run: Callable, iw: Optional[str],
                 builtin_ifnames: Callable[[], list],
                 read_interval: float = DEFAULT_READ_INTERVAL) -> None:
        self._run = run
        self._iw = iw
        self._builtin_ifnames = builtin_ifnames
        self._read_interval = read_interval
        self._read_at: Optional[float] = None
        self._reported: Optional[float] = None

    def apply(self, level: str, hotspot: bool = False) -> list:
        """Set every built-in radio to *level*; return the names it was set on.

        A radio that refuses (for example because it is down) is logged at
        debug: the dispatcher applies the persisted level when it comes up.
        """
        if self._iw is None:
            return []
        applied = effective_level(level, hotspot)
        mbm = wifi_net.TXPOWER_LEVELS_MBM[applied]
        done = []
        for ifname in self._builtin_ifnames():
            r = self._run([self._iw, "dev", ifname, "set", "txpower", "fixed", str(mbm)],
                          timeout=COMMAND_TIMEOUT, warn_on_failure=False)
            if r.returncode == 0:
                done.append(ifname)
                logger.info("Wi-Fi transmit power for the built-in radio %s set to %s (%d dBm)",
                            ifname, applied, mbm // 100)
            else:
                logger.debug("Wi-Fi transmit power not set on %s: %s", ifname,
                             (r.stderr or r.stdout or "").strip())
        # The next read-back is due straight away so the card shows the result.
        self._read_at = None
        return done

    def reported_dbm(self, ifname: str, now: float) -> Optional[float]:
        """The power *ifname* reports, read at most once per interval.

        The caller passes the built-in radio it already knows (the status
        builder has the adapter list); "" means there is none.
        """
        if self._iw is None or not ifname:
            return None
        if self._read_at is not None and (now - self._read_at) < self._read_interval:
            return self._reported
        self._read_at = now
        self._reported = None
        r = self._run([self._iw, "dev", ifname, "info"],
                      timeout=COMMAND_TIMEOUT, warn_on_failure=False)
        if r.returncode == 0:
            self._reported = parse_txpower_dbm(r.stdout)
        return self._reported
