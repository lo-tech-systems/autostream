#!/usr/bin/python3
"""wifi_linkstats.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

Debug-level Wi-Fi link statistics for the Autostream Wi-Fi watcher.

The watcher's health checks only say whether the link is up.  A link can be up
and still too poor to carry several AirPlay streams: weak signal, a low bit
rate, many retries, or a gateway that answers late because the radio queue is
full.  While the watcher runs at debug level, the monitor loop asks the
``LinkStatsSampler`` here once per pass for one compact line about the active
Wi-Fi client: the station figures from ``iw dev <ifname> station dump`` (signal,
bit rates, the retry and failure counters as differences since the last line,
the transmit rate actually achieved) and the round-trip time of one ping to the
default gateway.

The parsers are pure functions over command output so they are unit-testable;
the sampler takes its command runner and gateway lookup as callables.  Nothing
here runs unless debug logging is on, and every command is bounded by a
timeout.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Optional

# Station-dump counters reported as differences since the previous line.
COUNTER_FIELDS = ("tx retries", "tx failed", "beacon loss", "rx drop misc")

# Station-dump fields copied as they are (the driver's own text).
TEXT_FIELDS = ("signal", "signal avg", "tx bitrate", "rx bitrate")

# Minimum seconds between two lines for one interface.
DEFAULT_INTERVAL = 10.0

# Per-command bound in seconds.
COMMAND_TIMEOUT = 3.0

_RTT_RE = re.compile(r"time[=<]([0-9.]+)\s*ms")


def parse_station_dump(text: str) -> dict:
    """Return the first station's fields from ``iw ... station dump`` output.

    Keys are the lower-cased labels (``"signal"``, ``"tx retries"``, ...) and
    values the text after the colon, stripped.  A client is associated with
    one access point, so only the first ``Station`` block is read.  Returns {}
    when there is no station (not associated) or the output is empty.
    """
    fields: dict = {}
    seen_station = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.lower().startswith("station "):
            if seen_station:
                break
            seen_station = True
            continue
        if not seen_station or ":" not in line:
            continue
        label, _, value = line.partition(":")
        fields[label.strip().lower()] = " ".join(value.split())
    return fields


def parse_ping_rtt_ms(text: str) -> Optional[float]:
    """Return the round-trip time of the first reply in ``ping`` output, or None."""
    m = _RTT_RE.search(text or "")
    if not m:
        return None
    try:
        return float(m.group(1))
    except ValueError:
        return None


def _int_or_none(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    try:
        return int(value.split()[0])
    except (ValueError, IndexError):
        return None


@dataclass
class _Previous:
    """The counters of the last line for one interface."""
    at: float
    counters: dict = field(default_factory=dict)
    tx_bytes: Optional[int] = None


def format_line(ifname: str, fields: dict, prev: Optional[_Previous], now: float,
                rtt_ms: Optional[float], gateway: str) -> str:
    """Build the one-line summary from parsed station fields and the last line's counters.

    Counters are shown as ``+N`` since the previous line; a counter that went
    down (the driver reset it, or the station re-associated) is shown as
    ``reset`` rather than a negative number.  The first line for an interface
    shows the raw totals.
    """
    parts = []
    for name in TEXT_FIELDS:
        if name in fields:
            parts.append(f"{name} {fields[name]}")
    for name in COUNTER_FIELDS:
        value = _int_or_none(fields.get(name))
        if value is None:
            continue
        if prev is None or name not in prev.counters:
            parts.append(f"{name} {value}")
        elif value < prev.counters[name]:
            parts.append(f"{name} reset")
        else:
            parts.append(f"{name} +{value - prev.counters[name]}")
    tx_bytes = _int_or_none(fields.get("tx bytes"))
    if prev is not None and prev.tx_bytes is not None and tx_bytes is not None:
        elapsed = now - prev.at
        if tx_bytes >= prev.tx_bytes and elapsed > 0:
            kbit_s = (tx_bytes - prev.tx_bytes) * 8 / elapsed / 1000
            parts.append(f"sent {kbit_s:.0f} kbit/s")
    if gateway:
        if rtt_ms is None:
            parts.append(f"gateway {gateway} no reply")
        else:
            parts.append(f"gateway {gateway} {rtt_ms:.1f} ms")
    if not fields:
        parts.insert(0, "not associated")
    return f"Wi-Fi link {ifname}: " + ", ".join(parts)


class LinkStatsSampler:
    """Produces the debug line for an interface, at most once per interval.

    ``run`` is a ``run_cmd``-style callable returning an object with
    ``returncode`` and ``stdout``; ``iw`` and ``ping`` are the resolved binary
    paths (None skips that part); ``gateway_for(ifname)`` returns the IPv4
    default gateway or "".
    """

    def __init__(self, run: Callable, iw: Optional[str], ping: Optional[str],
                 gateway_for: Callable[[str], str], interval: float = DEFAULT_INTERVAL) -> None:
        self._run = run
        self._iw = iw
        self._ping = ping
        self._gateway_for = gateway_for
        self._interval = interval
        self._previous: dict[str, _Previous] = {}

    def sample(self, ifname: str, now: float) -> Optional[str]:
        """Return the line for *ifname*, or None when it is not yet due."""
        prev = self._previous.get(ifname)
        if prev is not None and (now - prev.at) < self._interval:
            return None
        fields: dict = {}
        if self._iw is not None:
            r = self._run([self._iw, "dev", ifname, "station", "dump"],
                          timeout=COMMAND_TIMEOUT, warn_on_failure=False)
            if r.returncode == 0:
                fields = parse_station_dump(r.stdout)
        gateway = self._gateway_for(ifname) or ""
        rtt_ms = None
        if gateway and self._ping is not None:
            r = self._run([self._ping, "-n", "-I", ifname, "-c", "1", "-W", "1", gateway],
                          timeout=COMMAND_TIMEOUT, warn_on_failure=False)
            if r.returncode == 0:
                rtt_ms = parse_ping_rtt_ms(r.stdout)
        line = format_line(ifname, fields, prev, now, rtt_ms, gateway)
        counters = {}
        for name in COUNTER_FIELDS:
            value = _int_or_none(fields.get(name))
            if value is not None:
                counters[name] = value
        self._previous[ifname] = _Previous(at=now, counters=counters,
                                           tx_bytes=_int_or_none(fields.get("tx bytes")))
        return line
