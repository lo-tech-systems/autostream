"""dial_info.py — the idle screen's read-only info page: what the dial's own
network and disk state look like right now.

This module has NO hardware imports and NO dependency on Pillow, the
compositor, or dial_display's own state machinery — it is a pure data
gatherer, called from a short-lived worker thread the display manager starts
each time the info page opens (see dial_display.DialDisplay.open_info()/
_gather_info()). Its only entry point, gather_dial_info(), NEVER RAISES:
every source is read defensively and any failure degrades that one field to
"-", never the whole page. The Wi-Fi rows come from the network poller's
latest view (dial_network.py), which carries the watcher's own answers, so a
gather spawns no network tool; the one subprocess left is the `ip` fallback
for the address when the socket read cannot find a route, capped at
_CMD_TIMEOUT_S.

Seven fields, in display order: the Wi-Fi network the dial is joined to —
or, while it is not joined, the network it is configured for — a coarse
signal category (Disconnected while not joined), its IPv4 address, its own
name and firmware version (passed in by the caller — see dial_main.py's
wiring), the free space on its root filesystem, and the SD card's remaining
health (passed in by the caller, see dial_sdhealth.info_value()).

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import os
import re
import socket
import subprocess

from autostream_wifi_signal import (
    NORMAL_MIN_DBM,
    SIGNAL_NORMAL,
    SIGNAL_STRONG,
    SIGNAL_WEAK,
    STRONG_MIN_DBM,
    grade_from_dbm,
    word_for_grade,
)

INFO_LABELS = ("WiFi", "Signal", "IPv4", "Dial name", "Firmware", "Disk free", "SD health")

# The Signal field while the dial is not joined to any network: an explicit
# word rather than the "-" every failed probe also shows.
SIGNAL_DISCONNECTED = "Disconnected"

# The kernel's dBm signal level, graded by the shared Wi-Fi signal module
# (the same grading the watcher publishes and the WebUI shows).
SIGNAL_DBM_NORMAL_MIN = NORMAL_MIN_DBM
SIGNAL_DBM_STRONG_MIN = STRONG_MIN_DBM

# The network poller's link verdicts this module reads (duck-typed, so no
# import from the poller): joined, and a verdict that names no network.
_LINK_CONNECTED = "connected"
_LINK_UNKNOWN = "unknown"

# Every subprocess call this module makes is bounded by this timeout — a
# hung network tool must never leave the gather thread running forever.
_CMD_TIMEOUT_S = 2.0

_BLANK = "-"


def signal_category_from_dbm(dbm: float) -> str:
    """/proc/net/wireless's own dBm level -> a coarse category. Pure."""
    return word_for_grade(grade_from_dbm(dbm))


def _run(argv: list) -> "subprocess.CompletedProcess | None":
    """Run *argv*, capturing text output, bounded by _CMD_TIMEOUT_S. None on
    any failure (missing binary, timeout, or any other OSError) — every
    caller here treats None exactly like "this source has nothing to say"."""
    try:
        return subprocess.run(
            argv, capture_output=True, text=True, timeout=_CMD_TIMEOUT_S, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _ipv4_via_socket() -> "str | None":
    """A UDP socket connect()ed at a non-routable address, then its own
    local endpoint's address — no packet is actually sent (UDP connect just
    picks a route), so this needs only a default route to exist, not real
    connectivity, and spawns no subprocess."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            return sock.getsockname()[0]
    except OSError:
        return None


_IP_ADDR_RE = re.compile(r"inet (\d+\.\d+\.\d+\.\d+)/")


def _ipv4_via_ip_command() -> "str | None":
    """Fallback when the socket trick fails (no default route configured,
    an unusual network namespace, ...): parse the first global-scope IPv4
    address `ip` reports."""
    result = _run(["ip", "-4", "-o", "addr", "show", "scope", "global"])
    if result is None or result.returncode != 0:
        return None
    match = _IP_ADDR_RE.search(result.stdout)
    return match.group(1) if match else None


def _ipv4() -> "str | None":
    return _ipv4_via_socket() or _ipv4_via_ip_command()


def current_ipv4() -> str:
    """The dial's own IPv4 address, or "" when it has none."""
    return _ipv4() or ""


def wifi_status(network=None) -> "tuple[str, str]":
    """(ssid, category) for the JOINED network, from the network poller's
    view (*network*, read duck-typed: link, ssid, signal), or
    (_BLANK, _BLANK) when nothing is joined or there is no view. The poller
    takes the SSID from the watcher and grades the signal with the shared
    grading, so the idle icon and this page always agree."""
    if getattr(network, "link", None) != _LINK_CONNECTED:
        return (_BLANK, _BLANK)
    ssid = getattr(network, "ssid", "") or _BLANK
    category = getattr(network, "signal", "") or _BLANK
    return (ssid, category)


def configured_ssid(network=None) -> "str | None":
    """The SSID of the configured network profile, whether or not it is
    currently joined, as the watcher last published it (the view's
    configured_ssid). None when nothing is configured or there is no view."""
    value = getattr(network, "configured_ssid", "")
    return value if isinstance(value, str) and value else None


def _disk_free() -> "str | None":
    """Free space on the root filesystem, formatted "14.2 GB" above 1 GB,
    else "512 MB"."""
    try:
        stat = os.statvfs("/")
    except OSError:
        return None
    free_bytes = stat.f_bavail * stat.f_frsize
    gb = free_bytes / (1024 ** 3)
    if gb > 1:
        return f"{gb:.1f} GB"
    mb = free_bytes / (1024 ** 2)
    return f"{int(mb)} MB"


def gather_dial_info(name: str, version: str, network=None, sd_health=None, uuid: str = "") -> "tuple[tuple[str, str], ...]":
    """(label, value) pairs in display order — the info page's own content,
    gathered fresh on every open. Every source is guarded separately (a
    single bad source degrades only its own field to "-"), and the whole
    function is guarded again besides: a wholly broken environment still
    returns seven "-" rows rather than raising into the caller's worker
    thread.

    *network* is the network poller's latest view (dial_network.latest(),
    or None when unavailable): it decides the WiFi/Signal rows. They show
    the JOINED network and its category while the link is connected; while
    it is not (down, or the watcher's setup hotspot is up) they show the
    CONFIGURED network's SSID and "Disconnected", so a dial that has lost
    its network still names the network it is trying to reach. With no
    view, or one that says nothing yet, they keep the "-" pair: unknown is
    not the same as disconnected.

    *sd_health* is the already formatted SD health value (a plain string,
    or None for "-"); the caller formats it so this module keeps no
    dependency on the reader.

    *uuid* is the dial's own identifier: the Dial name row shows it while
    the dial has no name, the same string the dial advertises as its name
    and the appliance lists it by."""
    try:
        try:
            ipv4 = _ipv4() or _BLANK
        except Exception:
            ipv4 = _BLANK
        try:
            wifi = _wifi_rows(network)
        except Exception:
            wifi = (_BLANK, _BLANK)
        try:
            disk = _disk_free() or _BLANK
        except Exception:
            disk = _BLANK
        return tuple(zip(INFO_LABELS, (
            wifi[0], wifi[1], ipv4, (name or "").strip() or (uuid or "").strip() or _BLANK,
            version or _BLANK, disk, (sd_health or "").strip() or _BLANK,
        )))
    except Exception:
        return tuple((label, _BLANK) for label in INFO_LABELS)


def _wifi_rows(network) -> "tuple[str, str]":
    """(WiFi, Signal) values — see gather_dial_info() for the rule."""
    link = getattr(network, "link", None)
    if link == _LINK_CONNECTED:
        return wifi_status(network)
    if link is None or link == _LINK_UNKNOWN:
        return (_BLANK, _BLANK)
    try:
        configured = configured_ssid(network)
    except Exception:
        configured = None
    return (configured or _BLANK, SIGNAL_DISCONNECTED)
