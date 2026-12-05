#!/usr/bin/python3
"""wifi_fingerprint.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

Kernel-side network facts for the Autostream Wi-Fi watcher that cost no
subprocess.

``FingerprintReader.read()`` takes a cheap fingerprint of the network from
kernel files: per interface its ifindex, MAC, operstate, carrier, primary
IPv4 address, default gateway and the gateway's neighbour state, plus the
modification time of the committed-network state file.  Two equal
fingerprints mean nothing the watcher acts on has visibly changed; the
watcher uses that only to decide when to ask NetworkManager again, never
as a fact in itself.  ``read()`` spawns nothing and never raises: a read
failure degrades to a sentinel, and an unreadable core table marks the
fingerprint ``failed`` so the caller falls back to a full check.

``nudge_gateway`` makes the kernel (re)validate an interface's gateway
neighbour entry with one in-process UDP datagram, the job a priming ``ping``
used to do: the send forces ARP resolution (a live router answers and the
entry becomes valid; a dead one leaves it failed), and the waiting form then
reads the outcome from ``/proc/net/arp``.

Nothing here interprets health: callers decide what a neighbour state means.
Deployed beside the watcher on the system Python; standard library plus
``autostream_wifi_network`` only.
"""
from __future__ import annotations

import errno
import fcntl
import fnmatch
import logging
import os
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

import autostream_wifi_network as wifi_net

logger = logging.getLogger(__name__)

SYS_CLASS_NET = "/sys/class/net"

# Wired interfaces by name, the same patterns the watcher's carrier probe uses.
WIRED_PATTERNS = ("eth*", "en*")

_SIOCGIFADDR = 0x8915
_IFNAMSIZ = 16

# Field sentinels.  An optional file that cannot be read is "", an interface
# listed but vanishing mid-read is MISSING; either differs from a real value,
# so a change to or from it is a change.
MISSING = "?"

# The most fields one diff reports (the debug line stays one line).
DIFF_LIMIT = 8


@dataclass(frozen=True)
class InterfaceFacts:
    """One interface's kernel facts, as plain text (nothing interpreted)."""
    ifname: str
    ifindex: str
    mac: str
    operstate: str
    carrier: str
    ipv4: str
    gateway: str
    neigh: str


_FIELDS = ("ifindex", "mac", "operstate", "carrier", "ipv4", "gateway", "neigh")


@dataclass(frozen=True)
class Fingerprint:
    """The kernel's view of the network at one instant.

    Equality (interfaces, state-file mtime, failed) is the change test;
    ``reason`` and ``routes`` (the parsed default-route table the read used)
    are carried along but not compared.
    """
    interfaces: tuple = ()
    state_mtime: int = 0
    failed: bool = False
    reason: str = field(default="", compare=False)
    routes: Optional[dict] = field(default=None, compare=False, hash=False)

    def by_name(self) -> dict:
        return {f.ifname: f for f in self.interfaces}

    def addresses(self) -> dict:
        """ifname -> primary IPv4 address, for every interface that has one."""
        return {f.ifname: f.ipv4 for f in self.interfaces if f.ipv4 and f.ipv4 != MISSING}

    def ifindexes(self) -> dict:
        """ifname -> kernel ifindex, for every interface whose index was read."""
        out = {}
        for f in self.interfaces:
            try:
                out[f.ifname] = int(f.ifindex)
            except ValueError:
                continue
        return out

    def gateways(self) -> dict:
        """ifname -> default gateway, for every interface that has one."""
        return {f.ifname: f.gateway for f in self.interfaces if f.gateway}


def diff(old: Optional[Fingerprint], new: Fingerprint, limit: int = DIFF_LIMIT) -> list:
    """``(ifname, field, old, new)`` for each difference, at most *limit*.

    An interface that appeared or vanished is one ``present`` entry; the
    state file is ifname "".  *old* None (no earlier reading) is no diff.
    """
    if old is None:
        return []
    out: list = []
    if old.failed != new.failed:
        out.append(("", "failed", old.failed, new.failed))
    if old.state_mtime != new.state_mtime:
        out.append(("", "state_file", old.state_mtime, new.state_mtime))
    before, after = old.by_name(), new.by_name()
    for name in sorted(set(before) | set(after)):
        a, b = before.get(name), after.get(name)
        if a is None or b is None:
            out.append((name, "present", a is not None, b is not None))
            continue
        for f in _FIELDS:
            if getattr(a, f) != getattr(b, f):
                out.append((name, f, getattr(a, f), getattr(b, f)))
    return out[:limit]


def describe_diff(changes: list) -> str:
    """One-line text for a ``diff`` result, e.g. ``wlan0 carrier 1->0``."""
    parts = []
    for ifname, f, a, b in changes:
        label = f"{ifname} {f}" if ifname else f
        parts.append(f"{label} {a}->{b}")
    return ", ".join(parts)


def _read_text(path: str) -> Optional[str]:
    """The stripped text of a small file in one read, or None on OSError."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except (OSError, UnicodeDecodeError):
        return None


class FingerprintReader:
    """Reads ``Fingerprint``s; holds the one datagram socket the address
    ioctl uses for the life of the watcher."""

    def __init__(self, sys_root: Optional[str] = None,
                 state_path: Optional[str] = None,
                 ioctl: Optional[Callable] = None) -> None:
        self._sys_root = sys_root or SYS_CLASS_NET
        self._state_path = state_path or wifi_net.NETWORK_STATE_PATH
        self._ioctl = ioctl or fcntl.ioctl
        self._sock: Optional[socket.socket] = None

    # ---- interface set ----

    def _is_candidate(self, name: str) -> bool:
        base = os.path.join(self._sys_root, name)
        if os.path.isdir(os.path.join(base, "wireless")) or os.path.exists(os.path.join(base, "phy80211")):
            return True
        return any(fnmatch.fnmatchcase(name, pat) for pat in WIRED_PATTERNS)

    def _interface_names(self, extra: Iterable[str]) -> list:
        """Wireless and wired-named interfaces, plus *extra*.  Raises OSError."""
        names = {n for n in os.listdir(self._sys_root) if self._is_candidate(n)}
        names.update(n for n in extra if n)
        return sorted(names)

    # ---- per-interface fields ----

    def _ipv4(self, ifname: str) -> str:
        """The interface's primary IPv4 address, "" when it has none."""
        if self._sock is None:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        req = struct.pack("256s", ifname[:_IFNAMSIZ - 1].encode())
        try:
            res = self._ioctl(self._sock.fileno(), _SIOCGIFADDR, req)
        except OSError as e:
            if e.errno in (errno.EADDRNOTAVAIL, errno.ENODEV):
                return ""
            return MISSING
        return socket.inet_ntoa(res[20:24])

    def _interface(self, ifname: str, routes: dict, arp: dict) -> InterfaceFacts:
        base = os.path.join(self._sys_root, ifname)
        ifindex = _read_text(os.path.join(base, "ifindex"))
        mac = _read_text(os.path.join(base, "address"))
        operstate = _read_text(os.path.join(base, "operstate"))
        carrier = _read_text(os.path.join(base, "carrier"))
        gateway = routes.get(ifname, "")
        neigh = wifi_net.neigh_state(arp, gateway, ifname) if gateway else ""
        return InterfaceFacts(
            ifname=ifname,
            ifindex=MISSING if ifindex is None else ifindex,
            mac=MISSING if mac is None else wifi_net.normalise_mac(mac),
            operstate=MISSING if operstate is None else operstate.lower(),
            carrier="" if carrier is None else carrier,
            ipv4=self._ipv4(ifname),
            gateway=gateway,
            neigh=neigh,
        )

    def _state_mtime(self) -> int:
        try:
            return os.stat(self._state_path).st_mtime_ns
        except OSError:
            return 0

    # ---- the reading ----

    def read(self, extra_ifnames: Iterable[str] = ()) -> Fingerprint:
        """The current fingerprint.  Never raises.

        *extra_ifnames* (the adapters NetworkManager listed at the last full
        check) are included whatever their sysfs markers, as some USB
        drivers expose neither.
        """
        try:
            names = self._interface_names(extra_ifnames)
            routes = wifi_net.read_default_routes()
            arp = wifi_net.read_arp_table()
            interfaces = tuple(self._interface(n, routes, arp) for n in names)
        except OSError as e:
            return Fingerprint(failed=True, reason=str(e) or type(e).__name__)
        except Exception as e:  # a detector bug must never stop the watcher
            return Fingerprint(failed=True, reason=f"{type(e).__name__}: {e}")
        return Fingerprint(interfaces=interfaces, state_mtime=self._state_mtime(),
                           routes=routes)

# The waiting nudge's schedule: the neighbour row is read straight after the
# send, again after NUDGE_FIRST_WAIT, then every NUDGE_POLL until NUDGE_BOUND.
# A live router answers ARP within milliseconds; the bound is the timing of
# the ``ping -c 1 -W 1`` it replaces.
NUDGE_FIRST_WAIT = 0.02
NUDGE_POLL = 0.1
NUDGE_BOUND = 1.0

_DISCARD_PORT = 9
_SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)

# Interfaces whose last nudge could not be sent (logged once each).
_send_failed: set = set()


def _send_datagram(ifname: str, gateway: str) -> None:
    """One empty datagram to *gateway*'s discard port, out of *ifname* only.
    Raises OSError."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, _SO_BINDTODEVICE, ifname.encode() + b"\0")
        sock.setblocking(False)
        sock.sendto(b"", (gateway, _DISCARD_PORT))


def _arp_state(gateway: str, ifname: str) -> str:
    """The neighbour state of *gateway* on *ifname* (absent when unreadable)."""
    try:
        return wifi_net.neigh_state(wifi_net.read_arp_table(), gateway, ifname)
    except OSError:
        return wifi_net.NEIGH_ABSENT


def nudge_gateway(ifname: str, gateway: str, wait: bool, *,
                  send: Optional[Callable] = None,
                  read_state: Optional[Callable] = None,
                  sleep: Optional[Callable] = None,
                  clock: Optional[Callable] = None) -> Optional[str]:
    """Make the kernel validate *gateway*'s neighbour entry on *ifname*.

    ``wait=False``: send and return "" at once; the next read of
    ``/proc/net/arp`` shows the outcome.  ``wait=True``: after the send read
    the row at once, after NUDGE_FIRST_WAIT and then every NUDGE_POLL up to
    NUDGE_BOUND, returning NEIGH_OK as soon as the entry is valid, else the
    state at the bound (an entry still resolving reads as NEIGH_BAD, none at
    all as NEIGH_ABSENT).

    Returns None when the datagram could not be sent (no route mid-transition,
    interface gone, no permission); the first failure per interface is logged
    at debug, and the caller falls back to reading the table as it stands.
    """
    send = send or _send_datagram
    read_state = read_state or _arp_state
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    try:
        send(ifname, gateway)
    except OSError as e:
        if ifname not in _send_failed:
            _send_failed.add(ifname)
            logger.debug("Gateway nudge on %s could not be sent: %s", ifname, e)
        return None
    _send_failed.discard(ifname)
    if not wait:
        return ""
    started = clock()
    state = read_state(gateway, ifname)
    pause = NUDGE_FIRST_WAIT
    while state != wifi_net.NEIGH_OK:
        remaining = NUDGE_BOUND - (clock() - started)
        if remaining <= 1e-6:
            break
        sleep(min(pause, remaining))
        pause = NUDGE_POLL
        state = read_state(gateway, ifname)
    return state
