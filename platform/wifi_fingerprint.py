#!/usr/bin/python3
"""wifi_fingerprint.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

Kernel-side network facts for the Autostream Wi-Fi watcher that cost no
subprocess.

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

import logging
import socket
import time
from typing import Callable, Optional

import autostream_wifi_network as wifi_net

logger = logging.getLogger(__name__)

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
