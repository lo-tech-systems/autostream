#!/usr/bin/python3
"""bluetooth_adapter_mode.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

The adapter's discoverable/pairable/connectable mode for the
autostream_bluetooth daemon, as idempotent write sequences:

  at_attach()          the alias, then the resting mode, whenever an
                       adapter is attached
  open_window(limit)   discoverable and pairable for one pairing window
  close_window()       back to rest
  rest()               the resting mode, also applied at once when the
                       "always discoverable" option changes

The resting mode follows the option. Off, the appliance is hidden at rest;
on, it stays discoverable with no timeout. Pairable is off at rest either
way, so pairing a new device still needs the pairing screen; a bonded
source reconnects with its stored key, which pairable does not gate.

Each sequence is a table of (property, value) writes handed, with a label,
to one injected runner (``BluetoothOps.apply_adapter_writes`` in the
daemon, which makes them in order through
``bluetooth_commands.AdapterWritesOp``), so this module has no D-Bus
dependency. The runner makes every write on its own and never raises: the
adapter may have gone (a dongle pulled mid-window) and the remaining
writes are still worth trying. ``rest_writes()`` is the resting set, which
shutdown writes synchronously.

Connectable is asserted after every Discoverable=false: under the kernel's
connection control, clearing discoverable can clear connectable too, and a
bonded source must still be able to reconnect while the appliance rests.

The device class is not written here. It is persisted in bluetoothd's own
configuration (Audio/Video, Loudspeaker), so a source searching for a sink
sees the right kind of device and there is nothing to restore per window.

Threads: the daemon's GLib loop thread only, called by the state machine;
the runner queues the writes on the loop, and the shutdown writes of
``rest_writes()`` are made there too. Owns no thread or timer. Entry
points: ``at_attach``, ``open_window``, ``close_window``, ``rest`` and
``rest_writes``.
"""
from __future__ import annotations

from typing import Callable

# The kernel and bluetoothd timeouts set when a window opens run this much
# longer than the window, so they close discoverable and pairable by
# themselves only when the daemon is no longer there to do it.
BACKSTOP_SLACK_S = 10

_REST_HIDDEN = (
    ("Discoverable", False),
    ("Pairable", False),
    ("Connectable", True),
)

# The timeout goes before the flag: BlueZ carries the timeout in effect into
# the command, and rewriting it while discoverable is what turns a closing
# window's backstop back into "forever".
_REST_DISCOVERABLE = (
    ("Pairable", False),
    ("DiscoverableTimeout", 0),
    ("Discoverable", True),
    ("Connectable", True),
)


class AdapterMode:
    def __init__(
        self, *, run: Callable[[str, tuple], None], hostname: Callable[[], str],
        always_discoverable: Callable[[], bool] = lambda: False,
    ) -> None:
        self._run = run
        self._hostname = hostname
        self._always_discoverable = always_discoverable

    def at_attach(self) -> None:
        self._run("attach", (("Alias", self._hostname()),) + self.rest_writes())

    def open_window(self, limit_s: int) -> None:
        backstop = int(limit_s) + BACKSTOP_SLACK_S
        # The timeouts go first: a flag set before its timeout would run
        # with whatever timeout was left from before.
        self._run("open", (
            ("PairableTimeout", backstop),
            ("Pairable", True),
            ("DiscoverableTimeout", backstop),
            ("Discoverable", True),
            ("Connectable", True),
        ))

    def close_window(self) -> None:
        self._run("close", self.rest_writes())

    def rest(self) -> None:
        self._run("rest", self.rest_writes())

    def rest_writes(self) -> tuple:
        return _REST_DISCOVERABLE if self._always_discoverable() else _REST_HIDDEN
