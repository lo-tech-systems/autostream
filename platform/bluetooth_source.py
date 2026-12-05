#!/usr/bin/python3
"""bluetooth_source.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

Which A2DP transport, if any, the loopback pump copies from, for the
autostream_bluetooth daemon. Holds the audio source machine (Off, Silent,
Held, Live), the one record of the transports BlueZ has reported, and the
rule for which transport signals reach the machine.

Threads: the daemon's GLib loop thread only. The Bluetooth state machine
owns the audio source machine and is its only driver; the machine's one
effect is ``set_active_source()`` on the pump, which hands the choice to
the pump thread under the pump's lock. Nothing here touches ALSA or D-Bus.
Owns the transport record; no thread or timer. Entry points, all called
by the state machine: ``bind``, ``handle``, ``on_transport``,
``on_adapter_lost``, ``active_transport`` and ``held_mac``.
"""
from __future__ import annotations

import logging
from typing import Callable, Optional

import bluetooth_bluez as bluez_mod

logger = logging.getLogger(__name__)

SOURCE_OFF = "off"          # no pump (services disabled, or not started yet)
SOURCE_SILENT = "silent"    # pump running, no transport active: zero-fill
SOURCE_HELD = "held"        # a transport is active but is not the paired device's
SOURCE_LIVE = "live"        # the paired device's transport feeds the loopback

EV_PUMP_START = "pump_start"
EV_PUMP_STOP = "pump_stop"
EV_TRANSPORT_ACTIVE = "transport_active"
EV_TRANSPORT_IDLE = "transport_idle"
EV_TRANSPORT_REMOVED = "transport_removed"
EV_ADOPT = "adopt"
EV_FORGET = "forget"


def bluealsa_capture_device(mac: str) -> str:
    """The BlueALSA capture PCM name for a connected A2DP source."""
    return f"bluealsa:DEV={mac},PROFILE=a2dp"


# ---------------------------------------------------------------------------
# The transport record, and which transport signals reach the machine.
# ---------------------------------------------------------------------------

def forward_transport(transports: dict, path: str, mac: Optional[str], state: str) -> bool:
    """Whether one transport signal reaches the audio source machine.

    *transports* is the record by object path; the entry for *path* itself
    is not looked at. A device can have more than one transport object (a
    stream restarted as a new object), so its transport going idle or away
    matters only when no other transport of that device is still active.
    With no MAC, any other active transport counts.
    """
    if state == bluez_mod.TRANSPORT_ACTIVE:
        return True
    return not any(
        entry.get("active") and (mac is None or entry.get("mac") == mac)
        for other, entry in transports.items() if other != path
    )


class TransportRegistry:
    """The one record of the A2DP transports, in two views.

    By object path: every MediaTransport1 object BlueZ has reported, as
    ``{"mac", "rate", "codec", "active"}``, with the last rate and codec it
    reported and BlueZ's own view of whether it is active.

    By device: the devices the audio source machine counts as sending
    audio, by MAC, with the rate of the transport that last went active.
    It follows the machine's events, so it differs from the objects: a link
    going down takes its device out at once, before BlueZ reports the
    transport, and the pump stopping empties it.

    The audio source machine is the only writer.
    """

    def __init__(self) -> None:
        self._paths: dict[str, dict] = {}
        self._devices: dict[str, Optional[int]] = {}

    # ---- by object path ----

    def record(
        self, path: str, mac: Optional[str], state: str,
        rate: Optional[int] = None, codec: Optional[str] = None,
    ) -> tuple[Optional[str], Optional[int], bool]:
        """Apply one transport signal. Returns the device the object
        belongs to (the first MAC reported for it), the object's last known
        rate, and whether the machine hears of the signal."""
        entry = self._paths.get(path) or {"mac": mac, "rate": None, "codec": None}
        if rate:
            entry["rate"] = rate
        if codec:
            entry["codec"] = codec
        entry["mac"] = entry["mac"] or mac
        entry["active"] = state == bluez_mod.TRANSPORT_ACTIVE
        if state == bluez_mod.TRANSPORT_REMOVED:
            self._paths.pop(path, None)
        else:
            self._paths[path] = entry
        forward = forward_transport(self._paths, path, entry["mac"], state)
        return entry["mac"], entry["rate"], forward

    def active(self, mac: Optional[str] = None) -> Optional[dict]:
        """An active transport (of *mac*, or of any device), else None.
        The entry is the record's own; callers only read it."""
        for entry in self._paths.values():
            if entry.get("active") and (mac is None or entry.get("mac") == mac):
                return entry
        return None

    def paths(self) -> list:
        """Every recorded object path."""
        return list(self._paths)

    # ---- by device ----

    def track(self, event: str, mac: str, rate: Optional[int]) -> None:
        """Bring the devices up to date with one machine event."""
        step = _TRACK.get(event)
        if step is not None:
            step(self._devices, mac, rate)

    def has_device(self, mac: str) -> bool:
        return mac in self._devices

    def device_rate(self, mac: str) -> Optional[int]:
        return self._devices.get(mac)

    def has_devices(self) -> bool:
        return bool(self._devices)

    def other_device(self, mac: Optional[str]) -> Optional[str]:
        """The first device, in the order they went active, other than *mac*."""
        return next((m for m in self._devices if m != mac), None)

    def clear_devices(self) -> None:
        self._devices.clear()


# Applied to the devices before the machine's table, so every handler sees
# them as they are after the event.
_TRACK = {
    EV_TRANSPORT_ACTIVE: lambda devices, mac, rate: devices.__setitem__(mac, rate),
    EV_TRANSPORT_IDLE: lambda devices, mac, rate: devices.pop(mac, None),
    EV_TRANSPORT_REMOVED: lambda devices, mac, rate: devices.pop(mac, None),
}

# BlueZ's transport states as the machine's events.
_TRANSPORT_EVENTS = {
    bluez_mod.TRANSPORT_ACTIVE: EV_TRANSPORT_ACTIVE,
    bluez_mod.TRANSPORT_IDLE: EV_TRANSPORT_IDLE,
    bluez_mod.TRANSPORT_REMOVED: EV_TRANSPORT_REMOVED,
}


# ---------------------------------------------------------------------------
# The audio source machine: which transport, if any, the pump copies from.
# Driven on the daemon's loop thread from transport signals and adoptions;
# its only effect is set_active_source() on the pump.
# ---------------------------------------------------------------------------

class AudioSourceMachine:
    """Off / Silent / Held / Live over the active transports.

    ``audio_mac()`` answers the paired device and nothing else, so a device
    that paired in but was not yet tapped is Held: its transport may be up,
    but the pump keeps zero-filling and the paired device keeps playing.
    ``pump`` needs ``set_active_source(device, rate=None)`` and
    ``current_source()``; it is bound when the pump starts. The machine
    owns the transport record and is its only writer.
    """

    def __init__(self, *, audio_mac: Callable[[], Optional[str]]) -> None:
        self._audio_mac = audio_mac
        self._pump = None
        self.state = SOURCE_OFF
        self.live_mac: Optional[str] = None
        self._transports = TransportRegistry()

    def bind(self, pump) -> None:
        self._pump = pump
        self.handle(EV_PUMP_START)

    @property
    def held_mac(self) -> Optional[str]:
        if self.state != SOURCE_HELD:
            return None
        return self._transports.other_device(self.live_mac)

    def active_transport(self) -> Optional[dict]:
        """The live device's active transport, else any active one, else
        None. The entry is the record's own; callers only read it."""
        return self._transports.active(self.live_mac) or self._transports.active()

    # ---- the dispatchers ----

    def on_transport(
        self, path: str, mac: Optional[str], state: str,
        rate: Optional[int] = None, codec: Optional[str] = None,
    ) -> None:
        """One BlueZ transport object's signal: recorded, then handled as a
        transport event unless ``forward_transport`` holds it back."""
        mac, rate, forward = self._transports.record(path, mac, state, rate, codec)
        if not forward:
            logger.debug("bluetooth: transport %s %s; %s has another active", path, state, mac)
            return
        if not mac:
            return
        self.handle(_TRANSPORT_EVENTS[state], mac, rate)

    def on_adapter_lost(self) -> None:
        """The adapter went, and its transport objects with it. BlueZ
        reports each removed when a dongle is pulled; nothing does when
        bluetoothd leaves the bus, so remove what is still recorded."""
        for path in self._transports.paths():
            self.on_transport(path, None, bluez_mod.TRANSPORT_REMOVED)

    def handle(self, event: str, mac: Optional[str] = None, rate: Optional[int] = None) -> None:
        mac = mac.upper() if mac else None
        if mac:
            self._transports.track(event, mac, rate)
        handler = _SOURCE_TABLE.get((self.state, event)) or _SOURCE_TABLE.get((_ANY_SOURCE, event))
        if handler is not None:
            handler(self, mac, rate)

    # ---- handlers ----

    def _start(self, mac, rate) -> None:
        self.state = SOURCE_SILENT

    def _stop(self, mac, rate) -> None:
        self.state = SOURCE_OFF
        self.live_mac = None
        self._transports.clear_devices()

    def _arrive(self, mac, rate) -> None:
        if mac == self._paired():
            self._go_live(mac, rate)
        elif self.state == SOURCE_SILENT:
            self.state = SOURCE_HELD
            logger.info("bluetooth pump: holding %s (not the paired device)", mac)

    def _active_while_live(self, mac, rate) -> None:
        if mac != self._paired():
            logger.debug("bluetooth pump: %s active while %s is live; ignored", mac, self.live_mac)
            return
        device = bluealsa_capture_device(mac)
        if mac != self.live_mac or self._pump.current_source() != device:
            # The paired device's transport came back (a pause long enough
            # for it to go idle, or a second transport object): take it again.
            logger.info("bluetooth pump: transport active again for %s - re-arming source", mac)
            self._go_live(mac, rate)

    def _depart(self, mac, rate) -> None:
        if mac == self.live_mac:
            logger.info("bluetooth pump: transport inactive for %s - clearing source", mac)
            self._pump.set_active_source(None)
            self.live_mac = None
        self._rest()

    def _adopt(self, mac, rate) -> None:
        if self._transports.has_device(mac) and mac == self._paired():
            self._go_live(mac, self._transports.device_rate(mac))

    def _forget(self, mac, rate) -> None:
        if self.live_mac is not None:
            self._pump.set_active_source(None)
            self.live_mac = None
        self._rest()

    # ---- helpers ----

    def _paired(self) -> Optional[str]:
        paired = self._audio_mac()
        return paired.upper() if paired else None

    def _go_live(self, mac: str, rate: Optional[int]) -> None:
        logger.info("bluetooth pump: transport active (mac=%s, rate=%s) - arming source", mac, rate)
        self._pump.set_active_source(bluealsa_capture_device(mac), rate=rate)
        self.live_mac = mac
        self.state = SOURCE_LIVE

    def _rest(self) -> None:
        if self.live_mac is not None:
            self.state = SOURCE_LIVE
        else:
            self.state = SOURCE_HELD if self._transports.has_devices() else SOURCE_SILENT


_ANY_SOURCE = "any"

_SOURCE_TABLE: dict = {
    (SOURCE_OFF, EV_PUMP_START): AudioSourceMachine._start,
    (SOURCE_SILENT, EV_TRANSPORT_ACTIVE): AudioSourceMachine._arrive,
    (SOURCE_HELD, EV_TRANSPORT_ACTIVE): AudioSourceMachine._arrive,
    (SOURCE_HELD, EV_TRANSPORT_IDLE): AudioSourceMachine._depart,
    (SOURCE_HELD, EV_TRANSPORT_REMOVED): AudioSourceMachine._depart,
    (SOURCE_HELD, EV_ADOPT): AudioSourceMachine._adopt,
    (SOURCE_HELD, EV_FORGET): AudioSourceMachine._forget,
    (SOURCE_LIVE, EV_TRANSPORT_ACTIVE): AudioSourceMachine._active_while_live,
    (SOURCE_LIVE, EV_TRANSPORT_IDLE): AudioSourceMachine._depart,
    (SOURCE_LIVE, EV_TRANSPORT_REMOVED): AudioSourceMachine._depart,
    (SOURCE_LIVE, EV_ADOPT): AudioSourceMachine._adopt,
    (SOURCE_LIVE, EV_FORGET): AudioSourceMachine._forget,
    (_ANY_SOURCE, EV_PUMP_STOP): AudioSourceMachine._stop,
}
