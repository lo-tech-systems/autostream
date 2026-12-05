#!/usr/bin/python3
"""bluetooth_source.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

Which A2DP transport, if any, the loopback pump copies from, for the
autostream_bluetooth daemon: the audio source machine (Off, Silent, Held,
Live) over the transports that are active.

Threads: the daemon's GLib loop thread only. The Bluetooth state machine
owns the audio source machine; the machine's one
effect is ``set_active_source()`` on the pump, which hands the choice to
the pump thread under the pump's lock. Nothing here touches ALSA or D-Bus.
"""
from __future__ import annotations

import logging
from typing import Callable, Optional

logger = logging.getLogger(__name__)


def bluealsa_capture_device(mac: str) -> str:
    """The BlueALSA capture PCM name for a connected A2DP source."""
    return f"bluealsa:DEV={mac},PROFILE=a2dp"


# ---------------------------------------------------------------------------
# The audio source machine: which transport, if any, the pump copies from.
# Driven on the daemon's loop thread from transport signals and adoptions;
# its only effect is set_active_source() on the pump.
# ---------------------------------------------------------------------------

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


class AudioSourceMachine:
    """Off / Silent / Held / Live over the active transports.

    ``audio_mac()`` answers the paired device and nothing else, so a device
    that paired in but was not yet tapped is Held: its transport may be up,
    but the pump keeps zero-filling and the paired device keeps playing.
    ``pump`` needs ``set_active_source(device, rate=None)`` and
    ``current_source()``; it is bound when the pump starts.
    """

    def __init__(self, *, audio_mac: Callable[[], Optional[str]]) -> None:
        self._audio_mac = audio_mac
        self._pump = None
        self.state = SOURCE_OFF
        self.live_mac: Optional[str] = None
        # Every transport currently active, by MAC, with its rate.
        self._active: dict[str, Optional[int]] = {}

    def bind(self, pump) -> None:
        self._pump = pump
        self.handle(EV_PUMP_START)

    @property
    def held_mac(self) -> Optional[str]:
        if self.state != SOURCE_HELD:
            return None
        return next((m for m in self._active if m != self.live_mac), None)

    # ---- the dispatcher ----

    def handle(self, event: str, mac: Optional[str] = None, rate: Optional[int] = None) -> None:
        mac = mac.upper() if mac else None
        if mac and event in _TRACK:
            _TRACK[event](self._active, mac, rate)
        handler = _SOURCE_TABLE.get((self.state, event)) or _SOURCE_TABLE.get((_ANY_SOURCE, event))
        if handler is not None:
            handler(self, mac, rate)

    # ---- handlers ----

    def _start(self, mac, rate) -> None:
        self.state = SOURCE_SILENT

    def _stop(self, mac, rate) -> None:
        self.state = SOURCE_OFF
        self.live_mac = None
        self._active.clear()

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
        if mac in self._active and mac == self._paired():
            self._go_live(mac, self._active[mac])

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
            self.state = SOURCE_HELD if self._active else SOURCE_SILENT


_ANY_SOURCE = "any"

# Bookkeeping applied before the table, so every handler sees the set of
# active transports as it is after the event.
_TRACK = {
    EV_TRANSPORT_ACTIVE: lambda active, mac, rate: active.__setitem__(mac, rate),
    EV_TRANSPORT_IDLE: lambda active, mac, rate: active.pop(mac, None),
    EV_TRANSPORT_REMOVED: lambda active, mac, rate: active.pop(mac, None),
}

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
