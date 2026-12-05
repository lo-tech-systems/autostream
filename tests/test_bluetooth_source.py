"""Tests for the audio source machine (platform/bluetooth_source.py).

The machine runs on the daemon's loop thread and its one effect is
set_active_source() on the pump, so a recording stand-in replaces the pump.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform",):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

import bluetooth_source as source_mod  # noqa: E402

PAIRED = "AA:BB:CC:DD:EE:01"
OTHER = "AA:BB:CC:DD:EE:02"


class _SourcePump:
    def __init__(self):
        self.source = None
        self.rate = None
        self.sets = []

    def set_active_source(self, device, rate=None):
        self.sets.append((device, rate))
        self.source = device
        if rate:
            self.rate = rate

    def current_source(self):
        return self.source


def _source(paired=PAIRED):
    holder = {"mac": paired}
    machine = source_mod.AudioSourceMachine(audio_mac=lambda: holder["mac"])
    pump = _SourcePump()
    machine.bind(pump)
    return machine, pump, holder


def _dev(mac):
    return source_mod.bluealsa_capture_device(mac)


def _silent():
    return _source()


def _held():
    m, p, h = _source()
    m.handle(source_mod.EV_TRANSPORT_ACTIVE, OTHER, 44100)
    return m, p, h


def _live():
    m, p, h = _source()
    m.handle(source_mod.EV_TRANSPORT_ACTIVE, PAIRED, 44100)
    return m, p, h


SOURCE_SETUPS = {"silent": _silent, "held": _held, "live": _live}

# (setup, event, mac, next state, expected pump source afterwards)
SOURCE_ROWS = [
    ("silent", source_mod.EV_TRANSPORT_ACTIVE, PAIRED, source_mod.SOURCE_LIVE, _dev(PAIRED)),
    ("silent", source_mod.EV_TRANSPORT_ACTIVE, OTHER, source_mod.SOURCE_HELD, None),
    ("held", source_mod.EV_ADOPT, OTHER, source_mod.SOURCE_HELD, None),
    ("held", source_mod.EV_TRANSPORT_IDLE, OTHER, source_mod.SOURCE_SILENT, None),
    ("held", source_mod.EV_TRANSPORT_REMOVED, OTHER, source_mod.SOURCE_SILENT, None),
    ("held", source_mod.EV_TRANSPORT_ACTIVE, PAIRED, source_mod.SOURCE_LIVE, _dev(PAIRED)),
    ("live", source_mod.EV_TRANSPORT_IDLE, PAIRED, source_mod.SOURCE_SILENT, None),
    ("live", source_mod.EV_TRANSPORT_REMOVED, PAIRED, source_mod.SOURCE_SILENT, None),
    ("live", source_mod.EV_TRANSPORT_ACTIVE, OTHER, source_mod.SOURCE_LIVE, _dev(PAIRED)),
    # Its transport is still up until the forgotten device is removed.
    ("live", source_mod.EV_FORGET, None, source_mod.SOURCE_HELD, None),
    ("live", source_mod.EV_PUMP_STOP, None, source_mod.SOURCE_OFF, _dev(PAIRED)),
    ("silent", source_mod.EV_PUMP_STOP, None, source_mod.SOURCE_OFF, None),
]


@pytest.mark.parametrize("setup,event,mac,next_state,source", SOURCE_ROWS,
                         ids=[f"{r[0]}-{r[1]}-{i}" for i, r in enumerate(SOURCE_ROWS)])
def test_source_row(setup, event, mac, next_state, source):
    m, pump, _ = SOURCE_SETUPS[setup]()
    m.handle(event, mac)
    assert m.state == next_state
    assert pump.source == source


class TestAudioSourceMachine:
    def test_off_until_the_pump_is_bound(self):
        m = source_mod.AudioSourceMachine(audio_mac=lambda: PAIRED)
        assert m.state == source_mod.SOURCE_OFF
        m.handle(source_mod.EV_TRANSPORT_ACTIVE, PAIRED, 44100)
        assert m.state == source_mod.SOURCE_OFF

    def test_held_zero_fills_while_its_transport_is_active(self):
        m, pump, _ = _held()
        assert pump.sets == []
        assert m.held_mac == OTHER

    def test_adopt_releases_the_hold_at_once_with_the_transport_rate(self):
        m, pump, holder = _source(paired=None)
        m.handle(source_mod.EV_TRANSPORT_ACTIVE, OTHER, 48000)
        holder["mac"] = OTHER
        m.handle(source_mod.EV_ADOPT, OTHER)
        assert m.state == source_mod.SOURCE_LIVE
        assert pump.sets == [(_dev(OTHER), 48000)]
        assert m.held_mac is None

    def test_adopt_switches_from_the_old_paired_device(self):
        m, pump, holder = _live()
        m.handle(source_mod.EV_TRANSPORT_ACTIVE, OTHER, 48000)
        holder["mac"] = OTHER
        m.handle(source_mod.EV_ADOPT, OTHER)
        assert pump.source == _dev(OTHER)
        m.handle(source_mod.EV_TRANSPORT_REMOVED, PAIRED)
        assert m.state == source_mod.SOURCE_LIVE and pump.source == _dev(OTHER)

    def test_re_attach_when_the_pump_lost_its_source(self):
        m, pump, _ = _live()
        pump.source = None                      # cleared behind the machine's back
        m.handle(source_mod.EV_TRANSPORT_ACTIVE, PAIRED)
        assert pump.source == _dev(PAIRED)
        assert len(pump.sets) == 2

    def test_no_re_arm_while_already_feeding_from_the_paired_device(self):
        m, pump, _ = _live()
        m.handle(source_mod.EV_TRANSPORT_ACTIVE, PAIRED)
        assert len(pump.sets) == 1

    def test_live_falls_back_to_held_when_another_transport_is_still_up(self):
        m, pump, _ = _live()
        m.handle(source_mod.EV_TRANSPORT_ACTIVE, OTHER)
        m.handle(source_mod.EV_TRANSPORT_IDLE, PAIRED)
        assert m.state == source_mod.SOURCE_HELD and m.held_mac == OTHER

    def test_another_transport_going_idle_leaves_live_alone(self):
        m, pump, _ = _live()
        m.handle(source_mod.EV_TRANSPORT_ACTIVE, OTHER)
        m.handle(source_mod.EV_TRANSPORT_IDLE, OTHER)
        assert m.state == source_mod.SOURCE_LIVE and pump.source == _dev(PAIRED)

    def test_forget_leaves_the_old_transport_held(self):
        m, pump, holder = _live()
        holder["mac"] = None
        m.handle(source_mod.EV_FORGET)
        assert m.state == source_mod.SOURCE_HELD and pump.source is None


class TestBlueAlsaCaptureDeviceName:
    def test_device_string_format(self):
        assert source_mod.bluealsa_capture_device("AA:BB:CC:DD:EE:01") == \
            "bluealsa:DEV=AA:BB:CC:DD:EE:01,PROFILE=a2dp"


def test_the_pump_file_holds_no_source_machine():
    text = (REPO_ROOT / "platform" / "bluetooth_pump.py").read_text(encoding="utf-8")
    for gone in ("AudioSourceMachine", "SOURCE_OFF", "bluealsa_capture_device"):
        assert gone not in text
