"""Tests for the audio source machine (platform/bluetooth_source.py).

The machine runs on the daemon's loop thread and its one effect is
set_active_source() on the pump, so a recording stand-in replaces the pump.
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform",):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

import bluetooth_bluez as bluez_mod  # noqa: E402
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


# ---------------------------------------------------------------------------
# The transport record and the forwarding rule.
# ---------------------------------------------------------------------------

ACTIVE = bluez_mod.TRANSPORT_ACTIVE
IDLE = bluez_mod.TRANSPORT_IDLE
REMOVED = bluez_mod.TRANSPORT_REMOVED
P_PAIRED = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01/sep1/fd0"
P_PAIRED_2 = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01/sep1/fd1"
P_OTHER = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02/sep1/fd0"
P_OTHER_2 = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02/sep1/fd1"


def _entry(mac, active):
    return {"mac": mac, "rate": 44100, "codec": "SBC", "active": active}


# (record before the signal, path, mac, state, forwarded)
FORWARD_ROWS = [
    ({}, P_PAIRED, PAIRED, ACTIVE, True),
    ({P_PAIRED_2: _entry(PAIRED, True)}, P_PAIRED, PAIRED, ACTIVE, True),
    ({}, P_PAIRED, PAIRED, IDLE, True),
    ({}, P_PAIRED, PAIRED, REMOVED, True),
    ({P_PAIRED_2: _entry(PAIRED, True)}, P_PAIRED, PAIRED, IDLE, False),
    ({P_PAIRED_2: _entry(PAIRED, True)}, P_PAIRED, PAIRED, REMOVED, False),
    ({P_PAIRED_2: _entry(PAIRED, False)}, P_PAIRED, PAIRED, IDLE, True),
    ({P_OTHER: _entry(OTHER, True)}, P_PAIRED, PAIRED, IDLE, True),
    # Its own entry is not looked at.
    ({P_PAIRED: _entry(PAIRED, True)}, P_PAIRED, PAIRED, IDLE, True),
    # With no MAC, any other active transport holds it back.
    ({P_OTHER: _entry(OTHER, True)}, P_PAIRED, None, IDLE, False),
    ({}, P_PAIRED, None, REMOVED, True),
    ({P_OTHER: _entry(OTHER, True)}, P_PAIRED, None, ACTIVE, True),
    ({P_OTHER: _entry(OTHER, False)}, P_PAIRED, None, IDLE, True),
    # Another object with no MAC does not hold back a device's signal.
    ({P_OTHER: _entry(None, True)}, P_PAIRED, PAIRED, IDLE, True),
]


@pytest.mark.parametrize("transports,path,mac,state,forwarded", FORWARD_ROWS,
                         ids=[f"{r[3]}-{i}" for i, r in enumerate(FORWARD_ROWS)])
def test_forward_row(transports, path, mac, state, forwarded):
    assert source_mod.forward_transport(transports, path, mac, state) is forwarded


class TestTransportRegistry:
    def test_a_later_signal_keeps_the_first_mac_and_the_known_rate_and_codec(self):
        r = source_mod.TransportRegistry()
        assert r.record(P_PAIRED, PAIRED, ACTIVE, 48000, "AAC") == (PAIRED, 48000, True)
        assert r.record(P_PAIRED, None, ACTIVE) == (PAIRED, 48000, True)
        assert r.active(PAIRED)["codec"] == "AAC"

    def test_idle_keeps_the_object_and_removed_drops_it(self):
        r = source_mod.TransportRegistry()
        r.record(P_PAIRED, PAIRED, ACTIVE, 44100, "SBC")
        r.record(P_PAIRED, PAIRED, IDLE)
        assert r.active() is None
        assert r.record(P_PAIRED, PAIRED, ACTIVE) == (PAIRED, 44100, True)
        r.record(P_PAIRED, PAIRED, REMOVED)
        assert r.record(P_PAIRED, PAIRED, ACTIVE) == (PAIRED, None, True)

    def test_active_without_a_mac_is_any_device(self):
        r = source_mod.TransportRegistry()
        r.record(P_OTHER, OTHER, ACTIVE, 44100, "SBC")
        assert r.active(PAIRED) is None
        assert r.active()["mac"] == OTHER

    def test_the_devices_follow_events_not_objects(self):
        # A link going down takes the device out before BlueZ reports its
        # transport; the object stays active until it does.
        r = source_mod.TransportRegistry()
        r.record(P_PAIRED, PAIRED, ACTIVE, 44100, "SBC")
        r.track(source_mod.EV_TRANSPORT_ACTIVE, PAIRED, 44100)
        r.track(source_mod.EV_TRANSPORT_IDLE, PAIRED, None)
        assert not r.has_devices()
        assert r.active(PAIRED) is not None

    def test_other_device_is_the_first_other_than_the_one_given(self):
        r = source_mod.TransportRegistry()
        r.track(source_mod.EV_TRANSPORT_ACTIVE, PAIRED, 44100)
        r.track(source_mod.EV_TRANSPORT_ACTIVE, OTHER, 48000)
        assert r.other_device(PAIRED) == OTHER
        assert r.device_rate(OTHER) == 48000
        r.clear_devices()
        assert r.other_device(None) is None


class TestTransportSignals:
    def test_a_second_object_keeps_the_device_live_until_both_go(self):
        m, pump, _ = _source()
        m.on_transport(P_PAIRED, PAIRED, ACTIVE, 44100, "SBC")
        m.on_transport(P_PAIRED_2, PAIRED, ACTIVE, 44100, "SBC")
        m.on_transport(P_PAIRED, PAIRED, REMOVED)
        assert m.state == source_mod.SOURCE_LIVE and pump.source == _dev(PAIRED)
        m.on_transport(P_PAIRED_2, PAIRED, REMOVED)
        assert m.state == source_mod.SOURCE_SILENT and pump.source is None

    def test_a_held_back_signal_is_logged_at_debug(self, caplog):
        m, _, _ = _source()
        m.on_transport(P_PAIRED, PAIRED, ACTIVE, 44100, "SBC")
        m.on_transport(P_PAIRED_2, PAIRED, ACTIVE, 44100, "SBC")
        with caplog.at_level(logging.DEBUG, logger="bluetooth_source"):
            m.on_transport(P_PAIRED, PAIRED, IDLE)
        assert any("has another active" in r.getMessage() for r in caplog.records)

    def test_a_signal_without_a_mac_is_recorded_but_not_handled(self):
        m, pump, _ = _source()
        m.on_transport("/org/bluez/hci0/sep1/fd9", None, ACTIVE, 44100, "SBC")
        assert m.state == source_mod.SOURCE_SILENT and pump.sets == []
        assert m.active_transport()["rate"] == 44100

    def test_the_status_transport_is_the_live_devices(self):
        m, _, _ = _source()
        m.on_transport(P_OTHER, OTHER, ACTIVE, 48000, "SBC")
        m.on_transport(P_PAIRED, PAIRED, ACTIVE, 44100, "SBC")
        assert m.active_transport()["mac"] == PAIRED
        m.on_transport(P_PAIRED, PAIRED, IDLE)
        assert m.active_transport()["mac"] == OTHER

    def test_the_rate_comes_from_the_object_when_the_signal_has_none(self):
        m, pump, _ = _source()
        m.on_transport(P_PAIRED, PAIRED, ACTIVE, 48000, "SBC")
        m.on_transport(P_PAIRED, PAIRED, IDLE)
        m.on_transport(P_PAIRED, PAIRED, ACTIVE)
        assert pump.sets[-1] == (_dev(PAIRED), 48000)

    def test_adopt_takes_the_rate_of_the_object_that_last_went_active(self):
        m, pump, holder = _source(paired=None)
        m.on_transport(P_OTHER, OTHER, ACTIVE, 44100, "SBC")
        m.on_transport(P_OTHER_2, OTHER, ACTIVE, 48000, "SBC")
        m.on_transport(P_OTHER_2, OTHER, IDLE)
        holder["mac"] = OTHER
        m.handle(source_mod.EV_ADOPT, OTHER)
        assert pump.sets[-1] == (_dev(OTHER), 48000)

    def test_adapter_loss_removes_every_recorded_transport(self):
        m, pump, _ = _source()
        m.on_transport(P_PAIRED, PAIRED, ACTIVE, 44100, "SBC")
        assert m.state == source_mod.SOURCE_LIVE
        m.on_adapter_lost()
        assert m.state == source_mod.SOURCE_SILENT
        assert m.active_transport() is None
        assert pump.source is None

    def test_after_adapter_loss_a_new_transport_going_idle_is_heard(self):
        m, pump, _ = _source()
        m.on_transport(P_PAIRED, PAIRED, ACTIVE, 44100, "SBC")
        m.on_adapter_lost()
        m.on_transport(P_PAIRED_2, PAIRED, ACTIVE, 44100, "SBC")
        assert m.state == source_mod.SOURCE_LIVE
        m.on_transport(P_PAIRED_2, PAIRED, IDLE)
        assert m.state == source_mod.SOURCE_SILENT
        assert pump.source is None
