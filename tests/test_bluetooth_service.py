"""Tests for the autostream_bluetooth daemon's composition
(platform/bluetooth_service.py).

Exercises BluetoothStateMachine against a fake BluetoothOps (no dbus/gi
required) with an injectable fake clock (window limits / reconnect backoff
tested without any real sleeping): D-Bus signals become the right machine
events, the window's actions reach the adapter and the ops, the heartbeat is
recorded by the poll, and the pairing record is persisted on adoption. The
machines' own rows are covered in test_bluetooth_window.py,
test_bluetooth_devices.py and test_bluetooth_source.py. FakeOps resolves ops
synchronously by default, so outcomes here are straight-line calls.
"""
from __future__ import annotations

import json
import logging
import queue
import re
import sys
import threading
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform",):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

import bluetooth_bluez as bluez_mod  # noqa: E402
import bluetooth_attach as attach_mod  # noqa: E402
import bluetooth_loop as loop_mod  # noqa: E402
import bluetooth_devices as dev_mod  # noqa: E402
import bluetooth_pump as pump_mod  # noqa: E402
import bluetooth_protocol as proto_mod  # noqa: E402
import bluetooth_service as svc  # noqa: E402
import bluetooth_socket  # noqa: E402
import bluetooth_source as source_mod  # noqa: E402
import bluetooth_window as win  # noqa: E402

MAC_A = "AA:BB:CC:DD:EE:01"
MAC_B = "AA:BB:CC:DD:EE:02"
MAC_C = "AA:BB:CC:DD:EE:03"


class FakeClock:
    """Mutable monotonic-clock stand-in; advance() moves it forward."""

    def __init__(self, start: float = 1000.0) -> None:
        self._t = start

    def __call__(self) -> float:
        return self._t

    def advance(self, seconds: float) -> None:
        self._t += seconds


class FakeOps:
    """Records every call the state machine issues. The op launchers
    resolve synchronously by default, standing in for an op whose async
    D-Bus calls all landed straight away; ``resolve_adopt``/
    ``resolve_remove`` set to False leave the op in
    flight (the callback is kept in ``pending_*`` for the test to fire)."""

    def __init__(self) -> None:
        self.adapter_present = True
        self.adapter_kind: str | None = "usb"
        self.calls: list[tuple] = []
        self.adapter_writes: list[tuple] = []
        self.fail_adopt: str | None = None
        self.resolve_adopt = True
        self.resolve_remove = True
        self.pending_adopt = None
        self.pending_remove = None
        self.connected_macs: set[str] = set()
        self.aliases: dict[str, str] = {}
        self.purge_error: Exception | None = None
        self.sweep_result = 0
        self.work_stopped = False
        self.remove_error: Exception | None = None
        self.existing_state: dict = {"devices": {}, "transports": []}
        self.existing_state_error: Exception | None = None

    def apply_adapter_writes(self, label, writes) -> None:
        if self.work_stopped or not self.adapter_present:
            return
        self.adapter_writes.extend(writes)

    def apply_adapter_writes_now(self, label, writes) -> None:
        self.calls.append(("apply_adapter_writes_now", label))
        if self.adapter_present:
            self.adapter_writes.extend(writes)

    def purge_cached_devices(self, keep_macs, on_done, on_error) -> None:
        if self.work_stopped:
            return
        self.calls.append(("purge_cached_devices", frozenset(keep_macs())))
        if self.purge_error is not None:
            on_error(self.purge_error)
            return
        on_done(0)

    def sweep_bonds(self, keep_macs, on_done, on_error) -> None:
        if self.work_stopped:
            return
        self.calls.append(("sweep_bonds", frozenset(keep_macs())))
        on_done(self.sweep_result)

    def start_discovery(self, on_error) -> None:
        if self.work_stopped:
            return
        self.calls.append(("start_discovery",))

    def stop_discovery(self, on_error) -> None:
        if self.work_stopped:
            return
        self.calls.append(("stop_discovery",))

    def stop_discovery_now(self) -> None:
        self.calls.append(("stop_discovery_now",))

    def find_existing_state(self, on_result, on_error) -> None:
        if self.work_stopped:
            return
        self.calls.append(("find_existing_state",))
        if self.existing_state_error is not None:
            on_error(self.existing_state_error)
            return
        on_result(dict(self.existing_state))

    def bluez_work_pending(self) -> bool:
        return self.pending_remove is not None

    def stop_bluez_work(self) -> None:
        self.work_stopped = True

    def start_adopt(self, mac, entry, old_mac, on_result, is_stale) -> None:
        self.calls.append(("start_adopt", mac, entry, old_mac))
        if not self.resolve_adopt:
            self.pending_adopt = (mac, on_result, is_stale)
            return
        if is_stale():
            return
        on_result(mac, self.fail_adopt is None, self.fail_adopt)

    def start_remove_devices(self, macs, on_done) -> None:
        if self.work_stopped:
            return
        self.calls.append(("start_remove_devices", tuple(macs)))
        if not self.resolve_remove:
            self.pending_remove = on_done
            return
        on_done()

    def device_alias_async(self, mac, on_result, on_error) -> None:
        self.calls.append(("device_alias_async", mac))
        if mac in self.aliases:
            on_result(self.aliases[mac])
        else:
            on_error(RuntimeError("org.bluez.Error.DoesNotExist"))

    def disconnect(self, mac: str) -> None:
        self.calls.append(("disconnect", mac))

    def remove_device(self, mac: str, on_error) -> None:
        if self.work_stopped:
            return
        self.calls.append(("remove_device", mac))
        if self.remove_error is not None:
            on_error(self.remove_error)

    def is_connected_async(self, mac, on_result, on_error) -> None:
        self.calls.append(("is_connected_async", mac))
        on_result(mac in self.connected_macs)


class FakePump:
    """Records what the audio source machine did to the pump, without any
    real ALSA device."""

    def __init__(self) -> None:
        self.active_source: str | None = None
        self.active_rate: int | None = None
        self.sets: list = []
        self.buffer_ms_set: list[int] = []
        self.stopped = False
        self.negotiated_rate: int | None = None
        self.locked_out = False
        self.pump_status = {"feed": "idle", "stalls": 0, "servo": "off", "pump_error": None}

    def set_active_source(self, capture_device, rate=None) -> None:
        self.sets.append(capture_device)
        self.active_source = capture_device
        if rate:
            self.active_rate = rate
            self.negotiated_rate = rate

    def current_source(self):
        return self.active_source

    def holds_loopback(self) -> bool:
        return True

    def playback_locked_out(self) -> bool:
        return self.locked_out

    def is_streaming(self) -> bool:
        return self.active_source is not None

    def get_negotiated_rate(self):
        return self.negotiated_rate

    def set_buffer_ms(self, buffer_ms: int) -> None:
        self.buffer_ms_set.append(buffer_ms)

    def status(self) -> dict:
        return dict(self.pump_status)

    def stop(self) -> None:
        self.stopped = True


def _write_paired(tmp_path, mac, name="Paired One"):
    (tmp_path / "bluetooth.json").write_text(
        json.dumps({"paired_mac": mac, "name": name, "paired_at": 1.0}), encoding="utf-8")


def _make_machine(tmp_path, ops=None, clock=None, paired=None, pump=None):
    ops = ops or FakeOps()
    clock = clock or FakeClock()
    if paired:
        _write_paired(tmp_path, paired)
    machine = svc.BluetoothStateMachine(
        ops=ops, state_path=str(tmp_path / "bluetooth.json"), clock=clock,
        hostname=lambda: "test-appliance",
    )
    machine.attach_pump(pump or FakePump())
    return machine, ops, clock


def _open(machine, ops):
    assert machine.window_start() is None
    ops.calls.clear()
    ops.adapter_writes.clear()


AUDIO_DEVICE_B = {"mac": MAC_B, "name": "Speaker Finder", "rssi": -60,
                  "paired": False, "audio_capable": True}
CLOSED_WRITES = [("Discoverable", False), ("Pairable", False), ("Connectable", True)]


# ---------------------------------------------------------------------------
# The window, composed
# ---------------------------------------------------------------------------

class TestWindowStartAndClose:
    def test_start_opens_the_adapter_then_purges_and_discovers(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path, paired=MAC_A)
        assert machine.window_start() is None
        assert ops.adapter_writes == [
            ("PairableTimeout", win.WINDOW_LIMIT_S + 10), ("Pairable", True),
            ("DiscoverableTimeout", win.WINDOW_LIMIT_S + 10), ("Discoverable", True),
            ("Connectable", True),
        ]
        assert ops.calls == [("purge_cached_devices", frozenset({MAC_A})), ("start_discovery",)]
        assert machine.get_status()["window_state"] == win.OPEN

    def test_start_without_an_adapter_is_refused(self, tmp_path):
        ops = FakeOps()
        ops.adapter_present = False
        machine, ops, _ = _make_machine(tmp_path, ops=ops)
        assert machine.window_start() == "no_adapter"
        assert machine.window.state == win.IDLE

    def test_start_while_closing_replies_closing(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        ops.resolve_remove = False
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        machine.window_stop()
        assert machine.window.state == win.CLOSING
        assert machine.window_start() == win.REPLY_CLOSING
        ops.pending_remove()
        assert machine.window.state == win.IDLE
        assert machine.window_start() is None

    def test_stop_closes_and_returns_the_adapter_to_rest(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        assert machine.window_stop() is None
        assert ops.adapter_writes == CLOSED_WRITES
        assert ("stop_discovery",) in ops.calls
        assert machine.window.state == win.IDLE
        assert machine.window_poll()["last_close"]["reason"] == win.REASON_CANCEL

    def test_stop_with_no_window_replies_no_window(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path)
        assert machine.window_stop() == win.REPLY_NO_WINDOW

    def test_discovery_purge_failure_does_not_block_discovery(self, tmp_path, caplog):
        ops = FakeOps()
        ops.purge_error = RuntimeError("dbus timeout")
        machine, ops, _ = _make_machine(tmp_path, ops=ops)
        with caplog.at_level("WARNING"):
            assert machine.window_start() is None
        assert ("start_discovery",) in ops.calls
        assert len([r for r in caplog.records
                    if "failed to purge cached device entries" in r.getMessage()]) == 1


class TestHeartbeat:
    def test_the_poll_is_the_heartbeat(self, tmp_path):
        machine, ops, clock = _make_machine(tmp_path)
        _open(machine, ops)
        for _ in range(10):
            clock.advance(win.HEARTBEAT_TIMEOUT_S - 5)
            machine.window_poll()
            machine.tick()
        assert machine.window.state == win.OPEN

    def test_no_poll_for_the_timeout_closes_the_window(self, tmp_path):
        machine, ops, clock = _make_machine(tmp_path)
        _open(machine, ops)
        clock.advance(win.HEARTBEAT_TIMEOUT_S)
        machine.tick()
        assert ops.adapter_writes == CLOSED_WRITES
        assert machine.window_poll()["last_close"]["reason"] == win.REASON_NO_HEARTBEAT

    def test_the_overall_limit_closes_despite_polls(self, tmp_path):
        machine, ops, clock = _make_machine(tmp_path)
        _open(machine, ops)
        for _ in range(win.WINDOW_LIMIT_S // 2):
            clock.advance(2)
            machine.window_poll()
            machine.tick()
        assert machine.window_poll()["last_close"]["reason"] == win.REASON_LIMIT

    def test_poll_reply_shape(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        snap = machine.window_poll()
        assert set(snap) == {"state", "remaining_s", "devices", "adopting", "last_close",
                             "last_error"}
        assert snap["remaining_s"] == win.WINDOW_LIMIT_S

    def test_heartbeat_writes_nothing_to_disk(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        machine.window_poll()
        assert not (tmp_path / "bluetooth.json").exists()


class TestIncomingAndScanned:
    def test_agent_accept_lists_the_device_and_asks_its_name(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        ops.aliases[MAC_B] = "Portable CD"
        _open(machine, ops)
        machine.mark_provisional(MAC_B, 123456)
        assert machine.window_poll()["devices"] == [{
            "mac": MAC_B, "name": "Portable CD", "source": dev_mod.SOURCE_INCOMING,
            "state": dev_mod.PROVISIONAL, "passkey": 123456,
        }]
        assert machine.provisional_macs() == frozenset({MAC_B})

    def test_a_name_lookup_failure_leaves_the_mac_as_the_name(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        assert machine.window_poll()["devices"][0]["name"] == MAC_B

    def test_a_discovered_device_is_listed_only_while_open(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        machine.on_device_found(AUDIO_DEVICE_B)
        assert machine.window_poll()["devices"] == []
        _open(machine, ops)
        machine.on_device_found(AUDIO_DEVICE_B)
        assert machine.window_poll()["devices"][0]["state"] == dev_mod.FOUND

    def test_a_bond_without_the_agent_becomes_provisional(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        machine.on_device_paired(MAC_B)
        assert machine.devices.state(MAC_B) == dev_mod.PROVISIONAL

    def test_a_removed_device_leaves_the_list(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        machine.on_device_removed(MAC_B)
        assert machine.window_poll()["devices"] == []


class TestTapAndAdopt:
    def test_tapping_a_provisional_device_trusts_it_and_replaces_the_old(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path, paired=MAC_A)
        ops.aliases[MAC_B] = "Portable CD"
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        machine.mark_provisional(MAC_C, None)
        assert machine.tap(MAC_B) is None
        assert ("start_adopt", MAC_B, win.ENTRY_TRUST, MAC_A) in ops.calls
        assert machine.trusted_mac() == MAC_B
        persisted = svc.load_persisted_state(str(tmp_path / "bluetooth.json"))
        assert persisted["paired_mac"] == MAC_B
        assert persisted["name"] == "Portable CD"
        assert ("start_remove_devices", (MAC_C,)) in ops.calls
        assert machine.window.state == win.IDLE
        assert machine.window_poll()["last_close"]["reason"] == win.REASON_PAIRED

    def test_tapping_a_found_device_pairs_it_from_here(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        machine.on_device_found(AUDIO_DEVICE_B)
        machine.tap(MAC_B)
        assert ("start_adopt", MAC_B, win.ENTRY_PAIR, None) in ops.calls
        persisted = svc.load_persisted_state(str(tmp_path / "bluetooth.json"))
        assert persisted["name"] == "Speaker Finder"

    def test_an_unknown_device_cannot_be_tapped(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        assert machine.tap(MAC_B) == win.REPLY_UNKNOWN_DEVICE
        assert machine.tap("not-a-mac") == win.REPLY_UNKNOWN_DEVICE

    def test_a_second_tap_during_an_adoption_is_refused(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        ops.resolve_adopt = False
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        machine.mark_provisional(MAC_C, None)
        machine.tap(MAC_B)
        assert machine.tap(MAC_C) == win.REPLY_ADOPTING
        assert machine.adopting() == MAC_B
        assert machine.window_open() is False

    def test_a_failed_adoption_keeps_the_window_and_reports_the_error(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path, paired=MAC_A)
        ops.fail_adopt = "org.bluez.Error.AuthenticationFailed"
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        machine.tap(MAC_B)
        snap = machine.window_poll()
        assert snap["state"] == win.OPEN
        assert snap["last_error"] == "org.bluez.Error.AuthenticationFailed"
        assert machine.trusted_mac() == MAC_A

    def test_a_late_result_after_forget_is_ignored(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path, paired=MAC_A)
        ops.resolve_adopt = False
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        machine.tap(MAC_B)
        mac, on_result, is_stale = ops.pending_adopt
        machine.forget()
        assert is_stale() is True
        on_result(mac, True, None)
        assert machine.trusted_mac() is None
        assert not (tmp_path / "bluetooth.json").exists()

    def test_adoption_fires_the_pair_success_hook(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        seen = []
        machine.set_pair_success_callback(seen.append)
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        machine.tap(MAC_B)
        assert seen == [MAC_B]

    def test_an_adopt_op_that_cannot_start_fails_the_tap(self, tmp_path):
        class NoAdapterOps(FakeOps):
            def start_adopt(self, *args):
                raise RuntimeError("bluetooth adapter not available")

        machine, ops, _ = _make_machine(tmp_path, ops=NoAdapterOps())
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        machine.tap(MAC_B)
        assert machine.window_poll()["last_error"] == "bluetooth adapter not available"


class TestAttachAndAdapterLoss:
    def test_attach_rests_the_adapter_and_sweeps_all_but_the_paired_bond(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.on_attach()
        assert ops.adapter_writes == [
            ("Alias", "test-appliance"), ("Discoverable", False),
            ("Pairable", False), ("Connectable", True),
        ]
        assert ("sweep_bonds", frozenset({MAC_A})) in ops.calls

    def test_attach_with_nothing_paired_sweeps_every_bond(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        machine.on_attach()
        assert ("sweep_bonds", frozenset()) in ops.calls

    def test_adapter_loss_closes_the_window_without_raising(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        ops.adapter_present = False
        machine.on_adapter_lost()
        assert machine.window.state == win.IDLE
        assert machine.window_poll()["last_close"]["reason"] == win.REASON_ADAPTER_LOST
        assert not any(c[0] == "start_remove_devices" for c in ops.calls)
        assert machine.get_status()["adapter_present"] is False

    def test_adapter_loss_empties_the_transport_record(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.on_link_state_changed(MAC_A, True)
        path = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01/sep1/fd0"
        machine.on_transport(path, MAC_A, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        machine.on_adapter_lost()
        assert machine.active_transport() is None


class TestForget:
    def test_forget_clears_state_and_removes_device(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.forget()
        assert machine.trusted_mac() is None
        assert ("remove_device", MAC_A) in ops.calls
        assert not (tmp_path / "bluetooth.json").exists()

    def test_forget_noop_when_nothing_paired(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        machine.forget()
        assert ops.calls == []

    def test_forget_closes_an_open_window_first(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path, paired=MAC_A)
        _open(machine, ops)
        machine.forget()
        assert ops.adapter_writes == CLOSED_WRITES
        assert machine.window_poll()["last_close"]["reason"] == win.REASON_FORGET

    def test_forget_drops_the_link(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.on_link_state_changed(MAC_A, True)
        machine.forget()
        assert machine.get_status()["link"] == svc.LINK_DISCONNECTED

    def test_forget_logs_and_does_not_raise_when_remove_device_fails(self, tmp_path, caplog):
        ops = FakeOps()
        ops.remove_error = RuntimeError("dbus timeout")
        machine, ops, _ = _make_machine(tmp_path, ops=ops, paired=MAC_A)
        with caplog.at_level("WARNING"):
            machine.forget()
        assert machine.trusted_mac() is None
        assert any("forget" in r.message and MAC_A in r.message for r in caplog.records)


class TestLinkStateAndStatus:
    def test_link_state_updates_for_paired_device(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.on_link_state_changed(MAC_A, True)
        assert machine.get_status()["link"] == svc.LINK_CONNECTED

    def test_link_state_ignores_other_devices(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.on_link_state_changed(MAC_B, True)
        assert machine.get_status()["link"] == svc.LINK_DISCONNECTED

    def test_adopting_another_device_drops_the_link(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.on_link_state_changed(MAC_A, True)
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        machine.tap(MAC_B)
        assert machine.trusted_mac() == MAC_B
        assert machine.get_status()["link"] == svc.LINK_DISCONNECTED

    def test_status_contract_shape(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path)
        status = machine.get_status()
        assert set(status) == {
            "adapter_present", "paired", "link", "streaming", "scanning",
            "buffer_ms", "adapter_kind", "window_state", "held", "always_discoverable",
            "log_level",
        }
        assert status["paired"] is None
        assert status["scanning"] is False
        assert status["window_state"] == win.IDLE
        assert status["held"] is None
        assert status["buffer_ms"] == proto_mod.DEFAULT_BUFFER_MS
        assert status["adapter_kind"] == "usb"

    def test_status_scanning_while_a_window_is_open(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        assert machine.get_status()["scanning"] is True

    def test_status_adapter_kind_null_when_no_adapter(self, tmp_path):
        ops = FakeOps()
        ops.adapter_present = False
        machine, _, _ = _make_machine(tmp_path, ops=ops)
        assert machine.get_status()["adapter_kind"] is None


class TestNoOutgoingReconnect:
    """The paired source connects to the appliance; the appliance never
    pages it, since paging an absent source stalls a shared radio's Wi-Fi."""

    def test_a_disconnected_paired_source_is_never_paged(self, tmp_path):
        machine, ops, clock = _make_machine(tmp_path, paired=MAC_A)
        machine.on_link_state_changed(MAC_A, True)
        machine.on_link_state_changed(MAC_A, False)
        ops.calls.clear()
        for _ in range(600):
            clock.advance(1)
            machine.tick()
        assert ops.calls == []

    def test_the_source_connecting_itself_brings_the_link_up(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.on_link_state_changed(MAC_A, True)
        assert machine.get_status()["link"] == svc.LINK_CONNECTED

    def test_the_service_has_no_reconnect_op(self):
        assert not hasattr(svc.BluetoothOps, "start_reconnect_probe")
        assert not hasattr(svc, "RECONNECT_INTERVAL_SECONDS")


class TestBufferConfiguration:
    def test_default_buffer_ms_when_nothing_persisted(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path)
        assert machine.get_buffer_ms() == proto_mod.DEFAULT_BUFFER_MS

    @pytest.mark.parametrize("value,error", [
        (proto_mod.MIN_BUFFER_MS, None), (proto_mod.MAX_BUFFER_MS, None),
        (proto_mod.MIN_BUFFER_MS - 1, "invalid_buffer_ms"), (proto_mod.MAX_BUFFER_MS + 1, "invalid_buffer_ms"),
        (200.0, "invalid_buffer_ms"), ("200", "invalid_buffer_ms"), (True, "invalid_buffer_ms"),
    ])
    def test_buffer_ms_validation(self, tmp_path, value, error):
        machine, _, _ = _make_machine(tmp_path)
        assert machine.configure({"buffer_ms": value}) == error

    def test_buffer_ms_persists_and_fires_callback(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path)
        seen = []
        machine.set_buffer_change_callback(seen.append)
        assert machine.configure({"buffer_ms": 9999}) == "invalid_buffer_ms"
        assert machine.configure({"buffer_ms": 350}) is None
        assert seen == [350]
        machine2, _, _ = _make_machine(tmp_path)
        assert machine2.get_buffer_ms() == 350

    def test_old_and_corrupt_state_files_default(self, tmp_path):
        _write_paired(tmp_path, MAC_A)
        machine, _, _ = _make_machine(tmp_path)
        assert machine.get_buffer_ms() == proto_mod.DEFAULT_BUFFER_MS
        assert machine.trusted_mac() == MAC_A
        (tmp_path / "bluetooth.json").write_text(
            '{"buffer_ms": 99999, "always_discoverable": "yes"}', encoding="utf-8")
        machine, _, _ = _make_machine(tmp_path)
        assert machine.get_buffer_ms() == proto_mod.DEFAULT_BUFFER_MS
        assert machine.get_status()["always_discoverable"] is False

    def test_buffer_ms_survives_forget(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.configure({"buffer_ms": 300})
        machine.forget()
        persisted = svc.load_persisted_state(str(tmp_path / "bluetooth.json"))
        assert persisted == {"buffer_ms": 300, "buffer_ms_chosen": True}

    def test_an_unflagged_legacy_default_moves_to_the_new_default(self, tmp_path):
        # Files written before the flag carry buffer_ms whenever a device was
        # paired; the old default there was never a choice.
        (tmp_path / "bluetooth.json").write_text(json.dumps(
            {"buffer_ms": svc.LEGACY_DEFAULT_BUFFER_MS, "paired_mac": MAC_A, "name": "x",
             "paired_at": 1.0}), encoding="utf-8")
        machine, _, _ = _make_machine(tmp_path)
        assert machine.get_buffer_ms() == proto_mod.DEFAULT_BUFFER_MS
        machine.forget()
        assert not (tmp_path / "bluetooth.json").exists()

    def test_any_other_unflagged_value_was_a_choice_and_is_kept(self, tmp_path):
        (tmp_path / "bluetooth.json").write_text(json.dumps({"buffer_ms": 400}),
                                                 encoding="utf-8")
        machine, _, _ = _make_machine(tmp_path)
        assert machine.get_buffer_ms() == 400
        machine.configure({"always_discoverable": True})
        assert svc.load_persisted_state(str(tmp_path / "bluetooth.json"))["buffer_ms_chosen"] is True

    def test_a_chosen_legacy_value_is_kept(self, tmp_path):
        (tmp_path / "bluetooth.json").write_text(json.dumps(
            {"buffer_ms": svc.LEGACY_DEFAULT_BUFFER_MS, "buffer_ms_chosen": True}), encoding="utf-8")
        machine, _, _ = _make_machine(tmp_path)
        assert machine.get_buffer_ms() == svc.LEGACY_DEFAULT_BUFFER_MS

    def test_a_pairing_after_a_choice_keeps_it(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path)
        machine.configure({"buffer_ms": 250})
        machine.forget()
        machine2, _, _ = _make_machine(tmp_path)
        assert machine2.get_buffer_ms() == 250

    def test_an_unchosen_default_is_not_persisted(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path)
        machine.configure({"always_discoverable": True})
        assert "buffer_ms" not in svc.load_persisted_state(str(tmp_path / "bluetooth.json"))


DISCOVERABLE_REST = [
    ("Pairable", False), ("DiscoverableTimeout", 0),
    ("Discoverable", True), ("Connectable", True),
]


class TestConfigure:
    def test_always_discoverable_alone(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        assert machine.configure({"always_discoverable": True}) is None
        assert machine.get_status()["always_discoverable"] is True
        assert svc.load_persisted_state(str(tmp_path / "bluetooth.json")) == {
            "always_discoverable": True}

    def test_both_keys_together_persist_once(self, tmp_path, monkeypatch):
        machine, _, _ = _make_machine(tmp_path)
        saves = []
        real = svc.save_persisted_state_atomic
        monkeypatch.setattr(svc, "save_persisted_state_atomic",
                            lambda path, data: (saves.append(dict(data)), real(path, data)))
        assert machine.configure({"buffer_ms": 250, "always_discoverable": True}) is None
        assert saves == [{"buffer_ms": 250, "buffer_ms_chosen": True, "always_discoverable": True}]

    @pytest.mark.parametrize("changes,error", [
        ({}, "invalid_request"),
        ({"other": 1}, "invalid_request"),
        ({"always_discoverable": 1}, "invalid_always_discoverable"),
        ({"always_discoverable": "true"}, "invalid_always_discoverable"),
        ({"buffer_ms": 300, "always_discoverable": None}, "invalid_always_discoverable"),
        ({"buffer_ms": 50, "always_discoverable": True}, "invalid_buffer_ms"),
        ({"buffer_ms": "x", "always_discoverable": 1}, "invalid_buffer_ms"),
        ({"buffer_ms": 99, "always_discoverable": 1}, "invalid_always_discoverable"),
        ({"buffer_ms": 501, "always_discoverable": "x"}, "invalid_always_discoverable"),
    ])
    def test_invalid_requests_change_nothing(self, tmp_path, changes, error):
        machine, ops, _ = _make_machine(tmp_path)
        seen = []
        machine.set_buffer_change_callback(seen.append)
        assert machine.configure(changes) == error
        assert machine.get_buffer_ms() == proto_mod.DEFAULT_BUFFER_MS
        assert machine.get_status()["always_discoverable"] is False
        assert seen == [] and ops.adapter_writes == []
        assert not (tmp_path / "bluetooth.json").exists()

    def test_the_file_goes_when_everything_is_back_to_default(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path)
        machine.configure({"always_discoverable": True})
        assert (tmp_path / "bluetooth.json").exists()
        machine.configure({"always_discoverable": False})
        assert not (tmp_path / "bluetooth.json").exists()

    def test_the_flag_survives_a_restart_and_a_forget(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.configure({"always_discoverable": True})
        machine.forget()
        machine2, _, _ = _make_machine(tmp_path)
        assert machine2.get_status()["always_discoverable"] is True

    def test_the_rest_mode_is_written_at_once_when_the_window_is_idle(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        machine.configure({"always_discoverable": True})
        assert ops.adapter_writes == DISCOVERABLE_REST
        ops.adapter_writes.clear()
        machine.configure({"always_discoverable": False})
        assert ops.adapter_writes == CLOSED_WRITES

    def test_the_rest_mode_waits_for_an_open_window_to_close(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        machine.configure({"always_discoverable": True})
        assert ops.adapter_writes == []
        machine.window_stop()
        assert ops.adapter_writes[:4] == DISCOVERABLE_REST

    def test_a_buffer_change_alone_leaves_the_adapter_alone(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        machine.configure({"buffer_ms": 300})
        assert ops.adapter_writes == []

    def test_attach_applies_the_persisted_rest_mode(self, tmp_path):
        (tmp_path / "bluetooth.json").write_text(
            json.dumps({"buffer_ms": 300, "buffer_ms_chosen": True, "always_discoverable": True}), encoding="utf-8")
        machine, ops, _ = _make_machine(tmp_path)
        machine.on_attach()
        assert ops.adapter_writes[:5] == [("Alias", "test-appliance")] + DISCOVERABLE_REST


class TestLogLevel:
    @pytest.fixture(autouse=True)
    def _restore_root_level(self):
        root = logging.getLogger()
        level = root.level
        yield
        root.setLevel(level)

    @pytest.mark.parametrize("level", ["debug", "info", "warning", "error"])
    def test_set_and_report(self, tmp_path, level):
        machine, _, _ = _make_machine(tmp_path)
        assert machine.set_log_level(level) is True
        assert logging.getLogger().level == svc.LOG_LEVELS[level]
        assert machine.get_status()["log_level"] == level

    @pytest.mark.parametrize("level", ["spam", "INFO", "", None, 10, []])
    def test_unknown_levels_change_nothing(self, tmp_path, level):
        machine, _, _ = _make_machine(tmp_path)
        logging.getLogger().setLevel(logging.WARNING)
        assert machine.set_log_level(level) is False
        assert machine.get_status()["log_level"] == "warning"

    def test_critical_reports_as_error(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path)
        logging.getLogger().setLevel(logging.CRITICAL)
        assert machine.get_status()["log_level"] == "error"


class TestPersistence:
    def test_corrupt_and_missing_state_files_tolerated(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path)
        assert machine.trusted_mac() is None
        (tmp_path / "bluetooth.json").write_text("not json", encoding="utf-8")
        machine, _, _ = _make_machine(tmp_path)
        assert machine.trusted_mac() is None

    def test_a_new_instance_loads_the_adopted_device(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        machine.tap(MAC_B)
        machine2, _, _ = _make_machine(tmp_path)
        assert machine2.get_status()["paired"] == {"mac": MAC_B, "name": ""}


# ---------------------------------------------------------------------------
# BluetoothOps dispatch shape (no real dbus)
# ---------------------------------------------------------------------------

class FakeBluezClient:
    def __init__(self) -> None:
        self.adapter_present = True
        self.adapter_kind: str | None = "usb"
        self.calls: list[tuple] = []
        self.is_connected_result = False

    def stop_discovery(self):
        self.calls.append(("stop_discovery",))

    def set_adapter_property(self, name, value):
        self.calls.append(("set_adapter_property", name, value))

    def disconnect_device(self, mac):
        self.calls.append(("disconnect_device", mac))

    def set_adapter_property_async(self, name, value, on_success, on_error):
        self.calls.append(("set_adapter_property_async", name, value))
        on_success()

    def start_discovery_async(self, on_success, on_error):
        self.calls.append(("start_discovery_async",))
        on_success()

    def stop_discovery_async(self, on_success, on_error):
        self.calls.append(("stop_discovery_async",))
        on_success()

    def stale_device_paths_async(self, keep_macs, bonded, on_result, on_error):
        self.calls.append(("stale_device_paths_async", frozenset(keep_macs()), bonded))
        on_result(["/org/bluez/hci0/dev_AA_BB_CC_DD_EE_09"])

    def remove_object_async(self, path, on_success, on_error):
        self.calls.append(("remove_object_async", path))
        on_success()

    def find_existing_state_async(self, on_result, on_error):
        self.calls.append(("find_existing_state_async",))
        on_result({"devices": {}, "transports": []})

    def pair_async(self, mac, on_success, on_error, timeout=None):
        self.calls.append(("pair_async", mac))
        on_success()

    def set_trusted_async(self, mac, trusted, on_success, on_error, timeout=None):
        self.calls.append(("set_trusted_async", mac, trusted))
        on_success()

    def connect_async(self, mac, on_success, on_error, timeout=None):
        self.calls.append(("connect_async", mac))
        on_success()

    def disconnect_async(self, mac, on_success, on_error, timeout=None):
        self.calls.append(("disconnect_async", mac))
        on_success()

    def remove_device_async(self, mac, on_success, on_error, timeout=None):
        self.calls.append(("remove_device_async", mac))
        on_success()

    def is_connected_async(self, mac, on_result, on_error, timeout=None):
        on_result(self.is_connected_result)

    def device_alias_async(self, mac, on_result, on_error, timeout=None):
        on_result("Alias")


class HeldBluezClient:
    """A BlueZ client whose asynchronous calls wait for the test: each call
    is recorded as (name, args, on_success, on_error) in ``calls`` and
    answered by ``reply`` or ``fail``, as a slow bluetoothd would."""

    def __init__(self) -> None:
        self.adapter_present = True
        self.adapter_kind: str | None = "usb"
        self.calls: list[tuple] = []
        self.kept: list[frozenset] = []

    def _hold(self, name, args, on_success, on_error):
        self.calls.append((name, args, on_success, on_error))

    def set_adapter_property_async(self, name, value, on_success, on_error):
        self._hold("set_adapter_property_async", (name, value), on_success, on_error)

    def start_discovery_async(self, on_success, on_error):
        self._hold("start_discovery_async", (), on_success, on_error)

    def stop_discovery_async(self, on_success, on_error):
        self._hold("stop_discovery_async", (), on_success, on_error)

    def stale_device_paths_async(self, keep_macs, bonded, on_result, on_error):
        self._hold("stale_device_paths_async", (keep_macs, bonded), on_result, on_error)

    def remove_object_async(self, path, on_success, on_error):
        self._hold("remove_object_async", (path,), on_success, on_error)

    def remove_device_async(self, mac, on_success, on_error, timeout=None):
        self._hold("remove_device_async", (mac,), on_success, on_error)

    def disconnect_async(self, mac, on_success, on_error, timeout=None):
        self._hold("disconnect_async", (mac,), on_success, on_error)

    def find_existing_state_async(self, on_result, on_error):
        self._hold("find_existing_state_async", (), on_result, on_error)

    def device_alias_async(self, mac, on_result, on_error, timeout=None):
        self._hold("device_alias_async", (mac,), on_result, on_error)

    def names(self) -> list:
        return [call[0] for call in self.calls]

    def reply(self, index, *result):
        name, args, on_success, _on_error = self.calls[index]
        if name == "stale_device_paths_async":
            self.kept.append(frozenset(args[0]()))
        on_success(*result)

    def fail(self, index, error):
        self.calls[index][3](error)

    def answer_all(self):
        """Answer every call in turn, including the calls the answers start."""
        index = 0
        while index < len(self.calls):
            name = self.calls[index][0]
            if name == "stale_device_paths_async":
                self.reply(index, [])
            elif name == "find_existing_state_async":
                self.reply(index, {"devices": {}, "transports": []})
            elif name == "device_alias_async":
                self.reply(index, "Alias")
            else:
                self.reply(index)
            index += 1


class TestBluetoothOps:
    def test_start_adopt_pair_entry_runs_the_whole_chain(self):
        client = FakeBluezClient()
        results = []
        svc.BluetoothOps(client).start_adopt(
            MAC_B, win.ENTRY_PAIR, MAC_A, lambda *r: results.append(r), lambda: False)
        assert results == [(MAC_B, True, None)]
        assert [c[0] for c in client.calls] == [
            "pair_async", "set_trusted_async", "connect_async", "remove_device_async"]

    def test_start_adopt_trust_entry_only_trusts_and_replaces(self):
        client = FakeBluezClient()
        results = []
        svc.BluetoothOps(client).start_adopt(
            MAC_B, win.ENTRY_TRUST, MAC_A, lambda *r: results.append(r), lambda: False)
        assert results == [(MAC_B, True, None)]
        assert [c[0] for c in client.calls] == ["set_trusted_async", "remove_device_async"]

    def test_start_remove_devices_disconnects_then_removes(self):
        client = FakeBluezClient()
        done = []
        svc.BluetoothOps(client).start_remove_devices((MAC_B,), lambda: done.append(True))
        assert client.calls == [("disconnect_async", MAC_B), ("remove_device_async", MAC_B)]
        assert done == [True]

    def test_queued_calls_go_out_one_at_a_time_in_order(self):
        client = HeldBluezClient()
        ops = svc.BluetoothOps(client)
        ops.apply_adapter_writes("close", tuple(CLOSED_WRITES))
        ops.stop_discovery(lambda e: None)
        assert client.names() == ["set_adapter_property_async"]
        client.answer_all()
        assert client.names() == ["set_adapter_property_async"] * 3 + ["stop_discovery_async"]

    def test_sweep_and_purge_report_their_counts(self):
        client = FakeBluezClient()
        ops = svc.BluetoothOps(client)
        swept, purged, errors = [], [], []
        ops.sweep_bonds(lambda: {MAC_A}, swept.append, errors.append)
        ops.purge_cached_devices(lambda: {MAC_A}, purged.append, errors.append)
        assert (swept, purged, errors) == ([1], [1], [])
        assert client.calls == [
            ("stale_device_paths_async", frozenset({MAC_A}), True),
            ("remove_object_async", "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_09"),
            ("stale_device_paths_async", frozenset({MAC_A}), False),
            ("remove_object_async", "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_09"),
        ]

    def test_unbound_ops_fail_through_their_handlers_and_carry_on(self, caplog):
        ops = svc.BluetoothOps()
        assert ops.adapter_present is False
        assert ops.adapter_kind is None
        errors = []
        ops.start_discovery(errors.append)
        ops.sweep_bonds(set, lambda n: None, errors.append)
        assert [type(e) for e in errors] == [RuntimeError, RuntimeError]
        with caplog.at_level("DEBUG", logger="bluetooth_commands"):
            ops.apply_adapter_writes("close", tuple(CLOSED_WRITES))
        assert any(r.getMessage().startswith("bluetooth adapter mode close: not set: Discoverable (")
                   for r in caplog.records)
        with pytest.raises(RuntimeError):
            ops.start_adopt(MAC_A, win.ENTRY_PAIR, None, None, None)
        seen = []
        ops.is_connected_async(MAC_A, seen.append, lambda e: None)
        assert seen == [False]

    def test_set_bluez_binds_a_client_later(self):
        ops = svc.BluetoothOps()
        client = FakeBluezClient()
        ops.set_bluez(client)
        assert ops.adapter_present is True
        ops.start_discovery(lambda e: None)
        assert ("start_discovery_async",) in client.calls

    def test_the_shutdown_calls_are_synchronous(self):
        client = FakeBluezClient()
        ops = svc.BluetoothOps(client)
        ops.stop_discovery_now()
        ops.apply_adapter_writes_now("close", (("Pairable", False),))
        assert client.calls == [("stop_discovery",), ("set_adapter_property", "Pairable", False)]

    def test_stopping_the_work_drops_queued_calls_and_silences_late_replies(self):
        client = HeldBluezClient()
        ops = svc.BluetoothOps(client)
        heard = []
        ops.start_discovery(heard.append)
        ops.stop_discovery(heard.append)
        assert client.names() == ["start_discovery_async"]
        assert ops.bluez_work_pending() is True
        ops.stop_bluez_work()
        assert ops.bluez_work_pending() is False
        client.fail(0, RuntimeError("late"))
        client.reply(0)
        assert client.names() == ["start_discovery_async"]
        assert heard == []


class TestSlowBluez:
    """The real ops over a BlueZ that answers only when the test says: the
    state machine answers at once and BlueZ catches up, in order."""

    @staticmethod
    def _machine(tmp_path, paired=None):
        client = HeldBluezClient()
        machine, _, _ = _make_machine(tmp_path, ops=svc.BluetoothOps(client), paired=paired)
        return machine, client

    def test_forget_answers_at_once_while_bluez_removes_the_device(self, tmp_path, caplog):
        machine, client = self._machine(tmp_path, paired=MAC_A)
        assert machine.forget() is None
        assert machine.get_status()["paired"] is None
        assert client.names() == ["remove_device_async"]
        with caplog.at_level("WARNING"):
            client.fail(0, RuntimeError("dbus timeout"))
        assert any("forget: failed to remove device" in r.getMessage() and MAC_A in r.getMessage()
                   for r in caplog.records)

    def test_window_start_answers_at_once_and_the_work_follows_in_order(self, tmp_path):
        machine, client = self._machine(tmp_path)
        assert machine.window_start() is None
        assert machine.get_status()["window_state"] == "open"
        assert client.names() == ["set_adapter_property_async"]
        client.answer_all()
        assert client.names() == (["set_adapter_property_async"] * 5
                                  + ["stale_device_paths_async", "start_discovery_async"])
        backstop = win.WINDOW_LIMIT_S + 10
        assert client.calls[0][1] == ("PairableTimeout", backstop)

    def test_a_stop_and_a_new_start_while_the_open_is_in_flight_keep_their_order(self, tmp_path):
        machine, client = self._machine(tmp_path)
        assert machine.window_start() is None
        assert machine.window_stop() is None
        assert machine.window.state == win.IDLE
        assert machine.window_start() is None
        client.answer_all()
        opened = ["set_adapter_property_async"] * 5
        assert client.names() == (
            opened + ["stale_device_paths_async", "start_discovery_async"]
            + ["stop_discovery_async"] + ["set_adapter_property_async"] * 3
            + opened + ["stale_device_paths_async", "start_discovery_async"])

    def test_a_window_closing_its_clean_up_still_answers_window_closing(self, tmp_path):
        machine, client = self._machine(tmp_path)
        assert machine.window_start() is None
        client.answer_all()
        machine.mark_provisional(MAC_B, None)
        machine.window_stop()
        assert machine.window.state == win.CLOSING
        assert machine.window_start() == win.REPLY_CLOSING
        client.answer_all()
        assert machine.window.state == win.IDLE
        assert machine.window_start() is None

    def test_the_startup_snapshot_is_applied_when_it_arrives(self, tmp_path):
        client = HeldBluezClient()
        service, _ = _make_service(tmp_path, paired=MAC_A, ops=svc.BluetoothOps(client))
        service._sync_startup_state()
        assert client.names() == ["find_existing_state_async"]
        assert service.state_machine.get_status()["link"] == svc.LINK_DISCONNECTED
        client.reply(0, {"devices": {MAC_A: True}, "transports": []})
        assert service.state_machine.get_status()["link"] == svc.LINK_CONNECTED

    def test_a_device_accepted_before_the_purge_lists_is_kept(self, tmp_path):
        machine, client = self._machine(tmp_path, paired=MAC_A)
        assert machine.window_start() is None
        for index in range(5):
            client.reply(index)
        assert client.names()[5] == "stale_device_paths_async"
        machine.mark_provisional(MAC_B, None)
        client.reply(5, [])
        assert client.kept == [frozenset({MAC_A, MAC_B})]


# ---------------------------------------------------------------------------
# The service: wiring, transports, shutdown
# ---------------------------------------------------------------------------

def _make_service(tmp_path, paired=None, ops=None):
    machine, ops, clock = _make_machine(tmp_path, ops=ops, paired=paired)
    service = svc.BluetoothService(state_path=str(tmp_path / "bt.json"))
    service.state_machine = machine
    service.pump = machine.source._pump
    service._ops = ops
    return service, ops


class TestBusyReplies:
    """A command the loop cannot answer in time replies busy, through a real
    bridge and the real socket dispatch."""

    @staticmethod
    def _server(service, idle_add):
        machine = service.state_machine
        return bluetooth_socket.BluetoothControlServer(
            get_status=service._get_status, window_start=machine.window_start,
            window_stop=machine.window_stop, window_poll=machine.window_poll,
            pair=machine.tap, forget=machine.forget, configure=machine.configure,
            set_log_level=machine.set_log_level,
            bridge=loop_mod.LoopBridge(idle_add=idle_add),
            socket_path="unused.sock",
        )

    @staticmethod
    def _ask(server, request: dict) -> dict:
        return bluetooth_socket.dispatch(json.dumps(request).encode() + b"\n", server)

    def test_a_command_the_loop_never_started_is_not_applied(self, tmp_path, monkeypatch):
        monkeypatch.setattr(bluetooth_socket, "BRIDGE_CALL_TIMEOUT", 0.05)
        service, _ = _make_service(tmp_path)
        stored: list = []
        server = self._server(service, stored.append)

        reply = self._ask(server, {"cmd": "configure", "buffer_ms": 250})

        assert reply == {"ok": False, "error": "busy"}
        for callback in stored:
            callback()
        assert service.state_machine.get_buffer_ms() == proto_mod.DEFAULT_BUFFER_MS
        assert not (tmp_path / "bluetooth.json").exists()

    def test_a_command_still_running_replies_busy_and_its_outcome_shows_in_status(
            self, tmp_path, monkeypatch):
        monkeypatch.setattr(bluetooth_socket, "BRIDGE_CALL_TIMEOUT", 0.05)
        service, _ = _make_service(tmp_path)
        service.pump = pump_mod.LoopbackPump(alsaaudio_module=object())
        service.state_machine.attach_pump(service.pump)
        callbacks: queue.Queue = queue.Queue()
        running, release = threading.Event(), threading.Event()
        wait_until_running = [True]

        def loop() -> None:
            while True:
                callback = callbacks.get()
                if callback is None:
                    return
                callback()

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()

        def idle_add(callback) -> None:
            callbacks.put(callback)
            if wait_until_running[0]:
                assert running.wait(timeout=5.0)

        real_save = svc.save_persisted_state_atomic

        def slow_save(path, data) -> None:
            running.set()
            assert release.wait(timeout=5.0)
            real_save(path, data)

        monkeypatch.setattr(svc, "save_persisted_state_atomic", slow_save)
        server = self._server(service, idle_add)
        try:
            reply = self._ask(server, {"cmd": "configure", "buffer_ms": 250})
            assert reply == {"ok": False, "error": "busy"}

            release.set()
            monkeypatch.setattr(bluetooth_socket, "BRIDGE_CALL_TIMEOUT", 5.0)
            wait_until_running[0] = False
            status = self._ask(server, {"cmd": "status"})
            assert status["buffer_ms"] == 250
        finally:
            release.set()
            callbacks.put(None)
            thread.join(timeout=5.0)


TRANSPORT_B = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02/sep1/fd0"
TRANSPORT_A = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01/sep1/fd0"
TRANSPORT_A2 = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01/sep1/fd1"


class TestPropsChangedBecomeEvents:
    def test_paired_true_marks_an_unknown_device_provisional(self, tmp_path):
        service, ops = _make_service(tmp_path)
        _open(service.state_machine, ops)
        service._on_props_changed(MAC_B, {"Paired": True})
        assert service.state_machine.devices.state(MAC_B) == dev_mod.PROVISIONAL

    def test_alias_change_names_the_entry(self, tmp_path):
        service, ops = _make_service(tmp_path)
        _open(service.state_machine, ops)
        service.state_machine.mark_provisional(MAC_B, None)
        service._on_props_changed(MAC_B, {"Alias": "Portable CD"})
        assert service.state_machine.window_poll()["devices"][0]["name"] == "Portable CD"

    def test_connected_drives_the_link(self, tmp_path):
        service, _ = _make_service(tmp_path, paired=MAC_A)
        service._on_props_changed(MAC_A, {"Connected": True})
        assert service.state_machine.get_status()["link"] == svc.LINK_CONNECTED


class TestTransportsAndTheHold:
    def test_the_paired_device_plays(self, tmp_path):
        service, _ = _make_service(tmp_path, paired=MAC_A)
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        assert service.pump.active_source == source_mod.bluealsa_capture_device(MAC_A)
        assert service.state_machine.get_status()["streaming"] is True

    def test_a_provisional_device_is_held_until_the_tap(self, tmp_path):
        service, ops = _make_service(tmp_path)
        sm = service.state_machine
        _open(sm, ops)
        sm.mark_provisional(MAC_B, None)
        service._on_transport(TRANSPORT_B, MAC_B, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        assert service.pump.active_source is None
        assert sm.get_status()["held"] == {"mac": MAC_B}
        sm.tap(MAC_B)
        assert service.pump.active_source == source_mod.bluealsa_capture_device(MAC_B)
        assert service.pump.active_rate == 44100
        assert sm.get_status()["held"] is None

    def test_the_paired_device_keeps_playing_while_another_is_held(self, tmp_path):
        service, ops = _make_service(tmp_path, paired=MAC_A)
        sm = service.state_machine
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        _open(sm, ops)
        sm.mark_provisional(MAC_B, None)
        service._on_transport(TRANSPORT_B, MAC_B, bluez_mod.TRANSPORT_ACTIVE, 48000, "SBC")
        assert service.pump.active_source == source_mod.bluealsa_capture_device(MAC_A)
        assert service._get_status()["sample_rate"] == 44100

    def test_the_status_reports_the_live_device_when_another_came_first(self, tmp_path):
        service, _ = _make_service(tmp_path, paired=MAC_A)
        service._on_transport(TRANSPORT_B, MAC_B, bluez_mod.TRANSPORT_ACTIVE, 48000, "SBC")
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        assert service._get_status()["sample_rate"] == 44100

    def test_the_transport_coming_back_is_taken_again(self, tmp_path):
        service, _ = _make_service(tmp_path, paired=MAC_A)
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_IDLE)
        assert service.pump.active_source is None
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_ACTIVE)
        assert service.pump.active_source == source_mod.bluealsa_capture_device(MAC_A)
        assert service.pump.active_rate == 44100

    def test_an_old_transport_removed_after_a_new_one_does_not_clear_it(self, tmp_path):
        service, _ = _make_service(tmp_path, paired=MAC_A)
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        service._on_transport(TRANSPORT_A2, MAC_A, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_REMOVED)
        assert service.pump.active_source == source_mod.bluealsa_capture_device(MAC_A)
        service._on_transport(TRANSPORT_A2, MAC_A, bluez_mod.TRANSPORT_REMOVED)
        assert service.pump.active_source is None

    def test_codec_and_rate_only_while_a_transport_is_active(self, tmp_path):
        service, _ = _make_service(tmp_path, paired=MAC_A)
        assert "codec" not in service._get_status()
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        status = service._get_status()
        assert (status["codec"], status["sample_rate"]) == ("SBC", 44100)
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_REMOVED)
        status = service._get_status()
        assert "codec" not in status and "sample_rate" not in status

    def test_rate_falls_back_to_the_pump_when_the_transport_has_none(self, tmp_path):
        service, _ = _make_service(tmp_path, paired=MAC_A)
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_ACTIVE, None, "SBC")
        service.pump.negotiated_rate = 48000
        assert service._get_status()["sample_rate"] == 48000

    def test_link_down_clears_the_source(self, tmp_path):
        service, _ = _make_service(tmp_path, paired=MAC_A)
        service.state_machine.on_link_state_changed(MAC_A, True)
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        service.state_machine.on_link_state_changed(MAC_A, False)
        assert service.pump.active_source is None

    def test_link_down_keeps_the_codec_until_bluez_reports_the_transport(self, tmp_path):
        service, _ = _make_service(tmp_path, paired=MAC_A)
        service.state_machine.on_link_state_changed(MAC_A, True)
        service._on_transport(TRANSPORT_A, MAC_A, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        service.state_machine.on_link_state_changed(MAC_A, False)
        status = service._get_status()
        assert status["streaming"] is False
        assert (status["codec"], status["sample_rate"]) == ("SBC", 44100)


class TestStartupSync:
    def test_startup_sync_arms_the_pump_and_marks_the_link(self, tmp_path):
        service, ops = _make_service(tmp_path, paired=MAC_A)
        ops.existing_state = {
            "devices": {MAC_A: True},
            "transports": [{"path": TRANSPORT_A, "mac": MAC_A, "rate": 44100, "codec": "SBC"}]}
        service._sync_startup_state()
        assert service.state_machine.get_status()["link"] == svc.LINK_CONNECTED
        assert service.pump.active_source == source_mod.bluealsa_capture_device(MAC_A)
        assert service._get_status()["codec"] == "SBC"

    def test_startup_sync_holds_a_transport_that_is_not_the_paired_device(self, tmp_path):
        service, ops = _make_service(tmp_path, paired=MAC_A)
        ops.existing_state = {
            "devices": {},
            "transports": [{"path": TRANSPORT_B, "mac": MAC_B, "rate": 44100, "codec": "SBC"}]}
        service._sync_startup_state()
        assert service.pump.active_source is None
        assert service.state_machine.get_status()["held"] == {"mac": MAC_B}

    def test_startup_sync_tolerates_snapshot_failure(self, tmp_path, caplog):
        service, ops = _make_service(tmp_path)
        ops.existing_state_error = RuntimeError("dbus timeout")
        with caplog.at_level("ERROR"):
            service._sync_startup_state()
        assert service.pump.active_source is None
        errors = [r for r in caplog.records
                  if "error syncing startup BlueZ state" in r.getMessage()]
        assert len(errors) == 1 and errors[0].exc_info is not None


class TestPairSuccessHook:
    def test_hook_picks_up_a_link_that_came_up_before_adoption(self, tmp_path):
        service, ops = _make_service(tmp_path)
        sm = service.state_machine
        sm.set_pair_success_callback(service._on_pair_success)
        ops.connected_macs.add(MAC_B)
        _open(sm, ops)
        sm.mark_provisional(MAC_B, None)
        sm.tap(MAC_B)
        assert sm.get_status()["link"] == svc.LINK_CONNECTED


class TestGetStatusWrapsPumpState:
    def test_additive_keys_over_the_state_machine_status(self, tmp_path):
        service, _ = _make_service(tmp_path)
        base = set(service.state_machine.get_status())
        assert set(service._get_status()) == base | {
            "pump_source_active", "loopback_held", "loopback_locked_out",
            "adapter_blocked", "version",
        } | set(service.pump.pump_status)

    def test_the_pump_snapshot_is_merged(self, tmp_path):
        service, _ = _make_service(tmp_path)
        service.pump.pump_status = {"feed": "stalled", "stalls": 4, "servo": "hold",
                                    "pump_error": None}
        status = service._get_status()
        assert (status["feed"], status["stalls"], status["servo"]) == ("stalled", 4, "hold")
        assert status["always_discoverable"] is False

    def test_pump_flags_and_version(self, tmp_path):
        service, _ = _make_service(tmp_path)
        assert service._get_status()["pump_source_active"] is False
        service.pump.locked_out = True
        assert service._get_status()["loopback_locked_out"] is True
        assert service._get_status()["version"] == proto_mod.BLUETOOTH_SERVICE_VERSION == "0.7.1"

    def test_a_real_pump_gives_every_protocol_key(self, tmp_path):
        pump = pump_mod.LoopbackPump(alsaaudio_module=object())
        machine, ops, _ = _make_machine(tmp_path, pump=pump)
        service = svc.BluetoothService(state_path=str(tmp_path / "bt.json"))
        service.state_machine, service.pump, service._ops = machine, pump, ops
        assert set(service._get_status()) == set(proto_mod.STATUS_KEYS)
        service._on_transport(TRANSPORT_B, MAC_B, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")
        assert set(service._get_status()) == (set(proto_mod.STATUS_KEYS)
                                              | set(proto_mod.STATUS_TRANSPORT_KEYS))


class TestSigtermAndStop:
    def test_on_sigterm_invokes_stop_and_removes_itself(self):
        service = svc.BluetoothService()
        calls = []
        service.stop = lambda: calls.append(True)
        assert service._on_sigterm() is False
        assert calls == [True]

    def test_on_sigterm_swallows_exceptions_from_stop(self):
        service = svc.BluetoothService()

        def _boom():
            raise RuntimeError("boom")

        service.stop = _boom
        assert service._on_sigterm() is False

    def test_stop_is_idempotent_and_safe_before_start(self, tmp_path):
        service = svc.BluetoothService(state_path=str(tmp_path / "bt.json"))

        class _CountingServer:
            stops = 0

            def stop(self):
                self.stops += 1

        server = _CountingServer()
        service.control_server = server
        service.stop()
        service.stop()
        assert server.stops == 1

    def test_stop_closes_an_open_window_before_disconnecting(self, tmp_path):
        service, ops = _make_service(tmp_path, paired=MAC_A)
        service.state_machine.on_link_state_changed(MAC_A, True)
        _open(service.state_machine, ops)
        service.stop()
        assert ops.adapter_writes[:3] == CLOSED_WRITES
        assert ("disconnect", MAC_A) in ops.calls
        assert service.state_machine.source.state == source_mod.SOURCE_OFF

    def test_a_stopped_pump_turns_the_source_off(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path, paired=MAC_A)
        assert machine.source.state == source_mod.SOURCE_SILENT
        machine.on_pump_stopped()
        assert machine.source.state == source_mod.SOURCE_OFF

    def test_stop_closes_the_adapter_even_during_a_tap(self, tmp_path):
        service, ops = _make_service(tmp_path)
        ops.resolve_adopt = False
        sm = service.state_machine
        _open(sm, ops)
        sm.mark_provisional(MAC_B, None)
        sm.tap(MAC_B)
        ops.adapter_writes.clear()
        service.stop()
        assert ops.adapter_writes == CLOSED_WRITES

    def test_stop_with_nothing_open_or_queued_writes_nothing(self, tmp_path):
        service, ops = _make_service(tmp_path)
        service.stop()
        assert ops.adapter_writes == []
        assert not any(c[0] in ("apply_adapter_writes_now", "stop_discovery_now")
                       for c in ops.calls)

    def test_stop_rests_the_adapter_when_clean_up_was_still_queued(self, tmp_path):
        service, ops = _make_service(tmp_path)
        sm = service.state_machine
        ops.resolve_remove = False
        _open(sm, ops)
        sm.mark_provisional(MAC_B, None)
        sm.window_stop()
        assert sm.window.state == win.CLOSING
        ops.adapter_writes.clear()
        service.stop()
        assert ("stop_discovery_now",) in ops.calls
        assert ops.adapter_writes == CLOSED_WRITES

    def test_stop_does_not_disconnect_when_link_not_connected(self, tmp_path):
        service, ops = _make_service(tmp_path, paired=MAC_A)
        service.stop()
        assert not any(c[0] == "disconnect" for c in ops.calls)

    def test_stop_swallows_disconnect_exception(self, tmp_path):
        class RaisingOps(FakeOps):
            def disconnect(self, mac):
                raise RuntimeError("dbus timeout")

        service, _ = _make_service(tmp_path, paired=MAC_A, ops=RaisingOps())
        service.state_machine.on_link_state_changed(MAC_A, True)
        service.stop()


# ---------------------------------------------------------------------------
# Adapter attach, through the service
# ---------------------------------------------------------------------------

class _DummyAgent:
    def __init__(self, bus, path, policy) -> None:
        self.policy = policy


class _FakeDbusModule:
    def SystemBus(self):
        return object()


def _deliver(on_ok, on_error, result) -> None:
    if isinstance(result, Exception):
        on_error(result)
    else:
        on_ok(*result)


class _AttachClient:
    """A BluezClient for the attach path. Each attach step is answered at
    once as scripted, or, with ``held`` set, kept until ``release()``. The
    calls the attach itself starts (adapter writes, bond sweep, snapshot,
    discovery) answer at once."""

    def __init__(self, call_timeout=10.0) -> None:
        self.adapter_present = False
        self.adapter_kind = None
        self.owner = ":1.5"
        self.no_adapter = 0       # attempts left that find no adapter
        self.power_faults = 0     # attempts left whose power-on is refused
        self.held = False
        self.steps: list = []
        self.waiting: list = []
        self.subscriptions = 0
        self.registrations = 0
        self.agent = None
        self.on_lost = None
        self.on_added = None
        self.writes: list = []

    def open_bus(self) -> None:
        pass

    def subscribe(self, **kwargs) -> None:
        assert set(kwargs) == {"on_device_found", "on_props_changed", "on_transport",
                               "on_device_removed", "on_adapter_lost", "on_adapter_added"}
        self.subscriptions += 1
        self.on_lost = kwargs["on_adapter_lost"]
        self.on_added = kwargs["on_adapter_added"]

    def _step(self, name, on_ok, on_error, result=()) -> None:
        self.steps.append(name)
        if self.held:
            self.waiting.append((on_ok, on_error, result))
        else:
            _deliver(on_ok, on_error, result)

    def release(self) -> None:
        """Answer the oldest held step as scripted."""
        _deliver(*self.waiting.pop(0))

    def bluez_owner_async(self, on_owner, on_error) -> None:
        self._step("owner", on_owner, on_error, (self.owner,))

    def start_bluez_async(self, on_started, on_error) -> None:
        self.owner = ":1.9"
        self._step("start", on_started, on_error)

    def find_adapter_async(self, on_found, on_error) -> None:
        result = ()
        if self.no_adapter:
            self.no_adapter -= 1
            result = bluez_mod.BluezUnavailable("No BlueZ adapter found")
        self._step("find", on_found, on_error, result)

    def power_on_async(self, on_success, on_error) -> None:
        result = ()
        if self.power_faults:
            self.power_faults -= 1
            result = RuntimeError("rfkill: Operation not permitted")
        self._step("power", on_success, on_error, result)

    def register_agent_async(self, path, capability, on_success, on_error) -> None:
        self.registrations += 1
        self.agent = (path, capability)
        self._step("register", on_success, on_error)

    def request_default_agent_async(self, path, on_success, on_error) -> None:
        self._step("default", on_success, on_error)

    def use_found_adapter(self) -> None:
        self.adapter_present = True
        self.adapter_kind = "usb"

    def lose(self) -> None:
        """The adapter goes: a dongle pulled, or bluetoothd left the bus."""
        self.adapter_present = False
        self.adapter_kind = None
        self.on_lost()

    def announce(self) -> None:
        """BlueZ announces an adapter (InterfacesAdded with Adapter1)."""
        self.on_added()

    def set_adapter_property_async(self, name, value, on_success, on_error) -> None:
        self.writes.append((name, value))
        on_success()

    def stale_device_paths_async(self, keep_macs, bonded, on_result, on_error) -> None:
        on_result([])

    def find_existing_state_async(self, on_result, on_error) -> None:
        on_result({"devices": {}, "transports": []})

    def start_discovery_async(self, on_success, on_error) -> None:
        on_success()

    def stop_discovery_async(self, on_success, on_error) -> None:
        on_success()


ATTACH_STEPS = ["owner", "find", "power", "register", "default"]
ATTACH_WRITES = [("Alias", "test-appliance"), ("Discoverable", False),
                 ("Pairable", False), ("Connectable", True)]


def _bare_service(tmp_path, monkeypatch, **script):
    """A service with a real state machine and ops, whose BluezClient is
    an ``_AttachClient`` given *script*; nothing attached yet."""
    created: list = []

    def client_class(call_timeout=10.0):
        client = _AttachClient(call_timeout)
        for name, value in script.items():
            setattr(client, name, value)
        created.append(client)
        return client

    monkeypatch.setattr(svc.bluez_mod, "BluezClient", client_class)
    monkeypatch.setattr(svc.agent_mod, "build_agent_class", lambda dbus: _DummyAgent)
    service = svc.BluetoothService(state_path=str(tmp_path / "bt.json"))
    service._dbus = _FakeDbusModule()
    service._ops = svc.BluetoothOps()
    service.state_machine = svc.BluetoothStateMachine(
        ops=service._ops, state_path=str(tmp_path / "bt.json"), hostname=lambda: "test-appliance",
    )
    service.state_machine.attach_pump(FakePump())
    service.pump = service.state_machine.source._pump
    return service, created


def _adapter(service):
    """(adapter_present, adapter_blocked) as the status reports them."""
    status = service._get_status()
    return status["adapter_present"], status["adapter_blocked"]


class TestAdapterAttach:
    def test_no_adapter_at_start_then_the_first_tick_attaches(self, tmp_path, monkeypatch, caplog):
        service, created = _bare_service(tmp_path, monkeypatch, no_adapter=1)
        with caplog.at_level("WARNING", logger="root"):
            service._attach.begin()
        client = created[0]
        assert client.steps == ["owner", "find"]
        assert _adapter(service) == (False, False)
        assert any("BlueZ adapter not available yet" in r.getMessage() for r in caplog.records)
        caplog.clear()
        with caplog.at_level("INFO", logger="root"):
            service._on_tick()
        assert client.steps == ["owner", "find"] + ATTACH_STEPS
        assert service._attach.state == attach_mod.ATTACH_ATTACHED
        assert _adapter(service) == (True, False)
        assert len(created) == 1 and client.subscriptions == 1
        assert client.writes[:4] == ATTACH_WRITES
        assert len([r for r in caplog.records if "recovered after" in r.getMessage()]) == 1
        assert "bluetooth service: BlueZ adapter attached" in [r.getMessage() for r in caplog.records]
        service._on_tick()
        assert client.steps == ["owner", "find"] + ATTACH_STEPS

    def test_the_agent_is_registered_as_display_yes_no_with_live_getters(self, tmp_path, monkeypatch):
        service, created = _bare_service(tmp_path, monkeypatch)
        service._attach.begin()
        assert created[0].agent == (svc.agent_mod.AGENT_PATH, "DisplayYesNo")
        policy = service._agent.policy
        assert policy.decide(svc.agent_mod.KIND_AUTHORIZE, MAC_B) is False
        assert service.state_machine.window_start() is None
        assert policy.decide(svc.agent_mod.KIND_AUTHORIZE, MAC_B) is True
        assert service.state_machine.devices.state(MAC_B) == dev_mod.PROVISIONAL

    def test_a_lost_adapter_closes_the_window_and_the_next_tick_attaches_again(
            self, tmp_path, monkeypatch):
        service, created = _bare_service(tmp_path, monkeypatch)
        service._attach.begin()
        client, agent = created[0], service._agent
        sm = service.state_machine
        assert sm.window_start() is None
        client.lose()
        assert service._attach.state == attach_mod.ATTACH_ABSENT
        assert _adapter(service) == (False, False)
        assert sm.window.state == win.IDLE
        assert sm.window_poll()["last_close"]["reason"] == win.REASON_ADAPTER_LOST
        service._on_tick()
        assert service._attach.state == attach_mod.ATTACH_ATTACHED
        assert _adapter(service) == (True, False)
        assert len(created) == 1 and service._agent is agent
        assert client.subscriptions == 1 and client.registrations == 2

    def test_a_refused_power_on_is_blocked_until_a_retry_attaches(
            self, tmp_path, monkeypatch, caplog):
        service, _ = _bare_service(tmp_path, monkeypatch, power_faults=1)
        with caplog.at_level("WARNING", logger="root"):
            service._attach.begin()
        assert _adapter(service) == (False, True)
        assert any("could not be powered/prepared (rfkill block?): "
                   "rfkill: Operation not permitted" in r.getMessage() for r in caplog.records)
        caplog.clear()
        with caplog.at_level("WARNING", logger="root"):
            service._on_tick()
        assert _adapter(service) == (True, False)
        assert len([r for r in caplog.records if "recovered after" in r.getMessage()]) == 1

    def test_no_adapter_at_all_is_not_blocked(self, tmp_path, monkeypatch):
        service, _ = _bare_service(tmp_path, monkeypatch, no_adapter=1)
        service._attach.begin()
        assert service._attach.state == attach_mod.ATTACH_ABSENT
        assert _adapter(service) == (False, False)

    def test_commands_are_answered_while_the_adapter_attaches(self, tmp_path, monkeypatch):
        service, created = _bare_service(tmp_path, monkeypatch, held=True)
        service._attach.begin()
        client = created[0]
        assert service._attach.state == attach_mod.ATTACH_ATTACHING
        assert _adapter(service) == (False, False)
        assert service.state_machine.window_start() == proto_mod.ERR_NO_ADAPTER
        service._on_tick()
        assert client.steps == ["owner"]
        while client.waiting:
            client.release()
        assert client.steps == ATTACH_STEPS
        assert _adapter(service) == (True, False)

    def test_bluez_not_running_is_started_and_the_attach_carries_on(self, tmp_path, monkeypatch):
        service, created = _bare_service(tmp_path, monkeypatch, held=True, owner="")
        service._attach.begin()
        client = created[0]
        client.release()
        assert client.steps == ["owner", "start"]
        assert _adapter(service) == (False, False)
        while client.waiting:
            client.release()
        assert client.steps == ["owner", "start"] + ATTACH_STEPS
        assert _adapter(service) == (True, False)

    def test_an_adapter_removed_mid_attach_abandons_the_attempt(self, tmp_path, monkeypatch):
        service, created = _bare_service(tmp_path, monkeypatch, held=True)
        service._attach.begin()
        client = created[0]
        client.release()
        client.release()
        assert client.steps == ["owner", "find", "power"]
        client.lose()
        assert service._attach.state == attach_mod.ATTACH_ABSENT
        client.release()
        assert client.steps == ["owner", "find", "power"]
        assert _adapter(service) == (False, False)
        client.held = False
        service._on_tick()
        assert service._attach.state == attach_mod.ATTACH_ATTACHED

    def test_an_attempt_that_cannot_open_the_bus_is_blocked(self, tmp_path, monkeypatch):
        service, _ = _bare_service(tmp_path, monkeypatch)

        def no_bus(self) -> None:
            raise RuntimeError("org.freedesktop.DBus.Error.FileNotFound")

        monkeypatch.setattr(_AttachClient, "open_bus", no_bus)
        service._attach.begin()
        assert service._bluez is None
        assert _adapter(service) == (False, True)

    @pytest.mark.parametrize("script", [{"no_adapter": 1}, {"power_faults": 1}])
    def test_an_announced_adapter_attaches_without_waiting_for_the_tick(
            self, tmp_path, monkeypatch, script):
        service, created = _bare_service(tmp_path, monkeypatch, **script)
        service._attach.begin()
        assert service._attach.state in (attach_mod.ATTACH_ABSENT, attach_mod.ATTACH_BLOCKED)
        created[0].announce()
        assert service._attach.state == attach_mod.ATTACH_ATTACHED
        assert _adapter(service) == (True, False)

    def test_after_bluetoothd_returns_its_announced_adapter_attaches(self, tmp_path, monkeypatch):
        service, created = _bare_service(tmp_path, monkeypatch)
        service._attach.begin()
        client = created[0]
        client.lose()
        client.no_adapter = 1
        service._on_tick()
        assert service._attach.state == attach_mod.ATTACH_ABSENT
        client.announce()
        assert service._attach.state == attach_mod.ATTACH_ATTACHED
        assert client.steps == ATTACH_STEPS + ["owner", "find"] + ATTACH_STEPS
        assert client.registrations == 2

    def test_an_attach_that_ends_after_stop_starts_no_bluez_work(self, tmp_path, monkeypatch):
        service, created = _bare_service(tmp_path, monkeypatch, held=True)
        service._attach.begin()
        service.stop()
        client = created[0]
        while client.waiting:
            client.release()
        assert client.steps == ATTACH_STEPS
        assert client.writes == []

    def test_adapter_present_follows_the_attach_state(self, tmp_path, monkeypatch):
        service, created = _bare_service(tmp_path, monkeypatch, held=True, power_faults=1)
        seen = [(service._attach.state, _adapter(service)[0])]
        service._attach.begin()
        client = created[0]
        while client.waiting:
            seen.append((service._attach.state, _adapter(service)[0]))
            client.release()
        seen.append((service._attach.state, _adapter(service)[0]))
        service._on_tick()
        while client.waiting:
            client.release()
        seen.append((service._attach.state, _adapter(service)[0]))
        client.lose()
        seen.append((service._attach.state, _adapter(service)[0]))
        assert {present == (state == attach_mod.ATTACH_ATTACHED) for state, present in seen} == {True}
        assert {state for state, _ in seen} == {
            attach_mod.ATTACH_ABSENT, attach_mod.ATTACH_ATTACHING,
            attach_mod.ATTACH_BLOCKED, attach_mod.ATTACH_ATTACHED}


# ---------------------------------------------------------------------------
# Source-text pins
# ---------------------------------------------------------------------------

def test_nothing_but_the_adapter_mode_writes_discoverable():
    """The appliance becomes discoverable only through
    bluetooth_adapter_mode.open_window; no other daemon module names the
    property in a write."""
    offenders = []
    for path in sorted((REPO_ROOT / "platform").glob("bluetooth_*.py")):
        if path.name in ("bluetooth_adapter_mode.py",):
            continue
        text = path.read_text(encoding="utf-8")
        if re.search(r"""["']Discoverable["']\s*[,)]""", text):
            offenders.append(path.name)
    assert offenders == []


def test_the_service_has_no_scan_or_pairing_modes_left():
    text = (REPO_ROOT / "platform" / "bluetooth_service.py").read_text(encoding="utf-8")
    for gone in ("MODE_SCANNING", "MODE_PAIRING", "PAIR_STATE_", "start_pairing",
                 "get_scan_results", "SCAN_WINDOW_SECONDS"):
        assert gone not in text


def test_the_service_reaches_the_source_machine_only_through_the_state_machine():
    text = (REPO_ROOT / "platform" / "bluetooth_service.py").read_text(encoding="utf-8")
    for gone in ("state_machine.source", "_transports", "_active_transport"):
        assert gone not in text


def test_the_service_has_no_attach_flags_left():
    text = (REPO_ROOT / "platform" / "bluetooth_service.py").read_text(encoding="utf-8")
    for gone in ("_bluez_ready", "_subscribed", "_last_adapter_retry", "_adapter_blocked",
                 "_try_connect_bluez", "_maybe_retry_adapter", "_register_agent",
                 "adapter_present=%s"):
        assert gone not in text, gone
