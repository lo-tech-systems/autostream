"""Tests for the Bluetooth state machine and its BlueZ ops
(platform/bluetooth_state.py).

Exercises BluetoothStateMachine against a fake BluetoothOps (no dbus/gi
required) with an injectable fake clock (window limits tested without any
real sleeping): D-Bus signals become the right machine events, the
window's actions reach the adapter and the ops, the heartbeat is recorded
by the poll, and the pairing record is persisted on adoption; and
BluetoothOps over fake BlueZ clients. The machines' own rows are covered
in test_bluetooth_window.py, test_bluetooth_devices.py and
test_bluetooth_source.py. FakeOps (in _bluetooth_fakes.py) resolves ops
synchronously by default, so outcomes here are straight-line calls.
"""
from __future__ import annotations

import json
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
import bluetooth_devices as dev_mod  # noqa: E402
import bluetooth_protocol as proto_mod  # noqa: E402
import bluetooth_state as state_mod  # noqa: E402
import bluetooth_window as win  # noqa: E402
from _bluetooth_fakes import (  # noqa: E402
    CLOSED_WRITES, MAC_A, MAC_B, MAC_C, FakeOps, HeldBluezClient,
    _make_machine, _open, _write_paired,
)

AUDIO_DEVICE_B = {"mac": MAC_B, "name": "Speaker Finder", "rssi": -60,
                  "paired": False, "audio_capable": True}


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
        persisted = state_mod.load_persisted_state(str(tmp_path / "bluetooth.json"))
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
        persisted = state_mod.load_persisted_state(str(tmp_path / "bluetooth.json"))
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
        assert machine.get_status()["link"] == state_mod.LINK_DISCONNECTED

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
        assert machine.get_status()["link"] == state_mod.LINK_CONNECTED

    def test_link_state_ignores_other_devices(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.on_link_state_changed(MAC_B, True)
        assert machine.get_status()["link"] == state_mod.LINK_DISCONNECTED

    def test_adopting_another_device_drops_the_link(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path, paired=MAC_A)
        machine.on_link_state_changed(MAC_A, True)
        _open(machine, ops)
        machine.mark_provisional(MAC_B, None)
        machine.tap(MAC_B)
        assert machine.trusted_mac() == MAC_B
        assert machine.get_status()["link"] == state_mod.LINK_DISCONNECTED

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
        assert machine.get_status()["link"] == state_mod.LINK_CONNECTED

    def test_the_service_has_no_reconnect_op(self):
        assert not hasattr(state_mod.BluetoothOps, "start_reconnect_probe")
        assert not hasattr(state_mod, "RECONNECT_INTERVAL_SECONDS")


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
        persisted = state_mod.load_persisted_state(str(tmp_path / "bluetooth.json"))
        assert persisted == {"buffer_ms": 300, "buffer_ms_chosen": True}

    def test_an_unflagged_legacy_default_moves_to_the_new_default(self, tmp_path):
        # Files written before the flag carry buffer_ms whenever a device was
        # paired; the old default there was never a choice.
        (tmp_path / "bluetooth.json").write_text(json.dumps(
            {"buffer_ms": state_mod.LEGACY_DEFAULT_BUFFER_MS, "paired_mac": MAC_A, "name": "x",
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
        assert state_mod.load_persisted_state(str(tmp_path / "bluetooth.json"))["buffer_ms_chosen"] is True

    def test_a_chosen_legacy_value_is_kept(self, tmp_path):
        (tmp_path / "bluetooth.json").write_text(json.dumps(
            {"buffer_ms": state_mod.LEGACY_DEFAULT_BUFFER_MS, "buffer_ms_chosen": True}), encoding="utf-8")
        machine, _, _ = _make_machine(tmp_path)
        assert machine.get_buffer_ms() == state_mod.LEGACY_DEFAULT_BUFFER_MS

    def test_a_pairing_after_a_choice_keeps_it(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path)
        machine.configure({"buffer_ms": 250})
        machine.forget()
        machine2, _, _ = _make_machine(tmp_path)
        assert machine2.get_buffer_ms() == 250

    def test_an_unchosen_default_is_not_persisted(self, tmp_path):
        machine, _, _ = _make_machine(tmp_path)
        machine.configure({"always_discoverable": True})
        assert "buffer_ms" not in state_mod.load_persisted_state(str(tmp_path / "bluetooth.json"))


DISCOVERABLE_REST = [
    ("Pairable", False), ("DiscoverableTimeout", 0),
    ("Discoverable", True), ("Connectable", True),
]


class TestConfigure:
    def test_always_discoverable_alone(self, tmp_path):
        machine, ops, _ = _make_machine(tmp_path)
        assert machine.configure({"always_discoverable": True}) is None
        assert machine.get_status()["always_discoverable"] is True
        assert state_mod.load_persisted_state(str(tmp_path / "bluetooth.json")) == {
            "always_discoverable": True}

    def test_both_keys_together_persist_once(self, tmp_path, monkeypatch):
        machine, _, _ = _make_machine(tmp_path)
        saves = []
        real = state_mod.save_persisted_state_atomic
        monkeypatch.setattr(state_mod, "save_persisted_state_atomic",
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
        assert logging.getLogger().level == state_mod.LOG_LEVELS[level]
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


class TestBluetoothOps:
    def test_start_adopt_pair_entry_runs_the_whole_chain(self):
        client = FakeBluezClient()
        results = []
        state_mod.BluetoothOps(client).start_adopt(
            MAC_B, win.ENTRY_PAIR, MAC_A, lambda *r: results.append(r), lambda: False)
        assert results == [(MAC_B, True, None)]
        assert [c[0] for c in client.calls] == [
            "pair_async", "set_trusted_async", "connect_async", "remove_device_async"]

    def test_start_adopt_trust_entry_only_trusts_and_replaces(self):
        client = FakeBluezClient()
        results = []
        state_mod.BluetoothOps(client).start_adopt(
            MAC_B, win.ENTRY_TRUST, MAC_A, lambda *r: results.append(r), lambda: False)
        assert results == [(MAC_B, True, None)]
        assert [c[0] for c in client.calls] == ["set_trusted_async", "remove_device_async"]

    def test_start_remove_devices_disconnects_then_removes(self):
        client = FakeBluezClient()
        done = []
        state_mod.BluetoothOps(client).start_remove_devices((MAC_B,), lambda: done.append(True))
        assert client.calls == [("disconnect_async", MAC_B), ("remove_device_async", MAC_B)]
        assert done == [True]

    def test_queued_calls_go_out_one_at_a_time_in_order(self):
        client = HeldBluezClient()
        ops = state_mod.BluetoothOps(client)
        ops.apply_adapter_writes("close", tuple(CLOSED_WRITES))
        ops.stop_discovery(lambda e: None)
        assert client.names() == ["set_adapter_property_async"]
        client.answer_all()
        assert client.names() == ["set_adapter_property_async"] * 3 + ["stop_discovery_async"]

    def test_sweep_and_purge_report_their_counts(self):
        client = FakeBluezClient()
        ops = state_mod.BluetoothOps(client)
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
        ops = state_mod.BluetoothOps()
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
        ops = state_mod.BluetoothOps()
        client = FakeBluezClient()
        ops.set_bluez(client)
        assert ops.adapter_present is True
        ops.start_discovery(lambda e: None)
        assert ("start_discovery_async",) in client.calls

    def test_the_shutdown_calls_are_synchronous(self):
        client = FakeBluezClient()
        ops = state_mod.BluetoothOps(client)
        ops.stop_discovery_now()
        ops.apply_adapter_writes_now("close", (("Pairable", False),))
        assert client.calls == [("stop_discovery",), ("set_adapter_property", "Pairable", False)]

    def test_stopping_the_work_drops_queued_calls_and_silences_late_replies(self):
        client = HeldBluezClient()
        ops = state_mod.BluetoothOps(client)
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
        machine, _, _ = _make_machine(tmp_path, ops=state_mod.BluetoothOps(client), paired=paired)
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

    def test_a_device_accepted_before_the_purge_lists_is_kept(self, tmp_path):
        machine, client = self._machine(tmp_path, paired=MAC_A)
        assert machine.window_start() is None
        for index in range(5):
            client.reply(index)
        assert client.names()[5] == "stale_device_paths_async"
        machine.mark_provisional(MAC_B, None)
        client.reply(5, [])
        assert client.kept == [frozenset({MAC_A, MAC_B})]
