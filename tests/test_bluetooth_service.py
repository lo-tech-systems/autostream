"""Tests for the autostream_bluetooth daemon's entry point
(platform/bluetooth_service.py): BlueZ's signals reaching the state
machine, transports and the hold, the startup snapshot, the status the
service adds, busy replies through a real bridge and socket dispatch,
shutdown, and attaching an adapter. The state machine's own tests are in
test_bluetooth_state.py; the shared fakes in _bluetooth_fakes.py.
"""
from __future__ import annotations

import json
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
import bluetooth_state as state_mod  # noqa: E402
import bluetooth_window as win  # noqa: E402
from _bluetooth_fakes import (  # noqa: E402
    CLOSED_WRITES, MAC_A, MAC_B, FakeOps, FakePump, HeldBluezClient,
    _make_machine, _open,
)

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

        real_save = state_mod.save_persisted_state_atomic

        def slow_save(path, data) -> None:
            running.set()
            assert release.wait(timeout=5.0)
            real_save(path, data)

        monkeypatch.setattr(state_mod, "save_persisted_state_atomic", slow_save)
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
        assert service.state_machine.get_status()["link"] == state_mod.LINK_CONNECTED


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
    def test_the_startup_snapshot_is_applied_when_it_arrives(self, tmp_path):
        client = HeldBluezClient()
        service, _ = _make_service(tmp_path, paired=MAC_A, ops=state_mod.BluetoothOps(client))
        service._sync_startup_state()
        assert client.names() == ["find_existing_state_async"]
        assert service.state_machine.get_status()["link"] == state_mod.LINK_DISCONNECTED
        client.reply(0, {"devices": {MAC_A: True}, "transports": []})
        assert service.state_machine.get_status()["link"] == state_mod.LINK_CONNECTED

    def test_startup_sync_arms_the_pump_and_marks_the_link(self, tmp_path):
        service, ops = _make_service(tmp_path, paired=MAC_A)
        ops.existing_state = {
            "devices": {MAC_A: True},
            "transports": [{"path": TRANSPORT_A, "mac": MAC_A, "rate": 44100, "codec": "SBC"}]}
        service._sync_startup_state()
        assert service.state_machine.get_status()["link"] == state_mod.LINK_CONNECTED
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
        assert sm.get_status()["link"] == state_mod.LINK_CONNECTED


class TestGetStatusWrapsPumpState:
    def test_additive_keys_over_the_state_machine_status(self, tmp_path):
        service, _ = _make_service(tmp_path)
        base = set(service.state_machine.get_status())
        assert set(service._get_status()) == base | {
            "pump_source_active", "loopback_held", "loopback_locked_out",
            "adapter_blocked", "adapter_refused", "version",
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
        assert service._get_status()["version"] == proto_mod.BLUETOOTH_SERVICE_VERSION == "0.7.2"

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
        self.unusable = 0         # attempts left that find only a mini-UART radio
        self.powered_unusable: list = []
        self.power_off_faults = 0  # attempts left whose power-off is refused
        self.refused_offs: list = []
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
        if self.unusable:
            self.unusable -= 1
            result = bluez_mod.BluezAdapterUnusable(
                proto_mod.ADAPTER_REFUSED_MINI_UART,
                "Only the built-in radio on the mini UART was found")
        elif self.no_adapter:
            self.no_adapter -= 1
            result = bluez_mod.BluezUnavailable("No BlueZ adapter found")
        self._step("find", on_found, on_error, result)

    def unusable_powered(self) -> list:
        return list(self.powered_unusable)

    def power_off_async(self, path, on_done, on_error) -> None:
        result = ()
        if self.power_off_faults:
            self.power_off_faults -= 1
            result = RuntimeError("org.bluez.Error.Failed")
        self._step("power_off", on_done, on_error, result)

    def power_off_refused(self, path, error) -> None:
        self.refused_offs.append((path, error))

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
HCI0 = "/org/bluez/hci0"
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
    service._ops = state_mod.BluetoothOps()
    service.state_machine = state_mod.BluetoothStateMachine(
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

    def test_a_mini_uart_radio_alone_is_refused_powered_off_and_nothing_attaches(
            self, tmp_path, monkeypatch, caplog):
        service, created = _bare_service(tmp_path, monkeypatch, unusable=1, powered_unusable=[HCI0])
        with caplog.at_level("WARNING", logger="root"):
            service._attach.begin()
        client = created[0]
        assert client.steps == ["owner", "find", "power_off"]
        assert service._attach.state == attach_mod.ATTACH_ABSENT
        status = service._get_status()
        assert status["adapter_present"] is False
        assert status["adapter_blocked"] is False
        assert status["adapter_refused"] == "mini_uart"
        assert any("BlueZ adapter not available yet (Only the built-in radio on the mini UART was found)"
                   in r.getMessage() for r in caplog.records)

    def test_a_refused_power_off_still_ends_refused(self, tmp_path, monkeypatch):
        service, created = _bare_service(
            tmp_path, monkeypatch, unusable=1, powered_unusable=[HCI0], power_off_faults=1)
        service._attach.begin()
        client = created[0]
        assert client.steps == ["owner", "find", "power_off"]
        status = service._get_status()
        assert (status["adapter_present"], status["adapter_blocked"]) == (False, False)
        assert status["adapter_refused"] == "mini_uart"
        assert len(client.refused_offs) == 1

    def test_a_radio_powered_back_on_is_powered_off_again_when_announced(
            self, tmp_path, monkeypatch):
        service, created = _bare_service(tmp_path, monkeypatch, unusable=2, powered_unusable=[HCI0])
        service._attach.begin()
        client = created[0]
        client.announce()
        assert client.steps == ["owner", "find", "power_off"] * 2
        assert service._attach.state == attach_mod.ATTACH_ABSENT
        assert service._get_status()["adapter_refused"] == "mini_uart"

    def test_a_radio_already_off_is_not_written(self, tmp_path, monkeypatch):
        service, created = _bare_service(tmp_path, monkeypatch, unusable=1)
        service._attach.begin()
        assert created[0].steps == ["owner", "find"]

    def test_a_usb_adapter_plugged_in_later_attaches_at_once(self, tmp_path, monkeypatch):
        service, created = _bare_service(tmp_path, monkeypatch, unusable=1)
        service._attach.begin()
        client = created[0]
        client.announce()
        assert client.steps == ["owner", "find"] + ATTACH_STEPS
        assert service._attach.state == attach_mod.ATTACH_ATTACHED
        status = service._get_status()
        assert status["adapter_present"] is True
        assert status["adapter_refused"] is None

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
    for name in ("bluetooth_service.py", "bluetooth_state.py"):
        text = (REPO_ROOT / "platform" / name).read_text(encoding="utf-8")
        for gone in ("MODE_SCANNING", "MODE_PAIRING", "PAIR_STATE_", "start_pairing",
                     "get_scan_results", "SCAN_WINDOW_SECONDS"):
            assert gone not in text, (name, gone)


def test_the_service_reaches_the_source_machine_only_through_the_state_machine():
    text = (REPO_ROOT / "platform" / "bluetooth_service.py").read_text(encoding="utf-8")
    for gone in ("state_machine.source", "_transports", "_active_transport", "source_mod"):
        assert gone not in text


def test_the_service_has_no_attach_flags_left():
    text = (REPO_ROOT / "platform" / "bluetooth_service.py").read_text(encoding="utf-8")
    for gone in ("_bluez_ready", "_subscribed", "_last_adapter_retry", "_adapter_blocked",
                 "_try_connect_bluez", "_maybe_retry_adapter", "_register_agent",
                 "adapter_present=%s"):
        assert gone not in text, gone


def test_only_the_service_imports_state_and_attach_and_nothing_imports_the_service():
    importers: dict = {}
    for path in sorted((REPO_ROOT / "platform").glob("bluetooth_*.py")):
        text = path.read_text(encoding="utf-8")
        for module in ("bluetooth_service", "bluetooth_state", "bluetooth_attach"):
            if re.search(rf"^\s*(?:import|from)\s+{module}\b", text, re.M):
                importers.setdefault(module, []).append(path.name)
    assert importers == {"bluetooth_state": ["bluetooth_service.py"],
                         "bluetooth_attach": ["bluetooth_service.py"]}
