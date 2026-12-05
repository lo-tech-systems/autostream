"""Shared fakes for the Bluetooth daemon's tests: a recording
BluetoothOps, a recording pump, a BlueZ client that answers only when the
test says, and the helpers that build a state machine over them. The clock
is _bluetooth_ring's FakeClock."""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform",):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

import bluetooth_state as state_mod  # noqa: E402
from _bluetooth_ring import FakeClock  # noqa: E402

MAC_A = "AA:BB:CC:DD:EE:01"
MAC_B = "AA:BB:CC:DD:EE:02"
MAC_C = "AA:BB:CC:DD:EE:03"

CLOSED_WRITES = [("Discoverable", False), ("Pairable", False), ("Connectable", True)]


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


def _write_paired(tmp_path, mac, name="Paired One"):
    (tmp_path / "bluetooth.json").write_text(
        json.dumps({"paired_mac": mac, "name": name, "paired_at": 1.0}), encoding="utf-8")


def _make_machine(tmp_path, ops=None, clock=None, paired=None, pump=None):
    ops = ops or FakeOps()
    clock = clock or FakeClock(start=1000.0)
    if paired:
        _write_paired(tmp_path, paired)
    machine = state_mod.BluetoothStateMachine(
        ops=ops, state_path=str(tmp_path / "bluetooth.json"), clock=clock,
        hostname=lambda: "test-appliance",
    )
    machine.attach_pump(pump or FakePump())
    return machine, ops, clock


def _open(machine, ops):
    assert machine.window_start() is None
    ops.calls.clear()
    ops.adapter_writes.clear()
