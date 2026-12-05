"""Tests for platform/bluetooth_bluez.py's pure, dbus-free helpers --
adapter bus classification / USB-over-onboard preference, and the radios on
the mini UART the daemon leaves alone.

The adapter checks read fake sysfs trees (tests/_hci_sysfs.py); no dbus/gi
dependency, so this file runs on any Python (dev machines, the WSL test
runner) exactly like the rest of this module's helpers.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform", REPO_ROOT / "tests"):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

import bluetooth_bluez as bluez_mod  # noqa: E402
import bluetooth_protocol as proto_mod  # noqa: E402
from _hci_sysfs import MINI_UART, PL011, USB, build_sysfs  # noqa: E402

USB_HCI0 = "/org/bluez/hci0"


@pytest.fixture(autouse=True)
def _no_host_sysfs(monkeypatch):
    monkeypatch.setattr(bluez_mod, "_DEFAULT_SYSFS_ROOT", "/nonexistent/autostream-test-sysfs")


def _tree(tmp_path, adapters: dict) -> str:
    return build_sysfs(tmp_path / "sys", adapters)


class TestAdapterKindForPath:
    def test_usb_path_classified_as_usb(self, tmp_path):
        root = _tree(tmp_path, {"hci0": USB})
        assert bluez_mod.adapter_kind_for_path(USB_HCI0, root) == "usb"

    def test_platform_path_classified_as_onboard(self, tmp_path):
        root = _tree(tmp_path, {"hci0": PL011})
        assert bluez_mod.adapter_kind_for_path(USB_HCI0, root) == "onboard"

    def test_mini_uart_classified_as_onboard(self, tmp_path):
        root = _tree(tmp_path, {"hci0": MINI_UART})
        assert bluez_mod.adapter_kind_for_path(USB_HCI0, root) == "onboard"

    def test_missing_sysfs_entry_classified_as_unknown(self, tmp_path):
        root = _tree(tmp_path, {})
        assert bluez_mod.adapter_kind_for_path(USB_HCI0, root) == "unknown"

    def test_a_missing_root_is_unknown(self, tmp_path):
        assert bluez_mod.adapter_kind_for_path(USB_HCI0, str(tmp_path / "absent")) == "unknown"

    def test_uppercase_usb_in_path_still_matched(self, tmp_path):
        root = _tree(tmp_path, {"hci0": ("platform/USB3/3-1/3-1:1.0", {}, False)})
        assert bluez_mod.adapter_kind_for_path(USB_HCI0, root) == "usb"

    def test_default_root_used_when_none_given(self):
        """No root supplied -> the module's default root, which has no such
        adapter in a test environment -> unknown, never raises."""
        assert bluez_mod.adapter_kind_for_path("/org/bluez/hci99") == "unknown"


class TestChooseAdapterPath:
    def test_prefers_usb_over_onboard(self, tmp_path):
        root = _tree(tmp_path, {"hci0": PL011, "hci1": USB})
        chosen = bluez_mod.choose_adapter_path(["/org/bluez/hci0", "/org/bluez/hci1"], root)
        assert chosen == "/org/bluez/hci1"

    def test_prefers_usb_regardless_of_list_order(self, tmp_path):
        root = _tree(tmp_path, {"hci0": USB, "hci1": PL011})
        chosen = bluez_mod.choose_adapter_path(["/org/bluez/hci1", "/org/bluez/hci0"], root)
        assert chosen == "/org/bluez/hci0"

    def test_single_onboard_adapter_falls_back_to_it(self, tmp_path):
        root = _tree(tmp_path, {"hci0": PL011})
        chosen = bluez_mod.choose_adapter_path(["/org/bluez/hci0"], root)
        assert chosen == "/org/bluez/hci0"

    def test_single_usb_adapter_returned(self, tmp_path):
        root = _tree(tmp_path, {"hci0": USB})
        chosen = bluez_mod.choose_adapter_path(["/org/bluez/hci0"], root)
        assert chosen == "/org/bluez/hci0"

    def test_no_adapters_returns_none(self, tmp_path):
        assert bluez_mod.choose_adapter_path([], _tree(tmp_path, {})) is None

    def test_two_unknown_kind_adapters_falls_back_to_first(self, tmp_path):
        root = _tree(tmp_path, {})  # neither resolves -> both "unknown"
        chosen = bluez_mod.choose_adapter_path(["/org/bluez/hci0", "/org/bluez/hci1"], root)
        assert chosen == "/org/bluez/hci0"

    def test_a_single_mini_uart_adapter_is_never_chosen(self, tmp_path):
        root = _tree(tmp_path, {"hci0": MINI_UART})
        assert bluez_mod.choose_adapter_path(["/org/bluez/hci0"], root) is None

    def test_a_pl011_adapter_is_chosen_over_a_mini_uart_one(self, tmp_path):
        root = _tree(tmp_path, {"hci0": MINI_UART, "hci1": PL011})
        chosen = bluez_mod.choose_adapter_path(["/org/bluez/hci0", "/org/bluez/hci1"], root)
        assert chosen == "/org/bluez/hci1"


class _Bus:
    """A system bus that records what the client asks of it."""

    def __init__(self) -> None:
        self.calls: list = []
        self.objects: list = []
        self.watches: list = []

    def call_async(self, bus_name, path, interface, method, signature, args,
                   reply_handler, error_handler, timeout=None):
        self.calls.append({"to": (bus_name, path, interface, method, signature, tuple(args)),
                           "reply": reply_handler, "error": error_handler, "timeout": timeout})

    def get_object(self, bus_name, path):
        self.objects.append((bus_name, path))
        return (bus_name, path)

    def watch_name_owner(self, bus_name, callback):
        self.watches.append((bus_name, callback))


BUS_DAEMON = ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus")


def _bus_client():
    client = bluez_mod.BluezClient()
    client._bus = _Bus()
    return client


class TestBluezNameOnTheBus:
    def test_open_bus_watches_bluez_name(self, monkeypatch):
        bus = _Bus()
        monkeypatch.setattr(bluez_mod, "_import_dbus",
                            lambda: type("D", (), {"SystemBus": staticmethod(lambda: bus)}))
        client = bluez_mod.BluezClient()
        client.open_bus()
        assert client._bus is bus
        assert [name for name, _callback in bus.watches] == ["org.bluez"]

    def test_the_owner_is_asked_of_the_bus_daemon_and_recorded(self):
        client = _bus_client()
        seen: list = []
        client.bluez_owner_async(seen.append, seen.append)
        call = client._bus.calls[0]
        assert call["to"] == BUS_DAEMON + ("GetNameOwner", "s", ("org.bluez",))
        assert call["timeout"] == bluez_mod.DEFAULT_CALL_TIMEOUT
        call["reply"](":1.5")
        assert seen == [":1.5"] and client._owner == ":1.5"

    def test_nobody_owning_bluez_is_an_answer_not_an_error(self):
        client = _bus_client()
        seen: list = []
        client.bluez_owner_async(seen.append, lambda e: seen.append(("error", e)))
        client._bus.calls[0]["error"](RuntimeError(
            "org.freedesktop.DBus.Error.NameHasNoOwner: Could not get owner of name 'org.bluez'"))
        assert seen == [""]

    def test_other_owner_query_errors_are_errors(self):
        client = _bus_client()
        errors: list = []
        client.bluez_owner_async(lambda owner: None, errors.append)
        error = RuntimeError("org.freedesktop.DBus.Error.NoReply")
        client._bus.calls[0]["error"](error)
        assert errors == [error]

    def test_starting_bluez_asks_the_bus_daemon_without_waiting(self):
        client = _bus_client()
        seen: list = []
        client.start_bluez_async(lambda: seen.append("started"), seen.append)
        call = client._bus.calls[0]
        assert call["to"] == BUS_DAEMON + ("StartServiceByName", "su", ("org.bluez", 0))
        assert call["timeout"] == bluez_mod.DEFAULT_START_TIMEOUT == 25.0
        call["reply"](1)
        assert seen == ["started"]

    def test_proxies_go_to_the_owner_never_to_the_name(self):
        client = _bus_client()
        with pytest.raises(bluez_mod.BluezUnavailable):
            client._object("/")
        assert client._bus.objects == []
        client._owner_is(":1.5")
        client._object("/org/bluez/hci0")
        assert client._bus.objects == [(":1.5", "/org/bluez/hci0")]


class _BusBool(int):
    """The bus's boolean as ``_plain`` leaves it: an int subclass."""


class TestFindingTheAdapter:
    OBJECTS = {
        "/org/bluez/hci0": {bluez_mod.ADAPTER_IFACE: {}},
        "/org/bluez/hci1": {bluez_mod.ADAPTER_IFACE: {}},
    }

    def _client(self, tmp_path, adapters=None):
        root = _tree(tmp_path, adapters if adapters is not None else {"hci0": PL011, "hci1": USB})
        client = bluez_mod.BluezClient(sysfs_root=root)
        manager = _FakeAsyncObjectManager()
        client._object_manager = lambda: manager
        return client, manager

    def _find(self, client, manager, objects):
        found, errors = [], []
        client.find_adapter_async(lambda: found.append(True), errors.append)
        manager.calls["GetManagedObjects"]["reply_handler"](objects)
        return found, errors

    def test_adapter_kind_none_before_an_adapter_is_in_use(self):
        assert bluez_mod.BluezClient().adapter_kind is None

    def test_a_usb_adapter_is_found_but_in_use_only_when_used(self, tmp_path, caplog):
        client, manager = self._client(tmp_path)
        found, errors = [], []
        client.find_adapter_async(lambda: found.append(True), errors.append)
        with caplog.at_level("INFO"):
            manager.calls["GetManagedObjects"]["reply_handler"](self.OBJECTS)
        assert found == [True] and errors == []
        assert client.adapter_present is False and client.adapter_kind is None
        assert "Using BlueZ adapter at /org/bluez/hci1 (kind=usb)" in [
            r.getMessage() for r in caplog.records]
        client.use_found_adapter()
        assert client.adapter_present is True and client.adapter_kind == "usb"
        assert client._adapter_path == "/org/bluez/hci1" and client._found_path is None

    def test_no_adapter_is_unavailable(self, tmp_path):
        client, manager = self._client(tmp_path)
        found, errors = [], []
        client.find_adapter_async(lambda: found.append(True), errors.append)
        manager.calls["GetManagedObjects"]["reply_handler"]({})
        assert found == []
        assert isinstance(errors[0], bluez_mod.BluezUnavailable)
        assert str(errors[0]) == "No BlueZ adapter found"

    def test_only_a_mini_uart_radio_is_unusable(self, tmp_path):
        client, manager = self._client(tmp_path, {"hci0": MINI_UART})
        found, errors = self._find(client, manager, {"/org/bluez/hci0": {bluez_mod.ADAPTER_IFACE: {}}})
        assert found == []
        assert isinstance(errors[0], bluez_mod.BluezAdapterUnusable)
        assert isinstance(errors[0], bluez_mod.BluezUnavailable)
        assert errors[0].reason == "mini_uart"
        assert str(errors[0]) == "Only the built-in radio on the mini UART was found"
        assert client._found_path is None

    def test_a_usb_adapter_beside_a_mini_uart_radio_is_used(self, tmp_path, caplog):
        client, manager = self._client(tmp_path, {"hci0": MINI_UART, "hci1": USB})
        with caplog.at_level("INFO"):
            found, errors = self._find(client, manager, self.OBJECTS)
        assert found == [True] and errors == []
        assert "Using BlueZ adapter at /org/bluez/hci1 (kind=usb)" in [
            r.getMessage() for r in caplog.records]

    def test_the_find_notes_powered_radios_on_the_mini_uart(self, tmp_path):
        client, manager = self._client(tmp_path, {"hci0": MINI_UART, "hci1": USB})
        objects = {
            "/org/bluez/hci0": {bluez_mod.ADAPTER_IFACE: {"Powered": True}},
            "/org/bluez/hci1": {bluez_mod.ADAPTER_IFACE: {"Powered": False}},
        }
        found, _errors = self._find(client, manager, objects)
        assert found == [True]
        assert client.unusable_powered() == ["/org/bluez/hci0"]

    def test_a_mini_uart_radio_already_off_is_not_noted(self, tmp_path):
        client, manager = self._client(tmp_path, {"hci0": MINI_UART})
        _found, errors = self._find(
            client, manager, {"/org/bluez/hci0": {bluez_mod.ADAPTER_IFACE: {"Powered": False}}})
        assert isinstance(errors[0], bluez_mod.BluezAdapterUnusable)
        assert client.unusable_powered() == []

    def test_a_powered_mini_uart_radio_alone_is_noted(self, tmp_path):
        client, manager = self._client(tmp_path, {"hci0": MINI_UART})
        _found, errors = self._find(
            client, manager, {"/org/bluez/hci0": {bluez_mod.ADAPTER_IFACE: {"Powered": True}}})
        assert isinstance(errors[0], bluez_mod.BluezAdapterUnusable)
        assert client.unusable_powered() == ["/org/bluez/hci0"]

    def test_a_powered_flag_as_the_bus_sends_it_is_noted(self, tmp_path):
        client, manager = self._client(tmp_path, {"hci0": MINI_UART})
        self._find(client, manager,
                   {"/org/bluez/hci0": {bluez_mod.ADAPTER_IFACE: {"Powered": _BusBool(1)}}})
        assert client.unusable_powered() == ["/org/bluez/hci0"]
        self._find(client, manager,
                   {"/org/bluez/hci0": {bluez_mod.ADAPTER_IFACE: {"Powered": _BusBool(0)}}})
        assert client.unusable_powered() == []

    def test_power_on_sets_powered_on_the_found_adapter(self):
        client = bluez_mod.BluezClient()
        client._found_path = "/org/bluez/hci1"
        props, paths = _FakeAsyncPropsIface(), []
        client._props_iface = lambda path: (paths.append(path), props)[1]
        client.power_on_async(lambda: None, lambda e: None)
        assert paths == ["/org/bluez/hci1"]
        call = props.calls["Set"]
        assert (call["iface"], call["prop"], call["value"]) == (bluez_mod.ADAPTER_IFACE, "Powered", True)
        assert call["timeout"] == bluez_mod.DEFAULT_CALL_TIMEOUT

    def test_power_on_with_nothing_found_raises_at_once(self):
        with pytest.raises(bluez_mod.BluezUnavailable):
            bluez_mod.BluezClient().power_on_async(lambda: None, lambda e: None)


class _FakeAgentManager:
    def __init__(self) -> None:
        self.calls: list = []

    def RegisterAgent(self, path, capability, reply_handler=None, error_handler=None, timeout=None):
        self.calls.append(("RegisterAgent", (path, capability), reply_handler, error_handler, timeout))

    def RequestDefaultAgent(self, path, reply_handler=None, error_handler=None, timeout=None):
        self.calls.append(("RequestDefaultAgent", (path,), reply_handler, error_handler, timeout))


class TestAgentRegistration:
    def _client(self):
        client = bluez_mod.BluezClient()
        manager = _FakeAgentManager()
        client._agent_manager = lambda: manager
        return client, manager

    def test_register_passes_path_and_capability(self):
        client, manager = self._client()
        done: list = []
        client.register_agent_async("/agent", "DisplayYesNo", lambda: done.append(True), done.append)
        name, args, reply, _error, timeout = manager.calls[0]
        assert (name, args, timeout) == ("RegisterAgent", ("/agent", "DisplayYesNo"),
                                         bluez_mod.DEFAULT_CALL_TIMEOUT)
        reply()
        assert done == [True]

    def test_already_registered_is_success_and_other_errors_are_errors(self):
        client, manager = self._client()
        done: list = []
        client.register_agent_async("/agent", "DisplayYesNo", lambda: done.append(True), done.append)
        manager.calls[0][3](RuntimeError("org.bluez.Error.AlreadyExists: Already Exists"))
        error = RuntimeError("org.bluez.Error.InvalidArguments")
        client.register_agent_async("/agent", "DisplayYesNo", lambda: done.append(True), done.append)
        manager.calls[1][3](error)
        assert done == [True, error]

    def test_request_default_passes_the_path(self):
        client, manager = self._client()
        done: list = []
        client.request_default_agent_async("/agent", lambda: done.append(True), done.append)
        name, args, reply, _error, timeout = manager.calls[0]
        assert (name, args, timeout) == ("RequestDefaultAgent", ("/agent",),
                                         bluez_mod.DEFAULT_CALL_TIMEOUT)
        reply()
        assert done == [True]


MAC_A = "AA:BB:CC:DD:EE:01"
MAC_B = "AA:BB:CC:DD:EE:02"
MAC_C = "AA:BB:CC:DD:EE:03"


class _FakeDbusExceptionsModule:
    class DBusException(Exception):
        pass


class _FakeDbusModuleForRemove:
    exceptions = _FakeDbusExceptionsModule


class TestStaleDevicePaths:
    """The pure reduction of a GetManagedObjects reply to the Device1 paths
    the cache purge (``bonded=False``) and the bond sweep (``bonded=True``)
    remove."""

    @staticmethod
    def _device_object(mac: str, paired: bool = False) -> dict:
        return {bluez_mod.DEVICE_IFACE: {"Address": mac, "Paired": paired}}

    def test_removes_unpaired_devices_not_in_keep_set(self):
        objects = {
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01": self._device_object(MAC_A),
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02": self._device_object(MAC_B),
        }
        assert bluez_mod.stale_device_paths(objects, set(), bonded=False) == [
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01",
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02",
        ]

    def test_keeps_macs_in_keep_set(self):
        objects = {
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01": self._device_object(MAC_A),
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02": self._device_object(MAC_B),
        }
        assert bluez_mod.stale_device_paths(objects, {MAC_A}, bonded=False) == [
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02"]

    def test_keeps_paired_devices_when_purging_the_cache(self):
        objects = {
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01": self._device_object(MAC_A, paired=True),
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_03": self._device_object(MAC_C),
        }
        assert bluez_mod.stale_device_paths(objects, set(), bonded=False) == [
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_03"]

    def test_ignores_non_device_objects(self):
        objects = {
            "/org/bluez/hci0": {bluez_mod.ADAPTER_IFACE: {}},
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01": self._device_object(MAC_A),
        }
        assert bluez_mod.stale_device_paths(objects, set(), bonded=False) == [
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01"]

    def test_empty_when_no_devices(self):
        assert bluez_mod.stale_device_paths({}, set(), bonded=False) == []

    def test_a_missing_keep_set_keeps_nothing(self):
        objects = {"/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01": self._device_object(MAC_A)}
        assert bluez_mod.stale_device_paths(objects, None, bonded=False) == [
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01"]

    def test_the_sweep_takes_bonds_except_the_kept_mac_and_leaves_unbonded_alone(self):
        objects = {
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01": self._device_object(MAC_A, paired=True),
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02": self._device_object(MAC_B, paired=True),
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_03": self._device_object(MAC_C, paired=False),
        }
        assert bluez_mod.stale_device_paths(objects, {MAC_A}, bonded=True) == [
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02"]


# ---------------------------------------------------------------------------
# decode_transport_codec() / transport_codec_and_rate(): pure A2DP
# Codec/Configuration decoding, no dbus involved.
# ---------------------------------------------------------------------------

class _FakeAsyncDeviceIface:
    """Records the reply_handler/error_handler/timeout kwargs each async
    method call receives, standing in for a dbus.Interface proxy."""

    def __init__(self) -> None:
        self.calls: dict = {}

    def _record(self, method_name, timeout, **kwargs):
        self.calls[method_name] = {"timeout": timeout, **kwargs}

    def Pair(self, reply_handler=None, error_handler=None, timeout=None):
        self._record("Pair", timeout, reply_handler=reply_handler, error_handler=error_handler)

    def Connect(self, reply_handler=None, error_handler=None, timeout=None):
        self._record("Connect", timeout, reply_handler=reply_handler, error_handler=error_handler)

    def Disconnect(self, reply_handler=None, error_handler=None, timeout=None):
        self._record("Disconnect", timeout, reply_handler=reply_handler, error_handler=error_handler)


class _FakeAsyncPropsIface:
    def __init__(self) -> None:
        self.calls: dict = {}

    def Set(self, iface, prop, value, reply_handler=None, error_handler=None, timeout=None):
        self.calls["Set"] = {
            "iface": iface, "prop": prop, "value": value, "timeout": timeout,
            "reply_handler": reply_handler, "error_handler": error_handler,
        }

    def Get(self, iface, prop, reply_handler=None, error_handler=None, timeout=None):
        self.calls["Get"] = {
            "iface": iface, "prop": prop, "timeout": timeout,
            "reply_handler": reply_handler, "error_handler": error_handler,
        }


class _FakeAsyncAdapterIface:
    def __init__(self) -> None:
        self.calls: dict = {}

    def RemoveDevice(self, path, reply_handler=None, error_handler=None, timeout=None):
        self.calls["RemoveDevice"] = {
            "path": path, "timeout": timeout,
            "reply_handler": reply_handler, "error_handler": error_handler,
        }

    def StartDiscovery(self, reply_handler=None, error_handler=None, timeout=None):
        self.calls["StartDiscovery"] = {
            "timeout": timeout, "reply_handler": reply_handler, "error_handler": error_handler,
        }

    def StopDiscovery(self, reply_handler=None, error_handler=None, timeout=None):
        self.calls["StopDiscovery"] = {
            "timeout": timeout, "reply_handler": reply_handler, "error_handler": error_handler,
        }


class _FakeAsyncObjectManager:
    def __init__(self) -> None:
        self.calls: dict = {}

    def GetManagedObjects(self, dbus_interface=None, reply_handler=None, error_handler=None,
                          timeout=None):
        self.calls["GetManagedObjects"] = {
            "dbus_interface": dbus_interface, "timeout": timeout,
            "reply_handler": reply_handler, "error_handler": error_handler,
        }


class TestAsyncDeviceOps:
    """pair_async/connect_async/disconnect_async/set_trusted_async/
    remove_device_async/is_connected_async: verify each passes
    reply_handler=/error_handler=/an explicit timeout through to the
    underlying dbus interface object, and that remove and is_connected
    treat DoesNotExist as success and not-connected, not as an error."""

    def _client(self):
        client = bluez_mod.BluezClient()
        client._dbus = _FakeDbusModuleForRemove
        client._adapter_path = "/org/bluez/hci0"
        return client

    def test_pair_async_passes_handlers_and_default_timeout(self):
        client = self._client()
        fake_iface = _FakeAsyncDeviceIface()
        client._device_iface = lambda mac: fake_iface

        seen = []
        client.pair_async(MAC_A, lambda: seen.append("ok"), lambda e: seen.append(e))
        call = fake_iface.calls["Pair"]
        assert call["timeout"] == bluez_mod.DEFAULT_PAIR_TIMEOUT
        call["reply_handler"]()
        assert seen == ["ok"]

    def test_connect_async_passes_handlers_and_timeout(self):
        client = self._client()
        fake_iface = _FakeAsyncDeviceIface()
        client._device_iface = lambda mac: fake_iface

        errors = []
        client.connect_async(MAC_A, lambda: None, lambda e: errors.append(e), timeout=5.0)
        call = fake_iface.calls["Connect"]
        assert call["timeout"] == 5.0
        call["error_handler"](Exception("boom"))
        assert len(errors) == 1

    def test_disconnect_async_passes_handlers_and_default_timeout(self):
        client = self._client()
        fake_iface = _FakeAsyncDeviceIface()
        client._device_iface = lambda mac: fake_iface

        client.disconnect_async(MAC_A, lambda: None, lambda e: None)
        assert fake_iface.calls["Disconnect"]["timeout"] == bluez_mod.DEFAULT_CONNECT_TIMEOUT

    def test_set_trusted_async_passes_value_and_timeout(self):
        client = self._client()
        fake_props = _FakeAsyncPropsIface()
        client._props_iface = lambda path: fake_props

        client.set_trusted_async(MAC_A, True, lambda: None, lambda e: None)
        call = fake_props.calls["Set"]
        assert call["iface"] == bluez_mod.DEVICE_IFACE
        assert call["prop"] == "Trusted"
        assert call["value"] is True
        assert call["timeout"] == bluez_mod.DEFAULT_CALL_TIMEOUT

    def test_remove_device_async_success(self):
        client = self._client()
        fake_adapter = _FakeAsyncAdapterIface()
        client._adapter_iface = lambda: fake_adapter

        seen = []
        client.remove_device_async(MAC_A, lambda: seen.append("ok"), lambda e: seen.append(e))
        call = fake_adapter.calls["RemoveDevice"]
        assert call["timeout"] == bluez_mod.DEFAULT_CALL_TIMEOUT
        call["reply_handler"]()
        assert seen == ["ok"]

    def test_remove_device_async_does_not_exist_reports_success_not_error(self):
        client = self._client()
        fake_adapter = _FakeAsyncAdapterIface()
        client._adapter_iface = lambda: fake_adapter

        seen = []
        client.remove_device_async(MAC_A, lambda: seen.append("ok"), lambda e: seen.append(("err", e)))
        call = fake_adapter.calls["RemoveDevice"]
        call["error_handler"](_FakeDbusExceptionsModule.DBusException(
            "org.bluez.Error.DoesNotExist: Does Not Exist"
        ))
        assert seen == ["ok"]

    def test_remove_device_async_other_error_reports_error(self):
        client = self._client()
        fake_adapter = _FakeAsyncAdapterIface()
        client._adapter_iface = lambda: fake_adapter

        seen = []
        client.remove_device_async(MAC_A, lambda: seen.append("ok"), lambda e: seen.append(("err", e)))
        call = fake_adapter.calls["RemoveDevice"]
        call["error_handler"](_FakeDbusExceptionsModule.DBusException("org.bluez.Error.Failed"))
        assert len(seen) == 1 and seen[0][0] == "err"

    def test_is_connected_async_reports_bool_value(self):
        client = self._client()
        fake_props = _FakeAsyncPropsIface()
        client._props_iface = lambda path: fake_props

        seen = []
        client.is_connected_async(MAC_A, lambda v: seen.append(v), lambda e: None)
        call = fake_props.calls["Get"]
        assert call["iface"] == bluez_mod.DEVICE_IFACE
        assert call["prop"] == "Connected"
        assert call["timeout"] == bluez_mod.DEFAULT_CALL_TIMEOUT
        call["reply_handler"](True)
        assert seen == [True]

    def test_is_connected_async_does_not_exist_reports_false_not_error(self):
        client = self._client()
        fake_props = _FakeAsyncPropsIface()
        client._props_iface = lambda path: fake_props

        seen = []
        errors = []
        client.is_connected_async(MAC_A, lambda v: seen.append(v), lambda e: errors.append(e))
        call = fake_props.calls["Get"]
        call["error_handler"](_FakeDbusExceptionsModule.DBusException(
            "org.bluez.Error.DoesNotExist"
        ))
        assert seen == [False]
        assert errors == []

    def test_is_connected_async_other_error_reports_error(self):
        client = self._client()
        fake_props = _FakeAsyncPropsIface()
        client._props_iface = lambda path: fake_props

        seen = []
        errors = []
        client.is_connected_async(MAC_A, lambda v: seen.append(v), lambda e: errors.append(e))
        call = fake_props.calls["Get"]
        call["error_handler"](_FakeDbusExceptionsModule.DBusException("org.bluez.Error.Failed"))
        assert seen == []
        assert len(errors) == 1


class TestDecodeTransportCodec:
    def test_sbc_44_1khz_joint_stereo(self):
        result = bluez_mod.decode_transport_codec(0x00, bytes([0x21]))
        assert result == {"codec": "SBC", "sample_rate": 44100, "channel_mode": "joint_stereo"}

    def test_sbc_48khz_stereo(self):
        result = bluez_mod.decode_transport_codec(0x00, bytes([0x12]))
        assert result == {"codec": "SBC", "sample_rate": 48000, "channel_mode": "stereo"}

    def test_sbc_16khz_mono(self):
        result = bluez_mod.decode_transport_codec(0x00, bytes([0x88]))
        assert result["sample_rate"] == 16000
        assert result["channel_mode"] == "mono"

    def test_sbc_32khz_dual(self):
        result = bluez_mod.decode_transport_codec(0x00, bytes([0x44]))
        assert result["sample_rate"] == 32000
        assert result["channel_mode"] == "dual"

    def test_mpeg_codec_byte(self):
        result = bluez_mod.decode_transport_codec(0x01, bytes([0x00]))
        assert result["codec"] == "MPEG-1/2"
        assert result["sample_rate"] is None

    def test_aac_codec_byte(self):
        result = bluez_mod.decode_transport_codec(0x02, bytes([0x00]))
        assert result["codec"] == "AAC"
        assert result["sample_rate"] is None

    def test_vendor_codec_byte(self):
        result = bluez_mod.decode_transport_codec(0xFF, bytes([0x00]))
        assert result["codec"] == "Vendor"
        assert result["sample_rate"] is None

    def test_unknown_codec_byte_renders_hex(self):
        result = bluez_mod.decode_transport_codec(0x05, bytes([0x00]))
        assert result["codec"] == "Unknown (0x05)"

    def test_empty_configuration_blob_does_not_raise(self):
        result = bluez_mod.decode_transport_codec(0x00, b"")
        assert result == {"codec": "SBC", "sample_rate": None, "channel_mode": None}

    def test_none_configuration_blob_does_not_raise(self):
        result = bluez_mod.decode_transport_codec(0x00, None)
        assert result["sample_rate"] is None

    def test_garbage_configuration_blob_does_not_raise(self):
        result = bluez_mod.decode_transport_codec(0x00, "not-bytes")
        assert result["sample_rate"] is None

    def test_none_codec_byte_does_not_raise(self):
        result = bluez_mod.decode_transport_codec(None, bytes([0x21]))
        assert result["codec"] == "Unknown"
        assert result["sample_rate"] is None

    def test_list_of_ints_accepted_as_configuration(self):
        """dbus.Array/_plain() conversion yields a plain list of ints, not a
        bytes object -- the decoder must accept either."""
        result = bluez_mod.decode_transport_codec(0x00, [0x21])
        assert result["sample_rate"] == 44100


class TestTransportCodecAndRate:
    def test_configuration_decode_wins_over_rate_property(self):
        props = {"Codec": 0x00, "Configuration": [0x21], "Rate": 48000}
        result = bluez_mod.transport_codec_and_rate(props)
        assert result == {"codec": "SBC", "sample_rate": 44100}

    def test_falls_back_to_rate_property_when_configuration_undecodable(self):
        props = {"Codec": 0xFF, "Configuration": [0x00], "Rate": 44100}
        result = bluez_mod.transport_codec_and_rate(props)
        assert result == {"codec": "Vendor", "sample_rate": 44100}

    def test_no_codec_property_falls_back_to_rate_only(self):
        props = {"Rate": 44100}
        result = bluez_mod.transport_codec_and_rate(props)
        assert result == {"codec": None, "sample_rate": 44100}

    def test_nothing_determinable_returns_none_none(self):
        assert bluez_mod.transport_codec_and_rate({}) == {"codec": None, "sample_rate": None}


# ---------------------------------------------------------------------------
# Adapter property writes, names, and signal routing.
# ---------------------------------------------------------------------------

class _Boxed:
    def __init__(self, kind, value):
        self.kind, self.value = kind, value

    def __eq__(self, other):
        return isinstance(other, _Boxed) and (self.kind, self.value) == (other.kind, other.value)


class _FakeDbusBoxing(_FakeDbusModuleForRemove):
    String = staticmethod(lambda v: _Boxed("s", v))
    Boolean = staticmethod(lambda v: _Boxed("b", v))
    UInt32 = staticmethod(lambda v: _Boxed("u", v))


class _RecordingProps:
    def __init__(self):
        self.sets = []

    def Set(self, iface, prop, value, timeout=None):
        self.sets.append((iface, prop, value))


class TestSetAdapterProperty:
    def _client(self):
        client = bluez_mod.BluezClient()
        client._dbus = _FakeDbusBoxing
        client._adapter_path = "/org/bluez/hci0"
        props = _RecordingProps()
        client._props_iface = lambda path: props
        return client, props

    @pytest.mark.parametrize("name,value,kind", [
        ("Alias", "test-appliance", "s"), ("Discoverable", True, "b"),
        ("Pairable", False, "b"), ("Connectable", True, "b"),
        ("DiscoverableTimeout", 310, "u"), ("PairableTimeout", 310, "u"),
    ])
    def test_each_property_is_boxed_as_bluez_expects(self, name, value, kind):
        client, props = self._client()
        client.set_adapter_property(name, value)
        assert props.sets == [(bluez_mod.ADAPTER_IFACE, name, _Boxed(kind, value))]

    def test_an_unknown_property_is_refused(self):
        client, _ = self._client()
        with pytest.raises(KeyError):
            client.set_adapter_property("Powered", True)

    def test_no_adapter_raises_for_the_caller_to_tolerate(self):
        client, _ = self._client()
        client._adapter_path = None
        with pytest.raises(bluez_mod.BluezUnavailable):
            client.set_adapter_property("Pairable", False)


class TestAsyncAdapterCalls:
    """The asynchronous adapter, listing and removal calls made while the
    daemon serves: each passes its handlers and the call timeout through."""

    @staticmethod
    def _client():
        client = bluez_mod.BluezClient()
        client._dbus = _FakeDbusBoxing
        client._adapter_path = "/org/bluez/hci0"
        return client

    @pytest.mark.parametrize("name,value,kind", [
        ("Alias", "test-appliance", "s"), ("Discoverable", True, "b"),
        ("Pairable", False, "b"), ("Connectable", True, "b"),
        ("DiscoverableTimeout", 310, "u"), ("PairableTimeout", 310, "u"),
    ])
    def test_set_adapter_property_async_boxes_and_passes_handlers(self, name, value, kind):
        client = self._client()
        props = _FakeAsyncPropsIface()
        client._props_iface = lambda path: props
        seen: list = []

        client.set_adapter_property_async(name, value, lambda: seen.append("ok"), seen.append)

        call = props.calls["Set"]
        assert (call["iface"], call["prop"], call["value"]) == (
            bluez_mod.ADAPTER_IFACE, name, _Boxed(kind, value))
        assert call["timeout"] == client._call_timeout
        call["reply_handler"]()
        assert seen == ["ok"]
        call["error_handler"](RuntimeError("x"))
        assert len(seen) == 2 and isinstance(seen[1], RuntimeError)

    def test_set_adapter_property_async_without_an_adapter_raises_at_once(self):
        client = self._client()
        client._adapter_path = None
        with pytest.raises(bluez_mod.BluezUnavailable):
            client.set_adapter_property_async("Pairable", False, lambda: None, lambda e: None)

    def test_start_discovery_async_in_progress_is_success(self):
        client = self._client()
        adapter = _FakeAsyncAdapterIface()
        client._adapter_iface = lambda: adapter
        seen: list = []

        client.start_discovery_async(lambda: seen.append("ok"), seen.append)

        call = adapter.calls["StartDiscovery"]
        assert call["timeout"] == client._call_timeout
        call["error_handler"](_FakeDbusExceptionsModule.DBusException(
            "org.bluez.Error.InProgress: Operation already in progress"))
        assert seen == ["ok"]

    def test_start_discovery_async_other_errors_are_errors(self):
        client = self._client()
        adapter = _FakeAsyncAdapterIface()
        client._adapter_iface = lambda: adapter
        seen: list = []

        client.start_discovery_async(lambda: seen.append("ok"), seen.append)
        adapter.calls["StartDiscovery"]["error_handler"](
            _FakeDbusExceptionsModule.DBusException("org.bluez.Error.NotReady"))

        assert len(seen) == 1 and isinstance(seen[0], Exception)
        adapter.calls["StartDiscovery"]["reply_handler"]()
        assert seen[1] == "ok"

    @pytest.mark.parametrize("text", ["org.bluez.Error.Failed", "org.bluez.Error.NotReady"])
    def test_stop_discovery_async_failed_or_not_ready_is_success(self, text):
        client = self._client()
        adapter = _FakeAsyncAdapterIface()
        client._adapter_iface = lambda: adapter
        seen: list = []

        client.stop_discovery_async(lambda: seen.append("ok"), seen.append)

        call = adapter.calls["StopDiscovery"]
        assert call["timeout"] == client._call_timeout
        call["error_handler"](_FakeDbusExceptionsModule.DBusException(text))
        assert seen == ["ok"]

    def test_stop_discovery_async_other_errors_are_errors(self):
        client = self._client()
        adapter = _FakeAsyncAdapterIface()
        client._adapter_iface = lambda: adapter
        seen: list = []

        client.stop_discovery_async(lambda: seen.append("ok"), seen.append)
        adapter.calls["StopDiscovery"]["error_handler"](
            _FakeDbusExceptionsModule.DBusException("org.bluez.Error.AuthenticationRejected"))

        assert len(seen) == 1 and isinstance(seen[0], Exception)

    def test_stale_device_paths_async_answers_with_the_paths(self):
        client = self._client()
        manager = _FakeAsyncObjectManager()
        client._object_manager = lambda: manager
        objects = {
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01": {
                bluez_mod.DEVICE_IFACE: {"Address": MAC_A, "Paired": False}},
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02": {
                bluez_mod.DEVICE_IFACE: {"Address": MAC_B, "Paired": False}},
        }
        seen: list = []

        client.stale_device_paths_async(lambda: {MAC_A}, False, seen.append, lambda e: seen.append("err"))

        call = manager.calls["GetManagedObjects"]
        assert call["dbus_interface"] == bluez_mod.OBJECT_MANAGER_IFACE
        assert call["timeout"] == client._call_timeout
        call["reply_handler"](objects)
        assert seen == [["/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02"]]

    def test_a_reply_that_cannot_be_read_is_an_error(self):
        client = self._client()
        manager = _FakeAsyncObjectManager()
        client._object_manager = lambda: manager
        results: list = []
        errors: list = []

        client.stale_device_paths_async(lambda: set(), False, results.append, errors.append)
        manager.calls["GetManagedObjects"]["reply_handler"](None)

        assert results == []
        assert len(errors) == 1 and isinstance(errors[0], Exception)

    def test_remove_object_async_passes_the_path_and_reports_does_not_exist_as_an_error(self):
        client = self._client()
        adapter = _FakeAsyncAdapterIface()
        client._adapter_iface = lambda: adapter
        seen: list = []

        client.remove_object_async(
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01", lambda: seen.append("ok"), seen.append)

        call = adapter.calls["RemoveDevice"]
        assert call["path"] == "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01"
        assert call["timeout"] == client._call_timeout
        call["reply_handler"]()
        call["error_handler"](_FakeDbusExceptionsModule.DBusException(
            "org.bluez.Error.DoesNotExist: Does Not Exist"))
        assert seen[0] == "ok"
        assert len(seen) == 2 and isinstance(seen[1], Exception)

    def test_find_existing_state_async_answers_with_the_snapshot(self):
        client = self._client()
        manager = _FakeAsyncObjectManager()
        client._object_manager = lambda: manager
        objects = {
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01": {
                bluez_mod.DEVICE_IFACE: {"Address": MAC_A, "Connected": True}},
        }
        seen: list = []

        client.find_existing_state_async(seen.append, lambda e: seen.append("err"))

        call = manager.calls["GetManagedObjects"]
        assert call["timeout"] == client._call_timeout
        call["reply_handler"](objects)
        assert seen == [{"devices": {MAC_A: True}, "transports": []}]


class TestPoweringOffTheMiniUartRadio:
    def _client(self):
        client = bluez_mod.BluezClient()
        props, paths = _FakeAsyncPropsIface(), []
        client._props_iface = lambda path: (paths.append(path), props)[1]
        return client, props, paths

    def test_power_off_sets_powered_off(self, caplog):
        client, props, paths = self._client()
        done, errors = [], []
        client.power_off_async("/org/bluez/hci0", lambda: done.append(True), errors.append)
        assert paths == ["/org/bluez/hci0"]
        call = props.calls["Set"]
        assert (call["iface"], call["prop"], call["value"]) == (
            bluez_mod.ADAPTER_IFACE, "Powered", False)
        assert call["timeout"] == bluez_mod.DEFAULT_CALL_TIMEOUT
        with caplog.at_level("INFO"):
            call["reply_handler"]()
        assert done == [True]
        assert "Powered off BlueZ adapter /org/bluez/hci0, a radio on the mini UART" in [
            r.getMessage() for r in caplog.records if r.levelname == "INFO"]

    def test_a_refused_power_off_warns_once_until_one_succeeds(self, caplog):
        client, props, _paths = self._client()
        path = "/org/bluez/hci0"
        with caplog.at_level("DEBUG"):
            client.power_off_refused(path, RuntimeError("x"))
            client.power_off_refused(path, RuntimeError("x"))
        warnings = [r for r in caplog.records if r.levelname == "WARNING"]
        debugs = [r for r in caplog.records if r.levelname == "DEBUG"
                  and "still not powered off" in r.getMessage()]
        assert [r.getMessage() for r in warnings] == [
            "Could not power off BlueZ adapter /org/bluez/hci0, a radio on the mini UART: x"]
        assert len(debugs) == 1
        client.power_off_async(path, lambda: None, lambda e: None)
        props.calls["Set"]["reply_handler"]()
        with caplog.at_level("DEBUG"):
            client.power_off_refused(path, RuntimeError("x"))
        assert len([r for r in caplog.records if r.levelname == "WARNING"]) == 2

    def test_each_adapter_is_warned_about_on_its_own(self, caplog):
        client, _props, _paths = self._client()
        with caplog.at_level("DEBUG"):
            client.power_off_refused("/org/bluez/hci0", RuntimeError("x"))
            client.power_off_refused("/org/bluez/hci2", RuntimeError("x"))
        assert len([r for r in caplog.records if r.levelname == "WARNING"]) == 2


DEV0 = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF"
DEV1 = "/org/bluez/hci1/dev_11_22_33_44_55_66"


class TestMiniUartSignals:
    """Devices and streams of a radio on the mini UART are left alone."""

    def _client(self, tmp_path):
        root = _tree(tmp_path, {"hci0": MINI_UART, "hci1": USB})
        client = bluez_mod.BluezClient(sysfs_root=root)
        rec = _SignalRecorder()
        rec.subscribe_into(client)
        return client, rec

    @staticmethod
    def _device_props(mac):
        return {bluez_mod.DEVICE_IFACE: {
            "Address": mac, "UUIDs": [next(iter(bluez_mod.AUDIO_CAPABLE_UUIDS))]}}

    def test_a_stream_on_the_mini_uart_radio_is_not_heard(self, tmp_path):
        client, rec = self._client(tmp_path)
        client._handle_interfaces_added(DEV0 + "/sep1/fd0", {
            bluez_mod.MEDIA_TRANSPORT_IFACE: {"Device": DEV0}})
        assert rec.transports == []
        client._handle_interfaces_added(DEV1 + "/sep1/fd0", {
            bluez_mod.MEDIA_TRANSPORT_IFACE: {"Device": DEV1}})
        assert len(rec.transports) == 1

    def test_device_signals_on_the_mini_uart_radio_are_not_heard(self, tmp_path):
        client, rec = self._client(tmp_path)
        t0, t1 = DEV0 + "/sep1/fd0", DEV1 + "/sep1/fd0"
        client._handle_interfaces_added(DEV0, self._device_props("AA:BB:CC:DD:EE:FF"))
        client._handle_props_changed(bluez_mod.DEVICE_IFACE, {"Connected": True}, [], path=DEV0)
        client._handle_props_changed(bluez_mod.MEDIA_TRANSPORT_IFACE, {"State": "active"}, [], path=t0)
        client._handle_interfaces_removed(t0, [bluez_mod.MEDIA_TRANSPORT_IFACE])
        client._handle_interfaces_removed(DEV0, [bluez_mod.DEVICE_IFACE])
        assert (rec.found, rec.props, rec.transports, rec.removed) == ([], [], [], [])
        client._handle_interfaces_added(DEV1, self._device_props("11:22:33:44:55:66"))
        client._handle_props_changed(bluez_mod.DEVICE_IFACE, {"Connected": True}, [], path=DEV1)
        client._handle_props_changed(bluez_mod.MEDIA_TRANSPORT_IFACE, {"State": "active"}, [], path=t1)
        client._handle_interfaces_removed(t1, [bluez_mod.MEDIA_TRANSPORT_IFACE])
        client._handle_interfaces_removed(DEV1, [bluez_mod.DEVICE_IFACE])
        assert len(rec.found) == 1 and len(rec.props) == 1
        assert len(rec.transports) == 2 and rec.removed == ["11:22:33:44:55:66"]

    def test_an_adapter_added_is_always_heard(self, tmp_path):
        client, rec = self._client(tmp_path)
        client._handle_interfaces_added("/org/bluez/hci0", {bluez_mod.ADAPTER_IFACE: {}})
        assert rec.added == [True]

    def test_the_bus_is_read_once_per_adapter_until_one_is_added(self, tmp_path, monkeypatch):
        client, _rec = self._client(tmp_path)
        calls, real = [], bluez_mod.hci_bus
        monkeypatch.setattr(bluez_mod, "hci_bus",
                            lambda name, root=None: (calls.append(name), real(name, root))[1])
        for _ in range(2):
            client._handle_props_changed(bluez_mod.DEVICE_IFACE, {"Connected": True}, [], path=DEV0)
        assert calls == ["hci0"]
        client._handle_interfaces_added("/org/bluez/hci0", {bluez_mod.ADAPTER_IFACE: {}})
        client._handle_props_changed(bluez_mod.DEVICE_IFACE, {"Connected": True}, [], path=DEV0)
        assert calls == ["hci0", "hci0"]

    def test_the_startup_snapshot_leaves_the_mini_uart_radio_out(self, tmp_path):
        client, _rec = self._client(tmp_path)
        manager = _FakeAsyncObjectManager()
        client._object_manager = lambda: manager
        objects = {
            DEV0: {bluez_mod.DEVICE_IFACE: {"Address": "AA:BB:CC:DD:EE:FF", "Connected": True}},
            DEV0 + "/sep1/fd0": {bluez_mod.MEDIA_TRANSPORT_IFACE: {
                "Device": DEV0, "Codec": 0, "Configuration": [0x11]}},
            DEV1: {bluez_mod.DEVICE_IFACE: {"Address": "11:22:33:44:55:66", "Connected": True}},
        }
        seen: list = []
        client.find_existing_state_async(seen.append, lambda e: seen.append("err"))
        manager.calls["GetManagedObjects"]["reply_handler"](objects)
        assert seen == [{"devices": {"11:22:33:44:55:66": True}, "transports": []}]

    def test_the_mini_uart_radios_own_removal_still_drops_its_devices(self, tmp_path):
        client, rec = self._client(tmp_path)
        client._handle_props_changed(bluez_mod.DEVICE_IFACE, {"Connected": True}, [], path=DEV0)
        assert client._hci_buses
        client._handle_interfaces_removed("/org/bluez/hci0", [bluez_mod.ADAPTER_IFACE])
        assert client._hci_buses == {}
        assert rec.removed == []


class TestSessionCallsAreAsynchronous:
    def test_the_synchronous_session_calls_are_gone(self):
        for name in ("start_discovery", "remove_device", "remove_cached_devices",
                     "remove_bonded_devices", "find_existing_state"):
            assert not hasattr(bluez_mod.BluezClient, name), name

    def test_the_shutdown_calls_are_kept(self):
        for name in ("stop_discovery", "set_adapter_property", "disconnect_device"):
            assert hasattr(bluez_mod.BluezClient, name), name

    def test_the_synchronous_attach_calls_are_gone(self):
        for name in ("connect", "power_on", "_find_adapter_path"):
            assert not hasattr(bluez_mod.BluezClient, name), name


class TestDeviceAlias:
    def test_alias_reply_is_passed_as_a_string(self):
        client = bluez_mod.BluezClient()
        client._dbus = _FakeDbusModuleForRemove
        client._adapter_path = "/org/bluez/hci0"
        props = _FakeAsyncPropsIface()
        client._props_iface = lambda path: props
        seen: list = []
        client.device_alias_async(MAC_A, seen.append, lambda e: None)
        assert props.calls["Get"]["prop"] == "Alias"
        props.calls["Get"]["reply_handler"]("Portable CD")
        assert seen == ["Portable CD"]


class TestMacInPath:
    @pytest.mark.parametrize("path,mac", [
        ("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01", MAC_A),
        ("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01/sep1/fd0", MAC_A),
        ("/org/bluez/hci0", None),
        ("", None),
    ])
    def test_finds_the_device_component(self, path, mac):
        assert bluez_mod._mac_in_path(path) == mac


class _SignalRecorder:
    def __init__(self):
        self.found, self.props, self.transports, self.removed, self.lost = [], [], [], [], []
        self.added = []

    def subscribe_into(self, client):
        client._bus = type("Bus", (), {"add_signal_receiver": lambda *a, **k: None})()
        client.subscribe(
            on_device_found=self.found.append,
            on_props_changed=lambda mac, changed: self.props.append((mac, changed)),
            on_transport=lambda *a: self.transports.append(a),
            on_device_removed=self.removed.append,
            on_adapter_lost=lambda: self.lost.append(True),
            on_adapter_added=lambda: self.added.append(True),
        )


TRANSPORT_PATH = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01/sep1/fd0"


class TestSignalRouting:
    def _client(self):
        client = bluez_mod.BluezClient()
        client._adapter_path = "/org/bluez/hci0"
        rec = _SignalRecorder()
        rec.subscribe_into(client)
        return client, rec

    def test_a_new_transport_is_reported_active_with_its_device_and_rate(self):
        client, rec = self._client()
        client._handle_interfaces_added(TRANSPORT_PATH, {bluez_mod.MEDIA_TRANSPORT_IFACE: {
            "Device": "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01", "Codec": 0,
            "Configuration": [0x21], "State": "idle"}})
        assert rec.transports == [(TRANSPORT_PATH, MAC_A, bluez_mod.TRANSPORT_ACTIVE, 44100, "SBC")]

    @pytest.mark.parametrize("state,expected", [
        ("active", bluez_mod.TRANSPORT_ACTIVE), ("pending", bluez_mod.TRANSPORT_ACTIVE),
        ("idle", bluez_mod.TRANSPORT_IDLE),
    ])
    def test_transport_state_changes_are_forwarded(self, state, expected):
        client, rec = self._client()
        client._handle_props_changed(bluez_mod.MEDIA_TRANSPORT_IFACE, {"State": state}, [],
                                     path=TRANSPORT_PATH)
        assert rec.transports == [(TRANSPORT_PATH, MAC_A, expected, None, None)]

    def test_transport_changes_without_state_are_not_forwarded(self):
        client, rec = self._client()
        client._handle_props_changed(bluez_mod.MEDIA_TRANSPORT_IFACE, {"Volume": 90}, [],
                                     path=TRANSPORT_PATH)
        assert rec.transports == []

    def test_a_removed_transport_is_reported(self):
        client, rec = self._client()
        client._handle_interfaces_removed(TRANSPORT_PATH, [bluez_mod.MEDIA_TRANSPORT_IFACE])
        assert rec.transports == [(TRANSPORT_PATH, MAC_A, bluez_mod.TRANSPORT_REMOVED, None, None)]

    def test_a_removed_device_is_reported(self):
        client, rec = self._client()
        client._handle_interfaces_removed("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02",
                                          [bluez_mod.DEVICE_IFACE])
        assert rec.removed == [MAC_B]

    def test_losing_the_adapter_clears_adapter_present(self):
        client, rec = self._client()
        assert client.adapter_present is True
        client._handle_interfaces_removed("/org/bluez/hci1", [bluez_mod.ADAPTER_IFACE])
        assert client.adapter_present is True and rec.lost == []
        client._handle_interfaces_removed("/org/bluez/hci0", [bluez_mod.ADAPTER_IFACE])
        assert client.adapter_present is False
        assert rec.lost == [True]

    def test_losing_the_adapter_clears_its_kind(self):
        client, _ = self._client()
        client._adapter_kind = "usb"
        client._handle_interfaces_removed("/org/bluez/hci1", [bluez_mod.ADAPTER_IFACE])
        assert client.adapter_kind == "usb"
        client._handle_interfaces_removed("/org/bluez/hci0", [bluez_mod.ADAPTER_IFACE])
        assert client.adapter_kind is None

    def test_bluez_leaving_the_bus_loses_the_adapter_once(self, caplog):
        client, rec = self._client()
        client._adapter_kind = "usb"
        client._owner_is(":1.5")
        with caplog.at_level("WARNING"):
            client._owner_is("")
        assert client.adapter_present is False and client.adapter_kind is None
        assert rec.lost == [True]
        assert "BlueZ left the system bus" in [r.getMessage() for r in caplog.records]
        client._owner_is("")
        assert rec.lost == [True]

    def test_the_first_news_of_nobody_loses_nothing(self):
        client, rec = self._client()
        client._owner_is("")
        assert client.adapter_present is True and rec.lost == []

    def test_a_new_owner_in_place_of_the_old_loses_the_adapter(self):
        client, rec = self._client()
        client._owner_is(":1.5")
        client._owner_is(":1.9")
        assert client.adapter_present is False and rec.lost == [True]
        assert client._owner == ":1.9"

    def test_removing_the_adapter_being_attached_is_a_loss(self):
        client = bluez_mod.BluezClient()
        rec = _SignalRecorder()
        rec.subscribe_into(client)
        client._found_path, client._found_kind = "/org/bluez/hci0", "usb"
        client._handle_interfaces_removed("/org/bluez/hci1", [bluez_mod.ADAPTER_IFACE])
        assert rec.lost == []
        client._handle_interfaces_removed("/org/bluez/hci0", [bluez_mod.ADAPTER_IFACE])
        assert rec.lost == [True] and client._found_path is None

    def test_an_announced_adapter_is_reported(self):
        client, rec = self._client()
        client._handle_interfaces_added("/org/bluez/hci1", {bluez_mod.ADAPTER_IFACE: {}})
        assert rec.added == [True]
        client._handle_interfaces_added("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02",
                                        {bluez_mod.DEVICE_IFACE: {"Address": MAC_B}})
        assert rec.added == [True]

    def test_device_property_changes_are_forwarded(self):
        client, rec = self._client()
        client._handle_props_changed(bluez_mod.DEVICE_IFACE, {"Paired": True}, [],
                                     path="/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02")
        assert rec.props == [(MAC_B, {"Paired": True})]


class TestSignalMatches:
    def test_every_receiver_is_limited_to_bluez(self):
        calls = []
        client = bluez_mod.BluezClient()
        client._bus = type("Bus", (), {
            "add_signal_receiver": lambda self, handler, **kw: calls.append(kw)})()
        client.subscribe(
            on_device_found=lambda device: None,
            on_props_changed=lambda mac, changed: None,
            on_transport=lambda *a: None,
            on_device_removed=lambda mac: None,
            on_adapter_lost=lambda: None,
            on_adapter_added=lambda: None,
        )
        assert len(calls) == 3
        assert all(kw["bus_name"] == "org.bluez" for kw in calls)
        assert [(kw["dbus_interface"], kw["signal_name"]) for kw in calls] == [
            (bluez_mod.OBJECT_MANAGER_IFACE, "InterfacesAdded"),
            (bluez_mod.OBJECT_MANAGER_IFACE, "InterfacesRemoved"),
            (bluez_mod.PROPERTIES_IFACE, "PropertiesChanged"),
        ]
        assert calls[2]["path_keyword"] == "path"


class TestExistingState:
    def test_transports_are_listed_with_their_device(self):
        objects = {
            "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01": {bluez_mod.DEVICE_IFACE: {"Address": MAC_A, "Connected": True}},
            TRANSPORT_PATH: {bluez_mod.MEDIA_TRANSPORT_IFACE: {
                "Device": "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01", "Codec": 0, "Configuration": [0x11]}},
        }

        snap = bluez_mod.BluezClient.existing_state(objects)
        assert snap == {
            "devices": {MAC_A: True},
            "transports": [{"path": TRANSPORT_PATH, "mac": MAC_A, "rate": 48000, "codec": "SBC"}],
        }
