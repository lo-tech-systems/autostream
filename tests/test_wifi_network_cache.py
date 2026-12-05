"""The monitor loop's per-pass read cache and the write rule that disables it.

Inside ``autostream_wifi_network.pass_cache()`` a repeated read primitive is
answered from the pass's first answer, only on the thread that opened the
cache; any NetworkManager write or sysfs reset, from any thread, makes every
later read in that pass fresh again.

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import threading
from unittest.mock import patch

import pytest

from _wifi_fixtures import (  # noqa: F401
    _isolate_reboot_guard,
    _reset_activation_worker,
    _restore_root_log_level,
    watcher,
)
from _wifi_world import FakeNetWorld


@pytest.fixture()
def world(watcher):
    w = FakeNetWorld()
    with patch.object(watcher.wifi_net, "run_cmd", w), \
         patch.object(watcher.wifi_nm, "run_cmd", w):
        yield w


class TestPassCacheScope:
    def test_device_status_read_once_per_pass(self, watcher, world):
        net = watcher.wifi_net
        with net.pass_cache() as cache:
            net.discover_adapters()
            assert net.is_wifi_connected("wlan0") is True
            net.get_active_wifi_connection_name("wlan0")
            net.wifi_radio_state()
        assert world.calls["nmcli device status"] == 1
        assert cache.hits == 3

    def test_outside_a_pass_every_read_is_fresh(self, watcher, world):
        net = watcher.wifi_net
        net.discover_adapters()
        net.is_wifi_connected("wlan0")
        assert world.calls["nmcli device status"] == 2

    def test_cache_is_closed_after_the_pass(self, watcher, world):
        net = watcher.wifi_net
        with net.pass_cache():
            net.wifi_radio_state()
            assert net.pass_cache_serving() is True
        assert net.pass_cache_serving() is False
        net.wifi_radio_state()
        assert world.calls["nmcli device status"] == 2

    def test_another_thread_reads_fresh(self, watcher, world):
        net = watcher.wifi_net
        seen = {}
        with net.pass_cache():
            net.wifi_radio_state()

            def worker():
                seen["serving"] = net.pass_cache_serving()
                net.wifi_radio_state()

            t = threading.Thread(target=worker)
            t.start()
            t.join()
            net.wifi_radio_state()
        assert seen["serving"] is False
        assert world.calls["nmcli device status"] == 2  # loop once, worker once

    def test_addresses_read_once_for_every_interface_question(self, watcher, world):
        net = watcher.wifi_net
        with net.pass_cache():
            assert net.interface_has_usable_ipv4("wlan0") is True
            assert net.list_interface_addresses("eth9") == {}
            table = net.list_interface_addresses()
        assert world.calls["ip addr"] == 1
        assert table["wlan0"][0]["address"] == "192.168.1.23"

    def test_local_ipv4_ready_derived_inside_a_pass(self, watcher, world):
        net = watcher.wifi_net
        with net.pass_cache():
            assert net.is_local_ipv4_ready("wlan0") is True
        assert world.calls["nmcli device show state"] == 0
        assert net.is_local_ipv4_ready("wlan0") is True
        assert world.calls["nmcli device show state"] == 1

    @pytest.mark.parametrize("change", [
        {"nm_state": "disconnected"}, {"ipv4": ""}, {"ipv4": "169.254.3.4"},
        {"ipv4": "8.8.8.8"}, {"present": False},
    ])
    def test_derived_form_agrees_with_nmcli_form(self, watcher, world, change):
        net = watcher.wifi_net
        for k, v in change.items():
            setattr(world, k, v)
        fresh = net.is_local_ipv4_ready("wlan0")
        with net.pass_cache():
            assert net.is_local_ipv4_ready("wlan0") is fresh is False


class TestWriteRule:
    def test_disable_makes_the_rest_of_the_pass_fresh(self, watcher, world):
        net = watcher.wifi_net
        with net.pass_cache():
            net.wifi_radio_state()
            net.disable_pass_cache()
            net.wifi_radio_state()
            net.wifi_radio_state()
        assert world.calls["nmcli device status"] == 3

    def test_cache_rearms_at_the_next_pass(self, watcher, world):
        net = watcher.wifi_net
        net.disable_pass_cache()  # a write between passes is forgotten
        with net.pass_cache():
            net.wifi_radio_state()
            net.wifi_radio_state()
        assert world.calls["nmcli device status"] == 1

    def test_nm_activate_mid_pass_makes_later_reads_fresh(self, watcher, world):
        net = watcher.wifi_net
        with net.pass_cache():
            assert net.is_wifi_connected("wlan0") is True
            world.nm_state = "disconnected"
            assert net.is_wifi_connected("wlan0") is True       # cached
            watcher.nm.activate("uuid-1", "Home", "wlan0")
            assert net.is_wifi_connected("wlan0") is False      # fresh after the write
            assert net.pass_cache_serving() is False

    def test_a_write_on_the_worker_thread_disables_the_loop_cache(self, watcher, world):
        net = watcher.wifi_net
        with net.pass_cache():
            net.wifi_radio_state()
            t = threading.Thread(target=lambda: watcher.nm.disconnect_device("wlan0"))
            t.start()
            t.join()
            net.wifi_radio_state()
        assert world.calls["nmcli device status"] == 2

    def test_a_write_that_changes_nothing_keeps_the_cache(self, watcher, world):
        net = watcher.wifi_net
        with net.pass_cache(), \
                patch.object(watcher.nm, "profile_fields",
                             return_value={"802-11-wireless.bssid": ""}):
            net.wifi_radio_state()
            watcher.nm.set_bssid("uuid-1", "")  # already clear: nothing written
            net.wifi_radio_state()
        assert world.calls["nmcli write"] == 0
        assert world.calls["nmcli device status"] == 1

    @pytest.mark.parametrize("method", ["activate_ap", "add_ap_connection", "delete_connection",
                                        "delete_by_uuid", "set_autoconnect_no"])
    def test_every_nm_write_disables(self, watcher, world, method):
        net = watcher.wifi_net
        args = {"activate_ap": ("Hotspot", "wlan0"), "add_ap_connection": ("wlan0", "s", "Hotspot"),
                "delete_connection": ("Hotspot",), "delete_by_uuid": ("u",),
                "set_autoconnect_no": ("u",)}[method]
        with net.pass_cache():
            getattr(watcher.nm, method)(*args)
            assert net.pass_cache_serving() is False

    def test_candidate_setup_disables(self, watcher, world):
        net = watcher.wifi_net
        with net.pass_cache():
            watcher.nm.run_candidate_setup(["nmcli", "connection", "add", "type", "wifi"])
            assert net.pass_cache_serving() is False

    @pytest.mark.parametrize("reset", ["reset_usb_adapter_rebind", "reset_usb_adapter_reenumerate"])
    def test_sysfs_reset_disables_even_when_it_fails(self, watcher, tmp_path, reset):
        net = watcher.wifi_net
        paths = {"interface_id": "1-1:1.0", "driver": "drv",
                 "usb_device_path": str(tmp_path / "missing" / "1-1")}
        with net.pass_cache(), patch.object(net, "usb_sysfs_paths", return_value=paths):
            assert getattr(net, reset)("wlan1", bus_root=str(tmp_path / "nope")) is False
            assert net.pass_cache_serving() is False


class TestLoopThreadValidatorsAfterWrites:
    def test_reset_step_sees_the_adapter_reappear_on_the_third_poll(self, watcher, world, tmp_path):
        net = watcher.wifi_net
        world.ifname = "wlan1"
        bus = tmp_path / "bus"
        (bus / "drivers" / "drv").mkdir(parents=True)
        paths = {"interface_id": "1-1:1.0", "driver": "drv", "usb_device_path": str(tmp_path)}
        target = watcher.wifi_recovery.TargetAdapter(
            ifname="wlan1", stable_id="aa:bb:cc:dd:ee:01", kind="usb_wifi", is_usb=True,
            is_builtin=False, present_in_nm=True, present_in_sysfs=True, resettable_usb=True)
        polls = []
        real_discover = net.discover_adapters

        def discover(*a, **kw):
            polls.append(1)
            world.present = len(polls) >= 3
            return real_discover(*a, **kw)

        rebind = net.reset_usb_adapter_rebind
        with net.pass_cache(), \
                patch.object(net, "usb_sysfs_paths", return_value=paths), \
                patch.object(net, "reset_usb_adapter_rebind",
                             lambda ifname: rebind(ifname, bus_root=str(bus))), \
                patch.object(net, "discover_adapters", discover), \
                patch.object(net, "find_sysfs_netdev_by_mac", return_value=""), \
                patch.object(net, "list_sysfs_netdevs", return_value=[]), \
                patch.object(watcher.wifi_recovery.time, "sleep"), \
                patch.object(watcher.RECOVERY_CTX, "_activate_committed_on", return_value=False) as act:
            world.present = False
            net.discover_adapters()  # the pass's facts: adapter gone
            polls.clear()
            watcher.wifi_recovery._perform_reset_step(watcher.RECOVERY_CTX, target, 1000.0)
        assert len(polls) == 3
        act.assert_called_once_with("wlan1")

    def test_wait_for_connection_after_activate_sees_the_second_poll(self, watcher, world):
        net = watcher.wifi_net
        world.nm_state = "disconnected"
        states = iter(["connected"])

        def advance(_s):
            world.nm_state = next(states)

        with net.pass_cache(), patch.object(watcher.time, "sleep", side_effect=advance):
            assert net.is_local_ipv4_ready("wlan0") is False   # cached in the pass
            watcher.nm.activate("uuid-1", "Home", "wlan0")
            world.calls.clear()
            assert watcher.wait_for_connection("wlan0", timeout=45, interval=2) is True
        assert world.calls["nmcli device show state"] == 2


class _Clock:
    def __init__(self):
        self.t = 0.0

    def monotonic(self):
        return self.t

    def sleep(self, s):
        self.t += s


@pytest.fixture()
def gateway(watcher, monkeypatch):
    """wlan0's default route via 192.168.1.1 and a scripted neighbour row.

    ``gw.complete_at`` is the fake time (seconds after the first nudge) at
    which the row becomes valid; None never.  ``gw.sends`` records nudges.
    """
    clock = _Clock()
    gw = type("GW", (), {})()
    gw.complete_at = 0.0
    gw.sends = []
    gw.clock = clock
    monkeypatch.setattr(watcher.wifi_fingerprint, "time", clock)
    monkeypatch.setattr(watcher.wifi_net, "read_default_routes",
                        lambda path=None: {"wlan0": "192.168.1.1"})

    def arp(path=None):
        ok = gw.complete_at is not None and clock.t >= gw.complete_at
        return {("192.168.1.1", "wlan0"): 0x2 if ok else 0x0}

    monkeypatch.setattr(watcher.wifi_net, "read_arp_table", arp)
    monkeypatch.setattr(watcher.wifi_fingerprint, "_send_datagram",
                        lambda ifname, g: gw.sends.append(clock.t))
    return gw


class TestSynchronousGatewayVerdict:
    def test_fresh_entry_is_reachable_in_the_same_call(self, watcher, gateway):
        gateway.complete_at = 0.3
        assert watcher.is_gateway_reachable("wlan0") is True
        assert 0.3 <= gateway.clock.t < 0.45

    def test_dead_gateway_is_unreachable_after_one_second(self, watcher, gateway):
        gateway.complete_at = None
        assert watcher.is_gateway_reachable("wlan0") is False
        assert gateway.clock.t == pytest.approx(1.0)

    def test_worker_health_check_after_association_is_healthy(self, watcher, world, gateway):
        # The worker's single-shot check after wait_for_connection, off the loop
        # thread: a neighbour row still resolving must not read as a failure.
        gateway.complete_at = 0.05
        result = {}
        t = threading.Thread(target=lambda: result.update(
            ok=watcher.is_wifi_client_healthy("wlan0")))
        t.start()
        t.join()
        assert result["ok"] is True

    def test_one_wait_per_interface_per_pass(self, watcher, world, gateway):
        gateway.complete_at = None
        net = watcher.wifi_net
        with net.pass_cache():
            # The health memo, dead-PHY detection, the status builder and the
            # other-path check all ask in one pass.
            for _ in range(4):
                assert watcher.is_gateway_reachable("wlan0") is False
        assert len(gateway.sends) == 1
        assert gateway.clock.t == pytest.approx(1.0)

    def test_after_a_write_each_check_waits_afresh(self, watcher, world, gateway):
        gateway.complete_at = None
        net = watcher.wifi_net
        with net.pass_cache():
            watcher.is_gateway_reachable("wlan0")
            watcher.nm.activate("uuid-1", "Home", "wlan0")
            watcher.is_gateway_reachable("wlan0")
            watcher.is_gateway_reachable("wlan0")
        assert len(gateway.sends) == 3
        assert gateway.clock.t == pytest.approx(3.0)


class TestAdapterDetailCache:
    def _discover(self, watcher, world, ifindex=3):
        with patch.object(watcher.wifi_net, "read_ifindex", return_value=ifindex), \
             patch.object(watcher.wifi_net, "_sys_read_mac", return_value=""):
            return watcher.wifi_net.discover_adapters()

    def test_detail_read_once_then_served(self, watcher, world):
        first = self._discover(watcher, world)
        second = self._discover(watcher, world)
        assert world.calls["nmcli device show detail"] == 2   # HWADDR block + PERM-HW-ADDRESS
        assert first == second
        assert second[0].permanent_mac == "aa:bb:cc:dd:ee:01"
        assert second[0].description == "Broadcom BCM43430"

    def test_ifindexes_from_the_caller_skip_sysfs(self, watcher, world):
        with patch.object(watcher.wifi_net, "read_ifindex") as read, \
             patch.object(watcher.wifi_net, "_sys_read_mac", return_value=""):
            watcher.wifi_net.discover_adapters(ifindexes={"wlan0": 3})
            watcher.wifi_net.discover_adapters(ifindexes={"wlan0": 3})
        read.assert_not_called()
        assert world.calls["nmcli device show detail"] == 2

    def test_new_ifindex_is_a_miss(self, watcher, world):
        self._discover(watcher, world, ifindex=3)
        world.perm_mac = "aa:bb:cc:dd:ee:99"   # a different dongle on the same name
        adapters = self._discover(watcher, world, ifindex=7)
        assert world.calls["nmcli device show detail"] == 4
        assert adapters[0].permanent_mac == "aa:bb:cc:dd:ee:99"

    def test_unknown_ifindex_is_never_cached(self, watcher, world):
        self._discover(watcher, world, ifindex=None)
        self._discover(watcher, world, ifindex=None)
        assert world.calls["nmcli device show detail"] == 4

    def test_detail_without_permanent_mac_uses_hwaddr_and_is_cached(self, watcher, world):
        world.perm_mac = ""
        self._discover(watcher, world)
        self._discover(watcher, world)
        assert world.calls["nmcli device show detail"] == 2

    @pytest.mark.parametrize("state", ["unavailable", "unmanaged"])
    def test_detail_of_a_not_ready_device_is_not_cached(self, watcher, world, state):
        world.nm_state = state
        self._discover(watcher, world)
        self._discover(watcher, world)
        assert world.calls["nmcli device show detail"] == 4

    def test_detail_expires_after_the_ttl(self, watcher, world):
        net = watcher.wifi_net
        with patch.object(net, "_now", return_value=1000.0):
            self._discover(watcher, world)
        with patch.object(net, "_now", return_value=1000.0 + net.ADAPTER_DETAIL_TTL - 1):
            self._discover(watcher, world)
        assert world.calls["nmcli device show detail"] == 2
        with patch.object(net, "_now", return_value=1000.0 + net.ADAPTER_DETAIL_TTL):
            self._discover(watcher, world)
        assert world.calls["nmcli device show detail"] == 4

    def test_absent_adapter_is_evicted(self, watcher, world):
        self._discover(watcher, world)
        world.present = False
        assert self._discover(watcher, world) == []
        world.present = True
        self._discover(watcher, world)
        assert world.calls["nmcli device show detail"] == 4

    def test_current_mac_comes_from_sysfs_not_the_cache(self, watcher, world):
        self._discover(watcher, world)
        with patch.object(watcher.wifi_net, "read_ifindex", return_value=3), \
             patch.object(watcher.wifi_net, "_sys_read_mac", return_value="02:00:00:00:00:42"):
            adapters = watcher.wifi_net.discover_adapters()
        assert adapters[0].current_mac == "02:00:00:00:00:42"
        assert adapters[0].permanent_mac == "aa:bb:cc:dd:ee:01"

    def test_detail_without_permanent_field_is_cached(self, watcher, world):
        # NetworkManager builds without WIFI-PROPERTIES.PERM-HW-ADDRESS still
        # report GENERAL.HWADDR; that detail must be kept, not re-read per pass.
        net = watcher.wifi_net
        detail = {"GENERAL.HWADDR": "AA:BB:CC:DD:EE:01", "GENERAL.STATE": "100 (connected)"}
        with patch.object(net, "_nmcli_device_detail", return_value=detail) as read:
            for _ in range(3):
                net._cached_device_detail("wlan0", 3, "connected")
        assert read.call_count == 1

    def test_detail_without_any_address_is_not_cached(self, watcher, world):
        net = watcher.wifi_net
        with patch.object(net, "_nmcli_device_detail", return_value={}) as read:
            for _ in range(2):
                net._cached_device_detail("wlan0", 3, "connected")
        assert read.call_count == 2

    def test_cache_is_capped(self, watcher, world):
        net = watcher.wifi_net
        detail = {"WIFI-PROPERTIES.PERM-HW-ADDRESS": "aa:bb:cc:dd:ee:01"}
        with patch.object(net, "_nmcli_device_detail", return_value=detail):
            for i in range(net.ADAPTER_DETAIL_MAX + 5):
                with patch.object(net, "_now", return_value=float(i)):
                    net._cached_device_detail(f"wlan{i}", i, "connected")
        assert len(net._detail_cache) == net.ADAPTER_DETAIL_MAX


class TestProfileCache:
    def test_mode_read_once_across_passes(self, watcher, world):
        net = watcher.wifi_net
        for _ in range(3):
            with net.pass_cache():
                assert net.is_wifi_connected("wlan0") is True
        assert world.calls["nmcli mode"] == 1
        assert net.wifi_profile_mode("Home") == "infrastructure"
        assert world.calls["nmcli mode"] == 1

    def test_ssid_cached_and_expires(self, watcher, world):
        net = watcher.wifi_net
        with patch.object(net, "_now", return_value=50.0):
            assert net.get_connection_ssid("Home") == "HomeNet"
        world.ssid = "Renamed"
        with patch.object(net, "_now", return_value=50.0 + net.PROFILE_CACHE_TTL - 1):
            assert net.get_connection_ssid("Home") == "HomeNet"
        with patch.object(net, "_now", return_value=50.0 + net.PROFILE_CACHE_TTL):
            assert net.get_connection_ssid("Home") == "Renamed"

    def test_empty_ssid_is_never_cached(self, watcher, world):
        net = watcher.wifi_net
        world.ssid = ""
        assert net.get_connection_ssid("Home") == ""
        world.ssid = "HomeNet"
        assert net.get_connection_ssid("Home") == "HomeNet"
        assert world.calls["nmcli ssid"] == 2

    def test_failed_mode_read_is_not_cached(self, watcher, world):
        import subprocess
        net = watcher.wifi_net
        with patch.object(world, "_nmcli_mode",
                          lambda argv: subprocess.CompletedProcess(argv, 10, "", "boom")):
            assert net.is_wifi_connected("wlan0") is False
        assert net.is_wifi_connected("wlan0") is True
        assert world.calls["nmcli mode"] == 2

    @pytest.mark.parametrize("write", [
        lambda nm: nm.set_autoconnect_no("uuid-home"),
        lambda nm: nm.delete_by_uuid("uuid-x"),
        lambda nm: nm.run_candidate_setup(["nmcli", "connection", "modify", "c", "k", "v"]),
        lambda nm: nm.add_ap_connection("wlan0", "s", "Hotspot"),
    ])
    def test_profile_write_drops_the_cache(self, watcher, world, write):
        net = watcher.wifi_net
        net.get_connection_ssid("Home")
        net.wifi_profile_mode("Home")
        write(watcher.nm)
        net.get_connection_ssid("Home")
        net.wifi_profile_mode("Home")
        assert world.calls["nmcli ssid"] == 2
        assert world.calls["nmcli mode"] == 2

    def test_activation_keeps_the_profile_cache(self, watcher, world):
        net = watcher.wifi_net
        net.wifi_profile_mode("Home")
        watcher.nm.activate("uuid-home", "Home", "wlan0")
        net.wifi_profile_mode("Home")
        assert world.calls["nmcli mode"] == 1


class TestSnapshotSsids:
    def test_primary_and_configured_ssid_without_a_scan(self, watcher):
        from contextlib import ExitStack
        from _wifi_world import world_patches
        w = FakeNetWorld()
        with ExitStack() as stack:
            world_patches(watcher, w, stack)
            watcher.network_monitor_loop(run_once=True)
        snap = watcher.SNAPSHOT_STATE.network_status_snapshot
        assert snap["device"]["primary_ssid"] == "HomeNet"
        assert snap["device"]["configured_ssid"] == "HomeNet"
        assert w.calls["nmcli wifi list"] == 0

    def test_configured_ssid_empty_when_nothing_is_saved(self, watcher, world):
        with patch.object(watcher, "get_configured_network_state",
                          return_value=watcher.wifi_net.NetworkState()):
            assert watcher.configured_network_ssid() == ""
        assert world.calls["nmcli ssid"] == 0
