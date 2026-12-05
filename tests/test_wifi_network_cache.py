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
