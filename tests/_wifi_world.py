"""A scripted NetworkManager / ``ip`` world for Wi-Fi watcher tests.

``FakeNetWorld`` stands in for ``autostream_wifi_network.run_cmd``: it answers
the nmcli and ip commands the watcher's read primitives issue from a small,
mutable description of one healthy client adapter, and counts every call by
command kind so tests can pin how many subprocesses a monitor pass costs.
"""
from __future__ import annotations

import json
import subprocess
from collections import Counter
from contextlib import ExitStack
from dataclasses import dataclass, field
from unittest.mock import patch


def _done(argv, stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess(args=list(argv), returncode=returncode,
                                       stdout=stdout, stderr=stderr)


def command_kind(argv) -> str:
    """A short name for the command *argv* runs (the count key)."""
    a = list(argv)
    if a[:1] == ["nmcli"]:
        if a[1:2] == ["connection"] and a[2:3] and a[2] in ("up", "modify", "add", "delete"):
            return "nmcli write"
        if a[1:3] == ["device", "disconnect"]:
            return "nmcli write"
        if "status" in a and "device" in a:
            return "nmcli device status"
        if "802-11-wireless.mode" in a and "connection" in a:
            return "nmcli mode"
        if "802-11-wireless.ssid" in a and "connection" in a:
            return "nmcli ssid"
        if "wifi" in a and "list" in a:
            return "nmcli wifi list"
        if "device" in a and "show" in a:
            fields = a[a.index("-f") + 1] if "-f" in a else ""
            if "IP4.ADDRESS" in fields:
                return "nmcli device show state"
            return "nmcli device show detail"
        return "nmcli other"
    if a[:2] == ["ip", "-j"]:
        return f"ip {a[2]}"
    if a and a[0].endswith("iw") and "link" in a:
        return "iw link"
    if a and a[0].endswith("ping"):
        return "ping"
    return "other"


@dataclass
class FakeNetWorld:
    """One Wi-Fi client adapter (by default wlan0 on "Home"/"HomeNet")."""
    ifname: str = "wlan0"
    mac: str = "aa:bb:cc:dd:ee:01"
    connection: str = "Home"
    connection_uuid: str = "uuid-home"
    ifindex: int = 3
    ssid: str = "HomeNet"
    nm_state: str = "connected"
    ipv4: str = "192.168.1.23"
    gateway: str = "192.168.1.1"
    neigh_state: str = "REACHABLE"
    perm_mac: str = "aa:bb:cc:dd:ee:01"
    mode: str = "infrastructure"
    # False: NetworkManager does not list the adapter at all (unplugged, or
    # mid-reset).
    present: bool = True
    link_down: bool = False
    freq: int = 2437
    levels: dict = field(default_factory=lambda: {"wlan0": -56.0})
    calls: Counter = field(default_factory=Counter)
    log: list = field(default_factory=list)
    nudges: list = field(default_factory=list)

    def fingerprint(self, fpmod):
        """The kernel fingerprint this world would read (a wifi_fingerprint
        module is passed in, as the watcher loaded it)."""
        if not self.present:
            return fpmod.Fingerprint(interfaces=(), routes={})
        neigh = ""
        if self.gateway and self.ipv4:
            neigh = "absent" if not self.neigh_state else (
                "ok" if self.arp().get((self.gateway, self.ifname)) else "bad")
        facts = fpmod.InterfaceFacts(
            ifname=self.ifname, ifindex=str(self.ifindex), mac=self.mac,
            operstate="dormant" if self.link_down else "up",
            carrier="0" if self.link_down else "1",
            ipv4=self.ipv4, gateway=self.gateway if self.ipv4 else "", neigh=neigh)
        return fpmod.Fingerprint(interfaces=(facts,), routes=self.routes())

    # ---- kernel tables (as autostream_wifi_network parses them) ----

    def routes(self) -> dict:
        return {self.ifname: self.gateway} if (self.gateway and self.ipv4 and self.present) else {}

    def arp(self) -> dict:
        if not (self.gateway and self.neigh_state):
            return {}
        ok = self.neigh_state.upper() in ("REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT")
        return {(self.gateway, self.ifname): 0x2 if ok else 0x0}

    def __call__(self, argv, *args, **kwargs):
        argv = list(argv)
        kind = command_kind(argv)
        self.calls[kind] += 1
        self.log.append(argv)
        handler = getattr(self, "_" + kind.replace(" ", "_").replace("-", "_"), None)
        if handler is None:
            return _done(argv)
        return handler(argv)

    # ---- nmcli ----

    def _nmcli_device_status(self, argv):
        row = (f"{self.ifname}:wifi:{self.nm_state}:"
               f"{self.connection if self.nm_state == 'connected' else ''}\n") if self.present else ""
        return _done(argv, row + "eth0:ethernet:unavailable:\nlo:loopback:unmanaged:\n")

    def _nmcli_device_show_detail(self, argv):
        if not self.present:
            return _done(argv, returncode=10, stderr="Error: Device not found.")
        if "WIFI-PROPERTIES.PERM-HW-ADDRESS" in argv[argv.index("-f") + 1]:
            if not self.perm_mac:
                return _done(argv, returncode=10)
            return _done(argv, f"WIFI-PROPERTIES.PERM-HW-ADDRESS:{self.perm_mac.upper().replace(':', chr(92) + ':')}\n")
        mac = self.mac.upper().replace(":", "\\:")
        return _done(argv, f"GENERAL.HWADDR:{mac}\nGENERAL.STATE:100 (connected)\n"
                           "GENERAL.PRODUCT:BCM43430\nGENERAL.VENDOR:Broadcom\n")

    def _nmcli_device_show_state(self, argv):
        if not self.present:
            return _done(argv, returncode=10, stderr="Error: Device not found.")
        code = "100 (connected)" if self.nm_state == "connected" else "30 (disconnected)"
        addr = f"\nIP4.ADDRESS[1]:{self.ipv4}/24" if self.ipv4 else ""
        return _done(argv, f"GENERAL.STATE:{code}{addr}\n")

    def _nmcli_mode(self, argv):
        return _done(argv, f"802-11-wireless.mode:{self.mode}\n")

    def _nmcli_ssid(self, argv):
        return _done(argv, f"{self.ssid}\n")

    def _nmcli_wifi_list(self, argv):
        return _done(argv, f"*:{self.ssid}\n:Neighbour\n")

    # ---- iw ----

    def _iw_link(self, argv):
        if not (self.present and self.nm_state == "connected") or self.link_down:
            return _done(argv, "Not connected.\n")
        return _done(argv, f"Connected to 00:11:22:33:44:66 (on {self.ifname})\n"
                           f"\tSSID: {self.ssid}\n\tfreq: {self.freq}\n\tsignal: -56 dBm\n")

    # ---- ip ----

    def _ip_addr(self, argv):
        entries = [{"ifname": "lo", "addr_info": [
            {"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"}]}]
        info = []
        if self.ipv4:
            info.append({"family": "inet", "local": self.ipv4, "prefixlen": 24, "scope": "global"})
        entries.append({"ifname": self.ifname, "addr_info": info})
        if "dev" in argv:
            want = argv[argv.index("dev") + 1]
            entries = [e for e in entries if e["ifname"] == want]
        return _done(argv, json.dumps(entries))

    def _ip_route(self, argv):
        routes = []
        if self.gateway and self.ipv4:
            routes.append({"dst": "default", "gateway": self.gateway, "dev": self.ifname,
                           "protocol": "dhcp", "metric": 600, "flags": []})
        return _done(argv, json.dumps(routes))

    def _ip_neigh(self, argv):
        if not self.neigh_state:
            return _done(argv, "[]")
        return _done(argv, json.dumps([{"dst": self.gateway, "lladdr": "00:11:22:33:44:55",
                                        "state": [self.neigh_state]}]))


def world_patches(watcher, world, stack: ExitStack, *, now: float = 100_000.0, clock=None) -> None:
    """Enter the patches that run real monitor passes against *world*.

    Every subprocess the watcher's read primitives issue goes to *world*;
    sysfs, the playback query, avahi and the transmit-power read-back get
    fixed answers; the device is a long-booted, configured, online appliance
    whose active client is *world*'s adapter.
    """
    net = watcher.wifi_net
    stack.enter_context(patch.object(net, "run_cmd", world))
    stack.enter_context(patch.object(watcher.wifi_nm, "run_cmd", world))
    stack.enter_context(patch.object(watcher, "run_cmd", world))
    stack.enter_context(patch.object(watcher, "_IW", "/usr/sbin/iw"))
    stack.enter_context(patch("time.monotonic", clock) if clock is not None
                        else patch("time.monotonic", return_value=now))
    stack.enter_context(patch.object(net, "read_link_down", lambda ifname, sys_root=None: world.link_down))
    stack.enter_context(patch.object(watcher.wifi_signal, "read_levels_dbm", lambda path=None: dict(world.levels)))
    stack.enter_context(patch.object(net, "read_operstate", return_value="up"))
    stack.enter_context(patch.object(net, "_sys_read_mac", return_value=""))
    stack.enter_context(patch.object(net, "_sys_path_is_usb", return_value=False))
    stack.enter_context(patch.object(net, "usb_sysfs_paths", return_value=None))
    stack.enter_context(patch.object(net, "list_sysfs_netdevs", return_value=[world.ifname]))
    stack.enter_context(patch.object(net, "find_sysfs_netdev_by_mac", return_value=""))
    stack.enter_context(patch.object(net, "read_ifindex", lambda ifname, sys_root=None: world.ifindex))
    stack.enter_context(patch.object(net, "read_default_routes", lambda path=None: world.routes()))
    stack.enter_context(patch.object(net, "read_arp_table", lambda path=None: world.arp()))
    stack.enter_context(patch.object(watcher.wifi_fingerprint, "_send_datagram",
                                     lambda ifname, gw: world.nudges.append((ifname, gw))))
    stack.enter_context(patch.object(
        watcher, "get_configured_network_state",
        return_value=net.NetworkState(connection_name=world.connection,
                                      connection_uuid=world.connection_uuid)))
    stack.enter_context(patch.object(watcher, "wired_carrier_ifnames", return_value=[]))
    stack.enter_context(patch.object(watcher, "is_wifi_configured", return_value=True))
    stack.enter_context(patch.object(watcher, "query_playing_status", return_value=False))
    stack.enter_context(patch.object(watcher.LOOP_CTX, "check_and_repair_avahi_hostname"))
    stack.enter_context(patch.object(watcher.LOOP_CTX, "maybe_reannounce_mdns"))
    stack.enter_context(patch.object(watcher.STATUS_CTX, "reported_txpower_dbm",
                                     lambda ifname, now: None))
    with watcher.state_lock:
        watcher.STATE.boot_time = 0.0
        watcher.STATE.last_active_path_seen = clock() if clock is not None else now
        watcher.STATE.been_online_this_boot = True
        watcher.STATE.connectivity_ok = True
        watcher.STATE.active_client_ifname = world.ifname
        watcher.STATE.active_client_mac = world.perm_mac
