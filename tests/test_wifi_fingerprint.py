"""Tests for platform/wifi_fingerprint.py: the kernel change detector and the
gateway neighbour nudge.  Every read is faked: no test touches real sysfs,
/proc, sockets or the network.

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for sub in ("core", "platform"):
    p = str(REPO_ROOT / sub)
    if p not in sys.path:
        sys.path.insert(0, p)

import autostream_wifi_network as wifi_net  # noqa: E402
import wifi_fingerprint as fpmod  # noqa: E402


class FakeClock:
    def __init__(self):
        self.t = 0.0
        self.sleeps = []

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        self.t += s


class TestNudge:
    def _nudge(self, states, wait=True, send=None):
        """Nudge with a neighbour row that reads *states* in turn (the last
        one repeats); returns (result, reads, clock)."""
        clock = FakeClock()
        reads = []
        sent = []

        def read_state(gw, ifname):
            reads.append(clock.t)
            return states[min(len(reads) - 1, len(states) - 1)]

        result = fpmod.nudge_gateway(
            "wlan0", "192.168.1.1", wait,
            send=send or (lambda i, g: sent.append((i, g))),
            read_state=read_state, sleep=clock.sleep, clock=clock)
        return result, reads, clock, sent

    def test_no_wait_returns_at_once(self):
        result, reads, clock, sent = self._nudge(["bad"], wait=False)
        assert result == ""
        assert reads == [] and clock.sleeps == []
        assert sent == [("wlan0", "192.168.1.1")]

    def test_valid_entry_costs_one_read(self):
        result, reads, clock, _ = self._nudge([wifi_net.NEIGH_OK])
        assert result == wifi_net.NEIGH_OK
        assert reads == [0.0] and clock.sleeps == []

    def test_fresh_entry_completes_at_the_first_re_read(self):
        result, reads, clock, _ = self._nudge([wifi_net.NEIGH_BAD, wifi_net.NEIGH_OK])
        assert result == wifi_net.NEIGH_OK
        assert clock.sleeps == [pytest.approx(0.02)]

    def test_entry_completing_after_300ms_is_reachable_in_the_same_call(self):
        clock = FakeClock()

        def read_state(gw, ifname):
            return wifi_net.NEIGH_OK if clock.t >= 0.3 else wifi_net.NEIGH_BAD

        result = fpmod.nudge_gateway("wlan0", "192.168.1.1", True, send=lambda i, g: None,
                                     read_state=read_state, sleep=clock.sleep, clock=clock)
        assert result == wifi_net.NEIGH_OK
        assert 0.3 <= clock.t < 0.45

    def test_dead_gateway_returns_the_incomplete_row_at_the_bound(self):
        result, reads, clock, _ = self._nudge([wifi_net.NEIGH_BAD])
        assert result == wifi_net.NEIGH_BAD
        assert clock.t == pytest.approx(fpmod.NUDGE_BOUND)
        assert clock.sleeps[0] == pytest.approx(0.02)
        assert all(s <= fpmod.NUDGE_POLL + 1e-9 for s in clock.sleeps)
        # At once, at 20 ms, every 100 ms from 120 ms to 920 ms, and at 1 s.
        assert len(reads) == 12

    def test_absent_row_at_the_bound(self):
        result, _, _, _ = self._nudge([wifi_net.NEIGH_ABSENT])
        assert result == wifi_net.NEIGH_ABSENT

    def test_send_failure_returns_none_and_logs_once(self, caplog):
        fpmod._send_failed.clear()

        def refuse(ifname, gw):
            raise OSError(101, "Network is unreachable")

        with caplog.at_level("DEBUG", logger="wifi_fingerprint"):
            for _ in range(3):
                result, reads, _, _ = self._nudge([wifi_net.NEIGH_OK], send=refuse)
                assert result is None and reads == []
        assert sum("could not be sent" in r.getMessage() for r in caplog.records) == 1
        assert "wlan0" in fpmod._send_failed
        self._nudge([wifi_net.NEIGH_OK])
        assert "wlan0" not in fpmod._send_failed

    def test_real_send_binds_to_the_interface(self, monkeypatch):
        calls = []

        class FakeSocket:
            def __init__(self, *a):
                calls.append(("socket", a))

            def __enter__(self):
                return self

            def __exit__(self, *a):
                calls.append(("close",))

            def setsockopt(self, level, opt, value):
                calls.append(("setsockopt", opt, value))

            def setblocking(self, flag):
                calls.append(("setblocking", flag))

            def sendto(self, data, addr):
                calls.append(("sendto", data, addr))

        monkeypatch.setattr(fpmod.socket, "socket", FakeSocket)
        fpmod._send_datagram("wlan0", "192.168.1.1")
        assert ("setsockopt", fpmod._SO_BINDTODEVICE, b"wlan0\0") in calls
        assert ("setblocking", False) in calls
        assert ("sendto", b"", ("192.168.1.1", 9)) in calls
        assert calls[-1] == ("close",)


# ---------------------------------------------------------------------------
# The fingerprint
# ---------------------------------------------------------------------------

import errno  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402

ROUTE_HEADER = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
ARP_HEADER = "IP address       HW type     Flags       HW address            Mask     Device\n"


def _route_row(iface, gw, metric=600, flags=0x3):
    hexgw = format(struct.unpack("<L", socket.inet_aton(gw))[0], "08X")
    return f"{iface}\t00000000\t{hexgw}\t{flags:04X}\t0\t0\t{metric}\t00000000\t0\t0\t0\n"


def _arp_row(ip, dev, flags):
    return f"{ip:<16} 0x1         0x{flags:x}         00:11:22:33:44:55     *        {dev}\n"


class World:
    """A tmp_path sysfs tree, /proc tables and an address ioctl."""

    def __init__(self, tmp_path, monkeypatch):
        self.root = tmp_path / "net"
        self.root.mkdir()
        self.route = tmp_path / "route"
        self.arp = tmp_path / "arp"
        self.state = tmp_path / "autostream-network.json"
        self.addresses = {}
        self.route.write_text(ROUTE_HEADER)
        self.arp.write_text(ARP_HEADER)
        monkeypatch.setattr(wifi_net, "PROC_NET_ROUTE", str(self.route))
        monkeypatch.setattr(wifi_net, "PROC_NET_ARP", str(self.arp))
        self.reader = fpmod.FingerprintReader(sys_root=str(self.root), state_path=str(self.state),
                                              ioctl=self.ioctl)

    def ioctl(self, fd, req, buf):
        assert req == 0x8915
        name = buf[:16].rstrip(b"\0").decode()
        if name not in self.addresses:
            raise OSError(errno.EADDRNOTAVAIL, "no address")
        return buf[:20] + socket.inet_aton(self.addresses[name]) + buf[24:]

    def iface(self, name, *, wireless=True, ifindex=3, mac="aa:bb:cc:dd:ee:01",
              operstate="up", carrier="1", ipv4=None, marker="wireless"):
        d = self.root / name
        d.mkdir(exist_ok=True)
        if wireless:
            (d / marker).mkdir(exist_ok=True)
        (d / "ifindex").write_text(f"{ifindex}\n")
        (d / "address").write_text(f"{mac}\n")
        (d / "operstate").write_text(f"{operstate}\n")
        if carrier is not None:
            (d / "carrier").write_text(f"{carrier}\n")
        elif (d / "carrier").exists():
            (d / "carrier").unlink()
        if ipv4:
            self.addresses[name] = ipv4
        else:
            self.addresses.pop(name, None)

    def routes(self, *rows):
        self.route.write_text(ROUTE_HEADER + "".join(rows))

    def neigh(self, *rows):
        self.arp.write_text(ARP_HEADER + "".join(rows))

    def read(self, extra=()):
        return self.reader.read(extra)


@pytest.fixture()
def world(tmp_path, monkeypatch):
    return World(tmp_path, monkeypatch)


class TestFingerprintFields:
    def test_healthy_wlan0(self, world):
        world.iface("wlan0", ipv4="192.168.1.23")
        world.routes(_route_row("wlan0", "192.168.1.1"))
        world.neigh(_arp_row("192.168.1.1", "wlan0", 0x2))
        fp = world.read()
        assert not fp.failed
        (f,) = fp.interfaces
        assert f == fpmod.InterfaceFacts("wlan0", "3", "aa:bb:cc:dd:ee:01", "up", "1",
                                         "192.168.1.23", "192.168.1.1", "ok")
        assert fp.addresses() == {"wlan0": "192.168.1.23"}
        assert fp.ifindexes() == {"wlan0": 3}
        assert fp.gateways() == {"wlan0": "192.168.1.1"}
        assert fp.routes == {"wlan0": "192.168.1.1"}

    @pytest.mark.parametrize("operstate", ["dormant", "down"])
    def test_operstates_are_kept_as_text(self, world, operstate):
        world.iface("wlan0", operstate=operstate.upper(), carrier="0")
        (f,) = world.read().interfaces
        assert (f.operstate, f.carrier) == (operstate, "0")

    def test_unknown_operstate_without_carrier_file(self, world):
        world.iface("wlan1", operstate="unknown", carrier=None, ipv4="192.168.1.30")
        (f,) = world.read().interfaces
        assert (f.operstate, f.carrier, f.ipv4) == ("unknown", "", "192.168.1.30")

    def test_phy80211_marker_counts_as_wireless(self, world):
        world.iface("wlan0", marker="phy80211")
        assert [f.ifname for f in world.read().interfaces] == ["wlan0"]

    @pytest.mark.parametrize("carrier", ["1", "0"])
    def test_wired_by_name(self, world, carrier):
        world.iface("eth0", wireless=False, carrier=carrier)
        world.iface("enp1s0", wireless=False, carrier=carrier, ifindex=4)
        fp = world.read()
        assert [f.ifname for f in fp.interfaces] == ["enp1s0", "eth0"]
        assert {f.carrier for f in fp.interfaces} == {carrier}

    def test_other_interfaces_are_ignored(self, world):
        world.iface("lo", wireless=False)
        world.iface("hci0", wireless=False)
        world.iface("docker0", wireless=False)
        assert world.read().interfaces == ()

    def test_adapter_known_only_to_networkmanager_is_included(self, world):
        world.iface("wlx001122334455", wireless=False)
        assert world.read().interfaces == ()
        names = [f.ifname for f in world.read(extra=["wlx001122334455"]).interfaces]
        assert names == ["wlx001122334455"]

    def test_vanished_extra_interface_reads_as_missing(self, world):
        (f,) = world.read(extra=["wlan9"]).interfaces
        assert (f.ifindex, f.mac, f.operstate, f.carrier) == ("?", "?", "?", "")

    def test_zero_mac_is_empty(self, world):
        world.iface("wlan0", mac="00:00:00:00:00:00")
        assert world.read().interfaces[0].mac == ""

    def test_no_default_route(self, world):
        world.iface("wlan0")
        world.routes(_route_row("wlan0", "192.168.1.1", flags=0x1))
        f = world.read().interfaces[0]
        assert (f.gateway, f.neigh) == ("", "")

    def test_lowest_metric_default_wins(self, world):
        world.iface("wlan0")
        world.routes(_route_row("wlan0", "192.168.1.1", 600), _route_row("wlan0", "192.168.1.254", 50))
        assert world.read().interfaces[0].gateway == "192.168.1.254"

    @pytest.mark.parametrize("flags,state", [(0x2, "ok"), (0x0, "bad"), (0x6, "ok")])
    def test_neighbour_states(self, world, flags, state):
        world.iface("wlan0")
        world.routes(_route_row("wlan0", "192.168.1.1"))
        world.neigh(_arp_row("192.168.1.1", "wlan0", flags))
        assert world.read().interfaces[0].neigh == state

    def test_absent_neighbour(self, world):
        world.iface("wlan0")
        world.routes(_route_row("wlan0", "192.168.1.1"))
        world.neigh(_arp_row("192.168.1.1", "eth0", 0x2))
        assert world.read().interfaces[0].neigh == "absent"

    def test_other_ioctl_error_is_a_sentinel(self, world):
        world.iface("wlan0")

        def broken(fd, req, buf):
            raise OSError(errno.EIO, "io")

        world.reader._ioctl = broken
        assert world.read().interfaces[0].ipv4 == "?"


class TestFingerprintChanges:
    def test_same_world_is_equal(self, world):
        world.iface("wlan0", ipv4="192.168.1.23")
        assert world.read() == world.read()

    def test_signal_level_is_not_part_of_it(self, world, tmp_path):
        world.iface("wlan0", ipv4="192.168.1.23")
        first = world.read()
        (tmp_path / "wireless").write_text("anything")  # the signal lives elsewhere
        assert world.read() == first

    def test_state_file_mtime_change(self, world):
        world.iface("wlan0")
        world.state.write_text("{}")
        os.utime(world.state, ns=(1_000_000_000, 1_000_000_000))
        first = world.read()
        os.utime(world.state, ns=(2_000_000_000, 2_000_000_000))
        second = world.read()
        assert first != second
        assert fpmod.diff(first, second) == [("", "state_file", 1_000_000_000, 2_000_000_000)]

    def test_interface_appears_and_disappears(self, world):
        empty = world.read()
        world.iface("wlan1", ifindex=7)
        present = world.read()
        assert fpmod.diff(empty, present) == [("wlan1", "present", False, True)]
        shutil.rmtree(world.root / "wlan1")
        assert fpmod.diff(present, world.read()) == [("wlan1", "present", True, False)]

    def test_same_name_new_ifindex(self, world):
        world.iface("wlan1", ifindex=7, mac="aa:bb:cc:dd:ee:07")
        first = world.read()
        world.iface("wlan1", ifindex=8, mac="aa:bb:cc:dd:ee:08")
        changes = fpmod.diff(first, world.read())
        assert ("wlan1", "ifindex", "7", "8") in changes
        assert ("wlan1", "mac", "aa:bb:cc:dd:ee:07", "aa:bb:cc:dd:ee:08") in changes

    def test_carrier_and_address_loss(self, world):
        world.iface("wlan0", ipv4="192.168.1.23")
        first = world.read()
        world.iface("wlan0", carrier="0", operstate="dormant")
        changes = fpmod.diff(first, world.read())
        assert changes == [("wlan0", "operstate", "up", "dormant"),
                           ("wlan0", "carrier", "1", "0"),
                           ("wlan0", "ipv4", "192.168.1.23", "")]
        assert fpmod.describe_diff(changes) == (
            "wlan0 operstate up->dormant, wlan0 carrier 1->0, wlan0 ipv4 192.168.1.23->")

    def test_diff_is_capped(self, world):
        empty = world.read()
        for i in range(12):
            world.iface(f"wlan{i}", ifindex=10 + i)
        assert len(fpmod.diff(empty, world.read())) == fpmod.DIFF_LIMIT

    def test_no_previous_reading_is_no_diff(self, world):
        assert fpmod.diff(None, world.read()) == []


class TestFingerprintFailure:
    def test_unreadable_route_table_fails(self, world, monkeypatch, tmp_path):
        world.iface("wlan0")
        monkeypatch.setattr(wifi_net, "PROC_NET_ROUTE", str(tmp_path / "missing"))
        fp = world.read()
        assert fp.failed and fp.reason

    def test_unreadable_arp_table_fails(self, world, monkeypatch, tmp_path):
        monkeypatch.setattr(wifi_net, "PROC_NET_ARP", str(tmp_path / "missing"))
        assert world.read().failed

    def test_unreadable_sys_class_net_fails(self, tmp_path):
        reader = fpmod.FingerprintReader(sys_root=str(tmp_path / "nope"))
        assert reader.read().failed

    def test_a_detector_bug_fails_rather_than_raising(self, world, monkeypatch):
        world.iface("wlan0")
        world.routes(_route_row("wlan0", "192.168.1.1"))
        monkeypatch.setattr(wifi_net, "neigh_state", lambda *a: 1 / 0)
        assert world.read().failed

    def test_failed_differs_from_healthy(self, world, monkeypatch, tmp_path):
        world.iface("wlan0")
        ok = world.read()
        monkeypatch.setattr(wifi_net, "PROC_NET_ROUTE", str(tmp_path / "missing"))
        assert world.read() != ok
