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
