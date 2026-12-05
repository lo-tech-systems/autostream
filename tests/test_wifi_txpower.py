"""Tests for platform/wifi_txpower.py: the built-in radio's transmit power.

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).parent.parent
for sub in ("core", "platform"):
    p = str(REPO_ROOT / sub)
    if p not in sys.path:
        sys.path.insert(0, p)

import wifi_txpower  # noqa: E402

INFO = """Interface wlan0
\tifindex 3
\twdev 0x1
\taddr b8:27:eb:00:00:01
\tssid Home
\ttype managed
\twiphy 0
\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz
\ttxpower 12.00 dBm
"""


class Recorder:
    """A run_cmd stand-in that records argv and answers from a table."""

    def __init__(self, rc: int = 0, stdout: str = "", stderr: str = ""):
        self.calls: list = []
        self.rc, self.stdout, self.stderr = rc, stdout, stderr

    def __call__(self, argv, timeout=None, warn_on_failure=True):
        self.calls.append(list(argv))
        assert timeout == wifi_txpower.COMMAND_TIMEOUT
        assert warn_on_failure is False
        return SimpleNamespace(returncode=self.rc, stdout=self.stdout, stderr=self.stderr)


class TestLevels:
    @pytest.mark.parametrize("level,dbm", [("low", 6), ("medium", 12), ("high", 20), ("bad", 12)])
    def test_level_dbm(self, level, dbm):
        assert wifi_txpower.level_dbm(level) == dbm

    def test_the_hotspot_raises_low_to_medium(self):
        assert wifi_txpower.effective_level("low", hotspot=True) == "medium"

    @pytest.mark.parametrize("level", ["medium", "high"])
    def test_the_hotspot_leaves_medium_and_high_alone(self, level):
        assert wifi_txpower.effective_level(level, hotspot=True) == level

    def test_low_stays_low_as_a_client(self):
        assert wifi_txpower.effective_level("low", hotspot=False) == "low"

    def test_an_unknown_level_becomes_medium(self):
        assert wifi_txpower.effective_level("max", hotspot=False) == "medium"


class TestParse:
    def test_reads_the_power(self):
        assert wifi_txpower.parse_txpower_dbm(INFO) == 12.0

    def test_reads_a_fractional_power(self):
        assert wifi_txpower.parse_txpower_dbm("\ttxpower 31.00 dBm\n") == 31.0

    @pytest.mark.parametrize("text", ["", None, "Interface wlan0\n\ttype managed\n"])
    def test_no_power_line(self, text):
        assert wifi_txpower.parse_txpower_dbm(text) is None


class TestApply:
    def test_sets_each_built_in_radio_in_mbm(self):
        run = Recorder()
        radio = wifi_txpower.BuiltinRadioPower(run, "/usr/sbin/iw", lambda: ["wlan0"])
        assert radio.apply("high") == ["wlan0"]
        assert run.calls == [["/usr/sbin/iw", "dev", "wlan0", "set", "txpower", "fixed", "2000"]]

    def test_the_hotspot_floor_is_applied(self):
        run = Recorder()
        radio = wifi_txpower.BuiltinRadioPower(run, "/usr/sbin/iw", lambda: ["wlan0"])
        radio.apply("low", hotspot=True)
        assert run.calls[0][-1] == "1200"

    def test_no_built_in_radio_runs_nothing(self):
        run = Recorder()
        radio = wifi_txpower.BuiltinRadioPower(run, "/usr/sbin/iw", lambda: [])
        assert radio.apply("high") == []
        assert run.calls == []

    def test_no_iw_runs_nothing(self):
        run = Recorder()
        radio = wifi_txpower.BuiltinRadioPower(run, None, lambda: ["wlan0"])
        assert radio.apply("high") == []
        assert run.calls == []

    def test_a_refusal_is_not_reported_as_applied(self, caplog):
        run = Recorder(rc=1, stderr="command failed: Network is down (-100)")
        radio = wifi_txpower.BuiltinRadioPower(run, "/usr/sbin/iw", lambda: ["wlan0"])
        with caplog.at_level("DEBUG", logger="wifi_txpower"):
            assert radio.apply("low") == []
        assert "Network is down" in caplog.text


class TestReportedPower:
    def test_reads_the_radio_once_per_interval(self):
        run = Recorder(stdout=INFO)
        radio = wifi_txpower.BuiltinRadioPower(run, "/usr/sbin/iw", lambda: ["wlan0"],
                                               read_interval=30.0)
        assert radio.reported_dbm("wlan0", 100.0) == 12.0
        assert radio.reported_dbm("wlan0", 110.0) == 12.0
        assert len(run.calls) == 1
        assert radio.reported_dbm("wlan0", 131.0) == 12.0
        assert len(run.calls) == 2
        assert run.calls[0] == ["/usr/sbin/iw", "dev", "wlan0", "info"]

    def test_an_apply_makes_the_next_read_due(self):
        run = Recorder(stdout=INFO)
        radio = wifi_txpower.BuiltinRadioPower(run, "/usr/sbin/iw", lambda: ["wlan0"])
        radio.reported_dbm("wlan0", 100.0)
        radio.apply("high")
        radio.reported_dbm("wlan0", 101.0)
        assert [c[-1] for c in run.calls] == ["info", "2000", "info"]

    def test_no_radio_or_a_failed_read_gives_none(self):
        radio = wifi_txpower.BuiltinRadioPower(Recorder(rc=1), "/usr/sbin/iw", lambda: [])
        assert radio.reported_dbm("", 100.0) is None
        assert radio.reported_dbm("wlan0", 100.0) is None
