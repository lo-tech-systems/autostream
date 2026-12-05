"""The debug-level Wi-Fi link-statistics line: station-dump and ping parsing,
counter differences, the rate limit, and the monitor-loop step gating."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

_PLATFORM = str(Path(__file__).parent.parent / "platform")
if _PLATFORM not in sys.path:
    sys.path.insert(0, _PLATFORM)

import wifi_linkstats as ls  # noqa: E402

STATION_DUMP = """Station 11:22:33:44:55:66 (on wlan0)
\tinactive time:\t40 ms
\trx bytes:\t5000
\trx packets:\t50
\ttx bytes:\t100000
\ttx packets:\t90
\ttx retries:\t10
\ttx failed:\t2
\tbeacon loss:\t0
\tsignal:  \t-61 [-61] dBm
\tsignal avg:\t-63 dBm
\ttx bitrate:\t72.2 MBit/s MCS 7 short GI
\trx bitrate:\t65.0 MBit/s
"""

PING_OK = """PING 192.168.1.1 (192.168.1.1) from 192.168.1.20 wlan0: 56(84) bytes of data.
64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=3.42 ms
"""


def _dump(tx_bytes, retries, failed):
    return (STATION_DUMP.replace("tx bytes:\t100000", f"tx bytes:\t{tx_bytes}")
            .replace("tx retries:\t10", f"tx retries:\t{retries}")
            .replace("tx failed:\t2", f"tx failed:\t{failed}"))


class _Runner:
    """A run_cmd stand-in returning queued stdout per binary."""

    def __init__(self, dumps, pings):
        self.dumps = list(dumps)
        self.pings = list(pings)
        self.calls = []

    def __call__(self, cmd, timeout=None, warn_on_failure=True):
        self.calls.append(cmd)
        out = self.dumps.pop(0) if cmd[0] == "iw" else self.pings.pop(0)
        return SimpleNamespace(returncode=0 if out is not None else 1, stdout=out or "")


class TestParsers:
    def test_station_dump_fields(self):
        f = ls.parse_station_dump(STATION_DUMP)
        assert f["signal"] == "-61 [-61] dBm"
        assert f["tx bitrate"] == "72.2 MBit/s MCS 7 short GI"
        assert f["tx retries"] == "10"

    def test_station_dump_reads_only_the_first_station(self):
        f = ls.parse_station_dump(STATION_DUMP + "Station aa:aa:aa:aa:aa:aa (on wlan0)\n\tsignal:\t-90 dBm\n")
        assert f["signal"] == "-61 [-61] dBm"

    def test_station_dump_not_associated(self):
        assert ls.parse_station_dump("") == {}

    def test_ping_rtt(self):
        assert ls.parse_ping_rtt_ms(PING_OK) == 3.42
        assert ls.parse_ping_rtt_ms("1 packets transmitted, 0 received") is None


class TestSampler:
    def _sampler(self, runner, interval=10.0):
        return ls.LinkStatsSampler(run=runner, iw="iw", ping="ping",
                                   gateway_for=lambda ifname: "192.168.1.1", interval=interval)

    def test_first_line_shows_totals(self):
        s = self._sampler(_Runner([STATION_DUMP], [PING_OK]))
        line = s.sample("wlan0", 100.0)
        assert line.startswith("Wi-Fi link wlan0: signal -61 [-61] dBm")
        assert "tx retries 10" in line and "tx failed 2" in line
        assert "gateway 192.168.1.1 3.4 ms" in line
        assert "kbit/s" not in line

    def test_second_line_shows_differences_and_rate(self):
        runner = _Runner([_dump(100000, 10, 2), _dump(125000, 25, 2)], [PING_OK, None])
        s = self._sampler(runner)
        s.sample("wlan0", 100.0)
        line = s.sample("wlan0", 110.0)
        assert "tx retries +15" in line and "tx failed +0" in line
        assert "sent 20 kbit/s" in line          # 25000 bytes in 10 s
        assert "gateway 192.168.1.1 no reply" in line

    def test_counter_going_down_reads_reset(self):
        runner = _Runner([_dump(100000, 10, 2), _dump(500, 1, 0)], [PING_OK, PING_OK])
        s = self._sampler(runner)
        s.sample("wlan0", 100.0)
        line = s.sample("wlan0", 110.0)
        assert "tx retries reset" in line and "tx failed reset" in line
        assert "kbit/s" not in line

    def test_rate_limited(self):
        runner = _Runner([STATION_DUMP], [PING_OK])
        s = self._sampler(runner)
        assert s.sample("wlan0", 100.0) is not None
        assert s.sample("wlan0", 105.0) is None
        assert len(runner.calls) == 2              # no commands for the skipped sample

    def test_not_associated_and_no_gateway(self):
        s = ls.LinkStatsSampler(run=_Runner([""], []), iw="iw", ping="ping",
                                gateway_for=lambda ifname: "")
        assert s.sample("wlan0", 1.0) == "Wi-Fi link wlan0: not associated"

    def test_missing_binaries_run_nothing(self):
        runner = MagicMock()
        s = ls.LinkStatsSampler(run=runner, iw=None, ping=None, gateway_for=lambda i: "10.0.0.1")
        assert "gateway 10.0.0.1 no reply" in s.sample("wlan0", 1.0)
        runner.assert_not_called()


class TestStep:
    def _ctx(self, sampler, level):
        logger = logging.getLogger("test_wifi_linkstats")
        logger.setLevel(level)
        verdict = SimpleNamespace(CONTINUE="continue", OWN_PASS="own")
        return SimpleNamespace(sample_link_stats=sampler, logger=logger, Verdict=verdict)

    def _hctx(self, connected=True, active=True):
        facts = SimpleNamespace(active_client=SimpleNamespace(ifname="wlan0") if active else None)
        return SimpleNamespace(facts=facts, wifi_connected=connected, now=50.0)

    def _step(self):
        import wifi_loop
        return wifi_loop.step_link_stats

    def test_logs_at_debug(self, caplog):
        sampler = MagicMock(return_value="Wi-Fi link wlan0: signal -60 dBm")
        ctx = self._ctx(sampler, logging.DEBUG)
        with caplog.at_level(logging.DEBUG, logger="test_wifi_linkstats"):
            assert self._step()(ctx, self._hctx()) == "continue"
        sampler.assert_called_once_with("wlan0", 50.0)
        assert "Wi-Fi link wlan0: signal -60 dBm" in caplog.text

    def test_silent_above_debug(self):
        sampler = MagicMock()
        assert self._step()(self._ctx(sampler, logging.INFO), self._hctx()) == "continue"
        sampler.assert_not_called()

    def test_skipped_without_a_connected_client(self):
        sampler = MagicMock()
        ctx = self._ctx(sampler, logging.DEBUG)
        self._step()(ctx, self._hctx(connected=False))
        self._step()(ctx, self._hctx(active=False))
        sampler.assert_not_called()

    def test_sampler_failure_never_breaks_the_pass(self):
        ctx = self._ctx(MagicMock(side_effect=RuntimeError("boom")), logging.DEBUG)
        assert self._step()(ctx, self._hctx()) == "continue"
