"""Tests for dial_info.py — the idle screen's read-only info page data
gatherer. No hardware imports: every source is faked (subprocess.run,
socket, os.statvfs, the network poller's view) so this suite runs anywhere.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).parent.parent
_DIAL = str(REPO_ROOT / "dial")
if _DIAL not in sys.path:
    sys.path.insert(0, _DIAL)

from autostream_wifi_signal import SIGNAL_NORMAL, SIGNAL_STRONG, SIGNAL_WEAK  # noqa: E402
from dial_info import (  # noqa: E402
    INFO_LABELS,
    SIGNAL_DISCONNECTED,
    _BLANK,
    _ipv4,
    configured_ssid,
    gather_dial_info,
    signal_category_from_dbm,
    wifi_status,
)


def _completed(stdout="", returncode=0):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr="")


def _view(link="connected", ssid="HomeNet", signal=SIGNAL_STRONG, configured="HomeNet"):
    """A stand-in for dial_network.NetworkView (read duck-typed)."""
    return SimpleNamespace(link=link, ssid=ssid, signal=signal, configured_ssid=configured)


# ---------------------------------------------------------------------------
# gather_dial_info: shape, order, name/version pass-through.
# ---------------------------------------------------------------------------

class TestGatherShape:
    def _patched(self, **overrides):
        defaults = dict(
            ipv4=lambda: "192.168.1.20",
            disk=lambda: "14.2 GB",
        )
        defaults.update(overrides)
        return patch.multiple(
            "dial_info",
            _ipv4=MagicMock(side_effect=defaults["ipv4"]),
            _disk_free=MagicMock(side_effect=defaults["disk"]),
        )

    def test_returns_seven_pairs_in_order_with_fixed_labels(self):
        with self._patched():
            rows = gather_dial_info("Kitchen Dial", "1.4.0", network=_view(), sd_health="87% Good")
        assert len(rows) == 7
        assert tuple(label for label, _ in rows) == INFO_LABELS
        assert rows[0] == ("WiFi", "HomeNet")
        assert rows[1] == ("Signal", SIGNAL_STRONG)
        assert rows[2] == ("IPv4", "192.168.1.20")
        assert rows[3] == ("Dial name", "Kitchen Dial")
        assert rows[4] == ("Firmware", "1.4.0")
        assert rows[5] == ("Disk free", "14.2 GB")
        assert rows[6] == ("SD health", "87% Good")

    def test_sd_health_defaults_to_dash_when_none(self):
        with self._patched():
            rows = gather_dial_info("Kitchen Dial", "1.4.0")
        assert dict(rows)["SD health"] == _BLANK

    def test_blank_name_and_version_become_dash(self):
        with self._patched():
            rows = gather_dial_info("   ", "")
        assert dict(rows)["Dial name"] == _BLANK
        assert dict(rows)["Firmware"] == _BLANK

    def test_an_unnamed_dial_shows_its_uuid_in_the_name_row(self):
        for unnamed in ("", "   ", None):
            with self._patched():
                rows = gather_dial_info(unnamed, "1.0", uuid="0123456789abcdef")
            assert dict(rows)["Dial name"] == "0123456789abcdef"

    def test_a_named_dial_shows_its_name_not_its_uuid(self):
        with self._patched():
            rows = gather_dial_info("Kitchen Dial", "1.0", uuid="0123456789abcdef")
        assert dict(rows)["Dial name"] == "Kitchen Dial"

    def test_no_name_and_no_uuid_shows_a_dash(self):
        for uuid in ("", "  ", None):
            with self._patched():
                rows = gather_dial_info("", "1.0", uuid=uuid)
            assert dict(rows)["Dial name"] == _BLANK

    def test_name_is_stripped(self):
        with self._patched():
            rows = gather_dial_info("  Kitchen Dial  ", "1.0")
        assert dict(rows)["Dial name"] == "Kitchen Dial"

    def test_never_raises_when_every_source_blows_up(self):
        boom = lambda *a: (_ for _ in ()).throw(RuntimeError("boom"))  # noqa: E731
        with self._patched(ipv4=boom, disk=boom), patch("dial_info._wifi_rows", side_effect=boom):
            rows = gather_dial_info("Kitchen Dial", "1.4.0", network=_view())
        assert dict(rows)["IPv4"] == _BLANK
        assert dict(rows)["WiFi"] == _BLANK
        assert dict(rows)["Signal"] == _BLANK
        assert dict(rows)["Disk free"] == _BLANK
        # name/version are unaffected by the other sources blowing up.
        assert dict(rows)["Dial name"] == "Kitchen Dial"
        assert dict(rows)["Firmware"] == "1.4.0"

    def test_a_gather_spawns_nothing_when_the_socket_finds_the_address(self):
        fake_sock = MagicMock()
        fake_sock.__enter__ = MagicMock(return_value=fake_sock)
        fake_sock.__exit__ = MagicMock(return_value=False)
        fake_sock.getsockname.return_value = ("192.168.1.20", 54321)
        with patch("dial_info.socket.socket", return_value=fake_sock), \
             patch("dial_info.subprocess.run", side_effect=AssertionError("no subprocess")):
            rows = dict(gather_dial_info("Dial", "1.0", network=_view()))
        assert (rows["WiFi"], rows["Signal"], rows["IPv4"]) == ("HomeNet", SIGNAL_STRONG, "192.168.1.20")


# ---------------------------------------------------------------------------
# IPv4: socket trick, then the `ip` fallback, then "-".
# ---------------------------------------------------------------------------

class TestIPv4:
    def test_socket_path_returns_local_endpoint_address(self):
        fake_sock = MagicMock()
        fake_sock.__enter__ = MagicMock(return_value=fake_sock)
        fake_sock.__exit__ = MagicMock(return_value=False)
        fake_sock.getsockname.return_value = ("192.168.1.20", 54321)
        with patch("dial_info.socket.socket", return_value=fake_sock):
            assert _ipv4() == "192.168.1.20"

    def test_socket_failure_falls_back_to_ip_command(self):
        # Realistic `ip -4 -o addr show scope global` output: only the
        # global-scope interface is listed (loopback is scope host, so the
        # command itself never reports it).
        with patch("dial_info.socket.socket", side_effect=OSError("no route")):
            with patch(
                "dial_info._run",
                return_value=_completed(
                    stdout="2: eth0    inet 192.168.1.20/24 brd 192.168.1.255 scope global eth0\n",
                ),
            ):
                assert _ipv4() == "192.168.1.20"

    def test_both_failing_returns_none(self):
        with patch("dial_info.socket.socket", side_effect=OSError("no route")):
            with patch("dial_info._run", return_value=None):
                assert _ipv4() is None

    def test_gather_reports_dash_when_both_ipv4_sources_fail(self):
        with patch("dial_info.socket.socket", side_effect=OSError("no route")), \
             patch("dial_info._run", return_value=None):
            rows = gather_dial_info("Kitchen Dial", "1.0")
        assert dict(rows)["IPv4"] == _BLANK


# ---------------------------------------------------------------------------
# WiFi: the network poller's view (the watcher's SSIDs, the shared grading).
# ---------------------------------------------------------------------------

class TestWifiStatus:
    def test_joined_network_and_category_from_the_view(self):
        assert wifi_status(_view(ssid="Office:Net", signal=SIGNAL_NORMAL)) == ("Office:Net", SIGNAL_NORMAL)

    def test_missing_parts_are_dashes(self):
        assert wifi_status(_view(ssid="", signal="")) == (_BLANK, _BLANK)

    @pytest.mark.parametrize("link", ["down", "ignored", "unknown"])
    def test_not_joined_is_the_dash_pair(self, link):
        assert wifi_status(_view(link=link)) == (_BLANK, _BLANK)

    def test_no_view_is_the_dash_pair(self):
        assert wifi_status(None) == (_BLANK, _BLANK)

    def test_configured_ssid_from_the_view(self):
        assert configured_ssid(_view(configured="HomeNet")) == "HomeNet"
        assert configured_ssid(_view(configured="")) is None
        assert configured_ssid(None) is None

    def test_spawns_nothing(self):
        with patch("dial_info.subprocess.run", side_effect=AssertionError("no subprocess")):
            wifi_status(_view())
            configured_ssid(_view())


# ---------------------------------------------------------------------------
# Signal categorisation: pure functions, pinned exactly at the boundaries.
# ---------------------------------------------------------------------------

class TestSignalCategories:
    @pytest.mark.parametrize("dbm,expected", [(-90, SIGNAL_WEAK), (-80, SIGNAL_WEAK),
                                               (-79, SIGNAL_NORMAL), (-62, SIGNAL_NORMAL),
                                               (-61, SIGNAL_STRONG), (-30, SIGNAL_STRONG)])
    def test_dbm_thresholds(self, dbm, expected):
        assert signal_category_from_dbm(dbm) == expected


# ---------------------------------------------------------------------------
# Disk free: os.statvfs, GB above 1GB else MB; OSError -> "-".
# ---------------------------------------------------------------------------

class TestDiskFree:
    @staticmethod
    def _statvfs(f_bavail, f_frsize):
        result = MagicMock()
        result.f_bavail = f_bavail
        result.f_frsize = f_frsize
        return result

    def test_gigabytes_formatted_to_one_decimal(self):
        # 14.2 GB = 14.2 * 1024**3 bytes, f_frsize=1 for a clean byte count.
        free_bytes = int(14.2 * 1024 ** 3)
        with patch("dial_info.os.statvfs", return_value=self._statvfs(free_bytes, 1)):
            rows = gather_dial_info("Dial", "1.0")
        assert dict(rows)["Disk free"] == "14.2 GB"

    def test_megabytes_used_below_one_gigabyte(self):
        free_bytes = 512 * 1024 ** 2
        with patch("dial_info.os.statvfs", return_value=self._statvfs(free_bytes, 1)):
            rows = gather_dial_info("Dial", "1.0")
        assert dict(rows)["Disk free"] == "512 MB"

    def test_oserror_becomes_dash(self):
        with patch("dial_info.os.statvfs", side_effect=OSError("no such device")):
            rows = gather_dial_info("Dial", "1.0")
        assert dict(rows)["Disk free"] == _BLANK


# ---------------------------------------------------------------------------
# Subprocess timeouts are caught, never raised.
# ---------------------------------------------------------------------------

class TestSubprocessTimeout:
    def test_ip_command_timeout_never_raises(self):
        with patch("dial_info.socket.socket", side_effect=OSError("no route")):
            with patch(
                "dial_info.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd="ip", timeout=2.0),
            ):
                assert _ipv4() is None

    def test_gather_dial_info_never_raises_on_timeout(self):
        with patch("dial_info.socket.socket", side_effect=OSError("no route")), \
             patch("dial_info.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="x", timeout=2.0)):
            rows = gather_dial_info("Dial", "1.0", network=_view(link="down", configured=""))
        assert dict(rows)["IPv4"] == _BLANK
        assert dict(rows)["WiFi"] == _BLANK
        assert dict(rows)["Signal"] == SIGNAL_DISCONNECTED


# ---------------------------------------------------------------------------
# The (WiFi, Signal) rows against the network poller's own verdict, and the
# configured-network fallback used while the dial is not joined to anything.
# ---------------------------------------------------------------------------

class TestWifiRowsAgainstTheWatcher:
    def _rows(self, network):
        with patch("dial_info._ipv4", return_value="10.0.0.5"), \
             patch("dial_info._disk_free", return_value="1.0 GB"):
            return dict(gather_dial_info("Dial", "1.0", network=network))

    def test_connected_shows_joined_network_and_category(self):
        rows = self._rows(_view())
        assert (rows["WiFi"], rows["Signal"]) == ("HomeNet", SIGNAL_STRONG)

    def test_down_shows_configured_ssid_and_disconnected(self):
        rows = self._rows(_view(link="down", ssid="", signal="", configured="HomeNet"))
        assert (rows["WiFi"], rows["Signal"]) == ("HomeNet", SIGNAL_DISCONNECTED)

    def test_down_overrides_a_stale_joined_reading(self):
        rows = self._rows(_view(link="down", ssid="Elsewhere", signal=SIGNAL_WEAK, configured="HomeNet"))
        assert (rows["WiFi"], rows["Signal"]) == ("HomeNet", SIGNAL_DISCONNECTED)

    def test_down_with_nothing_configured_shows_dash_and_disconnected(self):
        rows = self._rows(_view(link="down", configured=""))
        assert (rows["WiFi"], rows["Signal"]) == (_BLANK, SIGNAL_DISCONNECTED)

    def test_setup_hotspot_shows_configured_and_disconnected(self):
        rows = self._rows(_view(link="ignored", configured="HomeNet"))
        assert (rows["WiFi"], rows["Signal"]) == ("HomeNet", SIGNAL_DISCONNECTED)

    def test_no_view_keeps_the_dash_pair(self):
        rows = self._rows(None)
        assert (rows["WiFi"], rows["Signal"]) == (_BLANK, _BLANK)

    def test_unknown_verdict_keeps_the_dash_pair(self):
        rows = self._rows(_view(link="unknown"))
        assert (rows["WiFi"], rows["Signal"]) == (_BLANK, _BLANK)

    def test_configured_ssid_raising_degrades_to_dash(self):
        with patch("dial_info._ipv4", return_value="10.0.0.5"), \
             patch("dial_info._disk_free", return_value="1.0 GB"), \
             patch("dial_info.configured_ssid", side_effect=RuntimeError("boom")):
            rows = dict(gather_dial_info("Dial", "1.0", network=_view(link="down")))
        assert (rows["WiFi"], rows["Signal"]) == (_BLANK, SIGNAL_DISCONNECTED)
