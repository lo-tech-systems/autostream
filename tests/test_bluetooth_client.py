"""Tests for core/autostream_bluetooth_client.py.

Covers:
  - BluetoothClient against a real Unix-domain socket server (one JSON
    request/reply per connection)
  - bluetooth_installed() / bluetooth_services_enabled() /
    bluetooth_onboard_enabled() gating helpers
  - classify_loopback_hw() and the presentation strings
"""
from __future__ import annotations

import json
import socket
import sys
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).parent.parent
_core = str(REPO_ROOT / "core")
if _core not in sys.path:
    sys.path.insert(0, _core)

from autostream_bluetooth_client import (
    BLUETOOTH_CAPTURE_DEVICE,
    BLUETOOTH_PLAYBACK_DEVICE,
    BluetoothClient,
    classify_loopback_hw,
    get_bluetooth_socket_path,
)
from autostream_bluetooth_facts import (
    bluetooth_installed,
    bluetooth_onboard_enabled,
    bluetooth_services_enabled,
)
from autostream_bluetooth_presentation import (
    BLUETOOTH_ENABLE_REFUSED_TEXT,
    bluetooth_input_fragment_text,
    bluetooth_paired_row_text,
    onboard_refused_text,
)
import autostream_bluetooth_protocol
from autostream_bluetooth_protocol import REQUEST_FIELDS

pytestmark = pytest.mark.skipif(
    not hasattr(socket, "AF_UNIX"), reason="AF_UNIX sockets not available on this platform"
)


# ---------------------------------------------------------------------------
# Fake one-shot Unix-socket server
# ---------------------------------------------------------------------------

class _FakeBluetoothServer:
    """Accepts exactly one connection, records the request, sends one reply.

    ``reply`` may be a dict (JSON-encoded + newline), raw bytes (sent as-is,
    for malformed-response tests), or None (close without sending anything).
    """

    def __init__(self, socket_path: str, reply, *, delay: float = 0.0):
        self.socket_path = socket_path
        self.reply = reply
        self.delay = delay
        self.received: bytes = b""
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(socket_path)
        self._srv.listen(1)
        self._srv.settimeout(5.0)
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> "_FakeBluetoothServer":
        self._thread.start()
        return self

    def _run(self) -> None:
        try:
            conn, _ = self._srv.accept()
        except OSError:
            return
        try:
            buf = b""
            conn.settimeout(5.0)
            while b"\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            self.received = buf
            if self.delay:
                time.sleep(self.delay)
            if self.reply is None:
                return
            try:
                if isinstance(self.reply, (bytes, bytearray)):
                    conn.sendall(self.reply)
                else:
                    conn.sendall((json.dumps(self.reply) + "\n").encode("utf-8"))
            except OSError:
                pass  # client already timed out and closed its end
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def join(self, timeout: float = 5.0) -> None:
        self._thread.join(timeout=timeout)
        try:
            self._srv.close()
        except OSError:
            pass


def _server(tmp_path: Path, reply, **kwargs) -> _FakeBluetoothServer:
    sock_path = str(tmp_path / "bluetooth.sock")
    srv = _FakeBluetoothServer(sock_path, reply, **kwargs).start()
    return srv


# ---------------------------------------------------------------------------
# Socket path resolution
# ---------------------------------------------------------------------------

class TestSocketPath:
    def test_default_path(self, monkeypatch):
        monkeypatch.delenv("AUTOSTREAM_BLUETOOTH_SOCKET", raising=False)
        assert get_bluetooth_socket_path() == "/run/autostream-bluetooth/bluetooth.sock"

    def test_env_override(self, monkeypatch):
        monkeypatch.setenv("AUTOSTREAM_BLUETOOTH_SOCKET", "/tmp/custom.sock")
        assert get_bluetooth_socket_path() == "/tmp/custom.sock"

    def test_client_uses_injected_path(self):
        c = BluetoothClient("/tmp/injected.sock")
        assert c._socket_path == "/tmp/injected.sock"


# ---------------------------------------------------------------------------
# Successful commands
# ---------------------------------------------------------------------------

class TestCommandsSucceed:
    def test_status_returns_dict(self, tmp_path):
        payload = {
            "ok": True, "adapter_present": True,
            "paired": {"mac": "AA:BB:CC:DD:EE:FF", "name": "Technics SL-1200"},
            "link": "connected", "streaming": True, "scanning": False,
        }
        srv = _server(tmp_path, payload)
        c = BluetoothClient(srv.socket_path)
        result = c.status()
        srv.join()
        assert result == payload
        sent_cmd = json.loads(srv.received.strip())
        assert sent_cmd == {"cmd": "status"}

    def test_pair_sends_mac_field(self, tmp_path):
        srv = _server(tmp_path, {"ok": True})
        c = BluetoothClient(srv.socket_path)
        result = c.pair("AA:BB:CC:DD:EE:FF")
        srv.join()
        assert result == {"ok": True}
        assert json.loads(srv.received.strip()) == {"cmd": "pair", "mac": "AA:BB:CC:DD:EE:FF"}

    @pytest.mark.parametrize("method,cmd", [
        ("window_start", "window_start"), ("window_stop", "window_stop"),
        ("window_poll", "window_poll"),
    ])
    def test_window_commands_send_their_cmd(self, tmp_path, method, cmd):
        payload = {"ok": True, "state": "open"}
        srv = _server(tmp_path, payload)
        c = BluetoothClient(srv.socket_path)
        result = getattr(c, method)()
        srv.join()
        assert result == payload
        assert json.loads(srv.received.strip()) == {"cmd": cmd}

    @pytest.mark.parametrize("gone", ["scan_start", "scan_stop", "scan_results", "pair_status"])
    def test_the_scan_commands_are_gone(self, gone):
        assert not hasattr(BluetoothClient, gone)

    def test_forget_sends_correct_cmd(self, tmp_path):
        srv = _server(tmp_path, {"ok": True})
        c = BluetoothClient(srv.socket_path)
        result = c.forget()
        srv.join()
        assert result == {"ok": True}
        assert json.loads(srv.received.strip()) == {"cmd": "forget"}

    def test_configure_sends_buffer_ms(self, tmp_path):
        srv = _server(tmp_path, {"ok": True})
        c = BluetoothClient(srv.socket_path)
        result = c.configure(250)
        srv.join()
        assert result == {"ok": True}
        assert json.loads(srv.received.strip()) == {"cmd": "configure", "buffer_ms": 250}

    def test_configure_sends_only_the_flag(self, tmp_path):
        srv = _server(tmp_path, {"ok": True})
        c = BluetoothClient(srv.socket_path)
        assert c.configure(always_discoverable=True) == {"ok": True}
        srv.join()
        assert json.loads(srv.received.strip()) == {"cmd": "configure",
                                                     "always_discoverable": True}

    def test_configure_sends_both_when_given(self, tmp_path):
        srv = _server(tmp_path, {"ok": True})
        c = BluetoothClient(srv.socket_path)
        c.configure(buffer_ms=300, always_discoverable=False)
        srv.join()
        assert json.loads(srv.received.strip()) == {
            "cmd": "configure", "buffer_ms": 300, "always_discoverable": False}

    def test_set_log_level(self, tmp_path):
        srv = _server(tmp_path, {"ok": True})
        c = BluetoothClient(srv.socket_path)
        assert c.set_log_level("debug") == {"ok": True}
        srv.join()
        assert json.loads(srv.received.strip()) == {"cmd": "set_log_level", "level": "debug"}


# ---------------------------------------------------------------------------
# Quiet failure paths
# ---------------------------------------------------------------------------

class TestQuietFailures:
    def test_socket_absent_returns_none(self, tmp_path):
        c = BluetoothClient(str(tmp_path / "does-not-exist.sock"))
        assert c.status() is None

    def test_connection_closed_without_reply_returns_none(self, tmp_path):
        srv = _server(tmp_path, None)
        c = BluetoothClient(srv.socket_path)
        result = c.status()
        srv.join()
        assert result is None

    def test_malformed_json_returns_none(self, tmp_path):
        srv = _server(tmp_path, b"not-json\n")
        c = BluetoothClient(srv.socket_path)
        result = c.status()
        srv.join()
        assert result is None

    def test_non_object_response_returns_none(self, tmp_path):
        srv = _server(tmp_path, b'["not", "an", "object"]\n')
        c = BluetoothClient(srv.socket_path)
        result = c.status()
        srv.join()
        assert result is None

    def test_the_client_waits_the_protocols_time(self):
        assert BluetoothClient.TIMEOUT == autostream_bluetooth_protocol.CLIENT_WAIT_S

    def test_timeout_returns_none(self, tmp_path):
        srv = _server(tmp_path, {"ok": True}, delay=0.5)
        c = BluetoothClient(srv.socket_path)
        c.TIMEOUT = 0.1  # instance override so the test stays fast
        result = c.status()
        srv.join()
        assert result is None

    def test_never_raises_on_repeated_calls_against_dead_socket(self, tmp_path):
        c = BluetoothClient(str(tmp_path / "gone.sock"))
        for _ in range(3):
            assert c.status() is None


# ---------------------------------------------------------------------------
# bluetooth_installed()
# ---------------------------------------------------------------------------

class TestBluetoothInstalled:
    def test_unit_file_present(self, tmp_path):
        unit = tmp_path / "autostream_bluetooth.service"
        unit.write_text("[Unit]\n", encoding="utf-8")
        assert bluetooth_installed(str(unit)) is True

    def test_unit_file_absent(self, tmp_path):
        assert bluetooth_installed(str(tmp_path / "nonexistent.service")) is False

    def test_env_var_override(self, tmp_path, monkeypatch):
        unit = tmp_path / "autostream_bluetooth.service"
        unit.write_text("[Unit]\n", encoding="utf-8")
        monkeypatch.setenv("AUTOSTREAM_BT_UNIT_PATH", str(unit))
        assert bluetooth_installed() is True

    def test_env_var_override_absent(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AUTOSTREAM_BT_UNIT_PATH", str(tmp_path / "gone.service"))
        assert bluetooth_installed() is False


# ---------------------------------------------------------------------------
# bluetooth_services_enabled()
# ---------------------------------------------------------------------------

class TestBluetoothServicesEnabled:
    @staticmethod
    def _systemd(tmp_path, *, unit="autostream_bluetooth.service", link=True,
                 unit_target=None):
        """A systemd directory holding the unit file and, when ``link``, the
        enablement link to it. ``unit_target`` makes the unit file itself a
        link (for a masked unit)."""
        unit_path = tmp_path / unit
        if unit_target is None:
            unit_path.write_text("[Unit]\n", encoding="utf-8")
        else:
            unit_path.symlink_to(unit_target)
        wants = tmp_path / "multi-user.target.wants"
        wants.mkdir()
        if link:
            (wants / unit).symlink_to(unit_path)
        return str(tmp_path)

    def test_enabled_when_the_wants_link_reaches_the_unit(self, tmp_path):
        d = self._systemd(tmp_path)
        assert bluetooth_services_enabled(systemd_dir=d) is True

    def test_disabled_without_the_link(self, tmp_path):
        d = self._systemd(tmp_path, link=False)
        assert bluetooth_services_enabled(systemd_dir=d) is False

    def test_disabled_when_the_link_dangles(self, tmp_path):
        d = self._systemd(tmp_path)
        (tmp_path / "autostream_bluetooth.service").unlink()
        assert bluetooth_services_enabled(systemd_dir=d) is False

    def test_disabled_when_the_unit_is_masked(self, tmp_path):
        d = self._systemd(tmp_path, unit_target="/dev/null")
        assert bluetooth_services_enabled(systemd_dir=d) is False

    def test_disabled_when_the_directory_is_absent(self, tmp_path):
        assert bluetooth_services_enabled(systemd_dir=str(tmp_path / "absent")) is False

    def test_env_var_override(self, tmp_path, monkeypatch):
        d = self._systemd(tmp_path)
        monkeypatch.setenv("AUTOSTREAM_SYSTEMD_DIR", d)
        assert bluetooth_services_enabled() is True

    def test_custom_unit_name_used(self, tmp_path):
        d = self._systemd(tmp_path, unit="custom_unit.service")
        assert bluetooth_services_enabled("custom_unit", systemd_dir=d) is True
        assert bluetooth_services_enabled(systemd_dir=d) is False

    def test_a_bad_name_is_false_not_an_error(self, tmp_path):
        assert bluetooth_services_enabled("bad\0name", systemd_dir=str(tmp_path)) is False

    def test_spawns_nothing(self, tmp_path):
        d = self._systemd(tmp_path)
        with patch("subprocess.Popen", side_effect=AssertionError("spawned")):
            assert bluetooth_services_enabled(systemd_dir=d) is True

    def test_wants_dir_matches_the_unit_file(self):
        import autostream_bluetooth_facts
        unit_text = (REPO_ROOT / "system/systemd/autostream_bluetooth.service").read_text(
            encoding="utf-8")
        wanted_by = [line.split("=", 1)[1].strip() for line in unit_text.splitlines()
                     if line.startswith("WantedBy=")]
        assert len(wanted_by) == 1
        assert autostream_bluetooth_facts._WANTS_DIR == wanted_by[0] + ".wants"


# ---------------------------------------------------------------------------
# bluetooth_onboard_enabled()
# ---------------------------------------------------------------------------

class TestBluetoothOnboardEnabled:
    def test_enabled_when_no_disable_line(self, tmp_path):
        cfg = tmp_path / "config.txt"
        cfg.write_text("dtparam=audio=on\n", encoding="utf-8")
        assert bluetooth_onboard_enabled(str(cfg)) is True

    def test_disabled_when_overlay_line_present(self, tmp_path):
        cfg = tmp_path / "config.txt"
        cfg.write_text("dtparam=audio=on\ndtoverlay=disable-bt\n", encoding="utf-8")
        assert bluetooth_onboard_enabled(str(cfg)) is False

    def test_disabled_when_overlay_line_has_whitespace(self, tmp_path):
        cfg = tmp_path / "config.txt"
        cfg.write_text("  dtoverlay=disable-bt  \n", encoding="utf-8")
        assert bluetooth_onboard_enabled(str(cfg)) is False

    def test_missing_file_defaults_disabled(self, tmp_path):
        assert bluetooth_onboard_enabled(str(tmp_path / "nonexistent.txt")) is False

    def test_env_var_override(self, tmp_path, monkeypatch):
        cfg = tmp_path / "config.txt"
        cfg.write_text("dtoverlay=disable-bt\n", encoding="utf-8")
        monkeypatch.setenv("AUTOSTREAM_BOOT_CONFIG_PATH", str(cfg))
        assert bluetooth_onboard_enabled() is False


class TestReadBootConfig:
    def test_returns_the_text(self, tmp_path):
        from autostream_bluetooth_facts import read_boot_config
        cfg = tmp_path / "config.txt"
        cfg.write_text("dtparam=audio=on\n", encoding="utf-8")
        assert read_boot_config(str(cfg)) == "dtparam=audio=on\n"

    def test_missing_file_is_none(self, tmp_path):
        from autostream_bluetooth_facts import read_boot_config
        assert read_boot_config(str(tmp_path / "absent.txt")) is None

    def test_env_var_override(self, tmp_path, monkeypatch):
        from autostream_bluetooth_facts import read_boot_config
        cfg = tmp_path / "config.txt"
        cfg.write_text("dtparam=audio=on\n", encoding="utf-8")
        monkeypatch.setenv("AUTOSTREAM_BOOT_CONFIG_PATH", str(cfg))
        assert read_boot_config() == "dtparam=audio=on\n"

    def test_given_text_is_used_without_reading(self, tmp_path):
        from autostream_bluetooth_facts import ONBOARD_REFUSED_POWER_BOARD, onboard_radio_refused
        p = str(tmp_path / "absent.txt")
        assert bluetooth_onboard_enabled(p, config_text="dtparam=audio=on\n") is True
        assert (onboard_radio_refused(p, config_text="dtoverlay=miniuart-bt\n")
                == ONBOARD_REFUSED_POWER_BOARD)

    def test_none_text_reads_the_file(self, tmp_path):
        cfg = tmp_path / "config.txt"
        cfg.write_text("dtoverlay=disable-bt\n", encoding="utf-8")
        assert bluetooth_onboard_enabled(str(cfg), config_text=None) is False


# ---------------------------------------------------------------------------
# classify_loopback_hw()
# ---------------------------------------------------------------------------

class TestOnboardRadioRefused:
    @pytest.mark.parametrize("text", [
        "dtoverlay=miniuart-bt\n",
        "[all]\ndtoverlay=disable-bt\n  dtoverlay=miniuart-bt  \n",
        "dtoverlay=miniuart-bt,krnbt=on\n",
    ])
    def test_refused_with_the_miniuart_overlay(self, tmp_path, text):
        from autostream_bluetooth_facts import ONBOARD_REFUSED_POWER_BOARD, onboard_radio_refused
        cfg = tmp_path / "config.txt"
        cfg.write_text(text, encoding="utf-8")
        assert onboard_radio_refused(str(cfg)) == ONBOARD_REFUSED_POWER_BOARD
        assert onboard_refused_text(ONBOARD_REFUSED_POWER_BOARD) == BLUETOOTH_ENABLE_REFUSED_TEXT

    @pytest.mark.parametrize("text", [
        "dtoverlay=disable-bt\n", "#dtoverlay=miniuart-bt\n", "dtoverlay=miniuart-btx\n",
        "maxcpus=2\n", "",
    ])
    def test_not_refused_otherwise(self, tmp_path, text):
        from autostream_bluetooth_facts import onboard_radio_refused
        cfg = tmp_path / "config.txt"
        cfg.write_text(text, encoding="utf-8")
        assert onboard_radio_refused(str(cfg)) is None

    def test_missing_file_refuses_nothing(self, tmp_path):
        from autostream_bluetooth_facts import onboard_radio_refused
        assert onboard_radio_refused(str(tmp_path / "absent.txt")) is None

    def test_env_var_override(self, tmp_path, monkeypatch):
        from autostream_bluetooth_facts import onboard_radio_refused
        cfg = tmp_path / "config.txt"
        cfg.write_text("dtoverlay=miniuart-bt\n", encoding="utf-8")
        monkeypatch.setenv("AUTOSTREAM_BOOT_CONFIG_PATH", str(cfg))
        assert onboard_radio_refused() is not None

class TestClassifyLoopbackHw:
    def test_playback_side(self):
        assert classify_loopback_hw(BLUETOOTH_PLAYBACK_DEVICE) == "playback"

    def test_capture_side(self):
        assert classify_loopback_hw(BLUETOOTH_CAPTURE_DEVICE) == "capture"

    def test_case_insensitive(self):
        assert classify_loopback_hw("hw:card=asbt,dev=1") == "capture"

    def test_unrelated_hw_returns_none(self):
        assert classify_loopback_hw("hw:0,0") is None
        assert classify_loopback_hw("hw:CARD=Behringer,DEV=0") is None

    def test_empty_string_returns_none(self):
        assert classify_loopback_hw("") is None

    def test_unknown_subdevice_returns_none(self):
        assert classify_loopback_hw("hw:CARD=ASBT,DEV=2") is None


# ---------------------------------------------------------------------------
# Setup-card codec/rate presentation: bluetooth_paired_row_text() appends
# the negotiated format when the daemon status carries codec/sample_rate,
# and is unchanged when it doesn't.
# ---------------------------------------------------------------------------

_CONNECTED_STATUS = {
    "adapter_present": True,
    "paired": {"mac": "AA:BB:CC:DD:EE:FF", "name": "My Turntable"},
    "link": "connected",
}


class TestPairedRowCodecRate:
    def test_48khz_rendered_without_decimal(self):
        status = dict(_CONNECTED_STATUS, codec="SBC", sample_rate=48000)
        assert bluetooth_paired_row_text(status) == "My Turntable · Connected - SBC 48 kHz"

    def test_codec_only_no_rate(self):
        status = dict(_CONNECTED_STATUS, codec="SBC")
        assert bluetooth_paired_row_text(status) == "My Turntable · Connected - SBC"

    def test_rate_only_no_codec(self):
        status = dict(_CONNECTED_STATUS, sample_rate=44100)
        assert bluetooth_paired_row_text(status) == "My Turntable · Connected - 44.1 kHz"

    def test_no_codec_fields_leaves_text_unchanged(self):
        assert bluetooth_paired_row_text(_CONNECTED_STATUS) == "My Turntable · Connected"

    def test_codec_and_rate_appended_when_present(self):
        status = dict(_CONNECTED_STATUS, codec="SBC", sample_rate=44100)
        assert bluetooth_paired_row_text(status) == "My Turntable · Connected - SBC 44.1 kHz"

    def test_not_connected_never_gets_suffix(self):
        status = {
            "paired": {"mac": "AA:BB:CC:DD:EE:FF", "name": "My Turntable"},
            "link": "disconnected", "codec": "SBC", "sample_rate": 44100,
        }
        assert bluetooth_paired_row_text(status) == "My Turntable · Not Connected"

    def test_no_device_paired_unaffected_by_fields(self):
        status = {"paired": None, "codec": "SBC", "sample_rate": 44100}
        assert bluetooth_paired_row_text(status) == "No device paired"


class TestHomePageFragmentNeverShowsCodecRate:
    """Scope guard: bluetooth_input_fragment_text() feeds the home page's
    input-card summary and must never render codec/rate text, even when the
    daemon status carries the fields -- that surface is setup-card-only."""

    def test_connected_with_codec_fields_shows_no_codec_or_rate_text(self):
        status = dict(_CONNECTED_STATUS, codec="SBC", sample_rate=44100)
        text = bluetooth_input_fragment_text(status)
        assert text == "My Turntable"
        for needle in ("SBC", "kHz", "AAC", "MPEG", "44.1", "48"):
            assert needle not in text

    def test_disconnected_with_codec_fields_shows_no_codec_or_rate_text(self):
        status = {
            "paired": {"mac": "AA:BB:CC:DD:EE:FF", "name": "My Turntable"},
            "link": "disconnected", "codec": "SBC", "sample_rate": 44100,
        }
        assert bluetooth_input_fragment_text(status) == "Not Connected"


class TestRequestsFollowTheProtocol:
    def test_each_command_sends_only_its_protocol_fields(self, monkeypatch):
        sent = []
        monkeypatch.setattr(BluetoothClient, "_request", lambda self, cmd: sent.append(cmd))
        c = BluetoothClient("/nonexistent.sock")
        c.status(); c.window_start(); c.window_stop(); c.window_poll()
        c.pair("AA:BB:CC:DD:EE:FF"); c.forget(); c.configure(300, True); c.set_log_level("info")
        assert {cmd["cmd"] for cmd in sent} == set(REQUEST_FIELDS)
        for cmd in sent:
            assert set(cmd) <= {"cmd", *REQUEST_FIELDS[cmd["cmd"]]}, cmd
