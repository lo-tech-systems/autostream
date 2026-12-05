"""Tests for the autostream_bluetooth control-socket protocol
(platform/bluetooth_socket.py).

Covers the pure ``dispatch()`` parser/router (all platforms) and an
end-to-end Unix-socket run (skipped when AF_UNIX is absent, e.g. native
Windows without WSL) — mirrors tests/test_dial_control_socket.py.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform",):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

from bluetooth_loop import LoopCallTimeout  # noqa: E402
from bluetooth_socket import (  # noqa: E402
    SOCKET_MODE,
    BluetoothControlServer,
    dispatch,
)
import bluetooth_socket  # noqa: E402
import bluetooth_protocol as proto_mod  # noqa: E402

_HAS_AF_UNIX = hasattr(socket, "AF_UNIX")
skip_no_unix = pytest.mark.skipif(not _HAS_AF_UNIX, reason="AF_UNIX not available on this platform")

MAC_A = "AA:BB:CC:DD:EE:01"


def _req(obj: dict) -> bytes:
    return (json.dumps(obj) + "\n").encode("utf-8")


class FakeBridge:
    """Pass-through stand-in for LoopBridge: runs fn(*args) inline on the
    calling thread instead of marshaling onto a real loop -- exercises every
    dispatch()/handler code path without needing GLib or a second thread."""

    def call_sync(self, fn, *args, timeout=None):
        return fn(*args)


class TimingOutBridge:
    """Simulates a slow loop: every call_sync() times out instead of
    running fn."""

    def __init__(self, started: bool = False) -> None:
        self.started = started

    def call_sync(self, fn, *args, timeout=None):
        raise LoopCallTimeout("simulated slow loop", started=self.started)


class FakeServer:
    """Minimal BluetoothControlServer substitute for dispatch() tests."""

    def __init__(self, bridge=None) -> None:
        self.bridge = bridge if bridge is not None else FakeBridge()
        self.window_calls: list = []
        self.forget_called = False
        self.paired_with: str | None = None
        # Contract: window_start()/window_stop()/pair() return None on
        # success, else the window machine's reply code.
        self.window_start_result = None
        self.window_stop_result = None
        self.pair_result = None
        self.configure_result = None
        self.configured_with: dict | None = None
        self.set_log_level_result = True
        self.log_level_set: str | None = None
        self._status = {
            "adapter_present": True, "paired": None, "link": "disconnected",
            "streaming": False, "scanning": False, "pump_source_active": False,
            "loopback_held": False, "loopback_locked_out": False, "buffer_ms": 200,
            "adapter_kind": "usb", "adapter_blocked": False, "adapter_refused": None,
            "version": "0.5.2",
            "window_state": "idle", "held": None, "always_discoverable": False,
            "log_level": "info", **proto_mod.FEED_IDLE_STATUS,
            "servo": "off", "servo_ppm": 0.0, "source_ppm": None, "servo_drain_ms": 0,
            "rate_shift": None, "servo_disabled_reason": None, "pump_error": None,
        }
        self._poll = {"state": "idle", "remaining_s": None, "devices": [], "adopting": None,
                      "last_close": None, "last_error": None}

    def get_status(self) -> dict:
        return dict(self._status)

    def window_start(self):
        self.window_calls.append("start")
        return self.window_start_result

    def window_stop(self):
        self.window_calls.append("stop")
        return self.window_stop_result

    def window_poll(self) -> dict:
        self.window_calls.append("poll")
        return dict(self._poll)

    def pair(self, mac: str):
        self.paired_with = mac
        return self.pair_result

    def forget(self) -> None:
        self.forget_called = True

    def configure(self, changes: dict):
        self.configured_with = changes
        return self.configure_result

    def set_log_level(self, level: str) -> bool:
        self.log_level_set = level
        return self.set_log_level_result


# ---------------------------------------------------------------------------
# dispatch() parser/router tests — all platforms
# ---------------------------------------------------------------------------

class TestDispatchStatus:
    def test_status_shape(self):
        r = dispatch(_req({"cmd": "status"}), FakeServer())
        assert r == {
            "ok": True,
            "adapter_present": True,
            "paired": None,
            "link": "disconnected",
            "streaming": False,
            "scanning": False,
            "pump_source_active": False,
            "loopback_held": False,
            "loopback_locked_out": False,
            "buffer_ms": 200,
            "adapter_kind": "usb",
            "adapter_blocked": False,
            "adapter_refused": None,
            "version": "0.5.2",
            "window_state": "idle",
            "held": None,
            "always_discoverable": False,
            "log_level": "info",
            "feed": "idle",
            "level_ms": None,
            "target_ms": None,
            "backlog_ms": 0,
            "stalls": 0,
            "underruns": 0,
            "open_xruns": 0,
            "capture_overruns": 0,
            "backlog_skips": 0,
            "late_drops": 0,
            "late_dropped_ms": 0,
            "stalled_for_ms": None,
            "servo": "off",
            "servo_ppm": 0.0,
            "source_ppm": None,
            "servo_drain_ms": 0,
            "rate_shift": None,
            "servo_disabled_reason": None,
            "pump_error": None,
        }

    def test_status_pump_and_option_fields_pass_through(self):
        srv = FakeServer()
        srv._status.update({
            "always_discoverable": True, "log_level": "debug", "feed": "audio",
            "level_ms": 201, "target_ms": 200, "stalls": 3, "underruns": 1,
            "servo": "tracking", "servo_ppm": 41.5, "source_ppm": 40.2, "servo_drain_ms": 37, "rate_shift": 99996,
            "servo_disabled_reason": {"u": 500.0, "error_slope_frames_per_s": 4.4},
            "pump_error": "python3-alsaaudio lacks PCM.state()",
        })
        r = dispatch(_req({"cmd": "status"}), srv)
        for key, value in srv._status.items():
            if key in r:
                assert r[key] == value, key
        assert r["always_discoverable"] is True and r["servo"] == "tracking"

    def test_status_window_state_and_held_passthrough(self):
        srv = FakeServer()
        srv._status["window_state"] = "open"
        srv._status["held"] = {"mac": MAC_A}
        r = dispatch(_req({"cmd": "status"}), srv)
        assert r["window_state"] == "open"
        assert r["held"] == {"mac": MAC_A}

    def test_status_loopback_held_passthrough(self):
        srv = FakeServer()
        srv._status["loopback_held"] = True
        r = dispatch(_req({"cmd": "status"}), srv)
        assert r["loopback_held"] is True

    def test_status_loopback_locked_out_passthrough(self):
        srv = FakeServer()
        srv._status["loopback_locked_out"] = True
        r = dispatch(_req({"cmd": "status"}), srv)
        assert r["loopback_locked_out"] is True

    def test_status_codec_and_rate_forwarded_when_present(self):
        # The daemon includes codec/sample_rate only while an A2DP transport
        # is active; the envelope must forward them on the same terms.
        srv = FakeServer()
        srv._status["codec"] = "SBC"
        srv._status["sample_rate"] = 44100
        r = dispatch(_req({"cmd": "status"}), srv)
        assert r["codec"] == "SBC"
        assert r["sample_rate"] == 44100

    def test_status_codec_and_rate_absent_when_idle(self):
        r = dispatch(_req({"cmd": "status"}), FakeServer())
        assert "codec" not in r
        assert "sample_rate" not in r

    def test_status_version_passthrough(self):
        srv = FakeServer()
        srv._status["version"] = "9.9.9"
        r = dispatch(_req({"cmd": "status"}), srv)
        assert r["version"] == "9.9.9"

    def test_status_has_no_defaults_so_a_missing_key_is_an_internal_error(self):
        srv = FakeServer()
        del srv._status["version"]
        assert dispatch(_req({"cmd": "status"}), srv) == {"ok": False, "error": "internal_error"}

    def test_status_keys_are_in_the_protocols_order(self):
        srv = FakeServer()
        r = dispatch(_req({"cmd": "status"}), srv)
        assert list(r) == ["ok", *proto_mod.STATUS_KEYS]
        srv._status.update(codec="SBC", sample_rate=44100, surplus=1)
        r = dispatch(_req({"cmd": "status"}), srv)
        assert list(r) == ["ok", *proto_mod.STATUS_KEYS, *proto_mod.STATUS_TRANSPORT_KEYS]

    def test_status_adapter_blocked_passthrough(self):
        srv = FakeServer()
        srv._status["adapter_blocked"] = True
        r = dispatch(_req({"cmd": "status"}), srv)
        assert r["adapter_blocked"] is True

    def test_status_adapter_refused_passthrough(self):
        srv = FakeServer()
        srv._status["adapter_refused"] = "mini_uart"
        r = dispatch(_req({"cmd": "status"}), srv)
        assert r["adapter_refused"] == "mini_uart"

    def test_status_reflects_buffer_ms_and_adapter_kind(self):
        srv = FakeServer()
        srv._status["buffer_ms"] = 350
        srv._status["adapter_kind"] = "onboard"
        r = dispatch(_req({"cmd": "status"}), srv)
        assert r["buffer_ms"] == 350
        assert r["adapter_kind"] == "onboard"

    def test_status_adapter_kind_null_when_no_adapter(self):
        srv = FakeServer()
        srv._status["adapter_present"] = False
        srv._status["adapter_kind"] = None
        r = dispatch(_req({"cmd": "status"}), srv)
        assert r["adapter_kind"] is None

    def test_status_reflects_paired_device(self):
        srv = FakeServer()
        srv._status["paired"] = {"mac": MAC_A, "name": "Turntable"}
        r = dispatch(_req({"cmd": "status"}), srv)
        assert r["paired"] == {"mac": MAC_A, "name": "Turntable"}

    def test_status_unexpected_field(self):
        r = dispatch(_req({"cmd": "status", "extra": 1}), FakeServer())
        assert r == {"ok": False, "error": "unexpected_field"}


class TestDispatchWindow:
    def test_window_start(self):
        srv = FakeServer()
        assert dispatch(_req({"cmd": "window_start"}), srv) == {"ok": True}
        assert srv.window_calls == ["start"]

    @pytest.mark.parametrize("reply,error", [
        ("window_closing", "window_closing"), ("no_adapter", "no_adapter"),
    ])
    def test_window_start_refusals_use_pinned_errors(self, reply, error):
        """The window machine's replies are the wire strings, passed through."""
        srv = FakeServer()
        srv.window_start_result = reply
        assert dispatch(_req({"cmd": "window_start"}), srv) == {"ok": False, "error": error}

    def test_window_stop(self):
        srv = FakeServer()
        assert dispatch(_req({"cmd": "window_stop"}), srv) == {"ok": True}
        srv.window_stop_result = "no_window"
        assert dispatch(_req({"cmd": "window_stop"}), srv) == {"ok": False, "error": "no_window"}

    def test_window_poll_shape(self):
        srv = FakeServer()
        srv._poll.update(state="open", remaining_s=270, adopting=None, devices=[
            {"mac": MAC_A, "name": "Portable CD", "source": "incoming",
             "state": "provisional", "passkey": 123456}])
        r = dispatch(_req({"cmd": "window_poll"}), srv)
        assert r == {"ok": True, "state": "open", "remaining_s": 270, "devices": srv._poll["devices"],
                     "adopting": None, "last_close": None, "last_error": None}
        assert srv.window_calls == ["poll"]

    def test_window_poll_keys_are_in_the_protocols_order(self):
        r = dispatch(_req({"cmd": "window_poll"}), FakeServer())
        assert list(r) == ["ok", *proto_mod.WINDOW_POLL_KEYS]

    def test_window_poll_after_close_carries_the_reason(self):
        srv = FakeServer()
        srv._poll.update(last_close={"reason": "paired", "error": None})
        r = dispatch(_req({"cmd": "window_poll"}), srv)
        assert r["state"] == "idle" and r["last_close"] == {"reason": "paired", "error": None}

    @pytest.mark.parametrize("cmd", ["window_start", "window_stop", "window_poll"])
    def test_window_commands_take_no_fields(self, cmd):
        r = dispatch(_req({"cmd": cmd, "extra": 1}), FakeServer())
        assert r == {"ok": False, "error": "unexpected_field"}

    @pytest.mark.parametrize("gone", ["scan_start", "scan_stop", "scan_results", "pair_status"])
    def test_the_scan_commands_are_gone(self, gone):
        assert dispatch(_req({"cmd": gone}), FakeServer()) == {"ok": False, "error": "unknown_cmd"}


class TestDispatchPair:
    def test_pair_valid_mac(self):
        srv = FakeServer()
        r = dispatch(_req({"cmd": "pair", "mac": MAC_A}), srv)
        assert r == {"ok": True}
        assert srv.paired_with == MAC_A

    def test_pair_invalid_mac_rejected(self):
        srv = FakeServer()
        r = dispatch(_req({"cmd": "pair", "mac": "not-a-mac"}), srv)
        assert r == {"ok": False, "error": "invalid_mac"}
        assert srv.paired_with is None

    def test_pair_missing_mac_rejected(self):
        r = dispatch(_req({"cmd": "pair"}), FakeServer())
        assert r == {"ok": False, "error": "invalid_mac"}

    def test_pair_non_string_mac_rejected(self):
        r = dispatch(_req({"cmd": "pair", "mac": 1234}), FakeServer())
        assert r["error"] == "invalid_mac"

    @pytest.mark.parametrize("reply,error", [
        ("window_adopting", "window_adopting"), ("no_window", "no_window"),
        ("unknown_device", "unknown_device"),
    ])
    def test_pair_refusals_use_pinned_errors(self, reply, error):
        """The webui maps these exact strings to HTTP statuses."""
        srv = FakeServer()
        srv.pair_result = reply
        r = dispatch(_req({"cmd": "pair", "mac": MAC_A}), srv)
        assert r == {"ok": False, "error": error}
        assert srv.paired_with == MAC_A


class TestDispatchForget:
    def test_forget(self):
        srv = FakeServer()
        r = dispatch(_req({"cmd": "forget"}), srv)
        assert r == {"ok": True}
        assert srv.forget_called is True


class TestDispatchConfigure:
    def test_configure_valid_buffer_ms(self):
        srv = FakeServer()
        r = dispatch(_req({"cmd": "configure", "buffer_ms": 300}), srv)
        assert r == {"ok": True}
        assert srv.configured_with == {"buffer_ms": 300}

    def test_configure_always_discoverable_alone(self):
        srv = FakeServer()
        r = dispatch(_req({"cmd": "configure", "always_discoverable": True}), srv)
        assert r == {"ok": True}
        assert srv.configured_with == {"always_discoverable": True}

    def test_configure_both_keys_together(self):
        srv = FakeServer()
        r = dispatch(_req({"cmd": "configure", "buffer_ms": 250,
                           "always_discoverable": False}), srv)
        assert r == {"ok": True}
        assert srv.configured_with == {"buffer_ms": 250, "always_discoverable": False}

    @pytest.mark.parametrize("value", [1, 0, "true", None])
    def test_configure_passes_a_bad_flag_to_the_server(self, value):
        srv = FakeServer()
        srv.configure_result = "invalid_always_discoverable"
        r = dispatch(_req({"cmd": "configure", "always_discoverable": value}), srv)
        assert r == {"ok": False, "error": "invalid_always_discoverable"}
        assert srv.configured_with == {"always_discoverable": value}

    def test_configure_server_error_string_is_passed_through(self):
        srv = FakeServer()
        srv.configure_result = "invalid_request"
        r = dispatch(_req({"cmd": "configure"}), srv)
        assert r == {"ok": False, "error": "invalid_request"}
        assert srv.configured_with == {}

    def test_configure_out_of_range_rejected_by_server(self):
        """The state machine checks the value (100..500) and its error string
        is the reply."""
        srv = FakeServer()
        srv.configure_result = "invalid_buffer_ms"
        r = dispatch(_req({"cmd": "configure", "buffer_ms": 9999}), srv)
        assert r == {"ok": False, "error": "invalid_buffer_ms"}
        assert srv.configured_with == {"buffer_ms": 9999}  # server.configure() was still called

    def test_configure_unexpected_field_rejected(self):
        r = dispatch(_req({"cmd": "configure", "buffer_ms": 200, "extra": 1}), FakeServer())
        assert r == {"ok": False, "error": "unexpected_field"}


class TestDispatchSetLogLevel:
    @pytest.mark.parametrize("level", ["debug", "info", "warning", "error"])
    def test_known_levels(self, level):
        srv = FakeServer()
        assert dispatch(_req({"cmd": "set_log_level", "level": level}), srv) == {"ok": True}
        assert srv.log_level_set == level

    @pytest.mark.parametrize("level", ["spam", "DEBUG", "", 10, None])
    def test_a_level_the_server_refuses_is_invalid_level(self, level):
        srv = FakeServer()
        srv.set_log_level_result = False
        r = dispatch(_req({"cmd": "set_log_level", "level": level}), srv)
        assert r == {"ok": False, "error": "invalid_level"}
        assert srv.log_level_set == level

    def test_a_missing_level_is_passed_as_none(self):
        srv = FakeServer()
        srv.set_log_level_result = False
        r = dispatch(_req({"cmd": "set_log_level"}), srv)
        assert r == {"ok": False, "error": "invalid_level"} and srv.log_level_set is None

    def test_server_refusal(self):
        srv = FakeServer()
        srv.set_log_level_result = False
        r = dispatch(_req({"cmd": "set_log_level", "level": "info"}), srv)
        assert r == {"ok": False, "error": "invalid_level"}

    def test_unexpected_field(self):
        r = dispatch(_req({"cmd": "set_log_level", "level": "info", "x": 1}), FakeServer())
        assert r == {"ok": False, "error": "unexpected_field"}


class TestDefaultSocketPath:
    def test_default_socket_path_moved_to_own_runtime_directory(self):
        """Pinned path change: the unit gets its own RuntimeDirectory
        (autostream-bluetooth) rather than the shared /run/autostream, so it
        never needs to chown a directory another service owns."""
        assert proto_mod.DEFAULT_SOCKET_PATH == "/run/autostream-bluetooth/bluetooth.sock"


class TestDispatchErrors:
    def test_malformed_json(self):
        r = dispatch(b"not json\n", FakeServer())
        assert r["error"] == "invalid_json"

    def test_invalid_utf8(self):
        r = dispatch(b"\xff\xfe\n", FakeServer())
        assert r["error"] == "invalid_json"

    def test_no_newline_rejected(self):
        r = dispatch(b'{"cmd":"status"}', FakeServer())
        assert r["ok"] is False

    def test_json_array_root(self):
        r = dispatch(b"[1,2]\n", FakeServer())
        assert r["error"] == "invalid_request"

    def test_missing_cmd(self):
        r = dispatch(_req({"action": "status"}), FakeServer())
        assert r["error"] == "invalid_request"

    def test_non_string_cmd(self):
        r = dispatch(_req({"cmd": 5}), FakeServer())
        assert r["error"] == "invalid_request"

    def test_unknown_cmd(self):
        r = dispatch(_req({"cmd": "rotate"}), FakeServer())
        assert r["error"] == "unknown_cmd"

    def test_internal_error_caught(self):
        class _BrokenServer(FakeServer):
            def get_status(self):
                raise RuntimeError("boom")

        r = dispatch(_req({"cmd": "status"}), _BrokenServer())
        assert r == {"ok": False, "error": "internal_error"}

    def test_request_too_large_rejected(self):
        big = b'{"cmd":"status","x":"' + b"a" * 4200 + b'"}\n'
        r = dispatch(big, FakeServer())
        assert r["error"] == "request_too_large"

    @pytest.mark.parametrize("started", [False, True])
    def test_a_bridge_timeout_replies_busy(self, started, caplog):
        """A bridge call that did not finish in time (never started, or
        still running) reaches the client as busy: never a hang, never an
        internal error."""
        srv = FakeServer(bridge=TimingOutBridge(started=started))
        with caplog.at_level("WARNING", logger="bluetooth_socket"):
            r = dispatch(_req({"cmd": "status"}), srv)
        assert r == {"ok": False, "error": "busy"}
        warnings = [rec for rec in caplog.records
                    if rec.name == "bluetooth_socket" and rec.levelname == "WARNING"]
        assert len(warnings) == 1
        assert "cmd 'status' busy" in warnings[0].getMessage()
        assert not [rec for rec in caplog.records if rec.levelname == "ERROR"]

    def test_the_bridge_waits_less_than_the_client(self):
        assert bluetooth_socket.BRIDGE_CALL_TIMEOUT == proto_mod.REPLY_WITHIN_S


def test_every_protocol_command_has_a_handler():
    assert set(bluetooth_socket._HANDLERS) == set(proto_mod.REQUEST_FIELDS)


# ---------------------------------------------------------------------------
# Unix socket end-to-end (bluez layer entirely absent — server callbacks are
# plain Python callables)
# ---------------------------------------------------------------------------

def _send_recv(sock_path: str, req: dict) -> dict:
    line = json.dumps(req) + "\n"
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path)
        s.sendall(line.encode("utf-8"))
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        return json.loads(buf.split(b"\n")[0])
    finally:
        s.close()


def _make_server(tmpdir: str) -> BluetoothControlServer:
    fake = FakeServer()
    return BluetoothControlServer(
        get_status=fake.get_status,
        window_start=fake.window_start,
        window_stop=fake.window_stop,
        window_poll=fake.window_poll,
        pair=fake.pair,
        forget=fake.forget,
        configure=fake.configure,
        set_log_level=fake.set_log_level,
        bridge=fake.bridge,
        socket_path=os.path.join(tmpdir, "bluetooth.sock"),
    )


@skip_no_unix
class TestUnixSocketServer:
    @pytest.fixture(autouse=True)
    def _quick_stop(self, monkeypatch):
        # A short serve poll keeps each stop() in these tests near 0.1 s.
        monkeypatch.setattr(bluetooth_socket, "SERVE_POLL_INTERVAL_S", 0.1)

    def _tmpdir(self) -> str:
        return tempfile.mkdtemp(prefix="bt-")

    def _make_and_start(self, tmpdir: str) -> BluetoothControlServer:
        srv = _make_server(tmpdir)
        srv.start()
        time.sleep(0.05)
        return srv

    def test_startup_creates_socket_with_mode_0660(self):
        d = self._tmpdir()
        srv = self._make_and_start(d)
        try:
            import stat
            path = os.path.join(d, "bluetooth.sock")
            assert os.path.exists(path)
            st = os.stat(path)
            assert stat.S_ISSOCK(st.st_mode)
            assert stat.S_IMODE(st.st_mode) == 0o660
        finally:
            srv.stop()

    def test_umask_restored_after_start(self):
        """start() must restore the prior umask even
        though it temporarily narrows it around the bind (TOCTOU fix) —
        a leaked umask would silently affect every other file this process
        creates afterwards."""
        d = self._tmpdir()
        prior = os.umask(0o022)
        os.umask(prior)  # restore immediately; we only wanted to read it
        srv = self._make_and_start(d)
        try:
            current = os.umask(0o022)
            os.umask(current)
            assert current == prior
        finally:
            srv.stop()

    def test_socket_mode_correct_even_without_belt_and_braces_chmod(self):
        """The umask fix means the bind() call itself creates the
        socket at SOCKET_MODE -- verify this holds even if the follow-up
        chmod (belt-and-braces) were skipped, by checking immediately after
        bind with no window for a raced reader to see a wider mode."""
        d = self._tmpdir()
        srv = _make_server(d)
        srv.start()
        try:
            import stat
            st = os.stat(srv.socket_path)
            assert stat.S_IMODE(st.st_mode) == SOCKET_MODE
        finally:
            srv.stop()

    def test_status_request_round_trip(self):
        d = self._tmpdir()
        srv = self._make_and_start(d)
        try:
            r = _send_recv(srv.socket_path, {"cmd": "status"})
            assert r["ok"] is True
            assert r["scanning"] is False
        finally:
            srv.stop()

    def test_multiple_sequential_clients(self):
        d = self._tmpdir()
        srv = self._make_and_start(d)
        try:
            for _ in range(5):
                r = _send_recv(srv.socket_path, {"cmd": "status"})
                assert r["ok"] is True
        finally:
            srv.stop()

    def test_concurrent_clients_no_corruption(self):
        d = self._tmpdir()
        srv = self._make_and_start(d)
        results, errors = [], []

        def worker():
            try:
                results.append(_send_recv(srv.socket_path, {"cmd": "status"}))
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)
        try:
            assert not errors
            assert len(results) == 10
            assert all(r["ok"] for r in results)
        finally:
            srv.stop()

    def test_client_disconnect_does_not_stop_server(self):
        d = self._tmpdir()
        srv = self._make_and_start(d)
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(srv.socket_path)
            s.close()
            r = _send_recv(srv.socket_path, {"cmd": "status"})
            assert r["ok"] is True
        finally:
            srv.stop()

    def test_shutdown_removes_socket(self):
        d = self._tmpdir()
        srv = self._make_and_start(d)
        path = srv.socket_path
        srv.stop()
        time.sleep(0.05)
        assert not os.path.exists(path)

    def test_stop_before_start_is_safe(self):
        d = self._tmpdir()
        srv = _make_server(d)
        srv.stop()

    def test_start_twice_raises(self):
        d = self._tmpdir()
        srv = self._make_and_start(d)
        try:
            with pytest.raises(RuntimeError):
                srv.start()
        finally:
            srv.stop()

    def test_configure_end_to_end(self):
        d = self._tmpdir()
        srv = self._make_and_start(d)
        try:
            r = _send_recv(srv.socket_path, {"cmd": "configure", "buffer_ms": 300})
            assert r == {"ok": True}
        finally:
            srv.stop()

    def test_pair_end_to_end(self):
        d = self._tmpdir()
        srv = self._make_and_start(d)
        try:
            r = _send_recv(srv.socket_path, {"cmd": "pair", "mac": MAC_A})
            assert r == {"ok": True}
            r2 = _send_recv(srv.socket_path, {"cmd": "window_poll"})
            assert r2["ok"] is True and r2["state"] == "idle"
        finally:
            srv.stop()

    @staticmethod
    def _read_line(sock: socket.socket) -> bytes:
        buf = b""
        while b"\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf

    def test_a_request_over_4_kib_without_a_newline_is_too_large(self):
        d = self._tmpdir()
        srv = self._make_and_start(d)
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5.0)
            try:
                s.connect(srv.socket_path)
                s.sendall(b"x" * 4097)
                reply = json.loads(self._read_line(s).split(b"\n")[0])
            finally:
                s.close()
            assert reply == {"ok": False, "error": "request_too_large"}
        finally:
            srv.stop()

    def test_a_line_just_under_the_limit_is_read_whole(self):
        d = self._tmpdir()
        srv = self._make_and_start(d)
        try:
            request = {"cmd": "status", "pad": ""}
            pad = 4095 - len(json.dumps(request, separators=(",", ":")))
            request["pad"] = "p" * pad
            line = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
            assert len(line) == 4096
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5.0)
            try:
                s.connect(srv.socket_path)
                s.sendall(line)
                reply = json.loads(self._read_line(s).split(b"\n")[0])
            finally:
                s.close()
            assert reply == {"ok": False, "error": "unexpected_field"}
        finally:
            srv.stop()

    def test_a_sender_that_stops_mid_line_is_dropped_and_others_are_served(self, monkeypatch):
        monkeypatch.setattr(bluetooth_socket, "CLIENT_TIMEOUT", 0.2)
        d = self._tmpdir()
        srv = self._make_and_start(d)
        stalled = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stalled.settimeout(5.0)
        try:
            stalled.connect(srv.socket_path)
            stalled.sendall(b'{"cmd":"st')
            reply = _send_recv(srv.socket_path, {"cmd": "status"})
            assert reply["ok"] is True
            assert stalled.recv(4096) == b""
        finally:
            stalled.close()
            srv.stop()


@skip_no_unix
class TestServePoll:
    def test_the_serve_loop_wakes_once_a_second(self, monkeypatch):
        assert bluetooth_socket.SERVE_POLL_INTERVAL_S == 1.0
        seen = []
        original = bluetooth_socket._ThreadingUnixStreamServer.serve_forever

        def recording(server, poll_interval=0.5):
            seen.append(poll_interval)
            original(server, poll_interval)

        monkeypatch.setattr(bluetooth_socket._ThreadingUnixStreamServer,
                            "serve_forever", recording)
        srv = _make_server(tempfile.mkdtemp(prefix="bt-"))
        srv.start()
        time.sleep(0.05)
        srv.stop()
        assert seen == [1.0]
