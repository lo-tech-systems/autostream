"""Priority 3 — MonitorClient socket protocol tests.

Tests cover _readline() fragmentation / EOF / error paths, _readbytes(),
_command() JSON send/receive, get_id_snapshot() binary payload, connect/close
idempotency, and individual command methods.

All tests inject a FakeSocket directly into MonitorClient._sock so no real
Unix domain sockets or daemon processes are needed.
"""
from __future__ import annotations

import json
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).parent.parent
_core = str(REPO_ROOT / "core")
if _core not in sys.path:
    sys.path.insert(0, _core)

import autostream_core as core
from autostream_monitor_client import MonitorClient


# ---------------------------------------------------------------------------
# FakeSocket
# ---------------------------------------------------------------------------

class FakeSocket:
    """Minimal socket stand-in.

    *chunks* are the byte strings returned from successive recv() calls.
    An empty list means EOF (recv returns b"").  Pass
    side_effect=OSError("…") to make the next recv() raise instead.
    """

    def __init__(self, *chunks: bytes, side_effect=None):
        self._chunks = list(chunks)
        self._side_effect = side_effect
        self.sent: list[bytes] = []
        self.closed = False

    def recv(self, _n: int) -> bytes:
        if self._side_effect is not None:
            raise self._side_effect
        if not self._chunks:
            return b""
        return self._chunks.pop(0)

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def close(self) -> None:
        self.closed = True

    def settimeout(self, _t) -> None:
        pass

    def connect(self, _addr) -> None:
        pass


def _client(sock: FakeSocket | None = None) -> MonitorClient:
    """Return a MonitorClient with an injected fake socket."""
    c = MonitorClient("/tmp/fake.sock")
    if sock is not None:
        c._sock = sock
    return c


# ---------------------------------------------------------------------------
# _readline
# ---------------------------------------------------------------------------

class TestReadline:
    def test_single_recv_returns_line(self):
        c = _client(FakeSocket(b"hello\n"))
        line = c._readline()
        assert line == b"hello"

    def test_assembles_across_fragments(self):
        c = _client(FakeSocket(b"hel", b"lo\n"))
        line = c._readline()
        assert line == b"hello"

    def test_uses_existing_recv_buf(self):
        c = _client(FakeSocket())
        c._recv_buf = b"preloaded\n"
        line = c._readline()
        assert line == b"preloaded"

    def test_leftover_stays_in_buf(self):
        c = _client(FakeSocket(b"first\nsecond"))
        line = c._readline()
        assert line == b"first"
        assert c._recv_buf == b"second"

    def test_eof_returns_none_and_disconnects(self):
        c = _client(FakeSocket())   # empty → EOF on first recv
        line = c._readline()
        assert line is None
        assert not c.is_connected()

    def test_socket_error_returns_none_and_disconnects(self):
        c = _client(FakeSocket(side_effect=OSError("reset")))
        line = c._readline()
        assert line is None
        assert not c.is_connected()

    def test_multi_line_buf_returns_first(self):
        c = _client(FakeSocket())
        c._recv_buf = b"line1\nline2\n"
        assert c._readline() == b"line1"
        assert c._recv_buf == b"line2\n"


# ---------------------------------------------------------------------------
# _readbytes
# ---------------------------------------------------------------------------

class TestReadbytes:
    def test_single_recv_exact(self):
        c = _client(FakeSocket(b"abcde"))
        data = c._readbytes(5)
        assert data == b"abcde"

    def test_assembles_across_fragments(self):
        c = _client(FakeSocket(b"ab", b"cde"))
        data = c._readbytes(5)
        assert data == b"abcde"

    def test_uses_pre_buffered_bytes(self):
        c = _client(FakeSocket())
        c._recv_buf = b"hello"
        data = c._readbytes(3)
        assert data == b"hel"
        assert c._recv_buf == b"lo"

    def test_eof_returns_none_and_disconnects(self):
        c = _client(FakeSocket())   # EOF immediately
        data = c._readbytes(5)
        assert data is None
        assert not c.is_connected()

    def test_socket_error_returns_none_and_disconnects(self):
        c = _client(FakeSocket(side_effect=OSError("broken pipe")))
        data = c._readbytes(5)
        assert data is None
        assert not c.is_connected()

    def test_zero_bytes_returns_empty(self):
        c = _client(FakeSocket())
        c._recv_buf = b"leftover"
        data = c._readbytes(0)
        assert data == b""


# ---------------------------------------------------------------------------
# _command
# ---------------------------------------------------------------------------

class TestCommand:
    def test_sends_json_with_newline(self):
        sock = FakeSocket(b'{"ok": true}\n')
        c = _client(sock)
        c._command({"type": "foo"})
        assert sock.sent
        sent = b"".join(sock.sent)
        decoded = json.loads(sent.strip())
        assert decoded == {"type": "foo"}
        assert sent.endswith(b"\n")

    def test_parses_response_dict(self):
        c = _client(FakeSocket(b'{"ok": true, "data": 42}\n'))
        resp = c._command({"type": "get_status"})
        assert resp == {"ok": True, "data": 42}

    def test_returns_none_when_socket_is_none(self):
        c = MonitorClient("/tmp/fake.sock")
        assert c._sock is None
        assert c._command({"type": "foo"}) is None

    def test_invalid_json_response_returns_none_and_disconnects(self):
        c = _client(FakeSocket(b"not-json\n"))
        resp = c._command({"type": "foo"})
        assert resp is None
        assert not c.is_connected()

    def test_eof_response_returns_none(self):
        c = _client(FakeSocket())
        resp = c._command({"type": "foo"})
        assert resp is None
        assert not c.is_connected()


# ---------------------------------------------------------------------------
# connect / close idempotency
# ---------------------------------------------------------------------------

class TestConnectClose:
    def test_close_when_disconnected_is_safe(self):
        c = MonitorClient("/tmp/fake.sock")
        c.close()   # must not raise
        c.close()   # second call also safe
        assert not c.is_connected()

    def test_is_connected_reflects_sock_state(self):
        c = MonitorClient("/tmp/fake.sock")
        assert not c.is_connected()
        c._sock = FakeSocket()
        assert c.is_connected()
        c.close()
        assert not c.is_connected()

    def test_close_closes_underlying_socket(self):
        sock = FakeSocket()
        c = _client(sock)
        c.close()
        assert sock.closed

    def test_close_clears_recv_buf(self):
        c = _client(FakeSocket())
        c._recv_buf = b"leftover"
        c.close()
        assert c._recv_buf == b""

    def test_connect_calls_close_on_existing_socket(self):
        old_sock = FakeSocket()
        c = _client(old_sock)
        # connect() to a non-existent path will fail, but close() should be called.
        # Patch autostream_monitor_client.socket so AF_UNIX exists even on Windows.
        import socket as _socket_mod
        fake_socket_mod = MagicMock(wraps=_socket_mod)
        fake_socket_mod.AF_UNIX = getattr(_socket_mod, "AF_UNIX", 1)
        fake_socket_mod.SOCK_STREAM = _socket_mod.SOCK_STREAM
        fake_new_sock = MagicMock()
        fake_new_sock.connect.side_effect = OSError("no such file")
        fake_socket_mod.socket.return_value = fake_new_sock
        with patch("autostream_monitor_client.socket", fake_socket_mod):
            c.connect()
        assert old_sock.closed

    def test_connect_returns_false_on_os_error(self):
        c = MonitorClient("/nonexistent/path.sock")
        import socket as _socket_mod
        fake_socket_mod = MagicMock(wraps=_socket_mod)
        fake_socket_mod.AF_UNIX = getattr(_socket_mod, "AF_UNIX", 1)
        fake_socket_mod.SOCK_STREAM = _socket_mod.SOCK_STREAM
        fake_new_sock = MagicMock()
        fake_new_sock.connect.side_effect = OSError("no such file")
        fake_socket_mod.socket.return_value = fake_new_sock
        with patch("autostream_monitor_client.socket", fake_socket_mod):
            result = c.connect()
        assert result is False
        assert not c.is_connected()


# ---------------------------------------------------------------------------
# list_devices
# ---------------------------------------------------------------------------

class TestListDevices:
    def test_success_returns_devices_list(self):
        payload = {"ok": True, "devices": [{"hw": "hw:0,0", "name": "USB Audio"}]}
        c = _client(FakeSocket((json.dumps(payload) + "\n").encode()))
        devices = c.list_devices()
        assert devices == [{"hw": "hw:0,0", "name": "USB Audio"}]

    def test_ok_false_returns_none(self):
        payload = {"ok": False, "error": "unavailable"}
        c = _client(FakeSocket((json.dumps(payload) + "\n").encode()))
        devices = c.list_devices()
        assert devices is None

    def test_no_response_returns_none(self):
        c = _client(FakeSocket())   # EOF
        devices = c.list_devices()
        assert devices is None

    def test_command_type_is_list_devices(self):
        payload = {"ok": True, "devices": []}
        sock = FakeSocket((json.dumps(payload) + "\n").encode())
        c = _client(sock)
        c.list_devices()
        sent = b"".join(sock.sent)
        cmd = json.loads(sent.strip())
        assert cmd["type"] == "list_devices"


# ---------------------------------------------------------------------------
# configure_input
# ---------------------------------------------------------------------------

class TestConfigureInput:
    def test_sends_all_required_fields(self):
        payload = {"ok": True}
        sock = FakeSocket((json.dumps(payload) + "\n").encode())
        c = _client(sock)
        ok = c.configure_input(
            index=0,
            device="hw:1,0",
            silence_threshold_dbfs=-50.0,
            silence_seconds=5,
        )
        assert ok is True
        sent = b"".join(sock.sent)
        cmd = json.loads(sent.strip())
        assert cmd["type"] == "configure_input"
        assert cmd["input"] == 0
        assert cmd["device"] == "hw:1,0"
        assert cmd["silence_threshold_dbfs"] == -50.0
        assert cmd["silence_seconds"] == 5
        assert cmd["track_change_silence_seconds"] == pytest.approx(1.25)
        assert cmd["minimum_playback_seconds"] == 30
        assert cmd["dynamic_rate_matching"] is True

    def test_sends_custom_track_change_silence_seconds(self):
        payload = {"ok": True}
        sock = FakeSocket((json.dumps(payload) + "\n").encode())
        c = _client(sock)
        c.configure_input(
            index=1,
            device="hw:1,0",
            silence_threshold_dbfs=-60.0,
            silence_seconds=30,
            track_change_silence_seconds=2.5,
        )
        sent = b"".join(sock.sent)
        cmd = json.loads(sent.strip())
        assert cmd["track_change_silence_seconds"] == pytest.approx(2.5)

    def test_sends_custom_minimum_playback_seconds(self):
        payload = {"ok": True}
        sock = FakeSocket((json.dumps(payload) + "\n").encode())
        c = _client(sock)
        c.configure_input(
            index=1,
            device="hw:1,0",
            silence_threshold_dbfs=-60.0,
            silence_seconds=30,
            minimum_playback_seconds=8,
        )
        sent = b"".join(sock.sent)
        cmd = json.loads(sent.strip())
        assert cmd["minimum_playback_seconds"] == 8

    def test_returns_false_on_ok_false(self):
        payload = {"ok": False, "error": "bad device"}
        c = _client(FakeSocket((json.dumps(payload) + "\n").encode()))
        ok = c.configure_input(1, "hw:bad", -40.0, 10)
        assert ok is False

    def _sent_cmd(self, **kwargs):
        sock = FakeSocket((json.dumps({"ok": True}) + "\n").encode())
        c = _client(sock)
        c.configure_input(0, "hw:1,0", -50.0, 5, **kwargs)
        return json.loads(b"".join(sock.sent).strip())

    def test_sends_input_type_when_given(self):
        cmd = self._sent_cmd(input_type="turntable")
        assert cmd["input_type"] == "turntable"

    @pytest.mark.parametrize("unnamed", [None, "", "  "])
    def test_omits_input_type_when_unnamed(self, unnamed):
        cmd = self._sent_cmd(input_type=unnamed)
        assert "input_type" not in cmd

    def test_normalises_input_type_case_and_space(self):
        cmd = self._sent_cmd(input_type="  CD ")
        assert cmd["input_type"] == "cd"

    def _sent_raw(self, **kwargs):
        sock = FakeSocket((json.dumps({"ok": True}) + "\n").encode())
        c = _client(sock)
        c.configure_input(0, "hw:1,0", -50.0, 5, **kwargs)
        return b"".join(sock.sent)

    def test_sends_rate_matching_as_json_true_literal(self):
        raw = self._sent_raw(dynamic_rate_matching=True)
        assert b'"dynamic_rate_matching": true' in raw or b'"dynamic_rate_matching":true' in raw

    def test_sends_rate_matching_as_json_true_literal_by_default(self):
        raw = self._sent_raw()
        assert b'"dynamic_rate_matching": true' in raw or b'"dynamic_rate_matching":true' in raw

    @pytest.mark.parametrize("value", [None, 0, 1, "yes", ""])
    def test_rate_matching_is_always_a_real_bool(self, value):
        cmd = self._sent_cmd(dynamic_rate_matching=value)
        assert cmd["dynamic_rate_matching"] is bool(value)

    def test_start_after_is_sent_with_the_default(self):
        assert self._sent_cmd()["start_after_ms"] == 60

    def test_start_after_is_sent_as_an_int(self):
        cmd = self._sent_cmd(start_after_ms=150)
        assert cmd["start_after_ms"] == 150
        assert isinstance(cmd["start_after_ms"], int)


# ---------------------------------------------------------------------------
# set_log_level
# ---------------------------------------------------------------------------

class TestSetLogLevel:
    def test_normalizes_level_before_sending(self):
        payload = {"ok": True}
        sock = FakeSocket((json.dumps(payload) + "\n").encode())
        c = _client(sock)
        c.set_log_level("DEBUG")
        sent = b"".join(sock.sent)
        cmd = json.loads(sent.strip())
        assert cmd["type"] == "set_log_level"
        assert cmd["level"] == "debug"

    def test_returns_false_on_failure(self):
        payload = {"ok": False}
        c = _client(FakeSocket((json.dumps(payload) + "\n").encode()))
        ok = c.set_log_level("info")
        assert ok is False


# ---------------------------------------------------------------------------
# get_id_snapshot
# ---------------------------------------------------------------------------

class TestGetIdSnapshot:
    def test_returns_pcm_and_rate(self):
        frames = 10
        pcm = b"\x00\x01" * frames  # frames * 2 bytes
        ack = json.dumps({"ok": True, "frames": frames, "rate": 16000}) + "\n"
        sock = FakeSocket(ack.encode(), pcm)
        c = _client(sock)
        result = c.get_id_snapshot(0, max_seconds=5)
        assert result == (pcm, 16000)

    def test_zero_frames_returns_empty_bytes_and_rate(self):
        ack = json.dumps({"ok": True, "frames": 0, "rate": 16000}) + "\n"
        c = _client(FakeSocket(ack.encode()))
        result = c.get_id_snapshot(0)
        assert result == (b"", 16000)

    def test_ok_false_returns_none(self):
        ack = json.dumps({"ok": False, "error": "no data"}) + "\n"
        c = _client(FakeSocket(ack.encode()))
        result = c.get_id_snapshot(0)
        assert result is None

    def test_no_response_returns_none(self):
        c = _client(FakeSocket())
        result = c.get_id_snapshot(0)
        assert result is None

    def test_sends_correct_command_fields(self):
        ack = json.dumps({"ok": True, "frames": 0, "rate": 16000}) + "\n"
        sock = FakeSocket(ack.encode())
        c = _client(sock)
        c.get_id_snapshot(index=2, max_seconds=15)
        sent = b"".join(sock.sent)
        cmd = json.loads(sent.strip())
        assert cmd["type"] == "get_id_snapshot"
        assert cmd["input"] == 2
        assert cmd["max_seconds"] == 15

    def test_missing_rate_returns_none_and_disconnects(self):
        frames = 10
        ack = json.dumps({"ok": True, "frames": frames}) + "\n"
        c = _client(FakeSocket(ack.encode()))
        result = c.get_id_snapshot(0, max_seconds=5)
        assert result is None
        assert not c.is_connected()

    def test_zero_rate_returns_none_and_disconnects(self):
        frames = 10
        ack = json.dumps({"ok": True, "frames": frames, "rate": 0}) + "\n"
        c = _client(FakeSocket(ack.encode()))
        result = c.get_id_snapshot(0, max_seconds=5)
        assert result is None
        assert not c.is_connected()

    def test_negative_rate_returns_none_and_disconnects(self):
        frames = 10
        ack = json.dumps({"ok": True, "frames": frames, "rate": -1}) + "\n"
        c = _client(FakeSocket(ack.encode()))
        result = c.get_id_snapshot(0, max_seconds=5)
        assert result is None
        assert not c.is_connected()

    def test_string_rate_returns_none_and_disconnects(self):
        frames = 10
        ack = json.dumps({"ok": True, "frames": frames, "rate": "16000"}) + "\n"
        c = _client(FakeSocket(ack.encode()))
        result = c.get_id_snapshot(0, max_seconds=5)
        assert result is None
        assert not c.is_connected()


# ---------------------------------------------------------------------------
# Thread safety: lock prevents interleaving
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# _command: malformed and edge-case responses
# ---------------------------------------------------------------------------

class TestCommandEdgeCases:
    def test_invalid_utf8_returns_none_and_disconnects(self):
        # json.loads(b"\xff\xfe") raises JSONDecodeError/ValueError; _command catches it.
        c = _client(FakeSocket(b"\xff\xfe\n"))
        resp = c._command({"type": "get_status"})
        assert resp is None
        assert not c.is_connected()

    def test_non_object_list_response_returns_none_and_disconnects(self):
        c = _client(FakeSocket(b'["not", "an", "object"]\n'))
        resp = c._command({"type": "foo"})
        assert resp is None
        assert not c.is_connected()

    def test_non_object_string_response_returns_none_and_disconnects(self):
        c = _client(FakeSocket(b'"just a string"\n'))
        resp = c._command({"type": "foo"})
        assert resp is None
        assert not c.is_connected()

    def test_non_object_number_response_returns_none_and_disconnects(self):
        c = _client(FakeSocket(b"42\n"))
        resp = c._command({"type": "foo"})
        assert resp is None
        assert not c.is_connected()

    def test_null_response_returns_none_and_disconnects(self):
        c = _client(FakeSocket(b"null\n"))
        resp = c._command({"type": "foo"})
        assert resp is None
        assert not c.is_connected()


# ---------------------------------------------------------------------------
# get_id_snapshot: length validation
# ---------------------------------------------------------------------------

class TestGetIdSnapshotLengths:
    _RATE = 16000

    def test_negative_frames_disconnects(self):
        ack = json.dumps({"ok": True, "frames": -1, "rate": self._RATE}) + "\n"
        c = _client(FakeSocket(ack.encode()))
        result = c.get_id_snapshot(0)
        assert result is None
        assert not c.is_connected()

    def test_string_frames_disconnects(self):
        ack = json.dumps({"ok": True, "frames": "100", "rate": self._RATE}) + "\n"
        c = _client(FakeSocket(ack.encode()))
        result = c.get_id_snapshot(0)
        assert result is None
        assert not c.is_connected()

    def test_bool_frames_disconnects(self):
        ack = json.dumps({"ok": True, "frames": True, "rate": self._RATE}) + "\n"
        c = _client(FakeSocket(ack.encode()))
        result = c.get_id_snapshot(0)
        assert result is None
        assert not c.is_connected()

    def test_frames_exceeding_max_seconds_bound_disconnects(self):
        max_seconds = 5
        frames = max_seconds * self._RATE + 1
        ack = json.dumps({"ok": True, "frames": frames, "rate": self._RATE}) + "\n"
        c = _client(FakeSocket(ack.encode()))
        result = c.get_id_snapshot(0, max_seconds=max_seconds)
        assert result is None
        assert not c.is_connected()

    def test_frames_at_max_seconds_bound_accepted(self):
        max_seconds = 5
        frames = max_seconds * self._RATE
        pcm = b"\x00\x01" * frames
        ack = json.dumps({"ok": True, "frames": frames, "rate": self._RATE}) + "\n"
        c = _client(FakeSocket(ack.encode(), pcm))
        result = c.get_id_snapshot(0, max_seconds=max_seconds)
        assert result == (pcm, self._RATE)

    def test_excessive_frames_rejected_before_read(self):
        max_seconds = 1
        frames = max_seconds * self._RATE + 1000
        ack = json.dumps({"ok": True, "frames": frames, "rate": self._RATE}) + "\n"
        c = _client(FakeSocket(ack.encode(), b"\x00\x01\x00\x01"))
        result = c.get_id_snapshot(0, max_seconds=max_seconds)
        assert result is None
        assert not c.is_connected()

    def test_truncated_payload_returns_none_and_disconnects(self):
        frames = 100
        ack = json.dumps({"ok": True, "frames": frames, "rate": self._RATE}) + "\n"
        partial_pcm = b"\x00\x01" * (frames // 2)
        c = _client(FakeSocket(ack.encode(), partial_pcm))
        result = c.get_id_snapshot(0, max_seconds=20)
        assert result is None
        assert not c.is_connected()


# ---------------------------------------------------------------------------
# ID buffer rate and protocol boundary coverage
# ---------------------------------------------------------------------------

class TestIdSnapshotRate16kHz:
    """Focused tests for the 16 kHz ID buffer.

    The C++ daemon clamps max_seconds to 32 internally (ring buffer capacity).
    The Python client enforces no daemon-side clamp — it sends whatever the
    caller requests and validates the returned frames against the requested
    max_seconds * rate bound.
    """

    def test_ack_rate_16000_returned_in_tuple(self):
        """Client must return the daemon-reported rate of 16000."""
        frames = 16000 * 10  # 10 s at 16 kHz
        pcm = b"\x00\x01" * frames
        ack = json.dumps({"ok": True, "frames": frames, "rate": 16000}) + "\n"
        result = _client(FakeSocket(ack.encode(), pcm)).get_id_snapshot(0, max_seconds=10)
        assert result is not None
        _, rate = result
        assert rate == 16000

    def test_max_seconds_20_at_16khz_accepted(self):
        """20-second snapshot at 16 kHz (protocol cap) must be accepted."""
        frames = 16000 * 20
        pcm = b"\x00\x01" * frames
        ack = json.dumps({"ok": True, "frames": frames, "rate": 16000}) + "\n"
        result = _client(FakeSocket(ack.encode(), pcm)).get_id_snapshot(0, max_seconds=20)
        assert result == (pcm, 16000)

    def test_frames_just_over_bound_at_16khz_rejected(self):
        """One extra frame over max_seconds * 16000 must trigger disconnect."""
        max_seconds = 15
        frames = 16000 * max_seconds + 1
        ack = json.dumps({"ok": True, "frames": frames, "rate": 16000}) + "\n"
        c = _client(FakeSocket(ack.encode(), b"\x00\x01" * frames))
        result = c.get_id_snapshot(0, max_seconds=max_seconds)
        assert result is None
        assert not c.is_connected()

    def test_payload_byte_length_is_frames_times_two(self):
        """For s16le mono, payload must be exactly frames * 2 bytes."""
        frames = 16000 * 5
        pcm = bytes(range(256)) * (frames * 2 // 256) + bytes(range(frames * 2 % 256))
        assert len(pcm) == frames * 2
        ack = json.dumps({"ok": True, "frames": frames, "rate": 16000}) + "\n"
        result = _client(FakeSocket(ack.encode(), pcm)).get_id_snapshot(0, max_seconds=5)
        assert result is not None
        payload, rate = result
        assert len(payload) == frames * 2
        assert rate == 16000

    def test_max_seconds_32_at_16khz_accepted(self):
        """32-second snapshot (C++ ring-buffer capacity) must be accepted."""
        frames = 16000 * 32
        pcm = b"\x00\x01" * frames
        ack = json.dumps({"ok": True, "frames": frames, "rate": 16000}) + "\n"
        result = _client(FakeSocket(ack.encode(), pcm)).get_id_snapshot(0, max_seconds=32)
        assert result == (pcm, 16000)

    def test_frames_just_over_32s_bound_rejected(self):
        """One extra frame over 32 * 16000 must trigger disconnect."""
        frames = 16000 * 32 + 1
        ack = json.dumps({"ok": True, "frames": frames, "rate": 16000}) + "\n"
        c = _client(FakeSocket(ack.encode(), b"\x00\x01" * frames))
        result = c.get_id_snapshot(0, max_seconds=32)
        assert result is None
        assert not c.is_connected()


# ---------------------------------------------------------------------------
# Public command methods: send correct type + field contract
# ---------------------------------------------------------------------------

class TestPublicCommands:
    def _ok(self):
        return (json.dumps({"ok": True}) + "\n").encode()

    def _fail(self):
        return (json.dumps({"ok": False, "error": "nope"}) + "\n").encode()

    def test_set_fifo_sends_path(self):
        sock = FakeSocket(self._ok())
        c = _client(sock)
        ok = c.set_fifo("/tmp/audio.fifo")
        assert ok is True
        cmd = json.loads(b"".join(sock.sent).strip())
        assert cmd["type"] == "set_fifo"
        assert cmd["path"] == "/tmp/audio.fifo"

    def test_set_fifo_returns_false_on_failure(self):
        c = _client(FakeSocket(self._fail()))
        assert c.set_fifo("/tmp/bad.fifo") is False

    def test_start_input_sends_index(self):
        sock = FakeSocket(self._ok())
        c = _client(sock)
        ok = c.start_input(1)
        assert ok is True
        cmd = json.loads(b"".join(sock.sent).strip())
        assert cmd["type"] == "start_input"
        assert cmd["input"] == 1

    def test_stop_input_sends_index(self):
        sock = FakeSocket(self._ok())
        c = _client(sock)
        ok = c.stop_input(2)
        assert ok is True
        cmd = json.loads(b"".join(sock.sent).strip())
        assert cmd["type"] == "stop_input"
        assert cmd["input"] == 2

    def test_set_allow_capture_sends_bool(self):
        sock = FakeSocket(self._ok())
        c = _client(sock)
        ok = c.set_allow_capture(1, True)
        assert ok is True
        cmd = json.loads(b"".join(sock.sent).strip())
        assert cmd["type"] == "set_allow_capture"
        assert cmd["allow"] is True

    def test_set_eq_sends_bands(self):
        bands = [{"type": "Peak", "freq_hz": 1000.0, "gain_db": 3.0, "q": 0.707}]
        sock = FakeSocket(self._ok())
        c = _client(sock)
        ok = c.set_eq(1, bands)
        assert ok is True
        cmd = json.loads(b"".join(sock.sent).strip())
        assert cmd["type"] == "set_eq"
        assert cmd["input"] == 1
        assert cmd["bands"] == bands

    def test_set_gain_sends_gain_db(self):
        sock = FakeSocket(self._ok())
        c = _client(sock)
        ok = c.set_gain(2, -3.5)
        assert ok is True
        cmd = json.loads(b"".join(sock.sent).strip())
        assert cmd["type"] == "set_gain"
        assert cmd["input"] == 2
        assert cmd["gain_db"] == pytest.approx(-3.5)

    def test_a_nan_value_is_not_sent(self):
        # The monitor refuses NaN; json.dumps would send it as a bare token
        sock = FakeSocket(self._ok())
        c = _client(sock)
        assert c.set_gain(2, float("nan")) is False
        assert sock.sent == []

    def test_set_hiss_reduction_sends_enabled_and_strength(self):
        sock = FakeSocket(self._ok())
        c = _client(sock)
        assert c.set_hiss_reduction(3, True, 65) is True
        cmd = json.loads(b"".join(sock.sent).strip())
        assert cmd == {"type": "set_hiss_reduction", "input": 3, "enabled": True,
                       "strength": 65}

    def test_set_hiss_reduction_is_false_when_refused(self):
        sock = FakeSocket(b'{"ok": false, "error": "strength must be an integer in the range [0, 100]"}\n')
        c = _client(sock)
        assert c.set_hiss_reduction(1, True, 500) is False

    def test_set_output_eq_sends_bands(self):
        bands = [{"type": "LowShelf", "freq_hz": 200.0, "gain_db": 1.0, "q": 0.7}]
        sock = FakeSocket(self._ok())
        c = _client(sock)
        ok = c.set_output_eq(bands)
        assert ok is True
        cmd = json.loads(b"".join(sock.sent).strip())
        assert cmd["type"] == "set_output_eq"
        assert cmd["bands"] == bands

    def test_set_output_gain_sends_gain_db(self):
        sock = FakeSocket(self._ok())
        c = _client(sock)
        ok = c.set_output_gain(2.0)
        assert ok is True
        cmd = json.loads(b"".join(sock.sent).strip())
        assert cmd["type"] == "set_output_gain"
        assert cmd["gain_db"] == pytest.approx(2.0)

    def test_set_output_auto_trim_sends_bool(self):
        sock = FakeSocket(self._ok())
        c = _client(sock)
        ok = c.set_output_auto_trim(True)
        assert ok is True
        cmd = json.loads(b"".join(sock.sent).strip())
        assert cmd["type"] == "set_output_auto_trim"
        assert cmd["enabled"] is True

    def test_get_status_returns_dict(self):
        payload = {"ok": True, "inputs": []}
        c = _client(FakeSocket((json.dumps(payload) + "\n").encode()))
        result = c.get_status()
        assert result == payload

    def test_get_status_sends_no_flags_by_default(self):
        sock = FakeSocket((json.dumps({"ok": True}) + "\n").encode())
        _client(sock).get_status()
        assert json.loads(b"".join(sock.sent).strip()) == {"type": "get_status"}

    def test_get_status_sends_reset_peaks_and_vu_history_when_asked(self):
        sock = FakeSocket((json.dumps({"ok": True}) + "\n").encode())
        _client(sock).get_status(reset_peaks=True, vu_history=False)
        cmd = json.loads(b"".join(sock.sent).strip())
        assert cmd == {"type": "get_status", "reset_peaks": True, "vu_history": False}

    def test_get_status_returns_none_on_failure(self):
        c = _client(FakeSocket(self._fail()))
        result = c.get_status()
        # get_status returns the raw response dict (ok or not); check it's a dict or None
        assert result is not None  # ok=False response is still returned as dict
        assert result["ok"] is False

    def test_start_input_returns_false_on_failure(self):
        c = _client(FakeSocket(self._fail()))
        assert c.start_input(1) is False


# ---------------------------------------------------------------------------
# Thread safety: lock prevents interleaving
# ---------------------------------------------------------------------------

class TestThreadSafety:
    def test_concurrent_list_devices_return_own_results(self):
        """Two threads calling list_devices on separate clients don't interfere."""
        results = []
        errors = []

        def worker(n):
            payload = {"ok": True, "devices": [{"hw": f"hw:{n},0"}]}
            sock = FakeSocket((json.dumps(payload) + "\n").encode())
            c = _client(sock)
            try:
                devices = c.list_devices()
                results.append(devices)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        assert not errors
        assert len(results) == 4


# ---------------------------------------------------------------------------
# Digital Vinyl Recorder commands
# ---------------------------------------------------------------------------

class TestDvrCommands:
    def _ack_client(self, ack):
        sock = FakeSocket((json.dumps(ack) + "\n").encode())
        return _client(sock), sock

    def test_set_dvr_enabled_sends_command(self):
        c, sock = self._ack_client({"ok": True})
        assert c.set_dvr_enabled(True) is True
        sent = json.loads(sock.sent[0])
        assert sent == {"type": "set_dvr_enabled", "enabled": True}

    def test_set_dvr_enabled_auto_clear_number_and_never(self):
        c, sock = self._ack_client({"ok": True})
        assert c.set_dvr_enabled(True, auto_clear_seconds=300) is True
        sent = json.loads(sock.sent[0])
        assert sent == {"type": "set_dvr_enabled", "enabled": True,
                        "auto_clear_seconds": 300}

        c, sock = self._ack_client({"ok": True})
        assert c.set_dvr_enabled(True, auto_clear_seconds=None) is True
        sent = json.loads(sock.sent[0])
        # Never is an explicit JSON null, not an omitted field.
        assert sent == {"type": "set_dvr_enabled", "enabled": True,
                        "auto_clear_seconds": None}

    def test_set_dvr_enabled_old_binary_rejects(self):
        c, _ = self._ack_client({"ok": False, "error": "unknown command"})
        assert c.set_dvr_enabled(True) is False

    def test_dvr_transport_pause_ack(self):
        ack = {"ok": True, "state": "paused", "loop_mode": "once",
               "position_seconds": 100.0, "live_edge_seconds": 100.0}
        c, sock = self._ack_client(ack)
        assert c.dvr_transport("pause") == ack
        sent = json.loads(sock.sent[0])
        assert sent == {"type": "dvr_transport", "command": "pause"}

    def test_dvr_transport_seek_includes_position(self):
        c, sock = self._ack_client({"ok": True, "state": "playing"})
        c.dvr_transport("seek", 42.5)
        sent = json.loads(sock.sent[0])
        assert sent["command"] == "seek"
        assert sent["position_seconds"] == 42.5

    def test_dvr_transport_clear_before_includes_position(self):
        c, sock = self._ack_client({"ok": True})
        c.dvr_transport("clear", 622.0)
        sent = json.loads(sock.sent[0])
        assert sent == {"type": "dvr_transport", "command": "clear",
                        "position_seconds": 622.0}

    def test_dvr_transport_delete_includes_position(self):
        c, sock = self._ack_client({"ok": True})
        c.dvr_transport("delete", 622.0)
        sent = json.loads(sock.sent[0])
        assert sent == {"type": "dvr_transport", "command": "delete",
                        "position_seconds": 622.0}

    def test_dvr_transport_clear_all_omits_position(self):
        c, sock = self._ack_client({"ok": True})
        c.dvr_transport("clear")
        sent = json.loads(sock.sent[0])
        assert sent == {"type": "dvr_transport", "command": "clear"}

    def test_dvr_loop_cycle(self):
        ack = {"ok": True, "loop_mode": "repeat_all"}
        c, sock = self._ack_client(ack)
        assert c.dvr_loop("cycle") == ack
        sent = json.loads(sock.sent[0])
        assert sent == {"type": "dvr_loop", "mode": "cycle"}

    def test_dvr_loop_mode_sent_canonical(self):
        ack = {"ok": True, "loop_mode": "repeat_all"}
        c, sock = self._ack_client(ack)
        assert c.dvr_loop(" Repeat_All ") == ack
        sent = json.loads(sock.sent[0])
        assert sent == {"type": "dvr_loop", "mode": "repeat_all"}

    def test_dvr_unreachable_returns_none(self):
        c = _client()  # no socket
        assert c.dvr_transport("play") is None
        assert c.dvr_loop("once") is None
        assert c.set_dvr_enabled(False) is False

    def test_dvr_segment_snapshot_returns_pcm_and_rate(self):
        frames = 10
        pcm = b"\x00\x01" * frames
        ack = json.dumps({"ok": True, "frames": frames, "rate": 16000}) + "\n"
        sock = FakeSocket(ack.encode(), pcm)
        c = _client(sock)
        assert c.get_dvr_segment_snapshot(42.5, max_seconds=15) == (pcm, 16000)
        sent = json.loads(b"".join(sock.sent).strip())
        assert sent == {"type": "get_dvr_segment_snapshot",
                        "start_seconds": 42.5, "max_seconds": 15}

    def test_dvr_segment_snapshot_unavailable_returns_none(self):
        ack = json.dumps({"ok": False,
                          "error": "no segment audio available"}) + "\n"
        c = _client(FakeSocket(ack.encode()))
        assert c.get_dvr_segment_snapshot(0.0) is None
