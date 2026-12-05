"""tools/dev/monitor_test_noise.py: the developer test-noise command line."""

import importlib.util
import json
import os
import socket
import tempfile
import threading
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parent.parent / "tools" / "dev" / "monitor_test_noise.py"

pytestmark = pytest.mark.skipif(
    not hasattr(socket, "AF_UNIX"), reason="needs Unix domain sockets"
)


def _load():
    spec = importlib.util.spec_from_file_location("monitor_test_noise", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeMonitor:
    """A one-reply control socket that records each request it receives."""

    def __init__(self, reply):
        self.dir = tempfile.mkdtemp(prefix="mtn")
        self.path = os.path.join(self.dir, "m.sock")
        self.reply = reply
        self.requests = []
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(self.path)
        self._server.listen(4)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            with conn:
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                if data:
                    self.requests.append(json.loads(data.decode()))
                    conn.sendall((json.dumps(self.reply) + "\n").encode())

    def close(self):
        self._server.close()
        try:
            os.unlink(self.path)
            os.rmdir(self.dir)
        except OSError:
            pass


@pytest.fixture
def tool():
    return _load()


def test_level_sends_set_test_noise(tool, capsys):
    mon = FakeMonitor({"type": "ack", "command": "set_test_noise", "ok": True})
    try:
        rc = tool.main(["--input", "2", "--level", "-50", "--socket", mon.path])
    finally:
        mon.close()
    assert rc == 0
    assert mon.requests == [{"type": "set_test_noise", "input": 2, "level_dbfs": -50.0}]


def test_off_sends_off(tool):
    mon = FakeMonitor({"type": "ack", "command": "set_test_noise", "ok": True})
    try:
        rc = tool.main(["--off", "--socket", mon.path])
    finally:
        mon.close()
    assert rc == 0
    assert mon.requests == [{"type": "set_test_noise", "input": 1, "off": True}]


def test_status_lists_every_input(tool, capsys):
    reply = {"type": "status", "inputs": [
        {"index": 1, "test_noise_dbfs": -52.5},
        {"index": 2, "test_noise_dbfs": None},
    ]}
    mon = FakeMonitor(reply)
    try:
        rc = tool.main(["--status", "--socket", mon.path])
    finally:
        mon.close()
    out = capsys.readouterr().out
    assert rc == 0
    assert mon.requests == [{"type": "get_status"}]
    assert "input 1: test noise -52.5 dBFS" in out
    assert "input 2: test noise off" in out


def test_refusal_is_reported(tool, capsys):
    mon = FakeMonitor({"type": "ack", "command": "set_test_noise", "ok": False,
                       "error": "level_dbfs must be in the range [-80.0, -30.0]"})
    try:
        rc = tool.main(["--level", "-40", "--socket", mon.path])
    finally:
        mon.close()
    assert rc == 1
    assert "refused" in capsys.readouterr().err


def test_level_outside_range_is_rejected_before_sending(tool):
    with pytest.raises(SystemExit):
        tool.main(["--level", "-20"])
    with pytest.raises(SystemExit):
        tool.main(["--level", "-90"])


def test_unreachable_monitor_exits_2(tool, capsys):
    rc = tool.main(["--off", "--socket", "/nonexistent/monitor.sock"])
    assert rc == 2
    assert "cannot reach the monitor" in capsys.readouterr().err
