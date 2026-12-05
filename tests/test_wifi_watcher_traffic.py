"""The watcher's debug traffic line: each Wi-Fi adapter's transmit and
receive rates per monitor tick, logged at debug and used by nothing."""
from __future__ import annotations

import logging

import pytest

from _wifi_fixtures import _get_watcher

PROC_NET_DEV = """\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
 wlan0: {rx} 500 0 0 0 0 0 0 {tx} 400 0 0 0 0 0 0
"""


@pytest.fixture
def mod():
    return _get_watcher()


def _dev(tmp_path, rx, tx):
    path = tmp_path / "dev"
    path.write_text(PROC_NET_DEV.format(rx=rx, tx=tx), encoding="utf-8")
    return str(path)


def _tick(mod, monkeypatch, ts, now, path):
    real = getattr(mod.read_interface_bytes, "real", mod.read_interface_bytes)
    reader = lambda names: real(names, path)  # noqa: E731
    reader.real = real
    monkeypatch.setattr(mod, "read_interface_bytes", reader)
    mod._log_wifi_traffic(ts, now)


def test_reads_receive_and_transmit_bytes(mod, tmp_path):
    path = _dev(tmp_path, 12345, 67890)
    assert mod.read_interface_bytes(("wlan0",), path) == {"wlan0": (12345, 67890)}
    assert mod.read_interface_bytes(("wlan1",), path) == {}
    assert mod.read_interface_bytes(("wlan0",), str(tmp_path / "missing")) == {}


def test_logs_rates_from_the_second_tick(mod, tmp_path, monkeypatch, caplog):
    ts = mod.MonitorTickState(known_ifnames=("wlan0",))
    caplog.set_level(logging.DEBUG, logger=mod.logger.name)
    _tick(mod, monkeypatch, ts, 100.0, _dev(tmp_path, 0, 0))
    assert "traffic" not in caplog.text
    _tick(mod, monkeypatch, ts, 115.0, _dev(tmp_path, 15000, 30000))
    assert "traffic wlan0: tx 2.0 kB/s rx 1.0 kB/s over 15 s" in caplog.text


def test_silent_and_idle_unless_debug(mod, tmp_path, monkeypatch, caplog):
    ts = mod.MonitorTickState(known_ifnames=("wlan0",))
    caplog.set_level(logging.INFO, logger=mod.logger.name)
    monkeypatch.setattr(mod.logger, "level", logging.INFO)
    _tick(mod, monkeypatch, ts, 100.0, _dev(tmp_path, 0, 0))
    _tick(mod, monkeypatch, ts, 115.0, _dev(tmp_path, 15000, 30000))
    assert "traffic" not in caplog.text and ts.traffic == {}


def test_a_counter_reset_is_skipped(mod, tmp_path, monkeypatch, caplog):
    ts = mod.MonitorTickState(known_ifnames=("wlan0",))
    caplog.set_level(logging.DEBUG, logger=mod.logger.name)
    _tick(mod, monkeypatch, ts, 100.0, _dev(tmp_path, 50000, 50000))
    _tick(mod, monkeypatch, ts, 115.0, _dev(tmp_path, 10, 10))
    assert "traffic" not in caplog.text
