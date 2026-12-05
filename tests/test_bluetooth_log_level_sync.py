"""Tests for keeping the Bluetooth daemon's log level in line with the
platform level: the device scan's reconciliation (core/autostream_services.py,
_log_level_sync), the mapping and forwarder in the client, and the entry in
the log-level fan-out (core/autostream_log_policy.py).
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).parent.parent
_CORE = str(REPO_ROOT / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

import autostream_bluetooth_client as client_mod  # noqa: E402
import autostream_services as services  # noqa: E402


def _settings(level):
    snap = SimpleNamespace(general=SimpleNamespace(log_level=level))
    return SimpleNamespace(snapshot=lambda: snap)


class _Client:
    sent: list = []

    def set_log_level(self, level):
        type(self).sent.append(level)
        return {"ok": True}


@pytest.fixture
def sent(monkeypatch):
    _Client.sent = []
    monkeypatch.setattr(services, "BluetoothClient", _Client)
    return _Client.sent


class TestMapping:
    @pytest.mark.parametrize("platform,daemon", [
        ("fatal", "error"), ("log", "warning"), ("warning", "warning"),
        ("info", "info"), ("debug", "debug"), ("spam", "debug"),
    ])
    def test_platform_levels_map_to_the_daemons(self, platform, daemon):
        assert client_mod.BLUETOOTH_LOG_LEVELS[platform] == daemon


class TestLogLevelSync:
    def test_sends_when_the_daemon_differs(self, sent):
        services._log_level_sync(_settings("debug"), {"ok": True, "log_level": "info"})
        assert sent == ["debug"]

    def test_sends_nothing_when_they_agree(self, sent):
        services._log_level_sync(_settings("spam"), {"ok": True, "log_level": "debug"})
        services._log_level_sync(_settings("log"), {"ok": True, "log_level": "warning"})
        assert sent == []

    @pytest.mark.parametrize("status", [None, {}, {"ok": True}, {"log_level": 3}])
    def test_no_status_or_no_level_sends_nothing(self, sent, status):
        services._log_level_sync(_settings("debug"), status)
        assert sent == []

    def test_an_unknown_platform_level_sends_nothing(self, sent):
        services._log_level_sync(_settings("verbose"), {"log_level": "info"})
        assert sent == []

    def test_a_restarted_daemon_is_reconciled_on_the_next_poll(self, sent):
        settings = _settings("warning")
        services._log_level_sync(settings, {"log_level": "warning"})
        services._log_level_sync(settings, {"log_level": "info"})    # restarted
        services._log_level_sync(settings, {"log_level": "warning"})
        assert sent == ["warning"]


class TestForwarder:
    def test_not_installed_is_none(self):
        with patch.object(client_mod, "bluetooth_installed", return_value=False):
            assert client_mod.forward_log_level_to_bluetooth("debug") is None

    def test_forwards_the_mapped_level(self):
        with patch.object(client_mod, "bluetooth_installed", return_value=True), \
             patch.object(client_mod, "BluetoothClient") as m_cls:
            m_cls.return_value.set_log_level.return_value = {"ok": True}
            assert client_mod.forward_log_level_to_bluetooth("spam") is True
        m_cls.return_value.set_log_level.assert_called_once_with("debug")

    def test_daemon_down_is_false(self):
        with patch.object(client_mod, "bluetooth_installed", return_value=True), \
             patch.object(client_mod, "BluetoothClient") as m_cls:
            m_cls.return_value.set_log_level.return_value = None
            assert client_mod.forward_log_level_to_bluetooth("info") is False

    def test_unknown_level_is_false_and_sends_nothing(self):
        with patch.object(client_mod, "bluetooth_installed", return_value=True), \
             patch.object(client_mod, "BluetoothClient") as m_cls:
            assert client_mod.forward_log_level_to_bluetooth("verbose") is False
        m_cls.return_value.set_log_level.assert_not_called()


class TestFanOut:
    def test_set_log_level_reports_the_bluetooth_entry(self, tmp_path):
        import autostream_log_policy as policy
        cfg = tmp_path / "autostream.json"
        cfg.write_text('{"general": {"log_level": "warning"}}', encoding="utf-8")
        with patch("autostream_bluetooth_client.forward_log_level_to_bluetooth",
                   return_value=True) as m_forward, \
             patch("autostream_monitor_client.set_live_monitor_log_level", return_value=True), \
             patch("autostream_sysutils.set_nginx_verbose_logging", return_value=True), \
             patch("autostream_sysutils.set_journald_persistent", return_value=True), \
             patch("autostream_watcher_client.forward_log_level_to_watcher", return_value=True):
            result = policy.set_log_level(str(cfg), "debug", changed_by="user")
        assert result["ok"] is True
        assert result["applied"]["bluetooth"] is True
        m_forward.assert_called_once_with("debug")

    def test_a_forward_failure_does_not_fail_the_change(self, tmp_path):
        import autostream_log_policy as policy
        cfg = tmp_path / "autostream.json"
        cfg.write_text('{"general": {"log_level": "warning"}}', encoding="utf-8")
        with patch("autostream_bluetooth_client.forward_log_level_to_bluetooth",
                   side_effect=RuntimeError("boom")), \
             patch("autostream_monitor_client.set_live_monitor_log_level", return_value=True), \
             patch("autostream_sysutils.set_nginx_verbose_logging", return_value=True), \
             patch("autostream_sysutils.set_journald_persistent", return_value=True), \
             patch("autostream_watcher_client.forward_log_level_to_watcher", return_value=True):
            result = policy.set_log_level(str(cfg), "info", changed_by="user")
        assert result["ok"] is True
        assert result["applied"]["bluetooth"] is False
