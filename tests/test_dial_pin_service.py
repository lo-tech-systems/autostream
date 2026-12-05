"""The dial PIN service: the 4-digit rule for a new PIN, the check (user PIN,
factory PIN in the first 30 minutes after boot, the shared back-off with the
panel counted apart from network clients), the change (save, live config,
the HD page's sessions ended), and that no PIN is ever logged.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import logging
import sys
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (str(REPO_ROOT / "dial"), str(REPO_ROOT / "core")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dial_pin_guard as pg
import dial_pin_service as ps
from dial_config import DialConfig
from dial_hd_session import SessionStore
from dial_http_server import DialHTTPServer


@pytest.fixture(autouse=True)
def _fresh_guard():
    pg.reset_for_tests()
    yield
    pg.reset_for_tests()


@pytest.fixture
def factory(tmp_path, monkeypatch):
    """A factory PIN file of 2468 and a settable uptime (seconds, or None
    for unreadable)."""
    pin_file = tmp_path / "firmware" / "pin.txt"
    pin_file.parent.mkdir()
    pin_file.write_text("2468\n", encoding="utf-8")
    monkeypatch.setattr(ps, "FACTORY_PIN_PATHS", (str(tmp_path / "pin.txt"), str(pin_file)))
    uptime = {"s": 60.0}
    monkeypatch.setattr(ps, "uptime_seconds", lambda: uptime["s"])
    return uptime


def _service(pin="1357"):
    holder = {"cfg": DialConfig(uuid="x", pin=pin)}

    def update(cfg):
        holder["cfg"] = cfg
    return ps.DialPinService(lambda: holder["cfg"], update), holder


class TestFormats:
    @pytest.mark.parametrize("pin", ["0000", "1234", "9876"])
    def test_four_digits_are_a_new_pin(self, pin):
        assert ps.valid_new_pin(pin)

    @pytest.mark.parametrize("pin", ["", "123", "12345", "12345678", "abcd", "12a4", " 1234", "１２３４", None, 1234])
    def test_anything_else_is_not(self, pin):
        assert not ps.valid_new_pin(pin)

    @pytest.mark.parametrize("pin,typable", [("", True), ("1234", True), ("123456", False), ("12345678", False)])
    def test_the_panel_can_type_none_or_four_digits(self, pin, typable):
        assert ps.panel_can_type(pin) is typable
        assert _service(pin)[0].panel_can_type() is typable


class TestVerify:
    def test_the_user_pin_passes_and_a_wrong_one_does_not(self):
        service, _ = _service()
        assert service.verify("10.0.0.2", "1357", 0.0).outcome == ps.VERIFY_OK
        assert service.verify("10.0.0.2", "0000", 0.0).outcome == ps.VERIFY_WRONG

    def test_a_longer_stored_pin_still_verifies(self):
        service, _ = _service("12345678")
        assert service.verify("10.0.0.2", "12345678", 0.0).outcome == ps.VERIFY_OK

    def test_no_factory_file_means_no_factory_pin(self, tmp_path, monkeypatch):
        monkeypatch.setattr(ps, "FACTORY_PIN_PATHS", (str(tmp_path / "pin.txt"),))
        assert ps.factory_pin() == ""

    def test_the_factory_pin_is_read_fresh_each_time(self, factory, tmp_path):
        assert ps.factory_pin() == "2468"
        (tmp_path / "firmware" / "pin.txt").write_text("\n1111\n", encoding="utf-8")
        assert ps.factory_pin() == "1111"

    def test_the_first_file_that_exists_decides(self, factory, tmp_path):
        (tmp_path / "pin.txt").write_text("\n", encoding="utf-8")
        assert ps.factory_pin() == ""

    def test_the_factory_pin_passes_early_after_boot(self, factory):
        service, _ = _service()
        assert service.verify(ps.PANEL, "2468", 0.0).outcome == ps.VERIFY_OK

    @pytest.mark.parametrize("uptime,ok", [(0.0, True), (30 * 60 - 1, True), (30 * 60, False), (86400.0, False)])
    def test_the_thirty_minute_window(self, factory, uptime, ok):
        factory["s"] = uptime
        service, _ = _service()
        assert (service.verify("10.0.0.2", "2468", 0.0).outcome == ps.VERIFY_OK) is ok

    def test_never_when_the_uptime_cannot_be_read(self, factory):
        factory["s"] = None
        service, _ = _service()
        assert service.verify("10.0.0.2", "2468", 0.0).outcome == ps.VERIFY_WRONG
        assert service.verify("10.0.0.2", "1357", 0.0).outcome == ps.VERIFY_OK

    def test_the_uptime_is_read_from_proc(self, tmp_path, monkeypatch):
        up = tmp_path / "uptime"
        up.write_text("1234.56 789.00\n", encoding="ascii")
        monkeypatch.setattr(ps, "UPTIME_PATH", str(up))
        assert ps.uptime_seconds() == pytest.approx(1234.56)
        up.write_text("garbage", encoding="ascii")
        assert ps.uptime_seconds() is None
        monkeypatch.setattr(ps, "UPTIME_PATH", str(tmp_path / "absent"))
        assert ps.uptime_seconds() is None

    def test_an_accepted_factory_pin_logs_the_uptime_only(self, factory, caplog):
        caplog.set_level(logging.DEBUG)
        factory["s"] = 321.0
        _service()[0].verify(ps.PANEL, "2468", 0.0)
        assert "factory PIN accepted" in caplog.text and "321" in caplog.text
        assert "2468" not in caplog.text and "1357" not in caplog.text

    def test_the_user_pin_does_not_log_as_the_factory_pin(self, factory, caplog):
        caplog.set_level(logging.DEBUG)
        _service()[0].verify(ps.PANEL, "1357", 0.0)
        assert "factory" not in caplog.text


class TestBackOff:
    def _fail(self, service, client, times):
        for _ in range(times):
            check = service.verify(client, "0000", 100.0)
        return check

    def test_the_fifth_wrong_pin_starts_a_wait(self):
        service, _ = _service()
        assert self._fail(service, ps.PANEL, pg.MAX_ATTEMPTS - 1).outcome == ps.VERIFY_WRONG
        check = service.verify(ps.PANEL, "0000", 100.0)
        assert check.outcome == ps.VERIFY_WAIT and check.wait_s == pg.BACKOFF_BASE_S
        assert 100.0 < check.wake_at <= 101.0

    def test_a_backed_off_client_is_refused_even_with_the_right_pin(self):
        service, _ = _service()
        self._fail(service, ps.PANEL, pg.MAX_ATTEMPTS)
        assert service.verify(ps.PANEL, "1357", 100.0).outcome == ps.VERIFY_WAIT

    def test_the_panel_and_a_network_client_are_counted_apart(self):
        service, _ = _service()
        self._fail(service, "10.0.0.2", pg.MAX_ATTEMPTS)
        assert service.verify("10.0.0.2", "1357", 0.0).outcome == ps.VERIFY_WAIT
        assert service.verify(ps.PANEL, "1357", 0.0).outcome == ps.VERIFY_OK
        self._fail(service, ps.PANEL, pg.MAX_ATTEMPTS)
        assert service.verify("10.0.0.3", "1357", 0.0).outcome == ps.VERIFY_OK

    def test_the_wait_counts_whole_seconds_and_says_when_it_next_drops(self):
        service, _ = _service()
        with patch.object(pg, "wait_left", return_value=4.3):
            wait_s, wake_at = service.wait(ps.PANEL, 50.0)
        assert wait_s == 5 and wake_at == pytest.approx(50.3)
        assert service.wait("nobody", 50.0) == (0, None)


class TestChange:
    def test_set_pin_saves_and_swaps_the_live_config(self):
        service, holder = _service()
        saved = []
        with patch("dial_config.save_config", side_effect=saved.append):
            assert service.set_pin("4821") is True
        assert saved[0].pin == "4821" and holder["cfg"].pin == "4821"

    @pytest.mark.parametrize("pin", ["123", "12345", "abcd", ""])
    def test_set_pin_refuses_anything_but_four_digits(self, pin):
        service, holder = _service()
        with patch("dial_config.save_config") as save:
            assert service.set_pin(pin) is False
        save.assert_not_called()
        assert holder["cfg"].pin == "1357"

    def test_a_failed_save_leaves_the_live_config(self, caplog):
        service, holder = _service()
        with patch("dial_config.save_config", side_effect=OSError("read-only")):
            assert service.set_pin("4821") is False
        assert holder["cfg"].pin == "1357"
        assert "save_config failed" in caplog.text

    def test_the_settings_file_is_written_0600(self, tmp_path, monkeypatch):
        import dial_config
        monkeypatch.setattr(dial_config, "SETTINGS_PATH", tmp_path / "dial-settings.json")
        service, _ = _service()
        assert service.set_pin("4821")
        path = tmp_path / "dial-settings.json"
        assert '"pin": "4821"' in path.read_text(encoding="utf-8")
        if sys.platform != "win32":
            assert path.stat().st_mode & 0o777 == 0o600

    def test_a_change_ends_the_hd_pages_sessions(self):
        """Through the management server's real config swap, whose listeners
        include the HD server's session store."""
        server = DialHTTPServer.__new__(DialHTTPServer)
        server._cfg = DialConfig(uuid="x", pin="1357")
        server._cfg_lock = threading.Lock()
        store = SessionStore(clock=lambda: 0.0)
        store.adopt_pin("1357")
        token = store.issue()
        server.add_cfg_listener(lambda cfg: store.follow_pin(cfg.pin))
        with patch("dial_config.save_config"):
            assert server.pin_service.set_pin("4821")
        assert server.current_pin == "4821"
        assert not store.valid(token)

    @pytest.mark.parametrize("old,new,word", [("1357", "4821", "changed"), ("", "4821", "set"), ("1357", "", "cleared")])
    def test_a_change_is_logged_with_its_route_and_never_the_pin(self, caplog, old, new, word):
        caplog.set_level(logging.DEBUG)
        service, holder = _service(old)
        new_cfg = DialConfig(uuid="x", pin=new)
        with patch("dial_config.save_config"):
            assert service.commit(new_cfg, ps.ROUTE_API)
        assert f"dial PIN {word} (management API)" in caplog.text
        for pin in (old, new):
            if pin:
                assert pin not in caplog.text

    def test_an_unchanged_pin_logs_nothing(self, caplog):
        caplog.set_level(logging.DEBUG)
        service, _ = _service()
        with patch("dial_config.save_config"):
            service.commit(DialConfig(uuid="x", pin="1357", name="Hall"), ps.ROUTE_API)
        assert "dial PIN" not in caplog.text
