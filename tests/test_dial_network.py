"""Tests for dial_network.py — the Wi-Fi link poller and the reboot
request. Every network call is faked (http.client.HTTPConnection, the token
file, the signal file reader), so this suite runs anywhere."""
from __future__ import annotations

import dataclasses
import json
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock, mock_open, patch

import pytest

REPO_ROOT = Path(__file__).parent.parent
_DIAL = str(REPO_ROOT / "dial")
if _DIAL not in sys.path:
    sys.path.insert(0, _DIAL)

import dial_network as dn  # noqa: E402
from autostream_wifi_signal import SIGNAL_NORMAL, SIGNAL_STRONG, SIGNAL_WEAK  # noqa: E402


class _FakeConn:
    """Stands in for http.client.HTTPConnection: records the request, serves
    one canned response."""

    last: "_FakeConn | None" = None

    def __init__(self, host, port, timeout=None, *, status=200, body=b"", raise_on_request=None):
        self.host, self.port, self.timeout = host, port, timeout
        self._status, self._body, self._raise = status, body, raise_on_request
        self.requests: list = []
        self.closed = False
        _FakeConn.last = self

    def request(self, method, path, body=None, headers=None):
        if self._raise is not None:
            raise self._raise
        self.requests.append((method, path, body, dict(headers or {})))

    def getresponse(self):
        resp = MagicMock()
        resp.status = self._status
        resp.read.return_value = self._body
        return resp

    def close(self):
        self.closed = True


def _conn_factory(**kwargs):
    return lambda host, port, timeout=None: _FakeConn(host, port, timeout, **kwargs)


def _snapshot(state: str) -> bytes:
    return json.dumps({"ok": True, "device": {
        "state": state, "primary_ifname": "wlan0", "primary_ssid": "HomeNet",
        "configured_ssid": "HomeNet"}}).encode()


@pytest.fixture(autouse=True)
def _reset_module_state():
    dn._latest = dn.UNKNOWN_VIEW
    dn._last_reboot_monotonic = None
    dn._shutdown_pending = False
    dn._control_pending = False
    dn._fast_poll_until = 0.0
    dn._poll_due = False
    dn._wake_event.clear()
    yield
    dn._latest = dn.UNKNOWN_VIEW
    dn._last_reboot_monotonic = None
    dn._shutdown_pending = False
    dn._control_pending = False
    dn._fast_poll_until = 0.0
    dn._poll_due = False
    dn._wake_event.clear()
    dn.set_screen_shown_source(None)


class TestClassify:
    @pytest.mark.parametrize("state,link", [
        ("online", dn.LINK_CONNECTED), ("degraded", dn.LINK_CONNECTED),
        ("offline", dn.LINK_DOWN), ("recovering", dn.LINK_DOWN),
        ("setup_mode", dn.LINK_IGNORED), ("reboot_pending", dn.LINK_IGNORED),
        ("unknown", dn.LINK_UNKNOWN), ("", dn.LINK_UNKNOWN), (None, dn.LINK_UNKNOWN), (3, dn.LINK_UNKNOWN),
    ])
    def test_device_state_to_link(self, state, link):
        assert dn.classify_device_state(state) == link

    @pytest.mark.parametrize("category,bars", [
        (SIGNAL_WEAK, 1), (SIGNAL_NORMAL, 2), (SIGNAL_STRONG, 3), ("-", 0), ("", 0), ("Nope", 0),
    ])
    def test_bars(self, category, bars):
        assert dn.bars_for_category(category) == bars


class TestPollOnce:
    def _poll(self, *, token="tok", levels=None, **conn_kwargs):
        levels = {"wlan0": -50.0} if levels is None else levels
        token_cm = patch("builtins.open", mock_open(read_data=token + "\n")) if token is not None \
            else patch("builtins.open", side_effect=OSError("no token"))
        with token_cm, patch("dial_network.http.client.HTTPConnection", _conn_factory(**conn_kwargs)), \
             patch("dial_network.read_levels_dbm", return_value=levels):
            return dn.poll_once(now=100.0)

    def test_connected_view_carries_bars_ssid_and_signal(self):
        view = self._poll(body=_snapshot("online"))
        assert view == dn.NetworkView(link=dn.LINK_CONNECTED, bars=3, ssid="HomeNet", signal=SIGNAL_STRONG,
                                      updated_at=100.0, ifname="wlan0", configured_ssid="HomeNet")
        assert dn.latest() is view
        method, path, _, headers = _FakeConn.last.requests[0]
        assert (method, path) == ("GET", "/network_status")
        assert headers["X-Autostream-Wifi-Control"] == "tok"
        assert (_FakeConn.last.host, _FakeConn.last.port) == ("127.0.0.1", 9080)
        assert _FakeConn.last.closed

    def test_degraded_is_connected(self):
        assert self._poll(body=_snapshot("degraded"), levels={"wlan0": -85.0}).bars == 1

    def test_signal_is_graded_by_the_shared_thresholds(self):
        assert self._poll(body=_snapshot("online"), levels={"wlan0": -61.0}).signal == SIGNAL_STRONG
        assert self._poll(body=_snapshot("online"), levels={"wlan0": -62.0}).signal == SIGNAL_NORMAL
        assert self._poll(body=_snapshot("online"), levels={"wlan0": -80.0}).signal == SIGNAL_WEAK

    def test_down_view_skips_the_signal_read(self):
        with patch("dial_network.read_levels_dbm") as levels:
            with patch("builtins.open", mock_open(read_data="tok")), \
                 patch("dial_network.http.client.HTTPConnection", _conn_factory(body=_snapshot("offline"))):
                view = dn.poll_once(now=1.0)
        levels.assert_not_called()
        assert (view.link, view.bars, view.ssid, view.signal) == (dn.LINK_DOWN, 0, "", "")
        assert view.configured_ssid == "HomeNet"

    def test_recovering_is_down(self):
        assert self._poll(body=_snapshot("recovering")).link == dn.LINK_DOWN

    @pytest.mark.parametrize("state", ["setup_mode", "reboot_pending"])
    def test_ignored_states(self, state):
        assert self._poll(body=_snapshot(state)).link == dn.LINK_IGNORED

    @staticmethod
    def _setup_body(reason="explicit_reconfigure", ssid="autostream-dial_1A2B", configured=True) -> bytes:
        return json.dumps({
            "ok": True,
            "device": {"state": "setup_mode", "wifi_configured": configured},
            "hotspot": {"active": True, "reason": reason, "ssid": ssid},
        }).encode()

    def test_setup_mode_carries_the_hotspot_name_purpose_and_whether_a_network_is_saved(self):
        view = self._poll(body=self._setup_body())
        assert view.link == dn.LINK_IGNORED
        assert view.setup == dn.SetupView(ssid="autostream-dial_1A2B", configured=True, reason="explicit_reconfigure")

    def test_setup_mode_with_nothing_saved(self):
        view = self._poll(body=self._setup_body(reason="first_run", configured=False))
        assert view.setup == dn.SetupView(ssid="autostream-dial_1A2B", configured=False, reason="first_run")

    @pytest.mark.parametrize("snapshot", [
        b'{"ok": true, "device": {"state": "setup_mode"}}',
        b'{"ok": true, "device": {"state": "setup_mode", "wifi_configured": "yes"}, "hotspot": []}',
        b'{"ok": true, "device": {"state": "setup_mode"}, "hotspot": {"ssid": 5, "reason": null}}',
    ])
    def test_a_setup_snapshot_without_the_new_fields_still_says_setup(self, snapshot):
        view = self._poll(body=snapshot)
        assert view.setup == dn.SetupView(ssid="", configured=False, reason="")

    @pytest.mark.parametrize("state", ["online", "degraded", "offline", "recovering", "reboot_pending", "unknown"])
    def test_only_setup_mode_carries_a_setup_view(self, state):
        assert self._poll(body=_snapshot(state)).setup is None

    def test_a_failed_read_carries_no_setup_view(self):
        assert self._poll(status=500, body=b"x").setup is None

    def test_pre_publish_placeholder_is_unknown(self):
        body = b'{"ok": true, "schema_version": 1, "device": {"state": "unknown"}, "stale": true}'
        assert self._poll(body=body).link == dn.LINK_UNKNOWN

    def test_missing_token_is_unknown_and_makes_no_request(self):
        _FakeConn.last = None
        view = self._poll(token=None, body=_snapshot("offline"))
        assert view.link == dn.LINK_UNKNOWN
        assert _FakeConn.last is None

    @pytest.mark.parametrize("kwargs", [
        dict(status=403, body=b'{"ok": false, "error": "forbidden"}'),
        dict(status=200, body=b"not json"),
        dict(status=200, body=b"[1, 2]"),
        dict(status=200, body=b'{"ok": false}'),
        dict(raise_on_request=ConnectionRefusedError()),
        dict(raise_on_request=TimeoutError()),
    ])
    def test_every_failure_is_unknown_not_down(self, kwargs):
        view = self._poll(**kwargs)
        assert view.link == dn.LINK_UNKNOWN and view.bars == 0

    def test_signal_read_raising_still_yields_connected(self):
        with patch("builtins.open", mock_open(read_data="tok")), \
             patch("dial_network.http.client.HTTPConnection", _conn_factory(body=_snapshot("online"))), \
             patch("dial_network.read_levels_dbm", side_effect=RuntimeError("boom")):
            view = dn.poll_once(now=1.0)
        assert (view.link, view.bars, view.ssid) == (dn.LINK_CONNECTED, 0, "HomeNet")

    def test_snapshot_without_an_ssid_is_empty_string(self):
        body = b'{"ok": true, "device": {"state": "online", "primary_ifname": "wlan0"}}'
        assert self._poll(body=body).ssid == ""

    def test_no_local_reading_falls_back_to_the_watchers_grade(self):
        body = json.dumps({"ok": True, "device": {
            "state": "online", "primary_ifname": "wlan0", "primary_ssid": "HomeNet",
            "primary_signal": {"dbm": -70, "grade": "normal"}}}).encode()
        view = self._poll(body=body, levels={})
        assert (view.signal, view.bars) == (SIGNAL_NORMAL, 2)

    def test_both_silent_keeps_the_last_grade_while_connected(self):
        self._poll(body=_snapshot("online"), levels={"wlan0": -85.0})
        view = self._poll(body=_snapshot("online"), levels={"wlan0": None})
        assert (view.signal, view.bars) == (SIGNAL_WEAK, 1)

    def test_both_silent_after_a_down_link_shows_no_bars(self):
        self._poll(body=_snapshot("offline"))
        view = self._poll(body=_snapshot("online"), levels={})
        assert view.bars == 0

    def test_a_poll_spawns_nothing(self):
        with patch("subprocess.run", side_effect=AssertionError("no subprocess")), \
             patch("subprocess.Popen", side_effect=AssertionError("no subprocess")):
            assert self._poll(body=_snapshot("online")).link == dn.LINK_CONNECTED


class TestRefreshSignal:
    def _connected(self, **kw):
        view = dn.NetworkView(link=dn.LINK_CONNECTED, bars=3, ssid="HomeNet", signal=SIGNAL_STRONG,
                              updated_at=1.0, ifname="wlan0", configured_ssid="HomeNet")
        dn._latest = dataclasses.replace(view, **kw)
        return dn._latest

    def test_unchanged_grade_publishes_nothing(self):
        before = self._connected()
        with patch("dial_network.read_levels_dbm", return_value={"wlan0": -55.0}):
            assert dn.refresh_signal(now=2.0) is None
        assert dn.latest() is before

    def test_a_grade_change_publishes_a_new_view(self):
        self._connected()
        with patch("dial_network.read_levels_dbm", return_value={"wlan0": -75.0}):
            view = dn.refresh_signal(now=2.0)
        assert (view.signal, view.bars, view.updated_at) == (SIGNAL_NORMAL, 2, 2.0)
        assert (view.ssid, view.configured_ssid) == ("HomeNet", "HomeNet")
        assert dn.latest() is view

    def test_no_reading_keeps_the_last_grade(self):
        self._connected()
        with patch("dial_network.read_levels_dbm", return_value={}):
            assert dn.refresh_signal(now=2.0) is None

    @pytest.mark.parametrize("link", [dn.LINK_DOWN, dn.LINK_IGNORED, dn.LINK_UNKNOWN])
    def test_only_a_connected_link_is_refreshed(self, link):
        self._connected(link=link, bars=0, signal="")
        with patch("dial_network.read_levels_dbm") as levels:
            assert dn.refresh_signal(now=2.0) is None
        levels.assert_not_called()

    def test_a_refresh_never_asks_the_watcher(self):
        self._connected()
        with patch("dial_network.http.client.HTTPConnection", side_effect=AssertionError("no request")), \
             patch("dial_network.read_levels_dbm", return_value={"wlan0": -90.0}):
            assert dn.refresh_signal(now=2.0).bars == 1


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class TestCadence:
    """The worker's timing, run inline on a fake clock: the watcher every
    15 s whatever is shown, the signal file every 5 s while shown."""

    def _run(self, *, shown, seconds=60.0):
        clock = _Clock()
        polls, refreshes = [], []
        end = clock.t + seconds

        def wait(timeout):
            clock.t += timeout
            if clock.t >= end:
                dn._stop_event.set()
            return False

        def poll():
            polls.append(clock.t)
            return dn.UNKNOWN_VIEW

        def refresh(now):
            refreshes.append(clock.t)

        dn.set_screen_shown_source(lambda: shown)
        dn._stop_event.clear()
        try:
            with patch("dial_network.time.monotonic", clock), \
                 patch.object(dn._wake_event, "wait", side_effect=wait), \
                 patch("dial_network.poll_once", side_effect=poll), \
                 patch("dial_network.refresh_signal", side_effect=refresh):
                dn._worker()
        finally:
            dn.set_screen_shown_source(None)
            dn._stop_event.clear()
        return [t - 1000.0 for t in polls], [t - 1000.0 for t in refreshes]

    def test_watcher_polled_every_15s_when_nothing_is_shown(self):
        polls, refreshes = self._run(shown=False)
        assert polls == [0.0, 15.0, 30.0, 45.0]
        assert refreshes == []

    def test_watcher_still_polled_every_15s_while_shown(self):
        polls, refreshes = self._run(shown=True)
        assert polls == [0.0, 15.0, 30.0, 45.0]
        assert refreshes == [5.0, 10.0, 20.0, 25.0, 35.0, 40.0, 50.0, 55.0]

    def test_a_raising_shown_source_counts_as_not_shown(self):
        dn.set_screen_shown_source(lambda: 1 / 0)
        assert dn._screen_shown() is False
        dn.set_screen_shown_source(None)
        assert dn._screen_shown() is False




class TestWorker:
    def test_worker_calls_on_view_and_survives_a_raising_callback(self):
        views: list = []
        calls = {"n": 0}

        def on_view(view):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("boom")
            views.append(view)
            dn.stop_network_worker()

        with patch("dial_network.poll_once", return_value=dn.UNKNOWN_VIEW), \
             patch("dial_network.NETWORK_POLL_INTERVAL_S", 0.01):
            dn.start_network_worker(on_view=on_view)
            deadline = threading.Event()
            for _ in range(200):
                if views:
                    break
                deadline.wait(0.01)
        assert views == [dn.UNKNOWN_VIEW]
        assert calls["n"] == 2

    def test_on_tick_called_after_on_view_with_a_monotonic_float(self):
        order: list = []

        def on_view(view):
            order.append(("view", view))

        def on_tick(now):
            order.append(("tick", now))
            dn.stop_network_worker()

        with patch("dial_network.poll_once", return_value=dn.UNKNOWN_VIEW), \
             patch("dial_network.NETWORK_POLL_INTERVAL_S", 0.01):
            dn.start_network_worker(on_view=on_view, on_tick=on_tick)
            deadline = threading.Event()
            for _ in range(200):
                if order:
                    break
                deadline.wait(0.01)
        assert [kind for kind, _ in order] == ["view", "tick"]
        assert isinstance(order[1][1], float)

    def test_raising_on_tick_does_not_kill_the_loop(self):
        calls = {"n": 0}

        def on_tick(now):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("boom")
            dn.stop_network_worker()

        with patch("dial_network.poll_once", return_value=dn.UNKNOWN_VIEW), \
             patch("dial_network.NETWORK_POLL_INTERVAL_S", 0.01):
            dn.start_network_worker(on_tick=on_tick)
            deadline = threading.Event()
            for _ in range(200):
                if calls["n"] >= 2:
                    break
                deadline.wait(0.01)
        assert calls["n"] == 2


class TestFastPoll:
    def test_the_interval_is_normal_until_a_fast_poll_is_asked_for(self):
        assert dn._poll_interval(50.0) == dn.NETWORK_POLL_INTERVAL_S

    def test_a_fast_poll_shortens_the_interval_for_its_window_only(self):
        dn.request_fast_poll(60.0, now=100.0)
        assert dn._poll_interval(100.0) == dn.FAST_POLL_INTERVAL_S
        assert dn._poll_interval(159.9) == dn.FAST_POLL_INTERVAL_S
        assert dn._poll_interval(160.0) == dn.NETWORK_POLL_INTERVAL_S

    def test_a_window_is_extended_never_shortened(self):
        dn.request_fast_poll(90.0, now=100.0)
        dn.request_fast_poll(10.0, now=100.0)
        assert dn._poll_interval(180.0) == dn.FAST_POLL_INTERVAL_S
        dn.request_fast_poll(90.0, now=150.0)
        assert dn._poll_interval(230.0) == dn.FAST_POLL_INTERVAL_S

    def test_a_request_wakes_the_worker_at_once(self):
        polled = threading.Event()
        second = threading.Event()
        count = {"n": 0}

        def on_view(view):
            count["n"] += 1
            (polled if count["n"] == 1 else second).set()

        with patch("dial_network.poll_once", return_value=dn.UNKNOWN_VIEW), \
             patch("dial_network.NETWORK_POLL_INTERVAL_S", 60.0):
            dn.start_network_worker(on_view=on_view)
            try:
                assert polled.wait(2.0)
                assert not second.wait(0.1)      # a normal interval: waiting
                dn.request_fast_poll(30.0)
                assert second.wait(2.0)          # woken straight away
            finally:
                dn.stop_network_worker()

    def test_stopping_wakes_the_worker(self):
        polled = threading.Event()
        with patch("dial_network.poll_once", return_value=dn.UNKNOWN_VIEW), \
             patch("dial_network.NETWORK_POLL_INTERVAL_S", 60.0):
            dn.start_network_worker(on_view=lambda v: polled.set())
            assert polled.wait(2.0)
            dn.stop_network_worker()
            threads = [t for t in threading.enumerate() if t.name == "network-worker"]
            for t in threads:
                t.join(2.0)
                assert not t.is_alive()


def _run_thread_body(thread_cls) -> None:
    """Run the body of the thread `request_shutdown` started, inline."""
    _, kwargs = thread_cls.call_args
    kwargs["target"](*kwargs["args"])


class _ControlRig:
    """Runs request_setup / request_setup_cancel with a faked loopback and
    waits for the outcome the request's own thread reports."""

    def __init__(self, request, **conn_kwargs):
        self.request = request
        self.conn_kwargs = conn_kwargs
        self.outcomes: list = []
        self.threads: list = []
        self.done = threading.Event()

    def _on_outcome(self, outcome):
        self.outcomes.append(outcome)
        self.threads.append(threading.current_thread())
        self.done.set()

    def run(self, token="tok"):
        with patch("builtins.open", mock_open(read_data=token + "\n")), \
             patch("dial_network.http.client.HTTPConnection", _conn_factory(**self.conn_kwargs)):
            started = self.request(self._on_outcome)
            assert started is True
            assert self.done.wait(3)
        return self.outcomes[0]


class TestRequestSetup:
    def test_posts_start_setup_to_the_watcher_with_its_token_off_the_calling_thread(self):
        rig = _ControlRig(dn.request_setup, status=200, body=b'{"ok": true}')
        assert rig.run() == dn.CONTROL_OK
        method, path, body, headers = _FakeConn.last.requests[0]
        assert (method, path) == ("POST", "/network_control")
        assert json.loads(body) == {"action": "start_setup"}
        assert headers["X-Autostream-Wifi-Control"] == "tok" and headers["Content-Type"] == "application/json"
        assert (_FakeConn.last.host, _FakeConn.last.port) == ("127.0.0.1", 9080)
        assert rig.threads[0] is not threading.current_thread() and rig.threads[0].name == "dial-wifi-control"

    def test_the_calling_thread_does_no_io(self):
        _FakeConn.last = None
        with patch("dial_network.threading.Thread") as thread_cls:
            assert dn.request_setup(lambda outcome: None) is True
        thread_cls.return_value.start.assert_called_once()
        assert _FakeConn.last is None

    def test_a_queued_request_speeds_the_poller_up_for_a_minute(self):
        rig = _ControlRig(dn.request_setup, status=200, body=b"{}")
        with patch("dial_network.time.monotonic", return_value=1000.0):
            rig.run()
        assert dn._fast_poll_until == 1060.0
        assert dn._wake_event.is_set()

    def test_the_cancel_posts_reconnect_saved_and_speeds_the_poller_up_for_ninety_seconds(self):
        rig = _ControlRig(dn.request_setup_cancel, status=200, body=b"{}")
        with patch("dial_network.time.monotonic", return_value=1000.0):
            assert rig.run() == dn.CONTROL_OK
        assert json.loads(_FakeConn.last.requests[0][2]) == {"action": "reconnect_saved"}
        assert dn._fast_poll_until == 1090.0

    @pytest.mark.parametrize("kwargs,outcome", [
        (dict(status=409, body=b'{"ok": false, "error": "busy"}'), dn.CONTROL_BUSY),
        (dict(status=403, body=b"{}"), dn.CONTROL_FAILED),
        (dict(status=400, body=b"{}"), dn.CONTROL_FAILED),
        (dict(status=500, body=b""), dn.CONTROL_FAILED),
        (dict(raise_on_request=ConnectionRefusedError()), dn.CONTROL_FAILED),
        (dict(raise_on_request=TimeoutError()), dn.CONTROL_FAILED),
    ])
    def test_a_refusal_or_failure_is_reported_and_does_not_speed_the_poller_up(self, kwargs, outcome):
        rig = _ControlRig(dn.request_setup, **kwargs)
        assert rig.run() == outcome
        assert dn._fast_poll_until == 0.0

    def test_no_token_is_a_failure_with_no_request(self):
        _FakeConn.last = None
        done = threading.Event()
        outcomes = []
        with patch("builtins.open", side_effect=OSError("no token")), \
             patch("dial_network.http.client.HTTPConnection", _conn_factory(status=200)):
            dn.request_setup(lambda o: (outcomes.append(o), done.set()))
            assert done.wait(3)
        assert outcomes == [dn.CONTROL_FAILED] and _FakeConn.last is None

    def test_one_request_at_a_time_and_the_slot_frees_after_the_outcome(self):
        release = threading.Event()
        started = threading.Event()

        def slow(action):
            started.set()
            release.wait(3)
            return dn.CONTROL_OK
        done = threading.Event()
        with patch("dial_network._post_control", side_effect=slow):
            assert dn.request_setup(lambda o: done.set()) is True
            assert started.wait(3)
            assert dn.request_setup_cancel(lambda o: None) is False
            release.set()
            assert done.wait(3)
        assert dn._control_pending is False
        with patch("dial_network._post_control", return_value=dn.CONTROL_OK):
            done.clear()
            assert dn.request_setup(lambda o: done.set()) is True
            assert done.wait(3)

    def test_a_raising_callback_is_swallowed_and_frees_the_slot(self):
        done = threading.Event()

        def boom(outcome):
            done.set()
            raise RuntimeError
        with patch("dial_network._post_control", return_value=dn.CONTROL_OK):
            assert dn.request_setup(boom) is True
            assert done.wait(3)
            for t in threading.enumerate():
                if t.name == "dial-wifi-control":
                    t.join(2)
        assert dn._control_pending is False

    def test_a_thread_that_will_not_start_frees_the_slot(self):
        with patch("dial_network.threading.Thread", side_effect=RuntimeError):
            assert dn.request_setup(lambda o: None) is False
        assert dn._control_pending is False


class TestRequestShutdown:
    @pytest.fixture(autouse=True)
    def _no_real_wait(self):
        with patch("dial_network.SHUTDOWN_EXPECTED_S", 0.0):
            yield

    def test_runs_the_helpers_poweroff_verb_through_sudo(self):
        with patch("dial_admin.subprocess.run", return_value=MagicMock(returncode=0)) as run, \
             patch("dial_network.threading.Thread") as thread_cls:
            assert dn.request_shutdown(lambda ok: None) is True
            assert thread_cls.call_args[1]["daemon"] is True
            _run_thread_body(thread_cls)
        assert run.call_args[0][0] == [
            "sudo", "-n", "/usr/local/libexec/autostream/autostream_admin", "poweroff"]

    def test_a_second_request_is_refused_while_one_stands(self):
        with patch("dial_admin.subprocess.run") as run, \
             patch("dial_network.threading.Thread") as thread_cls:
            assert dn.request_shutdown(lambda ok: None) is True
            assert dn.request_shutdown(lambda ok: None) is False
        assert thread_cls.return_value.start.call_count == 1
        run.assert_not_called()

    @pytest.mark.parametrize("outcome", [
        MagicMock(returncode=1), RuntimeError("no sudo"),
    ], ids=["exit 1", "raised"])
    def test_a_request_that_failed_is_reported_at_once_and_frees_the_slot(self, outcome):
        reports = []
        run = patch("dial_admin.subprocess.run", side_effect=None if isinstance(
            outcome, MagicMock) else outcome, return_value=outcome)
        with run, patch("dial_network.threading.Thread") as thread_cls, \
             patch("dial_network.threading.Event") as event_cls:
            assert dn.request_shutdown(reports.append) is True
            _run_thread_body(thread_cls)
            event_cls.assert_not_called()       # no wait for a definite failure
            assert reports == [False]
            assert dn.request_shutdown(reports.append) is True

    def test_a_helper_that_timed_out_is_a_failure(self):
        import subprocess
        reports = []
        with patch("dial_admin.subprocess.run", side_effect=subprocess.TimeoutExpired("sudo", 15)), \
             patch("dial_network.threading.Thread") as thread_cls:
            dn.request_shutdown(reports.append)
            _run_thread_body(thread_cls)
        assert reports == [False]

    def test_a_request_that_went_through_waits_then_reports_it_did_not_happen(self):
        reports, waits = [], []
        event = MagicMock()
        event.wait.side_effect = lambda seconds: waits.append(
            (seconds, list(reports), dn._shutdown_pending))
        with patch("dial_network.SHUTDOWN_EXPECTED_S", 20.0), \
             patch("dial_admin.subprocess.run", return_value=MagicMock(returncode=0)), \
             patch("dial_network.threading.Event", return_value=event), \
             patch("dial_network.threading.Thread") as thread_cls:
            assert dn.request_shutdown(reports.append) is True
            _run_thread_body(thread_cls)
        # Nothing is reported before the wait, and the slot is held through it.
        assert waits == [(20.0, [], True)]
        assert reports == [False]
        with patch("dial_network.threading.Thread"):
            assert dn.request_shutdown(lambda ok: None) is True

    def test_the_callback_runs_with_the_module_lock_free(self):
        held = []
        with patch("dial_admin.subprocess.run", return_value=MagicMock(returncode=1)), \
             patch("dial_network.threading.Thread") as thread_cls:
            dn.request_shutdown(lambda ok: held.append(dn._shutdown_lock.locked()))
            _run_thread_body(thread_cls)
        assert held == [False]

    def test_a_raising_callback_is_swallowed(self):
        def boom(ok):
            raise RuntimeError("no")
        with patch("dial_admin.subprocess.run", return_value=MagicMock(returncode=1)), \
             patch("dial_network.threading.Thread") as thread_cls:
            dn.request_shutdown(boom)
            _run_thread_body(thread_cls)
            assert dn._shutdown_pending is False

    def test_thread_start_failure_is_swallowed_and_frees_the_slot(self):
        with patch("dial_network.threading.Thread", side_effect=RuntimeError("no threads")):
            assert dn.request_shutdown(lambda ok: None) is False
        with patch("dial_network.threading.Thread"):
            assert dn.request_shutdown(lambda ok: None) is True


class TestRequestReboot:
    def test_posts_with_the_same_origin_header(self):
        with patch("dial_network.http.client.HTTPConnection", _conn_factory(status=302)), \
             patch("dial_network.threading.Thread") as thread_cls:
            assert dn.request_reboot(now=10.0) is True
            _, kwargs = thread_cls.call_args
            assert kwargs["daemon"] is True
            kwargs["target"]()          # run the thread body inline
        method, path, body, headers = _FakeConn.last.requests[0]
        assert (method, path, body) == ("POST", "/offline/reboot", b"")
        assert headers["X-Requested-With"] == "XMLHttpRequest"
        assert "Origin" not in headers
        assert (_FakeConn.last.host, _FakeConn.last.port) == ("127.0.0.1", 80)

    def test_cooldown_refuses_a_second_request(self):
        with patch("dial_network.threading.Thread") as thread_cls:
            assert dn.request_reboot(now=10.0) is True
            assert dn.request_reboot(now=10.0 + dn.REBOOT_COOLDOWN_S - 1) is False
            assert dn.request_reboot(now=10.0 + dn.REBOOT_COOLDOWN_S) is True
        assert thread_cls.return_value.start.call_count == 2

    def test_transport_failure_never_raises(self):
        with patch("dial_network.http.client.HTTPConnection",
                   _conn_factory(raise_on_request=ConnectionRefusedError())):
            assert dn._post_reboot() is None
            dn._reboot_thread()      # logs a warning, returns

    def test_thread_start_failure_is_swallowed(self):
        with patch("dial_network.threading.Thread", side_effect=RuntimeError("no threads")):
            assert dn.request_reboot(now=50.0) is False
