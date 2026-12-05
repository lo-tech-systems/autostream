"""The dial's own software update: the check and start calls, the core's
check worker and start gate, and the management API's update routes."""
from __future__ import annotations

import io
import json
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

_DIAL = str(Path(__file__).resolve().parent.parent / "dial")
if _DIAL not in sys.path:
    sys.path.insert(0, _DIAL)

import dial_pin_guard as pg
import dial_update
from dial_config import DialConfig
from dial_core import UPDATE_START_COOLDOWN_S, CoreIO, DialCore
from dial_core_state import (
    UPDATE_CHECK_AVAILABLE, UPDATE_CHECK_CHECKING, UPDATE_CHECK_FAILED, UPDATE_CHECK_IDLE,
    UPDATE_CHECK_REUSE_S, UPDATE_CHECK_UP_TO_DATE, UpdateCheck,
)
from dial_update import CheckResult
from dial_update_watch import UpdateView

from test_dial_http_server import FakeDialServer

_GOOD = {"ok": True, "installed": "0.7.0", "candidate": "0.8.0", "update_available": True,
         "channel": "stable", "release_notes": "Lots of things"}


class _Clock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


# ---------------------------------------------------------------------------
# dial_update
# ---------------------------------------------------------------------------

class TestCheckForUpdate:
    def _run(self, *, rc=0, stdout="", raises=None):
        mock = MagicMock(side_effect=raises) if raises else MagicMock(
            return_value=MagicMock(returncode=rc, stdout=stdout))
        with patch.object(dial_update.subprocess, "run", mock):
            result = dial_update.check_for_update()
        return result, mock

    def test_a_good_reply_is_parsed_without_the_notes(self):
        result, mock = self._run(stdout=json.dumps(_GOOD))
        assert result == CheckResult("0.7.0", "0.8.0", True, "stable")
        assert not hasattr(result, "release_notes")

    def test_it_runs_the_check_verb_unprivileged_with_its_timeout(self):
        _, mock = self._run(stdout=json.dumps(_GOOD))
        args, kwargs = mock.call_args
        assert args[0] == [dial_update.UPDATER_CMD, "check"]
        assert kwargs["timeout"] == 30

    @pytest.mark.parametrize("stdout", [
        "not json", "[]", json.dumps({"ok": False, "error": "GitHub API not reachable"}),
        json.dumps({**_GOOD, "update_available": "yes"}), json.dumps({**_GOOD, "installed": 7}),
        json.dumps({k: v for k, v in _GOOD.items() if k != "channel"}),
    ])
    def test_a_bad_reply_is_a_failure(self, stdout):
        assert self._run(stdout=stdout)[0] is None

    def test_a_nonzero_exit_is_a_failure(self):
        assert self._run(rc=1, stdout=json.dumps(_GOOD))[0] is None

    @pytest.mark.parametrize("exc", [OSError("missing"), subprocess.TimeoutExpired("x", 30), RuntimeError("x")])
    def test_any_exception_is_a_failure(self, exc):
        assert self._run(raises=exc)[0] is None


class TestStartUpdate:
    def test_it_runs_the_fixed_admin_verb(self):
        with patch.object(dial_update.dial_admin, "run_admin", return_value=MagicMock(returncode=0)) as run:
            assert dial_update.start_update() is True
        args, kwargs = run.call_args
        assert args == ("run-updater",)
        assert kwargs["timeout"] == 5

    def test_a_nonzero_exit_is_false(self):
        with patch.object(dial_update.dial_admin, "run_admin", return_value=MagicMock(returncode=1)):
            assert dial_update.start_update() is False

    def test_an_exception_is_false(self):
        with patch.object(dial_update.dial_admin, "run_admin", side_effect=OSError("no sudo")):
            assert dial_update.start_update() is False


# ---------------------------------------------------------------------------
# The core's check worker
# ---------------------------------------------------------------------------

class _CheckRig:
    """A core whose check runs on a thread the test lets go of."""

    def __init__(self, result=CheckResult("0.7.0", "0.8.0", True, "stable")) -> None:
        self.clock = _Clock()
        self.result = result
        self.release = threading.Event()
        self.calls = 0
        self.threads: list = []
        self.started_on: list = []
        io_ = CoreIO(check_update=self._check, spawn_check=self._spawn)
        self.core = DialCore("dial-1", clock=self.clock, io=io_)

    def _check(self):
        self.calls += 1
        self.started_on.append(threading.current_thread().name)
        assert self.release.wait(5)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    def _spawn(self, fn):
        t = threading.Thread(target=fn, daemon=True, name="dial-update-check")
        self.threads.append(t)
        t.start()

    def finish(self):
        self.release.set()
        for t in self.threads:
            t.join(5)
        self.release.clear()


class TestCoreCheck:
    def test_it_starts_idle(self):
        assert DialCore("dial-1").snapshot().update_check == UpdateCheck()
        assert DialCore("dial-1").snapshot().update_check.state == UPDATE_CHECK_IDLE

    def test_a_check_publishes_checking_then_the_outcome_off_the_callers_thread(self):
        rig = _CheckRig()
        assert rig.core.check_for_update().accepted
        assert rig.core.snapshot().update_check.state == UPDATE_CHECK_CHECKING
        rig.finish()
        check = rig.core.snapshot().update_check
        assert check == UpdateCheck(UPDATE_CHECK_AVAILABLE, "0.7.0", "0.8.0", "stable", 1000.0)
        assert rig.started_on == ["dial-update-check"]

    def test_up_to_date(self):
        rig = _CheckRig(CheckResult("0.8.0", "0.8.0", False, "dev"))
        rig.core.check_for_update()
        rig.finish()
        assert rig.core.snapshot().update_check.state == UPDATE_CHECK_UP_TO_DATE

    @pytest.mark.parametrize("result", [None, RuntimeError("boom")])
    def test_a_failure_keeps_the_previous_values(self, result):
        rig = _CheckRig()
        rig.core.check_for_update()
        rig.finish()
        rig.result = result
        rig.clock.t += UPDATE_CHECK_REUSE_S[UPDATE_CHECK_AVAILABLE]
        rig.core.check_for_update()
        rig.finish()
        check = rig.core.snapshot().update_check
        assert check.state == UPDATE_CHECK_FAILED
        assert (check.installed, check.candidate, check.checked_at) == ("0.7.0", "0.8.0", rig.clock.t)

    def test_one_check_at_a_time(self):
        rig = _CheckRig()
        assert rig.core.check_for_update().accepted
        second = rig.core.check_for_update()
        assert (second.accepted, second.reason) == (False, "checking")
        rig.finish()
        assert rig.calls == 1

    def test_a_young_outcome_is_reused(self):
        rig = _CheckRig()
        rig.core.check_for_update()
        rig.finish()
        rig.clock.t += UPDATE_CHECK_REUSE_S[UPDATE_CHECK_AVAILABLE] - 1
        again = rig.core.check_for_update()
        assert (again.accepted, again.reason) == (False, "fresh")
        assert rig.calls == 1
        rig.clock.t += 1
        assert rig.core.check_for_update().accepted
        rig.finish()
        assert rig.calls == 2

    def test_a_failure_is_retried_sooner(self):
        rig = _CheckRig(None)
        rig.core.check_for_update()
        rig.finish()
        rig.clock.t += UPDATE_CHECK_REUSE_S[UPDATE_CHECK_FAILED]
        assert rig.core.check_for_update().accepted
        rig.finish()

    def test_a_thread_that_does_not_start_is_a_failure(self):
        def spawn(fn):
            raise RuntimeError("no threads")
        core = DialCore("dial-1", clock=_Clock(), io=CoreIO(spawn_check=spawn))
        result = core.check_for_update()
        assert (result.accepted, result.reason) == (False, "failed")
        assert core.snapshot().update_check.state == UPDATE_CHECK_FAILED


# ---------------------------------------------------------------------------
# The core's start gate
# ---------------------------------------------------------------------------

def _start_core(outcome=True):
    clock = _Clock()
    calls = []

    def start():
        calls.append(clock.t)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome
    core = DialCore("dial-1", clock=clock, io=CoreIO(start_update=start),
                    update_seen_path="/nonexistent/seen")
    return core, clock, calls


class TestCoreStart:
    def test_a_start_runs_the_helper(self):
        core, _, calls = _start_core()
        assert core.start_update().accepted
        assert len(calls) == 1

    def test_refused_while_an_update_is_in_progress(self):
        core, _, calls = _start_core()
        core.apply_update_view(UpdateView(status="in_progress", percent=10, phase="packages", tag="0.8.0"))
        result = core.start_update()
        assert (result.accepted, result.reason) == (False, "in_progress")
        assert calls == []

    def test_a_second_start_inside_the_cooldown_is_refused(self):
        core, clock, calls = _start_core()
        core.start_update()
        clock.t += UPDATE_START_COOLDOWN_S - 1
        result = core.start_update()
        assert (result.accepted, result.reason) == (False, "cooldown")
        clock.t += 1
        assert core.start_update().accepted
        assert len(calls) == 2

    @pytest.mark.parametrize("outcome", [False, OSError("sudo")])
    def test_a_start_that_was_not_scheduled_frees_the_slot(self, outcome):
        core, _, calls = _start_core(outcome)
        result = core.start_update()
        assert (result.accepted, result.reason) == (False, "scheduler_failed")
        assert core.start_update().reason == "scheduler_failed"
        assert len(calls) == 2

    def test_two_racing_starts_run_the_helper_once(self):
        gate = threading.Event()
        calls = []

        def start():
            calls.append(1)
            gate.wait(5)
            return True
        core = DialCore("dial-1", clock=_Clock(), io=CoreIO(start_update=start))
        results = []
        threads = [threading.Thread(target=lambda: results.append(core.start_update())) for _ in range(2)]
        for t in threads:
            t.start()
        while not calls:
            threading.Event().wait(0.01)
        gate.set()
        for t in threads:
            t.join(5)
        assert len(calls) == 1
        assert sorted(r.accepted for r in results) == [False, True]


# ---------------------------------------------------------------------------
# The management API's update routes
# ---------------------------------------------------------------------------

class _Service:
    """A stand-in for the core behind the routes."""

    def __init__(self, check=UpdateCheck(), start_reason=None) -> None:
        self.check = check
        self.start_reason = start_reason
        self.check_calls: list = []
        self.start_calls = 0

    def check_for_update(self):
        self.check_calls.append(threading.current_thread().name)

    def snapshot(self):
        return MagicMock(update_check=self.check)

    def start_update(self):
        from dial_core_state import ActionResult
        self.start_calls += 1
        return ActionResult(self.start_reason is None, self.start_reason)


def _call(path, method="POST", body=None, pin="", service=None, ip="10.0.0.9"):
    server = FakeDialServer(DialConfig(uuid="u", pin=pin))
    server._update_service = service
    handler = object.__new__(server._make_handler())
    raw = b"" if body is None else json.dumps(body).encode()
    handler.path = path
    handler.rfile = io.BytesIO(raw)
    handler.client_address = (ip, 1)
    handler.headers = {"Content-Length": str(len(raw))}
    out: dict = {}
    handler._send_json = lambda s, d: out.update(status=s, data=d)
    handler._send_429 = lambda w: out.update(status=429, data={"ok": False, "error": "too_many_attempts"})
    handler.send_error = lambda c, *_: out.update(status=c)
    getattr(handler, "do_" + method)()
    return out


@pytest.fixture(autouse=True)
def _fresh_pin_guard():
    pg.reset_for_tests()
    yield
    pg.reset_for_tests()


_AVAILABLE = UpdateCheck(UPDATE_CHECK_AVAILABLE, "0.7.0", "0.8.0", "stable", 5.0)


class TestCheckRoute:
    @pytest.mark.parametrize("method", ["GET", "POST"])
    def test_open_without_a_pin_and_replies_from_the_cache(self, method):
        service = _Service(_AVAILABLE)
        out = _call("/update/check", method, service=service)
        assert out["status"] == 200
        assert out["data"] == {"ok": True, "state": "available", "installed": "0.7.0", "candidate": "0.8.0",
                               "update_available": True, "channel": "stable"}
        assert len(service.check_calls) == 1

    def test_up_to_date_reply(self):
        check = UpdateCheck(UPDATE_CHECK_UP_TO_DATE, "0.8.0", "0.8.0", "dev", 5.0)
        out = _call("/update/check", "GET", service=_Service(check))
        assert out["data"]["ok"] is True and out["data"]["update_available"] is False

    @pytest.mark.parametrize("state, error", [
        (UPDATE_CHECK_CHECKING, "checking"), (UPDATE_CHECK_IDLE, "checking"), (UPDATE_CHECK_FAILED, "check_failed"),
    ])
    def test_no_outcome_yet_or_a_failure(self, state, error):
        out = _call("/update/check", "GET", service=_Service(UpdateCheck(state)))
        assert out["status"] == 200
        assert out["data"] == {"ok": False, "state": state, "error": error}

    def test_the_updater_never_runs_on_the_handler_thread(self):
        service = _Service(_AVAILABLE)
        with patch.object(dial_update.subprocess, "run") as run, \
             patch.object(dial_update.dial_admin, "run_admin") as admin:
            _call("/update/check", "GET", service=service)
        run.assert_not_called()
        admin.assert_not_called()

    def test_the_real_core_answers_checking_at_once(self):
        release = threading.Event()
        core = DialCore("dial-1", io=CoreIO(check_update=lambda: release.wait(5) and None))
        out = _call("/update/check", "GET", service=core)
        assert out["data"]["state"] == "checking"
        release.set()

    def test_a_pin_is_needed_when_set(self):
        service = _Service(_AVAILABLE)
        out = _call("/update/check", "GET", pin="1234", service=service)
        assert (out["status"], out["data"]["error"]) == (403, "wrong_pin")
        assert service.check_calls == []

    def test_the_right_pin_is_accepted(self):
        out = _call("/update/check", "POST", body={"current_pin": "1234"}, pin="1234", service=_Service(_AVAILABLE))
        assert out["status"] == 200 and out["data"]["ok"] is True

    def test_a_wrong_pin_is_refused(self):
        out = _call("/update/check", "POST", body={"current_pin": "9999"}, pin="1234", service=_Service(_AVAILABLE))
        assert (out["status"], out["data"]["error"]) == (403, "wrong_pin")

    def test_wrong_pins_are_rate_limited(self):
        for _ in range(pg.MAX_ATTEMPTS - 1):
            _call("/update/check", "POST", body={"current_pin": "0000"}, pin="1234", service=_Service())
        out = _call("/update/check", "POST", body={"current_pin": "0000"}, pin="1234", service=_Service())
        assert out["status"] == 429
        out = _call("/update/check", "POST", body={"current_pin": "1234"}, pin="1234", service=_Service())
        assert out["status"] == 429

    def test_a_bad_body_is_refused(self):
        server_out = _call("/update/check", "POST", body=None, service=_Service(_AVAILABLE))
        assert server_out["status"] == 200
        out = _call_raw("/update/check", b"not json")
        assert (out["status"], out["data"]["error"]) == (400, "invalid_json")

    def test_without_a_service_the_route_refuses(self):
        out = _call("/update/check", "GET", service=None)
        assert (out["status"], out["data"]["error"]) == (503, "unavailable")


def _call_raw(path, raw: bytes):
    server = FakeDialServer(DialConfig(uuid="u"))
    server._update_service = _Service(_AVAILABLE)
    handler = object.__new__(server._make_handler())
    handler.path = path
    handler.rfile = io.BytesIO(raw)
    handler.client_address = ("10.0.0.9", 1)
    handler.headers = {"Content-Length": str(len(raw))}
    out: dict = {}
    handler._send_json = lambda s, d: out.update(status=s, data=d)
    handler.do_POST()
    return out


class TestStartRoute:
    def test_open_without_a_pin_and_with_no_body(self):
        service = _Service()
        out = _call("/update", service=service)
        assert out == {"status": 200, "data": {"ok": True}}
        assert service.start_calls == 1

    def test_a_pin_is_needed_when_set(self):
        service = _Service()
        out = _call("/update", pin="1234", service=service)
        assert (out["status"], out["data"]["error"]) == (403, "wrong_pin")
        assert service.start_calls == 0

    def test_the_right_pin_starts_it(self):
        service = _Service()
        out = _call("/update", body={"current_pin": "1234"}, pin="1234", service=service)
        assert out["data"] == {"ok": True}
        assert service.start_calls == 1

    @pytest.mark.parametrize("reason, status", [("in_progress", 409), ("cooldown", 409), ("scheduler_failed", 200)])
    def test_refusals(self, reason, status):
        out = _call("/update", service=_Service(start_reason=reason))
        assert out == {"status": status, "data": {"ok": False, "error": reason}}

    def test_through_the_real_core_a_second_start_is_refused(self):
        core = DialCore("dial-1", io=CoreIO(start_update=lambda: True))
        assert _call("/update", service=core)["data"] == {"ok": True}
        assert _call("/update", service=core) == {"status": 409, "data": {"ok": False, "error": "cooldown"}}
