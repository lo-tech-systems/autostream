"""Tests for platform/bluetooth_commands.py: the BlueZ work queue
(BluezWork) and the op classes AttachAdapterOp,
AdoptDeviceOp, RemoveDevicesOp,
AdapterWritesOp and PurgeDevicesOp, driven against a fake BluezClient that
records each async call and lets the test fire its success/error handler
manually -- no real GLib loop or D-Bus connection involved.
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform",):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

import bluetooth_commands as cmd_mod  # noqa: E402
import bluetooth_bluez as bluez_mod  # noqa: E402

MAC = "AA:BB:CC:DD:EE:01"
OLD_MAC = "AA:BB:CC:DD:EE:02"


class _FakeClient:
    """Captures each async call's (mac, [trusted], on_success, on_error) so
    the test can invoke either handler on demand, exactly as the real
    dbus-python reply_handler=/error_handler= form would once a reply
    arrives on the loop."""

    def __init__(self) -> None:
        self.pair_calls: list = []
        self.trust_calls: list = []
        self.remove_calls: list = []
        self.is_connected_calls: list = []
        self.connect_calls: list = []
        self.disconnect_calls: list = []
        self.list_calls: list = []
        self.remove_object_calls: list = []
        self.kept: list = []

    def pair_async(self, mac, on_success, on_error, timeout=None):
        self.pair_calls.append((mac, on_success, on_error))

    def set_trusted_async(self, mac, trusted, on_success, on_error, timeout=None):
        self.trust_calls.append((mac, trusted, on_success, on_error))

    def remove_device_async(self, mac, on_success, on_error, timeout=None):
        self.remove_calls.append((mac, on_success, on_error))

    def is_connected_async(self, mac, on_result, on_error, timeout=None):
        self.is_connected_calls.append((mac, on_result, on_error))

    def connect_async(self, mac, on_success, on_error, timeout=None):
        self.connect_calls.append((mac, on_success, on_error))

    def disconnect_async(self, mac, on_success, on_error, timeout=None):
        self.disconnect_calls.append((mac, on_success, on_error))

    def stale_device_paths_async(self, keep_macs, bonded, on_result, on_error):
        self.list_calls.append((keep_macs, bonded, on_result, on_error))

    def remove_object_async(self, path, on_success, on_error):
        self.remove_object_calls.append((path, on_success, on_error))

    def answer_listing(self, paths, index=0):
        """Answer a listing the way BlueZ would: *keep_macs* is read now."""
        keep_macs, _bonded, on_result, _on_error = self.list_calls[index]
        self.kept.append(frozenset(keep_macs()))
        on_result(list(paths))


def _never_stale() -> bool:
    return False


def _adopt(client, entry, old_mac=OLD_MAC, stale=_never_stale):
    results: list = []
    op = cmd_mod.AdoptDeviceOp(
        client, MAC, entry, old_mac, lambda mac, ok, err: results.append((mac, ok, err)), stale
    )
    op.start()
    return results


class TestAdoptDeviceOpPairEntry:
    """A device found by scanning: pair -> trust -> connect -> remove old."""

    def test_success_path_with_old_device_removed(self):
        client = _FakeClient()
        results = _adopt(client, cmd_mod.ENTRY_PAIR)
        assert len(client.pair_calls) == 1
        client.pair_calls[0][1]()
        assert client.trust_calls[0][:2] == (MAC, True)
        client.trust_calls[0][2]()
        assert client.connect_calls[0][0] == MAC
        client.connect_calls[0][1]()
        assert client.remove_calls[0][0] == OLD_MAC
        client.remove_calls[0][1]()
        assert results == [(MAC, True, None)]

    def test_success_path_without_or_with_the_same_old_device(self):
        for old in (None, MAC):
            client = _FakeClient()
            results = _adopt(client, cmd_mod.ENTRY_PAIR, old_mac=old)
            client.pair_calls[0][1]()
            client.trust_calls[0][2]()
            client.connect_calls[0][1]()
            assert client.remove_calls == []
            assert results == [(MAC, True, None)]

    def test_pair_failure_reports_error_and_stops(self):
        client = _FakeClient()
        results = _adopt(client, cmd_mod.ENTRY_PAIR)
        client.pair_calls[0][2](Exception("org.bluez.Error.AuthenticationFailed"))
        assert results == [(MAC, False, "org.bluez.Error.AuthenticationFailed")]
        assert client.trust_calls == [] and client.connect_calls == [] and client.remove_calls == []

    def test_trust_failure_reports_error_and_stops(self):
        client = _FakeClient()
        results = _adopt(client, cmd_mod.ENTRY_PAIR)
        client.pair_calls[0][1]()
        client.trust_calls[0][3](Exception("org.bluez.Error.Failed"))
        assert results == [(MAC, False, "org.bluez.Error.Failed")]
        assert client.connect_calls == [] and client.remove_calls == []

    def test_connect_failure_fails_the_op_and_keeps_the_old_device(self):
        client = _FakeClient()
        results = _adopt(client, cmd_mod.ENTRY_PAIR)
        client.pair_calls[0][1]()
        client.trust_calls[0][2]()
        client.connect_calls[0][2](Exception("org.bluez.Error.Failed"))
        assert results == [(MAC, False, "org.bluez.Error.Failed")]
        assert client.remove_calls == []

    def test_old_device_remove_failure_still_reports_success(self):
        client = _FakeClient()
        results = _adopt(client, cmd_mod.ENTRY_PAIR)
        client.pair_calls[0][1]()
        client.trust_calls[0][2]()
        client.connect_calls[0][1]()
        client.remove_calls[0][2](Exception("org.bluez.Error.Failed"))
        assert results == [(MAC, True, None)]

    def test_stale_before_start_skips_first_call(self):
        client = _FakeClient()
        results = _adopt(client, cmd_mod.ENTRY_PAIR, stale=lambda: True)
        assert client.pair_calls == [] and results == []

    def test_stale_between_steps_stops_the_chain(self):
        client = _FakeClient()
        stale = {"value": False}
        results = _adopt(client, cmd_mod.ENTRY_PAIR, stale=lambda: stale["value"])
        client.pair_calls[0][1]()
        stale["value"] = True
        client.trust_calls[0][2]()
        assert client.connect_calls == [] and results == []

    def test_stale_before_final_report_suppresses_it(self):
        client = _FakeClient()
        stale = {"value": False}
        results = _adopt(client, cmd_mod.ENTRY_PAIR, old_mac=None, stale=lambda: stale["value"])
        client.pair_calls[0][1]()
        client.trust_calls[0][2]()
        stale["value"] = True
        client.connect_calls[0][1]()
        assert results == []


class TestAdoptDeviceOpTrustEntry:
    """A device that paired in by itself: trust -> remove old; no Pair()
    and no outgoing Connect() (it connects in on its own)."""

    def test_trusts_then_replaces_the_old_device(self):
        client = _FakeClient()
        results = _adopt(client, cmd_mod.ENTRY_TRUST)
        assert client.pair_calls == []
        assert client.trust_calls[0][:2] == (MAC, True)
        client.trust_calls[0][2]()
        assert client.connect_calls == []
        assert client.remove_calls[0][0] == OLD_MAC
        client.remove_calls[0][1]()
        assert results == [(MAC, True, None)]

    def test_trust_failure_keeps_the_old_device(self):
        client = _FakeClient()
        results = _adopt(client, cmd_mod.ENTRY_TRUST)
        client.trust_calls[0][3](Exception("org.bluez.Error.DoesNotExist"))
        assert results == [(MAC, False, "org.bluez.Error.DoesNotExist")]
        assert client.remove_calls == []

    def test_no_old_device_reports_straight_after_trust(self):
        client = _FakeClient()
        results = _adopt(client, cmd_mod.ENTRY_TRUST, old_mac=None)
        client.trust_calls[0][2]()
        assert results == [(MAC, True, None)]


class TestRemoveDevicesOp:
    def test_disconnects_before_removing_each_device_in_turn(self):
        client = _FakeClient()
        done: list = []
        cmd_mod.RemoveDevicesOp(client, [MAC, OLD_MAC], lambda: done.append(True)).start()
        assert [c[0] for c in client.disconnect_calls] == [MAC]
        assert client.remove_calls == []
        client.disconnect_calls[0][1]()
        assert [c[0] for c in client.remove_calls] == [MAC]
        client.remove_calls[0][1]()
        assert [c[0] for c in client.disconnect_calls] == [MAC, OLD_MAC]
        client.disconnect_calls[1][1]()
        client.remove_calls[1][1]()
        assert done == [True]

    def test_a_vanished_or_unconnected_device_is_tolerated(self):
        client = _FakeClient()
        done: list = []
        cmd_mod.RemoveDevicesOp(client, [MAC, OLD_MAC], lambda: done.append(True)).start()
        client.disconnect_calls[0][2](Exception("org.bluez.Error.NotConnected"))
        client.remove_calls[0][2](Exception("org.bluez.Error.Failed"))
        client.disconnect_calls[1][2](Exception("org.freedesktop.DBus.Error.UnknownObject"))
        client.remove_calls[1][1]()
        assert done == [True]

    def test_a_call_that_raises_at_once_is_tolerated(self):
        class RaisingClient(_FakeClient):
            def disconnect_async(self, mac, on_success, on_error, timeout=None):
                raise RuntimeError("bluetooth adapter not available")

            def remove_device_async(self, mac, on_success, on_error, timeout=None):
                raise RuntimeError("bluetooth adapter not available")

        done: list = []
        cmd_mod.RemoveDevicesOp(RaisingClient(), [MAC, OLD_MAC], lambda: done.append(True)).start()
        assert done == [True]

    def test_nothing_to_remove_finishes_at_once(self):
        done: list = []
        cmd_mod.RemoveDevicesOp(_FakeClient(), [], lambda: done.append(True)).start()
        assert done == [True]



# ---------------------------------------------------------------------------
# The BlueZ work queue
# ---------------------------------------------------------------------------

class _Jobs:
    """Small jobs for the queue: each records that it started and keeps its
    ticket, so a test ends it when it wants to."""

    def __init__(self) -> None:
        self.started: list = []
        self.tickets: dict = {}

    def job(self, name, *, finish=False, inside=None, raises=None):
        def start(ticket):
            self.started.append(name)
            self.tickets[name] = ticket
            if raises is not None:
                raise raises
            if inside is not None:
                inside(ticket)
            if finish:
                ticket.done()
        return start


class TestBluezWork:
    def test_jobs_run_one_at_a_time_in_order(self):
        work, jobs = cmd_mod.BluezWork(), _Jobs()
        work.submit(jobs.job("a"))
        work.submit(jobs.job("b"))
        assert jobs.started == ["a"]
        jobs.tickets["a"].done()
        assert jobs.started == ["a", "b"]
        assert work.state == cmd_mod.WORK_RUNNING

    def test_a_job_that_ends_inside_its_start_lets_the_next_start(self):
        work, jobs = cmd_mod.BluezWork(), _Jobs()
        for i in range(500):
            work.submit(jobs.job(i, finish=True))
        assert jobs.started == list(range(500))
        assert work.state == cmd_mod.WORK_IDLE

    def test_a_second_done_or_an_old_ticket_is_ignored(self):
        work, jobs = cmd_mod.BluezWork(), _Jobs()
        work.submit(jobs.job("a"))
        work.submit(jobs.job("b"))
        first = jobs.tickets["a"]
        first.done()
        first.done()
        assert jobs.started == ["a", "b"]
        assert work.state == cmd_mod.WORK_RUNNING
        assert first.stale() is True
        assert jobs.tickets["b"].stale() is False

    def test_settle_runs_the_handler_then_ends_the_job_even_if_it_raises(self):
        work, jobs = cmd_mod.BluezWork(), _Jobs()
        work.submit(jobs.job("a"))
        work.submit(jobs.job("b"))
        seen: list = []

        def handler(value):
            seen.append(value)
            raise ValueError("handler failed")

        with pytest.raises(ValueError):
            jobs.tickets["a"].settle(handler)(7)

        assert seen == [7]
        assert jobs.started == ["a", "b"]

    def test_settle_silences_a_handler_once_the_job_has_ended(self):
        work, jobs = cmd_mod.BluezWork(), _Jobs()
        work.submit(jobs.job("a"))
        seen: list = []
        settled = jobs.tickets["a"].settle(seen.append)
        jobs.tickets["a"].done()

        settled(1)

        assert seen == []

    def test_stop_drops_what_has_not_started_and_refuses_more(self):
        work, jobs = cmd_mod.BluezWork(), _Jobs()
        work.submit(jobs.job("a"))
        work.submit(jobs.job("b"))

        work.stop()
        work.submit(jobs.job("c"))

        assert jobs.tickets["a"].stale() is True
        assert jobs.started == ["a"]
        assert work.pending() is False
        assert work.state == cmd_mod.WORK_STOPPED

    def test_pending_reports_running_or_queued_work(self):
        work, jobs = cmd_mod.BluezWork(), _Jobs()
        seen: list = []
        assert work.pending() is False
        work.submit(jobs.job("a", inside=lambda ticket: seen.append(work.pending())))
        assert seen == [True]
        assert work.pending() is True
        work.submit(jobs.job("b"))
        jobs.tickets["a"].done()
        assert work.pending() is True
        jobs.tickets["b"].done()
        assert work.pending() is False

    def test_a_job_whose_start_raises_is_logged_and_ended(self, caplog):
        work, jobs = cmd_mod.BluezWork(), _Jobs()
        with caplog.at_level(logging.ERROR, logger="bluetooth_commands"):
            work.submit(jobs.job("a", raises=RuntimeError("no start")))
        work.submit(jobs.job("b"))

        assert jobs.started == ["a", "b"]
        messages = [r.getMessage() for r in caplog.records if r.name == "bluetooth_commands"]
        assert messages == ["bluetooth: a BlueZ job failed to start"]

    @pytest.mark.parametrize("state,event,scenario,next_state,started", [
        ("idle", "submit", "idle_submit", "running", ["a"]),
        ("idle", "done", "idle_done", "idle", []),
        ("idle", "stop", "idle_stop", "stopped", []),
        ("starting", "submit", "starting_submit", "running", ["a"]),
        ("starting", "done", "starting_done", "idle", ["a"]),
        ("starting", "stop", "starting_stop", "stopped", ["a"]),
        ("running", "submit", "running_submit", "running", ["a"]),
        ("running", "done", "running_done", "running", ["a", "b"]),
        ("running", "stop", "running_stop", "stopped", ["a"]),
        ("stopped", "submit", "stopped_submit", "stopped", []),
        ("stopped", "stop", "stopped_stop", "stopped", []),
    ])
    def test_the_state_table(self, state, event, scenario, next_state, started):
        """Each (state, event) row of the queue's table, reached by *scenario*."""
        work, jobs = cmd_mod.BluezWork(), _Jobs()
        observed: list = []

        def inside_start(action):
            def run(ticket):
                observed.append(work.state)
                action(ticket)
                observed.append(work.state)
            return run

        if scenario == "idle_submit":
            work.submit(jobs.job("a"))
        elif scenario == "idle_done":
            cmd_mod.Ticket(work).done()
        elif scenario == "idle_stop":
            work.stop()
        elif scenario == "starting_submit":
            work.submit(jobs.job("a", inside=inside_start(lambda t: work.submit(jobs.job("b")))))
            assert observed == ["starting", "starting"]
            assert "b" not in jobs.started
        elif scenario == "starting_done":
            work.submit(jobs.job("a", inside=inside_start(lambda t: t.done())))
            assert observed == ["starting", "idle"]
        elif scenario == "starting_stop":
            work.submit(jobs.job("a", inside=inside_start(lambda t: work.stop())))
            assert observed == ["starting", "stopped"]
        elif scenario == "running_submit":
            work.submit(jobs.job("a"))
            assert work.state == "running"
            work.submit(jobs.job("b"))
        elif scenario == "running_done":
            work.submit(jobs.job("a"))
            work.submit(jobs.job("b"))
            jobs.tickets["a"].done()
        elif scenario == "running_stop":
            work.submit(jobs.job("a"))
            work.stop()
        elif scenario == "stopped_submit":
            work.stop()
            work.submit(jobs.job("a"))
        elif scenario == "stopped_stop":
            work.stop()
            work.stop()
        assert work.state == next_state
        assert jobs.started == started


# ---------------------------------------------------------------------------
# A sequence of adapter writes
# ---------------------------------------------------------------------------

class _FakeWriter:
    """Records each write as (name, value, on_success, on_error)."""

    def __init__(self, raises=False) -> None:
        self.calls: list = []
        self._raises = raises

    def __call__(self, name, value, on_success, on_error) -> None:
        self.calls.append((name, value, on_success, on_error))
        if self._raises:
            raise RuntimeError("no adapter")


CLOSE_WRITES = (("Discoverable", False), ("Pairable", False), ("Connectable", True))


class TestAdapterWritesOp:
    def test_each_write_waits_for_the_last_reply(self):
        writer, done = _FakeWriter(), []
        cmd_mod.AdapterWritesOp(
            writer, "close", CLOSE_WRITES, lambda: done.append(True), _never_stale).start()
        assert [c[0] for c in writer.calls] == ["Discoverable"]
        writer.calls[0][2]()
        assert [c[0] for c in writer.calls] == ["Discoverable", "Pairable"]
        writer.calls[1][2]()
        assert done == []
        writer.calls[2][2]()
        assert [c[0] for c in writer.calls] == ["Discoverable", "Pairable", "Connectable"]
        assert done == [True]

    def test_a_failed_write_does_not_stop_the_rest(self, caplog):
        writer, done = _FakeWriter(), []
        with caplog.at_level(logging.DEBUG, logger="bluetooth_commands"):
            cmd_mod.AdapterWritesOp(
                writer, "close", CLOSE_WRITES, lambda: done.append(True), _never_stale).start()
            writer.calls[0][3](RuntimeError("busy"))
            writer.calls[1][2]()
            writer.calls[2][2]()
        assert [c[0] for c in writer.calls] == ["Discoverable", "Pairable", "Connectable"]
        assert done == [True]
        lines = [r.getMessage() for r in caplog.records
                 if r.name == "bluetooth_commands" and r.levelno == logging.DEBUG]
        assert len(lines) == 1
        assert lines[0].startswith("bluetooth adapter mode close: not set: Discoverable (")

    def test_a_write_that_raises_at_once_counts_as_failed(self, caplog):
        writer, done = _FakeWriter(raises=True), []
        with caplog.at_level(logging.DEBUG, logger="bluetooth_commands"):
            cmd_mod.AdapterWritesOp(
                writer, "close", CLOSE_WRITES, lambda: done.append(True), _never_stale).start()
        assert [c[0] for c in writer.calls] == ["Discoverable", "Pairable", "Connectable"]
        assert done == [True]
        lines = [r for r in caplog.records
                 if r.name == "bluetooth_commands" and r.levelno == logging.DEBUG]
        assert len(lines) == 1

    def test_a_stale_sequence_stops_silently(self, caplog):
        writer, done = _FakeWriter(), []
        stale = []
        with caplog.at_level(logging.DEBUG, logger="bluetooth_commands"):
            cmd_mod.AdapterWritesOp(
                writer, "close", CLOSE_WRITES, lambda: done.append(True),
                lambda: bool(stale)).start()
            stale.append(True)
            writer.calls[0][2]()
        assert len(writer.calls) == 1
        assert done == []
        assert not [r for r in caplog.records if r.name == "bluetooth_commands"]


class TestWriteAdapterNow:
    def test_writes_in_order(self):
        seen: list = []
        cmd_mod.write_adapter_now(lambda n, v: seen.append((n, v)), "close", CLOSE_WRITES)
        assert seen == list(CLOSE_WRITES)

    def test_a_raising_write_is_tolerated_and_logged_once_at_debug(self, caplog):
        seen: list = []

        def write(name, value):
            seen.append(name)
            raise RuntimeError("gone")

        with caplog.at_level(logging.DEBUG, logger="bluetooth_commands"):
            cmd_mod.write_adapter_now(write, "close", CLOSE_WRITES)

        assert seen == ["Discoverable", "Pairable", "Connectable"]
        lines = [r for r in caplog.records
                 if r.name == "bluetooth_commands" and r.levelno == logging.DEBUG]
        assert len(lines) == 1
        assert lines[0].getMessage().startswith("bluetooth adapter mode close: not set: ")


# ---------------------------------------------------------------------------
# The purge: list, then remove one after another
# ---------------------------------------------------------------------------

PATH_1 = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01"
PATH_2 = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_02"
PATH_3 = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_03"


def _purge(client, keep=lambda: set(), bonded=False, stale=_never_stale):
    done: list = []
    errors: list = []
    op = cmd_mod.PurgeDevicesOp(client, keep, bonded, done.append, errors.append, stale)
    op.start()
    return done, errors


class TestPurgeDevicesOp:
    def test_removes_the_listed_paths_one_after_another_and_counts_them(self):
        client = _FakeClient()
        done, errors = _purge(client)
        client.answer_listing([PATH_1, PATH_2, PATH_3])
        assert [c[0] for c in client.remove_object_calls] == [PATH_1]
        client.remove_object_calls[0][1]()
        assert [c[0] for c in client.remove_object_calls] == [PATH_1, PATH_2]
        client.remove_object_calls[1][1]()
        client.remove_object_calls[2][1]()
        assert done == [3]
        assert errors == []

    def test_the_bonded_flag_goes_to_the_listing(self):
        client = _FakeClient()
        _purge(client, bonded=True)
        assert client.list_calls[0][1] is True

    def test_a_failed_removal_is_logged_and_the_next_taken(self, caplog):
        client = _FakeClient()
        done, _ = _purge(client)
        with caplog.at_level(logging.DEBUG, logger="bluetooth_commands"):
            client.answer_listing([PATH_1, PATH_2])
            client.remove_object_calls[0][2](RuntimeError("org.bluez.Error.Failed"))
            client.remove_object_calls[1][1]()
        assert done == [1]
        assert any(r.name == "bluetooth_commands" and r.levelno == logging.DEBUG
                   and r.getMessage().startswith("remove devices: failed to remove " + PATH_1)
                   for r in caplog.records)

    def test_a_listing_failure_is_an_error_and_removes_nothing(self):
        client = _FakeClient()
        done, errors = _purge(client)
        client.list_calls[0][3](RuntimeError("timeout"))
        assert done == []
        assert len(errors) == 1
        assert client.remove_object_calls == []

    def test_a_listing_call_that_raises_at_once_is_an_error(self):
        class RaisingClient(_FakeClient):
            def stale_device_paths_async(self, keep_macs, bonded, on_result, on_error):
                raise RuntimeError("bluetooth adapter not available")

        done, errors = _purge(RaisingClient())
        assert done == []
        assert len(errors) == 1

    def test_a_stale_op_stops_between_removals(self):
        client = _FakeClient()
        stale: list = []
        done, errors = _purge(client, stale=lambda: bool(stale))
        client.answer_listing([PATH_1, PATH_2])
        stale.append(True)
        client.remove_object_calls[0][1]()
        assert len(client.remove_object_calls) == 1
        assert done == [] and errors == []

    def test_nothing_to_remove_reports_zero(self):
        client = _FakeClient()
        done, _ = _purge(client)
        client.answer_listing([])
        assert done == [0]

    def test_the_keep_set_is_read_when_the_listing_arrives(self):
        client = _FakeClient()
        keep: set = set()
        _purge(client, keep=lambda: keep)
        assert client.kept == []
        keep.add(OLD_MAC)
        client.answer_listing([])
        assert client.kept == [frozenset({OLD_MAC})]


# ---------------------------------------------------------------------------
# AttachAdapterOp
# ---------------------------------------------------------------------------

AGENT = ("/lo_tech/autostream/bluetooth/agent", "DisplayYesNo")


class _AttachClient:
    """Captures each attach step as (name, args, on_success, on_error), for
    the test to answer the latest with ``answer`` or ``fail``."""

    def __init__(self) -> None:
        self.steps: list = []
        self.powered_unusable: list = []
        self.refused_offs: list = []

    def unusable_powered(self):
        return list(self.powered_unusable)

    def power_off_async(self, path, on_done, on_error):
        self.steps.append(("power_off", (path,), on_done, on_error))

    def power_off_refused(self, path, error):
        self.refused_offs.append((path, error))

    def bluez_owner_async(self, on_owner, on_error):
        self.steps.append(("owner", (), on_owner, on_error))

    def start_bluez_async(self, on_started, on_error):
        self.steps.append(("start", (), on_started, on_error))

    def find_adapter_async(self, on_found, on_error):
        self.steps.append(("find", (), on_found, on_error))

    def power_on_async(self, on_success, on_error):
        self.steps.append(("power", (), on_success, on_error))

    def register_agent_async(self, path, capability, on_success, on_error):
        self.steps.append(("register", (path, capability), on_success, on_error))

    def request_default_agent_async(self, path, on_success, on_error):
        self.steps.append(("default", (path,), on_success, on_error))

    def names(self) -> list:
        return [step[0] for step in self.steps]

    def answer(self, *value) -> None:
        self.steps[-1][2](*value)

    def fail(self, error) -> None:
        self.steps[-1][3](error)


def _attach(client, stale=_never_stale):
    results: list = []
    cmd_mod.AttachAdapterOp(
        client, AGENT[0], AGENT[1], lambda outcome, error: results.append((outcome, error)), stale,
    ).start()
    return results


def _to_step(client, step):
    """Answer each step with success until *step* is the latest."""
    while client.names()[-1] != step:
        if client.names()[-1] == "owner":
            client.answer(":1.5")
        else:
            client.answer()


UNUSABLE = bluez_mod.BluezAdapterUnusable(
    "mini_uart", "Only the built-in radio on the mini UART was found")
HCI0, HCI2 = "/org/bluez/hci0", "/org/bluez/hci2"


class TestAttachAdapterOp:
    def test_with_bluez_running_each_step_follows_the_last(self):
        client = _AttachClient()
        results = _attach(client)
        assert client.names() == ["owner"]
        client.answer(":1.5")
        assert client.names() == ["owner", "find"]
        client.answer()
        assert client.names()[-1] == "power"
        client.answer()
        assert client.steps[-1][:2] == ("register", AGENT)
        client.answer()
        assert client.steps[-1][:2] == ("default", (AGENT[0],))
        assert results == []
        client.answer()
        assert results == [(cmd_mod.ATTACH_OK, None)]
        assert client.names() == ["owner", "find", "power", "register", "default"]

    def test_with_nobody_owning_bluez_it_is_started_then_asked_again(self):
        client = _AttachClient()
        _attach(client)
        client.answer("")
        assert client.names() == ["owner", "start"]
        client.answer()
        assert client.names() == ["owner", "start", "owner"]
        client.answer(":1.9")
        assert client.names()[-1] == "find"

    def test_still_nobody_after_the_start_is_a_fault_and_it_is_started_once(self):
        client = _AttachClient()
        results = _attach(client)
        client.answer("")
        client.answer()
        client.answer("")
        assert client.names() == ["owner", "start", "owner"]
        assert [r[0] for r in results] == [cmd_mod.ATTACH_FAULT]
        assert "no owner after it was started" in str(results[0][1])

    def test_a_refused_start_is_a_fault(self):
        client = _AttachClient()
        results = _attach(client)
        client.answer("")
        error = RuntimeError("org.freedesktop.systemd1.UnitMasked")
        client.fail(error)
        assert results == [(cmd_mod.ATTACH_FAULT, error)]

    def test_an_owner_query_error_is_a_fault(self):
        client = _AttachClient()
        results = _attach(client)
        error = RuntimeError("org.freedesktop.DBus.Error.NoReply")
        client.fail(error)
        assert results == [(cmd_mod.ATTACH_FAULT, error)]

    def test_no_adapter_is_unavailable(self):
        client = _AttachClient()
        results = _attach(client)
        client.answer(":1.5")
        error = bluez_mod.BluezUnavailable("No BlueZ adapter found")
        client.fail(error)
        assert results == [(cmd_mod.ATTACH_UNAVAILABLE, error)]

    @pytest.mark.parametrize("step", ["find", "power", "register", "default"])
    def test_a_refused_step_is_a_fault_and_ends_the_op(self, step):
        client = _AttachClient()
        results = _attach(client)
        _to_step(client, step)
        error = RuntimeError("org.bluez.Error.Failed")
        client.fail(error)
        assert results == [(cmd_mod.ATTACH_FAULT, error)]
        assert client.names()[-1] == step

    def test_a_step_that_raises_at_once_is_classified(self):
        class Raising(_AttachClient):
            def power_on_async(self, on_success, on_error):
                raise bluez_mod.BluezUnavailable("No BlueZ adapter found")

            def find_adapter_async(self, on_found, on_error):
                on_found()

        client = Raising()
        results = _attach(client)
        client.answer(":1.5")
        assert [r[0] for r in results] == [cmd_mod.ATTACH_UNAVAILABLE]

    def test_an_unusable_radio_is_powered_off_then_the_attempt_is_unavailable(self):
        client = _AttachClient()
        client.powered_unusable = [HCI0]
        results = _attach(client)
        client.answer(":1.5")
        client.fail(UNUSABLE)
        assert client.steps[-1][:2] == ("power_off", (HCI0,))
        assert results == []
        client.answer()
        assert results == [(cmd_mod.ATTACH_UNAVAILABLE, UNUSABLE)]

    def test_a_refused_power_off_is_noted_and_the_attempt_carries_on(self):
        client = _AttachClient()
        client.powered_unusable = [HCI0]
        results = _attach(client)
        client.answer(":1.5")
        client.fail(UNUSABLE)
        error = RuntimeError("org.bluez.Error.Busy")
        client.fail(error)
        assert client.refused_offs == [(HCI0, error)]
        assert results == [(cmd_mod.ATTACH_UNAVAILABLE, UNUSABLE)]

    def test_a_radio_already_off_is_left_alone(self):
        client = _AttachClient()
        results = _attach(client)
        client.answer(":1.5")
        client.fail(UNUSABLE)
        assert "power_off" not in client.names()
        assert results == [(cmd_mod.ATTACH_UNAVAILABLE, UNUSABLE)]

    def test_a_radio_beside_a_usb_adapter_is_powered_off_first(self):
        client = _AttachClient()
        client.powered_unusable = [HCI0]
        results = _attach(client)
        client.answer(":1.5")
        while results == []:
            client.answer()
        assert client.names() == ["owner", "find", "power_off", "power", "register", "default"]
        assert results == [(cmd_mod.ATTACH_OK, None)]

    def test_two_radios_are_powered_off_one_after_the_other(self):
        client = _AttachClient()
        client.powered_unusable = [HCI0, HCI2]
        results = _attach(client)
        client.answer(":1.5")
        client.fail(UNUSABLE)
        assert client.names().count("power_off") == 1
        assert client.steps[-1][:2] == ("power_off", (HCI0,))
        client.answer()
        assert client.names().count("power_off") == 2
        assert client.steps[-1][:2] == ("power_off", (HCI2,))
        assert results == []
        client.answer()
        assert results == [(cmd_mod.ATTACH_UNAVAILABLE, UNUSABLE)]

    def test_a_power_off_that_raises_at_once_is_noted(self):
        class Raising(_AttachClient):
            def power_off_async(self, path, on_done, on_error):
                raise RuntimeError("boom")

        client = Raising()
        client.powered_unusable = [HCI0]
        results = _attach(client)
        client.answer(":1.5")
        client.fail(UNUSABLE)
        assert [path for path, _error in client.refused_offs] == [HCI0]
        assert str(client.refused_offs[0][1]) == "boom"
        assert results == [(cmd_mod.ATTACH_UNAVAILABLE, UNUSABLE)]

    def test_a_stale_op_stops_before_the_next_power_off(self):
        client = _AttachClient()
        client.powered_unusable = [HCI0, HCI2]
        stale = [False]
        results = _attach(client, stale=lambda: stale[0])
        client.answer(":1.5")
        client.fail(UNUSABLE)
        assert client.names().count("power_off") == 1
        stale[0] = True
        client.answer()
        assert client.names().count("power_off") == 1
        assert results == []

    def test_stale_before_start_asks_nothing(self):
        client = _AttachClient()
        assert _attach(client, stale=lambda: True) == []
        assert client.steps == []

    def test_a_stale_op_stops_between_steps(self):
        client = _AttachClient()
        stale = [False]
        results = _attach(client, stale=lambda: stale[0])
        stale[0] = True
        client.answer(":1.5")
        assert client.names() == ["owner"] and results == []

    def test_a_stale_op_reports_neither_success_nor_a_late_error(self):
        client = _AttachClient()
        stale = [False]
        results = _attach(client, stale=lambda: stale[0])
        _to_step(client, "default")
        stale[0] = True
        client.answer()
        client.fail(RuntimeError("late"))
        assert results == []
