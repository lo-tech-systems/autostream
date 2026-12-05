"""Tests for platform/bluetooth_attach.py: the adapter attach machine's
table, its retry interval, its answer for the status and its log lines,
with attempts the test ends by hand and a clock it moves; no D-Bus."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform",):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

import bluetooth_attach as attach_mod  # noqa: E402
import bluetooth_commands as cmd_mod  # noqa: E402

ABSENT, BLOCKED = attach_mod.ATTACH_ABSENT, attach_mod.ATTACH_BLOCKED
ATTACHING, ATTACHED = attach_mod.ATTACH_ATTACHING, attach_mod.ATTACH_ATTACHED
RETRY, ADDED, OK, NONE, FAULT, LOST = (
    attach_mod.EV_RETRY_DUE, attach_mod.EV_ADAPTER_ADDED, attach_mod.EV_CONNECT_OK,
    attach_mod.EV_UNAVAILABLE, attach_mod.EV_FAULT, attach_mod.EV_LOST,
)
INTERVAL = attach_mod.ADAPTER_RETRY_INTERVAL_SECONDS


class _Rig:
    """An attach machine whose attempts the test ends by hand."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.attempts: list = []      # (on_result, is_stale), one per attempt started
        self.effects: list = []       # "attached" / "detached", in order
        self.start_error = None       # raised by the next attempt's start
        self.answer_at_once = None    # an outcome the next attempt reports inside its start
        self.machine = attach_mod.AttachMachine(
            start_attempt=self._start,
            on_attached=lambda: self.effects.append("attached"),
            on_detached=lambda: self.effects.append("detached"),
            clock=lambda: self.now,
        )

    def _start(self, on_result, is_stale) -> None:
        self.attempts.append((on_result, is_stale))
        if self.start_error is not None:
            raise self.start_error
        if self.answer_at_once is not None:
            on_result(self.answer_at_once, None)

    def end(self, outcome, error=None) -> None:
        """The latest attempt ends with *outcome*."""
        self.attempts[-1][0](outcome, error)


def _rig_in(state):
    rig = _Rig()
    if state != ABSENT:
        rig.machine.begin()
    if state == ATTACHED:
        rig.end(cmd_mod.ATTACH_OK)
    elif state == BLOCKED:
        rig.end(cmd_mod.ATTACH_FAULT, RuntimeError("rfkill"))
    rig.effects.clear()
    assert rig.machine.state == state
    return rig


# (state, event, next state, attempts the event starts, effects)
ROWS = [
    (ABSENT, RETRY, ATTACHING, 1, []),
    (ABSENT, ADDED, ATTACHING, 1, []),
    (ABSENT, OK, ABSENT, 0, []),
    (ABSENT, NONE, ABSENT, 0, []),
    (ABSENT, FAULT, ABSENT, 0, []),
    (ABSENT, LOST, ABSENT, 0, []),
    (BLOCKED, RETRY, ATTACHING, 1, []),
    (BLOCKED, ADDED, ATTACHING, 1, []),
    (BLOCKED, OK, BLOCKED, 0, []),
    (BLOCKED, NONE, BLOCKED, 0, []),
    (BLOCKED, FAULT, BLOCKED, 0, []),
    (BLOCKED, LOST, ABSENT, 0, []),
    (ATTACHING, RETRY, ATTACHING, 0, []),
    (ATTACHING, ADDED, ATTACHING, 0, []),
    (ATTACHING, OK, ATTACHED, 0, ["attached"]),
    (ATTACHING, NONE, ABSENT, 0, []),
    (ATTACHING, FAULT, BLOCKED, 0, []),
    (ATTACHING, LOST, ABSENT, 0, []),
    (ATTACHED, RETRY, ATTACHED, 0, []),
    (ATTACHED, ADDED, ATTACHED, 0, []),
    (ATTACHED, OK, ATTACHED, 0, []),
    (ATTACHED, NONE, ATTACHED, 0, []),
    (ATTACHED, FAULT, ATTACHED, 0, []),
    (ATTACHED, LOST, ABSENT, 0, ["detached"]),
]


@pytest.mark.parametrize("state,event,next_state,started,effects", ROWS)
def test_the_state_table(state, event, next_state, started, effects):
    rig = _rig_in(state)
    before = len(rig.attempts)
    rig.machine._handle(event, RuntimeError("x") if event in (NONE, FAULT) else None)
    assert rig.machine.state == next_state
    assert len(rig.attempts) - before == started
    assert rig.effects == effects


def test_the_rows_cover_every_pair():
    pairs = {(s, e) for s in (ABSENT, BLOCKED, ATTACHING, ATTACHED)
             for e in (RETRY, ADDED, OK, NONE, FAULT, LOST)}
    assert {(row[0], row[1]) for row in ROWS} == pairs


class TestAttempts:
    def test_an_abandoned_attempt_is_stale_and_its_late_answer_ignored(self):
        rig = _rig_in(ATTACHING)
        on_result, is_stale = rig.attempts[-1]
        assert is_stale() is False
        rig.machine.lost()
        assert is_stale() is True
        on_result(cmd_mod.ATTACH_OK, None)
        assert rig.machine.state == ABSENT and rig.effects == []

    def test_a_second_answer_from_one_attempt_is_ignored(self):
        rig = _rig_in(ATTACHING)
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, RuntimeError("none"))
        rig.end(cmd_mod.ATTACH_OK)
        assert rig.machine.state == ABSENT and rig.effects == []

    def test_an_attempt_that_ends_inside_its_start_is_heard(self):
        rig = _Rig()
        rig.answer_at_once = cmd_mod.ATTACH_OK
        rig.machine.begin()
        assert rig.machine.state == ATTACHED and rig.effects == ["attached"]

    def test_an_attempt_that_cannot_start_is_refused(self, caplog):
        rig = _Rig()
        rig.start_error = RuntimeError("no system bus")
        with caplog.at_level("WARNING"):
            rig.machine.begin()
        assert rig.machine.state == BLOCKED
        assert any("could not be powered/prepared (rfkill block?): no system bus"
                   in r.getMessage() for r in caplog.records)


class TestRetry:
    def test_a_failed_start_is_retried_on_the_first_tick_then_every_interval(self):
        rig = _Rig()
        rig.machine.begin()
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, RuntimeError("none"))
        rig.machine.tick()
        assert len(rig.attempts) == 2
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, RuntimeError("none"))
        rig.now += INTERVAL - 1
        rig.machine.tick()
        assert len(rig.attempts) == 2
        rig.now += 1
        rig.machine.tick()
        assert len(rig.attempts) == 3

    @pytest.mark.parametrize("outcome", [cmd_mod.ATTACH_UNAVAILABLE, cmd_mod.ATTACH_FAULT])
    def test_an_announced_adapter_is_tried_at_once_between_retries(self, outcome):
        rig = _Rig()
        rig.machine.tick()
        rig.end(outcome, RuntimeError("none"))
        rig.now += 1
        rig.machine.adapter_added()
        assert len(rig.attempts) == 2
        assert rig.machine.state == ATTACHING
        rig.end(cmd_mod.ATTACH_OK)
        assert rig.machine.state == ATTACHED

    def test_an_announcement_does_not_move_the_retry_interval(self):
        rig = _Rig()
        rig.machine.tick()
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, RuntimeError("none"))
        rig.now += 10
        rig.machine.adapter_added()
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, RuntimeError("none"))
        rig.now += INTERVAL - 10
        rig.machine.tick()
        assert len(rig.attempts) == 3

    @pytest.mark.parametrize("state", [ATTACHING, ATTACHED])
    def test_an_announcement_starts_nothing_while_attaching_or_attached(self, state):
        rig = _rig_in(state)
        rig.machine.adapter_added()
        assert len(rig.attempts) == 1 and rig.machine.state == state

    def test_a_blocked_adapter_is_retried_on_the_same_interval(self):
        rig = _rig_in(BLOCKED)
        rig.machine.tick()
        assert len(rig.attempts) == 2
        rig.end(cmd_mod.ATTACH_FAULT, RuntimeError("rfkill"))
        rig.now += INTERVAL - 1
        rig.machine.tick()
        assert len(rig.attempts) == 2
        rig.now += 1
        rig.machine.tick()
        assert len(rig.attempts) == 3

    @pytest.mark.parametrize("state", [ATTACHING, ATTACHED])
    def test_the_tick_starts_nothing_while_attaching_or_attached(self, state):
        rig = _rig_in(state)
        rig.now += 10 * INTERVAL
        rig.machine.tick()
        assert len(rig.attempts) == 1 and rig.machine.state == state

    def test_a_lost_adapter_is_retried_on_the_next_tick(self):
        rig = _Rig()
        rig.machine.tick()
        rig.end(cmd_mod.ATTACH_OK)
        rig.machine.lost()
        rig.machine.tick()
        assert len(rig.attempts) == 2

    def test_an_attempt_given_up_on_a_loss_is_retried_on_the_next_tick(self):
        rig = _Rig()
        rig.machine.tick()
        rig.machine.lost()
        assert rig.machine.state == ABSENT
        rig.machine.tick()
        assert len(rig.attempts) == 2

    def test_a_blocked_adapter_that_goes_is_retried_on_the_next_tick(self):
        rig = _Rig()
        rig.machine.tick()
        rig.end(cmd_mod.ATTACH_FAULT, RuntimeError("rfkill"))
        rig.machine.tick()
        assert len(rig.attempts) == 1
        rig.machine.lost()
        assert rig.machine.state == ABSENT
        rig.machine.tick()
        assert len(rig.attempts) == 2


class TestBlockedAnswer:
    def test_blocked_only_after_a_refused_attempt(self):
        rig = _Rig()
        assert rig.machine.blocked() is False
        rig.machine.begin()
        assert rig.machine.blocked() is False
        rig.end(cmd_mod.ATTACH_FAULT, RuntimeError("rfkill"))
        assert rig.machine.blocked() is True

    def test_a_retry_of_a_blocked_adapter_answers_blocked_until_it_ends(self):
        rig = _rig_in(BLOCKED)
        rig.machine.tick()
        assert rig.machine.state == ATTACHING and rig.machine.blocked() is True
        rig.end(cmd_mod.ATTACH_OK)
        assert rig.machine.blocked() is False

    def test_a_retry_that_finds_no_adapter_is_not_blocked(self):
        rig = _rig_in(BLOCKED)
        rig.machine.tick()
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, RuntimeError("none"))
        assert rig.machine.blocked() is False


class _Unusable(RuntimeError):
    """An attempt's error for adapters it may not use."""
    reason = "mini_uart"


class TestRefusedAnswer:
    def test_refused_after_an_attempt_finds_only_unusable_adapters(self):
        rig = _Rig()
        rig.machine.begin()
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, _Unusable())
        assert rig.machine.state == ABSENT
        assert rig.machine.refused() == "mini_uart"
        assert rig.machine.blocked() is False

    def test_a_retry_keeps_the_answer_until_it_ends(self):
        rig = _Rig()
        rig.machine.begin()
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, _Unusable())
        rig.now += INTERVAL
        rig.machine.tick()
        assert rig.machine.state == ATTACHING
        assert rig.machine.refused() == "mini_uart"
        rig.end(cmd_mod.ATTACH_OK)
        assert rig.machine.refused() is None

    def test_no_adapter_at_all_is_not_refused(self):
        rig = _Rig()
        rig.machine.begin()
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, RuntimeError("none"))
        assert rig.machine.refused() is None

    def test_a_blocked_attempt_clears_the_refusal(self):
        rig = _Rig()
        rig.machine.begin()
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, _Unusable())
        rig.now += INTERVAL
        rig.machine.tick()
        rig.end(cmd_mod.ATTACH_FAULT, RuntimeError("rfkill"))
        assert rig.machine.refused() is None
        assert rig.machine.blocked() is True

    def test_an_unusable_radio_is_retried_on_the_usual_interval_and_when_one_is_added(self):
        rig = _Rig()
        rig.machine.begin()
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, _Unusable())
        rig.machine.tick()
        assert len(rig.attempts) == 2
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, _Unusable())
        rig.now += INTERVAL - 1
        rig.machine.tick()
        assert len(rig.attempts) == 2
        rig.machine.adapter_added()
        assert len(rig.attempts) == 3


def test_the_failure_and_recovery_lines(caplog):
    rig = _Rig()
    with caplog.at_level("INFO"):
        rig.machine.begin()
        rig.end(cmd_mod.ATTACH_UNAVAILABLE, RuntimeError("No BlueZ adapter found"))
        rig.machine.tick()
        rig.end(cmd_mod.ATTACH_FAULT, RuntimeError("rfkill: Operation not permitted"))
        rig.now += INTERVAL
        rig.machine.tick()
        rig.end(cmd_mod.ATTACH_OK)
    assert [r.getMessage() for r in caplog.records] == [
        "bluetooth service: BlueZ adapter not available yet (No BlueZ adapter found); "
        "will retry every 30s",
        "bluetooth service: BlueZ adapter present but could not be powered/prepared "
        "(rfkill block?): rfkill: Operation not permitted; will retry every 30s",
        "BlueZ adapter attach recovered after 2 failure(s) (down for 30s)",
        "bluetooth service: BlueZ adapter attached",
    ]
