"""tests/test_output_midsession_retry.py

A speaker that fails while it plays is retried by the player itself; the
authority acts on its give-up: a default speaker is selected again, after 10,
20 and 30 s while the player does not announce its plan, and after 10, 20, 40,
40 s once it reads exhausted; any other speaker is switched off and reported.
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

_CORE = str(Path(__file__).resolve().parent.parent / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

from autostream_state import Origin
from autostream_state.outputs import get_authority
from output_fakes import FakeBackend, async_hello, group_row, snap, state_event

T0 = 1000.0


@pytest.fixture
def w(monkeypatch):
    a = get_authority()
    fb = FakeBackend(a)
    clock = [T0]
    monkeypatch.setattr(a, "_clock", lambda: clock[0])
    a.start(fb)
    return SimpleNamespace(a=a, fb=fb, t=clock)


def read(w, state, at):
    w.t[0] = T0 + at
    w.a.merge_for_tests([group_row(1, state, selected=True, volume_percent=40)], boot="b0", now=w.t[0])


def tick(w, at):
    w.t[0] = T0 + at
    w.a.step(now=w.t[0])


def selects(w):
    """The selects sent to the speaker, a restart's included."""
    return [c for c in w.fb.calls if c[0] == "update_output" and c[2].get("enabled") is True]


def deselects(w):
    return [c for c in w.fb.calls if c[0] == "update_output" and c[2].get("enabled") is False]


@pytest.fixture
def ev_playing(w):
    """A player that reports events, the speaker playing in a session."""
    async_hello(w.a)
    read(w, "streaming", 0)
    w.a.note_session(True)
    tick(w, 0)
    return w


def event(w, at, *args, **fields):
    w.t[0] = T0 + at
    w.a.on_device_event(state_event("1", *args, **fields))
    tick(w, at)


def make_default(w):
    w.a.set_default_members([("1", "Speaker 1", 40)], 40)


class TestByEvents:
    """A player that reports events retries a lost speaker once itself; the
    authority acts only on its give-up: a default speaker is selected again
    on the retry schedule, any other is switched off and reported."""

    def test_the_player_retries_a_lost_speaker_itself(self, ev_playing):
        w = ev_playing
        # The row reads connecting while the player's retry waits
        event(w, 1, "connecting", member_state="failed", selected=True)
        for at in (11, 31):
            tick(w, at)
        assert selects(w) == [] and deselects(w) == []
        assert snap().unit("1").selected and snap().start_failure is None

    def test_its_give_up_switches_off_a_speaker_that_is_not_a_default(self, ev_playing):
        w = ev_playing
        event(w, 1, "connecting", member_state="failed", selected=True)
        event(w, 7, "failed", "unreachable", selected=False)
        assert not snap().unit("1").selected
        assert snap().start_failure is not None and snap().start_failure.reason == "unreachable"
        for at in (20, 60):
            tick(w, at)
        assert selects(w) == []

    def test_a_give_up_that_still_reads_selected_switches_it_off(self, ev_playing):
        # A group whose leader gave up while its other members wait for it
        w = ev_playing
        event(w, 1, "failed", "unreachable", selected=True)
        assert not snap().unit("1").selected
        assert snap().start_failure is not None
        tick(w, 5)
        assert selects(w) == [] and len(deselects(w)) == 1

    def test_a_default_speaker_is_selected_again_on_the_schedule(self, ev_playing):
        w = ev_playing
        make_default(w)
        event(w, 1, "failed", "unreachable", selected=False)
        assert snap().unit("1").selected and snap().start_failure is None
        tick(w, 10.5)
        assert selects(w) == []
        tick(w, 11.5)
        assert len(selects(w)) == 1
        # That start fails too: the next one comes 20 s later
        event(w, 12, "failed", "unreachable", selected=False)
        tick(w, 31.5)
        assert len(selects(w)) == 1
        tick(w, 32.5)
        assert len(selects(w)) == 2
        assert snap().start_failure is None

    def test_two_give_ups_arm_one_retry(self, ev_playing):
        w = ev_playing
        make_default(w)
        event(w, 1, "failed", "unreachable", selected=False)
        event(w, 2, "failed", "unreachable", selected=False)
        tick(w, 11.5)
        assert len(selects(w)) == 1
        tick(w, 12.5)
        assert len(selects(w)) == 1

    def test_a_default_group_missing_a_speaker_is_selected_again(self, ev_playing):
        w = ev_playing
        make_default(w)
        event(w, 1, "streaming", selected=True, members_missing=1)
        tick(w, 11.5)
        assert len(selects(w)) == 1
        assert snap().unit("1").selected and snap().start_failure is None
        # Still one missing after the select: the next comes 20 s later
        event(w, 12, "streaming", selected=True, members_missing=1)
        tick(w, 31.5)
        assert len(selects(w)) == 1
        tick(w, 32.5)
        assert len(selects(w)) == 2
        # Whole again: nothing more is sent
        event(w, 33, "streaming", selected=True, members_missing=0)
        tick(w, 120)
        assert len(selects(w)) == 2

    def test_a_group_missing_a_speaker_that_is_not_a_default_is_selected_again(self, ev_playing):
        # A HomePod pair that lost one member plays on: the missing one
        # rejoins when it comes back
        w = ev_playing
        event(w, 1, "streaming", selected=True, members_missing=1)
        tick(w, 11.5)
        assert len(selects(w)) == 1 and deselects(w) == []
        assert snap().unit("1").selected and snap().start_failure is None
        event(w, 12, "streaming", selected=True, members_missing=0)
        tick(w, 120)
        assert len(selects(w)) == 1

    def test_a_group_that_is_not_a_default_is_not_retried_outside_a_session(self, ev_playing):
        w = ev_playing
        w.a.note_session(False)
        event(w, 1, "streaming", selected=True, members_missing=1)
        for at in (11, 31, 61):
            tick(w, at)
        assert selects(w) == []


GAVE_UP = dict(selected=True, retry_state="exhausted")


@pytest.fixture
def recovering(w):
    """A player that reports events and its retry plans, the speaker playing
    in a session."""
    async_hello(w.a, recovery=True)
    read(w, "streaming", 0)
    w.a.note_session(True)
    tick(w, 0)
    w.a._next_safety_read = None     # the fake player has no row to give back to a safety read
    return w


class TestExhausted:
    """Once the player's row reads exhausted the wait grows, 10, 20, 40, 40 s."""

    def test_a_default_speaker_waits_longer_each_time(self, recovering, caplog):
        w = recovering
        make_default(w)
        with caplog.at_level("INFO", logger="autostream.outputs"):
            event(w, 1, "failed", "unreachable", **GAVE_UP)
        assert "Output 'Speaker 1' lost its link and the player gave up on it; trying again in 10 s" in caplog.text
        tick(w, 10.5)
        assert selects(w) == []
        tick(w, 11)
        assert len(selects(w)) == 1
        for given_up_at, due_at, count in ((12, 32, 2), (34, 74, 3), (76, 116, 4)):
            event(w, given_up_at, "failed", "unreachable", **GAVE_UP)
            tick(w, due_at - 0.5)
            assert len(selects(w)) == count - 1
            tick(w, due_at)
            assert len(selects(w)) == count
        assert snap().start_failure is None

    def test_eleven_seconds_of_streaming_starts_afresh_and_nine_does_not(self, recovering):
        w = recovering
        make_default(w)
        event(w, 1, "failed", "unreachable", **GAVE_UP)
        tick(w, 11)
        event(w, 12, "streaming", selected=True)
        event(w, 23, "failed", "unreachable", **GAVE_UP)
        tick(w, 32.5)
        assert len(selects(w)) == 1
        tick(w, 33)
        assert len(selects(w)) == 2
        # Nine seconds of streaming is not enough
        event(w, 34, "streaming", selected=True)
        event(w, 43, "failed", "unreachable", **GAVE_UP)
        tick(w, 62.5)
        assert len(selects(w)) == 2
        tick(w, 63)
        assert len(selects(w)) == 3

    def test_a_users_select_during_a_wait_selects_at_once_and_starts_afresh(self, recovering):
        w = recovering
        make_default(w)
        event(w, 1, "failed", "unreachable", **GAVE_UP)
        tick(w, 11)
        event(w, 12, "failed", "unreachable", **GAVE_UP)      # the next wait would be 20 s
        before = len(selects(w))
        w.t[0] = T0 + 15
        w.a.select("1", Origin.USER, volume=40)
        assert len(selects(w)) == before + 1
        event(w, 16, "streaming", selected=True)
        event(w, 17, "failed", "unreachable", **GAVE_UP)
        tick(w, 26.5)
        assert len(selects(w)) == before + 1
        tick(w, 27)
        assert len(selects(w)) == before + 2

    def test_a_speaker_that_is_not_a_default_is_switched_off_only_after_the_give_up(self, recovering):
        w = recovering
        event(w, 1, "failed", "unreachable", selected=True, retry_state="waiting")
        tick(w, 30)
        assert snap().unit("1").selected and snap().start_failure is None
        assert selects(w) == [] and deselects(w) == []
        event(w, 31, "failed", "unreachable", **GAVE_UP)
        assert not snap().unit("1").selected
        assert snap().start_failure is not None

    def test_a_default_group_missing_a_speaker_the_player_gave_up_on(self, recovering, caplog):
        w = recovering
        make_default(w)
        with caplog.at_level("INFO", logger="autostream.outputs"):
            event(w, 1, "streaming", selected=True, members_missing=1, retry_state="exhausted")
        assert "Output 'Speaker 1' is missing a speaker the player gave up on; trying again in 10 s" in caplog.text
        tick(w, 11)
        assert len(selects(w)) == 1
        event(w, 12, "streaming", selected=True, members_missing=1, retry_state="exhausted")
        tick(w, 31.5)
        assert len(selects(w)) == 1
        tick(w, 32)
        assert len(selects(w)) == 2

    def test_without_the_plans_in_the_hello_the_fixed_schedule_stands(self, ev_playing):
        w = ev_playing
        make_default(w)
        event(w, 1, "failed", "unreachable", **GAVE_UP)
        tick(w, 11.5)
        assert len(selects(w)) == 1
        event(w, 12, "failed", "unreachable", **GAVE_UP)
        tick(w, 31.5)
        assert len(selects(w)) == 1
        tick(w, 32.5)
        assert len(selects(w)) == 2


class TestTakenOver:
    def test_a_default_speaker_taken_over_is_yielded_without_retry(self, recovering):
        w = recovering
        make_default(w)
        event(w, 1, "failed", "taken", selected=False, retry_state="none")
        assert not snap().unit("1").selected
        assert snap().silence_chosen
        assert snap().start_failure is None
        for at in (11, 31, 71, 300):
            tick(w, at)
        assert selects(w) == []

    def test_a_speaker_taken_over_is_yielded_without_a_failure_notice(self, recovering):
        w = recovering
        event(w, 1, "failed", "taken", selected=False, retry_state="none")
        assert not snap().unit("1").selected
        assert snap().start_failure is None
        tick(w, 300)
        assert selects(w) == []
