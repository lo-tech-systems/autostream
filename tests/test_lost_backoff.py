"""tests/test_lost_backoff.py

The growing wait before a speaker the player gave up on is selected again.
"""
from __future__ import annotations

import sys
from pathlib import Path

_CORE = str(Path(__file__).resolve().parent.parent / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

from autostream_state.lost_backoff import LostBackoff


class TestLostBackoff:
    def test_a_fresh_one_waits_for_nothing(self):
        b = LostBackoff()
        assert b.count == 0 and b.gap() == 0.0 and b.due(0) is True

    def test_the_first_give_up_waits_ten_seconds(self):
        b = LostBackoff()
        assert b.give_up(0) == 10.0
        assert b.due(9.9) is False and b.due(10) is True

    def test_the_wait_doubles_to_a_cap(self):
        b = LostBackoff()
        assert [b.give_up(t) for t in (0, 10, 30, 70, 110, 150)] == [10, 20, 40, 40, 40, 40]

    def test_nine_seconds_of_streaming_is_not_stable(self):
        b = LostBackoff()
        b.give_up(0)
        b.streaming(12)
        b.lost(21)
        assert b.give_up(21) == 20

    def test_ten_seconds_of_streaming_starts_afresh(self):
        b = LostBackoff()
        b.give_up(0)
        b.streaming(12)
        b.lost(22)
        assert b.give_up(22) == 10

    def test_a_users_switch_on_starts_afresh(self):
        b = LostBackoff()
        for t in (0, 10, 30):
            b.give_up(t)
        b.selected()
        assert b.give_up(5) == 10

    def test_losing_what_never_streamed_changes_nothing(self):
        b = LostBackoff()
        b.lost(5)
        assert b.count == 0

    def test_only_the_first_streaming_edge_counts(self):
        b = LostBackoff()
        b.streaming(1)
        b.streaming(5)
        b.lost(11)
        assert b.give_up(11) == 10

    def test_streaming_without_a_loss_is_not_guessed_at(self):
        b = LostBackoff()
        b.give_up(0)
        b.streaming(2)
        assert b.give_up(5) == 20
        assert b.streaming_since == 2
