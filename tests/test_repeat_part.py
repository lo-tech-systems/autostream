"""tests/test_repeat_part.py

The repeat block as a part of the state snapshot: the coordinator's per-cycle
publish, the ack overlay from a request thread, their ordering, and the
session note that follows an ack, and the tag and requester the ack's change carries.
"""
from __future__ import annotations

import sys
import threading
from pathlib import Path
from unittest.mock import patch

_CORE = str(Path(__file__).resolve().parent.parent / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

import autostream_repeat as repeat
import autostream_state as state


def snap():
    return state.store().snapshot()


def collect():
    seen = []
    state.store().subscribe(seen.append)
    return seen


def block(*, armed=False, replay_active=False, position=0.0, origin_input=1):
    return {
        "enabled": True,
        "armed": armed,
        "recording": {"active": False, "seconds": 120.0, "origin_input": origin_input},
        "replay": {
            "active": replay_active, "fading_out": False,
            "position_seconds": position, "duration_seconds": 120.0 if replay_active else 0.0,
        },
    }


def ack(command="repeat_seek", state_name="replaying", *, armed=True, position=0.0):
    return {"type": "ack", "command": command, "ok": True, "state": state_name,
            "armed": armed, "position_seconds": position}


def apply(a, **kw):
    with patch("autostream_repeat._rearm_replay_identification") as rearm, \
         patch("autostream_repeat._flag_replay_playing") as flag:
        result = repeat.apply_repeat_ack(a, **kw)
    return result, rearm, flag


def test_the_part_starts_without_a_block():
    assert snap().repeat.block is None


def test_the_daemon_block_is_published_verbatim_and_frozen():
    b = block(armed=True)
    repeat.publish_from_daemon(b)
    assert snap().repeat.block == b
    assert isinstance(snap().repeat.block, state.FrozenDict)
    assert snap().repeat.block is not b


def test_a_non_dict_block_publishes_none():
    repeat.publish_from_daemon(block())
    repeat.publish_from_daemon("not-a-dict")
    assert snap().repeat.block is None


def test_a_daemon_block_that_changes_nothing_shown_publishes_no_change():
    repeat.publish_from_daemon(block(replay_active=True, position=5.0))
    seen = collect()
    repeat.publish_from_daemon(block(replay_active=True, position=6.0))
    assert seen == []
    assert snap().repeat.block["replay"]["position_seconds"] == 6.0


def test_armed_dropped_by_the_daemon_publishes_a_change():
    # The monitor disarms itself after a replay keeps failing; the next
    # status block carries armed false, and dials and the WebUI follow it.
    repeat.publish_from_daemon(block(armed=True))
    seen = collect()
    given_up = block(armed=False)
    given_up["replay"].update({"failures": 4, "given_up": True})
    repeat.publish_from_daemon(given_up)
    assert [c.parts for c in seen] == [frozenset({"repeat"})]
    assert snap().repeat.block["armed"] is False
    assert snap().repeat.block["replay"]["given_up"] is True


def test_an_ack_overlay_publishes_one_change_tagged_repeat_with_its_requester():
    repeat.publish_from_daemon(block())
    seen = collect()
    result, rearm, flag = apply(ack("set_repeat_armed", armed=True), requester="dial:abc")
    assert result is not None
    assert [c.parts for c in seen] == [frozenset({"repeat"}), frozenset({"session"})]
    assert seen[0].tags == frozenset({"repeat", "ack"}) and seen[0].requester == "dial:abc"
    assert snap().repeat.block["replay"]["active"] is True
    rearm.assert_called_once_with(1, in_session=False)
    flag.assert_called_once_with()


def test_an_ack_with_no_block_published_changes_nothing():
    seen = collect()
    a = ack()
    result, rearm, flag = apply(a)
    assert result is a
    assert seen == []
    assert snap().repeat.block is None
    rearm.assert_not_called()


def test_a_rejected_or_unknown_ack_changes_nothing():
    repeat.publish_from_daemon(block())
    seen = collect()
    for bad in (dict(ack(), ok=False), dict(ack(), state="bogus"),
                dict(ack(), command="set_log_level"), None):
        apply(bad)
    assert seen == []


def test_a_replaying_ack_notes_the_session_as_replay():
    repeat.publish_from_daemon(block())
    apply(ack("set_repeat_armed"))
    assert snap().session.as_dict() == {"active": True, "source": "replay"}


def test_a_hold_ack_leaves_the_session_alone():
    repeat.publish_from_daemon(block(replay_active=True))
    apply(ack("set_repeat_armed", "hold", armed=False))
    assert snap().session.active is False


def test_a_seek_that_moves_nothing_shown_still_publishes_a_change_tagged_repeat():
    repeat.publish_from_daemon(block(armed=True, replay_active=True, position=5.0))
    state.store().publish_for_tests("session", state.SessionPart(True, "replay"))
    seen = collect()
    _, rearm, flag = apply(ack(position=30.0))
    assert [c.tags for c in seen] == [frozenset({"repeat"})]
    assert snap().repeat.block["replay"]["position_seconds"] == 30.0
    rearm.assert_called_once_with(1, in_session=True)
    flag.assert_not_called()


def test_the_overlay_does_not_mutate_the_published_block():
    repeat.publish_from_daemon(block())
    before = snap().repeat.block
    apply(ack())
    assert before["replay"]["active"] is False
    assert snap().repeat.block is not before


def test_a_daemon_publish_waits_for_an_overlay_in_flight_and_lands_last():
    repeat.publish_from_daemon(block())
    entered = threading.Event()
    release = threading.Event()
    real = repeat._overlay_repeat_status_from_ack

    def slow(status, a):
        entered.set()
        release.wait(5)
        return real(status, a)

    daemon_block = block(armed=False)
    with patch("autostream_repeat._overlay_repeat_status_from_ack", slow), \
         patch("autostream_repeat._rearm_replay_identification"), \
         patch("autostream_repeat._flag_replay_playing"):
        t1 = threading.Thread(target=lambda: repeat.apply_repeat_ack(ack("set_repeat_armed")))
        t1.start()
        assert entered.wait(5)
        t2 = threading.Thread(target=lambda: repeat.publish_from_daemon(daemon_block))
        t2.start()
        t2.join(0.1)
        assert t2.is_alive()
        release.set()
        t1.join(5)
        t2.join(5)
    assert snap().repeat.block == daemon_block


def dvr_block(*, state_name="playing", paused=False, position=80.0):
    b = block()
    b["dvr"] = {
        "enabled": True, "rendering": True, "state": state_name,
        "live_mode": "behind",
        "loop_mode": "once", "paused": paused,
        "position_seconds": position, "live_edge_seconds": 120.0,
        "behind_live_seconds": 120.0 - position, "segment_index": 1,
        "segments": [
            {"start_seconds": 0.0, "end_seconds": 60.0, "closed": True},
            {"start_seconds": 62.0, "end_seconds": 120.0, "closed": False},
        ],
    }
    return b


def dvr_ack(*, state_name="paused", paused=True, position=80.0):
    # Pre-rename alias from the daemon; published canonical.
    return {
        "type": "ack", "command": "dvr_transport", "ok": True,
        "state": state_name, "loop_mode": "repeat_side", "paused": paused,
        "live_mode": "behind",
        "position_seconds": position, "live_edge_seconds": 121.0,
    }


def test_a_dvr_ack_publishes_transport_state_immediately():
    repeat.publish_from_daemon(dvr_block())
    seen = collect()
    result = repeat.apply_dvr_ack(dvr_ack(), requester="web")
    assert result["ok"] is True
    assert [c.parts for c in seen] == [frozenset({"repeat"})]
    assert seen[0].tags == frozenset({"repeat", "ack"})
    assert seen[0].requester == "web"
    dvr = snap().repeat.block["dvr"]
    assert dvr["state"] == "paused"
    assert dvr["paused"] is True
    assert dvr["loop_mode"] == "repeat_all"
    assert dvr["position_seconds"] == 80.0
    assert dvr["behind_live_seconds"] == 41.0
    assert dvr["segment_index"] == 1
    assert dvr["rendering"] is True
    assert dvr["live_mode"] == "behind"


def test_a_same_segment_seek_ack_still_bumps_the_version():
    # A seek within one track moves only the position, which the repeat
    # digest leaves out. The ack must still bump the version: the reply
    # version is what the page sequences its optimistic scrub position
    # against, and a version it has already reached settles (drops) the
    # held position at the next redraw, snapping the bar back.
    repeat.publish_from_daemon(dvr_block(position=80.0))
    before = snap().version
    seen = collect()
    seek = dvr_ack(state_name="playing", paused=False, position=100.0)
    seek["loop_mode"] = "once"
    repeat.apply_dvr_ack(seek, requester="web")
    assert snap().version == before + 1
    assert dict(snap().part_versions)["repeat"] == before + 1
    assert [c.parts for c in seen] == [frozenset({"repeat"})]
    assert snap().repeat.block["dvr"]["position_seconds"] == 100.0


def test_a_stale_daemon_block_does_not_revert_a_seek_ack():
    # A same-track seek changes no state/live-mode/loop/paused field, so
    # a daemon snapshot read before the seek matches the ack on all of
    # them while still carrying the old position. Only the generation
    # orders it against the ack; matching fields must not clear the
    # overlay, or the next repeat poll (equal part version, fast fields
    # merged) snaps the page's scrub bar back to the old position.
    repeat.publish_from_daemon(dvr_block(position=80.0))
    before_ack = repeat.dvr_ack_generation()
    seek = dvr_ack(state_name="playing", paused=False, position=100.0)
    seek["loop_mode"] = "once"
    repeat.apply_dvr_ack(seek, requester="web")
    stale = dvr_block(position=81.0)
    repeat.publish_from_daemon(stale, ack_generation=before_ack)
    assert snap().repeat.block["dvr"]["position_seconds"] == 100.0
    after_ack = repeat.dvr_ack_generation()
    current = dvr_block(position=101.0)
    repeat.publish_from_daemon(current, ack_generation=after_ack)
    assert snap().repeat.block["dvr"]["position_seconds"] == 101.0


def test_a_stale_daemon_block_does_not_revert_a_dvr_ack():
    repeat.publish_from_daemon(dvr_block())
    repeat.apply_dvr_ack(dvr_ack())
    stale = dvr_block(state_name="playing", paused=False, position=81.0)
    stale["dvr"]["loop_mode"] = "once"
    repeat.publish_from_daemon(stale)
    dvr = snap().repeat.block["dvr"]
    assert dvr["state"] == "paused"
    assert dvr["paused"] is True
    assert dvr["loop_mode"] == "repeat_all"
    assert dvr["position_seconds"] == 80.0
    assert dvr["live_edge_seconds"] == 121.0
    current = dvr_block(state_name="paused", paused=True, position=80.0)
    current["dvr"]["loop_mode"] = "repeat_side"
    repeat.publish_from_daemon(current)
    assert snap().repeat.block["dvr"]["state"] == "paused"


def test_a_rejected_or_malformed_dvr_ack_changes_nothing():
    repeat.publish_from_daemon(dvr_block())
    seen = collect()
    for bad in (dict(dvr_ack(), ok=False), dict(dvr_ack(), state="bogus"),
                dict(dvr_ack(), paused="yes"),
                dict(dvr_ack(), live_mode="bogus"),
                dict(dvr_ack(), position_seconds=float("nan")), None):
        assert repeat.apply_dvr_ack(bad) is bad
    assert seen == []


def test_a_daemon_snapshot_read_after_a_dvr_ack_is_authoritative():
    repeat.publish_from_daemon(dvr_block())
    before_ack = repeat.dvr_ack_generation()
    repeat.apply_dvr_ack(dvr_ack())
    stale = dvr_block(state_name="playing", paused=False, position=81.0)
    repeat.publish_from_daemon(stale, ack_generation=before_ack)
    assert snap().repeat.block["dvr"]["paused"] is True
    after_ack = repeat.dvr_ack_generation()
    current = dvr_block(state_name="playing", paused=False, position=82.0)
    repeat.publish_from_daemon(current, ack_generation=after_ack)
    dvr = snap().repeat.block["dvr"]
    assert dvr["paused"] is False
    assert dvr["position_seconds"] == 82.0


def test_dvr_ack_live_epsilon_follows_shared_constant():
    repeat.publish_from_daemon(dvr_block(position=120.75))
    ack = dvr_ack(position=120.75)
    with patch.object(repeat, "LIVE_EPSILON_SECONDS", 0.5):
        repeat.apply_dvr_ack(ack)
    assert snap().repeat.block["dvr"]["rendering"] is False


def test_a_clear_ack_empties_segments_and_clears_nowplaying_immediately():
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    import autostream_runtime as runtime
    repeat.publish_from_daemon(dvr_block(state_name="paused", paused=True))
    state.store().publish_for_tests("session", state.SessionPart(True, "input1"))
    monitor = SimpleNamespace(input_index=1,
                              clear_track_identification=MagicMock())
    old = list(runtime.all_monitors)
    runtime.all_monitors[:] = [monitor]
    try:
        ack = dvr_ack(state_name="live", paused=False, position=195.5)
        ack.update({"transport_command": "clear", "segment_count": 0,
                    "epoch": 4, "live_mode": "live",
                    "live_edge_seconds": 195.5})
        repeat.apply_dvr_ack(ack)
    finally:
        runtime.all_monitors[:] = old
    dvr = snap().repeat.block["dvr"]
    assert list(dvr["segments"]) == []
    assert dvr["segment_index"] == -1
    assert dvr["epoch"] == 4
    monitor.clear_track_identification.assert_called_once_with(
        session_active=True)
