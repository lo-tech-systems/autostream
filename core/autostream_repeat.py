"""autostream_repeat.py

The repeat block of the state snapshot, and the ack overlay that keeps it
current between two poll cycles.

The coordinator publishes the daemon's top-level "repeat" status block once
per poll cycle through publish_from_daemon(). A transport or arm command sent
from a request thread (dial, Web UI) returns an ack; apply_repeat_ack()
folds that ack into the block at once, so the answer to "is it replaying" does
not wait for the next cycle. The next cycle's publish overwrites the overlay
with the daemon's own report.

Both paths hold _overlay_lock while they read and publish, so an ack overlaid
on the block it read cannot land after a newer block from the daemon. The
change is delivered to subscribers after the lock is released.
"""
from __future__ import annotations

import copy
import math
import threading
from typing import Optional

import autostream_session_flag as session_flag
import autostream_runtime as runtime
import autostream_session
import autostream_state
from autostream_state import RepeatPart
from autostream_dvr.model import LIVE_EPSILON_SECONDS, canonical_loop_mode_name

_writer = autostream_state.store().claim("repeat", "autostream_repeat")

# Held across read-overlay-publish by both publishers. Taken under no other
# lock; the store's own lock is taken inside it, and nothing is delivered
# while it is held.
_overlay_lock = threading.Lock()

_REPEAT_ACK_COMMANDS = ("repeat_seek", "repeat_stop", "set_repeat_armed")
_REPEAT_ACK_STATES = (
    "idle", "recording", "pending", "hold", "replaying", "fading_out",
)
_DVR_ACK_COMMANDS = ("dvr_transport", "dvr_loop")
_DVR_ACK_STATES = ("live", "playing", "paused", "ended")
_DVR_LIVE_MODES = ("live", "live_waiting", "behind")
# Sequence DVR acks against coordinator status snapshots by generation.
_dvr_ack_generation = 0
_dvr_ack_overlay: Optional[tuple[int, dict]] = None


def dvr_ack_generation() -> int:
    """The DVR ack sequence a coordinator status read starts after."""
    with _overlay_lock:
        return _dvr_ack_generation


def _overlay_repeat_status_from_ack(
    status: dict, ack: dict,
) -> tuple[dict, bool, bool]:
    """Return (overlaid copy of *status*, started, sought) for an accepted ack.

    Pure: *status* is never mutated (the published block may be in a reader's
    hands). started is True when the ack moves the daemon from not replaying
    to replaying; sought is True for a replaying repeat_seek ack.
    """
    new = copy.deepcopy(status)
    replay = new.get("replay")
    if not isinstance(replay, dict):
        replay = {}
        new["replay"] = replay
    was_active = bool(replay.get("active"))
    state = ack["state"]
    command = ack["command"]
    raw_position = ack.get("position_seconds")
    ack_position = (
        float(raw_position)
        if isinstance(raw_position, (int, float)) and not isinstance(raw_position, bool)
        and math.isfinite(raw_position)
        else None
    )

    new["armed"] = bool(ack.get("armed"))

    started = state == "replaying" and not was_active
    if state in ("replaying", "fading_out"):
        replay["active"] = True
        replay["fading_out"] = state == "fading_out"
        if command == "set_repeat_armed":
            # An arm ack carries the engine's current position, which is
            # stale when the arm starts a replay from Hold (that replay
            # always begins at zero) and irrelevant when already replaying.
            if started:
                replay["position_seconds"] = 0.0
        elif ack_position is not None:
            replay["position_seconds"] = ack_position
        if started:
            recording = new.get("recording")
            seconds = recording.get("seconds") if isinstance(recording, dict) else None
            if isinstance(seconds, (int, float)) and not isinstance(seconds, bool):
                # Both are total_bytes / byte_rate in the daemon, so the
                # recording length is the replay length.
                replay["duration_seconds"] = float(seconds)
    elif state in ("hold", "idle"):
        replay["active"] = False
        replay["fading_out"] = False
    # recording / pending: only "armed" can have changed.

    sought = state == "replaying" and command == "repeat_seek"
    return new, started, sought


def _rearm_replay_identification(origin_input: Optional[int], in_session: bool) -> None:
    """Re-arm track identification on the replay origin's monitor.

    Called from apply_repeat_ack on the API thread. in_session is False when
    the ack starts a replay from Hold (the coordinator's session_started
    will publish the session's now-playing) and True for a seek within a
    running replay. Does nothing when the origin monitor is not known.
    """
    if origin_input is None:
        return
    with runtime._monitors_lock:
        target = next(
            (m for m in runtime.all_monitors if m.input_index == origin_input), None)
    if target is not None:
        target.on_replay_seek_accepted(in_session)


def _flag_replay_playing() -> None:
    """Mark the appliance as in use as soon as a replay start is acked, from
    the session state as it is now: a stop that lands between the ack and
    this read leaves the flag removed instead of marking an idle appliance.
    Never raises."""
    session_flag.sync(autostream_state.store().snapshot().session.active)


def apply_repeat_ack(ack: Optional[dict], *, requester: Optional[str] = None) -> Optional[dict]:
    """Fold an accepted transport/arm ack into the published repeat block.

    Called on the API thread by send_live_repeat_transport and
    set_live_repeat_armed_ack, so every entry point (dial, Web UI)
    gets it. *requester* names who asked; the change is published with it and
    with the "repeat" tag, so dials are hinted except the one that asked.
    Returns *ack* unchanged. No-op for None, ok:false, or a shape
    the daemon never produces. The next poll cycle overwrites everything
    written here with the daemon's own report; this only closes the gap
    between the ack and that cycle.

    Identification is re-armed here, at the ack, rather than by bumping the
    daemon's replay track_change_seq on a seek: this runs on the API thread
    so it is immediate, and every seek goes through
    send_live_repeat_transport so it covers every caller. A daemon-side bump
    would only be read on the coordinator's next poll and would re-arm a
    second time for the same seek.
    """
    if not (isinstance(ack, dict) and ack.get("ok")):
        return ack
    if ack.get("state") not in _REPEAT_ACK_STATES:
        return ack
    if ack.get("command") not in _REPEAT_ACK_COMMANDS:
        return ack

    cleared = ack.get("transport_command") in ("clear", "delete") \
        and ack.get("segment_count") == 0 \
        and not isinstance(ack.get("segment_count"), bool)
    origin_input = None
    session_active = False
    with _overlay_lock:
        snapshot = autostream_state.store().snapshot()
        block = snapshot.repeat.block
        origin_input = autostream_state.repeat_recording_origin(block)
        session_active = snapshot.session.active
        # Nothing to overlay (older daemon, or not yet polled), and no
        # recording origin to resolve. No change was published, so there is
        # nothing to deliver.
        if not isinstance(block, dict):
            return ack
        new_block, started, sought = _overlay_repeat_status_from_ack(block, ack)
        pending = _writer.publish(
            RepeatPart(new_block), requester=requester, tags=("repeat",))
    pending.notify()

    if ack["state"] == "replaying":
        # No-op when a session is already active (fading_out is one from the
        # coordinator's view; hold/idle are left to its session_ended path so
        # the OwnTone stop and now-playing end are not skipped).
        autostream_session.note_replay_started()

    if sought or started:
        _rearm_replay_identification(
            autostream_state.repeat_recording_origin(new_block), in_session=not started)
    if started:
        _flag_replay_playing()
    return ack


def _finite_nonnegative(value: object) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) and number >= 0.0 else None


def _overlay_dvr_status_from_ack(status: dict, ack: dict) -> Optional[dict]:
    dvr = status.get("dvr")
    if not isinstance(dvr, dict):
        return None
    position = _finite_nonnegative(ack.get("position_seconds"))
    live_edge = _finite_nonnegative(ack.get("live_edge_seconds"))
    if position is None or live_edge is None:
        return None
    behind = max(0.0, live_edge - position)
    new = copy.deepcopy(status)
    new_dvr = new["dvr"]
    new_dvr.update({
        "state": ack["state"],
        "live_mode": ack.get("live_mode") or "live",
        "loop_mode": canonical_loop_mode_name(ack["loop_mode"]),
        "paused": ack["paused"],
        "position_seconds": position,
        "live_edge_seconds": live_edge,
        "behind_live_seconds": behind,
        "rendering": ack["state"] == "playing" or behind > LIVE_EPSILON_SECONDS,
    })
    if ack.get("transport_command") in ("clear", "delete") \
            and ack.get("segment_count") == 0 \
            and not isinstance(ack.get("segment_count"), bool):
        new_dvr.update({"segments": [], "side_breaks": [],
                        "deleted_ranges": [], "segment_index": -1})
        if isinstance(ack.get("epoch"), int):
            new_dvr["epoch"] = ack["epoch"]
        return new
    segments = new_dvr.get("segments")
    if isinstance(segments, list):
        index = -1
        for i, segment in enumerate(segments):
            if not isinstance(segment, dict):
                continue
            start = _finite_nonnegative(segment.get("start_seconds"))
            end = _finite_nonnegative(segment.get("end_seconds"))
            if start is not None and start <= position and (
                    end is None or end == 0.0 or position < end
                    or i == len(segments) - 1):
                index = i
        new_dvr["segment_index"] = index
    return new


def apply_dvr_ack(ack: Optional[dict], *, requester: Optional[str] = None) -> Optional[dict]:
    """Fold an accepted DVR ack into the published repeat block at once.

    Publish the ack's transport state at once, tagged "ack" for immediate
    stream delivery. Generation sequencing keeps an older status snapshot
    from reverting it.
    """
    global _dvr_ack_generation, _dvr_ack_overlay
    if not (isinstance(ack, dict) and ack.get("ok")):
        return ack
    if ack.get("command") not in _DVR_ACK_COMMANDS:
        return ack
    if ack.get("state") not in _DVR_ACK_STATES:
        return ack
    if canonical_loop_mode_name(ack.get("loop_mode")) is None:
        return ack
    if not isinstance(ack.get("paused"), bool):
        return ack
    if ack.get("live_mode") is not None \
            and ack.get("live_mode") not in _DVR_LIVE_MODES:
        return ack

    cleared = ack.get("transport_command") in ("clear", "delete") \
        and ack.get("segment_count") == 0 \
        and not isinstance(ack.get("segment_count"), bool)
    origin_input = None
    session_active = False
    with _overlay_lock:
        snapshot = autostream_state.store().snapshot()
        block = snapshot.repeat.block
        origin_input = autostream_state.repeat_recording_origin(block)
        session_active = snapshot.session.active
        if not isinstance(block, dict):
            return ack
        new_block = _overlay_dvr_status_from_ack(block, ack)
        if new_block is None:
            return ack
        dvr = new_block["dvr"]
        _dvr_ack_generation += 1
        overlay_keys = ["state", "live_mode", "loop_mode", "paused",
                        "rendering", "position_seconds", "live_edge_seconds",
                        "behind_live_seconds", "segment_index"]
        if cleared:
            overlay_keys += ["segments", "side_breaks", "deleted_ranges",
                             "epoch"]
        _dvr_ack_overlay = (_dvr_ack_generation, {
            key: dvr[key] for key in overlay_keys if key in dvr
        })
        pending = _writer.publish(
            RepeatPart(new_block), requester=requester,
            tags=("repeat", "ack"))
    pending.notify()
    if cleared and origin_input is not None:
        with runtime._monitors_lock:
            target = next((m for m in runtime.all_monitors
                           if m.input_index == origin_input), None)
        if target is not None:
            target.clear_track_identification(
                session_active=session_active)
    return ack


def publish_from_daemon(block: Optional[dict], dvr: Optional[dict] = None,
                        *, ack_generation: Optional[int] = None) -> None:
    """The coordinator's per-cycle repeat block, verbatim from the daemon's
    status. None means the daemon has not reported one (older binary, or not
    yet polled): the feature is then treated as unsupported. The daemon's
    sibling "dvr" block (DVR) rides inside it as block["dvr"], so
    clients read one part; absent on a mainline daemon. *ack_generation*
    is dvr_ack_generation() taken before the status read began; without
    it the snapshot's order against an ack is unknown."""
    if isinstance(block, dict) and isinstance(dvr, dict):
        block = {**block, "dvr": dvr}
    if isinstance(block, dict) and isinstance(block.get("dvr"), dict):
        # Emit the canonical loop name even from an older daemon.
        canonical = canonical_loop_mode_name(block["dvr"].get("loop_mode"))
        if canonical is not None and canonical != block["dvr"].get("loop_mode"):
            block = {**block, "dvr": {**block["dvr"], "loop_mode": canonical}}
    global _dvr_ack_overlay
    with _overlay_lock:
        if _dvr_ack_overlay is not None and isinstance(block, dict):
            generation, overlay = _dvr_ack_overlay
            daemon_dvr = block.get("dvr")
            if not isinstance(daemon_dvr, dict):
                _dvr_ack_overlay = None
            elif ack_generation is not None and ack_generation >= generation:
                _dvr_ack_overlay = None
            else:
                block = {**block, "dvr": {**daemon_dvr, **overlay}}
        pending = _writer.publish(RepeatPart(block if isinstance(block, dict) else None))
    pending.notify()
