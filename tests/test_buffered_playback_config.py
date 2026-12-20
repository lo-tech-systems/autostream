"""tests/test_buffered_playback_config.py

Vinyl DVR config: buffered_playback.* parsing/normalisation and the
unified repeat+DVR enable push (set_repeat_enabled(false) disables DVR
in the daemon, so the enables must be driven together, in order).
"""
from __future__ import annotations

import sys
from pathlib import Path

_CORE = str(Path(__file__).resolve().parent.parent / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

import pytest

import autostream_monitor_client as monitor_client
import autostream_monitor_control as monitor_control
from autostream_config import (
    BUFFERED_PLAYBACK_AUTO_CLEAR_STEPS,
    BufferedPlaybackConfig,
    normalize_buffered_playback_auto_clear_seconds,
    normalize_buffered_playback_loop_mode,
    normalize_buffered_playback_max_recorded_silence_seconds,
    parse_config,
)


def test_defaults_when_section_absent():
    assert parse_config({}).buffered_playback == BufferedPlaybackConfig(
        enabled=False, loop_mode="once",
        max_recorded_silence_seconds=3.0,
        auto_clear_seconds=None)


def test_section_parsed():
    cfg = parse_config(
        {"buffered_playback": {"enabled": True, "loop_mode": "repeat_track",
                               "max_recorded_silence_seconds": 7.5,
                               "auto_clear_seconds": None}})
    assert cfg.buffered_playback.enabled is True
    assert cfg.buffered_playback.loop_mode == "repeat_track"
    assert cfg.buffered_playback.max_recorded_silence_seconds == 7.5
    # Explicit null and absent key are both Never (default).
    assert cfg.buffered_playback.auto_clear_seconds is None


def test_bad_loop_mode_and_bad_section_normalise():
    assert normalize_buffered_playback_loop_mode(" Repeat_All ") == "repeat_all"
    assert normalize_buffered_playback_loop_mode(" Repeat_Side ") == "repeat_all"
    assert normalize_buffered_playback_loop_mode("bogus") == "once"
    assert normalize_buffered_playback_loop_mode(None) == "once"
    assert normalize_buffered_playback_max_recorded_silence_seconds(-1) == 0.0
    assert normalize_buffered_playback_max_recorded_silence_seconds(99) == 30.0
    assert normalize_buffered_playback_max_recorded_silence_seconds("x") == 3.0
    cfg = parse_config({"buffered_playback": "yes"})
    assert cfg.buffered_playback == BufferedPlaybackConfig()


def test_auto_clear_normalise_steps_nearest_and_invalid():
    for step in BUFFERED_PLAYBACK_AUTO_CLEAR_STEPS:
        assert normalize_buffered_playback_auto_clear_seconds(step) == step
    assert normalize_buffered_playback_auto_clear_seconds(None) is None
    # Hand-edited in-between values snap to the nearest step.
    assert normalize_buffered_playback_auto_clear_seconds(200) == 180
    assert normalize_buffered_playback_auto_clear_seconds(240) == 180  # tie: lower
    assert normalize_buffered_playback_auto_clear_seconds(250) == 300
    assert normalize_buffered_playback_auto_clear_seconds(30) == 120
    assert normalize_buffered_playback_auto_clear_seconds(99999) == 7200
    # Invalid input falls back to the default (Never).
    for bad in ("never", "x", True, float("nan"), float("inf"), [300]):
        assert normalize_buffered_playback_auto_clear_seconds(bad) is None
    cfg = parse_config({"buffered_playback": {"auto_clear_seconds": 200}})
    assert cfg.buffered_playback.auto_clear_seconds == 180


def test_auto_clear_validator_exact_step_or_null():
    import autostream_live_config as live_config

    validate = live_config._validate_buffered_auto_clear
    assert validate(None) is None
    for step in BUFFERED_PLAYBACK_AUTO_CLEAR_STEPS:
        assert validate(step) == step
    for bad in (240, 0, -120, "300", True, float("nan")):
        with pytest.raises(ValueError):
            validate(bad)
    from autostream_settings_schema import get_field_spec
    spec = get_field_spec("buffered_playback.auto_clear_seconds")
    assert spec is not None
    assert spec.validate is validate
    assert spec.live_fn is live_config._live_buffered_auto_clear
    from webui.browser import api_settings
    assert "buffered_playback.auto_clear_seconds" in api_settings._SETTINGS_FIELDS


class FakeClient:
    def __init__(self, dvr_ok=True):
        self.calls = []
        self.dvr_ok = dvr_ok

    def set_repeat_enabled(self, enabled, codec, target_minutes=None):
        self.calls.append(("repeat", enabled, codec, target_minutes))
        return True

    def set_dvr_enabled(self, enabled, max_recorded_silence_seconds=None,
                        auto_clear_seconds=monitor_client.AUTO_CLEAR_OMITTED):
        self.calls.append(("dvr", enabled, max_recorded_silence_seconds,
                           auto_clear_seconds))
        return self.dvr_ok

    def dvr_loop(self, mode):
        self.calls.append(("loop", mode))
        return {"ok": self.dvr_ok, "loop_mode": mode}


def test_buffered_on_forces_recording_on_first():
    client = FakeClient()
    ok = monitor_control.push_buffer_policy(
        client, repeat_enabled=False, codec="auto", target_minutes=33,
        buffered_enabled=True, loop_mode="repeat_all")
    assert ok is True
    assert client.calls == [
        ("repeat", True, "auto", 33),
        ("dvr", True, None, monitor_client.AUTO_CLEAR_OMITTED),
        ("loop", "repeat_all"),
    ]


def test_buffered_off_disables_dvr_before_repeat_follows_its_setting():
    client = FakeClient()
    ok = monitor_control.push_buffer_policy(
        client, repeat_enabled=True, codec="pcm", target_minutes=80,
        buffered_enabled=False)
    assert ok is True
    assert client.calls == [
        ("dvr", False, None, monitor_client.AUTO_CLEAR_OMITTED),
        ("repeat", True, "pcm", 80)]

    client = FakeClient()
    monitor_control.push_buffer_policy(
        client, repeat_enabled=False, codec="auto", buffered_enabled=False)
    assert client.calls == [
        ("dvr", False, None, monitor_client.AUTO_CLEAR_OMITTED),
        ("repeat", False, "auto", None)]


def test_push_forwards_auto_clear_value_and_never():
    # A number and None (Never) both forward as-is; only omission
    # leaves the daemon's value alone (covered above).
    for value in (300, None):
        client = FakeClient()
        monitor_control.push_buffer_policy(
            client, repeat_enabled=False, codec="auto",
            buffered_enabled=True, auto_clear_seconds=value)
        assert ("dvr", True, None, value) in client.calls


def test_mainline_daemon_rejection_is_reported_not_raised():
    client = FakeClient(dvr_ok=False)
    ok = monitor_control.push_buffer_policy(
        client, repeat_enabled=False, codec="auto", buffered_enabled=True)
    assert ok is False


def test_dvr_status_block_rides_inside_repeat_part():
    import autostream_repeat as repeat
    import autostream_state as state

    # Pre-rename alias from an older daemon; published canonical.
    dvr = {"enabled": True, "state": "paused", "loop_mode": "repeat_side",
           "paused": True, "position_seconds": 42.0,
           "live_edge_seconds": 100.0, "behind_live_seconds": 58.0,
           "segment_index": 1, "segments": [{}, {}]}
    repeat.publish_from_daemon({"enabled": True}, dvr)
    block = state.store().snapshot().repeat.block
    assert block["dvr"]["state"] == "paused"
    assert block["dvr"]["loop_mode"] == "repeat_all"
    assert block["dvr"]["behind_live_seconds"] == 58.0
    # Mainline daemon: no dvr key appears.
    repeat.publish_from_daemon({"enabled": True}, None)
    assert "dvr" not in state.store().snapshot().repeat.block
    repeat.publish_from_daemon(None)


def test_repeat_digest_tracks_dvr_state_not_position():
    from autostream_state import repeat_digest

    base = {"enabled": True, "dvr": {
        "enabled": True, "state": "playing", "loop_mode": "once",
        "paused": False, "segment_index": 0, "segments": [{}],
        "position_seconds": 10.0, "behind_live_seconds": 5.0}}
    moved = {"enabled": True, "dvr": {**base["dvr"],
             "position_seconds": 11.0, "behind_live_seconds": 4.0}}
    paused = {"enabled": True, "dvr": {**base["dvr"],
              "state": "paused", "paused": True}}
    assert repeat_digest(base) == repeat_digest(moved)
    assert repeat_digest(base) != repeat_digest(paused)
