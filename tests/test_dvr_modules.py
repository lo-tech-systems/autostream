"""Seam tests for the autostream_dvr package boundaries."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

_CORE = str(Path(__file__).resolve().parent.parent / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

from autostream_dvr.apple import dvr_progress, receiver_transport  # noqa: E402
from autostream_dvr.config import parse_buffered_playback  # noqa: E402
from autostream_dvr.controller import DvrNamingRunner  # noqa: E402
from autostream_dvr.manifest import epoch_of, num, track_key, tracks_of  # noqa: E402
from autostream_dvr.model import LoopMode, TrackName  # noqa: E402
from autostream_dvr.naming import TrackNamer  # noqa: E402


def test_manifest_helpers():
    block = {"segments": [{"start_seconds": 10.04}], "epoch": 3}
    assert tracks_of(block) == block["segments"]
    assert tracks_of(None) == [] and tracks_of({"segments": "x"}) == []
    assert track_key(block["segments"][0]) == 10.0
    assert epoch_of(block) == 3 and epoch_of({"epoch": True}) is None
    assert num(True) == 0.0 and num("5") == 0.0 and num(5) == 5.0


def test_apple_block_decisions():
    block = {"enabled": True, "segment_index": 0, "position_seconds": 165.0,
             "segments": [{"start_seconds": 100.0,
                           "refined_start_seconds": 98.0,
                           "duration_seconds": 407.0}]}
    assert receiver_transport("spos", "12.5", block) == ("seek", 110.5)
    assert receiver_transport("paus", None, block) == ("pause", None)
    assert receiver_transport("spos", "1", {**block, "segment_index": 9}) is None
    assert dvr_progress(block, 5940.0) == (67.0, 407.0)
    assert dvr_progress({**block, "enabled": False}, 5940.0) is None


def test_config_parse_defaults_and_clamps():
    cfg = parse_buffered_playback(None)
    assert cfg.enabled is False and cfg.loop_mode == LoopMode.ONCE.value
    assert cfg.auto_clear_seconds is None
    cfg = parse_buffered_playback({"enabled": True, "loop_mode": "bogus",
                                   "max_recorded_silence_seconds": 99,
                                   "auto_clear_seconds": 250})
    assert cfg.enabled is True and cfg.loop_mode == "once"
    assert cfg.max_recorded_silence_seconds == 30.0
    assert cfg.auto_clear_seconds == 300  # nearest step


def test_debug_roundtrip_keeps_names_separate_from_state():
    namer = TrackNamer()
    namer._names[10.0] = TrackName(attempts=2)
    restored = TrackNamer()
    assert restored.debug_import(namer.debug_export())
    assert restored._names[10.0].attempts == 2
    assert restored.debug_import("not json") is False


def test_controller_disabled_block_untouched_and_no_jobs():
    submitted = []
    runner = DvrNamingRunner(
        service_getter=lambda: None, gate=SimpleNamespace(),
        submit=lambda *a: submitted.append(a) or True)
    block = {"enabled": False, "segments": []}
    assert runner.poll(block, client=None) is block
    assert submitted == []
