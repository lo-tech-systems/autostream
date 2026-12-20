"""Seam tests for the autostream_dvr package boundaries."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

_CORE = str(Path(__file__).resolve().parent.parent / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

from autostream_dvr.apple import receiver_transport  # noqa: E402
from autostream_dvr.config import parse_buffered_playback  # noqa: E402
from autostream_dvr.controller import DvrController  # noqa: E402
from autostream_dvr.album import AlbumVoter
from autostream_dvr.debug import DebugState
from autostream_dvr.manifest import (
    RecordedManifest, epoch_of, num, track_key, tracks_of,
)  # noqa: E402
from autostream_dvr.model import LoopMode, TrackName  # noqa: E402
from autostream_dvr.naming import TrackNamer  # noqa: E402


def test_manifest_helpers():
    block = {"segments": [{"start_seconds": 10.04}], "epoch": 3}
    assert tracks_of(block) == block["segments"]
    assert tracks_of(None) == [] and tracks_of({"segments": "x"}) == []
    assert track_key(block["segments"][0]) == 10.0
    assert epoch_of(block) == 3 and epoch_of({"epoch": True}) is None
    assert num(True) == 0.0 and num("5") == 0.0 and num(5) == 5.0


def test_manifest_selects_current_track_for_apple():
    manifest = RecordedManifest()
    block = {"enabled": True, "segment_index": 0, "position_seconds": 165.0,
             "live_edge_seconds": 165.0,
             "segments": ({"start_seconds": 100.0, "end_seconds": 507.0,
                           "closed": True},)}
    name = TrackName(duration_s=407.0, refined_start_seconds=98.0)
    name.state = "identified"
    from track_id.models import TrackIdentificationResult
    name.result = TrackIdentificationResult(
        matched=True, title="Song", artist="Artist", album="Album")
    manifest.names[100.0] = name
    current = manifest.current_track(block)
    assert current.metadata.title == "Song"
    assert current.progress == (67.0, 407.0)
    assert receiver_transport("spos", "12.5", current) == ("seek", 110.5)
    assert receiver_transport("paus", None, current) == ("pause", None)
    assert manifest.current_track({**block, "enabled": False}) is None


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
    manifest = RecordedManifest()
    manifest.names[10.0] = TrackName(attempts=2)
    restored_manifest = RecordedManifest()
    restored_namer = TrackNamer(restored_manifest, AlbumVoter())
    debug = DebugState(manifest, lambda: None)
    restored = DebugState(restored_manifest, restored_namer.clear_locked)
    assert restored.import_(debug.export())
    assert restored_manifest.names[10.0].attempts == 2
    assert restored.import_("not json") is False


def test_controller_disabled_block_untouched_and_no_jobs():
    submitted = []
    runner = DvrController(
        service_getter=lambda: None, gate=SimpleNamespace(),
        submit=lambda *a: submitted.append(a) or True)
    block = {"enabled": False, "segments": []}
    assert runner.poll(block, client=None) is block
    assert submitted == []
