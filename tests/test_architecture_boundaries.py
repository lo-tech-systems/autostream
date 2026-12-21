"""Ownership boundaries: validated track ID, explicit DVR objects."""
from __future__ import annotations

import math
import sys
from pathlib import Path
from types import SimpleNamespace

_CORE = str(Path(__file__).resolve().parent.parent / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

from autostream_current_track import CurrentTrack  # noqa: E402
from autostream_dvr import apple  # noqa: E402
from autostream_dvr.album import AlbumVoter  # noqa: E402
from autostream_dvr.controller import DvrController  # noqa: E402
from autostream_dvr.debug import DebugState  # noqa: E402
from autostream_dvr.manifest import RecordedManifest  # noqa: E402
from autostream_dvr.naming import TrackNamer  # noqa: E402
from track_id import catalog  # noqa: E402
from track_id.live import LiveTrackAnchor  # noqa: E402
from track_id.models import TrackIdentificationResult  # noqa: E402


def _result(**kwargs):
    return TrackIdentificationResult(
        matched=True, title="Song", artist="Artist", album="Album",
        **kwargs)


def test_result_fields_are_validated_by_producer_type():
    assert _result(offset_s=12, duration_s=180).offset_s == 12.0
    for bad in (math.inf, math.nan, -1.0, True, "12"):
        assert _result(offset_s=bad).offset_s is None
    for bad in (math.inf, math.nan, 29.0, 1801.0, True, "180"):
        assert _result(duration_s=bad).duration_s is None


def test_catalog_with_duration_trusts_validated_duration():
    result = _result(duration_s=180.0)
    assert catalog.with_duration(result) is result
    # An implausible duration was already nulled at construction, so
    # enrichment may fill it rather than trusting the raw value.
    assert _result(duration_s=9999.0).duration_s is None


def test_apple_module_only_translates_receiver_commands():
    assert not hasattr(apple, "CurrentTrack")
    assert not hasattr(apple, "LiveTrackAnchor")
    assert not hasattr(apple, "MIN_TRACK_LENGTH_SECONDS")
    current = CurrentTrack(identity=("live", "1"))
    assert apple.receiver_transport("spos", 10, current) is None


def test_live_anchor_lives_with_track_id():
    anchor = LiveTrackAnchor.from_result(
        _result(offset_s=60.0, duration_s=240.0),
        sample_start_at=100.0, generation=1)
    assert anchor.current(130.0, 1).progress == (90.0, 240.0)
    assert LiveTrackAnchor.from_result(
        _result(offset_s=240.0, duration_s=240.0),
        sample_start_at=100.0, generation=1) is None


def test_namer_composes_manifest_album_and_debug_explicitly():
    manifest = RecordedManifest()
    album = AlbumVoter()
    namer = TrackNamer(manifest, album)
    debug = DebugState(manifest, namer.clear_locked)
    assert namer.manifest is manifest and namer.album is album
    assert not isinstance(namer, (RecordedManifest, AlbumVoter, DebugState))
    assert debug.import_(debug.export())


def test_controller_owns_objects_and_selection():
    controller = DvrController(
        service_getter=lambda: None, gate=SimpleNamespace(),
        submit=lambda *args: True)
    assert controller.namer.manifest is controller.manifest
    assert controller.namer.album is controller.album
    live = CurrentTrack(identity=("live", "1"))
    monitor = SimpleNamespace(live_current_track=lambda: live)
    assert controller.select_current_track(
        monitor, "input1", {"enabled": False}) is live
    assert controller.select_current_track(
        monitor, "input1", {"enabled": True}) is None
