"""DVR-off live track progress from the Shazam offset anchor."""
from __future__ import annotations

import queue
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

_CORE = str(Path(__file__).resolve().parent.parent / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

import autostream_runtime as runtime  # noqa: E402
from autostream_dvr.apple import receiver_transport
from track_id.live import LiveTrackAnchor  # noqa: E402
from track_id.models import TrackIdentificationResult  # noqa: E402


def _result(title="Song", offset=60.0, duration=None, track_id="111"):
    return TrackIdentificationResult(
        matched=True, title=title, artist="Artist", album="Album",
        provider="shazam", track_id=track_id,
        offset_s=offset, duration_s=duration)


def _monitor():
    from autostream_audio_monitor import AudioMonitor
    with patch("autostream_audio_monitor.PersistentNowPlayingCache") as cache, \
            patch("autostream_audio_monitor.get_shared_metadata_publisher",
                  side_effect=lambda path: MagicMock()):
        cache.return_value.get_manual_hint.return_value = None
        mon = AudioMonitor(
            input_index=1, input_device="hw:1,0",
            silence_threshold_dbfs=-50.0, silence_seconds=5,
            fifo_path="/tmp/test_live_track.fifo", owntone_base_url="")
    mon._artwork_cache = SimpleNamespace(get=lambda url: None)
    return mon


def _run_worker(mon, result, sample_start_at):
    svc = SimpleNamespace(
        provider_id="shazam", refresh_seconds=300, retry_seconds=30,
        sample_window_seconds=25,
        analysis_lead_in_seconds=10, snapshot_seconds=15,
        identify=lambda pcm, rate, input_index: result)
    runtime._track_id_service = svc
    token = object()
    mon._ti_inflight_token = token
    assert runtime._track_id_request_gate.acquire(blocking=False)
    mon._ti_worker(b"\x00" * 16000 * 2 * 15, 16000, token,
                   mon._ti_generation, sample_start_at=sample_start_at)


def test_anchor_is_snapshot_time_not_recognition_time():
    anchor = LiveTrackAnchor.from_result(
        _result(duration=240.0), sample_start_at=1000.0, generation=3)
    current = anchor.current(1030.0, generation=3)
    assert current.progress == (90.0, 240.0)
    assert current.metadata.title == "Song"
    assert current.paused is False
    # Scrubbing and skipping are inactive on a live track.
    assert receiver_transport("spos", "10", current) is None
    assert receiver_transport("nitm", None, current) is None
    # Expiry at the catalog length, and stale after a generation move.
    assert anchor.current(1180.0, generation=3) is None
    assert anchor.current(1030.0, generation=4) is None


def test_anchor_rejects_unusable_offset_duration_pairs():
    assert LiveTrackAnchor.from_result(
        _result(offset=None, duration=240.0), 0.0, 1) is None
    assert LiveTrackAnchor.from_result(
        _result(duration=None), 0.0, 1) is None
    assert LiveTrackAnchor.from_result(
        _result(offset=240.0, duration=240.0), 0.0, 1) is None
    assert LiveTrackAnchor.from_result(
        _result(duration=10.0), 0.0, 1) is None


def test_worker_anchors_with_shared_catalog_duration():
    mon = _monitor()
    start = time.time() - 30.0
    with patch("track_id.catalog.lookup_duration_seconds",
               return_value=240.0) as lookup:
        _run_worker(mon, _result(duration=None), start)
    lookup.assert_called_once()
    current = mon.live_current_track(start + 30.0)
    assert current.progress == (90.0, 240.0)
    # Expiry clears the anchor; progress falls back to the session.
    assert mon.live_current_track(start + 180.0) is None
    assert mon._live_track_anchor is None


def test_track_change_and_stale_worker_clear_the_clock():
    mon = _monitor()
    start = time.time()
    _run_worker(mon, _result(duration=240.0), start)
    assert mon.live_current_track(start + 10.0) is not None
    old_generation = mon._ti_generation
    mon._on_possible_track_change(99)
    assert mon.live_current_track(start + 10.0) is None
    # A stale worker from before the track change cannot re-anchor.
    svc = SimpleNamespace(
        provider_id="shazam", refresh_seconds=300, retry_seconds=30,
        sample_window_seconds=25,
        analysis_lead_in_seconds=10, snapshot_seconds=15,
        identify=lambda pcm, rate, input_index: _result(
            title="Other", track_id="222", duration=240.0))
    runtime._track_id_service = svc
    token = object()
    mon._ti_inflight_token = token
    assert runtime._track_id_request_gate.acquire(blocking=False)
    mon._ti_worker(b"\x00" * 100, 16000, token, old_generation,
                   sample_start_at=start)
    assert mon.live_current_track(start + 10.0) is None


def test_same_track_recheck_keeps_anchor_different_track_clears_it():
    mon = _monitor()
    start = time.time()
    _run_worker(mon, _result(duration=240.0), start)
    _run_worker(mon, _result(offset=None, duration=None), start + 60.0)
    assert mon.live_current_track(start + 60.0).progress == (120.0, 240.0)
    _run_worker(mon, _result(title="Other", offset=None, duration=None,
                             track_id="222"), start + 70.0)
    assert mon.live_current_track(start + 70.0) is None


def test_controller_selects_live_only_when_dvr_off():
    from autostream_current_track import CurrentTrack
    from autostream_dvr.controller import DvrController

    live = CurrentTrack(identity=("live", "111"), position=90.0,
                        length=240.0)
    dvr = CurrentTrack(identity=(1, 0.0, "Song"), position=10.0,
                       length=180.0)
    monitor = SimpleNamespace(live_current_track=lambda: live)
    controller = DvrController(
        service_getter=lambda: None, gate=SimpleNamespace(),
        submit=lambda *a: True)
    controller.manifest.current_track = lambda block: dvr
    select = controller.select_current_track
    assert select(monitor, "input1", {"enabled": False}) is live
    assert select(monitor, "input1", {"enabled": True}) is dvr
    controller.manifest.current_track = lambda block: None
    assert select(monitor, "input1", {"enabled": True}) is None
    assert select(monitor, "replay", {"enabled": False}) is None
    assert select(None, "input1", {"enabled": False}) is None


def test_pause_hold_does_not_freeze_live_progress():
    from autostream_nowplaying import (
        OwntoneMetadataPipePublisher, Progress,
    )

    anchor = LiveTrackAnchor.from_result(
        _result(duration=407.0), sample_start_at=95.0, generation=1)
    pub = OwntoneMetadataPipePublisher.__new__(
        OwntoneMetadataPipePublisher)
    pub._enabled = True
    pub._queue = queue.Queue()
    pub._held_artwork = None
    pub._held_lock = threading.Lock()
    pub._session_started_at = 100.0
    pub._progress_sent = None
    # Position 65 at t=100; a speaker pause hold in between does not
    # stop the record, so at t=160 the clock is at 125 and the
    # player's own count already agrees: nothing is resent.
    with patch("autostream_nowplaying.time.monotonic", return_value=100.0):
        pub.update_progress("input1", None, 48000,
                            anchor.current(100.0, generation=1))
    with patch("autostream_nowplaying.time.monotonic", return_value=160.0):
        pub.update_progress("input1", None, 48000,
                            anchor.current(160.0, generation=1))
    sent = []
    while not pub._queue.empty():
        sent.append(pub._queue.get_nowait())
    assert [payload for kind, payload in sent if kind == "progress"] == [
        (Progress(65.0, 407.0), 48000)]
