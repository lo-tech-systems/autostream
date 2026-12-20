"""Current-track selection: metadata, progress and scrubbing agree."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

_CORE = str(Path(__file__).resolve().parent.parent / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

from autostream_dvr.apple import receiver_transport  # noqa: E402
from autostream_dvr.album import AlbumVoter
from autostream_dvr.manifest import RecordedManifest
from autostream_dvr.naming import TrackNamer  # noqa: E402
from track_id.models import TrackArtwork, TrackIdentificationResult  # noqa: E402


def _block(segments, *, position, index, live_edge=350.0):
    return {
        "enabled": True, "state": "playing", "paused": False,
        "position_seconds": position, "live_edge_seconds": live_edge,
        "behind_live_seconds": live_edge - position,
        "segment_index": index, "segments": segments, "epoch": 1,
    }


def _seg(start, end, closed=True):
    return {"start_seconds": start, "end_seconds": end, "closed": closed}


def _match(title="Song", offset=10.0, duration=180.0, track_id="111"):
    return TrackIdentificationResult(
        matched=True, title=title, artist="Artist", album="Album",
        artwork=TrackArtwork(url="https://x/y.jpg"), provider="shazam",
        track_id=track_id, offset_s=offset, duration_s=duration)


def _overlap_namer():
    namer = TrackNamer(RecordedManifest(), AlbumVoter())
    segments = [_seg(0, 180), _seg(170, 350, closed=False)]
    jobs = namer.observe(_block(segments, position=350.0, index=1), now=0.0)
    namer.complete(jobs[0], _match(), now=1.0)  # predicted end 180
    for job in jobs[1:]:
        namer.release(job)
    return namer, segments


def test_predicted_overlap_shows_prior_until_predicted_end():
    namer, segments = _overlap_namer()
    current = namer.manifest.current_track(_block(segments, position=175.0, index=1))
    assert current.metadata.title == "Song"
    assert current.progress == (175.0, 180.0)
    assert current.seek_base == 0.0
    assert receiver_transport("spos", "10", current) == ("seek", 10.0)


def test_predicted_overlap_past_end_switches_everything_together():
    namer, segments = _overlap_namer()
    current = namer.manifest.current_track(_block(segments, position=185.0, index=1))
    # The unnamed next track owns metadata, progress and scrubbing;
    # none of them still describes the prior track.
    assert current.metadata is None
    assert current.length is None and current.progress is None
    assert current.position == 15.0
    assert current.seek_base == 170.0
    assert receiver_transport("spos", "10", current) == ("seek", 180.0)


def test_named_next_track_wins_inside_predicted_overlap():
    namer, segments = _overlap_namer()
    job = namer.observe(_block(segments, position=350.0, index=1), now=2.0)[0]
    namer.complete(
        job, _match(title="Next", offset=15.0, duration=200.0,
                    track_id="222"), now=3.0)
    # The recognised start moves the segment boundary to 165.
    moved = [_seg(0, 165), _seg(165, 350, closed=False)]
    current = namer.manifest.current_track(_block(moved, position=175.0, index=1))
    assert current.metadata.title == "Next"
    assert current.progress == (10.0, 200.0)
    assert current.seek_base == 165.0


def test_pending_track_past_predicted_end_is_identifying():
    namer = TrackNamer(RecordedManifest(), AlbumVoter())
    segments = [_seg(3, 200, closed=False)]
    job = namer.observe(
        _block(segments, position=200.0, index=0, live_edge=200.0),
        now=0.0)[0]
    namer.complete(job, _match(offset=12.0), now=1.0)  # predicted end 181
    current = namer.manifest.current_track(
        _block(segments, position=190.0, index=0, live_edge=200.0))
    assert current.metadata is None
    assert current.position == 9.0 and current.length is None
    assert current.seek_base == 181.0


def test_stale_predicted_end_does_not_hijack_earlier_closed_track():
    manifest = RecordedManifest()
    segments = [_seg(711.1, 895.6),
                {**_seg(898.6, 965.1, closed=False),
                 "predicted_end_seconds": 800.0}]
    index, start, _name = manifest.playback_segment(
        _block(segments, position=793.7, index=0, live_edge=965.1))
    assert (index, start) == (0, 711.1)


def test_session_publishes_selection_once_and_restores_live():
    import autostream_session
    from autostream_nowplaying import NowPlayingMetadata

    namer, segments = _overlap_namer()
    published = []
    monitor = SimpleNamespace(
        _current_track_key=None,
        _current_nowplaying=NowPlayingMetadata(
            title="Live Song", artist="Live Artist", album="Live Album"),
        _default_nowplaying_metadata=lambda: NowPlayingMetadata(
            title="Turntable", artist="autostream",
            album="Unknown Album"),
        _artwork_cache=SimpleNamespace(get=lambda url: ("art", url)),
        _nowplaying_publisher=SimpleNamespace(
            publish_refresh=lambda meta: published.append(meta)),
    )
    current = namer.manifest.current_track(_block(segments, position=175.0, index=1))
    autostream_session.publish_current_track(monitor, current)
    autostream_session.publish_current_track(monitor, current)
    assert [m.title for m in published] == ["Song"]

    identifying = namer.manifest.current_track(
        _block(segments, position=185.0, index=1))
    autostream_session.publish_current_track(monitor, identifying)
    assert published[-1].title == "Turntable \u2013 Identifying Track\u2026"

    autostream_session.publish_current_track(monitor, None)
    autostream_session.publish_current_track(monitor, None)
    assert published[-1].title == "Live Song"
    assert len(published) == 3


def test_unknown_track_length_uses_session_progress_fallback():
    from autostream_nowplaying import Progress, session_progress

    namer, segments = _overlap_namer()
    current = namer.manifest.current_track(_block(segments, position=185.0, index=1))
    block = {
        "max_recording_seconds": 4800,
        "recording": {"active": True, "seconds": 65, "origin_input": 1},
        "replay": {"active": False},
    }
    assert session_progress("input1", block, 9.0, current) == \
        Progress(65.0, 4800.0)
    known = namer.manifest.current_track(_block(segments, position=175.0, index=1))
    assert session_progress("input1", block, 9.0, known) == \
        Progress(175.0, 180.0)
