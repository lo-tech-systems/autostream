"""tests/test_dvr_naming.py

Vinyl DVR segment naming core: eligibility (closed / enough programme),
cache, bounded retry with shifted sample window, enrich, delayed
segment lookup, session reset, and the disabled gate. Recognition is
faked; no live Shazam calls.
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

_CORE = str(Path(__file__).resolve().parent.parent / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

from autostream_dvr.album import AlbumVoter  # noqa: E402
from autostream_dvr.debug import DebugState  # noqa: E402
from autostream_dvr.manifest import RecordedManifest  # noqa: E402
from autostream_dvr.naming import MAX_ATTEMPTS, TrackNamer  # noqa: E402


def make_namer(**kwargs):
    return TrackNamer(RecordedManifest(), AlbumVoter(), **kwargs)


def debug_of(namer):
    return DebugState(namer.manifest, namer.clear_locked)
from track_id.models import TrackArtwork, TrackIdentificationResult  # noqa: E402


def block(segments, live_edge=300.0, behind=0.0, index=0, enabled=True,
          epoch=None, **extra):
    b = {
        "enabled": enabled,
        "state": "playing",
        "loop_mode": "once",
        "paused": False,
        "position_seconds": live_edge - behind,
        "live_edge_seconds": live_edge,
        "behind_live_seconds": behind,
        "segment_index": index,
        "segments": segments,
        **extra,
    }
    if epoch is not None:
        b["epoch"] = epoch
    return b


def seg(start, end, closed=True):
    return {"start_seconds": start, "end_seconds": end, "closed": closed}


def match(title="Song", artist="Artist", album="Album", url="https://x/y.jpg"):
    return TrackIdentificationResult(
        matched=True, title=title, artist=artist, album=album,
        artwork=TrackArtwork(url=url), provider="shazam", confidence=0.9)


def no_match():
    return TrackIdentificationResult(matched=False, provider="shazam")


def test_closed_segment_schedules_one_job():
    n = make_namer()
    b = block([seg(0, 180), seg(290, 300, closed=False)])
    jobs = n.observe(b, now=1000.0)
    assert len(jobs) == 1
    assert jobs[0].segment_index == 0
    assert jobs[0].sample_start_seconds == 10.0  # lead-in skipped
    # In flight: next poll schedules nothing new for it.
    assert n.observe(b, now=1001.0) == []


def test_open_segment_waits_for_enough_programme():
    n = make_namer()
    short = block([seg(0, 20, closed=False)], live_edge=20.0)
    assert n.observe(short, now=0.0) == []
    enough = block([seg(0, 30, closed=False)], live_edge=30.0)
    jobs = n.observe(enough, now=1.0)
    assert len(jobs) == 1 and jobs[0].sample_start_seconds == 10.0


def test_short_closed_segment_never_scheduled():
    n = make_namer()
    assert n.observe(block([seg(0, 8)]), now=0.0) == []


def test_identified_name_cached_and_enriched():
    n = make_namer()
    b = block([seg(0, 180)])
    job = n.observe(b, now=0.0)[0]
    n.complete(job, match(), now=1.0)
    # No re-recognition on later polls.
    assert n.observe(b, now=2.0) == []
    enriched = n.manifest.enrich(b)
    s = enriched["segments"][0]
    assert s["name_state"] == "identified"
    assert (s["title"], s["artist"], s["album"]) == ("Song", "Artist", "Album")
    assert s["artwork_url"] == "https://x/y.jpg"
    # Original block untouched.
    assert "title" not in b["segments"][0]


def test_failure_retries_bounded_with_shifted_window():
    n = make_namer()
    b = block([seg(0, 180)])
    now = 0.0
    starts = []
    for _ in range(MAX_ATTEMPTS):
        jobs = n.observe(b, now=now)
        assert len(jobs) == 1
        starts.append(jobs[0].sample_start_seconds)
        n.complete(jobs[0], no_match(), now=now)
        now += 1000.0  # past any backoff
    assert starts == [10.0, 25.0, 40.0]
    # Exhausted: unnamed forever, no more jobs.
    assert n.observe(b, now=now + 100000.0) == []
    assert n.manifest.enrich(b)["segments"][0]["name_state"] == "not_found"


def test_error_backoff_not_immediate():
    n = make_namer()
    b = block([seg(0, 180)])
    job = n.observe(b, now=0.0)[0]
    n.complete(job, RuntimeError("boom"), now=0.0)
    # Mainline error retry delay (TRACK_ID_ERROR_RETRY_SECONDS=30).
    assert n.observe(b, now=29.0) == []
    assert len(n.observe(b, now=31.0)) == 1
    assert n.manifest.enrich(b)["segments"][0]["name_state"] == "error"


def test_delayed_segment_name_only_behind_live():
    n = make_namer()
    b = block([seg(0, 180), seg(182, 300, closed=False)])
    job = n.observe(b, now=0.0)[0]
    n.complete(job, match(), now=1.0)
    # At live edge: live identification owns Now Playing.
    assert n.manifest.delayed_segment_name(block(b["segments"], behind=0.0)) is None
    assert n.manifest.delayed_segment_name(block(b["segments"], behind=2.0)) is None
    # Behind live in the named segment.
    got = n.manifest.delayed_segment_name(block(b["segments"], behind=120.0, index=0))
    assert got is not None and got[0] == 0 and got[1].title == "Song"
    # Behind live in the unnamed open segment: nothing to publish.
    assert n.manifest.delayed_segment_name(
        block(b["segments"], behind=10.0, index=1)) is None


def test_new_session_clears_cache():
    n = make_namer()
    b = block([seg(0, 180)])
    job = n.observe(b, now=0.0)[0]
    n.complete(job, match(), now=1.0)
    # Next side: live edge rewound, segment list restarted.
    b2 = block([seg(0, 60, closed=False)], live_edge=60.0)
    n.observe(b2, now=2.0)
    assert n.manifest.enrich(b2)["segments"][0]["name_state"] == "pending"


def _named_two(epoch=1):
    """Two named segments in epoch *epoch*; returns (namer, block)."""
    n = make_namer()
    b = block([seg(0, 180), seg(182, 362)], live_edge=362.0, epoch=epoch)
    for job in n.observe(b, now=0.0):
        n.complete(job, match(title=f"T{job.segment_index}"), now=1.0)
    assert [s["title"] for s in n.manifest.enrich(b)["segments"]] == ["T0", "T1"]
    return n, b


def test_epoch_change_resets_names():
    n, _ = _named_two(epoch=1)
    # Clear-all / reset: epoch bumps, times may restart at 0; the
    # old names must not stick to the new buffer's segments.
    b2 = block([seg(0, 180), seg(182, 362)], live_edge=362.0, epoch=2)
    jobs = n.observe(b2, now=2.0)
    assert len(jobs) == 2  # both schedulable again
    assert [s["name_state"] for s in n.manifest.enrich(b2)["segments"]] == [
        "pending", "pending"]


def test_eviction_and_clear_before_keep_survivor_names():
    n, _ = _named_two(epoch=1)
    # Capacity eviction / clear-before: first segment dropped, the
    # survivor's index shifts 1 -> 0, its absolute start does not.
    # Same epoch, so no reset despite the shrinking list, and no
    # re-recognition of the survivor.
    b2 = block([seg(182, 362)], live_edge=362.0, epoch=1,
               evicted_tracks=1)
    assert n.observe(b2, now=2.0) == []
    enriched = n.manifest.enrich(b2)["segments"]
    assert [(s["title"], s["name_state"]) for s in enriched] == [
        ("T1", "identified")]
    got = n.manifest.current_segment_name(b2)
    assert got is not None and got[0] == 0 and got[1].title == "T1"


def test_append_after_side_break_keeps_names():
    n, _ = _named_two(epoch=1)
    # Long-gap append: a new side's segment joins at absolute times,
    # existing names untouched, only the new segment schedules.
    b2 = block([seg(0, 180), seg(182, 362), seg(900, 1080)],
               live_edge=1080.0, epoch=1,
               side_breaks=[{"at_seconds": 900.0, "gap_seconds": 538.0}])
    jobs = n.observe(b2, now=2.0)
    assert [j.segment_index for j in jobs] == [2]
    assert [s.get("title") or None for s in n.manifest.enrich(b2)["segments"]] == [
        "T0", "T1", None]


def test_stale_job_completion_after_epoch_change_dropped():
    n = make_namer()
    b = block([seg(0, 180)], live_edge=180.0, epoch=1)
    job = n.observe(b, now=0.0)[0]
    n.observe(block([seg(0, 60, closed=False)], live_edge=60.0, epoch=2),
              now=1.0)
    n.complete(job, match(), now=2.0)
    b2 = block([seg(0, 180)], live_edge=180.0, epoch=2)
    assert n.manifest.enrich(b2)["segments"][0]["name_state"] == "pending"


def test_disabled_gate_is_mainline_identical():
    n = make_namer()
    b = block([seg(0, 180)], enabled=False)
    assert n.observe(b, now=0.0) == []
    assert n.manifest.enrich(b) is b
    assert n.manifest.delayed_segment_name({**b, "behind_live_seconds": 100.0}) is None
    assert n.observe(None, now=0.0) == []
    assert n.manifest.enrich(None) is None


class FakeGate:
    def __init__(self, ok=True):
        self.ok = ok
        self.acquired = 0
        self.released = 0

    def acquire(self, timeout=None):
        self.acquired += 1
        return self.ok

    def release(self):
        self.released += 1


class FakeService:
    # Mainline recipe knobs, as on the real service.
    analysis_lead_in_seconds = 10
    snapshot_seconds = 15
    retry_seconds = 5
    refresh_seconds = 180

    def __init__(self, result):
        self.result = result
        self.calls = []

    def identify(self, pcm, rate, *, input_index):
        self.calls.append((len(pcm), rate, input_index))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class FakeClient:
    def __init__(self, snapshot):
        self.snapshot = snapshot
        self.calls = []

    def get_dvr_segment_snapshot(self, start, max_seconds=20):
        self.calls.append((start, max_seconds))
        return self.snapshot


def make_runner(service, gate=None):
    from autostream_dvr.controller import DvrController
    submitted = []

    def submit(key, fn, *args):
        submitted.append(key)
        fn(*args)  # run inline: deterministic tests
        return True

    runner = DvrController(
        service_getter=lambda: service, gate=gate or FakeGate(),
        submit=submit, clock=lambda: 1000.0)
    return runner, submitted


def test_runner_recognizes_and_enriches():
    svc = FakeService(match())
    gate = FakeGate()
    runner, submitted = make_runner(svc, gate)
    client = FakeClient((b"\x00\x01" * 16000 * 15, 16000))
    artwork = SimpleNamespace(got=[], get=lambda url: artwork.got.append(url))
    enriched = runner.poll(block([seg(0, 180)]), client,
                           origin_input=1, artwork_cache=artwork)
    assert client.calls == [(10.0, 15)]
    assert svc.calls and svc.calls[0][1:] == (16000, 1)
    assert gate.acquired == gate.released == 1
    assert artwork.got == ["https://x/y.jpg"]  # prefetched on worker
    # Name lands in cache; next poll enriches and schedules nothing.
    enriched = runner.poll(block([seg(0, 180)]), client, origin_input=1)
    assert enriched["segments"][0]["title"] == "Song"
    assert len(client.calls) == 1


def test_runner_transient_snapshot_failure_burns_no_attempt():
    svc = FakeService(match())
    runner, _ = make_runner(svc)
    b = block([seg(0, 180)])
    runner.poll(b, FakeClient(None))          # daemon unreachable
    assert svc.calls == []
    client = FakeClient((b"\x00\x01" * 16000 * 15, 16000))
    runner.poll(b, client)                    # retried next poll
    assert len(svc.calls) == 1


def test_runner_no_service_schedules_nothing():
    runner, _ = make_runner(None)
    client = FakeClient((b"x" * 100, 16000))
    enriched = runner.poll(block([seg(0, 180)]), client)
    assert client.calls == []
    assert enriched["segments"][0]["name_state"] == "pending"


def test_runner_provider_error_is_bounded_outcome():
    svc = FakeService(RuntimeError("shazam down"))
    runner, _ = make_runner(svc)
    client = FakeClient((b"\x00\x01" * 16000 * 15, 16000))
    enriched = runner.poll(block([seg(0, 180)]), client)
    assert enriched["segments"][0]["name_state"] == "error"


def test_runner_disabled_block_untouched():
    svc = FakeService(match())
    runner, submitted = make_runner(svc)
    b = block([seg(0, 180)], enabled=False)
    assert runner.poll(b, FakeClient((b"x", 16000))) is b
    assert submitted == [] and svc.calls == []


def _publish_monitor(published):
    from autostream_nowplaying import NowPlayingMetadata
    return SimpleNamespace(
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


def _publish_current(monitor, namer, b):
    import autostream_session
    autostream_session.publish_current_track(monitor, namer.manifest.current_track(b))


def test_delayed_nowplaying_publish_and_restore():
    import autostream_session

    published = []
    monitor = _publish_monitor(published)
    namer = make_namer()
    b = block([seg(0, 180), seg(182, 300, closed=False)])
    jobs = namer.observe(b, now=0.0)
    namer.complete(jobs[0], match(), now=1.0)
    for extra in jobs[1:]:
        namer.release(extra)

    # Named current segment publishes at the live edge too: live ID
    # only refreshes on a monitor gap / ~300 s timer, so a short gap
    # otherwise leaves the tile stale (2026-12-10 regression).
    _publish_current(
        monitor, namer, block(b["segments"], behind=0.0, index=0))
    _publish_current(
        monitor, namer, block(b["segments"], behind=0.0, index=0))
    assert len(published) == 1
    assert published[0].title == "Song" and published[0].artist == "Artist"
    assert published[0].artwork == ("art", "https://x/y.jpg")
    # Behind live in same named segment: no duplicate publish.
    _publish_current(
        monitor, namer, block(b["segments"], behind=90.0, index=0))
    assert len(published) == 1
    # Behind live in the unnamed next segment: the identifying
    # listing replaces the previous track at once (no sticking, no
    # live bundle), once per segment.
    _publish_current(
        monitor, namer, block(b["segments"], behind=90.0, index=1))
    _publish_current(
        monitor, namer, block(b["segments"], behind=80.0, index=1))
    assert len(published) == 2
    assert published[1].title == "Turntable \u2013 Identifying Track\u2026"
    assert published[1].artist == "autostream"
    assert monitor._current_track_key is not None  # live suppressed
    # Naming lands for that segment: republish with the name.
    job = namer.observe(b, now=2.0)[0]
    namer.complete(job, match(title="Next Song"), now=3.0)
    _publish_current(
        monitor, namer, block(b["segments"], behind=80.0, index=1))
    assert len(published) == 3 and published[2].title == "Next Song"
    # DVR off: live bundle restored once, then no-op (mainline).
    _publish_current(
        monitor, namer,
        block(b["segments"], behind=0.0, index=0, enabled=False))
    assert len(published) == 4 and published[3].title == "Live Song"
    _publish_current(
        monitor, namer,
        block(b["segments"], behind=0.0, index=0, enabled=False))
    assert len(published) == 4


def test_nowplaying_identifying_at_live_edge_and_past_predicted():
    import autostream_session

    published = []
    monitor = _publish_monitor(published)
    namer = make_namer()
    # No segment yet (session start): nothing published.
    _publish_current(
        monitor, namer, block([], live_edge=0.0, index=-1))
    assert published == []
    # Live edge in an unnamed segment past a boundary: identifying,
    # not the stale live bundle.
    b = block([seg(0, 180), seg(182, 300, closed=False)],
              live_edge=300.0, index=1)
    _publish_current(monitor, namer, b)
    assert len(published) == 1
    assert "Identifying Track" in published[0].title
    # Past the named segment's predicted end with programme
    # continuing: the pending virtual track identifies at once, and
    # crossing back before the predicted end restores the name.
    namer2 = make_namer()
    published2 = []
    monitor2 = _publish_monitor(published2)
    b2 = block([seg(3, 200, closed=False)], live_edge=200.0, index=0)
    job = namer2.observe(b2, now=0.0)[0]
    namer2.complete(job, match2(), now=1.0)  # predicted end 181
    _publish_current(
        monitor2, namer2,
        block(b2["segments"], live_edge=190.0, behind=0.0, index=0))
    assert len(published2) == 1
    assert "Identifying Track" in published2[0].title
    _publish_current(
        monitor2, namer2,
        block(b2["segments"], live_edge=190.0, behind=60.0, index=0))
    assert len(published2) == 2 and published2[1].title == "Song"
    # In the gap before an unnamed segment (index -1): identifying
    # for the next track, not the previous name.
    _publish_current(
        monitor2, namer2,
        block([seg(0, 180), seg(182, 300, closed=False)],
              live_edge=300.0, behind=119.0, index=-1))
    assert len(published2) == 3
    assert "Identifying Track" in published2[2].title


def test_enrich_gap_suppressed_across_deleted_range():
    n, _ = _named_two(epoch=1)
    # Middle track deleted: neighbours keep names/starts, and the
    # hole is not reported as a heard gap.
    b = block([seg(0, 180), seg(364, 544)], live_edge=544.0, epoch=1,
              deleted_ranges=[{"start_seconds": 182.0,
                               "end_seconds": 362.0}])
    first = n.manifest.enrich(b)["segments"][0]
    assert first["gap_seconds"] is None
    assert first["title"] == "T0"

def match2(title="Song", track_id="111", offset=12.0, duration=180.0):
    return TrackIdentificationResult(
        matched=True, title=title, artist="Artist", album="Album",
        artwork=TrackArtwork(url="https://x/y.jpg"), provider="shazam",
        confidence=0.9, track_id=track_id, offset_s=offset,
        duration_s=duration)


def test_offset_refines_start_and_predicts_end():
    n = make_namer()
    b = block([seg(3, 100, closed=False)], live_edge=100.0)
    jobs = n.observe(b, now=0.0)
    assert len(jobs) == 1
    # Sample at 13s (3+10 lead-in), offset 12 -> refined start 1s,
    # predicted end 1 + 180 = 181.
    n.complete(jobs[0], match2(), now=1.0)
    enriched = n.manifest.enrich(b)
    s = enriched["segments"][0]
    assert s["refined_start_seconds"] == 1.0
    assert s["predicted_end_seconds"] == 181.0
    assert s["duration_seconds"] == 180.0
    assert s["track_id"] == "111"


def test_implausible_offset_ignored():
    n = make_namer()
    b = block([seg(3, 100, closed=False)], live_edge=100.0)
    jobs = n.observe(b, now=0.0)
    n.complete(jobs[0], match2(offset=900.0), now=1.0)
    s = n.manifest.enrich(b)["segments"][0]
    assert s["refined_start_seconds"] is None
    # Prediction falls back to gap start + duration.
    assert s["predicted_end_seconds"] == 183.0


def _named_open_segment():
    n = make_namer()
    b = block([seg(3, 100, closed=False)], live_edge=100.0)
    jobs = n.observe(b, now=0.0)
    n.complete(jobs[0], match2(), now=1.0)
    return n


def test_probe_scheduled_past_predicted_end_without_gap():
    n = _named_open_segment()
    # Mainline recipe at the predicted end (181): sample starts at
    # 181 + lead-in 10, runs snapshot 15, fires once fully recorded
    # at 181 + 25 = 206.
    assert n.observe(block([seg(3, 205, closed=False)], live_edge=205.0),
                     now=2.0) == []
    jobs = n.observe(block([seg(3, 206, closed=False)], live_edge=206.0),
                     now=3.0)
    assert len(jobs) == 1 and jobs[0].probe
    assert jobs[0].boundary_seconds == 181.0
    assert jobs[0].sample_start_seconds == 191.0
    assert jobs[0].sample_seconds == 15


def test_probe_no_match_retries_soon_with_shifted_sample():
    n = _named_open_segment()
    jobs = n.observe(block([seg(3, 206, closed=False)], live_edge=206.0),
                     now=3.0)
    n.complete(jobs[0], no_match(), now=4.0)
    # Mainline retry delay (5 s); retry sample shifts one snapshot
    # later (191 + 15) and fires once that sample is recorded (221).
    assert n.observe(block([seg(3, 220, closed=False)], live_edge=220.0),
                     now=100.0) == []
    jobs = n.observe(block([seg(3, 221, closed=False)], live_edge=221.0),
                     now=101.0)
    assert len(jobs) == 1 and jobs[0].probe
    assert jobs[0].sample_start_seconds == 206.0


def test_probe_new_track_splits_at_predicted_end():
    n = _named_open_segment()
    jobs = n.observe(block([seg(3, 206, closed=False)], live_edge=206.0),
                     now=3.0)
    n.complete(jobs[0], match2(title="Next", track_id="222", offset=15.0),
               now=4.0)
    # Split at the predicted end, then reconcile to the recognised
    # start: sample 191, offset 15 -> refined start 176.
    assert n.take_pending_boundaries() == [(None, 181.0), (181.0, 176.0)]
    assert n.take_pending_boundaries() == []
    # Probe-confirmed switch is queued so the coordinator can reset
    # the live periodic re-check timer; drained exactly once.
    switches = n.take_pending_predicted_switches()
    assert [r.title for r in switches] == ["Next"]
    assert n.take_pending_predicted_switches() == []
    # Name cached under the moved segment key (index 1, start 176).
    b = block([seg(3, 176), seg(176, 200, closed=False)], live_edge=200.0)
    enriched = n.manifest.enrich(b)
    assert enriched["segments"][1]["title"] == "Next"
    # Sample at 191 (boundary + lead-in), offset 15 -> refined start
    # 176, predicted end 176 + 180.
    assert enriched["segments"][1]["predicted_end_seconds"] == 356.0


def test_probe_same_track_extends_prediction():
    n = _named_open_segment()
    jobs = n.observe(block([seg(3, 206, closed=False)], live_edge=206.0),
                     now=3.0)
    n.complete(jobs[0], match2(), now=4.0)  # same track id
    assert n.take_pending_boundaries() == []
    assert n.take_pending_predicted_switches() == []
    s = n.manifest.enrich(block([seg(3, 206, closed=False)], live_edge=206.0))
    # Extended by one recipe cycle (lead-in + snapshot = 25).
    assert s["segments"][0]["predicted_end_seconds"] == 206.0


def test_probe_not_scheduled_when_gap_segment_exists():
    n = _named_open_segment()
    b = block([seg(3, 183), seg(187, 220, closed=False)], live_edge=220.0)
    jobs = n.observe(b, now=5.0)
    assert all(not j.probe for j in jobs)


def test_probe_closed_segment_tail_with_following_segment():
    # Pause closed the segment far past its predicted end and the
    # next side already opened a segment: the unidentified tail
    # inside the closed segment is still probed, not dropped.
    n = _named_open_segment()  # predicted end 181
    b = block([seg(3, 640), seg(643, 700, closed=False)], live_edge=700.0)
    jobs = [j for j in n.observe(b, now=5.0) if j.probe]
    assert len(jobs) == 1
    assert jobs[0].boundary_seconds == 181.0
    assert jobs[0].sample_start_seconds == 191.0


def test_probe_same_track_after_prior_rekeyed_does_not_split():
    # Boundary move rekeys the prior name while a probe is in
    # flight; the probe result is still the same track and must
    # extend the prediction, not split the segment.
    n = _named_open_segment()  # Song, predicted end 181
    jobs = n.observe(block([seg(3, 300, closed=False)], live_edge=300.0),
                     now=3.0)
    probe = [j for j in jobs if j.probe][0]
    name = n.manifest.names.pop(3.0)
    n.manifest.names[10.0] = name
    n.complete(probe, match2(), now=4.0)  # same track id/title
    assert n.take_pending_boundaries() == []
    assert name.predicted_end_seconds > 181.0


def test_adjacent_same_track_segments_merge():
    # False probe splits leave adjacent segments with the same
    # identity; observe queues a merge healing them.
    n = make_namer()
    b = block([seg(0, 180), seg(180, 400, closed=False)], live_edge=400.0)
    jobs = n.observe(b, now=0.0)
    for job in jobs:
        n.complete(job, match2(), now=1.0)
    n.observe(b, now=2.0)
    assert n.take_pending_merges() != []


def test_probe_rearms_at_refresh_cadence_after_quick_attempts():
    # Three quick no-matches (long intro) must not miss the song
    # forever: probing resumes at the sanity refresh cadence with
    # the sample shifted deeper into the track.
    n = _named_open_segment()
    n.configure(n.lead_in_seconds, n.snapshot_seconds, n.retry_seconds,
                refresh_seconds=180)
    now = 3.0
    live = 206.0
    for _ in range(3):
        jobs = n.observe(block([seg(3, live, closed=False)],
                               live_edge=live), now=now)
        assert len(jobs) == 1 and jobs[0].probe
        n.complete(jobs[0], no_match(), now=now)
        now += 10.0
        live += 15.0
    # Quick attempts exhausted: quiet until the refresh cadence.
    assert n.observe(block([seg(3, 400, closed=False)], live_edge=400.0),
                     now=now + 100.0) == []
    jobs = n.observe(block([seg(3, 400, closed=False)], live_edge=400.0),
                     now=now + 200.0)
    assert len(jobs) == 1 and jobs[0].probe
    assert jobs[0].sample_start_seconds == 191.0 + 3 * 15.0


def test_mid_track_start_offset_and_duration_accepted():
    # Stream started far into Schism: segment start is stream start,
    # sample at recording t=35, offset 300, catalog duration 407.
    # Refined start is before the recording (partial segment) and must
    # still be accepted: predicted end = 35 + (407 - 300) = 142.
    n = make_namer()
    b = block([seg(25, 60, closed=False)], live_edge=60.0)
    jobs = n.observe(b, now=0.0)
    assert len(jobs) == 1
    assert jobs[0].sample_start_seconds == 35.0
    n.complete(jobs[0], match2(title="Schism", offset=300.0, duration=407.0),
               now=1.0)
    s = n.manifest.enrich(b)["segments"][0]
    assert s["duration_seconds"] == 407.0
    assert s["refined_start_seconds"] == -265.0
    assert s["predicted_end_seconds"] == 142.0
    assert s["offset_seconds"] == 300.0
    assert s["sample_start_seconds"] == 35.0


def test_offset_beyond_duration_rejected():
    n = make_namer()
    b = block([seg(25, 60, closed=False)], live_edge=60.0)
    jobs = n.observe(b, now=0.0)
    n.complete(jobs[0], match2(offset=500.0, duration=407.0), now=1.0)
    s = n.manifest.enrich(b)["segments"][0]
    assert s["refined_start_seconds"] is None


def test_end_of_track_start_offset_kept_without_duration():
    # Started towards the end of Schism and catalog duration was
    # unavailable: offset must still be kept for position display
    # instead of being discarded with the missing duration.
    n = make_namer()
    b = block([seg(0, 60, closed=False)], live_edge=60.0)
    jobs = n.observe(b, now=0.0)
    assert jobs[0].sample_start_seconds == 10.0
    n.complete(jobs[0], match2(title="Schism", offset=360.0,
                               duration=None), now=1.0)
    s = n.manifest.enrich(b)["segments"][0]
    assert s["offset_seconds"] == 360.0
    assert s["sample_start_seconds"] == 10.0
    assert s["refined_start_seconds"] == -350.0
    assert s["duration_seconds"] is None
    assert s["predicted_end_seconds"] is None


def test_custom_knobs_respected():
    # Non-default mainline knobs govern segment and probe sampling.
    n = make_namer(lead_in_seconds=4, snapshot_seconds=6,
                        retry_seconds=7)
    b = block([seg(0, 12, closed=False)], live_edge=12.0)
    jobs = n.observe(b, now=0.0)
    assert len(jobs) == 1
    assert jobs[0].sample_start_seconds == 4.0
    assert jobs[0].sample_seconds == 6
    n.complete(jobs[0], match2(offset=4.0, duration=100.0), now=1.0)
    # Predicted end 100; probe sample 104..110, fires at 110.
    assert n.observe(block([seg(0, 109, closed=False)], live_edge=109.0),
                     now=2.0) == []
    jobs = n.observe(block([seg(0, 110, closed=False)], live_edge=110.0),
                     now=3.0)
    assert len(jobs) == 1 and jobs[0].probe
    assert jobs[0].sample_start_seconds == 104.0
    assert jobs[0].sample_seconds == 6


def test_runner_adopts_service_knobs_live():
    svc = FakeService(match())
    svc.analysis_lead_in_seconds = 4
    svc.snapshot_seconds = 6
    runner, _ = make_runner(svc)
    client = FakeClient((b"\x00\x01" * 16000 * 6, 16000))
    runner.poll(block([seg(0, 60)]), client)
    assert client.calls == [(4.0, 6)]


def test_rate_limit_uses_mainline_backoff():
    from track_id.models import TrackIDRateLimitedError
    n = make_namer()
    b = block([seg(0, 180)])
    job = n.observe(b, now=0.0)[0]
    n.complete(job, TrackIDRateLimitedError("slow down"), now=0.0)
    # TRACK_ID_RATE_LIMIT_BACKOFF_SECONDS, not retry_seconds.
    assert n.observe(b, now=119.0) == []
    assert len(n.observe(b, now=121.0)) == 1


def test_boundary_moves_to_recognised_start():
    # Lose Control case: boundary forced at prior predicted end 77.6,
    # recognition offset puts the true start at 71.9.
    n = make_namer()
    b = block([seg(0, 77.6), seg(77.6, 200, closed=False)], live_edge=200.0)
    jobs = n.observe(b, now=0.0)
    job = [j for j in jobs if j.segment_index == 1][0]
    # Sample at 77.6 + lead-in 10 = 87.6; offset 15.7 -> start 71.9.
    n.complete(job, match2(title="Lose Control", offset=15.7, duration=210.0),
               now=1.0)
    assert n.take_pending_boundaries() == [(77.6, 71.9)]
    # Name follows the moved start; restart seeks there, display 0:00.
    moved = block([seg(0, 71.9), seg(71.9, 200, closed=False)],
                  live_edge=200.0)
    assert n.manifest.enrich(moved)["segments"][1]["title"] == "Lose Control"


def test_boundary_move_rejected_rekeys_name():
    n = make_namer()
    b = block([seg(0, 77.6), seg(77.6, 200, closed=False)], live_edge=200.0)
    job = [j for j in n.observe(b, now=0.0) if j.segment_index == 1][0]
    n.complete(job, match2(offset=15.7, duration=210.0), now=1.0)
    assert n.take_pending_boundaries() == [(77.6, 71.9)]
    n.boundary_rejected(77.6, 71.9)
    assert n.manifest.enrich(b)["segments"][1]["title"] == "Song"


def test_large_boundary_disagreement_kept():
    # Refined start 60 s before the boundary: partial/segue or bad
    # offset, beyond the refined-start tolerance. Keep the boundary.
    n = make_namer()
    b = block([seg(0, 100), seg(100, 300, closed=False)], live_edge=300.0)
    job = [j for j in n.observe(b, now=0.0) if j.segment_index == 1][0]
    # Sample 110, offset 70 -> refined 40, delta -60.
    n.complete(job, match2(offset=70.0, duration=210.0), now=1.0)
    assert n.take_pending_boundaries() == []
    assert n.manifest.enrich(b)["segments"][1]["title"] == "Song"


def test_first_segment_partial_start_never_moves():
    n = make_namer()
    b = block([seg(25, 60, closed=False)], live_edge=60.0)
    job = n.observe(b, now=0.0)[0]
    n.complete(job, match2(title="Schism", offset=300.0, duration=407.0),
               now=1.0)
    assert n.take_pending_boundaries() == []


def test_heard_gap_wins_over_offset_and_displays():
    # Silence heard 100 -> 102.5. Recognition offset would place the
    # start at 97, but a heard gap is placement evidence: no move.
    n = make_namer()
    b = block([seg(0, 100), seg(102.5, 300, closed=False)], live_edge=300.0)
    job = [j for j in n.observe(b, now=0.0) if j.segment_index == 1][0]
    assert job.heard_gap_seconds == 2.5
    n.complete(job, match2(offset=15.5, duration=210.0), now=1.0)
    assert n.take_pending_boundaries() == []
    first = n.manifest.enrich(b)["segments"][0]
    # Prior track has no predicted end; heard gap still shown.
    assert first["gap_seconds"] == 2.5
    assert first["gap_source"] == "heard"


def test_overlap_gap_negative_from_predicted_and_refined():
    n = make_namer()
    b = block([seg(0, 77.6), seg(77.6, 200, closed=False)], live_edge=200.0)
    jobs = n.observe(b, now=0.0)
    n.complete([j for j in jobs if j.segment_index == 0][0],
               match2(title="Schism", offset=10.0, duration=77.6), now=1.0)
    n.complete([j for j in jobs if j.segment_index == 1][0],
               match2(title="Lose Control", offset=15.7, duration=210.0),
               now=1.0)
    assert n.take_pending_boundaries() == [(77.6, 71.9)]
    moved = block([seg(0, 71.9), seg(71.9, 200, closed=False)],
                  live_edge=200.0)
    first = n.manifest.enrich(moved)["segments"][0]
    assert first["gap_seconds"] == -5.7
    assert first["gap_source"] == "predicted"


def test_gap_omitted_without_evidence():
    n = make_namer()
    b = block([seg(0, 100), seg(100, 300, closed=False)], live_edge=300.0)
    first = n.manifest.enrich(b)["segments"][0]
    assert first["gap_seconds"] is None
    assert first["gap_source"] is None


def test_republish_clears_dvr_nowplaying_dedupe():
    import autostream_session

    published = []
    monitor = _publish_monitor(published)
    monitor._nowplaying_publisher.resend_progress = lambda: None
    namer = make_namer()
    b = block([seg(0, 180), seg(182, 300, closed=False)])
    jobs = namer.observe(b, now=0.0)
    namer.complete(jobs[0], match(), now=1.0)
    for extra in jobs[1:]:
        namer.release(extra)
    _publish_current(
        monitor, namer, block(b["segments"], behind=0.0, index=0))
    assert len(published) == 1 and published[0].title == "Song"
    # Speaker re-enabled after a dropout: the DVR segment re-sends
    # even though its dedupe key was already recorded while output
    # was dropped, without interleaving the live bundle (flashing).
    monitor._nowplaying_publisher.forget_last_refresh = lambda: None
    autostream_session.republish_current_nowplaying(monitor, True)
    _publish_current(
        monitor, namer, block(b["segments"], behind=0.0, index=0))
    assert [m.title for m in published] == ["Song", "Song"]


# ── album-consistency voting ─────────────────────────────────────────

def _album_track(title, duration, album, artist="Artist",
                 url="https://x/studio.jpg"):
    return {"title": title, "artist": artist, "album": album,
            "duration_s": duration, "artwork_url": url}


def _named_namer(specs):
    """specs: [(start, end, title, album, duration_s)] closed segments
    recognised accordingly; returns (namer, block)."""
    import dataclasses
    n = make_namer()
    segments = [seg(start, end) for start, end, *_ in specs]
    b = block(segments, live_edge=specs[-1][1])
    jobs = n.observe(b, now=0.0)
    assert len(jobs) == len(specs)
    for job, (_s, _e, title, album, duration) in zip(jobs, specs):
        result = dataclasses.replace(
            match(title=title, album=album), duration_s=duration)
        n.complete(job, result, now=1.0)
    n.observe(b, now=2.0)  # programme spans recorded for voting
    return n, b


def test_album_vote_corrects_live_outlier_retroactively():
    n, b = _named_namer([
        (0, 180, "One", "Studio", 180.0),
        (182, 382, "Two", "Studio", 200.0),
        (384, 604, "Three", "Live Album", 300.0),
    ])
    assert set(n.album.pending_lookups(n.manifest)) == {
        ("Artist", "Studio"), ("Artist", "Live Album")}
    n.album.record_tracklist(n.manifest, "Artist", "Studio", [
        _album_track("One", 180.0, "Studio"),
        _album_track("Two", 200.0, "Studio"),
        _album_track("Three", 220.0, "Studio"),
    ])
    n.album.record_tracklist(n.manifest, "Artist", "Live Album", [
        _album_track("Three", 300.0, "Live Album",
                     url="https://x/live.jpg"),
        _album_track("Encore", 240.0, "Live Album",
                     url="https://x/live.jpg"),
    ])
    enriched = n.manifest.enrich(b)["segments"]
    # Outlier adopted the studio album, artwork and duration; title
    # and artist unchanged, predicted end recomputed.
    assert enriched[2]["album"] == "Studio"
    assert enriched[2]["artwork_url"] == "https://x/studio.jpg"
    assert enriched[2]["duration_seconds"] == 220.0
    assert enriched[2]["predicted_end_seconds"] == 604.0
    assert enriched[2]["title"] == "Three"
    assert enriched[0]["album"] == "Studio"


def test_album_vote_shuffle_no_change():
    n, b = _named_namer([
        (0, 180, "One", "Album A", 180.0),
        (182, 382, "Two", "Album B", 200.0),
    ])
    n.album.record_tracklist(n.manifest, "Artist", "Album A", [
        _album_track("One", 180.0, "Album A")])
    n.album.record_tracklist(n.manifest, "Artist", "Album B", [
        _album_track("Two", 200.0, "Album B")])
    enriched = n.manifest.enrich(b)["segments"]
    assert [s["album"] for s in enriched] == ["Album A", "Album B"]


def test_album_vote_tie_keeps_recognised():
    n, b = _named_namer([
        (0, 180, "One", "Album A", 180.0),
        (182, 382, "Two", "Album B", 200.0),
        (384, 604, "Three", "Album A", 220.0),
    ])
    # Both albums contain One plus exactly one other recorded track.
    n.album.record_tracklist(n.manifest, "Artist", "Album A", [
        _album_track("One", 180.0, "Album A"),
        _album_track("Three", 220.0, "Album A"),
    ])
    n.album.record_tracklist(n.manifest, "Artist", "Album B", [
        _album_track("One", 180.0, "Album B"),
        _album_track("Two", 200.0, "Album B"),
    ])
    assert n.manifest.enrich(b)["segments"][0]["album"] == "Album A"


def test_album_vote_duration_mismatch_no_vote():
    n, b = _named_namer([
        (0, 180, "One", "Studio", 180.0),
        (182, 382, "Two", "Studio", 200.0),
        (384, 604, "Three", "Live Album", 300.0),
    ])
    # Studio "Three" is a different-length recording: title matches
    # but length does not, so it cannot claim the segment.
    n.album.record_tracklist(n.manifest, "Artist", "Studio", [
        _album_track("One", 180.0, "Studio"),
        _album_track("Two", 200.0, "Studio"),
        _album_track("Three", 400.0, "Studio"),
    ])
    n.album.record_tracklist(n.manifest, "Artist", "Live Album", [
        _album_track("Three", 300.0, "Live Album")])
    assert n.manifest.enrich(b)["segments"][2]["album"] == "Live Album"


def test_album_mass_influences_new_segment():
    import dataclasses
    n, _b = _named_namer([
        (0, 180, "One", "Studio", 180.0),
        (182, 382, "Two", "Studio", 200.0),
    ])
    n.album.record_tracklist(n.manifest, "Artist", "Studio", [
        _album_track("One", 180.0, "Studio"),
        _album_track("Two", 200.0, "Studio"),
        _album_track("Three", 220.0, "Studio"),
    ])
    # No explicit lock-in: a new segment recognised as the live
    # album is pulled to Studio purely by the mass of recorded
    # tracks already matching it, once its own recognised album's
    # track list arrives for the baseline comparison.
    b = block([seg(0, 180), seg(182, 382), seg(384, 604)],
              live_edge=604)
    jobs = n.observe(b, now=3.0)
    assert len(jobs) == 1
    n.complete(jobs[0], dataclasses.replace(
        match(title="Three", album="Live Album"), duration_s=300.0),
        now=4.0)
    n.observe(b, now=5.0)
    assert n.album.pending_lookups(n.manifest) == [("Artist", "Live Album")]
    n.album.record_tracklist(n.manifest, "Artist", "Live Album", [
        _album_track("Three", 300.0, "Live Album",
                     url="https://x/live.jpg")])
    enriched = n.manifest.enrich(b)["segments"]
    assert enriched[2]["album"] == "Studio"
    assert enriched[2]["duration_seconds"] == 220.0
    # The pull is only the recorded mass: after a buffer reset the
    # segments are gone, so nothing remains to vote a lone new
    # segment away from its recognised album.
    n.observe(block([seg(0, 180)], epoch=1), now=6.0)
    n.observe(block([seg(0, 180)], epoch=2), now=7.0)
    assert n.album.pending_lookups(n.manifest) == []


def test_debug_export_import_roundtrip():
    n, b = _named_namer([(0, 180, "One", "Studio", 180.0)])
    restored = make_namer()
    assert debug_of(restored).import_(debug_of(n).export())
    assert restored.manifest.enrich(b)["segments"][0]["title"] == "One"
    assert not debug_of(restored).import_("{corrupt")


def test_false_gap_same_track_joins_prior():
    n = _named_open_segment()
    b = block([seg(3, 119.75), seg(120, 180, closed=False)],
              live_edge=180.0, index=1)
    assert n.manifest.enrich(b)["segments"][1]["title"] == "Song"
    assert n.manifest.playback_segment(b)[2].title == "Song"
    jobs = n.observe(b, now=2.0)
    assert len(jobs) == 1
    n.complete(jobs[0], match2(offset=129.0), now=3.0)
    merges = n.take_pending_merges()
    assert [m[0] for m in merges] == [120.0]
    assert n.take_pending_boundaries() == []


def test_real_next_track_does_not_join():
    n = _named_open_segment()
    b = block([seg(3, 180), seg(185, 260, closed=False)], live_edge=260.0)
    jobs = n.observe(b, now=2.0)
    n.complete(jobs[0], match2(title="Next", track_id="222", offset=12.0),
               now=3.0)
    assert n.take_pending_merges() == []


def test_crossfade_different_track_does_not_join():
    n = _named_open_segment()
    b = block([seg(3, 175), seg(176, 260, closed=False)], live_edge=260.0)
    jobs = n.observe(b, now=2.0)
    n.complete(jobs[0], match2(title="Next", track_id="222", offset=10.0),
               now=3.0)
    assert n.take_pending_merges() == []


def test_identifying_stable_across_polls_and_republish():
    import autostream_session
    from autostream_iphone_observer import IPhoneObserver

    published = []
    monitor = _publish_monitor(published)
    monitor._nowplaying_publisher.resend_progress = lambda: None
    monitor._nowplaying_publisher.forget_last_refresh = lambda: None
    namer = make_namer()
    # Family Man shape: unnamed segment starting before the prior
    # predicted end; polls and republish requests must not flash
    # Turntable <-> Identifying or re-send the identifying bundle.
    for start in (291.3, 291.4, 291.2):
        b = block([seg(19.5, 288.3), seg(start, 320.0, closed=False)],
                  live_edge=320.0, behind=0.0, index=1)
        _publish_current(monitor, namer, b)
        autostream_session.republish_current_nowplaying(monitor, True)
        _publish_current(monitor, namer, b)
    titles = [m.title for m in published]
    assert titles[0].endswith("Identifying Track\u2026")
    assert "Turntable" not in titles  # live bundle never interleaved
    phone = IPhoneObserver()
    for meta in published:
        phone.metadata(meta.title, meta.artist, meta.album, "placeholder")
    # Observer flags any identical re-publish the session layer let
    # through (start jitter); publisher dedupe drops them on the wire.
    assert phone.repeated_metadata == len(published) - 1
