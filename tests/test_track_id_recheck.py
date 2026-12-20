"""The periodic re-check of an identified track keeps the track on show.

While the re-check attempt runs in the background, every reader of the track
identification snapshot (Home status, the dial status reply, the dial change
digest, the receiver's now-playing metadata) still sees the identified track.
A track change, a new session or a seek still clears it at once and shows the
analysing state.
"""
from __future__ import annotations

import dataclasses
import logging
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
for _p in (str(REPO_ROOT / "core"), str(REPO_ROOT / "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import autostream_core as core
from autostream_artwork import ArtworkImage
from autostream_nowplaying import NowPlayingMetadata
from autostream_state import active_track, store, track_digest
from track_id.models import (
    STATE_ANALYSING,
    STATE_ERROR,
    STATE_IDENTIFIED,
    STATE_NOT_FOUND,
    STATE_WAITING,
    TrackArtwork,
    TrackIDProviderUnreachableError,
    TrackIDRateLimitedError,
    TrackIDUpstreamRejectionError,
    TrackIdentificationResult,
)

from test_track_id_core import _active_monitor, _make_client, _make_service
import autostream_runtime as runtime
import autostream_input_status as input_status
import autostream_audio_monitor as audio_monitor


ART_URL = "https://art.example/kind-of-blue.jpg"
OTHER_ART_URL = "https://art.example/coltrane.jpg"
COVER = ArtworkImage(data=b"cover-one", mime="image/jpeg", ident="0123456789abcdef")
OTHER_COVER = ArtworkImage(data=b"cover-two", mime="image/jpeg", ident="fedcba9876543210")

TRACK = TrackIdentificationResult(
    matched=True, title="Blue in Green", artist="Miles Davis",
    album="Kind of Blue", artwork=TrackArtwork(url=ART_URL),
    provider="test_provider", confidence=0.9,
)
OTHER_TRACK = TrackIdentificationResult(
    matched=True, title="Giant Steps", artist="John Coltrane",
    album="Giant Steps", artwork=TrackArtwork(url=OTHER_ART_URL),
    provider="test_provider", confidence=0.9,
)
NO_MATCH = TrackIdentificationResult(matched=False, provider="test_provider")
CONFIG_ERROR = TrackIdentificationResult(
    matched=False, provider="test_provider", is_configuration_error=True,
)


@pytest.fixture(autouse=True)
def _clean_globals(monkeypatch):
    monkeypatch.setattr(runtime, "_track_id_service", None)
    yield
    # Whether or not a test left the admission gate held, leave it free.
    runtime._track_id_request_gate.acquire(blocking=False)
    runtime._track_id_request_gate.release()


class _Rig:
    """An identified, capturing monitor with its re-check ready to dispatch.

    The task pool is replaced so a dispatched worker waits in `pending` until
    the test runs it; that is the window in which a re-check is in flight.
    """

    def __init__(self, monkeypatch, svc, mon):
        self.svc = svc
        self.mon = mon
        self.client = _make_client()
        self.pending: list = []
        monkeypatch.setattr(runtime, "all_monitors", [mon])
        monkeypatch.setattr(
            runtime._task_pool, "submit",
            lambda key, fn, *args, **kwargs: self.pending.append((fn, args)) or True,
        )

    def dispatch(self) -> None:
        self.mon._ti_next_attempt = 1.0  # due now
        self.mon.maybe_trigger_track_identification(self.client, 1000.0)

    def finish(self) -> None:
        fn, args = self.pending.pop(0)
        fn(*args)

    def publish(self) -> None:
        input_status.publish_inputs()
        audio_monitor.publish_track_service(runtime._track_id_service is not None)

    def snapshot(self):
        self.publish()
        return active_track(store().snapshot())


def _artwork_cache(images: dict) -> MagicMock:
    cache = MagicMock()
    cache.get.side_effect = lambda url: images.get(url)
    return cache


@pytest.fixture
def rig(monkeypatch):
    """A monitor that has identified TRACK and is due its periodic re-check."""
    svc = _make_service()
    svc.identify.return_value = TRACK
    runtime._track_id_service = svc
    mon = _active_monitor()
    mon._apply_track_id_service(svc)
    mon._artwork_cache = _artwork_cache({ART_URL: COVER, OTHER_ART_URL: OTHER_COVER})
    r = _Rig(monkeypatch, svc, mon)
    r.dispatch()  # the first identification
    assert mon._ti_snapshot.state == STATE_ANALYSING
    r.finish()
    assert mon._ti_snapshot.state == STATE_IDENTIFIED
    assert mon._current_nowplaying == NowPlayingMetadata(
        title="Blue in Green", artist="Miles Davis", album="Kind of Blue", artwork=COVER,
    )
    mon._nowplaying_publisher.reset_mock()
    return r


def _shown(snap) -> tuple:
    return (snap.state, snap.title, snap.artist, snap.album, snap.artwork_url)


IDENTIFIED_TRACK = (
    STATE_IDENTIFIED, "Blue in Green", "Miles Davis", "Kind of Blue", ART_URL,
)


class TestRecheckKeepsTheTrackOnShow:

    def test_published_track_is_unchanged_while_the_recheck_is_in_flight(self, rig):
        rig.dispatch()
        assert rig.mon._ti_inflight is True
        assert len(rig.pending) == 1
        assert _shown(rig.snapshot()) == IDENTIFIED_TRACK

    def test_a_second_attempt_is_not_started_while_the_recheck_is_in_flight(self, rig):
        rig.dispatch()
        rig.dispatch()
        assert len(rig.pending) == 1

    def test_the_same_track_back_changes_nothing_shown(self, rig):
        rig.dispatch()
        before = _shown(rig.snapshot())
        rig.finish()
        assert _shown(rig.snapshot()) == before == IDENTIFIED_TRACK
        assert rig.mon._ti_inflight is False

    def test_the_same_track_back_does_not_repush_metadata_or_artwork(self, rig):
        rig.dispatch()
        rig.finish()
        rig.mon._nowplaying_publisher.publish_refresh.assert_not_called()
        rig.mon._nowplaying_publisher.publish_start.assert_not_called()

    def test_a_different_track_replaces_the_old_one_directly(self, rig):
        rig.dispatch()
        rig.svc.identify.return_value = OTHER_TRACK
        seen = [_shown(rig.snapshot())]
        rig.finish()
        seen.append(_shown(rig.snapshot()))
        assert seen == [
            IDENTIFIED_TRACK,
            (STATE_IDENTIFIED, "Giant Steps", "John Coltrane", "Giant Steps", OTHER_ART_URL),
        ]

    def test_a_different_track_is_pushed_to_the_receiver_with_its_own_cover(self, rig):
        rig.dispatch()
        rig.svc.identify.return_value = OTHER_TRACK
        rig.finish()
        pub = rig.mon._nowplaying_publisher
        pub.publish_refresh.assert_called_once_with(NowPlayingMetadata(
            title="Giant Steps", artist="John Coltrane", album="Giant Steps",
            artwork=OTHER_COVER,
        ))

    def test_a_recheck_that_finds_nothing_keeps_the_track(self, rig):
        rig.dispatch()
        rig.svc.identify.return_value = NO_MATCH
        rig.finish()
        assert _shown(rig.snapshot()) == IDENTIFIED_TRACK
        assert rig.mon._ti_next_attempt_reason == "no_match"

    def test_a_failed_recheck_keeps_the_track(self, rig):
        rig.dispatch()
        rig.svc.identify.side_effect = RuntimeError("provider down")
        rig.finish()
        assert _shown(rig.snapshot()) == IDENTIFIED_TRACK
        assert rig.mon._ti_next_attempt_reason == "error"

    def test_a_failed_recheck_leaves_the_receiver_on_the_last_track(self, rig):
        rig.dispatch()
        rig.svc.identify.return_value = NO_MATCH
        rig.finish()
        rig.mon._nowplaying_publisher.publish_refresh.assert_not_called()
        assert rig.mon._current_nowplaying.title == "Blue in Green"


class TestTrackChangeStillClearsAtOnce:

    def test_a_track_change_clears_the_held_track_at_once(self, rig):
        rig.mon._on_possible_track_change(1)
        snap = rig.snapshot()
        assert snap.state == STATE_WAITING
        assert (snap.title, snap.artist, snap.album, snap.artwork_url) == ("", "", "", "")

    def test_the_attempt_after_a_track_change_shows_analysing_not_the_old_track(self, rig):
        rig.mon._on_possible_track_change(1)
        rig.dispatch()
        snap = rig.snapshot()
        assert snap.state == STATE_ANALYSING
        assert snap.title == ""

    def test_a_track_change_during_a_recheck_is_not_overwritten_by_the_stale_result(self, rig):
        rig.dispatch()
        assert _shown(rig.snapshot()) == IDENTIFIED_TRACK
        rig.mon._on_possible_track_change(1)
        assert rig.snapshot().state == STATE_WAITING
        rig.mon._nowplaying_publisher.reset_mock()
        rig.svc.identify.return_value = OTHER_TRACK  # the old attempt's late answer
        rig.finish()
        assert rig.snapshot().state == STATE_WAITING
        assert rig.snapshot().title == ""
        rig.mon._nowplaying_publisher.publish_refresh.assert_not_called()
        # The attempt that follows the change then shows analysing.
        rig.dispatch()
        assert rig.snapshot().state == STATE_ANALYSING

    def test_a_new_session_clears_the_held_track(self, rig):
        rig.mon._arm_track_identification_for_session()
        assert rig.snapshot().state == STATE_WAITING
        rig.dispatch()
        assert rig.snapshot().state == STATE_ANALYSING

    def test_a_replay_seek_clears_the_held_track(self, rig):
        rig.mon.on_replay_seek_accepted(in_session=False)
        assert rig.snapshot().state == STATE_WAITING
        rig.dispatch()
        assert rig.snapshot().state == STATE_ANALYSING

    def test_a_track_change_still_resets_the_receiver_to_the_placeholder(self, rig):
        rig.mon._on_possible_track_change(1)
        pub = rig.mon._nowplaying_publisher
        pub.publish_refresh.assert_called_once()
        assert pub.publish_refresh.call_args.args[0].title != "Blue in Green"


class TestReadersDuringARecheck:

    def test_the_status_api_snapshot_keeps_the_track(self, rig):
        rig.dispatch()
        public = rig.snapshot().to_public_dict()
        assert public["state"] == STATE_IDENTIFIED
        assert public["title"] == "Blue in Green"
        assert public["artwork_url"] == ART_URL

    def test_the_home_page_keeps_the_title_and_cover(self, rig):
        from test_track_id_home_render import _render_airplay_page
        rig.dispatch()
        html = _render_airplay_page(ti_snapshot=rig.snapshot())
        assert "Blue in Green" in html
        assert ART_URL in html

    def test_the_dial_change_digest_is_unchanged_so_no_dial_is_hinted(self, rig):
        before = track_digest(rig.snapshot())
        rig.dispatch()
        during = track_digest(rig.snapshot())
        rig.finish()
        assert before is not None
        assert during == before == track_digest(rig.snapshot())

    def test_the_dial_digest_still_says_nothing_for_the_analysing_state(self, rig):
        rig.mon._on_possible_track_change(1)
        rig.dispatch()
        assert rig.snapshot().state == STATE_ANALYSING
        assert track_digest(rig.snapshot()) is None

    def test_the_receiver_is_sent_no_placeholder_for_a_periodic_recheck(self, rig):
        rig.dispatch()
        rig.finish()
        pub = rig.mon._nowplaying_publisher
        pub.publish_refresh.assert_not_called()
        pub.publish_start.assert_not_called()
        assert rig.mon._current_nowplaying.artwork == COVER


def _failure_kinds():
    from autostream_config import (
        TRACK_ID_ERROR_RETRY_SECONDS,
        TRACK_ID_RATE_LIMIT_BACKOFF_SECONDS,
        TRACK_ID_UPSTREAM_REJECTION_BACKOFF_SECONDS,
    )
    # (id, result or exception, scheduling reason tag, delay in seconds)
    return [
        ("no_match", NO_MATCH, "no_match", 30),
        ("configuration_error", CONFIG_ERROR, "error", TRACK_ID_ERROR_RETRY_SECONDS),
        ("worker_error", RuntimeError("boom"), "error", TRACK_ID_ERROR_RETRY_SECONDS),
        ("rate_limit", TrackIDRateLimitedError("limited"), "rate_limit",
         TRACK_ID_RATE_LIMIT_BACKOFF_SECONDS),
        ("upstream_rejection", TrackIDUpstreamRejectionError(403), "upstream_rejection",
         TRACK_ID_UPSTREAM_REJECTION_BACKOFF_SECONDS),
        ("provider_unreachable", TrackIDProviderUnreachableError("down"),
         "provider_unreachable", TRACK_ID_RATE_LIMIT_BACKOFF_SECONDS),
    ]


KINDS = _failure_kinds()
KIND_IDS = [k[0] for k in KINDS]


def _make_fail(rig, outcome) -> None:
    if isinstance(outcome, Exception):
        rig.svc.identify.side_effect = outcome
    else:
        rig.svc.identify.return_value = outcome


@pytest.mark.parametrize("kind", KINDS, ids=KIND_IDS)
class TestFailedRecheckKeepsTheTrack:

    def test_every_failure_kind_keeps_the_published_track(self, rig, kind):
        _, outcome, _, _ = kind
        rig.dispatch()
        _make_fail(rig, outcome)
        rig.finish()
        snap = rig.snapshot()
        assert _shown(snap) == IDENTIFIED_TRACK
        assert snap.confidence == 0.9
        assert snap.error == ""

    def test_retry_scheduling_is_unchanged(self, rig, kind):
        _, outcome, tag, delay = kind
        rig.dispatch()
        _make_fail(rig, outcome)
        before = time.time()
        rig.finish()
        assert rig.mon._ti_next_attempt_reason == tag
        assert before + delay - 1 <= rig.mon._ti_next_attempt <= time.time() + delay + 1

    def test_the_snapshot_points_at_the_scheduled_retry(self, rig, kind):
        _, outcome, tag, _ = kind
        rig.dispatch()
        _make_fail(rig, outcome)
        rig.finish()
        snap = rig.snapshot()
        assert snap.next_attempt_at == rig.mon._ti_next_attempt
        assert snap.next_attempt_reason == tag

    def test_the_digest_keeps_the_track(self, rig, kind):
        _, outcome, _, _ = kind
        before = track_digest(rig.snapshot())
        rig.dispatch()
        _make_fail(rig, outcome)
        rig.finish()
        assert track_digest(rig.snapshot()) == before

    def test_the_receiver_is_sent_nothing(self, rig, kind):
        _, outcome, _, _ = kind
        rig.dispatch()
        _make_fail(rig, outcome)
        rig.finish()
        rig.mon._nowplaying_publisher.publish_refresh.assert_not_called()
        rig.mon._nowplaying_publisher.publish_start.assert_not_called()

    def test_a_failure_for_a_superseded_attempt_leaves_the_new_state_alone(self, rig, kind):
        _, outcome, _, _ = kind
        rig.dispatch()
        rig.mon._on_possible_track_change(1)
        rig.mon._nowplaying_publisher.reset_mock()
        _make_fail(rig, outcome)
        rig.finish()
        snap = rig.snapshot()
        assert snap.state == STATE_WAITING
        assert snap.title == ""
        rig.mon._nowplaying_publisher.publish_refresh.assert_not_called()
        rig.dispatch()
        assert rig.snapshot().state == STATE_ANALYSING

    def test_a_failure_when_no_track_was_held_gives_the_old_rule(self, rig, kind):
        _, outcome, _, _ = kind
        rig.mon._on_possible_track_change(1)  # nothing held: the next attempt is a first one
        rig.dispatch()
        assert rig.snapshot().state == STATE_ANALYSING
        _make_fail(rig, outcome)
        rig.finish()
        snap = rig.snapshot()
        expected = STATE_NOT_FOUND if outcome is NO_MATCH else STATE_ERROR
        assert snap.state == expected
        assert snap.title == ""


class TestFailedRecheckAftermath:

    def test_a_success_after_failures_updates_the_timestamps(self, rig):
        with rig.mon._ti_locked():
            rig.mon._set_ti_snapshot(dataclasses.replace(
                rig.mon._ti_snapshot, updated_at=1.0, last_attempt_at=1.0,
            ))
        rig.dispatch()
        rig.svc.identify.return_value = NO_MATCH
        rig.finish()
        rig.dispatch()
        rig.svc.identify.return_value = TRACK
        rig.finish()
        snap = rig.snapshot()
        assert _shown(snap) == IDENTIFIED_TRACK
        assert snap.updated_at > 1.0
        assert snap.next_attempt_reason == "match"

    def test_a_different_track_after_failures_replaces_the_held_one(self, rig):
        rig.dispatch()
        rig.svc.identify.return_value = NO_MATCH
        rig.finish()
        rig.dispatch()
        rig.svc.identify.return_value = OTHER_TRACK
        rig.finish()
        assert _shown(rig.snapshot()) == (
            STATE_IDENTIFIED, "Giant Steps", "John Coltrane", "Giant Steps", OTHER_ART_URL,
        )

    def test_the_snapshot_shows_no_next_attempt_while_a_recheck_is_in_flight(self, rig):
        rig.dispatch()
        snap = rig.snapshot()
        assert (snap.next_attempt_at, snap.next_attempt_reason) == (None, "")
        assert _shown(snap) == IDENTIFIED_TRACK

    def test_the_status_api_and_home_page_keep_the_track_through_a_failed_recheck(self, rig):
        from test_track_id_home_render import _render_airplay_page
        rig.dispatch()
        rig.svc.identify.return_value = NO_MATCH
        rig.finish()
        public = rig.snapshot().to_public_dict()
        assert (public["state"], public["title"], public["artwork_url"]) == (
            STATE_IDENTIFIED, "Blue in Green", ART_URL,
        )
        html = _render_airplay_page(ti_snapshot=rig.snapshot())
        assert "Blue in Green" in html and ART_URL in html

    def test_a_failed_recheck_is_still_logged_as_before(self, rig, caplog):
        rig.dispatch()
        rig.svc.identify.side_effect = TrackIDRateLimitedError("limited")
        with caplog.at_level(logging.DEBUG):
            rig.finish()
        assert any(
            r.levelno == logging.WARNING and "rate limited; backing off" in r.getMessage()
            for r in caplog.records
        )

    def test_a_capture_stop_during_a_failing_recheck_is_not_overwritten(self, rig):
        rig.dispatch()
        rig.mon._on_capture_stopped(rig.client)
        rig.svc.identify.return_value = NO_MATCH
        rig.finish()
        assert rig.snapshot().state == STATE_WAITING

    def test_keeping_the_held_track_loses_to_a_track_change_that_lands_first(self, rig):
        """The race between the worker's own generation check and its publish:
        the change wins, so the held track is not put back over the reset."""
        mon = rig.mon
        rig.dispatch()
        held, gen, token = mon._ti_snapshot, mon._ti_generation, mon._ti_inflight_token
        mon._on_possible_track_change(1)
        mon._keep_held_track(held, gen, token, time.time())
        assert rig.snapshot().state == STATE_WAITING


class TestPredictedSwitchResetsRecheck:
    """Digital Vinyl Recorder probe identifies a new track at a predicted end with
    no silence gap: the periodic re-check timer resets to a full
    refresh interval, as a gap-triggered match would leave it."""

    def test_timer_reset_and_snapshot_updated(self, rig):
        rig.mon._ti_next_attempt = 1005.0  # re-check due in seconds
        rig.mon.note_predicted_track_switch(OTHER_TRACK, now=1000.0)
        # refresh_seconds=60 in the rig, jitter +/-20.
        assert 1040.0 <= rig.mon._ti_next_attempt <= 1080.0
        assert rig.mon._ti_next_attempt_reason == "match"
        assert _shown(rig.snapshot()) == (
            STATE_IDENTIFIED, "Giant Steps", "John Coltrane",
            "Giant Steps", OTHER_ART_URL,
        )
        assert rig.mon._current_nowplaying.title == "Giant Steps"

    def test_inflight_attempt_on_previous_track_is_invalidated(self, rig):
        rig.dispatch()  # re-check sampling the previous track
        rig.mon.note_predicted_track_switch(OTHER_TRACK, now=1000.0)
        rig.finish()  # stale worker returns the old track
        assert rig.snapshot().title == "Giant Steps"
