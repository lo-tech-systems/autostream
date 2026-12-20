"""Recorded-track naming: recognition scheduling and outcomes.

The coordinator feeds each poll's DVR status block to observe(), which
returns recognition jobs for tracks that have closed (or recorded
enough programme) and are not yet named; the caller runs each job
(audio snapshot + track identification service) on a worker and reports
the outcome via complete(). Recognition failure is bounded: a track
gets at most MAX_ATTEMPTS tries, backing off between them and shifting
the sample window each time; after that it stays unnamed for the
session. Everything is gated on the block's enabled flag: with
buffered playback controls off, observe() schedules nothing and
enrich() returns the block untouched.
"""
from __future__ import annotations

import logging
import threading
from typing import Optional

# Sample recipe is mainline track identification's, not DVR's: the
# lead-in, snapshot length and retry delay are the configured
# track_identification knobs, read off the live service each poll, so
# one knob governs both paths.
from autostream_config import (  # noqa: E402
    TRACK_ID_DEFAULT_ANALYSIS_LEAD_IN_SECONDS,
    TRACK_ID_DEFAULT_RETRY_SECONDS,
    TRACK_ID_DEFAULT_SNAPSHOT_SECONDS,
)
from track_id.models import (  # noqa: E402
    STATE_ERROR, STATE_IDENTIFIED, STATE_NOT_FOUND,
)
from track_id.service import retry_delay_seconds  # noqa: E402

from .album import AlbumVoting
from .debug import DebugState
from .manifest import ManifestView, _epoch, _key, _num, _segments
from .model import RecognitionJob, TrackName as SegmentName

LOG = logging.getLogger(__name__)

MAX_ATTEMPTS = 3
MAX_PROBE_ATTEMPTS = 3
# A recognised start may reconcile a boundary only within this of the
# detected one: wide enough for real intro/offset differences, narrow
# enough to reject implausible offsets (live versions, bad catalog
# rows, speed variance). Internal, not a knob.
REFINED_START_TOLERANCE_SECONDS = 45.0


class TrackNamer(AlbumVoting, ManifestView, DebugState):
    """Segment-name cache + recognition scheduler for one DVR session.

    Thread-safe: observe()/enrich() run on the coordinator thread,
    complete() on the recognition worker.
    """

    def __init__(self, lead_in_seconds=TRACK_ID_DEFAULT_ANALYSIS_LEAD_IN_SECONDS,
                 snapshot_seconds=TRACK_ID_DEFAULT_SNAPSHOT_SECONDS,
                 retry_seconds=TRACK_ID_DEFAULT_RETRY_SECONDS) -> None:
        self.lead_in_seconds = float(lead_in_seconds)
        self.snapshot_seconds = int(snapshot_seconds)
        self.retry_seconds = float(retry_seconds)
        self._lock = threading.Lock()
        self._names: dict[float, SegmentName] = {}
        self._inflight: set = set()
        self._epoch: Optional[int] = None
        self._prev_live_edge: Optional[float] = None
        self._prev_segment_count = 0
        self._probe_attempts: dict[float, int] = {}
        self._probe_next_at: dict[float, float] = {}
        self._pending_boundaries: list = []  # (from_s|None, to_s)
        self._pending_merges: list = []
        self._pending_predicted_switches: list = []  # recognition results
        # Album voting: fetched track lists by (norm artist, norm
        # album), lookups in flight, last observed segment programme
        # spans by segment key, and the signature votes last ran on.
        self._album_tracklists: dict = {}
        self._album_inflight: set = set()
        self._programme: dict = {}
        self._vote_signature = None

    def configure(self, lead_in_seconds, snapshot_seconds,
                  retry_seconds) -> None:
        """Adopt the live service's recipe (knobs change live)."""
        self.lead_in_seconds = float(lead_in_seconds)
        self.snapshot_seconds = int(snapshot_seconds)
        self.retry_seconds = float(retry_seconds)

    def reset(self) -> None:
        with self._lock:
            self._epoch = None
            self._clear_locked()

    def _clear_locked(self) -> None:
        self._names.clear()
        self._inflight.clear()
        self._prev_live_edge = None
        self._prev_segment_count = 0
        self._probe_attempts.clear()
        self._probe_next_at.clear()
        self._pending_boundaries.clear()
        self._pending_merges.clear()
        self._pending_predicted_switches.clear()
        # Track lists themselves survive a buffer reset (catalog
        # facts, already cached in catalog too); failed
        # lookups do not, so a new buffer may retry them once.
        self._album_tracklists = {
            k: v for k, v in self._album_tracklists.items() if v}
        self._album_inflight.clear()
        self._programme.clear()
        self._vote_signature = None

    # ── scheduling ────────────────────────────────────────────────────

    def observe(self, block: Optional[dict], now: float) -> list:
        """Return recognition jobs due for this dvr block (possibly
        empty). Marks returned jobs in flight so the next poll does not
        schedule them again."""
        if not isinstance(block, dict) or not block.get("enabled"):
            if isinstance(block, dict) and not block.get("enabled"):
                self.reset()
            return []
        live_edge = _num(block.get("live_edge_seconds"))
        segments = _segments(block)
        epoch = _epoch(block)
        with self._lock:
            if epoch is not None:
                # Buffer reset / clear-all bumps the epoch: cached
                # names belong to the old buffer. Append, eviction
                # and clear-before keep the epoch (and the names of
                # surviving segments), so no heuristic runs here --
                # a shrinking segment list is normal lifecycle now.
                if self._epoch is not None and epoch != self._epoch:
                    self._clear_locked()
                self._epoch = epoch
            elif (self._prev_live_edge is not None
                    and (live_edge < self._prev_live_edge - 1.0
                         or len(segments) < self._prev_segment_count)):
                # No epoch (older monitor): a new recording session
                # is live edge rewound or the segment list shrank.
                self._names.clear()
                self._inflight.clear()
            self._prev_live_edge = live_edge
            self._prev_segment_count = len(segments)

            self._programme = {
                _key(seg): (_num(seg.get("start_seconds")),
                            _num(seg.get("end_seconds")),
                            bool(seg.get("closed")))
                for seg in segments if isinstance(seg, dict)}
            self._apply_album_votes()
            for index in range(1, len(segments)):
                seg, prior_seg = segments[index], segments[index - 1]
                if not isinstance(seg, dict) or not isinstance(prior_seg, dict):
                    continue
                name, prior = self._names.get(_key(seg)), self._names.get(_key(prior_seg))
                if name is None or prior is None or not name.identified or not prior.identified:
                    continue
                job = RecognitionJob(
                    key=_key(seg), segment_index=index,
                    sample_start_seconds=name.sample_start_seconds or _num(seg.get("start_seconds")),
                    sample_seconds=self.snapshot_seconds, attempt=name.attempts,
                    segment_start_seconds=_num(seg.get("start_seconds")),
                    prior_segment_start_seconds=_num(prior_seg.get("start_seconds")))
                self._queue_false_gap_merge(job, name)
            jobs = []
            for index, seg in enumerate(segments):
                if not isinstance(seg, dict):
                    continue
                prior = segments[index - 1] if index else None
                job = self._job_for(index, seg, live_edge, now, prior)
                if job is not None:
                    jobs.append(job)
            probe = self._probe_job(segments, live_edge, now)
            if probe is not None:
                jobs.append(probe)
            return jobs

    def _probe_job(self, segments, live_edge, now):
        """Last segment identified with a predicted end, live edge
        well past it, and no following segment (gap missed): probe the
        audio past the predicted end for the next track."""
        if not segments or not isinstance(segments[-1], dict):
            return None
        index = len(segments) - 1
        seg = segments[-1]
        if seg.get("closed"):
            return None  # gap/session end already bounded it
        key = _key(seg)
        name = self._names.get(key)
        if name is None or not name.identified:
            return None
        predicted_end = name.predicted_end_seconds
        if predicted_end is None:
            return None
        attempt = self._probe_attempts.get(key, 0) + 1
        if attempt > MAX_PROBE_ATTEMPTS:
            return None
        if now < self._probe_next_at.get(key, 0.0):
            return None
        # Mainline recipe at the predicted end; retries shift by one
        # snapshot (re-fingerprinting identical audio fails identically)
        # and fire only once the shifted sample is fully recorded.
        sample_start = (predicted_end + self.lead_in_seconds
                        + (attempt - 1) * self.snapshot_seconds)
        if live_edge < sample_start + self.snapshot_seconds:
            return None
        probe_key = ("probe", key, round(predicted_end, 1))
        if probe_key in self._inflight:
            return None
        self._inflight.add(probe_key)
        return RecognitionJob(
            key=probe_key,
            segment_index=index + 1,
            sample_start_seconds=sample_start,
            sample_seconds=self.snapshot_seconds,
            attempt=attempt,
            segment_start_seconds=predicted_end,
            probe=True,
            boundary_seconds=predicted_end,
            prior_key=key,
            epoch=self._epoch,
        )

    def take_pending_boundaries(self) -> list:
        """(from_s, to_s) boundary work for the monitor: from_s None
        splits at to_s (probe-confirmed predicted end); otherwise the
        existing boundary at from_s moves to to_s (recognised start)."""
        with self._lock:
            out, self._pending_boundaries = self._pending_boundaries, []
            return out

    def take_pending_merges(self) -> list:
        with self._lock:
            out, self._pending_merges = self._pending_merges, []
            return out

    def merge_rejected(self, start_s: float, name: SegmentName) -> None:
        with self._lock:
            self._names[round(start_s, 1)] = name

    def take_pending_predicted_switches(self) -> list:
        """Recognition results for probe-confirmed track switches, so
        the coordinator can reset the live periodic re-check timer:
        the probe just identified the current track, exactly what a
        gap-triggered identification would have done."""
        with self._lock:
            out = self._pending_predicted_switches
            self._pending_predicted_switches = []
            return out

    def _job_for(self, index: int, seg: dict, live_edge: float,
                 now: float, prior: Optional[dict] = None
                 ) -> Optional[RecognitionJob]:
        start = _num(seg.get("start_seconds"))
        closed = bool(seg.get("closed"))
        end = _num(seg.get("end_seconds"), live_edge) if closed else live_edge
        duration = end - start
        # The segment must hold the mainline sample window (lead-in
        # + snapshot, the existing knobs) before it can be named,
        # closed or still recording.
        if duration < self.lead_in_seconds + self.snapshot_seconds:
            return None
        key = _key(seg)
        name = self._names.get(key)
        if name is not None:
            if name.identified or name.attempts >= MAX_ATTEMPTS:
                return None
            if now < name.next_retry_at:
                return None
        if key in self._inflight:
            return None
        attempt = (name.attempts if name else 0) + 1
        # Sample window: lead-in plus a per-retry shift, clamped so the
        # whole snapshot stays inside the recorded segment.
        offset = self.lead_in_seconds + (attempt - 1) * self.snapshot_seconds
        offset = min(offset, max(0.0, duration - self.snapshot_seconds))
        self._inflight.add(key)
        if name is None:
            self._names[key] = SegmentName()
        return RecognitionJob(
            key=key,
            segment_index=index,
            sample_start_seconds=start + offset,
            sample_seconds=self.snapshot_seconds,
            attempt=attempt,
            segment_start_seconds=start,
            heard_gap_seconds=max(0.0, start - _num(prior.get("end_seconds")))
            if isinstance(prior, dict) and prior.get("closed") else 0.0,
            prior_segment_start_seconds=_num(prior.get("start_seconds"))
            if isinstance(prior, dict) else None,
            epoch=self._epoch,
        )

    def release(self, job: RecognitionJob) -> None:
        """Un-mark a job in flight without burning an attempt: the
        failure was transient infrastructure (no service, daemon
        reconnect, gate busy), not a recognition outcome."""
        with self._lock:
            self._inflight.discard(job.key)

    # ── outcomes ──────────────────────────────────────────────────────

    def complete(self, job: RecognitionJob, result, now: float) -> None:
        """Record a recognition outcome. *result* is a
        TrackIdentificationResult-like object, or an Exception."""
        with self._lock:
            self._inflight.discard(job.key)
            if (job.epoch is not None and self._epoch is not None
                    and job.epoch != self._epoch):
                return  # buffer was reset/cleared under this job
            if job.probe:
                self._complete_probe(job, result, now)
                return
            name = self._names.setdefault(job.key, SegmentName())
            name.attempts = max(name.attempts, job.attempt)
            if isinstance(result, Exception) or result is None:
                name.state = STATE_ERROR
                self._schedule_retry(name, now, result)
                LOG.info("dvr naming: segment %d recognition error (%s), "
                         "attempt %d/%d", job.segment_index,
                         type(result).__name__ if result else "no result",
                         name.attempts, MAX_ATTEMPTS)
                return
            if result.has_identity:
                name.state = STATE_IDENTIFIED
                name.result = result
                name.recognized_album = result.album
                name.next_retry_at = 0.0
                self._apply_offset_duration(job, name, result)
                if self._queue_false_gap_merge(job, name):
                    return
                self._queue_boundary_move(job, name)
                LOG.info("dvr naming: segment %d identified: %r by %r",
                         job.segment_index, name.title, name.artist)
            else:
                name.state = STATE_NOT_FOUND
                self._schedule_retry(name, now)
                LOG.info("dvr naming: segment %d not identified, "
                         "attempt %d/%d", job.segment_index,
                         name.attempts, MAX_ATTEMPTS)

    @staticmethod
    def _apply_offset_duration(job, name: SegmentName, result) -> None:
        """Offset at a known sample position gives a precise track
        start; catalog duration then predicts the end. Sanity-checked:
        duration in a plausible song range, offset within the track.
        The refined start normally sits near the gap-detected start,
        but a stream started mid-track is a partial segment: its
        refined start legitimately lands before the recording (even
        negative), and a large offset consistent with the duration
        (offset < duration) is authoritative for position-in-track
        and predicted end = sample + (duration - offset)."""
        offset = result.offset_s
        duration = result.duration_s
        if isinstance(duration, (int, float)) and not isinstance(duration, bool) \
                and 30.0 <= float(duration) <= 1800.0:
            name.duration_s = float(duration)
        if isinstance(offset, (int, float)) and not isinstance(offset, bool) \
                and 0.0 <= float(offset) <= 1800.0:
            offset = float(offset)
            refined = job.sample_start_seconds - offset
            near_gap = abs(refined - job.segment_start_seconds) \
                <= REFINED_START_TOLERANCE_SECONDS
            # Partial segment: track started before this segment.
            # Keep the offset even when catalog duration is missing;
            # with a duration, offset must lie inside the track.
            partial = (refined < job.segment_start_seconds
                       and (name.duration_s is None
                            or offset < name.duration_s))
            if near_gap or partial:
                name.offset_s = offset
                name.sample_start_seconds = job.sample_start_seconds
                name.refined_start_seconds = refined
        start = name.refined_start_seconds
        if start is None:
            start = job.segment_start_seconds
        if name.duration_s is not None:
            name.predicted_end_seconds = start + name.duration_s
            LOG.info("dvr naming: segment %d predicted end %.1fs "
                     "(start %.1f + duration %.1f)",
                     job.segment_index, name.predicted_end_seconds,
                     start, name.duration_s)

    def _complete_probe(self, job, result, now: float) -> None:
        """Probe past a predicted end. Different track: boundary at the
        predicted end, name cached for the segment the monitor split
        creates. Same track: prediction short, extend and probe again.
        No match/error: bounded retry with backoff."""
        prior = self._names.get(job.prior_key)
        attempts = self._probe_attempts.get(job.prior_key, 0) + 1
        self._probe_attempts[job.prior_key] = attempts
        if isinstance(result, Exception) or result is None \
                or not result.has_identity:
            self._probe_next_at[job.prior_key] = \
                now + retry_delay_seconds(result, self.retry_seconds)[0]
            LOG.info("dvr naming: probe past %.1fs no match (attempt %d/%d)",
                     job.boundary_seconds, attempts, MAX_PROBE_ATTEMPTS)
            return
        track_id, title = result.track_id, result.title
        same = prior is not None and (
            (track_id and prior.track_id and track_id == prior.track_id)
            or (title and title == prior.title))
        if same:
            if prior is not None and prior.predicted_end_seconds is not None:
                prior.predicted_end_seconds += (self.lead_in_seconds
                                            + self.snapshot_seconds)
            self._probe_next_at[job.prior_key] = now
            LOG.info("dvr naming: probe still same track, predicted end "
                     "extended to %.1fs",
                     prior.predicted_end_seconds if prior else -1)
            return
        # New track with no gap: split at predicted prior end.
        self._pending_boundaries.append((None, job.boundary_seconds))
        self._pending_predicted_switches.append(result)
        new_key = round(job.boundary_seconds, 1)
        name = self._names.setdefault(new_key, SegmentName())
        name.state = STATE_IDENTIFIED
        name.result = result
        name.recognized_album = result.album
        name.next_retry_at = 0.0
        name.attempts = 1
        # Its own start is the boundary; offset/duration chain onward.
        probe_job = RecognitionJob(
            key=new_key, segment_index=job.segment_index,
            sample_start_seconds=job.sample_start_seconds,
            sample_seconds=job.sample_seconds, attempt=1,
            segment_start_seconds=job.boundary_seconds)
        self._apply_offset_duration(probe_job, name, result)
        self._queue_boundary_move(probe_job, name)
        LOG.info("dvr naming: probe found new track %r at predicted "
                 "boundary %.1fs", title, job.boundary_seconds)

    def _queue_false_gap_merge(self, job, name: SegmentName) -> bool:
        if job.prior_segment_start_seconds is None:
            return False
        prior = self._names.get(round(job.prior_segment_start_seconds, 1))
        if prior is None or not prior.identified:
            return False
        same = ((name.track_id and prior.track_id
                 and name.track_id == prior.track_id)
                or (self._album_norm(name.title)
                    == self._album_norm(prior.title)
                    and self._album_norm(name.artist)
                    == self._album_norm(prior.artist)))
        refined = name.refined_start_seconds
        prior_start = prior.refined_start_seconds
        if prior_start is None:
            prior_start = job.prior_segment_start_seconds
        if (not same or refined is None
                or prior.predicted_end_seconds is None
                or job.segment_start_seconds >= prior.predicted_end_seconds
                or abs(refined - prior_start) > REFINED_START_TOLERANCE_SECONDS):
            return False
        self._names.pop(job.key, None)
        self._pending_merges.append((job.segment_start_seconds, name))
        LOG.info("dvr naming: false gap at %.1fs joins prior track %r",
                 job.segment_start_seconds, prior.title)
        return True

    def _queue_boundary_move(self, job, name: SegmentName) -> None:
        """Reconcile the segment boundary to the recognised track
        start. The offset-derived refined start and the boundary
        (gap or prior predicted end) should agree within a second or
        so; when they differ within the same tolerance that accepted
        the refined start, the recognised start wins, so restart
        seeks to a displayed 0:00. Larger disagreement means the
        offset/catalog is untrustworthy for placement (or a partial
        segment whose track began earlier): keep the boundary. The
        first segment never moves: a negative refined start is a
        partial track, not a boundary."""
        refined = name.refined_start_seconds
        if (job.segment_index == 0 or refined is None or refined < 0.0
                or job.heard_gap_seconds > 0.05):
            # A heard gap wins: prior programme end plus the silence
            # is the boundary; the offset does not move it.
            return
        delta = refined - job.segment_start_seconds
        if abs(delta) < 0.05 or abs(delta) > REFINED_START_TOLERANCE_SECONDS:
            return
        # Name cache is keyed by segment start; follow the move, and
        # boundary_rejected() rekeys back if the monitor guard refuses.
        refined = round(refined, 1)  # segment-start precision (_key)
        self._names.pop(job.key, None)
        self._names[refined] = name
        self._pending_boundaries.append(
            (job.segment_start_seconds, refined))
        LOG.info("dvr naming: segment %d boundary %.1fs -> recognised "
                 "start %.1fs", job.segment_index,
                 job.segment_start_seconds, refined)

    def boundary_rejected(self, from_s: float, to_s: float) -> None:
        """Monitor guard refused a boundary move: the segment keeps
        its old start, so rekey its cached name back to match."""
        with self._lock:
            for key, name in list(self._names.items()):
                if key == round(to_s, 1) and \
                        name.refined_start_seconds is not None and \
                        abs(name.refined_start_seconds - to_s) < 0.05:
                    del self._names[key]
                    self._names[round(from_s, 1)] = name
                    return

    def _schedule_retry(self, name: SegmentName, now: float,
                        result=None) -> None:
        if name.attempts >= MAX_ATTEMPTS:
            name.next_retry_at = float("inf")
            return
        name.next_retry_at = now + retry_delay_seconds(result, self.retry_seconds)[0]



DvrSegmentNamer = TrackNamer
DvrTrackNamer = TrackNamer
