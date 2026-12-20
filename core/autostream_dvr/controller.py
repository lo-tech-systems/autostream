"""DVR controller.

Owns the recorded manifest, naming, album voting and debug state as
explicit objects, polls monitor status into them, forwards boundary
and merge work back to the monitor, and selects the one current
track. Session code publishes that selection as Now Playing; the
Apple and web surfaces consume it and the enriched block.
"""
from __future__ import annotations

import logging
import time
from typing import Callable, Optional

from .album import AlbumVoter
from .debug import DebugState
from .manifest import RecordedManifest
from .model import RecognitionJob
from .naming import TrackNamer

LOG = logging.getLogger(__name__)


class DvrController:
    """Coordinator-facing glue: poll() schedules due jobs on a worker
    pool; each worker pulls the segment audio snapshot from the daemon
    and runs the shared track_id service under the same admission gate
    live identification uses, so segment naming never races a live
    attempt against the provider."""

    def __init__(
        self,
        *,
        service_getter: Callable,
        gate,
        submit: Callable,
        clock: Callable = time.time,
    ) -> None:
        self.manifest = RecordedManifest()
        self.album = AlbumVoter()
        self.namer = TrackNamer(self.manifest, self.album)
        self.debug = DebugState(self.manifest, self._reset_for_debug)
        self._service_getter = service_getter
        self._gate = gate
        self._submit = submit
        self._clock = clock

    def _reset_for_debug(self) -> None:
        # Manifest lock held by DebugState.
        self.namer.clear_locked()
        self.namer._epoch = None

    def current_track(self, block: Optional[dict]):
        """The manifest's current-track selection for *block*."""
        return self.manifest.current_track(block)

    def select_current_track(self, monitor, source,
                             block: Optional[dict]):
        """The one current track for metadata, progress and controls.

        DVR enabled: the manifest selection, or None while no
        recorded track is current. DVR off: the live identification
        anchor on a live input source, whose clock runs with the
        record and cannot be scrubbed. A replay source has no live
        anchor."""
        if isinstance(block, dict) and block.get("enabled"):
            return self.manifest.current_track(block)
        if monitor is None or not (source or "").startswith("input"):
            return None
        return monitor.live_current_track()

    def poll(self, block: Optional[dict], client, *,
             origin_input: int = 0, artwork_cache=None) -> Optional[dict]:
        """Schedule due recognition jobs; return the enriched block to
        publish. Disabled block: no jobs, block returned untouched."""
        svc = self._service_getter()
        if svc is not None:
            self.namer.configure(svc.analysis_lead_in_seconds,
                                 svc.snapshot_seconds, svc.retry_seconds,
                                 svc.refresh_seconds)
        jobs = self.namer.observe(block, self._clock())
        # Forward confirmed predicted-end boundaries to the monitor so
        # transport next/previous see the split segment too.
        for from_s, to_s in self.namer.take_pending_boundaries():
            try:
                if client is not None and hasattr(client, "dvr_boundary"):
                    ack = client.dvr_boundary(to_s, from_seconds=from_s)
                    if from_s is not None and not (ack and ack.get("ok")):
                        self.namer.boundary_rejected(from_s, to_s)
            except Exception:
                LOG.warning("dvr naming: boundary forward failed",
                            exc_info=True)
                if from_s is not None:
                    self.namer.boundary_rejected(from_s, to_s)
        for start_s, merged_name in self.namer.take_pending_merges():
            try:
                ack = client.dvr_merge(start_s) if client is not None \
                    and hasattr(client, "dvr_merge") else None
                if not (ack and ack.get("ok")):
                    self.namer.merge_rejected(start_s, merged_name)
            except Exception:
                LOG.warning("dvr naming: merge forward failed",
                            exc_info=True)
                self.namer.merge_rejected(start_s, merged_name)
        for job in jobs:
            submitted = False
            try:
                submitted = bool(self._submit(
                    f"dvr-naming-{job.segment_index}"
                    f"-{job.segment_start_seconds:.1f}"
                    + ("-probe" if job.probe else ""),
                    self._run_job, job, client, origin_input, artwork_cache,
                ))
            except Exception:
                LOG.warning("dvr naming: submit failed for segment %d",
                            job.segment_index, exc_info=True)
            if not submitted:
                self.namer.release(job)
        # Album-consistency voting track lists, fetched on the same
        # pool (no identification gate: catalog HTTP must not block
        # or be blocked by a Shazam attempt).
        if isinstance(block, dict) and block.get("enabled"):
            for artist, album in self.album.pending_lookups(self.manifest):
                submitted = False
                try:
                    submitted = bool(self._submit(
                        f"dvr-album-{artist}-{album}",
                        self._run_album_lookup, artist, album,
                        artwork_cache))
                except Exception:
                    LOG.warning("dvr naming: album lookup submit "
                                "failed for %r / %r", artist, album,
                                exc_info=True)
                if not submitted:
                    self.album.release_lookup(self.manifest, artist, album)
        return self.manifest.enrich(block)

    def _run_album_lookup(self, artist, album, artwork_cache) -> None:
        try:
            from track_id.catalog import lookup_album_tracklist
            tracklist = lookup_album_tracklist(artist, album)
        except Exception:
            LOG.warning("dvr naming: album lookup failed for %r / %r",
                        artist, album, exc_info=True)
            tracklist = None
        self.album.record_tracklist(self.manifest, artist, album, tracklist)
        # Prefetch the album artwork (one URL shared by its tracks)
        # so a vote reassignment never blocks publish on a fetch.
        if tracklist and artwork_cache is not None:
            url = next((t["artwork_url"] for t in tracklist
                        if t.get("artwork_url")), "")
            if url:
                try:
                    artwork_cache.get(url)
                except Exception:
                    LOG.debug("dvr naming: album artwork prefetch "
                              "failed", exc_info=True)

    def _run_job(self, job: RecognitionJob, client, origin_input: int,
                 artwork_cache) -> None:
        svc = self._service_getter()
        if svc is None or client is None:
            self.namer.release(job)
            return
        try:
            snapshot = client.get_dvr_segment_snapshot(
                job.sample_start_seconds, max_seconds=job.sample_seconds)
        except Exception:
            LOG.warning("dvr naming: segment snapshot failed",
                        exc_info=True)
            snapshot = None
        if snapshot is None:
            # Daemon unreachable/reconnecting: transient, retry next poll
            # without burning one of the segment's attempts.
            self.namer.release(job)
            return
        pcm, rate = snapshot
        if not pcm or not rate:
            self.namer.complete(job, RuntimeError("no segment audio"),
                                self._clock())
            return
        if not self._gate.acquire(timeout=120.0):
            self.namer.release(job)
            return
        try:
            result = svc.identify(pcm, rate, input_index=origin_input)
        except Exception as exc:  # provider errors are an outcome
            result = exc
        finally:
            self._gate.release()
        # Catalog duration for the predicted-end chain (worker thread;
        # failure degrades to gap detection alone).
        if not isinstance(result, Exception) and result is not None:
            from track_id.catalog import with_duration
            result = with_duration(result)
        self.namer.complete(job, result, self._clock())
        # Prefetch artwork on the worker so the coordinator's delayed
        # Now Playing publish never blocks on a network fetch.
        url = "" if isinstance(result, Exception) or result is None \
            else result.artwork_url
        if url and artwork_cache is not None:
            try:
                artwork_cache.get(url)
            except Exception:
                LOG.debug("dvr naming: artwork prefetch failed",
                          exc_info=True)
