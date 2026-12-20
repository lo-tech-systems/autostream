"""DVR controller wiring.

Ties monitor status, the naming runner, catalog lookups and the
enriched web status block together. Output hold/yield, session edges
and the Now Playing publisher keep their own modules; this controller
supplies them the enriched block and the namer, and forwards boundary
and merge work back to the monitor.
"""
from __future__ import annotations

import dataclasses
import logging
import time
from typing import Callable, Optional

from .model import RecognitionJob
from .naming import TrackNamer as DvrSegmentNamer

LOG = logging.getLogger(__name__)


class DvrNamingRunner:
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
        namer: Optional[DvrSegmentNamer] = None,
        clock: Callable = time.time,
    ) -> None:
        self.namer = namer or DvrSegmentNamer()
        self._service_getter = service_getter
        self._gate = gate
        self._submit = submit
        self._clock = clock

    def poll(self, block: Optional[dict], client, *,
             origin_input: int = 0, artwork_cache=None) -> Optional[dict]:
        """Schedule due recognition jobs; return the enriched block to
        publish. Disabled block: no jobs, block returned untouched."""
        svc = self._service_getter()
        if svc is not None:
            self.namer.configure(svc.analysis_lead_in_seconds,
                                 svc.snapshot_seconds, svc.retry_seconds)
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
            for artist, album in self.namer.pending_album_lookups():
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
                    self.namer.release_album_lookup(artist, album)
        return self.namer.enrich(block)

    def _run_album_lookup(self, artist, album, artwork_cache) -> None:
        try:
            from .catalog import lookup_album_tracklist
            tracklist = lookup_album_tracklist(artist, album)
        except Exception:
            LOG.warning("dvr naming: album lookup failed for %r / %r",
                        artist, album, exc_info=True)
            tracklist = None
        self.namer.record_album_tracklist(artist, album, tracklist)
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
        if not isinstance(result, Exception) and result is not None \
                and result.duration_s is None and (result.track_id or result.title):
            try:
                from .catalog import lookup_duration_seconds
                duration = lookup_duration_seconds(
                    result.track_id, title=result.title,
                    artist=result.artist, album=result.album)
            except Exception:
                duration = None
            if duration is not None:
                result = dataclasses.replace(result, duration_s=duration)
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

NamingRunner = DvrNamingRunner
Controller = DvrNamingRunner
