"""Recorded-track manifest.

Owns the naming metadata for the recorded buffer -- one TrackName per
recorded track, keyed by absolute start -- and reads over it: enrich a
monitor DVR status block with names, gaps and crossfade evidence, and
resolve which recorded track is at the playback position. Naming and
album voting update the manifest; the controller and web/Apple
surfaces only read it. It knows nothing about where names came from.
"""
from __future__ import annotations

import threading
from typing import Optional

from autostream_current_track import (
    Capabilities, CurrentTrack, TrackMetadata,
)
from .model import STATE_PENDING

# Playback counts as behind live (delayed metadata applies) past this;
# wider than the transport live epsilon and the UI label on purpose,
# each guards a different layer.
BEHIND_LIVE_THRESHOLD_SECONDS = 3.0


def num(value, default=0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return float(value)


def tracks_of(block: dict) -> list:
    segs = block.get("segments") if isinstance(block, dict) else None
    return list(segs) if isinstance(segs, (list, tuple)) else []


def track_key(seg: dict) -> float:
    # Absolute start only, never the index: appends, capacity
    # eviction and clear-before all shift indices while starts stay
    # put, so names follow their segment through all three. Removed
    # segments simply stop matching in enrich().
    return round(num(seg.get("start_seconds")), 1)


def epoch_of(block: dict) -> Optional[int]:
    epoch = block.get("epoch")
    return epoch if isinstance(epoch, int) and not isinstance(epoch, bool) else None




class RecordedManifest:
    """Naming metadata for the recorded buffer, plus reads over it.

    Thread-safe: naming completes on a worker while the coordinator
    enriches and selects. *names* and *programme* (last observed
    recorded spans, for album voting) are guarded by *lock*; writers
    in naming/album/debug take it explicitly.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.names: dict = {}
        self.programme: dict = {}

    def names_snapshot(self) -> dict:
        with self.lock:
            return dict(self.names)

    def enrich(self, block: Optional[dict]) -> Optional[dict]:
        """Copy of *block* with cached names attached to its segments.
        Disabled/absent block passes through untouched (mainline)."""
        if not isinstance(block, dict) or not block.get("enabled"):
            return block
        segments = tracks_of(block)
        if not segments:
            return block
        names = self.names_snapshot()
        enriched = []
        for index, seg in enumerate(segments):
            if not isinstance(seg, dict):
                enriched.append(seg)
                continue
            name = names.get(track_key(seg))
            prior = names.get(track_key(segments[index - 1])) if index else None
            held = (prior if prior is not None and prior.identified
                    and prior.predicted_end_seconds is not None
                    and num(seg.get("start_seconds"))
                    < prior.predicted_end_seconds else None)
            if name is None or not name.identified:
                if held is not None:
                    name = held
            if name is None:
                entry = {**seg, "name_state": STATE_PENDING}
            else:
                entry = {
                    **seg,
                    "name_state": name.state,
                    "title": name.title,
                    "artist": name.artist,
                    "album": name.album,
                    "artwork_url": name.artwork_url,
                    "track_id": name.track_id,
                    "duration_seconds": name.duration_s,
                    "offset_seconds": name.offset_s,
                    "sample_start_seconds": name.sample_start_seconds,
                    "refined_start_seconds": name.refined_start_seconds,
                    "predicted_end_seconds": name.predicted_end_seconds,
                }
            # Gap diagnostic after this track. A heard gap (prior
            # programme end to next programme start) wins; otherwise
            # recognised next start minus predicted end, negative
            # when they overlap. No evidence: omit, never invent.
            entry["gap_seconds"] = None
            entry["gap_source"] = None
            deleted = block.get("deleted_ranges") or []
            if index + 1 < len(segments) \
                    and isinstance(segments[index + 1], dict) \
                    and not any(isinstance(r, dict)
                                and num(seg.get("end_seconds"))
                                <= num(r.get("start_seconds"))
                                and num(r.get("end_seconds"))
                                <= num(segments[index + 1]
                                        .get("start_seconds"))
                                for r in deleted):
                nxt = segments[index + 1]
                heard = num(nxt.get("start_seconds")) \
                    - num(seg.get("end_seconds"))
                next_name = names.get(track_key(nxt))
                if seg.get("closed") and heard > 0.05:
                    entry["gap_seconds"] = round(heard, 1)
                    entry["gap_source"] = "heard"
                elif name is not None \
                        and name.predicted_end_seconds is not None \
                        and next_name is not None \
                        and next_name.refined_start_seconds is not None:
                    entry["gap_seconds"] = round(
                        next_name.refined_start_seconds
                        - name.predicted_end_seconds, 1)
                    entry["gap_source"] = "predicted"
            enriched.append(entry)
        return {**block, "segments": enriched}

    def playback_segment(self, block: Optional[dict]):
        """(index, start_seconds, TrackName|None) at the playback
        position, mirroring the web tile's playbackSegment(): the
        segment containing the position, the next segment while in
        the gap before it, or the pending virtual segment past the
        last segment's predicted end (start = predicted end, name
        None). None before the first segment / past the last with
        nothing pending / DVR off. An unnamed real segment returns
        its start with name None (or an unidentified TrackName),
        so callers can publish the identifying listing for exactly
        that segment instead of sticking on the previous track."""
        if not isinstance(block, dict) or not block.get("enabled"):
            return None
        segments = [s for s in tracks_of(block) if isinstance(s, dict)]
        if not segments:
            return None
        position = num(block.get("position_seconds"))
        live_edge = num(block.get("live_edge_seconds"))
        names = self.names_snapshot()
        last = segments[-1]
        last_name = names.get(track_key(last))
        predicted = num(last.get("predicted_end_seconds")) or (
            last_name.predicted_end_seconds
            if last_name is not None
            and last_name.predicted_end_seconds else 0.0)
        # Closed or open, ended or not: recorded programme past the
        # predicted end is an unidentified tail track, not silence.
        # Pausing the input closes the segment; the tail must not
        # vanish from playback selection with it.
        recorded_end = (num(last.get("end_seconds"))
                        if last.get("closed") else live_edge)
        pending = (predicted > num(last.get("start_seconds"))
                   and recorded_end > predicted)
        # Only once playback reaches the open segment it splits: a
        # stale predicted end must not hijack an earlier closed
        # track still playing behind live.
        if pending and position >= predicted \
                and position >= num(last.get("start_seconds")):
            return len(segments), predicted, None
        index = block.get("segment_index")
        if isinstance(index, int) and not isinstance(index, bool) \
                and 0 <= index < len(segments):
            seg = segments[index]
            name = names.get(track_key(seg))
            if (name is None or not name.identified) and index:
                prior = names.get(track_key(segments[index - 1]))
                if (prior is not None and prior.identified
                        and prior.predicted_end_seconds is not None
                        and position < prior.predicted_end_seconds):
                    return index - 1, num(
                        segments[index - 1].get("start_seconds")), prior
            return index, num(seg.get("start_seconds")), name
        for i, seg in enumerate(segments):
            if position < num(seg.get("end_seconds")) \
                    or position < num(seg.get("start_seconds")):
                if i > 0 and position >= num(
                        segments[i - 1].get("end_seconds")):
                    return i, num(seg.get("start_seconds")), \
                        names.get(track_key(seg))
                return None
        if pending and position >= num(last.get("end_seconds")):
            return len(segments), predicted, None
        return None

    def current_track(self, block: Optional[dict]) -> Optional[CurrentTrack]:
        """The one current-track selection for metadata, progress and
        receiver scrubbing.

        playback_segment() decides which track is current, including
        the predicted-overlap case: an unnamed segment that starts
        before the prior track's predicted end still shows the prior
        track until playback reaches that end, then the unnamed track
        takes over. Metadata, position, length and seek base all come
        from that same selection, so they cannot disagree about which
        track is playing. None when DVR is off or no track is current.
        """
        got = self.playback_segment(block)
        if got is None:
            return None
        _index, start, name = got
        position = num(block.get("position_seconds"))
        refined = name.refined_start_seconds if name is not None else None
        seek_base = refined if refined is not None else start
        duration = name.duration_s if name is not None else None
        if name is not None and name.offset_s is not None \
                and name.sample_start_seconds is not None:
            within = name.offset_s + (position - name.sample_start_seconds)
        else:
            within = position - seek_base
        if duration is not None:
            within = min(max(0.0, within), float(duration))
        else:
            within = max(0.0, within)
        identified = name is not None and name.identified
        metadata = TrackMetadata(
            title=name.title, artist=name.artist, album=name.album,
            artwork_url=name.artwork_url) if identified else None
        identity = (epoch_of(block), round(start, 1),
                    name.title, name.artist, name.artwork_url) \
            if identified else (epoch_of(block), round(start, 1), None)
        return CurrentTrack(
            identity=identity,
            metadata=metadata,
            position=within,
            length=float(duration) if duration is not None else None,
            seek_base=seek_base,
            capabilities=Capabilities(
                seek=True, skip=True, transport=True, owns_metadata=True),
            paused=bool(block.get("paused")),
        )

    def current_segment_name(self, block: Optional[dict]):
        """(segment_index, TrackName) for the segment at the playback
        position when it is named, regardless of behind-live distance.

        Segment naming is boundary-driven (gap / predicted end), while
        live identification only re-runs on a monitor track-change gap
        or its periodic refresh (~300 s). A short inter-track gap can
        split a DVR segment without advancing the monitor's
        track_change_seq, leaving the Now Playing tile on the previous
        track for minutes while the DVR line already shows the new
        one. So when DVR is enabled, a
        named current segment is authoritative for Now Playing at the
        live edge too, not only when behind."""
        got = self.playback_segment(block)
        if got is None:
            return None
        index, _start, name = got
        if name is None or not name.identified:
            return None
        return index, name

    def delayed_segment_name(self, block: Optional[dict]):
        """current_segment_name() restricted to genuinely behind-live
        playback; kept for callers that only care about the delayed
        case."""
        if not isinstance(block, dict):
            return None
        if num(block.get("behind_live_seconds")) <= BEHIND_LIVE_THRESHOLD_SECONDS:
            return None
        return self.current_segment_name(block)
