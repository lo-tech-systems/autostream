"""Recorded-track manifest view.

Enriches a monitor DVR status block with cached track names, gaps and
crossfade evidence, and resolves which recorded track is at the playback
position. State (the name cache and its lock) belongs to the namer that
mixes this in; everything here is a read over that cache.
"""
from __future__ import annotations

from typing import Optional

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
    return segs if isinstance(segs, list) else []


def track_key(seg: dict) -> float:
    # Absolute start only, never the index: appends, capacity
    # eviction and clear-before all shift indices while starts stay
    # put, so names follow their segment through all three. Removed
    # segments simply stop matching in enrich().
    return round(num(seg.get("start_seconds")), 1)


def epoch_of(block: dict) -> Optional[int]:
    epoch = block.get("epoch")
    return epoch if isinstance(epoch, int) and not isinstance(epoch, bool) else None



_num = num
_segments = tracks_of
_key = track_key
_epoch = epoch_of


class ManifestView:
    def enrich(self, block: Optional[dict]) -> Optional[dict]:
        """Copy of *block* with cached names attached to its segments.
        Disabled/absent block passes through untouched (mainline)."""
        if not isinstance(block, dict) or not block.get("enabled"):
            return block
        segments = _segments(block)
        if not segments:
            return block
        with self._lock:
            names = dict(self._names)
        enriched = []
        for index, seg in enumerate(segments):
            if not isinstance(seg, dict):
                enriched.append(seg)
                continue
            name = names.get(_key(seg))
            prior = names.get(_key(segments[index - 1])) if index else None
            held = (prior if prior is not None and prior.identified
                    and prior.predicted_end_seconds is not None
                    and _num(seg.get("start_seconds"))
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
                                and _num(seg.get("end_seconds"))
                                <= _num(r.get("start_seconds"))
                                and _num(r.get("end_seconds"))
                                <= _num(segments[index + 1]
                                        .get("start_seconds"))
                                for r in deleted):
                nxt = segments[index + 1]
                heard = _num(nxt.get("start_seconds")) \
                    - _num(seg.get("end_seconds"))
                next_name = names.get(_key(nxt))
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
        """(index, start_seconds, SegmentName|None) at the playback
        position, mirroring the web tile's playbackSegment(): the
        segment containing the position, the next segment while in
        the gap before it, or the pending virtual segment past the
        last segment's predicted end (start = predicted end, name
        None). None before the first segment / past the last with
        nothing pending / DVR off. An unnamed real segment returns
        its start with name None (or an unidentified SegmentName),
        so callers can publish the identifying listing for exactly
        that segment instead of sticking on the previous track."""
        if not isinstance(block, dict) or not block.get("enabled"):
            return None
        segments = [s for s in _segments(block) if isinstance(s, dict)]
        if not segments:
            return None
        position = _num(block.get("position_seconds"))
        live_edge = _num(block.get("live_edge_seconds"))
        with self._lock:
            names = dict(self._names)
        last = segments[-1]
        last_name = names.get(_key(last))
        predicted = _num(last.get("predicted_end_seconds")) or (
            last_name.predicted_end_seconds
            if last_name is not None
            and last_name.predicted_end_seconds else 0.0)
        pending = (not last.get("closed") and predicted > 0
                   and live_edge > predicted
                   and block.get("state") != "ended")
        if pending and position >= predicted:
            return len(segments), predicted, None
        index = block.get("segment_index")
        if isinstance(index, int) and not isinstance(index, bool) \
                and 0 <= index < len(segments):
            seg = segments[index]
            name = names.get(_key(seg))
            if (name is None or not name.identified) and index:
                prior = names.get(_key(segments[index - 1]))
                if (prior is not None and prior.identified
                        and prior.predicted_end_seconds is not None
                        and position < prior.predicted_end_seconds):
                    return index - 1, _num(
                        segments[index - 1].get("start_seconds")), prior
            return index, _num(seg.get("start_seconds")), name
        for i, seg in enumerate(segments):
            if position < _num(seg.get("end_seconds")) \
                    or position < _num(seg.get("start_seconds")):
                if i > 0 and position >= _num(
                        segments[i - 1].get("end_seconds")):
                    return i, _num(seg.get("start_seconds")), \
                        names.get(_key(seg))
                return None
        if pending and position >= _num(last.get("end_seconds")):
            return len(segments), predicted, None
        return None

    def current_segment_name(self, block: Optional[dict]):
        """(segment_index, SegmentName) for the segment at the playback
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
        if _num(block.get("behind_live_seconds")) <= BEHIND_LIVE_THRESHOLD_SECONDS:
            return None
        return self.current_segment_name(block)


