"""Live identification as a current track.

A validated identification result carries the match offset within the
track and its catalog duration; anchoring those to the snapshot that
produced them gives the live track clock while DVR is off.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional

from autostream_current_track import (
    Capabilities, CurrentTrack, TrackMetadata,
)


@dataclass(frozen=True)
class LiveTrackAnchor:
    """A live identification anchored to its snapshot.

    *offset* is the match position within the track at the start of
    the identification snapshot, and *sample_start_at* is when that
    snapshot began, so the track position at any later moment is
    offset plus elapsed time. Anchoring to the snapshot, not to when
    recognition returned, keeps catalog and provider latency out of
    the clock. *generation* ties the anchor to the identification
    cycle that produced it; a track change, session reset or service
    swap moves the generation and stales it.
    """

    identity: tuple
    metadata: TrackMetadata
    offset: float
    sample_start_at: float
    length: float
    generation: int

    @staticmethod
    def identity_of(result) -> tuple:
        track_id = getattr(result, "track_id", "") or ""
        if track_id:
            return ("live", track_id)
        return ("live", result.title, result.artist, result.album)

    @classmethod
    def from_result(cls, result, sample_start_at, generation):
        """Anchor for an identification *result*, or None when the
        match carries no usable offset/catalog duration pair. The
        result's fields are validated by its producers; the only
        check left here is this clock's own: the offset must lie
        inside the track."""
        if result is None or not getattr(result, "has_identity", False):
            return None
        offset = result.offset_s
        length = result.duration_s
        if offset is None or length is None \
                or not isinstance(sample_start_at, (int, float)) \
                or isinstance(sample_start_at, bool) \
                or not math.isfinite(sample_start_at) \
                or not 0.0 <= offset < length:
            return None
        return cls(
            identity=cls.identity_of(result),
            metadata=TrackMetadata(
                title=result.title, artist=result.artist,
                album=result.album, artwork_url=result.artwork_url),
            offset=float(offset),
            sample_start_at=float(sample_start_at),
            length=float(length),
            generation=generation,
        )

    def current(self, now: float, generation: int) -> Optional[CurrentTrack]:
        """The live current track at *now*, or None when the anchor
        is stale (generation moved) or expired (the track has run
        past its catalog length). A live track cannot be scrubbed,
        skipped or transport-paused, and its clock keeps running
        while a speaker pause holds the output: the record does not
        stop for the hold."""
        if generation != self.generation:
            return None
        position = self.offset + (now - self.sample_start_at)
        if position < 0.0 or position >= self.length:
            return None
        return CurrentTrack(
            identity=self.identity,
            metadata=self.metadata,
            position=position,
            length=self.length,
            seek_base=None,
            capabilities=Capabilities(),
            paused=False,
        )
