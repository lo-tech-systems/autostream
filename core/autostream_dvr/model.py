from dataclasses import dataclass
from typing import Optional

from track_id.models import STATE_IDENTIFIED, TrackIdentificationResult
from enum import Enum

# Mirrors Transport::kLiveEpsilonS in autostream_dvr_transport.h.
LIVE_EPSILON_SECONDS = 0.25


class LoopMode(str, Enum):
    ONCE = "once"
    ALL = "repeat_all"
    TRACK = "repeat_track"

    @classmethod
    def _missing_(cls, value):
        # "repeat_side" is the pre-rename name; accepted, never emitted.
        if value == "repeat_side":
            return cls.ALL
        return None

    def next(self):
        modes = list(type(self))
        return modes[(modes.index(self) + 1) % len(modes)]


def canonical_loop_mode_name(value: object) -> Optional[str]:
    """Canonical wire name for *value*, or None if not a loop mode.

    The one parse boundary for loop-mode strings: every caller that
    accepts a mode from config, an ack, or a status block routes it
    through here and emits the canonical name.
    """
    if not isinstance(value, str):
        return None
    try:
        return LoopMode(value.strip().lower()).value
    except ValueError:
        return None


@dataclass(frozen=True)
class Track:
    start: float
    end: float | None = None
    refined_start: float | None = None
    duration: float | None = None
    offset: float | None = None
    sample_start: float | None = None

    @property
    def playback_start(self) -> float:
        return self.refined_start if self.refined_start is not None else self.start

STATE_PENDING = "pending"  # recorded, not yet attempted


@dataclass
class TrackName:
    """One recorded track's naming state. Identity fields live on the shared
    TrackIdentificationResult; only DVR scheduling/offset state is here."""
    state: str = STATE_PENDING
    result: Optional[TrackIdentificationResult] = None
    attempts: int = 0
    next_retry_at: float = 0.0
    offset_s: Optional[float] = None
    sample_start_seconds: Optional[float] = None
    duration_s: Optional[float] = None
    refined_start_seconds: Optional[float] = None
    predicted_end_seconds: Optional[float] = None
    # Album Shazam actually recognised, before any consistency vote
    # reassigns result.album. Voting always scores against this, so
    # a reassignment cannot flip-flop on the next poll.
    recognized_album: str = ""

    @property
    def title(self) -> str:
        return self.result.title if self.result else ""

    @property
    def artist(self) -> str:
        return self.result.artist if self.result else ""

    @property
    def album(self) -> str:
        return self.result.album if self.result else ""

    @property
    def artwork_url(self) -> str:
        return self.result.artwork_url if self.result else ""

    @property
    def track_id(self) -> str:
        return self.result.track_id if self.result else ""

    @property
    def identified(self) -> bool:
        return self.state == STATE_IDENTIFIED and bool(
            self.result and self.result.has_identity)




@dataclass(frozen=True)
class RecognitionJob:
    # Cache key: the segment's absolute start (float), or a probe tuple.
    key: object
    segment_index: int
    sample_start_seconds: float
    sample_seconds: int
    attempt: int
    segment_start_seconds: float = 0.0
    # track when no gap boundary appeared. boundary_seconds is the
    # predicted prior-track end to split at on a different-track match.
    probe: bool = False
    boundary_seconds: float = 0.0
    prior_key: object = None
    # Buffer epoch the job was scheduled in; a completion landing
    # after a reset/clear-all (epoch moved) is stale and dropped.
    epoch: Optional[int] = None
    # Silence actually heard before this segment (next start minus
    # prior programme end). A heard gap is placement evidence: the
    # recognised offset does not move such a boundary.
    heard_gap_seconds: float = 0.0
    prior_segment_start_seconds: Optional[float] = None


