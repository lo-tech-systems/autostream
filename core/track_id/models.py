"""track_id.models — normalized dataclasses for track identification."""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Optional

# Public state strings.
STATE_DISABLED = "disabled"
STATE_WAITING = "waiting_for_audio"
STATE_ANALYSING = "analysing"
STATE_IDENTIFIED = "identified"
STATE_NOT_FOUND = "not_found"
STATE_ERROR = "error"

_VALID_STATES = frozenset({
    STATE_DISABLED, STATE_WAITING, STATE_ANALYSING,
    STATE_IDENTIFIED, STATE_NOT_FOUND, STATE_ERROR,
})

_STATE_TEXT = {
    STATE_DISABLED: "",
    STATE_WAITING: "Waiting for audio",
    STATE_ANALYSING: "Analysing",
    STATE_IDENTIFIED: "Track identified",
    STATE_NOT_FOUND: "Listening",
    STATE_ERROR: "Identification unavailable",
}


def state_status_text(state: str) -> str:
    """Return default UI status text for a state string."""
    return _STATE_TEXT.get(state, "")


@dataclass(frozen=True)
class TrackArtwork:
    url: str = ""
    source: str = ""
    width: Optional[int] = None
    height: Optional[int] = None

    # No URL validation here: this dataclass's url is never fetched
    # directly -- autostream_artwork.fetch_artwork()'s
    # own artwork_url_eligible() is the single authority that gates the
    # actual network fetch, and re-validates every redirect hop too. A
    # second, weaker check here (formerly _validate_artwork_url(), which
    # admitted plain http:// and IP literals artwork_url_eligible() would
    # reject) only affected what URL string appeared in this object and in
    # public API fields before any fetch happened -- never the fetch path
    # itself -- so removing it is a no-op for anything that was ever
    # actually retrieved.


# Sanity range for a song duration; outside it the value is not trusted
# as a track clock or boundary predictor (interludes, DJ mixes, bad
# catalog rows). Producers validate against it once, here, so every
# consumer can trust the fields it reads.
MIN_TRACK_DURATION_SECONDS = 30.0
MAX_TRACK_DURATION_SECONDS = 1800.0


def _validated_seconds(value, low, high):
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or not low <= value <= high:
        return None
    return float(value)


@dataclass(frozen=True)
class TrackIdentificationResult:
    """Normalized, validated result from a provider's identify() call.

    offset_s and duration_s are sanity-checked on construction:
    implausible values become None rather than reaching consumers.
    """
    matched: bool
    title: str = ""
    artist: str = ""
    album: str = ""
    artwork: Optional[TrackArtwork] = None
    provider: str = ""
    confidence: Optional[float] = None
    # Match position within the track (Shazam matches[].offset),
    # catalog track id, and catalog duration when known. Optional so
    # providers without them are unchanged.
    offset_s: Optional[float] = None
    track_id: str = ""
    duration_s: Optional[float] = None
    external_ids: dict = field(default_factory=dict)
    source_detail: str = ""
    is_configuration_error: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "offset_s", _validated_seconds(
            self.offset_s, 0.0, MAX_TRACK_DURATION_SECONDS))
        object.__setattr__(self, "duration_s", _validated_seconds(
            self.duration_s, MIN_TRACK_DURATION_SECONDS,
            MAX_TRACK_DURATION_SECONDS))

    @property
    def artwork_url(self) -> str:
        return self.artwork.url if self.artwork else ""

    @property
    def has_identity(self) -> bool:
        """Matched with a name to publish (title or artist)."""
        return self.matched and bool(self.title or self.artist)

    def to_public_dict(self) -> dict:
        return {
            "matched": self.matched,
            "title": self.title,
            "artist": self.artist,
            "album": self.album,
            "artwork_url": self.artwork_url,
            "provider": self.provider,
            "confidence": self.confidence,
        }


@dataclass(frozen=True)
class TrackIdentificationSnapshot:
    """Thread-safe immutable snapshot of the current identification state.

    Used by build_home_state() and the Web UI. Never contains raw provider
    payloads, full fingerprints, or API keys.
    """
    enabled: bool
    state: str
    status_text: str
    input_index: Optional[int] = None
    provider: str = ""
    title: str = ""
    artist: str = ""
    album: str = ""
    artwork_url: str = ""
    confidence: Optional[float] = None
    updated_at: Optional[float] = None
    last_attempt_at: Optional[float] = None
    error: str = ""
    # Diagnostics: when the next identification attempt is scheduled and
    # why (e.g. "initial", "match", "no_match", "rate_limit"; see
    # AudioMonitor._schedule_track_id_attempt()). None/"" when nothing is
    # currently scheduled (service disabled, or an attempt is in flight).
    next_attempt_at: Optional[float] = None
    next_attempt_reason: str = ""

    def to_public_dict(self) -> dict:
        return {
            "enabled": self.enabled,
            "state": self.state,
            "status_text": self.status_text,
            "input_index": self.input_index,
            "provider": self.provider,
            "title": self.title,
            "artist": self.artist,
            "album": self.album,
            "artwork_url": self.artwork_url,
            "confidence": self.confidence,
            "updated_at": self.updated_at,
            "last_attempt_at": self.last_attempt_at,
            "error": self.error,
            "next_attempt_at": self.next_attempt_at,
            "next_attempt_reason": self.next_attempt_reason,
        }


def disabled_snapshot() -> TrackIdentificationSnapshot:
    return TrackIdentificationSnapshot(
        enabled=False,
        state=STATE_DISABLED,
        status_text=state_status_text(STATE_DISABLED),
    )


def waiting_snapshot(
    *,
    input_index: Optional[int] = None,
    next_attempt_at: Optional[float] = None,
    next_attempt_reason: str = "",
) -> TrackIdentificationSnapshot:
    return TrackIdentificationSnapshot(
        enabled=True,
        state=STATE_WAITING,
        status_text=state_status_text(STATE_WAITING),
        input_index=input_index,
        next_attempt_at=next_attempt_at,
        next_attempt_reason=next_attempt_reason,
    )


class TrackIDRateLimitedError(Exception):
    """Raised by any provider that receives a rate-limit response from its upstream.

    *retry_after_seconds* is threaded through from the provider layer when
    it can extract a Retry-After-equivalent value from the upstream
    response -- None when the provider has no such value, which is the
    common case today (neither vibra_client.py
    nor vibra_shazam.py's upstream currently returns one). _ti_worker uses
    it in place of the fixed TRACK_ID_RATE_LIMIT_BACKOFF_SECONDS constant
    when present and positive.
    """

    def __init__(self, message: str = "", retry_after_seconds: Optional[float] = None) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


class TrackIDProviderUnreachableError(Exception):
    """Raised when the provider (or its upstream) could not be reached at
    all -- network/DNS/timeout failures -- as distinct from a config error
    or an upstream response the provider understood and rejected.

    This shares the rate-limit backoff bucket
    (TRACK_ID_RATE_LIMIT_BACKOFF_SECONDS) rather than the generic
    config-error one, since a flaky network should not be retried more
    aggressively than an explicit rate limit -- both call for backing off
    from the same upstream, not immediately hammering it again.
    """


class TrackIDUpstreamRejectionError(Exception):
    """Raised when the upstream service rejects a request with HTTP 403 or 406."""

    def __init__(self, http_status: int) -> None:
        super().__init__(f"upstream rejected request (http_status={http_status})")
        self.http_status = http_status
