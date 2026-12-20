"""The one current track selected for Now Playing and controls.

Producers (the DVR manifest and live identification) select this value;
session publishing and the Apple/web control surfaces consume it. It
carries no producer state and knows nothing about either surface.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class TrackMetadata:
    title: str = ""
    artist: str = ""
    album: str = ""
    artwork_url: str = ""


@dataclass(frozen=True)
class Capabilities:
    seek: bool = False
    skip: bool = False
    transport: bool = False
    owns_metadata: bool = False


@dataclass(frozen=True)
class CurrentTrack:
    """The track being shown, as selected once.

    *metadata* is None while the track is still being identified.
    *position* and *length* are seconds within the track; *length* is
    None when no catalog duration is known, leaving progress to the
    session fallback. *seek_base* is the buffer position a scrub
    offset is added to, or None when scrubbing is inactive.
    *identity* distinguishes this selection from the previous one for
    metadata and progress dedupe.
    """

    identity: tuple
    metadata: Optional[TrackMetadata] = None
    position: Optional[float] = None
    length: Optional[float] = None
    seek_base: Optional[float] = None
    capabilities: Capabilities = Capabilities()
    paused: bool = False

    @property
    def progress(self) -> Optional[tuple[float, float]]:
        if self.position is None or self.length is None \
                or not math.isfinite(self.position) \
                or not math.isfinite(self.length) or self.length <= 0:
            return None
        return max(0.0, self.position), float(self.length)
