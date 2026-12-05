"""autostream_state.lost_backoff -- how long the authority waits before it
selects a speaker again after the player has spent its own retries on it.
The wait doubles from 10 s to a cap of 40 s; it starts afresh once the
speaker has streamed for 10 s, or when a person switches it on. Pure: no
clock, no lock, no log; the authority calls it with its own time.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

FIRST_S = 10.0     # the first wait
CAP_S = 40.0       # the longest wait
STABLE_S = 10.0    # streaming this long earns a fresh count; the player uses the same figure


@dataclass
class LostBackoff:
    count: int = 0                           # give-ups since the count was last reset
    next_at: float = 0.0                     # when the next select may be made; 0.0: at once
    streaming_since: Optional[float] = None  # when the current stream began; None: not streaming

    def gap(self) -> float:
        """The wait after the latest give-up: 10, 20, 40, 40 ... s; 0 before any."""
        return 0.0 if self.count == 0 else min(FIRST_S * 2 ** (self.count - 1), CAP_S)

    def give_up(self, now: float) -> float:
        """The player gave up on the speaker: arm the next select and return the wait."""
        self.count += 1
        self.next_at = now + self.gap()
        return self.gap()

    def due(self, now: float) -> bool:
        return now >= self.next_at

    def streaming(self, now: float) -> None:
        """The speaker began to stream (the edge, not a repeated report)."""
        if self.streaming_since is None:
            self.streaming_since = now

    def lost(self, now: float) -> None:
        """The speaker stopped streaming. A stream that lasted STABLE_S
        resets the count, judged here, lazily, as the player judges its own."""
        if self.streaming_since is not None and now - self.streaming_since >= STABLE_S:
            self.count = 0
            self.next_at = 0.0
        self.streaming_since = None

    def selected(self) -> None:
        """A person switched the speaker on: a fresh count."""
        self.count = 0
        self.next_at = 0.0
        self.streaming_since = None
