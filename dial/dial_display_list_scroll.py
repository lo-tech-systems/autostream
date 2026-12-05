"""dial_display_list_scroll.py -- the timing of a list's scroll slide.

On the tiers whose lists scroll, an up or down tap moves the list's first
row at once (dial_display_screens), and the rows then slide to it over
LIST_SCROLL_S instead of jumping. ListScroll is the slide's clock: which
list it belongs to, where it started and when. Its target is always the
list's own first row, read at each frame, so a second tap mid-slide, or a
row rebuild that clamps the list, bends the slide toward the new target
rather than starting it over. The slide's clock starts when its first frame
is sent, not at the tap: the first frame builds the strip and the static
screen and can take longer than the slide itself on a small board, and a
clock started at the tap would then be over before anything moved. The
frames themselves are composed by dial_display_list_strip.

Pure state: no Pillow, no threads. The repaint thread starts, reads and
clears it under the display's lock, and the timer row reads it lock-free
(a stale read costs one extra repaint, which sends nothing when the frame
is unchanged).

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from dial_display_controls import DEADLINE_PAD_S, REVEAL_FRAME_GAP_S

# How long one scroll slide takes, whatever the number of rows it moves.
LIST_SCROLL_S = 0.3


def _ease(t: float) -> float:
    """Smoothstep: a gentle start and a gentle stop."""
    return t * t * (3 - 2 * t)


class ListScroll:
    """The slide under way, if any: the list it moves (*screen*), the
    position it started from (in rows, fractional when it started mid-way
    through another slide), when it started, and when its last frame was
    sent (for the frame gap, as the reveal slide does)."""

    def __init__(self) -> None:
        self.screen: "str | None" = None
        self.from_pos = 0.0
        self.started_at = 0.0
        self.frame_at = 0.0
        self.moving = False

    def start(self, screen: str, from_pos: float, now: float) -> None:
        """Start a slide of *screen*'s list from *from_pos* (in rows)."""
        self.screen = screen
        self.from_pos = from_pos
        self.started_at = now
        self.frame_at = 0.0
        self.moving = False

    def stop(self) -> None:
        """Drop any slide (the list closed, or another screen opened)."""
        self.screen = None
        self.started_at = 0.0

    def position(self, screen: str, target: int, now: float) -> "float | None":
        """Where *screen*'s list is drawn at *now*, in rows from its top, on
        its way to *target*; None when no slide of that list is running (it
        is drawn settled at its first row)."""
        started = self.started_at
        if not started or self.screen != screen:
            return None
        if not self.moving:
            return self.from_pos
        t = (now - started) / LIST_SCROLL_S
        if t >= 1.0:
            return None
        return self.from_pos + (target - self.from_pos) * _ease(max(0.0, t))

    def sent(self, now: float) -> None:
        """A slide frame has just been sent. The first one starts the clock."""
        if not self.moving:
            self.moving = True
            self.started_at = now
        self.frame_at = now

    def deadline(self, now: float) -> "float | None":
        """When the next slide frame is due, or the settled frame once the
        slide is over; None with no slide. As the reveal slide's: a short gap
        after the last frame, never later than the end, which carries the
        usual small margin."""
        started = self.started_at
        if not started:
            return None
        next_frame = max(now, self.frame_at + REVEAL_FRAME_GAP_S)
        end = started + LIST_SCROLL_S
        return next_frame if next_frame < end else max(now, end + DEADLINE_PAD_S)

    def over(self, started: float, now: float) -> bool:
        """Whether the slide that started at *started* has run its time;
        never before its first frame has been sent."""
        return self.moving and now >= started + LIST_SCROLL_S

    def clear_if(self, started: float) -> None:
        """Clear the slide if it is still the one that started at *started*
        (a tap may have started another since)."""
        if self.started_at == started:
            self.stop()
