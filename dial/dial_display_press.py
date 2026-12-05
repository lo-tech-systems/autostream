"""dial_display_press.py — how long a tap's pressed highlight stays on the panel.

A tap acts when the finger lifts (see dial_touch), which on a quick tap can be
before any frame showing the press has been sent. Without a rule the action's
screen change would then repaint over a press nobody saw. PressHold is that
rule, kept in one place: once a press has been released, what it does (a
screen change, a page turn, the clearing of the highlight itself) waits until
a frame showing the press has been on the panel for PRESS_MIN_SHOWN_S.

PressHold is plain state with no clock of its own and no lock: the touch
thread marks a press and its release, the repaint thread records the frames it
pushes and asks whether to hold. Each field is a single reference write, the
discipline the display's other touch/repaint hand-offs use, so a stale read
costs at most one repaint's difference in how long a highlight shows.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

# How long a frame showing a press stays up before the tap's effect lands:
# long enough to read as feedback, short enough to feel immediate.
PRESS_MIN_SHOWN_S = 0.07


class PressHold:
    """The one press the display is showing: whether the finger has lifted,
    and when a frame showing it was first pushed."""

    def __init__(self) -> None:
        self._shown_at: "float | None" = None
        self._released = False

    @property
    def released(self) -> bool:
        return self._released

    def press(self) -> None:
        """A new press is down: nothing of it has been shown yet."""
        self._shown_at = None
        self._released = False

    def release(self) -> None:
        """The finger lifted: the press may now be taken down, once shown."""
        self._released = True

    def frame_pushed(self, now: float) -> None:
        """A frame that drew the press has left for the panel. Only the
        first such frame counts: the time shown runs from then."""
        if self._shown_at is None:
            self._shown_at = now

    def holding(self, now: float) -> bool:
        """True while a released press must stay up: no frame has shown it
        yet, or not for long enough."""
        return self._released and (self._shown_at is None or now < self._shown_at + PRESS_MIN_SHOWN_S)

    def deadline(self) -> "float | None":
        """When a released press has been shown long enough, or None while
        nothing is waiting on a clock (a press still down, or not yet shown:
        the frame that shows it re-evaluates this)."""
        if self._released and self._shown_at is not None:
            return self._shown_at + PRESS_MIN_SHOWN_S
        return None

    def clear(self) -> None:
        """The press is gone."""
        self._shown_at = None
        self._released = False
