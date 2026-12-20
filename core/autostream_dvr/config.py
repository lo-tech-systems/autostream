"""Buffered playback controls settings and validation.

The JSON section is ``buffered_playback``; mainline config parsing
delegates that section here and re-exports the names its other
callers use.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional

from .model import LoopMode, canonical_loop_mode_name


# DVR (Buffered Playback Controls): loop modes in cycle order.
BUFFERED_PLAYBACK_LOOP_MODES = tuple(mode.value for mode in LoopMode)
BUFFERED_PLAYBACK_LOOP_DEFAULT = "once"


def normalize_buffered_playback_loop_mode(value: object) -> str:
    """Canonical loop mode for *value*, else the default.

    The persistence boundary: a config saved before the rename may
    still carry "repeat_side", which reads as repeat_all here and is
    written back canonical on the next save. The wire and intent
    boundaries no longer accept it.
    """
    if isinstance(value, str) and value.strip().lower() == "repeat_side":
        return LoopMode.ALL.value
    return canonical_loop_mode_name(value) or BUFFERED_PLAYBACK_LOOP_DEFAULT


# Playback comfort, not detection: wider than the track-change knob's
# [0.5, 5] because 0 (skip recorded silence entirely) and a long
# allowance (hear the side break almost whole) are both legitimate.
BUFFERED_PLAYBACK_MAX_RECORDED_SILENCE_DEFAULT = 3.0
BUFFERED_PLAYBACK_MAX_RECORDED_SILENCE_MIN = 0.0
BUFFERED_PLAYBACK_MAX_RECORDED_SILENCE_MAX = 30.0


def normalize_buffered_playback_max_recorded_silence_seconds(
        value: object) -> float:
    """Clamp to [0, 30]; default for invalid/non-finite input."""
    try:
        v = float(str(value))  # type: ignore[arg-type]
    except Exception:
        return BUFFERED_PLAYBACK_MAX_RECORDED_SILENCE_DEFAULT
    if not math.isfinite(v):
        return BUFFERED_PLAYBACK_MAX_RECORDED_SILENCE_DEFAULT
    return max(BUFFERED_PLAYBACK_MAX_RECORDED_SILENCE_MIN,
               min(BUFFERED_PLAYBACK_MAX_RECORDED_SILENCE_MAX, v))


# Auto-clear delay choices (seconds); None in the config means Never.
# The Setup slider steps through these plus Never; a hand-edited
# in-between value normalises to the nearest step (ties to the lower).
BUFFERED_PLAYBACK_AUTO_CLEAR_STEPS = (
    120, 180, 300, 600, 900, 1800, 3600, 5400, 7200)
BUFFERED_PLAYBACK_AUTO_CLEAR_DEFAULT = 7200


def normalize_buffered_playback_auto_clear_seconds(
        value: object) -> Optional[int]:
    """None (Never) stays None; a number snaps to the nearest step;
    anything else falls back to the default. Absence is the caller's
    job: parse_config passes the default for a missing key, so only an
    explicit JSON null means Never."""
    if value is None:
        return None
    if isinstance(value, bool):
        return BUFFERED_PLAYBACK_AUTO_CLEAR_DEFAULT
    try:
        v = float(str(value).strip())  # type: ignore[arg-type]
    except Exception:
        return BUFFERED_PLAYBACK_AUTO_CLEAR_DEFAULT
    if not math.isfinite(v):
        return BUFFERED_PLAYBACK_AUTO_CLEAR_DEFAULT
    return min(BUFFERED_PLAYBACK_AUTO_CLEAR_STEPS,
               key=lambda step: abs(step - v))


@dataclass(frozen=True)
class BufferedPlaybackConfig:
    """Buffered playback controls (JSON section buffered_playback).

    Namespaced so mainline ignores it. When enabled, recording is
    always-on (the repeat buffer, codec/target from the repeat section)
    and receiver transport commands drive the DVR instead of only
    holding speakers. Live-applied via set_dvr_enabled + dvr_loop.
    """
    enabled: bool = False
    loop_mode: str = BUFFERED_PLAYBACK_LOOP_DEFAULT
    # At most this much recorded silence is heard between tracks;
    # the rest of a longer gap is skipped during playback.
    max_recorded_silence_seconds: float = (
        BUFFERED_PLAYBACK_MAX_RECORDED_SILENCE_DEFAULT)
    # Clear the buffer this long after playback ends; None = Never.
    auto_clear_seconds: Optional[int] = (
        BUFFERED_PLAYBACK_AUTO_CLEAR_DEFAULT)


def parse_buffered_playback(data: object) -> BufferedPlaybackConfig:
    """Parse the buffered_playback JSON section (missing = defaults)."""
    section = data if isinstance(data, dict) else {}
    return BufferedPlaybackConfig(
        enabled=bool(section.get("enabled", False)),
        loop_mode=normalize_buffered_playback_loop_mode(
            section.get("loop_mode")),
        max_recorded_silence_seconds=(
            normalize_buffered_playback_max_recorded_silence_seconds(
                section.get("max_recorded_silence_seconds"))),
        auto_clear_seconds=normalize_buffered_playback_auto_clear_seconds(
            section.get("auto_clear_seconds",
                        BUFFERED_PLAYBACK_AUTO_CLEAR_DEFAULT)),
    )
