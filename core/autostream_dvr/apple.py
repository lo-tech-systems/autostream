"""Apple view: one current track in, receiver decisions out.

Selection of the current track belongs to the manifest, live
identification and controller. This module only maps receiver
commands against the selected track's capabilities; it reads no
status block and touches no monitor.
"""
from __future__ import annotations

import math
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from autostream_current_track import CurrentTrack

RECEIVER_COMMANDS = {
    "paus": "pause",
    "play": "play",
    "nitm": "next",
    "pitm": "previous",
}


def receiver_transport(verb: str, value, current: Optional[CurrentTrack]):
    """Map a receiver verb to (transport command, position or None).

    Commands the current track's capabilities do not allow return
    None: a live track cannot be scrubbed or skipped, and its pause
    is the speaker hold, not a transport command.
    """
    if current is None:
        return None
    if verb in ("paus", "play"):
        if not current.capabilities.transport:
            return None
        return RECEIVER_COMMANDS[verb], None
    if verb in ("nitm", "pitm"):
        if not current.capabilities.skip:
            return None
        return RECEIVER_COMMANDS[verb], None
    if verb != "spos" or not current.capabilities.seek \
            or current.seek_base is None:
        return None
    try:
        within = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(within):
        return None
    return "seek", max(0.0, current.seek_base + within)
