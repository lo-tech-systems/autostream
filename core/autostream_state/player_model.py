"""autostream_state.player_model -- what a player's rows can be taken to say.

What the output authority may conclude from a player, by what the player
reports. Two players exist. owntone-mini's rows carry a session object, so a
row says whether a speaker is starting, playing or failed; it answers a
speaker request at once, reports every transition as an output_state event and
retries a lost speaker itself. Upstream OwnTone (an install made with
--owntone=full) says only whether a speaker is selected. session_rows tells
them apart: set by the first row that carries a session, or by the event
channel's hello, and kept.

recovery_fields says the player announces its retry plan (session.retry on
rows, retry_state on events): its hello lists "recovery", or a row carried
the object.

Each question the authority asks of a row is answered here, so the authority
asks it by name instead of testing a flag. Pure: no lock, no clock, no units.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from autostream_players import OutputInfo


class PendingStart(Enum):
    """What a row says of a start the authority is waiting for, when it has
    not shown its result."""
    WAIT = "wait"          # still starting
    NO_WAIT = "no_wait"    # taken with nothing playing: it starts with the playback
    FAILED = "failed"      # over, and the speaker is off: it did not start


def taking_audio(row: OutputInfo) -> bool:
    """The row's speaker takes the audio: its session is connected or
    streaming, or the row has no session (a player that says only whether
    a speaker is selected)."""
    return row.session_state in ("", "connected", "streaming")


def player_retrying(row: OutputInfo) -> bool:
    """The row has failed and the player says it will try again: read as
    still starting. The player's own row reads connecting while a retry
    waits; this covers a member's failed event merged into the row."""
    return row.session_state == "failed" and row.session_retry_state == "waiting"


@dataclass(frozen=True)
class PlayerModel:
    session_rows: bool = False
    recovery_fields: bool = False
    @property
    def follows_hold(self) -> bool:
        """The rows say whether a speaker is held."""
        return self.session_rows

    @property
    def reselects_an_off_row(self) -> bool:
        """A wanted speaker whose row reads off is selected again. Without
        session rows an off row may be the player's own deselect (a device
        pause, a failed start), which is followed instead."""
        return self.session_rows

    @property
    def off_means_between_retries(self) -> bool:
        """A wanted speaker, off after a start of the authority's that is to
        be retried, has failed: the player cannot report it otherwise."""
        return not self.session_rows

    def availability(self, row: OutputInfo, selected: bool) -> str:
        if not self.session_rows:
            return "password" if (row.needs_auth_key or row.pin_pending) else "ok"
        state = row.session_state
        if state in ("streaming", "connected"):
            return "ok"
        if state in ("startup", "connecting"):
            return "starting"
        if state == "stopping":
            # Still ending its session: wanted again, it starts once that is done
            return "starting" if selected else "ok"
        if state == "failed":
            return "starting" if player_retrying(row) else "failed"
        if state == "password":
            return "password"
        return "starting" if selected else "ok"

    def connecting(self, row: OutputInfo) -> bool:
        """A wanted speaker is not playing yet."""
        if self.session_rows:
            return row.session_state != "streaming"
        return not row.selected

    def streaming(self, row: OutputInfo) -> bool:
        """The speaker plays, for the last-played-at record."""
        if self.session_rows:
            return row.session_state in ("streaming", "connected")
        return row.selected

    def result_shown(self, row: OutputInfo, availability: str) -> bool:
        """A start has shown how it went."""
        if self.session_rows:
            return (row.session_state in ("streaming", "connected", "password")
                    or (row.session_state == "failed" and not player_retrying(row)))
        return row.selected or availability == "password"

    def pending_start(self, row: OutputInfo) -> PendingStart:
        """A start being waited for whose result the row does not show."""
        if self.session_rows and row.selected and row.session_state == "stopped":
            return PendingStart.NO_WAIT
        if not self.session_rows and not row.selected:
            # The player answers a read only after the start it was busy with
            # has ended, so a speaker still off now did not start
            return PendingStart.FAILED
        return PendingStart.WAIT
