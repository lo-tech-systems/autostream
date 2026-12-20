from autostream_current_track import (
    Capabilities, CurrentTrack, TrackMetadata,
)
from autostream_dvr.apple import receiver_transport
from autostream_dvr.model import LoopMode, canonical_loop_mode_name


def _dvr_track():
    return CurrentTrack(
        identity=(1, 98.0, "Song"),
        metadata=TrackMetadata(title="Song", artist="Artist"),
        position=67.0, length=407.0, seek_base=98.0,
        capabilities=Capabilities(
            seek=True, skip=True, transport=True, owns_metadata=True))


def test_receiver_transport_uses_current_track_capabilities():
    current = _dvr_track()
    assert receiver_transport("nitm", None, current) == ("next", None)
    assert receiver_transport("pitm", None, current) == ("previous", None)
    assert receiver_transport("paus", None, current) == ("pause", None)
    assert receiver_transport("play", None, current) == ("play", None)
    assert receiver_transport("spos", "12.5", current) == ("seek", 110.5)
    assert receiver_transport("spos", "bad", current) is None
    assert receiver_transport("spos", "nan", current) is None
    assert receiver_transport("spos", "1", None) is None


def test_live_track_cannot_be_scrubbed_skipped_or_transport_paused():
    current = CurrentTrack(
        identity=("live", "Song"),
        metadata=TrackMetadata(title="Song"),
        position=65.0, length=407.0)
    assert current.progress == (65.0, 407.0)
    for verb in ("spos", "nitm", "pitm", "paus", "play"):
        assert receiver_transport(verb, "12.5", current) is None


def test_unknown_length_has_no_track_progress():
    current = CurrentTrack(identity=(1, 0.0, None), position=65.0)
    assert current.progress is None


def test_loop_mode_values_and_cycle_order():
    # Declaration order is the cycle order the daemon walks.
    assert [mode.value for mode in LoopMode] == [
        "once", "repeat_all", "repeat_track"]
    assert canonical_loop_mode_name(" Repeat_All ") == "repeat_all"
    # The pre-rename name is only accepted at the persisted-config
    # boundary, not on the wire.
    assert canonical_loop_mode_name("repeat_side") is None
