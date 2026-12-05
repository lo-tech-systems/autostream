"""autostream_state -- the process's immutable state snapshot.

store() is the process singleton: snapshot() for readers, claim() for the one
module that writes each part. The part types, their digests and the pure
helpers that read one snapshot are public here; the machinery behind them is
in the submodules.
"""
from .freeze import FrozenDict, thaw
from .parts import (
    MISSING_RATE_TEXTS,
    PART_NAMES,
    RATE_MATCHING_NOTE_DEFAULT,
    SAMPLE_RATE_LABEL,
    SAMPLE_RATE_TEXT_FAILED,
    SAMPLE_RATE_TEXT_NOT_RUNNING,
    SAMPLE_RATE_TEXT_OFFLINE,
    AppliancePart,
    DefaultMemberView,
    DevicesPart,
    DialsPart,
    EqPart,
    HealthPart,
    InputEntry,
    InputsPart,
    MonitorRuntimeInfo,
    OutputsPart,
    OutputUnitView,
    PeersPart,
    RepeatPart,
    SessionPart,
    SettingsPart,
    Snapshot,
    StartFailure,
    TrackPart,
    WarningEntry,
    WarningsPart,
    active_track,
    empty_playback_snapshot,
    eq_band_digest,
    format_khz,
    outputs_list_digest,
    outputs_mute_digest,
    outputs_volume_digest,
    repeat_digest,
    repeat_recording_origin,
    replay_origin_input,
    session_source_input_index,
    track_digest,
    track_for_input,
)
from .store import Change, Origin, WriterTaken, store

__all__ = [
    "store", "PART_NAMES", "Snapshot", "Change", "Origin", "FrozenDict", "thaw", "WriterTaken",
    "SessionPart", "RepeatPart", "TrackPart", "InputEntry", "InputsPart",
    "MonitorRuntimeInfo", "HealthPart", "SettingsPart",
    "OutputsPart", "OutputUnitView", "DefaultMemberView", "StartFailure", "EqPart", "DevicesPart", "eq_band_digest",
    "AppliancePart", "DialsPart", "WarningEntry", "WarningsPart", "PeersPart",
    "outputs_list_digest", "outputs_volume_digest", "outputs_mute_digest",
    "RATE_MATCHING_NOTE_DEFAULT", "SAMPLE_RATE_LABEL", "SAMPLE_RATE_TEXT_NOT_RUNNING",
    "SAMPLE_RATE_TEXT_OFFLINE", "SAMPLE_RATE_TEXT_FAILED",
    "MISSING_RATE_TEXTS",
    "empty_playback_snapshot", "format_khz", "repeat_digest", "track_digest",
    "replay_origin_input", "repeat_recording_origin",
    "session_source_input_index", "active_track", "track_for_input",
]
