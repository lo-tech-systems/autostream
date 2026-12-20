#!/usr/bin/env python3
"""
autostream_config.py

Copyright (c) 2025 Lo-tech Systems Limited. All rights reserved.

Single source of truth for:
- loading the JSON config file (/etc/autostream/autostream.json)
- loading and saving the runtime state file (/var/lib/autostream/autostream-state.json)
- parsing / defaults / derived values
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import logging
import math
import os
from pathlib import Path
import re
import stat
import threading
from typing import Mapping, Optional

from autostream_bluetooth_client import BLUETOOTH_CAPTURE_DEVICE, classify_loopback_hw

from autostream_dvr.config import (  # noqa: F401  (re-exported)
    BUFFERED_PLAYBACK_AUTO_CLEAR_DEFAULT,
    BUFFERED_PLAYBACK_AUTO_CLEAR_STEPS,
    BUFFERED_PLAYBACK_LOOP_DEFAULT,
    BUFFERED_PLAYBACK_LOOP_MODES,
    BUFFERED_PLAYBACK_MAX_RECORDED_SILENCE_DEFAULT,
    BUFFERED_PLAYBACK_MAX_RECORDED_SILENCE_MAX,
    BUFFERED_PLAYBACK_MAX_RECORDED_SILENCE_MIN,
    BufferedPlaybackConfig,
    canonical_loop_mode_name,
    normalize_buffered_playback_auto_clear_seconds,
    normalize_buffered_playback_loop_mode,
    normalize_buffered_playback_max_recorded_silence_seconds,
    parse_buffered_playback,
)

# Canonical path for the mutable runtime state file.
# Import this constant rather than hardcoding the path at call sites.
STATE_PATH = "/var/lib/autostream/autostream-state.json"

# Canonical path for the audio FIFO that the monitor writes and the playback
# backend reads. Import this constant rather than hardcoding the path at call
# sites. It lives under /run because everything below /tmp is subject to
# age-based cleanup: the FIFO would be deleted after a long idle period, and the
# backend would keep reading the deleted FIFO rather than the one we recreate.
# /run/autostream-pipes is created at boot by system/tmpfiles.d/autostream.conf.
FIFO_PATH = "/run/autostream-pipes/autostream.fifo"

DEFAULT_LOG_LEVEL = "warning"
VALID_LOG_LEVELS = ("fatal", "log", "warning", "info", "debug", "spam")
DEFAULT_MDNS_GRACE_PERIOD_SECONDS = 120
MIN_MDNS_GRACE_PERIOD_SECONDS = 60
MAX_MDNS_GRACE_PERIOD_SECONDS = 900

# Minimum playback hold: once a source (live input or replay) starts
# playback it owns playback for this many seconds before a silence timeout
# can end its session or a live-input transient can take over an active
# replay. 0 disables the hold entirely.
DEFAULT_MINIMUM_PLAYBACK_SECONDS = 30
MIN_MINIMUM_PLAYBACK_SECONDS = 0
MAX_MINIMUM_PLAYBACK_SECONDS = 300

DEFAULT_LOG_LEVEL_CHANGED_BY = "user"
VALID_LOG_LEVEL_CHANGED_BY = ("user", "system")

# Canonical UTC timestamp written by Autostream: YYYY-MM-DDTHH:MM:SSZ
_UTC_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

TRACK_ID_DEFAULT_PROVIDER = "vibra_shazam"
TRACK_ID_KNOWN_PROVIDERS = frozenset({"vibra_shazam"})

TRACK_ID_DEFAULT_ANALYSIS_LEAD_IN_SECONDS = 10
TRACK_ID_MIN_ANALYSIS_LEAD_IN_SECONDS = 0
TRACK_ID_MAX_ANALYSIS_LEAD_IN_SECONDS = 30

TRACK_ID_DEFAULT_SNAPSHOT_SECONDS = 15
TRACK_ID_MIN_SNAPSHOT_SECONDS = 5
TRACK_ID_MAX_SNAPSHOT_SECONDS = 20

TRACK_ID_DEFAULT_RETRY_SECONDS = 5
TRACK_ID_MIN_RETRY_SECONDS = 5
TRACK_ID_MAX_RETRY_SECONDS = 60

TRACK_ID_DEFAULT_REFRESH_SECONDS = 300
TRACK_ID_MIN_REFRESH_SECONDS = 60
TRACK_ID_MAX_REFRESH_SECONDS = 900

TRACK_ID_DEFAULT_TRACK_CHANGE_SILENCE_SECONDS = 1.25
TRACK_ID_MIN_TRACK_CHANGE_SILENCE_SECONDS = 0.5
TRACK_ID_MAX_TRACK_CHANGE_SILENCE_SECONDS = 5.0

# Internal policy constants — not user-configurable.
TRACK_ID_REFRESH_JITTER_SECONDS = 20
TRACK_ID_ERROR_RETRY_SECONDS = 30
TRACK_ID_RATE_LIMIT_BACKOFF_SECONDS = 120
TRACK_ID_UPSTREAM_REJECTION_BACKOFF_SECONDS = 300
DEFAULT_AIRPLAY_MODE = "default"
VALID_AIRPLAY_MODES = (
    "default",
    "raop",
    "airplay2",
    "airplay2_buffered",
    "airplay2_buffered_24",
    "airplay2_surround_stereo",
    "airplay2_surround_upmix",
)
# Modes carried over the AirPlay 2 buffered transport, including the surround
# variants that depend on it. They are selectable only while the backend's
# buffered-audio setting is on; when it goes off, outputs using one fall back to
# DEFAULT_AIRPLAY_MODE.
BUFFERED_AIRPLAY_MODES = (
    "airplay2_buffered",
    "airplay2_buffered_24",
    "airplay2_surround_stereo",
    "airplay2_surround_upmix",
)
DEFAULT_STYLUS_LIFE_HOURS = 0  # 0 = tracking disabled ("Don't track usage")
VALID_STYLUS_LIFE_HOURS = (100, 250, 500, 750, 1000)

# Maintenance tracking (drive belt, main bearing oil) — hours and elapsed-time options.
# 0 is the sentinel meaning "Don't track" for all maintenance thresholds.
VALID_MAINTENANCE_LIFE_HOURS = (0, 1000, 2000, 3000)        # drive belt
VALID_BEARING_LIFE_HOURS = (0, 200, 500, 1000, 2000)        # main bearing oil
VALID_MAINTENANCE_LIFE_YEARS = (0, 1, 2, 3, 4, 5)

AUDIO_PATH_CHOICES = ("max", "balanced", "fast")
AUDIO_PATH_DEFAULT = "balanced"


def normalize_audio_path(value: object, *, high_perf: bool) -> str:
    """Return a valid audio_path value for this hardware.

    Invalid/unrecognised input clamps to "balanced". "max" additionally
    demotes to "balanced" when *high_perf* is False -- BEST-tier monitor SRC
    is unaffordable on A53-class hardware (see autostream_system_stats.
    is_high_performance_pi()). Pure: callers supply the hardware
    classification rather than this function probing it, so every consumer
    (monitor-args composition, owntone resample-quality push, webui render)
    stays in lockstep with a single is_high_performance_pi() read.
    """
    text = str(value or "").strip().lower()
    if text not in AUDIO_PATH_CHOICES:
        return AUDIO_PATH_DEFAULT
    if text == "max" and not high_perf:
        return AUDIO_PATH_DEFAULT
    return text


# Silence-detection presets by input type. Turntable ADC noise floors sit
# well above line-level sources, so a turntable input needs a less sensitive
# (higher) threshold to avoid reading its own noise as continuous playback.
TURNTABLE_SILENCE_THRESHOLD_DBFS = -45.0
LINE_LEVEL_SILENCE_THRESHOLD_DBFS = -60.0

INPUT_TYPES = ("turntable", "cd", "line")
INPUT_TYPE_DEFAULT = "line"
INPUT_TYPE_LABELS = {"turntable": "Turntable", "cd": "CD", "line": "Line"}
INPUT_TYPE_SILENCE_THRESHOLD_DBFS = {
    "turntable": TURNTABLE_SILENCE_THRESHOLD_DBFS,
    "cd": LINE_LEVEL_SILENCE_THRESHOLD_DBFS,
    "line": LINE_LEVEL_SILENCE_THRESHOLD_DBFS,
}
# The sensitivity slider's range; a stored threshold outside it is clamped
# on parse.
SILENCE_THRESHOLD_MIN_DBFS = -70.0
SILENCE_THRESHOLD_MAX_DBFS = -30.0

# An input's "Start after": how much sound above its sensitivity level,
# within one second, starts playback (turntable and line inputs).
START_AFTER_MS_DEFAULT = 60
START_AFTER_MS_MIN = 30
START_AFTER_MS_MAX = 250

# An input's "Hiss reduction" Strength: 0 (Light) to 100 (Strong).
HISS_STRENGTH_DEFAULT = 60
HISS_STRENGTH_MIN = 0
HISS_STRENGTH_MAX = 100

# The appliance's inputs, by number. Inputs 1 and 2 are wired (each has a
# user-chosen capture device); input 3 is Bluetooth, whose device is the
# loopback the Bluetooth daemon feeds. Code that does something per input
# loops over these rather than naming the inputs.
INPUT_INDICES = (1, 2, 3)
WIRED_INPUT_INDICES = (1, 2)
BLUETOOTH_INPUT_INDEX = 3

# Whether an input with no "enabled" key is on: input 1 is, so every config
# written before the flag existed keeps working; the others are not.
_AUDIO_ENABLED_DEFAULT = {1: True, 2: False, 3: False}


def audio_section_name(index: int) -> str:
    """The config section of input *index* (``"audio1"`` ... ``"audio3"``)."""
    return f"audio{index}"


def normalize_input_type(value: object, default: str = INPUT_TYPE_DEFAULT) -> str:
    """Return one of INPUT_TYPES, or *default* for anything else."""
    text = str(value or "").strip().lower()
    return text if text in INPUT_TYPES else default


def input_type_label(input_type: object) -> str:
    return INPUT_TYPE_LABELS[normalize_input_type(input_type)]


def input_type_silence_threshold_dbfs(input_type: object) -> float:
    return INPUT_TYPE_SILENCE_THRESHOLD_DBFS[normalize_input_type(input_type)]


def clamp_silence_threshold_dbfs(value: object, default: float) -> float:
    """Clamp a stored threshold to the slider range; *default* for a missing
    or unusable value."""
    if value is None:
        return float(default)
    try:
        v = float(value)
    except (TypeError, ValueError):
        return float(default)
    if not math.isfinite(v):
        return float(default)
    return min(SILENCE_THRESHOLD_MAX_DBFS, max(SILENCE_THRESHOLD_MIN_DBFS, v))


def finite_db(value: object) -> float:
    """A dB setting from the config file: 0.0 when it is missing, NaN or
    infinite. json.load accepts NaN and Infinity, and the monitor refuses
    them, so a hand-edited file must not reach it with one. A value that is
    not a number raises ValueError, as it always has."""
    number = float(value or 0.0)  # type: ignore[arg-type]
    return number if math.isfinite(number) else 0.0


def normalize_start_after_ms(value: object) -> int:
    """Return a Start after time clamped to its range; the default for a
    missing or unusable value."""
    if isinstance(value, bool):
        return START_AFTER_MS_DEFAULT
    try:
        v = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return START_AFTER_MS_DEFAULT
    if not math.isfinite(v):
        return START_AFTER_MS_DEFAULT
    return int(min(START_AFTER_MS_MAX, max(START_AFTER_MS_MIN, round(v))))


def normalize_hiss_strength(value: object) -> int:
    """Return a Hiss reduction Strength clamped to its range; the default
    for a missing or unusable value."""
    if isinstance(value, bool):
        return HISS_STRENGTH_DEFAULT
    try:
        v = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return HISS_STRENGTH_DEFAULT
    if not math.isfinite(v):
        return HISS_STRENGTH_DEFAULT
    return int(min(HISS_STRENGTH_MAX, max(HISS_STRENGTH_MIN, round(v))))


def input_type_from_section(section: dict) -> str:
    """Resolve an audio section's type from its input_type key and its
    older turntable flag. Only an older release writes the flag alone, so
    when the two disagree the flag is the more recent word."""
    raw_type = normalize_input_type(section.get("input_type"), default="")
    flag = section.get("turntable")
    if raw_type == "":
        return "turntable" if bool(flag) else "line"
    if flag is not None and bool(flag) != (raw_type == "turntable"):
        return "turntable" if bool(flag) else "line"
    return raw_type


def normalize_stylus_life_hours(
    value: object,
    default: int = DEFAULT_STYLUS_LIFE_HOURS,
) -> int:
    """Return a stylus-life value in hours, or 0 if tracking is disabled.

    Zero disables tracking.  Any positive integer is accepted -- values outside
    VALID_STYLUS_LIFE_HOURS (the set the UI offers) are preserved as-is so that
    a custom lifetime set via direct config editing is not discarded.  Negative
    values and non-numeric strings fall back to *default*.
    """
    try:
        hours = int(str(value).strip())
    except Exception:
        return int(default)
    if hours == 0:
        return 0
    return hours if hours > 0 else int(default)


def _normalize_choice(value: object, valid_set: tuple, default: int = 0) -> int:
    """Coerce *value* to a member of *valid_set*, or return 0 / *default*."""
    try:
        v = int(str(value).strip())
    except Exception:
        return int(default)
    if v == 0:
        return 0
    return v if v in valid_set else int(default)


def normalize_maintenance_life_hours(value: object, default: int = 0) -> int:
    """Return a valid belt hours threshold, or 0 (tracking disabled)."""
    return _normalize_choice(value, VALID_MAINTENANCE_LIFE_HOURS, default)


def normalize_bearing_life_hours(value: object, default: int = 0) -> int:
    """Return a valid bearing hours threshold, or 0 (tracking disabled)."""
    return _normalize_choice(value, VALID_BEARING_LIFE_HOURS, default)


def normalize_maintenance_life_years(value: object, default: int = 0) -> int:
    """Return a valid elapsed-time threshold in years, or 0 (disabled)."""
    return _normalize_choice(value, VALID_MAINTENANCE_LIFE_YEARS, default)


def suggested_silence_threshold_dbfs(is_turntable: bool) -> float:
    """Return the recommended silence threshold preset for the input type."""
    return input_type_silence_threshold_dbfs("turntable" if is_turntable else "line")


_PYTHON_LOG_LEVELS = {
    "fatal": logging.CRITICAL,
    "log": logging.ERROR,
    "warning": logging.WARNING,
    "info": logging.INFO,
    "debug": logging.DEBUG,
    "spam": logging.DEBUG,
}

_OWNTONE_LOG_LEVELS = {
    "fatal": 0,
    "log": 1,
    "warning": 2,
    "info": 3,
    "debug": 4,
    "spam": 5,
}

# Inverse of _OWNTONE_LOG_LEVELS: OwnTone integer severity → platform level name.
OWNTONE_INT_TO_LOG_LEVEL: dict[int, str] = {v: k for k, v in _OWNTONE_LOG_LEVELS.items()}


# Use RLock so handlers holding the lock can call save_config/save_state
# (which also acquire this lock) without deadlocking.
CONFIG_IO_LOCK = threading.RLock()


def get_log_level_options() -> tuple[str, ...]:
    """Return the supported platform log-level names."""
    return VALID_LOG_LEVELS


def normalize_log_level(value: object, default: str = DEFAULT_LOG_LEVEL) -> str:
    """Return a supported platform log-level name."""
    text = str(value or "").strip().lower()
    if text in VALID_LOG_LEVELS:
        return text
    fallback = str(default or "").strip().lower()
    return fallback if fallback in VALID_LOG_LEVELS else DEFAULT_LOG_LEVEL


def normalize_mdns_grace_period_seconds(value: object) -> int:
    """Return mDNS final-removal grace in seconds, clamped to the UI range."""
    try:
        seconds = int(value)  # type: ignore[arg-type]
    except Exception:
        return DEFAULT_MDNS_GRACE_PERIOD_SECONDS
    return max(MIN_MDNS_GRACE_PERIOD_SECONDS, min(MAX_MDNS_GRACE_PERIOD_SECONDS, seconds))


def normalize_minimum_playback_seconds(value: object) -> int:
    """Return the minimum playback hold in seconds, clamped to its valid range.

    0 is valid and disables the hold. Invalid input falls back to the default.
    """
    try:
        seconds = int(value)  # type: ignore[arg-type]
    except Exception:
        return DEFAULT_MINIMUM_PLAYBACK_SECONDS
    return max(MIN_MINIMUM_PLAYBACK_SECONDS, min(MAX_MINIMUM_PLAYBACK_SECONDS, seconds))


def normalize_log_level_changed_by(value: object) -> str:
    """Return a valid changed_by value, defaulting to 'user' for invalid/missing input."""
    text = str(value or "").strip().lower()
    return text if text in VALID_LOG_LEVEL_CHANGED_BY else DEFAULT_LOG_LEVEL_CHANGED_BY


def normalize_log_level_changed_at(value: object) -> Optional[str]:
    """Return a canonical UTC timestamp string or None for invalid/missing input."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if _UTC_TS_RE.match(text):
        return text
    return None


def python_log_level_value(level_name: object) -> int:
    """Map a platform log-level name to Python's logging constants."""
    return _PYTHON_LOG_LEVELS[normalize_log_level(level_name)]


def owntone_log_level_value(level_name: object) -> int:
    """Map a platform log-level name to OwnTone's integer runtime severity."""
    return _OWNTONE_LOG_LEVELS[normalize_log_level(level_name)]


def normalize_airplay_mode(
    value: object,
    default: str = DEFAULT_AIRPLAY_MODE,
) -> str:
    """Return a supported per-speaker AirPlay mode."""
    text = str(value or "").strip().lower()
    if text in VALID_AIRPLAY_MODES:
        return text
    fallback = str(default or "").strip().lower()
    return fallback if fallback in VALID_AIRPLAY_MODES else DEFAULT_AIRPLAY_MODE


# -----------------------------
# JSON file I/O
# -----------------------------

def load_config(path: str) -> dict:
    """Load configuration from *path*. Returns an empty dict if the file is absent."""
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError) as e:
        raise ValueError(f"Config file unreadable or malformed: {path}: {e}") from e


def save_config(path: str, data: dict) -> None:
    """Atomically write the config JSON. Acquires CONFIG_IO_LOCK internally."""
    from autostream_sysutils import atomic_write_file
    with CONFIG_IO_LOCK:
        atomic_write_file(path, lambda f: json.dump(data, f, indent=2), preserve_mode=False)


def load_state(path: str) -> dict:
    """Load runtime state JSON. Returns an empty dict only if the file is absent."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}


def save_state(path: str, data: dict) -> None:
    """Atomically write the state JSON. Acquires CONFIG_IO_LOCK internally."""
    from autostream_sysutils import atomic_write_file
    with CONFIG_IO_LOCK:
        atomic_write_file(path, lambda f: json.dump(data, f, indent=2), preserve_mode=False)


def read_pin_override(path: str) -> tuple[Optional[str], bool]:
    """Return (pin_override, present) from the state file at *path*. Blank values are absent."""
    with CONFIG_IO_LOCK:
        data = load_state(path)
    pin = str((data.get("auth") or {}).get("pin_override", "") or "").strip()
    if not pin:
        return None, False
    return pin, True


def write_pin_override(path: str, pin: str) -> None:
    """Persist a PIN override to the state file at *path*."""
    from autostream_sysutils import atomic_write_file
    with CONFIG_IO_LOCK:
        data = load_state(path)
        data.setdefault("auth", {})["pin_override"] = str(pin).strip()
        atomic_write_file(path, lambda f: json.dump(data, f, indent=2), preserve_mode=False)


# -----------------------------
# Parsed / typed config
# -----------------------------

@dataclass(frozen=True)
class AudioInputConfig:
    capture_device: str
    silence_threshold_dbfs: float
    is_turntable: bool
    stylus_life_hours: int
    # Drive belt maintenance tracking
    belt_life_hours: int
    belt_life_years: int
    # Main bearing oil maintenance tracking
    bearing_life_hours: int
    bearing_life_years: int
    gain_db: float
    eq_40hz_db: float
    eq_100hz_db: float
    eq_8khz_db: float
    input_type: str = INPUT_TYPE_DEFAULT
    dynamic_rate_matching: bool = True
    start_after_ms: int = START_AFTER_MS_DEFAULT
    hiss_reduction: bool = False
    hiss_strength: int = HISS_STRENGTH_DEFAULT


DEFAULT_OUTPUTS_MAX = 32


@dataclass(frozen=True)
class DefaultOutput:
    """One speaker of the Auto-Start set."""

    id: str  # the player's unit id; "" when not yet known
    name: str  # display name when saved; the match fallback
    volume: int  # 0..100

    @property
    def key(self) -> str:
        """Stable within the set."""
        return self.id or "name:" + self.name


@dataclass(frozen=True)
class OwntoneConfig:
    base_url: str
    # The Auto-Start set, in order. volume_percent is the start level for a
    # speaker outside it.
    default_outputs: tuple[DefaultOutput, ...]
    volume_percent: int
    output_offsets_ms: dict[str, int]
    output_airplay_modes: dict[str, str]
    known_outputs: dict[str, str]
    # Output id -> the user's choice of playing an Apple TV's HomePods with
    # (True) or without (False) the Apple TV. Absent: with.
    include_tv: Mapping[str, bool] = field(default_factory=dict)


# What a Pause pressed on a speaker does.
DEVICE_PAUSE_OUTPUT = "output"        # mute that speaker
DEVICE_PAUSE_ALL = "all"              # mute every playing speaker
DEVICE_PAUSE_SCOPES = (DEVICE_PAUSE_OUTPUT, DEVICE_PAUSE_ALL)
# What a Pause on a speaker does when the owner has not chosen.
DEVICE_PAUSE_SCOPE_DEFAULT = DEVICE_PAUSE_OUTPUT
# Choices that are no longer offered, and what they now read as. A speaker
# that pauses itself cannot be kept playing; turning the others off at once
# became muting them, which the pause timeout turns off later anyway.
_DEVICE_PAUSE_RETIRED = {"ignore": DEVICE_PAUSE_OUTPUT, "off_all": DEVICE_PAUSE_ALL}
# Speakers a Pause muted are turned off once the Pause has lasted this long.
PAUSE_OFF_SECONDS_DEFAULT = 300
PAUSE_OFF_SECONDS_RANGE = (30, 3600)


def normalize_device_pause_scope(value: object) -> str:
    """One of DEVICE_PAUSE_SCOPES; a retired choice reads as its successor,
    anything else as the default."""
    v = value.strip().lower() if isinstance(value, str) else ""
    v = _DEVICE_PAUSE_RETIRED.get(v, v)
    return v if v in DEVICE_PAUSE_SCOPES else DEVICE_PAUSE_SCOPE_DEFAULT


def normalize_pause_off_seconds(value: object) -> int:
    """Clamp to PAUSE_OFF_SECONDS_RANGE; the default on invalid input."""
    if isinstance(value, bool):
        return PAUSE_OFF_SECONDS_DEFAULT
    try:
        v = int(float(str(value)))
    except Exception:
        return PAUSE_OFF_SECONDS_DEFAULT
    low, high = PAUSE_OFF_SECONDS_RANGE
    return max(low, min(high, v))


@dataclass(frozen=True)
class OutputsConfig:
    """What the appliance does about Pause and Play pressed on a speaker,
    and whether a volume change made at a speaker applies to the other
    playing speakers (JSON section outputs). All are read when the event
    arrives."""
    device_pause_scope: str = DEVICE_PAUSE_SCOPE_DEFAULT
    pause_off_seconds: int = PAUSE_OFF_SECONDS_DEFAULT
    speaker_volume_applies_to_all: bool = False


@dataclass(frozen=True)
class GeneralConfig:
    log_file: str
    log_level: str
    silence_seconds: int
    minimum_playback_seconds: int
    fifo_path: str
    mdns_grace_period_seconds: int
    log_level_changed_by: str
    log_level_changed_at: Optional[str]
    audio_path: str


@dataclass(frozen=True)
class WebUIConfig:
    """Web UI-only configuration.
    This must not affect core streaming logic.
    """
    # Names of Owntone outputs that should be hidden from the Web UI.
    # Matching is case-insensitive.
    hidden_outputs: tuple[str, ...]
    # Whether to show the master volume card on the home page. Default: True.
    show_master_volume: bool
    # Whether to show the input detail pill (label, sample rate, dBFS) on the
    # home page. Default: False.
    show_input_detail: bool
    # Whether to use the dark colour theme. Default: False.
    dark_mode: bool
    # Whether to show the system hostname in the home-page top controls.
    show_hostname_on_home: bool
    # Whether to announce this appliance via _autostream._tcp for peer discovery.
    # Default: True (backwards-compatible; absence means advertise).
    advertise_appliance: bool
    # Whether to allow controlling other autostream appliances from this UI.
    # Requires show_hostname_on_home=True to take effect.
    # Default: True (backwards-compatible; absence means allow).
    control_other_appliances: bool


@dataclass(frozen=True)
class OutputEqConfig:
    """Shared output-stage EQ and gain settings (JSON section output_eq)."""
    gain_db: float
    auto_trim_enabled: bool
    peq1_db: float
    peq2_db: float
    peq3_db: float
    peq4_db: float
    peq5_db: float
    peq6_db: float


def normalize_update_channel(value: object) -> str:
    """Return 'dev' only when *value* normalises to 'dev'; otherwise 'stable'.

    Identical semantics to the private normaliser in autostream_update_support
    but lives here so application code can use it without importing the
    root-only supervisor module.
    """
    return "dev" if str(value or "").strip().lower() == "dev" else "stable"


@dataclass(frozen=True)
class UpdatesConfig:
    """Autonomous update settings (JSON section updates)."""
    auto_update: bool
    update_channel: str


REPEAT_CODEC_CHOICES = (
    "auto", "mp2_160", "mp2_192", "mp2_224", "mp2_256", "mp2_320", "mp2_384", "pcm",
)
REPEAT_CODEC_DEFAULT = "auto"

# Target-duration goal (minutes) the "auto" codec ladder tries to guarantee
# in currently-usable RAM. Consumed once, when the fixed recording arena is
# built (or re-built after a config change) -- not re-picked per session --
# by core/monitor/autostream_repeat_buffer.h's plan_arena(), which sizes the
# arena and, for "auto", resolves the codec via pick_codec_for_target()
# (kMinRepeatTargetMinutes/kMaxRepeatTargetMinutes clamp the value below to
# the same range both functions apply internally). The Settings-page
# dropdown offers only 33 (Vinyl) / 80 (CD); direct config-file edits keep
# the wider clamped range below.
REPEAT_TARGET_MINUTES_DEFAULT = 33
REPEAT_TARGET_MINUTES_MIN = 10
REPEAT_TARGET_MINUTES_MAX = 600


def normalize_repeat_codec(value: object) -> str:
    """Return *value* if it is a recognised repeat codec choice, else the default.

    Valid choices: auto|mp2_160|mp2_192|mp2_224|mp2_256|mp2_320|mp2_384|pcm.
    """
    v = str(value or "").strip().lower()
    return v if v in REPEAT_CODEC_CHOICES else REPEAT_CODEC_DEFAULT


def normalize_repeat_target_minutes(value: object) -> int:
    """Clamp the target-duration setting to [10, 600]; default 33 on invalid input."""
    try:
        v = int(float(str(value)))  # type: ignore[arg-type]
    except Exception:
        return REPEAT_TARGET_MINUTES_DEFAULT
    return max(REPEAT_TARGET_MINUTES_MIN, min(REPEAT_TARGET_MINUTES_MAX, v))



@dataclass(frozen=True)
class RepeatConfig:
    """Repeat-recording feature settings (JSON section repeat).

    All three fields are live-applied (set_repeat_enabled) rather than
    driving a coordinator reload. The Settings page offers target_minutes
    as a Vinyl (33) / CD (80) choice; direct config-file edits accept any
    value in [10, 600].
    """
    enabled: bool
    codec: str
    target_minutes: int = REPEAT_TARGET_MINUTES_DEFAULT


def _normalize_track_id_int(value: object, default: int, lo: int, hi: int) -> int:
    """Clamp a track-ID integer setting to [lo, hi]; use default for invalid input."""
    try:
        v = int(float(str(value)))  # type: ignore[arg-type]
    except Exception:
        return default
    return max(lo, min(hi, v))


def _normalize_track_id_float(value: object, default: float, lo: float, hi: float) -> float:
    """Clamp a track-ID float setting to [lo, hi]; use default for invalid/non-finite input."""
    import math
    try:
        v = float(str(value))  # type: ignore[arg-type]
    except Exception:
        return default
    if not math.isfinite(v):
        return default
    return max(lo, min(hi, v))


def normalize_track_id_analysis_lead_in_seconds(value: object) -> int:
    return _normalize_track_id_int(
        value,
        TRACK_ID_DEFAULT_ANALYSIS_LEAD_IN_SECONDS,
        TRACK_ID_MIN_ANALYSIS_LEAD_IN_SECONDS,
        TRACK_ID_MAX_ANALYSIS_LEAD_IN_SECONDS,
    )


def normalize_track_id_snapshot_seconds(value: object) -> int:
    return _normalize_track_id_int(
        value,
        TRACK_ID_DEFAULT_SNAPSHOT_SECONDS,
        TRACK_ID_MIN_SNAPSHOT_SECONDS,
        TRACK_ID_MAX_SNAPSHOT_SECONDS,
    )


def normalize_track_id_retry_seconds(value: object) -> int:
    return _normalize_track_id_int(
        value,
        TRACK_ID_DEFAULT_RETRY_SECONDS,
        TRACK_ID_MIN_RETRY_SECONDS,
        TRACK_ID_MAX_RETRY_SECONDS,
    )


def normalize_track_id_refresh_seconds(value: object) -> int:
    return _normalize_track_id_int(
        value,
        TRACK_ID_DEFAULT_REFRESH_SECONDS,
        TRACK_ID_MIN_REFRESH_SECONDS,
        TRACK_ID_MAX_REFRESH_SECONDS,
    )


def normalize_track_id_track_change_silence_seconds(value: object) -> float:
    return _normalize_track_id_float(
        value,
        TRACK_ID_DEFAULT_TRACK_CHANGE_SILENCE_SECONDS,
        TRACK_ID_MIN_TRACK_CHANGE_SILENCE_SECONDS,
        TRACK_ID_MAX_TRACK_CHANGE_SILENCE_SECONDS,
    )


@dataclass(frozen=True)
class TrackIdentificationConfig:
    """Track identification settings (JSON section track_identification)."""
    enabled: bool
    provider: str
    analysis_lead_in_seconds: int
    snapshot_seconds: int
    retry_seconds: int
    refresh_seconds: int
    track_change_silence_seconds: float
    # Nested provider configs keyed by provider id.  Only known provider IDs
    # (see TRACK_ID_KNOWN_PROVIDERS) are retained; others are silently discarded.
    providers: dict


@dataclass(frozen=True)
class AutostreamConfig:
    general: GeneralConfig
    audio1_enabled: bool
    audio1: AudioInputConfig
    audio2_enabled: bool
    audio2: AudioInputConfig
    audio3_enabled: bool
    audio3: AudioInputConfig
    owntone: OwntoneConfig
    webui: WebUIConfig
    output_eq: OutputEqConfig
    updates: UpdatesConfig
    track_identification: TrackIdentificationConfig
    repeat: RepeatConfig
    buffered_playback: BufferedPlaybackConfig = field(default_factory=BufferedPlaybackConfig)
    outputs: OutputsConfig = field(default_factory=OutputsConfig)
    # The wired input Bluetooth was moved from by an update, while the cards
    # still say so (until either input's settings are next written); None
    # otherwise.
    bluetooth_moved_from: Optional[int] = None

    def audio_section(self, index: int) -> AudioInputConfig:
        """Input *index*'s settings (one of INPUT_INDICES)."""
        if index not in INPUT_INDICES:
            raise ValueError(f"no input {index!r}")
        return getattr(self, audio_section_name(index))

    def audio_enabled(self, index: int) -> bool:
        """Whether input *index* is enabled (one of INPUT_INDICES)."""
        if index not in INPUT_INDICES:
            raise ValueError(f"no input {index!r}")
        return getattr(self, f"{audio_section_name(index)}_enabled")


# Wired sections already warned about holding the Bluetooth loopback, so a
# config that still has one logs it once rather than on every parse.
_warned_wired_loopback: set[str] = set()


BLUETOOTH_MOVED_FROM_KEY = "moved_from"


def bluetooth_moved_from(data: dict) -> Optional[int]:
    """The wired input an update moved Bluetooth from, as recorded in
    input 3's section, or None when there is no move to mention."""
    section = data.get(audio_section_name(BLUETOOTH_INPUT_INDEX)) or {}
    value = section.get(BLUETOOTH_MOVED_FROM_KEY)
    if isinstance(value, bool) or value not in WIRED_INPUT_INDICES:
        return None
    return value


def clear_bluetooth_move_note(before: dict, after: dict) -> None:
    """Drop the move note from *after* (a raw config about to replace
    *before*) when the write changes input 3's settings or those of the
    input Bluetooth was moved from: the note lasts until either input is
    next changed."""
    moved_from = bluetooth_moved_from(after)
    if moved_from is None:
        return

    def settings(raw: dict, index: int) -> dict:
        section = dict(raw.get(audio_section_name(index)) or {})
        section.pop(BLUETOOTH_MOVED_FROM_KEY, None)
        return section

    if any(settings(before, i) != settings(after, i) for i in (BLUETOOTH_INPUT_INDEX, moved_from)):
        after[audio_section_name(BLUETOOTH_INPUT_INDEX)].pop(BLUETOOTH_MOVED_FROM_KEY, None)


def _wired_capture_device(section_name: str, section: dict) -> str:
    """A wired input's capture device. The Bluetooth loopback belongs to
    input 3, so on a wired input it reads as no device, with one warning."""
    device = str(section.get("capture_device", "") or "").strip()
    if classify_loopback_hw(device) is None:
        return device
    if section_name not in _warned_wired_loopback:
        _warned_wired_loopback.add(section_name)
        logging.warning(
            "Config: %s.capture_device is the Bluetooth loopback, which is input 3; "
            "treating %s as having no device", section_name, section_name)
    return ""


def _parse_audio_input_config(
    section: dict, capture_device: Optional[str] = None,
) -> AudioInputConfig:
    """Parse a single audio section dict into an AudioInputConfig.

    *capture_device* replaces the section's own device: the caller passes
    the fixed or already-checked device it has decided on. When omitted, the
    section's value is taken as it is.
    """
    input_type = input_type_from_section(section)
    is_turntable = input_type == "turntable"
    if capture_device is None:
        capture_device = str(section.get("capture_device", "") or "").strip()
    return AudioInputConfig(
        capture_device=capture_device,
        silence_threshold_dbfs=clamp_silence_threshold_dbfs(
            section.get("silence_threshold"),
            default=input_type_silence_threshold_dbfs(input_type),
        ),
        is_turntable=is_turntable,
        stylus_life_hours=normalize_stylus_life_hours(
            section.get("stylus_life_hours", DEFAULT_STYLUS_LIFE_HOURS),
            default=DEFAULT_STYLUS_LIFE_HOURS,
        ),
        belt_life_hours=normalize_maintenance_life_hours(section.get("belt_life_hours", 0)),
        belt_life_years=normalize_maintenance_life_years(section.get("belt_life_years", 0)),
        bearing_life_hours=normalize_bearing_life_hours(section.get("bearing_life_hours", 0)),
        bearing_life_years=normalize_maintenance_life_years(section.get("bearing_life_years", 0)),
        gain_db=finite_db(section.get("gain_db", 0.0)),
        eq_40hz_db=finite_db(section.get("eq_40hz_db", 0.0)),
        eq_100hz_db=finite_db(section.get("eq_100hz_db", 0.0)),
        # Support legacy eq_10khz_db key from pre-migration INI configs.
        eq_8khz_db=finite_db(section.get("eq_8khz_db", section.get("eq_10khz_db", 0.0))),
        input_type=input_type,
        dynamic_rate_matching=bool(section.get("dynamic_rate_matching", True)),
        start_after_ms=normalize_start_after_ms(section.get("start_after_ms")),
        hiss_reduction=bool(section.get("hiss_reduction", False)),
        hiss_strength=normalize_hiss_strength(section.get("hiss_strength")),
    )


def set_input_type(raw: dict, index: int, input_type: object) -> float:
    """Set an input's type, keep the turntable flag in step, and move the
    silence threshold to the new type's preset when the preset changes.

    Returns the threshold that is now stored.
    """
    section = raw.setdefault(f"audio{index}", {})
    new_type = normalize_input_type(input_type)
    old_type = input_type_from_section(section)
    section["input_type"] = new_type
    section["turntable"] = new_type == "turntable"
    old_preset = input_type_silence_threshold_dbfs(old_type)
    new_preset = input_type_silence_threshold_dbfs(new_type)
    if "silence_threshold" not in section or old_preset != new_preset:
        section["silence_threshold"] = new_preset
    else:
        section["silence_threshold"] = clamp_silence_threshold_dbfs(
            section["silence_threshold"], default=new_preset)
    return float(section["silence_threshold"])


def set_input_mode(raw: dict, index: int, is_turntable: bool) -> float:
    """Older entry point: a turntable flag maps to the turntable or line
    type, and the threshold always goes to that type's preset."""
    raw.setdefault(f"audio{index}", {}).pop("silence_threshold", None)
    return set_input_type(raw, index, "turntable" if is_turntable else "line")


def parse_config(
    data: dict,
    state: Optional[dict] = None,
    *,
    high_perf: Optional[bool] = None,
) -> AutostreamConfig:
    """Parse a config dict (and optional state dict) into typed dataclasses.

    *data* is loaded from /etc/autostream/autostream.json.
    *state* is optionally loaded from /var/lib/autostream/autostream-state.json
    and provides known_outputs. Callers that do not need known_outputs may omit it.

    *high_perf* feeds normalize_audio_path()'s hardware gate. Deliberately
    kept optional and keyword-only rather than threaded through every
    existing caller (SettingsStore.snapshot(), load_and_parse(), the many
    direct parse_config(data) call sites in tests): when omitted, it is
    computed lazily via autostream_system_stats.is_high_performance_pi() (a cheap,
    already-uncached device-tree read, same idiom as get_raspberry_pi_model()
    itself). Tests and any caller that already knows the hardware class may
    pass it explicitly to avoid the extra read or to force a hardware class.
    """
    if state is None:
        state = {}

    if high_perf is None:
        from autostream_system_stats import is_high_performance_pi as _is_high_performance_pi
        high_perf = _is_high_performance_pi()

    general_d = data.get("general") or {}
    general = GeneralConfig(
        log_file=str(general_d.get("log_file", "/var/log/autostream/autostream.log") or ""),
        log_level=normalize_log_level(general_d.get("log_level", DEFAULT_LOG_LEVEL)),
        silence_seconds=int(general_d.get("silence_seconds", 30) or 30),
        minimum_playback_seconds=normalize_minimum_playback_seconds(
            general_d.get("minimum_playback_seconds", DEFAULT_MINIMUM_PLAYBACK_SECONDS)
        ),
        # Fixed appliance path: any value carried in the config is ignored, and
        # the installer's settings directives rewrite it. See FIFO_PATH.
        fifo_path=FIFO_PATH,
        mdns_grace_period_seconds=normalize_mdns_grace_period_seconds(
            general_d.get("mdns_grace_period_seconds", DEFAULT_MDNS_GRACE_PERIOD_SECONDS)
        ),
        log_level_changed_by=normalize_log_level_changed_by(general_d.get("log_level_changed_by")),
        log_level_changed_at=normalize_log_level_changed_at(general_d.get("log_level_changed_at")),
        audio_path=normalize_audio_path(general_d.get("audio_path"), high_perf=high_perf),
    )

    # Every input's section, by field name: audioN_enabled and audioN. A
    # wired input's device is its own (never the loopback); input 3's is
    # always the loopback, whatever the section says.
    audio_fields: dict[str, object] = {}
    for index in INPUT_INDICES:
        name = audio_section_name(index)
        section = data.get(name) or {}
        if index == BLUETOOTH_INPUT_INDEX:
            device = BLUETOOTH_CAPTURE_DEVICE
        else:
            device = _wired_capture_device(name, section)
        audio_fields[f"{name}_enabled"] = bool(
            section.get("enabled", _AUDIO_ENABLED_DEFAULT[index]))
        audio_fields[name] = _parse_audio_input_config(section, capture_device=device)

    owntone_d = data.get("owntone") or {}

    offsets: dict[str, int] = {}
    offsets_raw = owntone_d.get("offsets") or {}
    if isinstance(offsets_raw, dict):
        for k, v in offsets_raw.items():
            try:
                offsets[str(k).strip()] = int(v)
            except Exception:
                offsets[str(k).strip()] = 0

    airplay_modes: dict[str, str] = {}
    modes_raw = owntone_d.get("airplay_modes") or {}
    if isinstance(modes_raw, dict):
        for k, v in modes_raw.items():
            key = str(k).strip()
            if key:
                airplay_modes[key] = normalize_airplay_mode(v)

    include_tv: dict[str, bool] = {}
    include_tv_raw = owntone_d.get("include_tv") or {}
    if isinstance(include_tv_raw, dict):
        for k, v in include_tv_raw.items():
            key = str(k).strip()
            if key and isinstance(v, bool):
                include_tv[key] = v

    # known_outputs lives in the state file, not the config file.
    known_outputs: dict[str, str] = {}
    raw_known = (state.get("owntone") or {}).get("known_outputs") or {}
    if isinstance(raw_known, dict):
        for k, v in raw_known.items():
            key = str(k).strip()
            name = str(v).strip()
            if key and name:
                known_outputs[key] = name

    volume_percent = int(owntone_d.get("volume_percent", 20) or 20)
    default_outputs = _parse_default_outputs(owntone_d, volume_percent, known_outputs)

    owntone = OwntoneConfig(
        base_url=str(owntone_d.get("base_url", "http://localhost:3689") or ""),
        default_outputs=default_outputs,
        volume_percent=volume_percent,
        output_offsets_ms=offsets,
        output_airplay_modes=airplay_modes,
        known_outputs=known_outputs,
        include_tv=include_tv,
    )

    webui_d = data.get("webui") or {}
    hidden_raw = webui_d.get("hidden_outputs") or []
    if isinstance(hidden_raw, list):
        hidden_outputs = tuple(str(x).strip() for x in hidden_raw if str(x).strip())
    else:
        hidden_outputs = ()

    webui = WebUIConfig(
        hidden_outputs=hidden_outputs,
        show_master_volume=bool(webui_d.get("show_master_volume", True)),
        show_input_detail=bool(webui_d.get("show_input_detail", False)),
        dark_mode=bool(webui_d.get("dark_mode", False)),
        show_hostname_on_home=bool(webui_d.get("show_hostname_on_home", False)),
        advertise_appliance=bool(webui_d.get("advertise_appliance", True)),
        control_other_appliances=bool(webui_d.get("control_other_appliances", True)),
    )

    eq_d = data.get("output_eq") or {}
    output_eq = OutputEqConfig(
        gain_db=finite_db(eq_d.get("gain_db", 0.0)),
        auto_trim_enabled=bool(eq_d.get("auto_trim_enabled", False)),
        peq1_db=finite_db(eq_d.get("peq1_db", 0.0)),
        peq2_db=finite_db(eq_d.get("peq2_db", 0.0)),
        peq3_db=finite_db(eq_d.get("peq3_db", 0.0)),
        peq4_db=finite_db(eq_d.get("peq4_db", 0.0)),
        peq5_db=finite_db(eq_d.get("peq5_db", 0.0)),
        peq6_db=finite_db(eq_d.get("peq6_db", 0.0)),
    )

    updates_d = data.get("updates") or {}
    updates = UpdatesConfig(
        auto_update=bool(updates_d.get("auto_update", False)),
        update_channel=normalize_update_channel(updates_d.get("update_channel")),
    )

    track_id_d = data.get("track_identification") or {}
    raw_providers = track_id_d.get("providers")
    providers: dict = {}
    if isinstance(raw_providers, dict):
        for prov_id, prov_cfg in raw_providers.items():
            if str(prov_id) in TRACK_ID_KNOWN_PROVIDERS:
                providers[str(prov_id)] = dict(prov_cfg) if isinstance(prov_cfg, dict) else {}
    track_identification = TrackIdentificationConfig(
        enabled=bool(track_id_d.get("enabled", False)),
        provider=str(track_id_d.get("provider", TRACK_ID_DEFAULT_PROVIDER) or TRACK_ID_DEFAULT_PROVIDER),
        analysis_lead_in_seconds=normalize_track_id_analysis_lead_in_seconds(
            track_id_d.get("analysis_lead_in_seconds", TRACK_ID_DEFAULT_ANALYSIS_LEAD_IN_SECONDS)
        ),
        snapshot_seconds=normalize_track_id_snapshot_seconds(
            track_id_d.get("snapshot_seconds", TRACK_ID_DEFAULT_SNAPSHOT_SECONDS)
        ),
        retry_seconds=normalize_track_id_retry_seconds(
            track_id_d.get("retry_seconds", TRACK_ID_DEFAULT_RETRY_SECONDS)
        ),
        refresh_seconds=normalize_track_id_refresh_seconds(
            track_id_d.get("refresh_seconds", TRACK_ID_DEFAULT_REFRESH_SECONDS)
        ),
        track_change_silence_seconds=normalize_track_id_track_change_silence_seconds(
            track_id_d.get("track_change_silence_seconds", TRACK_ID_DEFAULT_TRACK_CHANGE_SILENCE_SECONDS)
        ),
        providers=providers,
    )

    repeat_d = data.get("repeat") or {}
    repeat = RepeatConfig(
        enabled=bool(repeat_d.get("enabled", False)),
        codec=normalize_repeat_codec(repeat_d.get("codec", REPEAT_CODEC_DEFAULT)),
        target_minutes=normalize_repeat_target_minutes(
            repeat_d.get("target_minutes", REPEAT_TARGET_MINUTES_DEFAULT)
        ),
    )

    buffered_playback = parse_buffered_playback(
        data.get("buffered_playback"))

    outputs_d = data.get("outputs") or {}
    if not isinstance(outputs_d, dict):
        outputs_d = {}
    outputs = OutputsConfig(
        device_pause_scope=normalize_device_pause_scope(outputs_d.get("device_pause_scope")),
        pause_off_seconds=normalize_pause_off_seconds(
            outputs_d.get("pause_off_seconds", PAUSE_OFF_SECONDS_DEFAULT)
        ),
        speaker_volume_applies_to_all=outputs_d.get("speaker_volume_applies_to_all") is True,
    )

    return AutostreamConfig(
        general=general,
        **audio_fields,
        owntone=owntone,
        webui=webui,
        output_eq=output_eq,
        updates=updates,
        track_identification=track_identification,
        repeat=repeat,
        buffered_playback=buffered_playback,
        outputs=outputs,
        bluetooth_moved_from=bluetooth_moved_from(data),
    )


def load_and_parse(path: str, state_path: Optional[str] = None) -> AutostreamConfig:
    data = load_config(path)
    state = load_state(state_path) if state_path else {}
    return parse_config(data, state)


# Cache: path -> ((mtime, size), unconfigured_bool)
_unconfigured_lock = threading.Lock()
_unconfigured_cache: dict[str, tuple[tuple[float, int], bool]] = {}
_MONITOR_DEVICE_RE = re.compile(
    r"^hw:(?:\d+,\d+|CARD=[^,]+,DEV=\d+)$",
    re.IGNORECASE,
)


def mark_configured(path: str) -> None:
    """Force unconfigured(path) == False immediately after a successful config write."""
    try:
        st = os.stat(path)
        sig = (float(st.st_mtime), int(st.st_size))
    except OSError:
        return
    with _unconfigured_lock:
        _unconfigured_cache[path] = (sig, False)


def is_valid_monitor_device_id(device: str) -> bool:
    """Return True if device is in an ALSA hw:* form accepted by autostream_monitor."""
    return bool(_MONITOR_DEVICE_RE.fullmatch((device or "").strip()))


def _parse_default_outputs(
    owntone_d: Mapping[str, object],
    volume_percent: int,
    known_outputs: Mapping[str, str],
) -> tuple[DefaultOutput, ...]:
    """The Auto-Start set from owntone.default_outputs, else from the legacy
    owntone.output_name (one member at volume_percent)."""
    raw = owntone_d.get("default_outputs")
    if isinstance(raw, list):
        members: list[DefaultOutput] = []
        seen: set[str] = set()
        for entry in raw:
            name = str(entry.get("name", "") or "").strip() if isinstance(entry, dict) else ""
            if not name or len(name) > 256:
                logging.warning("config: skipping a malformed owntone.default_outputs entry")
                continue
            uid = str(entry.get("id", "") or "").strip()
            if len(uid) > 64:
                uid = ""
            try:
                vol = max(0, min(100, int(entry["volume"])))
            except (KeyError, TypeError, ValueError):
                vol = volume_percent
            member = DefaultOutput(id=uid, name=name, volume=vol)
            if member.key in seen:
                logging.debug("config: dropping a repeated default output %r", member.key)
                continue
            if len(members) >= DEFAULT_OUTPUTS_MAX:
                logging.warning("config: owntone.default_outputs capped at %d", DEFAULT_OUTPUTS_MAX)
                break
            seen.add(member.key)
            members.append(member)
        return tuple(members)

    legacy = str(owntone_d.get("output_name", "") or "")
    if not legacy:
        return ()
    ids = [k for k, v in known_outputs.items() if v == legacy]
    return (DefaultOutput(id=ids[0] if len(ids) == 1 else "", name=legacy, volume=volume_percent),)


def has_default_output(owntone_raw: object) -> bool:
    """True for a non-empty default_outputs list with a named entry, or the
    legacy non-empty output_name."""
    if not isinstance(owntone_raw, dict):
        return False
    listed = owntone_raw.get("default_outputs")
    if isinstance(listed, list):
        return any(
            isinstance(e, dict) and str(e.get("name", "") or "").strip() for e in listed
        )
    return bool(str(owntone_raw.get("output_name", "") or "").strip())


def unconfigured(path: str) -> bool:
    """
    True if the system should be treated as unconfigured.

    Requires:
      - general.fifo_path (non-empty)
      - audio1.capture_device in an ALSA hw:* format, unless audio1.enabled
        is explicitly False (absent defaults to True)
      - owntone.default_outputs with a named entry (or the legacy
        owntone.output_name)

    Cached by (mtime, size) so we only re-parse when the JSON changes.
    """
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return True
        if st.st_size == 0:
            return True
        sig = (float(st.st_mtime), int(st.st_size))
    except FileNotFoundError:
        return True
    except OSError:
        return True

    with _unconfigured_lock:
        cached = _unconfigured_cache.get(path)
        if cached and cached[0] == sig:
            return cached[1]

    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        fifo_path = str((data.get("general") or {}).get("fifo_path", "") or "").strip()
        audio1_section = data.get("audio1") or {}
        audio1_enabled = bool(audio1_section.get("enabled", True))
        audio1_dev = str(audio1_section.get("capture_device", "") or "").strip()
        is_unconfigured = not (
            fifo_path
            and (not audio1_enabled or is_valid_monitor_device_id(audio1_dev))
            and has_default_output(data.get("owntone"))
        )
    except Exception:
        is_unconfigured = True

    with _unconfigured_lock:
        _unconfigured_cache[path] = (sig, is_unconfigured)

    return is_unconfigured
