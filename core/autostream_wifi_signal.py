"""autostream_wifi_signal.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

Wi-Fi signal facts shared by the appliance and the dial: the kernel's own
per-interface signal level from ``/proc/net/wireless``, one coarse grading of
it (Weak / Normal / Strong) that the WebUI Network card and the dial's icon
and info page all use, and the band an association is on.

Pure: standard library only, no subprocess, no logging, nothing raised to
the caller.  Every read failure degrades to "no reading".
"""
from __future__ import annotations

from typing import Optional

WIRELESS_PATH = "/proc/net/wireless"

# The grades, as published in the network status snapshot.
GRADE_STRONG = "strong"
GRADE_NORMAL = "normal"
GRADE_WEAK = "weak"

# The words people see for each grade.
SIGNAL_WEAK = "Weak"
SIGNAL_NORMAL = "Normal"
SIGNAL_STRONG = "Strong"

_WORDS = {GRADE_STRONG: SIGNAL_STRONG, GRADE_NORMAL: SIGNAL_NORMAL, GRADE_WEAK: SIGNAL_WEAK}

# Grading thresholds in dBm (inclusive lower bounds).
STRONG_MIN_DBM = -61
NORMAL_MIN_DBM = -79


def read_levels_dbm(path: str = WIRELESS_PATH) -> "dict[str, Optional[float]]":
    """Per-interface signal level in dBm from ``/proc/net/wireless``.

    The first two lines are headers; on each later line the first token
    (without its trailing colon) is the interface and the fourth (without
    its trailing dot) is the level.  A positive level is a raw quality unit
    some drivers report instead of dBm, and an unparsable one is unknown:
    both map to None.  A missing file gives an empty dict and an interface
    without a row has no entry.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except (OSError, UnicodeDecodeError):
        return {}
    levels: "dict[str, Optional[float]]" = {}
    for line in lines[2:]:
        parts = line.split()
        if len(parts) < 4 or not parts[0].endswith(":"):
            continue
        ifname = parts[0][:-1]
        try:
            level: Optional[float] = float(parts[3].rstrip("."))
        except ValueError:
            level = None
        if level is not None and level > 0:
            level = None
        levels[ifname] = level
    return levels


def grade_from_dbm(dbm: float) -> str:
    """A dBm level -> "strong", "normal" or "weak".

    The thresholds are NetworkManager's own conversion of a dBm level to the
    0-100 signal percent it shows (clamp to [-100, -40], then
    ``100 - int(100 * abs(dbm + 40) / 60)``) solved for 65 and 35 percent, the
    percent thresholds the dial graded by before: 65 percent or more is
    -61 dBm or more, 35 percent or more is -79 dBm or more.  So a grade does
    not move when the source changes from NetworkManager's percent to the
    kernel's dBm.
    """
    if dbm >= STRONG_MIN_DBM:
        return GRADE_STRONG
    if dbm >= NORMAL_MIN_DBM:
        return GRADE_NORMAL
    return GRADE_WEAK


def word_for_grade(grade: str) -> str:
    """The display word for a grade, or "" for an unknown or empty grade."""
    return _WORDS.get(grade, "")


def band_from_mhz(freq: Optional[int]) -> str:
    """A channel centre frequency in MHz -> "2.4 GHz", "5 GHz", "6 GHz" or ""."""
    if not isinstance(freq, int) or isinstance(freq, bool):
        return ""
    if 2400 <= freq < 2500:
        return "2.4 GHz"
    if 4900 <= freq < 5925:
        return "5 GHz"
    if 5925 <= freq <= 7125:
        return "6 GHz"
    return ""


def parse_iw_link_freq(text: str) -> Optional[int]:
    """The ``freq:`` value (MHz) from ``iw dev <if> link`` output, or None.

    Newer ``iw`` prints a decimal (``freq: 5180.0``); it is truncated to whole
    megahertz.  "Not connected." output has no such line.
    """
    if not isinstance(text, str):
        return None
    for line in text.splitlines():
        key, sep, value = line.strip().partition(":")
        if not sep or key.strip() != "freq":
            continue
        token = value.split()[0] if value.split() else ""
        try:
            return int(float(token))
        except (ValueError, OverflowError):
            return None
    return None
