"""Tests for core/autostream_wifi_signal.py: the shared Wi-Fi signal reader,
grading and band helpers.

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
_CORE = str(REPO_ROOT / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

import autostream_wifi_signal as sig  # noqa: E402

HEADER = (
    "Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE\n"
    " face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22\n"
)


def _write(tmp_path, body):
    path = tmp_path / "wireless"
    path.write_text(HEADER + body, encoding="utf-8")
    return str(path)


class TestReadLevels:
    def test_one_interface(self, tmp_path):
        path = _write(tmp_path, " wlan0: 0000   70.  -56.  -256        0      0      0      0      0        0\n")
        assert sig.read_levels_dbm(path) == {"wlan0": -56.0}

    def test_two_interfaces_and_level_without_trailing_dot(self, tmp_path):
        path = _write(tmp_path,
                      " wlan0: 0000   70.  -56.  -256  0 0 0 0 0 0\n"
                      " wlan1: 0000   40   -71   -256  0 0 0 0 0 0\n")
        assert sig.read_levels_dbm(path) == {"wlan0": -56.0, "wlan1": -71.0}

    def test_positive_level_is_none(self, tmp_path):
        path = _write(tmp_path, " wlan0: 0000   70.   70.  -256  0 0 0 0 0 0\n")
        assert sig.read_levels_dbm(path) == {"wlan0": None}

    def test_unparsable_level_is_none(self, tmp_path):
        path = _write(tmp_path, " wlan0: 0000   70.  abc.  -256  0 0 0 0 0 0\n")
        assert sig.read_levels_dbm(path) == {"wlan0": None}

    def test_missing_file_is_empty(self, tmp_path):
        assert sig.read_levels_dbm(str(tmp_path / "absent")) == {}

    def test_headers_only_is_empty(self, tmp_path):
        assert sig.read_levels_dbm(_write(tmp_path, "")) == {}

    def test_short_line_is_skipped(self, tmp_path):
        path = _write(tmp_path, " wlan0: 0000\n")
        assert sig.read_levels_dbm(path) == {}


class TestGrading:
    @pytest.mark.parametrize("dbm,grade", [
        (-30, sig.GRADE_STRONG), (-61, sig.GRADE_STRONG), (-62, sig.GRADE_NORMAL),
        (-79, sig.GRADE_NORMAL), (-80, sig.GRADE_WEAK), (-100, sig.GRADE_WEAK),
    ])
    def test_thresholds(self, dbm, grade):
        assert sig.grade_from_dbm(dbm) == grade

    @staticmethod
    def _nm_percent(dbm: int) -> int:
        clamped = min(max(dbm, -100), -40)
        return 100 - int(100 * abs(clamped + 40) / 60)

    def test_thresholds_match_networkmanager_percent_mapping(self):
        # Every whole dBm value grades the same through the kernel level as
        # it did through NetworkManager's percent at 65 and 35.
        for dbm in range(-110, -20):
            percent = self._nm_percent(dbm)
            expected = (sig.GRADE_STRONG if percent >= 65
                        else sig.GRADE_NORMAL if percent >= 35 else sig.GRADE_WEAK)
            assert sig.grade_from_dbm(dbm) == expected, dbm
        assert self._nm_percent(-61) >= 65 > self._nm_percent(-62)
        assert self._nm_percent(-79) >= 35 > self._nm_percent(-80)

    def test_words(self):
        assert sig.word_for_grade(sig.GRADE_STRONG) == sig.SIGNAL_STRONG == "Strong"
        assert sig.word_for_grade(sig.GRADE_NORMAL) == sig.SIGNAL_NORMAL == "Normal"
        assert sig.word_for_grade(sig.GRADE_WEAK) == sig.SIGNAL_WEAK == "Weak"
        assert sig.word_for_grade("") == ""
        assert sig.word_for_grade("bogus") == ""


class TestBand:
    @pytest.mark.parametrize("freq,band", [
        (2412, "2.4 GHz"), (2484, "2.4 GHz"), (5180, "5 GHz"), (5825, "5 GHz"),
        (5955, "6 GHz"), (7115, "6 GHz"), (900, ""), (60480, ""), (None, ""), (True, ""),
    ])
    def test_band_from_mhz(self, freq, band):
        assert sig.band_from_mhz(freq) == band

    def test_parse_iw_link_freq(self):
        text = ("Connected to aa:bb:cc:dd:ee:ff (on wlan0)\n\tSSID: Home\n"
                "\tfreq: 2437\n\tsignal: -56 dBm\n")
        assert sig.parse_iw_link_freq(text) == 2437

    def test_parse_iw_link_freq_decimal(self):
        assert sig.parse_iw_link_freq("\tfreq: 5180.0\n") == 5180

    def test_parse_iw_link_not_connected(self):
        assert sig.parse_iw_link_freq("Not connected.\n") is None
        assert sig.parse_iw_link_freq("") is None
        assert sig.parse_iw_link_freq(None) is None

    def test_parse_iw_link_garbage_freq(self):
        assert sig.parse_iw_link_freq("\tfreq: x\n") is None
