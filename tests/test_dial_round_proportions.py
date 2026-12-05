"""The round-button tiers' proportions (small, medium, large): the metrics
they produce on the shipped 320x240 glass and how the lists follow them."""
from __future__ import annotations

import dataclasses
import sys
from pathlib import Path

import pytest

_DIAL = str(Path(__file__).parent.parent / "dial")
if _DIAL not in sys.path:
    sys.path.insert(0, _DIAL)

import dial_button_layout as bl  # noqa: E402
from dial_layout_metrics import (  # noqa: E402
    CONTENT_COMPACT,
    ROUND_PROPORTIONS,
    metrics_for,
)

_MM = 0.1778   # the 2.8 in 320x240 glass


def _at(proportions=None, width=320, height=240, mm=_MM):
    return metrics_for(width, height, mm, proportions=proportions)


class TestRoundProportionsTable:
    def test_three_sizes_keyed_by_name(self):
        assert list(ROUND_PROPORTIONS) == ["small", "medium", "large"]
        assert all(p.key == key for key, p in ROUND_PROPORTIONS.items())

    @pytest.mark.parametrize("size,expected", [(18, 18), (22, 22)])
    def test_medium_scales_text_by_one(self, size, expected):
        assert ROUND_PROPORTIONS["medium"].scaled(size) == expected

    @pytest.mark.parametrize("size,expected", [(18, 23), (22, 28), (36, 45)])
    def test_small_halves_round_up(self, size, expected):
        # 18 x 5/4 = 22.5 and 22 x 5/4 = 27.5 both go up, not to even.
        assert ROUND_PROPORTIONS["small"].scaled(size) == expected

    @pytest.mark.parametrize("size,expected", [(18, 15), (22, 18)])
    def test_large(self, size, expected):
        assert ROUND_PROPORTIONS["large"].scaled(size) == expected


class TestMetricsAtEachSize:
    def test_none_is_medium(self):
        assert _at(None) == _at("medium")
        assert _at(None).proportions == "medium"

    def test_medium_is_todays_numbers(self):
        m = _at("medium")
        assert (m.band_h, m.row_h, m.rows_per_page, m.font_body, m.font_readout) == (48, 44, 4, 18, 22)

    def test_small_on_320x240(self):
        m = _at("small")
        assert (m.band_h, m.row_h, m.rows_per_page) == (60, 55, 3)
        assert (m.font_body, m.font_readout, m.icon) == (23, 28, 28)
        assert m.proportions == "small"
        assert m.round_buttons

    def test_large_on_320x240(self):
        m = _at("large")
        assert (m.band_h, m.row_h, m.rows_per_page) == (40, 37, 5)
        assert (m.font_body, m.font_readout, m.icon) == (15, 18, 18)
        assert m.proportions == "large"

    def test_halo_follows_the_body_font(self):
        assert _at("small").halo_stroke >= _at("large").halo_stroke

    def test_band_cap_still_applies_after_the_share(self):
        small, medium = _at("small", 640, 480, 0.127), _at("medium", 640, 480, 0.127)
        assert small.band_h == medium.band_h == 95
        assert (small.rows_per_page, medium.rows_per_page) == (3, 4)

    def test_large_tier_font_caps_apply_after_the_scale(self):
        assert _at("small", 640, 480, 0.127).font_body == 36
        assert _at("small", 640, 480, 0.127).font_readout == 44

    def test_sizes_are_distinct_metrics(self):
        assert len({_at(k) for k in ROUND_PROPORTIONS}) == 3


class TestIgnoredOffTheRoundTiers:
    @pytest.mark.parametrize("key", ["small", "large"])
    def test_compact_ignores_it(self, key):
        compact = metrics_for(240, 240, 0.0973)
        assert compact.content_tier == CONTENT_COMPACT
        assert metrics_for(240, 240, 0.0973, proportions=key) == compact
        assert compact.proportions == "medium"

    @pytest.mark.parametrize("key", ["small", "large"])
    def test_base_ignores_it(self, key):
        assert metrics_for(160, 128, proportions=key) == metrics_for(160, 128)


class TestListRowsFollowThePage:
    @pytest.mark.parametrize("key,count", [("small", 3), ("medium", 4), ("large", 5)])
    def test_rows_drawn_equal_rows_paged(self, key, count):
        m = _at(key)
        card, row_h, rows = bl.list_rows(320, m)
        assert len(rows) == m.rows_per_page == count
        assert row_h == m.row_h
        assert card[3] == rows[-1][3]

    @pytest.mark.parametrize("key", ["small", "medium", "large"])
    def test_the_card_ends_above_the_panel_foot(self, key):
        m = _at(key)
        card, _row_h, _rows = bl.list_rows(320, m)
        assert card[3] <= 240 - round(6 * m.band_h / 48)


def test_metrics_stay_a_frozen_value():
    with pytest.raises(dataclasses.FrozenInstanceError):
        _at().proportions = "small"




class TestSpan:
    def test_a_span_is_a_px_while_the_band_grows_no_faster_than_the_width(self):
        for w, h, mm in ((320, 240, _MM), (480, 320, 0.1541), (640, 480, 0.127)):
            m = metrics_for(w, h, mm)
            assert bl.span(m, 116) == bl.px(m, 116)

    def test_a_span_stops_at_its_share_of_the_width_on_a_tall_band(self):
        small = _at("small")
        assert bl.px(small, 116) == 145
        assert bl.span(small, 116) == 116

    def test_the_small_title_box_is_wider_than_a_px_only_layout_would_leave(self):
        header = bl.list_header(320, _at("small"))
        assert header.title[2] - header.title[0] == 128


class TestRaisedReplayingReadout:
    @pytest.mark.parametrize("w,h,mm", [(320, 240, _MM), (480, 320, 0.1541), (640, 480, 0.127)])
    def test_medium_keeps_the_time_between_the_buttons(self, w, h, mm):
        rb = bl.replaying_buttons(w, h, metrics_for(w, h, mm))
        assert rb.restart.rect[2] < rb.readout[0] < rb.readout[2] < rb.stop.rect[0]
        assert rb.readout[1] == rb.restart.rect[1]

    def test_large_never_raises(self):
        rb = bl.replaying_buttons(320, 240, _at("large"))
        assert rb.readout[1] == rb.restart.rect[1]

    def test_small_on_320x240_raises_it_a_row(self):
        m = _at("small")
        rb = bl.replaying_buttons(320, 240, m)
        band_y0 = 240 - m.band_h
        assert rb.readout[3] == band_y0 - bl.px(m, 8)
        assert rb.readout[3] - rb.readout[1] == bl.button_d(m)
        assert (rb.readout[0] + rb.readout[2]) // 2 in (159, 160)
        # Restart and Stop sit on the outer thirds' centres.
        assert (rb.restart.rect[0] + rb.restart.rect[2]) / 2 == pytest.approx(320 / 6, abs=1)
        assert (rb.stop.rect[0] + rb.stop.rect[2]) / 2 == pytest.approx(5 * 320 / 6, abs=1)

    def test_the_raised_readout_holds_the_widest_reading_at_the_estimate(self):
        m = _at("small")
        rb = bl.replaying_buttons(320, 240, m)
        assert rb.readout[2] - rb.readout[0] == bl.replaying_readout_width(m)


class TestKeypadGate:
    @pytest.mark.parametrize("w,h,mm,key,shown", [
        (320, 240, _MM, "small", False), (320, 240, _MM, "medium", True), (320, 240, _MM, "large", True),
        (480, 320, 0.1541, "small", False), (480, 320, 0.1541, "medium", True),
        (640, 480, 0.127, "small", True), (640, 480, 0.127, "medium", True), (640, 480, 0.127, "large", True),
    ])
    def test_shown_where_320_reference_pixels_fit_the_width(self, w, h, mm, key, shown):
        assert bl.keypad_fits(metrics_for(w, h, mm, proportions=key)) is shown
