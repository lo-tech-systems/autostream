"""The round-button lists' scroll slide: its timing (ListScroll), its frames
(dial_display_list_strip) and the manager starting and ending it.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pytest

Image = pytest.importorskip("PIL.Image", reason="Pillow not installed")

REPO_ROOT = Path(__file__).parent.parent
for _p in (str(REPO_ROOT / "dial"), str(REPO_ROOT / "core"), str(Path(__file__).parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dial_button_layout as bl  # noqa: E402
from dial_display_compositor import DialDisplayCompositor, _reset_render_caches  # noqa: E402
from dial_display_list_scroll import LIST_SCROLL_S, ListScroll  # noqa: E402
from dial_display_views import ListScrollView, ListState  # noqa: E402
from dial_layout_metrics import metrics_for  # noqa: E402
from dial_test_support import FakeBackend, _status_result, _target, make_display  # noqa: E402

RICH = metrics_for(320, 240, 0.1778)
ROWS = tuple((name, False, str(20 + i)) for i, name in enumerate(
    ("Lounge", "Kitchen", "Dining Room", "Bedroom", "Study", "Patio")))


class TestTheSlidesClock:
    def test_no_slide_is_drawn_settled(self):
        assert ListScroll().position("selector", 3, 10.0) is None

    def test_the_slide_eases_from_its_start_to_the_target(self):
        scroll = ListScroll()
        scroll.start("selector", 0.0, 100.0)
        assert scroll.position("selector", 1, 100.0) == 0.0
        scroll.sent(100.0)
        assert scroll.position("selector", 1, 100.0 + LIST_SCROLL_S / 2) == pytest.approx(0.5)
        assert scroll.position("selector", 1, 100.0 + LIST_SCROLL_S + 0.001) is None  # settled

    def test_another_list_is_not_moved_by_the_slide(self):
        scroll = ListScroll()
        scroll.start("selector", 0.0, 100.0)
        assert scroll.position("info", 1, 100.1) is None

    def test_a_new_target_bends_the_slide(self):
        scroll = ListScroll()
        scroll.start("selector", 0.0, 100.0)
        scroll.sent(100.0)
        half = 100.0 + LIST_SCROLL_S / 2
        assert scroll.position("selector", 2, half) == pytest.approx(1.0)

    def test_the_deadline_paces_frames_then_lands_the_settled_one(self):
        scroll = ListScroll()
        assert scroll.deadline(100.0) is None
        scroll.start("selector", 0.0, 100.0)
        scroll.sent(100.05)
        assert 100.05 < scroll.deadline(100.05) < 100.06
        assert scroll.deadline(100.0 + LIST_SCROLL_S + 0.01) >= 100.0 + LIST_SCROLL_S

    def test_clear_if_leaves_a_slide_started_since(self):
        scroll = ListScroll()
        scroll.start("selector", 0.0, 100.0)
        scroll.start("selector", 0.5, 100.2)
        scroll.clear_if(100.0)
        assert scroll.started_at == 100.2
        scroll.clear_if(100.2)
        assert scroll.started_at == 0.0


    def test_the_clock_starts_at_the_first_frame_sent_not_at_the_tap(self):
        # A slow first frame (building the strip) must not eat the slide.
        scroll = ListScroll()
        scroll.start("selector", 0.0, 100.0)
        assert scroll.position("selector", 1, 100.5) == 0.0  # nothing sent yet: still at the start
        scroll.sent(100.5)
        assert scroll.position("selector", 1, 100.5 + LIST_SCROLL_S / 2) == pytest.approx(0.5)
        assert scroll.position("selector", 1, 100.5 + LIST_SCROLL_S + 0.001) is None

    def test_a_slow_first_frame_is_not_cleared_before_it_is_sent(self):
        scroll = ListScroll()
        scroll.start("selector", 0.0, 100.0)
        assert not scroll.over(scroll.started_at, 100.0 + LIST_SCROLL_S + 1.0)


class TestTheSlidingFrame:
    def setup_method(self):
        _reset_render_caches()

    def _compose(self, rows, pos=None, **kw):
        scroll = None if pos is None else ListScrollView(rows=ROWS, pos=pos)
        state = ListState(rows=rows, title="Speakers", scroll=scroll, **kw)
        art = Image.new("RGB", (320, 240), (120, 90, 60))
        return DialDisplayCompositor().compose_list(
            320, 240, state, rotate=False, bgr=False, metrics=RICH, base=art)

    def test_the_rows_move_with_the_position(self):
        card, row_h, rows = bl.list_rows(320, RICH)
        a = self._compose(ROWS[:4], pos=0.0, has_next=True)
        b = self._compose(ROWS[:4], pos=0.5, has_next=True)
        assert a.crop(card).tobytes() != b.crop(card).tobytes()

    def test_only_the_card_changes_between_frames(self):
        card, row_h, rows = bl.list_rows(320, RICH)
        a = self._compose(ROWS[:4], pos=0.25, has_next=True)
        b = self._compose(ROWS[:4], pos=0.75, has_next=True)
        changed = np.any(np.asarray(a, dtype=int) != np.asarray(b, dtype=int), axis=2)
        ys, xs = np.nonzero(changed)
        box = (xs.min(), ys.min(), xs.max() + 1, ys.max() + 1) if len(ys) else None
        assert box is not None
        assert box[1] >= card[1] and box[3] <= rows[-1][3]

    def test_no_separators_while_it_slides(self):
        card, row_h, rows = bl.list_rows(320, RICH)
        y = rows[1][1]
        settled = self._compose(ROWS[:4], has_next=True)
        sliding = self._compose(ROWS[:4], pos=0.0, has_next=True)
        x = card[0] + 60  # well past the separators' inset, clear of the labels
        assert settled.getpixel((x, y)) != sliding.getpixel((x, y))

    def test_a_list_that_fits_is_drawn_settled(self):
        few = ROWS[:3]
        state = ListState(rows=few, title="Speakers", scroll=ListScrollView(rows=few, pos=0.5))
        plain = ListState(rows=few, title="Speakers")
        compositor = DialDisplayCompositor()
        a = compositor.compose_list(320, 240, state, rotate=False, bgr=False, metrics=RICH)
        b = compositor.compose_list(320, 240, plain, rotate=False, bgr=False, metrics=RICH)
        assert a.tobytes() == b.tobytes()


class TestTheManagersSlide:
    def _rich_selector(self, count=6):
        fb = FakeBackend()
        fb.width, fb.height = 320, 240
        targets = [
            _target(name=f"T{i}", service_name=f"T{i}", appliance_id=str(i) * 20,
                    auth="authorized", playing_since=float(i))
            for i in range(count)
        ]
        display, fb, gt = make_display(screen_type="ili9341_320x240", backend=fb, targets=targets)
        display.enable()
        with patch("dial_test_support.fetch_target_status", return_value=_status_result(track_id=None)):
            display.fold_for_tests()
        display.open_selector()
        with display._lock:
            display._repaint_current_locked()
        return display

    def test_a_down_tap_starts_a_slide_and_draws_it(self):
        display = self._rich_selector()
        display.list_page(+1)
        with display._lock:
            display._repaint_current_locked()
        assert display._list_scroll.screen == "selector"
        assert display._list_scroll.frame_at > 0.0  # a slide frame was sent
        assert display._list_scroll_deadline() is not None

    def test_the_slide_ends_and_the_list_settles(self):
        display = self._rich_selector()
        display.list_page(+1)
        with display._lock:
            display._repaint_current_locked()
        started = display._list_scroll.started_at
        with patch("dial_display_loop.time.monotonic", return_value=started + LIST_SCROLL_S + 0.01):
            assert display._list_scroll_fire() is True
        assert display._list_scroll.started_at == 0.0
        assert display._list_scroll_fire() is False

    def test_leaving_the_list_drops_the_slide(self):
        display = self._rich_selector()
        display.list_page(+1)
        with display._lock:
            display._repaint_current_locked()
        display.close_list()
        with display._lock:
            display._repaint_current_locked()
        assert display._list_scroll.started_at == 0.0
