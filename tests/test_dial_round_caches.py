"""The round layouts' memoised work is keyed on the metrics, so composing at
one proportion and then another never draws the second from the first's
cache.

The compose reuses one base image object and one set of rows for both sizes:
the list ground and the static screen are matched by the identity of what
they were built from, so only that shows a stale hit.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_DIAL = str(Path(__file__).parent.parent / "dial")
if _DIAL not in sys.path:
    sys.path.insert(0, _DIAL)

from PIL import Image, ImageDraw  # noqa: E402

import dial_display_views as views  # noqa: E402
from dial_display_compositor import DialDisplayCompositor, _reset_render_caches  # noqa: E402
from dial_display_text import _load_font  # noqa: E402
from dial_layout_metrics import metrics_for  # noqa: E402

_MM = 0.1778
_ROWS = tuple((name, False, str(20 + i)) for i, name in enumerate(
    ("Lounge", "Kitchen", "Dining Room", "Bedroom", "Study", "Patio")))


def _list(proportions, base, *, scroll_pos=None):
    metrics = metrics_for(320, 240, _MM, proportions=proportions)
    scroll = None if scroll_pos is None else views.ListScrollView(rows=_ROWS, pos=scroll_pos)
    state = views.ListState(rows=_ROWS[:metrics.rows_per_page], title="Speakers", has_next=True, scroll=scroll)
    return DialDisplayCompositor().compose_list(
        320, 240, state, rotate=False, bgr=False, metrics=metrics, base=base).tobytes()


def _speaker(proportions, base):
    metrics = metrics_for(320, 240, _MM, proportions=proportions)
    view = views.OutputViewState(name="Turntable", output_name="Lounge", selected=True, level=45)
    return DialDisplayCompositor().compose_output(
        320, 240, view, rotate=False, bgr=False, metrics=metrics, base=base).tobytes()


@pytest.fixture
def art():
    _reset_render_caches()
    # Not flat, or a blur of one radius looks like a blur of another.
    image = Image.new("RGB", (320, 240), (120, 90, 60))
    ImageDraw.Draw(image).rectangle((100, 60, 220, 180), fill=(250, 240, 40))
    yield image
    _reset_render_caches()


class TestNoStaleMemoAcrossSizes:
    @pytest.mark.parametrize("first", ["small", "large"])
    def test_a_settled_list_at_medium_after_another_size(self, art, first):
        _list(first, art)
        after = _list("medium", art)
        _reset_render_caches()
        assert after == _list("medium", art)

    @pytest.mark.parametrize("first", ["small", "large"])
    def test_a_scrolling_list_at_medium_after_another_size(self, art, first):
        _list(first, art, scroll_pos=0.5)
        after = _list("medium", art, scroll_pos=0.5)
        _reset_render_caches()
        assert after == _list("medium", art, scroll_pos=0.5)

    @pytest.mark.parametrize("first", ["small", "large"])
    def test_the_speaker_page_at_medium_after_another_size(self, art, first):
        _speaker(first, art)
        after = _speaker("medium", art)
        _reset_render_caches()
        assert after == _speaker("medium", art)

    def test_the_same_size_still_reuses_its_work(self, art):
        from dial_display_round_frames import list_ground
        metrics = metrics_for(320, 240, _MM, proportions="small")
        assert list_ground(art, 320, 240, metrics) is list_ground(art, 320, 240, metrics)

    def test_two_sizes_do_not_share_a_ground(self, art):
        from dial_display_round_frames import list_ground
        small = metrics_for(320, 240, _MM, proportions="small")
        medium = metrics_for(320, 240, _MM)
        assert list_ground(art, 320, 240, small) is not list_ground(art, 320, 240, medium)


def test_the_font_cache_holds_a_whole_screens_sizes():
    assert _load_font.cache_info().maxsize >= 32
