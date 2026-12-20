"""Playwright tests: the DVR scrub bar on Home, stubbed backend.

The page comes from the real Home renderer; state parts and intent
replies are stubbed (``_home_stub``), so scrub drags iterate with
no live DVR service behind the page.
"""
from __future__ import annotations

import pytest
import _home_stub as stub
from _home_stub import start_server
from _home_helpers import intents, open_home, outputs, speaker, wait_for, wait_stream, watch_errors

try:
    from playwright.sync_api import Page, expect  # type: ignore[attr-defined]
    _PLAYWRIGHT_INSTALLED = True
except ImportError:
    _PLAYWRIGHT_INSTALLED = False
    Page = object  # type: ignore[misc,assignment]
    expect = None  # type: ignore[assignment]

_requires_browser = pytest.mark.skipif(
    not _PLAYWRIGHT_INSTALLED, reason="playwright not installed"
)

# Right Now, partial: open segment 898.6..live 1159.9, catalog
# 320.8s, playback behind at 966.8. The recorded extent ends at
# the live edge, ~262s within the track; the bar spans 320.8s.
_REPEAT = {"block": {
    "recording": {"active": True, "seconds": 1159.9},
    "dvr": {
        "enabled": True, "rendering": True, "paused": False,
        "live_mode": "live", "state": "playing", "loop_mode": "repeat_all",
        "position_seconds": 966.8, "live_edge_seconds": 1159.9,
        "behind_live_seconds": 193.1, "segment_index": 0,
        "segments": [{
            "start_seconds": 898.6, "end_seconds": 1159.9, "closed": False,
            "name_state": "identified", "title": "Right Now",
            "artist": "Van Halen", "artwork_url": "",
            "duration_seconds": 320.834, "offset_seconds": 5.940259,
            "sample_start_seconds": 903.6,
            "refined_start_seconds": 897.659741,
            "predicted_end_seconds": 1218.49,
        }],
    },
}}


@pytest.fixture(scope="module")
def home_url():
    server, url = start_server(b"")
    try:
        yield url
    finally:
        server.shutdown()


@pytest.fixture(autouse=True)
def _errors(page: "Page"):
    e = watch_errors(page)
    yield e
    stub.reset_stream()
    assert not e.left(), f"console errors: {e.left()}"


@_requires_browser
class TestScrubPastRecordedEnd:
    def test_drop_past_partial_recorded_end_goes_live(self, page: "Page", home_url: str):
        open_home(page, home_url, {
            "session": {"active": True, "source": "input1"},
            "repeat": _REPEAT,
            "outputs": outputs(speaker(selected=True)),
        })
        wait_stream(page, 200)
        bar = page.locator("#dvr-scrub")
        expect(bar).to_be_visible()
        box = bar.bounding_box()
        assert box
        y = box["y"] + box["height"] / 2
        # Thumb sits ~69s into the 320.8s track; drag to ~300s,
        # past the ~262s recorded end, and release there.
        page.mouse.move(box["x"] + box["width"] * 69 / 320.8, y)
        page.mouse.down()
        page.mouse.move(box["x"] + box["width"] * 300 / 320.8, y, steps=12)
        page.mouse.up()
        wait_for(page, lambda: bool(intents()), "the scrub intent")
        assert intents() == [("dvr.transport", {"command": "go_live"})]
