"""The round close button is one control: on every round screen that has one
(lists, hints, the speaker page, the PIN keypad and the cards) it is drawn at
the same rect, with the same cross, whatever the layout."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (str(REPO_ROOT / "dial"), str(REPO_ROOT / "core")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dial_button_layout as bl  # noqa: E402
import dial_display_round_frames as frames  # noqa: E402
import dial_display_views as views  # noqa: E402
from dial_core_state import PIN_LENGTH  # noqa: E402
from dial_display_draw import GLYPH_CROSS  # noqa: E402
from dial_layout_metrics import ROUND_PROPORTIONS, metrics_for  # noqa: E402
from dial_round_snapshot_support import ROUND_PANELS  # noqa: E402
from dial_warnings import ACTION_CLOSE, ACTION_NEXT, ACTION_RESTART  # noqa: E402

_CASES = [(panel, key) for panel in ROUND_PANELS for key in ROUND_PROPORTIONS]


def _card(buttons, actions):
    return views.WarningView(title="Restart this dial?", message="Restart", buttons=buttons, actions=actions)


def _screens(width, height, metrics):
    """(label, frame) for every round screen that draws a close."""
    out = {
        "list": frames.list_frame(views.ListState(rows=(("Info", False),), title="Settings"), width, height,
                                  metrics, None),
        "hint": frames.hint_frame(views.InfoValueView(label="Not authorised", value="Allow this dial"),
                                  width, height, metrics),
        "speaker": frames.output_frame(
            views.OutputViewState(name="Turntable", output_name="Lounge", selected=True, level=45),
            width, height, metrics),
        "card_close": frames.card_frame(_card(("Close",), (ACTION_CLOSE,)), width, height, metrics),
        "card_close_action": frames.card_frame(
            _card(("Close", "Restart"), (ACTION_CLOSE, ACTION_RESTART)), width, height, metrics),
        "card_close_next": frames.card_frame(
            _card(("Close", "Next"), (ACTION_CLOSE, ACTION_NEXT)), width, height, metrics),
        "card_all": frames.card_frame(
            _card(("Close", "Next", "Restart"), (ACTION_CLOSE, ACTION_NEXT, ACTION_RESTART)), width, height, metrics),
    }
    if bl.keypad_fits(metrics):
        out["pin"] = frames.pin_frame(
            views.PinViewState(title="Lounge TV", instruction="Enter the PIN", digits="48", length=PIN_LENGTH,
                               line="", failed=False, ok_live=False), width, height, metrics)
    return out


def _crosses(frame):
    return [b for b in frame.buttons if any(f.glyph == GLYPH_CROSS for f in b.faces)]


@pytest.mark.parametrize("panel,key", _CASES, ids=[f"{p[0]}-{k}" for p, k in _CASES])
def test_every_round_close_is_drawn_identically(panel, key):
    _name, width, height, mm = panel
    metrics = metrics_for(width, height, key, mm)
    rect = bl.close_circle(metrics)
    side = round(rect[3] - rect[1])
    shown = _screens(width, height, metrics)
    assert {"list", "hint", "speaker", "card_close"} <= set(shown)
    for label, frame in shown.items():
        close = _crosses(frame)
        assert len(close) == 1, label
        assert close[0].rect == rect, label
        assert [f.size for f in close[0].faces] == [round(side * frames._CROSS_FRACTION)], label


@pytest.mark.parametrize("panel,key", _CASES, ids=[f"{p[0]}-{k}" for p, k in _CASES])
def test_next_mirrors_the_close_across_the_panel(panel, key):
    _name, width, height, mm = panel
    metrics = metrics_for(width, height, key, mm)
    close, nxt = bl.close_circle(metrics), bl.next_circle(width, metrics)
    assert nxt[2] - nxt[0] == close[2] - close[0]
    assert (nxt[1], nxt[3]) == (close[1], close[3])
    assert nxt[0] + close[2] == width and nxt[2] + close[0] == width


@pytest.mark.parametrize("panel,key", _CASES, ids=[f"{p[0]}-{k}" for p, k in _CASES])
def test_every_builder_places_the_close_at_the_same_circle(panel, key):
    _name, width, height, mm = panel
    metrics = metrics_for(width, height, key, mm)
    rect = bl.close_circle(metrics)
    placed = [bl.list_header(width, metrics).close, bl.output_buttons(width, height, metrics).header.close,
              bl.card_buttons(width, height, metrics, action=False).close,
              bl.card_buttons(width, height, metrics, action=True).close]
    if bl.keypad_fits(metrics):
        placed.append(bl.keypad_buttons(width, height, metrics).close)
    assert all(p.rect == rect for p in placed)
