"""The round buttons' geometry at Medium, pinned: every builder's output on
the three round panels against a recorded file, so a change to the scaling
cannot move a pixel of the shipped layout unnoticed.

To re-record after a deliberate change, set _REGENERATE to True, run this
file once, then set it back to False.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from dial_round_snapshot_support import ROUND_PANELS, differences, panel_metrics, snapshot

GOLDEN_PATH = Path(__file__).parent / "golden" / "round_button_geometry.json"
_REGENERATE = False


def _current() -> dict:
    return {name: snapshot(w, h, panel_metrics((name, w, h, mm))) for name, w, h, mm in ROUND_PANELS}


def test_medium_geometry_matches_golden():
    current = _current()
    if _REGENERATE:
        GOLDEN_PATH.write_text(json.dumps(current, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        pytest.skip("golden file regenerated -- set _REGENERATE back to False")
    assert GOLDEN_PATH.exists(), f"{GOLDEN_PATH} missing: set _REGENERATE to True to create it"
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    problems = differences(current, golden)
    assert not problems, "\n".join(problems[:20])


def test_golden_covers_every_panel():
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    assert sorted(golden) == sorted(name for name, *_ in ROUND_PANELS)
