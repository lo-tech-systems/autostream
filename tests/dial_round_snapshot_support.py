"""One snapshot of every round-button geometry builder at a panel size,
shared by the Medium golden, the fit check and the cache test.

raw_snapshot() returns the builders' own results keyed by name;
snapshot() turns them into plain JSON data (NamedTuples and dataclasses as
dicts, tuples as lists, touch zones by name) so the same walk serves the
golden file and any comparison.
"""
from __future__ import annotations

import dataclasses
import enum
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
for _p in (str(REPO_ROOT / "dial"), str(REPO_ROOT / "core")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dial_button_layout as bl
from dial_display_profiles import mm_per_px_for_size
from dial_layout_metrics import metrics_for
from dial_touch_geometry import (
    eq_layout_for,
    idle_layout_for,
    layout_for,
    list_layout_for,
    repeat_layout_for,
    warning_layout_for,
)
from dial_touch_layout import _GEOMETRY_BUILDERS

# The round panels the golden and the fit check cover: (name, width, height,
# mm per pixel). 320x240 is the shipped 2.8 in glass, 480x320 a 3.5 in one,
# 640x480 the large tier's density.
ROUND_PANELS = (
    ("320x240", 320, 240, 0.1778),
    ("480x320", 480, 320, mm_per_px_for_size(3.5, 480, 320)),
    ("640x480", 640, 480, 0.127),
)

PIN_LENGTHS = (4, 6)
WARNING_BUTTON_COUNTS = (0, 1, 2, 3)


def panel_metrics(panel, layout="medium"):
    """metrics_for() for one ROUND_PANELS entry in *layout*."""
    _name, width, height, mm = panel
    return metrics_for(width, height, layout, mm)


def raw_snapshot(width: int, height: int, metrics) -> dict:
    """Every round-button builder's result at this panel, arguments fixed."""
    layout = layout_for(width, height, metrics)
    eq = eq_layout_for(width, height, metrics)
    keypad = bl.keypad_buttons(width, height, metrics)
    return {
        "metrics": metrics,
        "list_header": bl.list_header(width, metrics),
        "list_rows": bl.list_rows(width, metrics),
        "output_buttons": bl.output_buttons(width, height, metrics),
        "card_buttons": bl.card_buttons(width, height, metrics, action=False),
        "card_buttons_action": bl.card_buttons(width, height, metrics, action=True),
        "replaying_buttons": bl.replaying_buttons(width, height, metrics),
        "repeat_capsule": bl.repeat_capsule(width, height, metrics),
        "timer_readout": bl.timer_readout(width, metrics),
        "idle_buttons": bl.idle_buttons(width, height, metrics),
        "keypad_buttons": keypad,
        "keypad_boxes": {str(n): bl.keypad_boxes(keypad.card, n, metrics) for n in PIN_LENGTHS},
        "band_bell_slot": bl.band_bell_slot(layout.volume_cluster, metrics),
        "playing_buttons": bl.playing_buttons(width, height, metrics),
        "eq_button": [bl.eq_button(square, metrics)
                      for square in (eq.bass.down, eq.bass.up, eq.treble.down, eq.treble.up)],
        "layout_for": layout,
        "list_layout_for": list_layout_for(width, height, metrics),
        "idle_layout_for": idle_layout_for(width, height, metrics),
        "repeat_layout_for": repeat_layout_for(width, height, metrics),
        "eq_layout_for": eq,
        "warning_layout_for": {str(n): warning_layout_for(width, height, n, metrics)
                               for n in WARNING_BUTTON_COUNTS},
        "geometry": {name: builder(width, height, metrics)
                     for name, builder in sorted(_GEOMETRY_BUILDERS.items())},
    }


def plain(value):
    """*value* as JSON data."""
    if isinstance(value, enum.Enum):
        return value.name
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: plain(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, tuple) and hasattr(value, "_asdict"):
        return {k: plain(v) for k, v in value._asdict().items()}
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [plain(v) for v in value]
    return value


def snapshot(width: int, height: int, metrics) -> dict:
    """raw_snapshot() as plain JSON data."""
    return plain(raw_snapshot(width, height, metrics))


def differences(actual, golden, path: str = "") -> list[str]:
    """Where *actual* departs from *golden*, ignoring dict keys the golden
    does not have (fields added since it was recorded)."""
    if isinstance(golden, dict):
        if not isinstance(actual, dict):
            return [f"{path}: expected a mapping"]
        out = []
        for key, want in golden.items():
            if key not in actual:
                out.append(f"{path}/{key}: missing")
            else:
                out.extend(differences(actual[key], want, f"{path}/{key}"))
        return out
    if isinstance(golden, list):
        if not isinstance(actual, list) or len(actual) != len(golden):
            return [f"{path}: expected {len(golden)} items"]
        return [d for i, (a, g) in enumerate(zip(actual, golden)) for d in differences(a, g, f"{path}[{i}]")]
    return [] if actual == golden else [f"{path}: {actual!r} != {golden!r}"]
