"""Source guard: the dial's small library modules stay leaves.

Each module may import only what is listed for it (plus, for a few, a named
function-level import), and none imports PIL at module level.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

DIAL = Path(__file__).resolve().parent.parent / "dial"

# module -> the non-stdlib modules it may import at module level.
ALLOWED = {
    "dial_values": set(),
    "dial_http_common": set(),
    "dial_pin_guard": set(),
    "dial_pin_service": {"dial_pin_guard"},
    "dial_admin": set(),
    "dial_update": {"dial_admin"},
    "dial_settings_text": set(),
    "dial_refusal_text": {"dial_pin_text", "dial_settings_text"},
    "dial_display_memo": set(),
    "dial_eq_model": {"autostream_eq_bands", "dial_values"},
    "dial_touch_surfaces": set(),
    "dial_touch_zones": set(),
    "dial_touch_layout_compact": {"dial_layout_metrics", "dial_touch_zones"},
    "dial_button_layout": {"dial_layout_metrics", "dial_touch_zones"},
    "dial_touch_geometry": {"dial_layout_metrics", "dial_button_layout", "dial_touch_zones"},
    "dial_display_backend": {"dial_display_profiles"},
    "dial_display_palette": set(),
    "dial_layout_metrics": set(),
    "dial_display_views": {"dial_touch_layout"},
    "dial_display_state": {"dial_display_views", "dial_eq_model", "dial_info", "dial_touch_layout", "dial_values"},
    "dial_display_controls": set(),
    "dial_display_press": set(),
    "dial_display_repeat_line": {"dial_display_controls", "dial_display_views", "dial_repeat_store"},
    "dial_appliance_warnings": {"dial_mdns", "dial_values"},
    "dial_hd_session": set(),
    "dial_recovery": {"dial_config"},
    "dial_touch_wiring": {"dial_touch_layout"},
    "dial_hd_static": set(),
    "dial_core_effects": set(),
    "dial_core_model": {"dial_core_state"},
    "dial_core_artwork": {"dial_artwork", "dial_core_state"},
}


def _imports(tree, *, module_level: bool):
    nodes = tree.body if module_level else list(ast.walk(tree))
    names = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


@pytest.mark.parametrize("name", sorted(ALLOWED))
def test_a_library_module_imports_only_what_it_may(name):
    tree = ast.parse((DIAL / f"{name}.py").read_text(encoding="utf-8"))
    found = {m for m in _imports(tree, module_level=True) if m not in sys.stdlib_module_names}
    assert found <= ALLOWED[name], f"{name} imports {sorted(found - ALLOWED[name])}"


@pytest.mark.parametrize("name", sorted(ALLOWED))
def test_a_library_module_does_not_import_pil_at_module_level(name):
    tree = ast.parse((DIAL / f"{name}.py").read_text(encoding="utf-8"))
    assert "PIL" not in _imports(tree, module_level=True)


@pytest.mark.parametrize("name", ["dial_display_views", "dial_display_state"])
def test_a_display_data_module_imports_without_pillow(name):
    code = (
        "import sys\n"
        "sys.modules['PIL'] = None\n"
        f"sys.path[:0] = [{str(DIAL)!r}, {str(DIAL.parent / 'core')!r}]\n"
        f"import {name}\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


# The display layers, lowest first: each may import only the display modules listed.
DISPLAY_LAYER_IMPORTS = {
    "dial_display_views": {"dial_display_palette"},
    "dial_display_state": {"dial_display_views"},
    "dial_display_controls": set(),
    "dial_display_press": set(),
    "dial_display_repeat_line": {"dial_display_controls", "dial_display_views"},
    "dial_display_text": {"dial_display_palette"},
    "dial_display_draw": {"dial_display_palette", "dial_display_views", "dial_display_text"},
    "dial_display_reveal": {"dial_display_views", "dial_display_draw"},
    "dial_display_buttons": {"dial_display_palette", "dial_display_views", "dial_display_draw"},
    "dial_display_render_cards": {"dial_display_palette", "dial_display_views", "dial_display_draw"},
    "dial_display_render": {
        "dial_display_palette", "dial_display_views", "dial_display_draw", "dial_display_render_cards",
    },
    "dial_display_compositor": {
        "dial_display_palette", "dial_display_views", "dial_display_draw", "dial_display_reveal",
        "dial_display_render", "dial_display_image", "dial_display_buttons", "dial_display_round_frames",
        "dial_display_render_round", "dial_display_compact_frames", "dial_display_list_strip", "dial_display_memo",
    },
    "dial_display_list_strip": {"dial_display_palette", "dial_display_render_round", "dial_display_memo"},
    "dial_display_list_scroll": {"dial_display_controls"},
    "dial_display_compact_frames": {"dial_display_palette", "dial_display_views"},
    "dial_display_render_round": {"dial_display_palette", "dial_display_views", "dial_display_draw"},
    "dial_display_round_frames": {
        "dial_display_palette", "dial_display_views", "dial_display_draw", "dial_display_buttons",
        "dial_display_render", "dial_display_memo",
    },
}


@pytest.mark.parametrize("name", sorted(DISPLAY_LAYER_IMPORTS))
def test_the_display_layers_import_only_downwards(name):
    tree = ast.parse((DIAL / f"{name}.py").read_text(encoding="utf-8"))
    found = {m for m in _imports(tree, module_level=False) if m.startswith("dial_display_")}
    assert found <= DISPLAY_LAYER_IMPORTS[name], f"{name} imports {sorted(found - DISPLAY_LAYER_IMPORTS[name])}"


# The manager's method groups (mixins of DialDisplay) and their shared
# constants: none imports the manager or another group, only the support
# module, so the manager is the one place they all meet.
MANAGER_PARTS = {
    "dial_display_support": set(),
    "dial_display_touch_entries": {"dial_display_support"},
    "dial_display_painters": {"dial_display_support"},
    "dial_display_panel": {"dial_display_support"},
    "dial_display_fold": {"dial_display_support"},
    "dial_display_loop": {"dial_display_support"},
    "dial_display_screens": {"dial_display_support"},
    "dial_display_idle": {"dial_display_support"},
    "dial_display_pin": {"dial_display_support"},
    "dial_display_settings": {"dial_display_support"},
}


@pytest.mark.parametrize("name", sorted(MANAGER_PARTS))
def test_a_manager_part_imports_no_other_part_or_the_manager(name):
    tree = ast.parse((DIAL / f"{name}.py").read_text(encoding="utf-8"))
    found = {m for m in _imports(tree, module_level=False) if m == "dial_display" or m in MANAGER_PARTS}
    assert found <= MANAGER_PARTS[name], f"{name} imports {sorted(found - MANAGER_PARTS[name])}"


# The display's collaborators hold fields and arithmetic only: the display
# reads the clock, passes `now` in and takes its own lock around them.
COLLABORATORS = ["dial_display_controls", "dial_display_repeat_line", "dial_display_press"]


@pytest.mark.parametrize("name", COLLABORATORS)
def test_a_collaborator_takes_no_lock_and_reads_no_clock(name):
    tree = ast.parse((DIAL / f"{name}.py").read_text(encoding="utf-8"))
    assert not {"threading", "time"} & _imports(tree, module_level=False), name
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not {a for a in attrs if a in ("acquire", "release") or a.endswith("_lock")}, name
    assert not [n for n in ast.walk(tree) if isinstance(n, (ast.With, ast.AsyncWith))], name

