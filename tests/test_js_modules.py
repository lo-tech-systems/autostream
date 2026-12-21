"""tests/test_js_modules.py

The Node test files (tests/test_*.mjs) exercise the browser modules
directly. Running them from here wires them into every pytest gate
(offline, environment-dependent, WSL, CI-local) wherever Node is
installed; without Node they skip, like the other node_available
tests. `npm test` runs the same files without pytest.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
JS_TESTS = sorted((REPO_ROOT / "tests").glob("test_*.mjs"))

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node not installed")


@pytest.mark.parametrize("path", JS_TESTS, ids=[p.name for p in JS_TESTS])
def test_js_module(path: Path):
    result = subprocess.run(
        ["node", "--test", str(path)],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
