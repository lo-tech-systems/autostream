"""Module line ceilings: a size guardrail, checked offline.

Nothing here needs a browser, so this runs in the offline suite.
Ceilings carry headroom above the current size; raise one only for a
cohesive module, lower it when a module shrinks.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

STATIC = REPO_ROOT / "nginx" / "static"

# file under nginx/static -> the most lines it may have. Growth past a ceiling
# needs a reason, so it is a decision, not drift.
CEILINGS = {
    # The whole-state read when a hidden or frozen page is shown again
    "shared/state_stream.js": 210,
    "shared/state_view.js": 220,
    # DVR derivations (controls, scrub, Now Recording, Recorded); the
    # dial copies it and the helpers beside state_view.js.
    "shared/dvr_view.js": 475,
    "shared/state_view_helpers.js": 30,
    # The reasons a start fails, and the wrong-PIN, PIN-claim and busy-speaker
    # wording, and the speaker chips
    "shared/texts.js": 70,
    "shared/pending.js": 45,
    "page/home/home_main.js": 70,
    "page/home/home_intents.js": 45,
    "page/home/home_speakers.js": 376,
    "page/home/home_now_playing.js": 170,
    "page/home/home_repeat.js": 110,
    "page/home/home_dvr.js": 60,
    "page/home/home_dvr_transport.js": 150,
    "page/home/home_dvr_manifest.js": 110,
    "page/home/home_dvr_recording.js": 25,
    "page/home/home_dvr_scrub.js": 155,
    "page/home/home_warnings.js": 90,
    "page/home/home_autostart.js": 45,
    "page/selector_menu.js": 75,
    "page/equaliser.js": 124,
}


@pytest.mark.parametrize("rel", sorted(CEILINGS))
def test_a_module_stays_within_its_line_ceiling(rel: str):
    lines = len((STATIC / rel).read_text(encoding="utf-8").splitlines())
    assert lines <= CEILINGS[rel], f"{rel} has {lines} lines; its ceiling is {CEILINGS[rel]}"


HD = REPO_ROOT / "dial" / "hd"

# The HD page's modules -> the most non-blank lines each may have.
HD_CEILINGS = {
    "hd.js": 100,
    # The keypad's words and rules now come with the dial's PIN prompt; the
    # sentences for a refused update start and a dial that did not answer.
    "hd-tables.js": 180,
    "hd-dom.js": 80,
    # The pull-down's software question and update start.
    "hd-state.js": 160,
    # The graph's paint step and the page's one-off priming, so the first
    # opening slides in like every later one.
    "hd-eq.js": 165,
    # The software rows and card from their module.
    "hd-derive.js": 305,
    "hd-requests.js": 135,
    # Volume minus and plus: their handler and bindings; the keypad sends its
    # PIN with the switch-on it was opened for; the mute button's resume.
    "hd-actions.js": 340,
    # The dial bell button's paint call and its import.
    "hd-paint.js": 440,
    # The warning bells: the dial bell's button, each row bell's count and the
    # card that pages through a bell's warnings; one feature, so one module.
    "hd-bell.js": 75,
    # The pull-down's Software update and Restart rows and their cards; one
    # feature, so one module; its Wi-Fi setup row and card with them.
    "hd-software.js": 140,
}


@pytest.mark.parametrize("name", sorted(HD_CEILINGS))
def test_an_hd_page_module_stays_within_its_line_ceiling(name: str):
    lines = [line for line in (HD / name).read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) <= HD_CEILINGS[name], f"{name} has {len(lines)} lines; its ceiling is {HD_CEILINGS[name]}"


def test_every_hd_page_module_has_a_ceiling():
    assert {p.name for p in HD.glob("hd*.js")} == set(HD_CEILINGS)


# The dial's Python modules behind the HD page -> the most non-blank lines each may have;
# guidance: raise for a cohesive module, lower when one shrinks.
HD_PY_CEILINGS = {
    # The PIN prompt block the keypad card reads, and the update check block
    "dial_hd_state.py": 460,
    "dial_hd_actions.py": 170,
    # Blocking actions answered from a worker thread, shared with the intents.
    "dial_hd_server.py": 730,
    "dial_hd_session.py": 143,
    "dial_hd_static.py": 195,
    "dial_hd_events.py": 285,
}


@pytest.mark.parametrize("name", sorted(HD_PY_CEILINGS))
def test_an_hd_python_module_stays_within_its_line_ceiling(name: str):
    path = REPO_ROOT / "dial" / name
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) <= HD_PY_CEILINGS[name], f"{name} has {len(lines)} lines; its ceiling is {HD_PY_CEILINGS[name]}"


# Names of removed page code. The removal guard matches whole quoted strings
# only, so these identifiers are searched for here.
REMOVED_HD_IDENTIFIERS = ("EQ_TWO_BAND", "PAIR_ELSEWHERE")


@pytest.mark.parametrize("identifier", REMOVED_HD_IDENTIFIERS)
def test_no_hd_page_file_uses_a_removed_identifier(identifier: str):
    hits = [p.name for p in HD.glob("*") if p.is_file() and re.search(r"\b%s\b" % identifier, p.read_text(encoding="utf-8"))]
    assert not hits, f"{identifier} is back in {hits}"
