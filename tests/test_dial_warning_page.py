"""Tests for dial_warning_page.py: the warnings card's pure page logic.

Covers: opening on a bell, the card text and buttons by entry count, Next
wrapping, an entry that clears (the page moves on, or ends), a tap resolved
against the card the finger saw, and the status card built from a descriptor.
"""
from __future__ import annotations

import dataclasses
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
_DIAL = str(REPO_ROOT / "dial")
if _DIAL not in sys.path:
    sys.path.insert(0, _DIAL)

from dial_appliance_warnings import SEVERITY_WARNING  # noqa: E402
from dial_warning_bell import Bell, BellEntry  # noqa: E402
from dial_warning_page import WarningsPageState, card_roles, status_card  # noqa: E402
from dial_test_support import WARNING_BY_ID  # noqa: E402
from dial_warnings import ACTION_CLOSE, ACTION_NEXT, ACTION_RESTART, ACTION_WIFI_SETUP_CANCEL  # noqa: E402


def _entry(key, source="Turntable", actions=(), title=None, message="msg", detail=""):
    return BellEntry(
        key=key, source=source, severity=SEVERITY_WARNING, title=title or key.title(),
        message=message, actions=tuple(actions), detail=detail)


def _bell(*keys, **kw):
    return Bell(tuple(_entry(k, **kw) for k in keys))


def _page(bell, painted=True):
    page = WarningsPageState.open(bell, 5.0)
    return page.painted() if painted else page


class TestOpen:
    def test_an_empty_bell_has_no_page(self):
        assert WarningsPageState.open(Bell(()), 0.0) is None

    def test_the_page_opens_on_the_first_entry_with_the_time(self):
        page = WarningsPageState.open(_bell("a", "b"), 7.5)
        assert (page.keys, page.key, page.opened_at) == (("a", "b"), "a", 7.5)
        assert page.shown is None


class TestCard:
    def test_one_entry_shows_close_alone_and_the_bare_source(self):
        card = _page(_bell("a")).card(_bell("a"))
        assert (card.title, card.message, card.source) == ("A", "msg", "Turntable")
        assert card.buttons == (("Close", ACTION_CLOSE),)
        assert card.status_id == "" and card.percent is None

    def test_the_card_carries_its_entrys_severity(self):
        bell = Bell((dataclasses.replace(_entry("a"), severity="critical"),))
        assert _page(bell).card(bell).severity == "critical"

    def test_several_entries_add_next_and_the_place(self):
        bell = _bell("a", "b", "c")
        card = _page(bell).card(bell)
        assert card.buttons == (("Close", ACTION_CLOSE), ("Next", ACTION_NEXT))
        assert card.source == "Turntable · 1 of 3"

    def test_an_extra_action_sits_between_close_and_next(self):
        bell = Bell((_entry("nowifi", source="This Dial", actions=(ACTION_RESTART,)), _entry("b")))
        card = _page(bell).card(bell)
        assert [a for _, a in card.buttons] == [ACTION_CLOSE, ACTION_RESTART, ACTION_NEXT]
        assert [label for label, _ in card.buttons] == ["Close", "Restart", "Next"]

    def test_an_extra_action_alone_has_no_next(self):
        bell = Bell((_entry("nowifi", source="This Dial", actions=(ACTION_RESTART,)),))
        card = _page(bell).card(bell)
        assert [a for _, a in card.buttons] == [ACTION_CLOSE, ACTION_RESTART]
        assert card.source == "This Dial"

    def test_the_text_is_read_from_the_live_bell(self):
        page = _page(_bell("a"))
        assert page.card(_bell("a", message="changed")).message == "changed"

    def test_the_card_carries_its_entrys_detail(self):
        bell = Bell((_entry("a", detail="Played 450 h."),))
        assert _page(bell).card(bell).detail == "Played 450 h."
        assert _page(_bell("a")).card(_bell("a")).detail == ""

    def test_a_missing_entry_has_no_card(self):
        assert _page(_bell("a")).card(_bell("b")) is None


class TestStepping:
    def test_next_steps_and_wraps(self):
        bell = _bell("a", "b", "c")
        page = _page(bell)
        keys = []
        for _ in range(4):
            page = page.stepped(bell)
            keys.append(page.key)
        assert keys == ["b", "c", "a", "b"]

    def test_next_on_a_single_entry_stays(self):
        bell = _bell("a")
        assert _page(bell).stepped(bell).key == "a"

    def test_the_place_follows_the_page(self):
        bell = _bell("a", "b", "c")
        assert _page(bell).stepped(bell).card(bell).source.endswith("2 of 3")

    def test_stepping_does_not_mark_the_new_entry_painted(self):
        bell = _bell("a", "b")
        stepped = _page(bell).stepped(bell)
        assert stepped.shown == "a" and stepped.key == "b"
        assert stepped.painted().shown == "b"

    def test_stepping_with_nothing_left_ends_the_page(self):
        assert _page(_bell("a")).stepped(Bell(())) is None


class TestAnEntryClears:
    def test_the_current_entry_going_moves_on_to_the_next_remaining(self):
        page = _page(_bell("a", "b", "c")).stepped(_bell("a", "b", "c"))
        assert page.key == "b"
        moved = page.synced(_bell("a", "c"))
        assert moved.key == "c"

    def test_the_last_entry_going_wraps_to_the_first_remaining(self):
        bell = _bell("a", "b", "c")
        page = _page(bell).stepped(bell).stepped(bell)
        assert page.key == "c"
        assert page.synced(_bell("a", "b")).key == "a"

    def test_an_other_entry_going_keeps_the_page_and_renumbers_it(self):
        bell = _bell("a", "b", "c")
        page = _page(bell).stepped(bell).stepped(bell)
        synced = page.synced(_bell("a", "c"))
        assert synced is page
        assert synced.card(_bell("a", "c")).source.endswith("2 of 2")

    def test_down_to_one_entry_drops_next(self):
        bell = _bell("a", "b")
        card = _page(bell).card(_bell("a"))
        assert [a for _, a in card.buttons] == [ACTION_CLOSE]

    def test_every_entry_going_ends_the_page(self):
        assert _page(_bell("a", "b")).synced(Bell(())) is None

    def test_a_warning_that_appears_is_not_added(self):
        page = _page(_bell("a"))
        later = _bell("a", "z")
        assert page.stepped(later).key == "a"
        assert [a for _, a in page.card(later).buttons] == [ACTION_CLOSE]


class TestTap:
    def test_a_cell_resolves_to_the_action_painted_there(self):
        bell = Bell((_entry("nowifi", actions=(ACTION_RESTART,)), _entry("b")))
        page = _page(bell)
        assert [page.action_at(i, bell) for i in range(3)] == [ACTION_CLOSE, ACTION_RESTART, ACTION_NEXT]

    def test_a_cell_beyond_the_buttons_is_dropped(self):
        bell = _bell("a")
        assert _page(bell).action_at(1, bell) is None

    def test_a_tap_before_the_card_was_painted_is_dropped(self):
        bell = _bell("a")
        assert _page(bell, painted=False).action_at(0, bell) is None

    def test_a_tap_after_the_entry_moved_on_is_dropped_not_remapped(self):
        bell = _bell("a", "b")
        page = _page(bell).stepped(bell)  # on "b", but "a" is what is painted
        assert page.action_at(1, bell) is None

    def test_a_tap_after_the_entry_cleared_is_dropped(self):
        page = _page(_bell("a", "b"))
        assert page.action_at(1, _bell("b")) is None


class TestStatusCard:
    def test_the_result_card_has_close_and_names_its_status(self):
        card = status_card(WARNING_BY_ID["update_result"], None)
        assert card.buttons == (("Close", ACTION_CLOSE),)
        assert card.status_id == "update_result"

    def test_the_progress_card_has_no_buttons_and_a_percent(self):
        from dial_update_watch import UpdateView
        card = status_card(WARNING_BY_ID["update"], UpdateView(phase="python", percent=40))
        assert card.buttons == ()
        assert card.percent == 40

    @pytest.mark.parametrize("wid", ["update", "update_result"])
    def test_the_source_is_blank(self, wid):
        assert status_card(WARNING_BY_ID[wid], None).source == ""

    @pytest.mark.parametrize("wid", ["update", "update_result"])
    def test_a_status_card_carries_the_info_severity(self, wid):
        assert status_card(WARNING_BY_ID[wid], None).severity == "info"

    def test_a_status_card_carries_its_detail(self):
        card = status_card(WARNING_BY_ID["wifi_setup_recovery"], ("autostream-dial_1A2B", ""))
        assert card.detail == "Looking for the saved network. Restart if stuck."
        assert status_card(WARNING_BY_ID["update"], None).detail == ""

    @pytest.mark.parametrize("wid,buttons", [
        ("wifi_setup", (("Cancel", ACTION_WIFI_SETUP_CANCEL),)),
        ("wifi_setup_recovery", (("Restart", ACTION_RESTART),)),
        ("wifi_setup_first_run", ()),
    ])
    def test_the_wifi_setup_cards_by_descriptor(self, wid, buttons):
        card = status_card(WARNING_BY_ID[wid], ("autostream-dial_1A2B", ""))
        assert card.buttons == buttons
        assert card.title == "Wi-Fi setup" and card.message == "autostream-dial_1A2B"
        assert card.status_id == wid and card.percent is None
        assert card_roles(card.buttons) == ("a" if buttons else "")


# The longest realistic hotspot name: the prefix and four MAC digits.
_LONGEST_SSID = "autostream-dial_FFFF"
_SIZES = [
    ("128x128 compact", 128, 128, 25.9 / 128),
    ("160x128 compact", 160, 128, 25.9 / 128),
    ("240x240 compact", 240, 240, 23.4 / 240),
    ("320x240 rich", 320, 240, 0.1778),
    ("480x480 large", 480, 480, 0.15),
    ("800x480 large", 800, 480, 0.15),
]


@pytest.mark.parametrize("name,width,height,mm_per_px", _SIZES, ids=[s[0] for s in _SIZES])
@pytest.mark.parametrize("wid,note", [
    ("wifi_setup", ""), ("wifi_setup", "failed"), ("wifi_setup", "busy"), ("wifi_setup_reconnecting", "reconnecting"),
    ("wifi_setup_recovery", ""), ("wifi_setup_first_run", ""),
])
def test_the_wifi_setup_text_is_never_cut_short(wid, note, name, width, height, mm_per_px):
    """The title and message show whole on every panel size, and the round
    tiers (which cut a third line) show the detail whole too."""
    pytest.importorskip("PIL.Image", reason="Pillow not installed")
    from PIL import Image, ImageDraw
    import dial_button_layout as bl
    import dial_display_render_cards as cards
    import dial_display_render_round as rounds
    from dial_display_views import BODY_CARD, Body
    from dial_display_test_support import size_metrics
    from dial_touch_layout import warning_layout_for

    card = status_card(WARNING_BY_ID[wid], (_LONGEST_SSID, note))
    metrics = size_metrics(width, height, mm_per_px)
    draw = ImageDraw.Draw(Image.new("RGB", (width, height)))
    if metrics.round_buttons:
        cb = bl.card_buttons(width, height, metrics, action=bool(card.buttons))
        inner = cb.card[2] - cb.card[0] - 2 * bl.px(metrics, rounds._ROW_INSET)
        body_font = rounds._load_font(metrics.font_body)
        small_font = rounds._load_font(round(metrics.font_body * rounds._DETAIL_SCALE))
        title_font = rounds._load_font(round(metrics.font_body * rounds._TITLE_SCALE))
        # A busy card's whole text is its title, which a Large panel's bigger type may wrap onto two lines.
        title_lines = rounds._wrap_words(draw, card.title, title_font, inner)
        assert len(title_lines) <= (2 if card.busy else 1)
        assert " ".join(title_lines) == card.title
        assert len(rounds._wrap_words(draw, card.message, body_font, inner)) <= 2
        assert len(rounds._wrap_words(draw, card.detail, small_font, inner)) <= 2
        return
    layout = warning_layout_for(width, height, buttons=len(card.buttons), metrics=metrics)
    body = Body(BODY_CARD, title=card.title, line=card.message, detail=card.detail)
    shown = " ".join(text for text, *_ in cards._plan_warning_text(draw, layout.message, body, metrics) if text)
    assert "…" not in shown
    # (A long name may be broken across lines, so compare without the spaces.)
    assert shown.startswith(card.title + " " if card.message else card.title)
    assert not card.message or card.message.split()[-1] in shown.replace(" ", "")
