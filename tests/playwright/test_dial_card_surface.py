"""Playwright tests: the Setup > Dials card follows the dial's screen surface.

The page and the Dials panel body come from the real renderer with one
authorized, online dial; the dial's /screen/settings answers are stubbed per
test. A kiosk dial shows brightness and sleep rows and loses the SPI-only
rows and the "Show dial screen" button; an SPI dial (or an old dial that
sends no surface) keeps the SPI rows and gets no HD fields in its save.
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

import _page_stub

try:
    from playwright.sync_api import Page, expect  # type: ignore[attr-defined]
    _PLAYWRIGHT_INSTALLED = True
except ImportError:
    _PLAYWRIGHT_INSTALLED = False
    Page = object  # type: ignore[misc,assignment]
    expect = None  # type: ignore[assignment]

UUID = "dial-aaaa-1111"

_requires_browser = pytest.mark.skipif(
    not _PLAYWRIGHT_INSTALLED, reason="playwright not installed"
)


def _render() -> tuple[bytes, bytes]:
    sighting = SimpleNamespace(
        uuid=UUID, name="Hall Dial", version="2.0.0", pin_recovery=False,
        ip="10.0.0.42", proto=1, sdmon=False,
    )
    entry = SimpleNamespace(uuid=UUID, name="Hall Dial", current_name="Hall Dial", last_seen="")
    fakes = {"dial_sightings": [sighting], "dial_entries": [entry]}
    return _page_stub.render("setup", **fakes), _page_stub.setup_card_json(**fakes)["dials"]


_PAGE: bytes = b""
_CARD: bytes = b""
_SETTINGS: dict = {}
_POSTS: list = []
_UPDATE_REPLY: dict = {"ok": True}


class _Handler(BaseHTTPRequestHandler):
    def _send(self, body: bytes, ct: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path.startswith("/static/"):
            _page_stub.serve_static(self, self.path)
        elif self.path.startswith("/api/setup/card/dials"):
            self._send(_CARD, "application/json")
        elif self.path.startswith("/api/dial/screen/settings/"):
            self._send(json.dumps(_SETTINGS).encode(), "application/json")
        elif self.path.startswith("/api/"):
            self._send(b'{"ok": true, "outputs": []}', "application/json")
        else:
            self._send(_PAGE, "text/html; charset=utf-8")

    def do_POST(self) -> None:
        n = int(self.headers.get("Content-Length", "0"))
        posted = json.loads(self.rfile.read(n) or b"{}")
        _POSTS.append(posted)
        if self.path.startswith("/api/dial/update/"):
            self._send(json.dumps(_UPDATE_REPLY).encode(), "application/json")
            return
        # Answer as the dial does: the settings it holds now, a null left as
        # it was (the dial would pick the default).
        _SETTINGS["screen"].update({k: v for k, v in posted.get("screen", {}).items() if v is not None})
        self._send(json.dumps(_SETTINGS).encode(), "application/json")

    def log_message(self, *_a) -> None:
        pass


@pytest.fixture(scope="module")
def dial_url():
    global _PAGE, _CARD
    _PAGE, _CARD = _render()
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()


_LAYOUTS = [{"key": "tiny", "text": "Tiny"}, {"key": "small", "text": "Small"},
            {"key": "medium", "text": "Medium"}, {"key": "large", "text": "Large"}]
_SPEEDS = [{"key": "standard", "text": "Standard"}, {"key": "fast", "text": "Fast (50 MHz)"},
           {"key": "faster", "text": "Faster (66.7 MHz)"}]


def _body(surface: str | None, *, hd_fields: bool = True, panel_power_off: bool = False,
          layout: str = "medium", speed: str = "standard") -> dict:
    screen = {
        "fitted": True, "rotate": False, "bgr": False,
        "screen_type": "hd_kiosk" if surface == "kiosk" else "ili9341_320x240",
        "screen_layout": None if surface == "kiosk" else layout,
        "spi_speed": None if surface == "kiosk" else speed,
        "touch_type": "none",
        "always_show_controls": False, "volume_scope": "current", "mute_scope": "current",
    }
    if surface is not None:
        screen["surface"] = surface
    if hd_fields:
        screen["sleep_after_s"] = 900
        screen["brightness"] = 45
        screen["panel_power_off"] = panel_power_off
    return {
        "ok": True,
        "screen": screen,
        "supported": [
            {"key": "st7735s_160x128", "text": "ST7735S", "layouts": _LAYOUTS[:1], "default_layout": "tiny",
             "spi_speeds": _SPEEDS[:1]},
            {"key": "ili9341_320x240", "text": "ILI9341", "layouts": _LAYOUTS, "default_layout": "medium",
             "spi_speeds": _SPEEDS},
            {"key": "hd_kiosk", "text": "HD touchscreen", "layouts": [], "default_layout": None,
             "spi_speeds": []},
        ],
        "supported_touch": [{"key": "none", "text": "None"}],
        "runtime": {"backend": "noop" if surface == "kiosk" else "adafruit_st7735s"},
    }


def _open_dials(page: "Page", base: str, body: dict) -> None:
    _SETTINGS.clear()
    _SETTINGS.update(body)
    _POSTS.clear()
    page.goto(f"{base}/setup")
    page.locator(
        ".setup-list-card", has=page.locator(".setup-list-card-title", has_text="Dials")
    ).first.click()
    page.wait_for_selector(".dial-card")
    page.wait_for_function(
        "() => document.querySelector('.dial-card').dataset.screenLoaded === '1'"
    )


def _visible(page: "Page", cls: str) -> bool:
    return page.locator(f".dial-card .{cls}").first.is_visible()


@_requires_browser
class TestDialCardSurface:
    def test_kiosk_dial_shows_hd_rows_and_hides_spi_rows(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("kiosk"))
        assert _visible(page, "dial-screen-brightness-row")
        assert _visible(page, "dial-screen-sleep-row")
        assert page.locator(".dial-card .dial-screen-brightness").input_value() == "45"
        assert page.locator(".dial-card .dial-screen-sleep").input_value() == "900"
        for cls in ("dial-screen-rotate-row", "dial-screen-bgr-row",
                    "dial-screen-layout-row", "dial-screen-speed-row", "dial-screen-touch-row",
                    "dial-screen-controls-row"):
            assert not _visible(page, cls), cls
        expect(page.locator('.dial-card [data-dial-action="show-screen"]')).to_be_hidden()

    def test_spi_dial_is_unchanged(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("spi"))
        assert _visible(page, "dial-screen-rotate-row")
        assert _visible(page, "dial-screen-layout-row")
        assert page.locator(".dial-card .dial-screen-layout").input_value() == "medium"
        assert _visible(page, "dial-screen-controls-row")
        assert not _visible(page, "dial-screen-brightness-row")
        assert not _visible(page, "dial-screen-sleep-row")
        expect(page.locator('.dial-card [data-dial-action="show-screen"]')).to_be_visible()

    def test_old_dial_without_surface_is_spi(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body(None, hd_fields=False))
        assert _visible(page, "dial-screen-rotate-row")
        assert not _visible(page, "dial-screen-brightness-row")
        expect(page.locator('.dial-card [data-dial-action="show-screen"]')).to_be_visible()

    def test_a_type_offering_one_layout_hides_the_layout_row(self, page: "Page", dial_url: str):
        body = _body("spi")
        body["screen"]["screen_type"] = "st7735s_160x128"
        body["screen"]["screen_layout"] = "tiny"
        _open_dials(page, dial_url, body)
        assert not _visible(page, "dial-screen-layout-row")

    def test_the_tiny_layout_hides_always_show_controls(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("spi", layout="tiny"))
        assert _visible(page, "dial-screen-layout-row")
        assert not _visible(page, "dial-screen-controls-row")
        page.locator(".dial-card .dial-screen-layout").select_option("small")
        page.wait_for_timeout(300)
        assert _visible(page, "dial-screen-controls-row")

    def test_a_layout_choice_is_sent_and_a_type_change_sends_null(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("spi"))
        page.locator(".dial-card .dial-screen-layout").select_option("large")
        page.wait_for_timeout(300)
        assert _POSTS[-1]["screen"]["screen_layout"] == "large"
        page.locator(".dial-card .dial-screen-type").select_option("st7735s_160x128")
        page.wait_for_timeout(300)
        assert _POSTS[-1]["screen"]["screen_type"] == "st7735s_160x128"
        assert _POSTS[-1]["screen"]["screen_layout"] is None

    def test_the_display_speed_row_is_filled_from_the_types_menu(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("spi", speed="fast"))
        assert _visible(page, "dial-screen-speed-row")
        select = page.locator(".dial-card .dial-screen-speed")
        assert select.input_value() == "fast"
        assert select.locator("option").all_inner_texts() == [
            "Standard", "Fast (50 MHz)", "Faster (66.7 MHz)"]

    def test_a_type_offering_one_speed_hides_the_speed_row(self, page: "Page", dial_url: str):
        body = _body("spi")
        body["screen"]["screen_type"] = "st7735s_160x128"
        body["screen"]["screen_layout"] = "tiny"
        _open_dials(page, dial_url, body)
        assert not _visible(page, "dial-screen-speed-row")

    def test_a_speed_choice_is_sent_and_a_type_change_sends_null(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("spi"))
        page.locator(".dial-card .dial-screen-speed").select_option("faster")
        page.wait_for_timeout(300)
        assert _POSTS[-1]["screen"]["spi_speed"] == "faster"
        page.locator(".dial-card .dial-screen-type").select_option("st7735s_160x128")
        page.wait_for_timeout(300)
        assert _POSTS[-1]["screen"]["screen_type"] == "st7735s_160x128"
        assert _POSTS[-1]["screen"]["spi_speed"] is None

    def test_kiosk_save_sends_hd_fields(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("kiosk"))
        page.locator(".dial-card .dial-screen-sleep").select_option("60")
        page.wait_for_timeout(300)
        assert _POSTS, "no save posted"
        screen = _POSTS[-1]["screen"]
        assert screen["sleep_after_s"] == 60
        assert screen["brightness"] == 45
        assert "surface" not in screen

    def test_spi_save_sends_no_hd_fields(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("spi"))
        page.locator(".dial-card .dial-screen-rotate").evaluate(
            "el => { el.checked = !el.checked; el.dispatchEvent(new Event('change', {bubbles: true})); }"
        )
        page.wait_for_timeout(300)
        assert _POSTS, "no save posted"
        screen = _POSTS[-1]["screen"]
        assert "sleep_after_s" not in screen
        assert "brightness" not in screen
        assert "panel_power_off" not in screen


PANEL_OFF_WARNING = (
    "Please test sleep with your panel; some panels may be damaged by extended periods powered-down"
)


def _toggle_panel_off(page: "Page") -> None:
    page.locator(".dial-card .dial-screen-panel-off-row .switch").click()


@_requires_browser
class TestDialCardPanelOff:
    def test_kiosk_dial_shows_the_toggle_enabled_and_off(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("kiosk"))
        assert _visible(page, "dial-screen-panel-off-row")
        box = page.locator(".dial-card .dial-screen-panel-off")
        expect(box).to_be_enabled()
        expect(box).not_to_be_checked()
        expect(page.locator(".dial-card .dial-screen-panel-off-row")).not_to_have_class(re.compile("is-disabled"))
        assert "Switch the panel off when asleep" in page.locator(
            ".dial-card .dial-screen-panel-off-row").inner_text()

    def test_it_shows_the_dials_stored_value(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("kiosk", panel_power_off=True))
        expect(page.locator(".dial-card .dial-screen-panel-off")).to_be_checked()

    def test_an_spi_dial_shows_it_greyed_out_and_off(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("spi", hd_fields=False))
        assert _visible(page, "dial-screen-panel-off-row")
        box = page.locator(".dial-card .dial-screen-panel-off")
        expect(box).to_be_disabled()
        expect(box).not_to_be_checked()
        expect(page.locator(".dial-card .dial-screen-panel-off-row")).to_have_class(re.compile("is-disabled"))

    def test_turning_it_on_asks_first_with_the_warning(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("kiosk"))
        _toggle_panel_off(page)
        modal = page.locator("#dialPanelOffModal")
        expect(modal).to_be_visible()
        assert modal.locator(".modal-bd p").inner_text() == PANEL_OFF_WARNING
        expect(modal.get_by_role("button", name="Continue")).to_be_visible()
        expect(modal.get_by_role("button", name="Cancel")).to_be_visible()
        page.wait_for_timeout(300)
        assert _POSTS == [], "nothing may be sent before the answer"

    def test_cancel_sends_nothing_and_leaves_it_off(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("kiosk"))
        _toggle_panel_off(page)
        page.locator("#dialPanelOffCancel").click()
        expect(page.locator("#dialPanelOffModal")).to_be_hidden()
        expect(page.locator(".dial-card .dial-screen-panel-off")).not_to_be_checked()
        page.wait_for_timeout(300)
        assert _POSTS == []

    def test_escape_cancels(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("kiosk"))
        _toggle_panel_off(page)
        page.keyboard.press("Escape")
        expect(page.locator("#dialPanelOffModal")).to_be_hidden()
        expect(page.locator(".dial-card .dial-screen-panel-off")).not_to_be_checked()
        page.wait_for_timeout(300)
        assert _POSTS == []

    def test_continue_sends_the_setting(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("kiosk"))
        _toggle_panel_off(page)
        page.locator("#dialPanelOffOk").click()
        expect(page.locator("#dialPanelOffModal")).to_be_hidden()
        page.wait_for_timeout(300)
        assert len(_POSTS) == 1
        screen = _POSTS[0]["screen"]
        assert screen["panel_power_off"] is True
        assert screen["brightness"] == 45 and screen["sleep_after_s"] == 900
        expect(page.locator(".dial-card .dial-screen-panel-off")).to_be_checked()

    def test_turning_it_off_needs_no_confirmation(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("kiosk", panel_power_off=True))
        _toggle_panel_off(page)
        page.wait_for_timeout(300)
        expect(page.locator("#dialPanelOffModal")).to_be_hidden()
        assert len(_POSTS) == 1
        assert _POSTS[0]["screen"]["panel_power_off"] is False

    def test_other_saves_carry_the_stored_value(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("kiosk", panel_power_off=True))
        page.locator(".dial-card .dial-screen-sleep").select_option("60")
        page.wait_for_timeout(300)
        assert _POSTS[-1]["screen"]["panel_power_off"] is True
        expect(page.locator("#dialPanelOffModal")).to_be_hidden()


@_requires_browser
class TestDialPinModal:
    """Change Dial PIN asks for exactly 4 digits, as the dial requires."""

    def _open(self, page: "Page", dial_url: str):
        _open_dials(page, dial_url, _body("spi"))
        page.locator('.dial-card [data-dial-action="change-pin"]').click()
        modal = page.locator("#dialPinModal")
        expect(modal).to_be_visible()
        return modal

    def test_it_asks_for_a_four_digit_pin(self, page: "Page", dial_url: str):
        self._open(page, dial_url)
        assert page.locator("#dialPinModalMsg").inner_text() == "Enter a new 4-digit PIN:"
        for field in ("#dialPinModalInput", "#dialPinModalConfirmInput"):
            assert page.locator(field).get_attribute("maxlength") == "4"
            assert page.locator(field).get_attribute("inputmode") == "numeric"

    @pytest.mark.parametrize("pin", ["123", "12a4"])
    def test_anything_but_four_digits_is_refused_before_sending(self, page: "Page", dial_url: str, pin: str):
        self._open(page, dial_url)
        _POSTS.clear()
        page.fill("#dialPinModalInput", pin)
        page.fill("#dialPinModalConfirmInput", pin)
        page.locator("#dialPinModalOk").click()
        expect(page.locator("#dialPinModalError")).to_have_text("Enter 4 digits.")
        page.wait_for_timeout(200)
        assert not [p for p in _POSTS if "new_pin" in p]

    def test_four_digits_are_sent(self, page: "Page", dial_url: str):
        self._open(page, dial_url)
        _POSTS.clear()
        page.fill("#dialPinModalInput", "4821")
        page.fill("#dialPinModalConfirmInput", "4821")
        page.locator("#dialPinModalOk").click()
        page.wait_for_timeout(300)
        assert [p["new_pin"] for p in _POSTS if "new_pin" in p] == ["4821"]


@_requires_browser
class TestDialUpdateStartModal:
    """Pressing Update firmware shows a starting box, then the outcome."""

    def _press(self, page: "Page", dial_url: str, reply: dict):
        _UPDATE_REPLY.clear()
        _UPDATE_REPLY.update(reply)
        _open_dials(page, dial_url, _body("spi"))
        page.on("dialog", lambda d: d.accept())
        page.locator('.dial-card [data-dial-action="update"]').click()
        return page.locator("#dialUpdateStartModal")

    def test_an_accepted_start_says_update_started_with_a_close_button(
            self, page: "Page", dial_url: str):
        modal = self._press(page, dial_url, {"ok": True})
        expect(page.locator("#dialUpdateStartModalMsg")).to_have_text("Update started")
        expect(modal.get_by_role("button", name="Close")).to_be_visible()
        modal.get_by_role("button", name="Close").click()
        expect(modal).to_be_hidden()

    def test_a_refused_start_says_why(self, page: "Page", dial_url: str):
        modal = self._press(page, dial_url, {"ok": False, "error": "in_progress"})
        expect(page.locator("#dialUpdateStartModalMsg")).to_have_text(
            "Could not start update: An update is already running on the dial")
        modal.get_by_role("button", name="Close").click()
        expect(modal).to_be_hidden()
