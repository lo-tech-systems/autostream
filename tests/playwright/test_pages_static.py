"""Playwright tests: pages whose scripts are static files run as they did inline.

Each page is rendered by its real renderer and served with its script and
style files by the stub server. A class per page checks that it loads with no
script error, that it reads its data island, and that one thing it does at
load or on a click still happens.
"""
from __future__ import annotations

import hashlib
import json
import re
from types import SimpleNamespace

import pytest
import _home_stub as stub
import _page_stub
from _home_stub import render_home, start_server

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


def _watch_errors(page: "Page") -> list:
    """Collect uncaught script errors and console errors from ``page``.

    The stub refuses the state stream unless a test turns it on, and the
    browser logs that refusal; it is the expected start of the polling
    fallback, not a page error."""
    errors: list = []
    page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
    page.on(
        "console",
        lambda msg: errors.append(f"console: {msg.text}")
        if msg.type == "error" and "EventSource" not in msg.text else None,
    )
    return errors


def _clear_stub_logs():
    stub.POSTS.clear()
    stub.PATHS.clear()
    stub.API.clear()
    stub.REPLIES.clear()
    stub.POST_PATHS.clear()
    stub.POST_TOKENS.clear()


@pytest.fixture(autouse=True)
def _clean_stub():
    """Clear the stub's logs before and after each test: a test from another
    file on the same worker may leave a post behind, and the tests here that
    assert nothing was posted must not see it."""
    _clear_stub_logs()
    yield
    _clear_stub_logs()


def _wait_for(page: "Page", done, what: str) -> None:
    for _ in range(100):
        if done():
            return
        page.wait_for_timeout(100)
    raise AssertionError(f"timed out waiting for {what}")


@_requires_browser
class TestHome:
    def test_loads_with_no_error_and_reads_its_island(self, page: "Page"):
        server, base = start_server(render_home(show_input_detail=True))
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            _wait_for(page, lambda: stub.STATE_FETCHES, "the first state read")
            assert errors == []
            island = page.evaluate("JSON.parse(document.getElementById('page-data').textContent)")
            assert island["prefs"] == {"show_master_volume": False, "show_input_detail": True,
                                       "preset_volume": 20, "vu_delay_ms": 2250,
                                       "control_other_appliances": False}
            assert island["state"]["boot"] == stub.STREAM["boot"]
            assert island["icons"]["cd"].startswith("<svg")
            assert island["csrf"] == "t"
        finally:
            server.shutdown()


@_requires_browser
class TestEqualiser:
    def test_loads_with_no_error_and_draws_the_curve(self, page: "Page"):
        server, base = start_server(_page_stub.render("equaliser"))
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            assert page.locator("#eq-curve-path").get_attribute("d").startswith("M")
            assert errors == []
        finally:
            server.shutdown()

    def test_moving_a_band_slider_redraws_the_curve_and_posts_once(self, page: "Page"):
        server, base = start_server(_page_stub.render("equaliser"))
        try:
            page.goto(f"{base}/")
            before = page.locator("#eq-curve-path").get_attribute("d")
            stub.POSTS.clear()
            page.evaluate(
                "var s = document.getElementById('peq3_db'); s.value = '6';"
                " s.dispatchEvent(new Event('input', {bubbles: true}));")
            assert page.locator("#eq-curve-path").get_attribute("d") != before
            _wait_for(page, lambda: stub.POSTS, "the equaliser save")
            page.wait_for_timeout(1000)
            assert len(stub.POSTS) == 1
        finally:
            server.shutdown()


@_requires_browser
class TestAbout:
    def test_the_system_panel_fills_from_the_system_reply(self, page: "Page"):
        server, base = start_server(_page_stub.render("about"))
        try:
            errors = _watch_errors(page)
            stub.API["/api/about/system"] = {
                "ok": True, "builds": {"autostream": "9.9.9"}, "device": {"model": "Test Model"},
                "os": {"pretty_name": "Test OS"}, "playback_hours": 12.5, "services": []}
            page.goto(f"{base}/")
            expect(page.locator("#aboutBuildAutostream")).to_have_text("9.9.9")
            expect(page.locator("#aboutDeviceModel")).to_have_text("Test Model")
            expect(page.locator("#aboutPlaybackHours")).to_have_text("12.5 hours")
            assert errors == []
        finally:
            server.shutdown()

    def test_the_system_fragment_opens_the_system_panel(self, page: "Page"):
        server, base = start_server(_page_stub.render("about"))
        try:
            errors = _watch_errors(page)
            stub.API["/api/about/system"] = {"ok": True, "builds": {}, "device": {}, "os": {}, "services": []}
            page.goto(f"{base}/#system")
            expect(page.locator("#about-panel-system")).to_have_class(re.compile(r"\bactive\b"))
            expect(page.locator("#aboutSlideTrack")).to_have_class(re.compile(r"\bpanel-open\b"))
            page.goto(f"{base}/")
            expect(page.locator("#about-panel-system")).not_to_have_class(re.compile(r"\bactive\b"))
            expect(page.locator("#aboutSlideTrack")).not_to_have_class(re.compile(r"\bpanel-open\b"))
            assert errors == []
        finally:
            server.shutdown()

    def test_the_copy_button_copies_the_licence_text_from_the_island(self, page: "Page"):
        text = "Licence line one </script> & more"
        server, base = start_server(_page_stub.render("about", license_text=text))
        try:
            page.goto(f"{base}/")
            page.evaluate(
                "Object.defineProperty(navigator, 'clipboard', {configurable: true,"
                " value: {writeText: async function (t) { window.__copied = t; }}});")
            page.evaluate("openAboutPanel('license')")
            page.click("#copyLicenseBtn")
            expect(page.locator("#copyLicenseBtn")).to_have_text("Copied")
            assert page.evaluate("window.__copied") == text
        finally:
            server.shutdown()


@_requires_browser
class TestAlign:
    def test_start_shows_the_reason_the_server_gives(self, page: "Page"):
        server, base = start_server(_page_stub.render("align"))
        try:
            stub.REPLIES.append({"ok": False, "error": "output_ids must list at least two outputs"})
            page.goto(f"{base}/")
            page.click("#alignStartBtn")
            expect(page.locator("#alignStatus")).to_have_text(
                "Could not start: output_ids must list at least two outputs")
            assert stub.POST_PATHS == ["/api/align/start"]
        finally:
            server.shutdown()

    def test_the_status_poll_runs(self, page: "Page"):
        server, base = start_server(_page_stub.render("align"))
        try:
            page.goto(f"{base}/")
            _wait_for(page, lambda: "/api/align/status" in stub.PATHS, "the align status poll")
        finally:
            server.shutdown()


@_requires_browser
class TestService:
    def test_a_reset_button_posts_the_reset(self, page: "Page"):
        server, base = start_server(_page_stub.render("service"))
        try:
            page.goto(f"{base}/")
            page.evaluate("doServiceReset('stylus', 1)")
            page.wait_for_timeout(300)
            if page.locator("#svcConfirmModal.show").count():
                page.click("#svcConfirmOk")
            _wait_for(page, lambda: "/api/service/reset" in stub.POST_PATHS, "the reset post")
            assert stub.POSTS[-1] == {"item": "stylus", "input": 1}
        finally:
            server.shutdown()


@_requires_browser
class TestLogs:
    def test_saving_the_log_level_posts_it_with_the_page_token(self, page: "Page"):
        server, base = start_server(_page_stub.render("logs"))
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            page.select_option("#log_level", index=1)
            level = page.input_value("#log_level")
            page.click("#logLevelSaveBtn")
            _wait_for(page, lambda: "/api/log-level" in stub.POST_PATHS, "the log level save")
            assert stub.POSTS[-1] == {"level": level}
            assert stub.POST_TOKENS[-1] == "t"
            assert errors == []
        finally:
            server.shutdown()


@_requires_browser
class TestOwntone:
    def test_a_visibility_toggle_posts_through_the_settings_transaction(self, page: "Page"):
        outputs = [{"id": "tv", "name": "Speaker A"}]
        server, base = start_server(_page_stub.render("owntone", outputs=outputs))
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            assert page.evaluate("liveEnabled") is True
            expect(page.locator("#spk_settings_0")).to_be_visible()
            page.locator("input[name=show_0]").evaluate("el => el.click()")
            _wait_for(page, lambda: "/api/owntone/output-visibility" in stub.POST_PATHS,
                      "the visibility post")
            assert stub.POSTS[-1] == {"output_name": "Speaker A", "output_id": "tv", "visible": False}
            assert stub.POST_TOKENS[-1] == "t"
            expect(page.locator("#spk_settings_0")).to_be_hidden()
            assert errors == []
        finally:
            server.shutdown()


@_requires_browser
class TestRebooting:
    def test_the_countdown_starts_from_the_island_wait(self, page: "Page"):
        server, base = start_server(_page_stub.render("rebooting"))
        try:
            errors = _watch_errors(page)
            page.clock.install(time=0)
            page.goto(f"{base}/")
            _wait_for(page, lambda: "/api/reboot" in stub.POST_PATHS, "the reboot request")
            page.clock.run_for(1000)
            expect(page.locator("#status")).to_have_text("Reboot scheduled. Restarting in ~90s…")
            page.clock.run_for(59000)
            expect(page.locator("#status")).to_have_text("Reboot scheduled. Restarting in ~31s…")
            assert errors == []
        finally:
            server.shutdown()


@_requires_browser
class TestRestarting:
    def test_the_continue_link_and_redirect_use_the_island_path(self, page: "Page"):
        server, base = start_server(_page_stub.render("owntone_restarting", next_path="/setup?x=1"))
        try:
            errors = _watch_errors(page)
            stub.API["/api/owntone/ready"] = {"ok": False, "probe": "waiting"}
            page.goto(f"{base}/")
            expect(page.locator("#status")).to_have_text("Not ready yet. waiting")
            expect(page.locator("a")).to_have_attribute("href", "/setup?x=1")
            assert page.evaluate("pageData.next_path") == "/setup?x=1"
            stub.API["/api/owntone/ready"] = {"ok": True}
            page.wait_for_url(f"{base}/setup?x=1")
            assert errors == []
        finally:
            server.shutdown()

    def test_a_next_path_holding_a_script_end_tag_stays_text(self, page: "Page"):
        evil = "/a</script><script>window.__injected=1</script><b>x"
        server, base = start_server(_page_stub.render("owntone_restarting", next_path=evil))
        try:
            errors = _watch_errors(page)
            stub.API["/api/owntone/ready"] = {"ok": False}
            page.goto(f"{base}/")
            expect(page.locator("#status")).to_have_text("Not ready yet. ")
            assert page.evaluate("pageData.next_path") == evil
            assert page.evaluate("window.__injected") is None
            assert page.locator(".box b").count() == 0
            assert errors == []
        finally:
            server.shutdown()


@_requires_browser
class TestFirstBoot:
    @pytest.mark.parametrize("name", ["first_boot_owntone", "first_boot_appliance"])
    def test_both_pages_load_with_no_error(self, page: "Page", name: str):
        server, base = start_server(_page_stub.render(name))
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            page.wait_for_load_state("networkidle")
            assert page.locator("body *").count() > 5
            assert errors == []
        finally:
            server.shutdown()


@_requires_browser
class TestAuth:
    def test_entering_a_pin_posts_a_proof_of_the_nonce_and_pin(self, page: "Page"):
        server, base = start_server(_page_stub.render("auth", next_path="/setup"))
        try:
            errors = _watch_errors(page)
            stub.REPLIES.append({"ok": True, "next": "/setup"})
            page.goto(f"{base}/")
            nonce = page.input_value("#nonce")
            assert nonce
            page.fill("#pin", "1234")
            page.press("#pin", "Enter")
            _wait_for(page, lambda: "/api/auth/verify" in stub.POST_PATHS, "the verify post")
            body = stub.POSTS[-1]
            assert body["nonce"] == nonce
            assert re.fullmatch(r"[0-9a-f]{64}", body["proof"])
            assert body["proof"] == hashlib.sha256((nonce + "1234").encode()).hexdigest()
            assert body["next"] == "/setup"
            page.wait_for_url(f"{base}/setup")
            assert errors == []
        finally:
            server.shutdown()

    def test_a_pin_the_server_would_refuse_reloads_with_the_error_and_posts_nothing(self, page: "Page"):
        server, base = start_server(_page_stub.render("auth", next_path="/setup"))
        try:
            page.goto(f"{base}/")
            page.fill("#pin", "12")
            page.press("#pin", "Enter")
            page.wait_for_url(re.compile(r"/auth\?next=%2Fsetup&err=1$"))
            assert stub.POST_PATHS == []
        finally:
            server.shutdown()


SETUP_CARD_KEYS = (
    "input1", "input2", "playback", "track-id", "dials", "customise", "system", "factory-reset",
)


def _dial_fakes() -> dict:
    """One authorized dial that is online and one new dial, for the Dials card."""
    def sighting(uuid, name):
        return SimpleNamespace(uuid=uuid, name=name, version="2.0.0", pin_recovery=False,
                               ip="10.0.0.42", proto=4, sdmon=False)

    entry = SimpleNamespace(uuid="dial-aaaa-1111", name="Hall Dial", current_name="Hall Dial", last_seen="")
    return {"dial_sightings": [sighting("dial-aaaa-1111", "Hall Dial"), sighting("dial-bbbb-2222", "New Dial")],
            "dial_entries": [entry]}


def _serve_setup(**fakes):
    """Serve the Setup page and the reply of every card's lazy fetch."""
    for key, body in _page_stub.setup_card_json(**fakes).items():
        stub.API[f"/api/setup/card/{key}"] = json.loads(body)
    return start_server(_page_stub.render("setup", **fakes))


def _open_setup_panel(page: "Page", key: str) -> None:
    page.evaluate(f"openPanel('{key}')")
    page.wait_for_function(
        f"_setupPanelIsLoaded('{key}') && document.getElementById('panel-body-{key}').innerHTML.length > 0")
    assert "Could not load" not in page.inner_html(f"#panel-body-{key}")


_SHOWN = re.compile(r"\bshow\b")


@_requires_browser
class TestSetup:
    def test_loads_with_no_error_and_every_setup_file_answers(self, page: "Page"):
        html = _page_stub.render("setup").decode("utf-8")
        linked = re.findall(r"/static/(page/setup(?:_[a-z_]+)?\.(?:js|css))\?", html)
        assert len(linked) == 7  # four blocks, factory reset, Bluetooth card, stylesheet
        server, base = _serve_setup()
        try:
            errors = _watch_errors(page)
            statuses = {}
            page.on("response", lambda r: statuses.update({r.url.split("?")[0].rsplit("/", 1)[-1]: r.status})
                    if "/static/page/setup" in r.url else None)
            page.goto(f"{base}/")
            page.wait_for_load_state("networkidle")
            assert errors == []
            for name in linked:
                assert statuses.get(name.rsplit("/", 1)[-1]) == 200, name
        finally:
            server.shutdown()

    def test_each_card_fetches_its_fragment_once_and_raises_no_error(self, page: "Page"):
        server, base = _serve_setup()
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            page.wait_for_load_state("networkidle")
            for key in SETUP_CARD_KEYS:
                _open_setup_panel(page, key)
                page.evaluate(f"openPanel('{key}')")  # a second open must not fetch again
            fetched = sorted(p for p in stub.PATHS if p.startswith("/api/setup/card/"))
            assert fetched == sorted(f"/api/setup/card/{k}" for k in SETUP_CARD_KEYS)
            assert errors == []
        finally:
            server.shutdown()

    def test_the_system_subtitle_shows_the_app_version_from_the_island(self, page: "Page"):
        server, base = _serve_setup()
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            _open_setup_panel(page, "system")
            assert page.evaluate("pageData.app_version") == "2.0.0"
            page.evaluate("document.getElementById('system-card-sub').textContent = ''; refreshSystemCardSub();")
            expect(page.locator("#system-card-sub")).to_have_text(
                re.compile("^.+ · v2\\.0\\.0 · Auto-update: (On|Off)"))
            assert errors == []
        finally:
            server.shutdown()

    def test_the_dials_subtitle_shows_its_counts_with_middle_dots(self, page: "Page"):
        server, base = _serve_setup(**_dial_fakes())
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            _open_setup_panel(page, "dials")
            page.evaluate("document.getElementById('dials-card-sub').textContent = ''; refreshDialsCardSub();")
            expect(page.locator("#dials-card-sub")).to_have_text("1 authorized · 1 new")
            page.evaluate(
                "document.querySelectorAll('.dial-card[data-authorized=\"false\"]').forEach(c => c.remove());"
                "document.getElementById('dials-card-sub').textContent = ''; refreshDialsCardSub();")
            expect(page.locator("#dials-card-sub")).to_have_text("1 authorized · 1 online")
            page.evaluate(
                "document.querySelector('.dial-card').dataset.needsUpdate = 'true';"
                "document.getElementById('dials-card-sub').textContent = ''; refreshDialsCardSub();")
            expect(page.locator("#dials-card-sub")).to_have_text(
                "1 authorized · 1 online · 1 need update")
            assert errors == []
        finally:
            server.shutdown()

    def test_the_dial_padlock_unlocks_and_relocks_with_the_icons_of_the_island(self, page: "Page"):
        server, base = _serve_setup(**_dial_fakes())
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            _open_setup_panel(page, "dials")
            page.wait_for_selector(".dial-card")
            shown = page.evaluate("""() => {
                const asDom = (svg) => { const d = document.createElement('div'); d.innerHTML = svg; return d.innerHTML; };
                const card = document.querySelector('.dial-card[data-authorized="true"]');
                card.dataset.pinSet = 'true';
                const btn = card.querySelector('.dial-lock-btn');
                _dialUnlockSection(card, '1234');
                const unlocked = btn.innerHTML;
                _dialLockSection(card);
                return {unlocked, locked: btn.innerHTML,
                        wantUnlocked: asDom(pageData.icons.padlock_unlocked),
                        wantLocked: asDom(pageData.icons.padlock_locked)};
            }""")
            assert shown["unlocked"] == shown["wantUnlocked"] != ""
            assert shown["locked"] == shown["wantLocked"] != ""
            assert shown["unlocked"] != shown["locked"]
            assert errors == []
        finally:
            server.shutdown()

    def _unlock_first_authorized_dial(self, page: "Page") -> None:
        page.wait_for_selector(".dial-card")
        page.evaluate("""() => {
            const card = document.querySelector('.dial-card[data-authorized="true"]');
            card.dataset.pinSet = 'true';
            _dialUnlockSection(card, '1234');
        }""")
        expect(page.locator(".dial-card[data-authorized='true'] .dial-locked-section")).not_to_have_class(
            re.compile("dial-section-locked"))

    def test_an_unlocked_dial_stays_unlocked_when_focus_moves_elsewhere(self, page: "Page"):
        server, base = _serve_setup(**_dial_fakes())
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            _open_setup_panel(page, "dials")
            self._unlock_first_authorized_dial(page)
            section = page.locator(".dial-card[data-authorized='true'] .dial-locked-section")
            page.evaluate("""() => {
                const outside = document.createElement('button');
                outside.id = 'outside-control';
                outside.textContent = 'outside';
                outside.style.cssText = 'position:fixed;top:0;left:0;z-index:9999';
                document.body.appendChild(outside);
                const inside = document.querySelector('.dial-card[data-authorized="true"] .dial-locked-section input:not([disabled]), '
                    + '.dial-card[data-authorized="true"] .dial-locked-section select:not([disabled])');
                if (inside) inside.focus();
            }""")
            page.click("#outside-control")
            page.wait_for_timeout(100)
            expect(section).not_to_have_class(re.compile("dial-section-locked"))
            assert errors == []
        finally:
            server.shutdown()

    def test_leaving_the_dials_panel_relocks_the_dial_and_reopening_shows_it_locked(self, page: "Page"):
        server, base = _serve_setup(**_dial_fakes())
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            _open_setup_panel(page, "dials")
            self._unlock_first_authorized_dial(page)
            section = page.locator(".dial-card[data-authorized='true'] .dial-locked-section")
            page.click("#panel-dials .setup-detail-back button:has-text('Back')")
            expect(section).to_have_class(re.compile("dial-section-locked"))
            page.evaluate("openPanel('dials')")
            expect(section).to_have_class(re.compile("dial-section-locked"))
            assert errors == []
        finally:
            server.shutdown()

    def test_hiding_the_page_relocks_an_unlocked_dial(self, page: "Page"):
        server, base = _serve_setup(**_dial_fakes())
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            _open_setup_panel(page, "dials")
            self._unlock_first_authorized_dial(page)
            page.evaluate("window.dispatchEvent(new Event('pagehide'))")
            expect(page.locator(".dial-card[data-authorized='true'] .dial-locked-section")).to_have_class(
                re.compile("dial-section-locked"))
            assert errors == []
        finally:
            server.shutdown()

    def test_bluetooth_installed_links_the_pairing_script_and_reads_its_island(self, page: "Page"):
        status = {"adapter_present": True, "paired": {"mac": "AA:BB:CC:DD:EE:FF", "name": "Test Turntable"},
                  "link": "connected", "streaming": False, "scanning": False}
        assert "setup_bt_pairing.js" in _page_stub.render("setup", bt_enabled=True, bt_status=status).decode()
        server, base = _serve_setup(bt_enabled=True, bt_status=status)
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            page.wait_for_load_state("networkidle")
            assert page.evaluate("SETUP_INPUT_INDICES") == [1, 2, 3]
            assert page.evaluate("btPaired") is True
            assert page.evaluate("window._btUiText") == page.evaluate("pageData.bt_ui_text") == "Test Turntable"
            page.evaluate("openBtPairingModal()")
            expect(page.locator("#btPairingModal")).to_have_class(_SHOWN)
            page.click("#btPairingCancel")
            expect(page.locator("#btPairingModal")).not_to_have_class(_SHOWN)
            _open_setup_panel(page, "input3")
            expect(page.locator("#btnBtPairNew")).to_have_count(1)
            page.evaluate("closePanel()")
            assert errors == []
        finally:
            server.shutdown()

    def test_the_pairing_window_lists_selects_pairs_and_reports(self, page: "Page"):
        status = {"adapter_present": True, "paired": None, "link": "disconnected",
                  "streaming": False, "scanning": False}
        incoming = {"mac": "AA:BB:CC:DD:EE:02", "name": "Portable CD", "source": "incoming",
                    "state": "provisional", "passkey": 42}
        window = {"ok": True, "state": "open", "remaining_s": 270, "devices": [incoming],
                  "adopting": None, "last_close": None, "last_error": None}
        posts = []

        def _pair_window(route):
            if route.request.method == "POST":
                posts.append(json.loads(route.request.post_data or "{}"))
                route.fulfill(json={"ok": True, "action": posts[-1].get("action")})
            else:
                route.fulfill(json=window)

        def _pair(route):
            posts.append(json.loads(route.request.post_data or "{}"))
            route.fulfill(json={"ok": True})

        server, base = _serve_setup(bt_enabled=True, bt_status=status)
        try:
            errors = _watch_errors(page)
            page.route("**/api/bluetooth/pair_window", _pair_window)
            page.route("**/api/bluetooth/pair", _pair)
            page.goto(f"{base}/")
            page.wait_for_load_state("networkidle")
            page.evaluate("openBtPairingModal()")
            row = page.locator("#btWindowDeviceList .bt-scan-row")
            expect(row).to_have_count(1)
            expect(row.locator(".bt-row-state")).to_have_text("Code 000042 · Wants to connect")
            expect(page.locator("#btWindowCountdown")).to_have_text("4:30 left")
            expect(page.locator("#btPairingOk")).to_be_hidden()
            row.click()
            expect(page.locator("#btPairingOk")).to_have_text("Pair this device")
            page.click("#btPairingOk")
            window.update(state="idle", devices=[], remaining_s=None,
                          last_close={"reason": "paired", "error": None})
            page.evaluate("_btWindowPoller.refresh()")
            expect(page.locator("#btResultMsg")).to_have_text(
                "Paired with Portable CD (AA:BB:CC:DD:EE:02).")
            assert {"action": "start"} in posts and {"address": "AA:BB:CC:DD:EE:02"} in posts
            page.click("#btPairingOk")
            expect(page.locator("#btPairingModal")).not_to_have_class(_SHOWN)
            assert errors == []
        finally:
            server.shutdown()

    def test_a_busy_bluetooth_daemon_keeps_the_pairing_window_going(self, page: "Page"):
        from autostream_bluetooth_presentation import BLUETOOTH_BUSY_TEXT

        status = {"adapter_present": True, "paired": {"mac": "AA:BB:CC:DD:EE:FF", "name": "Test Turntable"},
                  "link": "connected", "streaming": False, "scanning": False}
        busy = {"ok": False, "error": "busy", "error_status": 503, "retryable": True,
                "message": BLUETOOTH_BUSY_TEXT}
        incoming = {"mac": "AA:BB:CC:DD:EE:02", "name": "Portable CD", "source": "incoming",
                    "state": "provisional", "passkey": 42}
        idle = {"ok": True, "state": "idle", "remaining_s": None, "devices": [],
                "adopting": None, "last_close": None, "last_error": None}
        opened = dict(idle, state="open", remaining_s=270, devices=[incoming])
        posts = []
        started = {"ok": False}
        get_busy = {"on": False}

        def _pair_window(route):
            if route.request.method == "POST":
                posts.append(json.loads(route.request.post_data or "{}"))
                if len(posts) == 1:
                    route.fulfill(json=busy)
                else:
                    started["ok"] = True
                    route.fulfill(json={"ok": True, "action": "start"})
            elif get_busy["on"]:
                route.fulfill(json=busy)
            else:
                route.fulfill(json=opened if started["ok"] else idle)

        def _busy(route):
            posts.append(json.loads(route.request.post_data or "{}"))
            route.fulfill(json=busy)

        server, base = _serve_setup(bt_enabled=True, bt_status=status)
        try:
            errors = _watch_errors(page)
            page.route("**/api/bluetooth/pair_window", _pair_window)
            page.goto(f"{base}/")
            page.wait_for_load_state("networkidle")
            error = page.locator("#btWindowError")

            # A busy start shows the message and is tried again once a poll
            # finds no window open; the window then opens and the message goes.
            page.evaluate("openBtPairingModal()")
            expect(error).to_have_text(BLUETOOTH_BUSY_TEXT)
            row = page.locator("#btWindowDeviceList .bt-scan-row")
            expect(row).to_have_count(1)
            expect(error).to_be_hidden()
            assert posts.count({"action": "start"}) == 2

            # A busy poll shows the message and the window stays up.
            get_busy["on"] = True
            page.evaluate("_btWindowPoller.refresh()")
            expect(error).to_have_text(BLUETOOTH_BUSY_TEXT)
            expect(page.locator("#btWindowPanel")).to_be_visible()

            # A busy tap shows the message.
            page.route("**/api/bluetooth/pair", _busy)
            row.click()
            page.click("#btPairingOk")
            expect(error).to_have_text(BLUETOOTH_BUSY_TEXT)
            assert {"address": "AA:BB:CC:DD:EE:02"} in posts

            # The settings status line shows a busy refusal as it is.
            page.route("**/api/bluetooth/discoverable", _busy)
            page.evaluate("btAlwaysDiscoverableChanged(true)")
            expect(page.locator("#autosave-status")).to_have_text(BLUETOOTH_BUSY_TEXT)

            # A busy forget is shown in a notice.
            page.route("**/api/bluetooth/forget", _busy)
            page.once("dialog", lambda dialog: dialog.accept())
            page.evaluate("btForgetFromCard()")
            expect(page.locator("#infoModalMessage")).to_have_text(BLUETOOTH_BUSY_TEXT)
            assert errors == []
        finally:
            server.shutdown()

    def test_the_input3_switch_asks_then_reports_through_the_services_modal(self, page: "Page"):
        posts = []

        def _services(route):
            posts.append(json.loads(route.request.post_data or "{}"))
            route.fulfill(json={"ok": False, "message": "Could not stop the Bluetooth services."})

        repeat = {"block": {"enabled": True, "recording": {"active": False, "seconds": 0},
                            "replay": {"active": False}}}

        def _state(route):
            route.fulfill(json={"parts": {"repeat": repeat}})

        server, base = _serve_setup(bt_enabled=True)
        try:
            errors = _watch_errors(page)
            page.route("**/api/bluetooth/services", _services)
            page.route("**/api/v1/state?parts=repeat", _state)
            page.goto(f"{base}/")
            page.wait_for_load_state("networkidle")
            _open_setup_panel(page, "input3")
            switch = page.locator('input[name="audio3_enabled"]')
            knob = page.locator('label.output-toggle:has(input[name="audio3_enabled"]) .switch')
            before = switch.is_checked()
            modal = page.locator("#btServicesModal")

            # Cancel: nothing is sent and the switch has not moved. Nothing
            # is held, so there is no replay warning.
            knob.click()
            expect(modal).to_have_class(_SHOWN)
            expect(page.locator("#btServicesModalReplay")).to_be_hidden()
            assert switch.is_checked() == before
            page.click("#btServicesCancel")
            expect(modal).not_to_have_class(_SHOWN)
            assert posts == []

            # A held recording, then a replay playing, are each named with the
            # recording's length.
            repeat["block"]["recording"]["seconds"] = 1250
            knob.click()
            expect(page.locator("#btServicesModalReplay")).to_have_text(
                "About 21 minutes held in the replay buffer will be lost.")
            page.click("#btServicesCancel")
            repeat["block"]["replay"]["active"] = True
            knob.click()
            expect(page.locator("#btServicesModalReplay")).to_have_text(
                "A replay is playing. It will stop, and the replay buffer will be cleared.")

            # Confirm: the request goes, its failure is shown, Close dismisses.
            expect(page.locator("#btServicesOk")).to_be_visible()
            page.click("#btServicesOk")
            expect(page.locator("#btServicesModalError")).to_have_text(
                "Could not stop the Bluetooth services.")
            expect(page.locator("#btServicesOk")).to_be_hidden()
            expect(page.locator("#btServicesCancel")).to_have_text("Close")
            page.click("#btServicesCancel")
            expect(modal).not_to_have_class(_SHOWN)
            assert posts == [{"action": "disable" if before else "enable"}]
            assert switch.is_checked() == before

            # Enabling on a 512 MB board shows the memory note; the busy view has no buttons.
            page.evaluate("pageData.bt_memory_note = 'Uses memory.'; btServicesToggle({checked: true})")
            expect(page.locator("#btServicesModalNote")).to_have_text("Uses memory.")
            expect(page.locator("#btServicesOk")).to_have_text("Enable")
            page.evaluate("_btServicesView('busy')")
            expect(page.locator("#btServicesModalFt")).to_be_hidden()
            expect(page.locator("#btServicesModalNote")).to_be_hidden()
            expect(page.locator("#btServicesModalMsg")).to_contain_text("up to 30 seconds")
            expect(page.locator("#btServicesModalReplay")).to_be_hidden()

            # The text's other cases: under a minute, and no repeat block at all.
            assert page.evaluate(
                "_btReplayLossText({recording: {seconds: 20}, replay: {active: false}})"
            ) == "Less than a minute held in the replay buffer will be lost."
            assert page.evaluate("_btReplayLossText({recording: {seconds: 70}})") == (
                "About 1 minute held in the replay buffer will be lost.")
            assert page.evaluate("_btReplayLossText(null)") == (
                "Any replay will stop, and the replay buffer will be cleared.")
            assert errors == []
        finally:
            server.shutdown()

    def test_bluetooth_absent_leaves_the_pairing_script_out_and_nothing_throws(self, page: "Page"):
        assert "setup_bt_pairing.js" not in _page_stub.render("setup").decode()
        server, base = _serve_setup()
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            page.wait_for_load_state("networkidle")
            assert page.evaluate("typeof openBtPairingModal") == "undefined"
            assert page.evaluate("typeof btPaired") == "boolean"
            assert page.evaluate("window._btUiText") == page.evaluate("pageData.bt_ui_text")
            assert errors == []
        finally:
            server.shutdown()

    def test_the_bluetooth_card_shows_the_status_ui_as_given(self, page: "Page"):
        from autostream_bluetooth_facts import ONBOARD_REFUSED_POWER_BOARD
        from autostream_bluetooth_presentation import bluetooth_card_view

        def view(status, refused=None):
            return bluetooth_card_view(
                status, services_enabled=True, onboard_enabled=False, onboard_refused=refused)

        served = {"adapter_present": True, "adapter_kind": "usb",
                  "paired": {"mac": "AA:BB:CC:DD:EE:FF", "name": "Test Turntable"},
                  "link": "connected", "streaming": False, "scanning": False,
                  "always_discoverable": True}
        views = [
            view({"adapter_present": False}, ONBOARD_REFUSED_POWER_BOARD),
            view({"adapter_present": False, "adapter_blocked": True}),
            view({"adapter_present": False, "adapter_refused": "mini_uart"}),
            view(served),
            view(None),
        ]
        assert views[1]["adapter_text"] == "Adapter: Not ready, retrying"
        assert views[2]["adapter_text"] == (
            "Adapter: Built-in radio can't be used on this board. Plug in a USB adapter.")
        current = {"ui": views[0]}

        def _status(route):
            route.fulfill(json={
                "ok": True, "installed": True, "services_enabled": True,
                "onboard_enabled": False, "onboard_refused": None, "daemon": None,
                "ui": current["ui"],
            })

        server, base = _serve_setup(bt_enabled=True, bt_status=served)
        try:
            errors = _watch_errors(page)
            page.route("**/api/bluetooth/status", _status)
            page.goto(f"{base}/")
            page.wait_for_load_state("networkidle")
            _open_setup_panel(page, "input3")
            # The stub's input 3 is not enabled, which hides its rows; the
            # rows are what this test reads.
            page.evaluate("document.getElementById('audio3_settings').style.display = 'block'")
            for index, shown in enumerate(views):
                current["ui"] = shown
                page.evaluate("_btRefreshLinkStatus()")
                expect(page.locator("#btAdapterRow")).to_have_text(shown["adapter_text"])
                expect(page.locator("#btPairedRow")).to_have_text(shown["paired_text"])
                if shown["forget_visible"]:
                    expect(page.locator("#btnBtForget")).to_be_visible()
                else:
                    expect(page.locator("#btnBtForget")).to_be_hidden()
                if shown["onboard_locked"]:
                    expect(page.locator("#btOnboardToggle")).to_be_disabled()
                else:
                    expect(page.locator("#btOnboardToggle")).to_be_enabled()
                if shown["onboard_checked"]:
                    expect(page.locator("#btOnboardToggle")).to_be_checked()
                else:
                    expect(page.locator("#btOnboardToggle")).not_to_be_checked()
                expect(page.locator("#btAdapterGatedRow")).to_have_css(
                    "opacity", "1" if shown["controls_enabled"] else "0.4")
                assert page.evaluate("btPaired") == shown["forget_visible"]
                assert page.evaluate("window._btUiText") == shown["bt_input_text"]
                if index >= 3:
                    # After the paired view the switch is on, and a view with
                    # no status leaves it as it was.
                    expect(page.locator("#btAlwaysDiscoverableToggle")).to_be_checked()
            assert errors == []
        finally:
            server.shutdown()

    def test_the_sd_card_health_row_reads_the_island(self, page: "Page"):
        server, base = _serve_setup()
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            page.wait_for_load_state("networkidle")
            assert page.evaluate("JSON.stringify(sdHealthState) === JSON.stringify(pageData.sd_health)")
            page.evaluate("showSdHealthModal()")
            expect(page.locator("#sdHealthModal")).to_have_class(_SHOWN)
            assert page.inner_text("#sdHealthModalMsg").strip()
            page.click("#sdHealthModalCancel")
            expect(page.locator("#sdHealthModal")).not_to_have_class(_SHOWN)
            assert errors == []
        finally:
            server.shutdown()

    def test_the_factory_reset_modal_opens_and_cancel_closes_it(self, page: "Page"):
        server, base = _serve_setup()
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            _open_setup_panel(page, "factory-reset")
            page.click("#btnFactoryReset")
            expect(page.locator("#factoryResetModal")).to_have_class(_SHOWN)
            page.click("#factoryResetCancel")
            expect(page.locator("#factoryResetModal")).not_to_have_class(_SHOWN)
            assert errors == []
        finally:
            server.shutdown()

    def test_changing_the_pin_opens_the_pin_modal(self, page: "Page"):
        server, base = _serve_setup()
        try:
            errors = _watch_errors(page)
            page.goto(f"{base}/")
            _open_setup_panel(page, "system")
            page.click("#btnChangePin")
            expect(page.locator("#pinModal")).to_have_class(_SHOWN)
            assert errors == []
        finally:
            server.shutdown()


# ---------------------------------------------------------------------------
# Line ceilings of the shared, Home and Equaliser modules
# ---------------------------------------------------------------------------

STATIC = stub.REPO_ROOT / "nginx" / "static"

# file under nginx/static -> the most lines it may have. Growth past a ceiling
# needs a reason, so it is a decision, not drift.
CEILINGS = {
    # The whole-state read when a hidden or frozen page is shown again
    "shared/state_stream.js": 180,
    # DVR derivations (controls, scrub, Now Recording, Recorded) live
    # here too: the dial copies this one shared file, so splitting
    # them out needs the dial copy list updated in the same change.
    "shared/state_view.js": 590,
    # The reasons a start fails, and the wrong-PIN, PIN-claim and busy-speaker
    # wording, and the speaker chips
    "shared/texts.js": 70,
    "shared/pending.js": 35,
    "page/home/home_main.js": 65,
    "page/home/home_intents.js": 30,
    "page/home/home_speakers.js": 376,
    "page/home/home_now_playing.js": 170,
    "page/home/home_repeat.js": 110,
    "page/home/home_dvr.js": 35,
    "page/home/home_dvr_transport.js": 135,
    "page/home/home_dvr_manifest.js": 100,
    "page/home/home_dvr_recording.js": 25,
    "page/home/home_dvr_scrub.js": 100,
    "page/home/home_warnings.js": 85,
    "page/home/home_autostart.js": 45,
    "page/selector_menu.js": 65,
    "page/equaliser.js": 124,
}


@pytest.mark.parametrize("rel", sorted(CEILINGS))
def test_a_module_stays_within_its_line_ceiling(rel: str):
    lines = len((STATIC / rel).read_text(encoding="utf-8").splitlines())
    assert lines <= CEILINGS[rel], f"{rel} has {lines} lines; its ceiling is {CEILINGS[rel]}"


HD = stub.REPO_ROOT / "dial" / "hd"

# The HD page's modules -> the most non-blank lines each may have.
HD_CEILINGS = {
    "hd.js": 95,
    # The keypad's words and rules now come with the dial's PIN prompt; the
    # sentences for a refused update start and a dial that did not answer.
    "hd-tables.js": 180,
    "hd-dom.js": 75,
    # The pull-down's software question and update start.
    "hd-state.js": 160,
    # The graph's paint step and the page's one-off priming, so the first
    # opening slides in like every later one.
    "hd-eq.js": 160,
    # The software rows and card from their module.
    "hd-derive.js": 305,
    "hd-requests.js": 130,
    # Volume minus and plus: their handler and bindings; the keypad sends its
    # PIN with the switch-on it was opened for; the mute button's resume.
    "hd-actions.js": 335,
    # The dial bell button's paint call and its import.
    "hd-paint.js": 430,
    # The warning bells: the dial bell's button, each row bell's count and the
    # card that pages through a bell's warnings; one feature, so one module.
    "hd-bell.js": 70,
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
    "dial_hd_server.py": 720,
    "dial_hd_session.py": 143,
    "dial_hd_static.py": 187,
    "dial_hd_events.py": 285,
}


@pytest.mark.parametrize("name", sorted(HD_PY_CEILINGS))
def test_an_hd_python_module_stays_within_its_line_ceiling(name: str):
    path = stub.REPO_ROOT / "dial" / name
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) <= HD_PY_CEILINGS[name], f"{name} has {len(lines)} lines; its ceiling is {HD_PY_CEILINGS[name]}"


# Names of removed page code. The removal guard matches whole quoted strings
# only, so these identifiers are searched for here.
REMOVED_HD_IDENTIFIERS = ("EQ_TWO_BAND", "PAIR_ELSEWHERE")


@pytest.mark.parametrize("identifier", REMOVED_HD_IDENTIFIERS)
def test_no_hd_page_file_uses_a_removed_identifier(identifier: str):
    hits = [p.name for p in HD.glob("*") if p.is_file() and re.search(r"\b%s\b" % identifier, p.read_text(encoding="utf-8"))]
    assert not hits, f"{identifier} is back in {hits}"
