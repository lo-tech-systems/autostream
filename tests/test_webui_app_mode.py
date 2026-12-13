"""The WebUI opens from an iPad's Home Screen as an app, and its bottom bar
is placed afresh after the iPad rotates."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "core"))

from webui import common  # noqa: E402
from webui.assets import APP_META, VIEWPORT_META  # noqa: E402
from webui.browser.auth import render_auth_page  # noqa: E402

RELAYOUT_JS = REPO_ROOT / "nginx" / "static" / "page" / "nav_relayout.js"
RELAYOUT_SRC = "/static/page/nav_relayout.js"


def test_app_meta_asks_for_app_mode_with_the_standard_status_bar():
    assert '<meta name="apple-mobile-web-app-capable" content="yes">' in APP_META
    assert '<meta name="apple-mobile-web-app-status-bar-style" content="default">' in APP_META


def test_shared_page_head_carries_the_app_meta_after_the_viewport():
    page = common.build_page_html("t", "<p>x</p>", show_nav=False)
    head = page.split("</head>", 1)[0]
    assert VIEWPORT_META + APP_META in head


def test_page_with_the_bottom_bar_loads_the_relayout_script_after_the_bar():
    page = common.build_page_html("t", "<p>x</p>", active_tab="home")
    assert RELAYOUT_SRC in page
    assert page.index('class="bottom-nav"') < page.index(RELAYOUT_SRC)


def test_page_without_the_bottom_bar_does_not_load_the_relayout_script():
    page = common.build_page_html("t", "<p>x</p>", show_nav=False)
    assert RELAYOUT_SRC not in page


def test_sign_in_page_has_the_same_head_as_the_other_pages():
    page = render_auth_page("/", "nonce", False)
    head = page.split("</head>", 1)[0]
    assert VIEWPORT_META + APP_META in head
    assert RELAYOUT_SRC in page
    assert page.index('class="bottom-nav"') < page.index(RELAYOUT_SRC)


def test_relayout_script_acts_only_in_the_home_screen_app():
    src = RELAYOUT_JS.read_text(encoding="utf-8")
    guard = src.index("if (!window.navigator.standalone)")
    assert guard < src.index("addEventListener")
    assert 'addEventListener("orientationchange"' in src
    assert 'addEventListener("resize"' in src
    assert 'querySelector(".bottom-nav")' in src
