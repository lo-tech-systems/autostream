"""tests/test_setup_sdcard_row.py

Unit tests for the two small formatting helpers behind the Setup page's
"SD card health monitoring" row: `_sdcard_health_status_line()` and
`_sdcard_health_card_line()`. Both take the merged state dict produced by
`autostream_sysutils.sdcard_health_state()` and never touch the network,
disk, or systemd -- so they're exercised directly here rather than through
a full page render.

Also covers _dial_card_html()'s own SD card health monitoring row (the
dial's card on the same Setup page), gated on the `sdmon` flag (true only
for a live sighting advertising dial_sdmon=v1 in its mDNS TXT record, see
core/autostream_dials.py's DialSighting).
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
_CORE = str(REPO_ROOT / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

from webui.browser.setup.cards_dials import _dial_card_html
import webui.browser.setup.cards_system as cards_system


class TestSdcardHealthStatusLine:
    def test_tool_absent(self):
        sd_health = {"tool_present": False, "timer_enabled": True, "check": "passed", "health_percent": 80}
        assert cards_system._sdcard_health_status_line(sd_health) == "Tool not installed"

    def test_timer_disabled_with_check_passed_and_percent(self):
        # Monitoring is off: a leftover "passed" check and percent from
        # before disabling must not surface as a current reading.
        sd_health = {
            "tool_present": True, "timer_enabled": False,
            "check": "passed", "health_percent": 80, "last_sampled_at": "2026-01-01T00:00:00Z",
        }
        assert cards_system._sdcard_health_status_line(sd_health) == "Not monitored"

    def test_timer_enabled_with_percent(self):
        sd_health = {
            "tool_present": True, "timer_enabled": True,
            "check": "passed", "health_percent": 80, "last_sampled_at": "2026-01-01T00:00:00Z",
        }
        line = cards_system._sdcard_health_status_line(sd_health)
        assert line == "Monitored, 80 % endurance remaining, last checked 2026-01-01"

    def test_last_checked_shows_the_date_only(self):
        sd_health = {
            "tool_present": True, "timer_enabled": True,
            "check": "passed", "health_percent": 60, "last_sampled_at": "2026-11-30T00:00:02.000",
        }
        line = cards_system._sdcard_health_status_line(sd_health)
        assert line.endswith("last checked 2026-11-30")

    def test_last_checked_without_a_time_is_unknown(self):
        sd_health = {"tool_present": True, "timer_enabled": True, "check": "passed", "health_percent": 60}
        line = cards_system._sdcard_health_status_line(sd_health)
        assert line.endswith("last checked unknown")

    def test_timer_enabled_without_a_passed_reading(self):
        sd_health = {"tool_present": True, "timer_enabled": True, "check": "none", "health_percent": None}
        assert cards_system._sdcard_health_status_line(sd_health) == "Not monitored"


class TestSdcardHealthCardLine:
    def test_with_likely_supported(self):
        sd_health = {"card": {"name": "SD64G", "manfid": 0x03, "likely_supported": True}}
        line = cards_system._sdcard_health_card_line(sd_health)
        assert line == "SD64G, manufacturer 0x03, likely supported"

    def test_without_likely_supported(self):
        sd_health = {"card": {"name": "SD64G", "manfid": 0x99, "likely_supported": False}}
        line = cards_system._sdcard_health_card_line(sd_health)
        assert line == "SD64G, manufacturer 0x99"

    def test_missing_card_identity(self):
        sd_health = {"card": {"name": "", "manfid": None, "likely_supported": False}}
        assert cards_system._sdcard_health_card_line(sd_health) == "support unknown"


class TestDialCardSdHealthRow:
    def test_sdmon_true_renders_row_and_method_options(self):
        result = _dial_card_html(
            uuid="dial-uuid", name="Kitchen", authorized=True, online=True, sdmon=True,
        )
        assert "dial-sdhealth-row" in result
        assert "dial-sdhealth-method" in result
        assert "dial-sdhealth-btn" in result
        assert '<option value="auto"' in result

    def test_sdmon_false_omits_row(self):
        result = _dial_card_html(
            uuid="dial-uuid", name="Kitchen", authorized=True, online=True, sdmon=False,
        )
        assert "dial-sdhealth-row" not in result

    def test_sdmon_defaults_false(self):
        result = _dial_card_html(
            uuid="dial-uuid", name="Kitchen", authorized=True, online=True,
        )
        assert "dial-sdhealth-row" not in result


class TestSdcardRowLocation:
    def test_the_system_card_holds_the_row(self):
        from unittest.mock import MagicMock

        import webui.browser.setup.cards_bluetooth as cards_bluetooth

        result = cards_system._setup_system_card_html(
            MagicMock(), "autostream", {"tool_present": False})
        assert 'id="sdHealthRow"' in result
        assert "Tool not installed" in result
        assert not hasattr(cards_bluetooth, "_setup_sdcard_health_row_html")

    def test_the_row_script_is_with_the_system_card_script(self):
        page = REPO_ROOT / "nginx" / "static" / "page"
        controls = (page / "setup_controls.js").read_text(encoding="utf-8")
        bt_card = (page / "setup_bt_card.js").read_text(encoding="utf-8")
        assert "function showSdHealthModal()" in controls
        assert "function sdHealthDisable()" in controls
        assert "var sdHealthState = _setupInputData.sd_health;" in controls
        assert "sdHealth" not in bt_card
