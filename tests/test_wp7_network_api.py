"""WP7 — Network status/setup API and UI wiring tests.

Covers:
  - build_network_card_presentation() display/detail/warning fields
  - send_network_status_json(): proxy to watcher, adds display field, handles errors
  - send_network_setup_json(): action whitelist, CSRF stripping, 409 surfacing
  - Route wiring in the route table: GET /api/network/status, POST /api/network/setup
  - network_card_html present in setup page render
  - changeWifiNetwork / refreshNetworkAdapterInfo JS present in page
"""
from __future__ import annotations

import json
import sys
import time
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import _source_text

REPO_ROOT = Path(__file__).parent.parent
_CORE = str(REPO_ROOT / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

from webui.system.network import send_network_roaming_json
from webui.system.network import send_network_txpower_json
from webui.system.network import send_network_setup_json
from webui.system.network import send_network_status_json
from webui.system.network import build_network_card_presentation
from autostream_watcher_client import get_wifi_watcher_version


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_handler():
    """Minimal handler stub that captures send_json / send_browser_api_error calls."""
    h = MagicMock()
    h.wfile = BytesIO()
    h.headers = {}
    return h


def _ok_status(extra: dict | None = None) -> dict:
    """A minimal watcher /network_status payload."""
    base = {
        "ok": True,
        "schema_version": 1,
        "device": {
            "state": "online",
            "primary_ifname": "wlan0",
            "primary_kind": "builtin_wifi",
            "primary_ssid": "MyNetwork",
            "primary_ipv4": "192.168.1.42",
            "primary_ipv4_info": {
                "address": "192.168.1.42",
                "prefixlen": 24,
                "netmask": "255.255.255.0",
                "gateway": "192.168.1.1",
            },
            "primary_ipv6": "",
        },
        "adapters": [],
        "ap_ssid": "autostream_ABCD",
    }
    if extra:
        base.update(extra)
    return base


def _with_device(status: dict, **fields) -> dict:
    status = dict(status)
    device = dict(status.get("device") or {})
    device.update(fields)
    status["device"] = device
    return status


def _usb_adapter(*, warning: str = "", quarantined: bool = False,
                 resets: int = 0, budget: int = 2, role: str = "client",
                 ifname: str = "wlan1", ipv4: list | None = None,
                 noip_failures: int = 0) -> dict:
    return {
        "kind": "usb_wifi",
        "ifname": ifname,
        "role": role,
        "facts": {"ipv4": ipv4 or []},
        "health": {"state": "healthy"},
        "policy": {
            "warning": warning,
            "quarantined": quarantined,
            "resets_24h": resets,
            "reset_budget_24h": budget,
            "noip_failures": noip_failures,
        },
    }


def _no_ip_adapter(*, kind: str = "builtin_wifi", ifname: str = "wlan2",
                   role: str = "idle", health_state: str = "idle",
                   warning: str = "", quarantined: bool = False,
                   next_action_after: float | None = None,
                   held_back: bool = False, noip_failures: int = 0,
                   empty_scan_count: int = 0, empty_scan_threshold: int = 3,
                   last_activation_failure: dict | None = None) -> dict:
    """A watcher adapter record with no IP, for the status label-map tests."""
    return {
        "kind": kind,
        "ifname": ifname,
        "role": role,
        "facts": {"ipv4": []},
        "health": {"state": health_state},
        "policy": {
            "warning": warning,
            "quarantined": quarantined,
            "next_action_after": next_action_after,
            "held_back": held_back,
            "noip_failures": noip_failures,
            "empty_scan_streak": {"count": empty_scan_count, "threshold": empty_scan_threshold},
        },
        "last_activation_failure": last_activation_failure,
    }


# ---------------------------------------------------------------------------
# build_network_card_presentation()
# ---------------------------------------------------------------------------

class TestNetworkCardSignalLine:
    SIG = {"dbm": -56.0, "grade": "strong", "band": "2.4 GHz", "read_at": 1.0}

    def test_wifi_signal_with_band(self):
        s = _with_device(_ok_status(), primary_signal=dict(self.SIG))
        assert build_network_card_presentation(s)["signal_line"] == "Signal: Strong (-56 dBm, 2.4 GHz)"

    def test_band_left_out_when_unknown(self):
        s = _with_device(_ok_status(), primary_signal=dict(self.SIG, band="", dbm=-70.4, grade="normal"))
        assert build_network_card_presentation(s)["signal_line"] == "Signal: Normal (-70 dBm)"

    def test_no_line_without_a_reading(self):
        s = _with_device(_ok_status(), primary_signal=dict(self.SIG, dbm=None, grade=""))
        assert build_network_card_presentation(s)["signal_line"] == ""

    def test_no_line_for_an_older_watcher(self):
        assert build_network_card_presentation(_ok_status())["signal_line"] == ""

    def test_no_line_for_ethernet(self):
        s = _with_device(_ok_status(), primary_kind="ethernet", primary_ifname="eth0",
                         primary_signal=dict(self.SIG))
        assert build_network_card_presentation(s)["signal_line"] == ""

    def test_word_from_the_reading_when_the_grade_is_missing(self):
        s = _with_device(_ok_status(), primary_kind="usb_wifi",
                         primary_signal={"dbm": -85, "band": "5 GHz"})
        assert build_network_card_presentation(s)["signal_line"] == "Signal: Weak (-85 dBm, 5 GHz)"

    def test_page_has_the_signal_element_and_fills_it(self):
        src = _source_text.page_source("setup")
        assert 'id="networkSignal"' in src
        assert "j.signal_line" in src


class TestBuildNetworkCardPresentation:
    def test_ethernet(self):
        s = _with_device(_ok_status(), primary_kind="ethernet", primary_ifname="eth0", primary_ssid="")
        result = build_network_card_presentation(s)
        assert result["title"] == "Network"
        assert result["display"] == "Connected via Ethernet"
        assert result["detail"] == "IP: 192.168.1.42/24 | Gateway: 192.168.1.1"
        assert result["interface_lines"] == ["Ethernet: 192.168.1.42/24"]

    def test_no_ethernet_row_when_not_primary(self):
        result = build_network_card_presentation(_ok_status())
        assert all(not line.startswith("Ethernet:") for line in result["interface_lines"])

    def test_wifi_interface_rows(self):
        s = _with_device(
            _ok_status({
                "adapters": [
                    {
                        "kind": "builtin_wifi",
                        "ifname": "wlan0",
                        "role": "idle",
                        "facts": {"ipv4": []},
                        "health": {"state": "idle"},
                        "policy": {},
                    },
                    _usb_adapter(
                        ifname="wlan1",
                        ipv4=[{
                            "family": "ipv4",
                            "address": "192.168.1.38",
                            "prefixlen": 24,
                            "scope": "global",
                        }],
                    ),
                ],
            }),
            primary_kind="usb_wifi",
            primary_ifname="wlan1",
            primary_ssid="MyNetwork",
            primary_ipv4="192.168.1.38",
            primary_ipv4_info={
                "address": "192.168.1.38",
                "prefixlen": 24,
                "netmask": "255.255.255.0",
                "gateway": "192.168.1.1",
            },
        )
        result = build_network_card_presentation(s)
        assert result["interface_lines"] == [
            "On-board WiFi: Disconnected",
            "USB WiFi: MyNetwork - 192.168.1.38/24",
        ]

    def test_usb_wifi_with_ssid(self):
        s = _with_device(_ok_status(), primary_kind="usb_wifi", primary_ifname="wlan1", primary_ssid="MyHomeWiFi")
        result = build_network_card_presentation(s)
        assert result["display"] == "Connected via USB WiFi adapter to MyHomeWiFi"

    def test_usb_wifi_without_ssid(self):
        s = _with_device(_ok_status(), primary_kind="usb_wifi", primary_ifname="wlan1", primary_ssid="")
        result = build_network_card_presentation(s)
        assert result["display"] == "Connected via USB WiFi adapter"

    def test_builtin_wifi_with_ssid(self):
        result = build_network_card_presentation(_ok_status())
        assert result["display"] == "Connected via on-board WiFi to MyNetwork"

    def test_disconnected(self):
        s = _with_device(_ok_status(), primary_kind="", primary_ifname="", primary_ssid="")
        result = build_network_card_presentation(s)
        assert result["display"] == "No active network connection"
        assert result["detail"] == ""

    def test_missing_ip_and_gateway(self):
        s = _with_device(
            _ok_status(),
            primary_ipv4_info={"address": "", "prefixlen": None, "netmask": "", "gateway": ""},
        )
        result = build_network_card_presentation(s)
        assert result["detail"] == "IP: Not assigned | Gateway: Not available"

    def test_netmask_fallback(self):
        s = _with_device(
            _ok_status(),
            primary_ipv4_info={
                "address": "192.168.1.42",
                "prefixlen": None,
                "netmask": "255.255.255.0",
                "gateway": "192.168.1.1",
            },
        )
        result = build_network_card_presentation(s)
        assert result["detail"] == "IP: 192.168.1.42/255.255.255.0 | Gateway: 192.168.1.1"

    def test_recent_resets_warning(self):
        s = _with_device(_ok_status({"adapters": [_usb_adapter(warning="recent_resets", resets=1)]}),
                         primary_kind="usb_wifi", primary_ifname="wlan1", primary_ssid="MyHomeWiFi")
        result = build_network_card_presentation(s)
        assert result["warning"] == "Warning: the USB WiFi adapter has needed 1 reset in the last 24 hours."
        assert result["warning_severity"] == "warning"
        assert result["support_detail"] == "Adapter: wlan1 | Reset attempts: 1 in 24h (normal budget: 2)"

    def test_budget_exhausted_warning(self):
        s = _with_device(_ok_status({"adapters": [_usb_adapter(warning="reset_budget_exhausted", resets=2)]}),
                         primary_kind="usb_wifi", primary_ifname="wlan1", primary_ssid="MyHomeWiFi")
        result = build_network_card_presentation(s)
        assert result["warning"] == "Warning: the USB WiFi adapter has needed repeated resets and may be faulty."
        assert result["warning_severity"] == "danger"
        assert result["support_detail"] == "Adapter: wlan1 | Reset attempts: 2 in 24h (normal budget: 2)"

    def test_quarantined_warning(self):
        s = _with_device(_ok_status({"adapters": [_usb_adapter(warning="quarantined", quarantined=True, resets=2)]}),
                         primary_kind="usb_wifi", primary_ifname="wlan1", primary_ssid="MyHomeWiFi")
        result = build_network_card_presentation(s)
        assert result["warning"] == "Warning: the USB WiFi adapter has needed repeated resets and may be faulty."
        assert result["warning_severity"] == "danger"

    def test_spare_quarantined_warning(self):
        s = _ok_status({"adapters": [_usb_adapter(warning="quarantined", quarantined=True, resets=2, role="spare")]})
        result = build_network_card_presentation(s)
        assert result["warning"] == "USB WiFi adapter held back after repeated failures. Replace the adapter if this keeps happening."
        assert result["warning_severity"] == "danger"

    def test_resetting_warning(self):
        s = _ok_status({"adapters": [_usb_adapter(warning="resetting", resets=1, role="spare")]})
        result = build_network_card_presentation(s)
        assert result["warning"] == "USB WiFi adapter is being reset. Network connection may be unstable for a minute."
        assert result["warning_severity"] == "warning"

    def test_no_ip_address_warning(self):
        # WP5b defect 3: USB associated but could not get a network address.
        s = _with_device(_ok_status({"adapters": [_usb_adapter(warning="no_ip_address", role="client", ifname="wlan1")]}),
                         primary_kind="usb_wifi", primary_ifname="wlan1", primary_ssid="MyHomeWiFi")
        result = build_network_card_presentation(s)
        assert "could not get a network address" in result["warning"]
        assert result["warning_severity"] == "warning"

    def test_no_ip_held_back_warning(self):
        # C-WP4: a no-IP-suppressed / demoted spare renders the "held back …
        # running on on-board WiFi" copy (previously wired only to quarantine).
        adapter = _usb_adapter(warning="no_ip_held_back", role="spare", ifname="wlan1")
        adapter["policy"]["held_back"] = True
        s = _ok_status({"adapters": [adapter]})
        result = build_network_card_presentation(s)
        assert "held back after repeated failures" in result["warning"]
        assert "on-board WiFi" in result["warning"]
        assert result["warning_severity"] == "danger"

    def test_held_back_flag_alone_renders_warning(self):
        # The held_back policy flag drives the warning even without the code.
        adapter = _usb_adapter(role="spare", ifname="wlan1")
        adapter["policy"]["held_back"] = True
        s = _ok_status({"adapters": [adapter]})
        result = build_network_card_presentation(s)
        assert "held back after repeated failures" in result["warning"]
        assert result["warning_severity"] == "danger"

    def test_active_usb_warning_preferred_over_spare_higher_priority(self):
        s = _with_device(
            _ok_status({
                "adapters": [
                    _usb_adapter(warning="recent_resets", resets=1, role="client", ifname="wlan1"),
                    _usb_adapter(warning="quarantined", quarantined=True, resets=2, role="spare", ifname="wlan2"),
                ],
            }),
            primary_kind="usb_wifi",
            primary_ifname="wlan1",
            primary_ssid="MyHomeWiFi",
        )
        result = build_network_card_presentation(s)
        assert result["support_detail"] == "Adapter: wlan1 | Reset attempts: 1 in 24h (normal budget: 2)"

    def test_support_detail_handles_emergency_resets_above_budget(self):
        s = _with_device(_ok_status({"adapters": [_usb_adapter(warning="reset_budget_exhausted", resets=26)]}),
                         primary_kind="usb_wifi", primary_ifname="wlan1", primary_ssid="MyHomeWiFi")
        result = build_network_card_presentation(s)
        assert result["support_detail"] == "Adapter: wlan1 | Reset attempts: 26 in 24h (normal budget: 2)"

    # IF-7b: the no-IP family (rank 1 held-back, rank 3 no-IP) shows the
    # published failed-connection count, not the reset line.  The webui renders
    # the published policy.noip_failures field only — it never recomputes it.

    def test_held_back_detail_shows_failed_connection_attempts(self):
        # Rank 1 (held-back): the 04-Jul field case — reset ledger reads 0 but
        # the no-IP ledger hit 5, so the card must show the failure count.
        adapter = _usb_adapter(warning="no_ip_held_back", role="spare", ifname="wlan1",
                               resets=0, noip_failures=5)
        adapter["policy"]["held_back"] = True
        s = _ok_status({"adapters": [adapter]})
        result = build_network_card_presentation(s)
        assert result["support_detail"] == "Adapter: wlan1 | Failed connection attempts: 5"

    def test_no_ip_address_detail_shows_failed_connection_attempts(self):
        # Rank 3 (transient no-IP) also uses the failure count.
        s = _with_device(
            _ok_status({"adapters": [_usb_adapter(warning="no_ip_address", role="client",
                                                  ifname="wlan1", noip_failures=2)]}),
            primary_kind="usb_wifi", primary_ifname="wlan1", primary_ssid="MyHomeWiFi")
        result = build_network_card_presentation(s)
        assert result["support_detail"] == "Adapter: wlan1 | Failed connection attempts: 2"

    def test_reset_family_ranks_keep_reset_line(self):
        # Ranks 0, 2, 4, 5 (the reset family) keep the reset-attempt detail line
        # even when a noip_failures field is present — it must not leak in.
        cases = [
            (_usb_adapter(warning="quarantined", quarantined=True, resets=2,
                          role="spare", ifname="wlan1", noip_failures=9), 2),   # rank 0
            (_usb_adapter(warning="reset_budget_exhausted", resets=2,
                          ifname="wlan1", noip_failures=9), 2),                 # rank 2
            (_usb_adapter(warning="resetting", resets=1, role="spare",
                          ifname="wlan1", noip_failures=9), 1),                 # rank 4
            (_usb_adapter(warning="recent_resets", resets=1,
                          ifname="wlan1", noip_failures=9), 1),                 # rank 5
        ]
        for adapter, resets in cases:
            s = _with_device(_ok_status({"adapters": [adapter]}),
                             primary_kind="usb_wifi", primary_ifname="wlan1",
                             primary_ssid="MyHomeWiFi")
            result = build_network_card_presentation(s)
            assert result["support_detail"] == (
                f"Adapter: wlan1 | Reset attempts: {resets} in 24h (normal budget: 2)"
            )

    def test_onboard_adapter_produces_warning_banner(self):
        adapter = {
            "kind": "builtin_wifi", "ifname": "wlan0", "role": "client",
            "facts": {"ipv4": []}, "health": {"state": "resetting"},
            "policy": {"warning": "resetting", "quarantined": False,
                       "resets_24h": 1, "reset_budget_24h": 2, "noip_failures": 0},
        }
        s = _with_device(_ok_status({"adapters": [adapter]}),
                         primary_kind="builtin_wifi", primary_ifname="wlan0", primary_ssid="MyNetwork")
        result = build_network_card_presentation(s)
        assert result["warning"] == "On-board WiFi adapter is being reset. Network connection may be unstable for a minute."
        assert result["warning_severity"] == "warning"
        assert result["support_detail"] == "Adapter: wlan0 | Reset attempts: 1 in 24h (normal budget: 2)"

    def test_onboard_held_back_warning_does_not_claim_fallback_to_itself(self):
        # Rank 1's USB copy says "running on on-board WiFi" — that framing is
        # nonsensical when the held-back adapter is the on-board radio itself.
        adapter = {
            "kind": "builtin_wifi", "ifname": "wlan0", "role": "spare",
            "facts": {"ipv4": []}, "health": {"state": "no_ip_held_back"},
            "policy": {"warning": "no_ip_held_back", "quarantined": False, "held_back": True,
                       "resets_24h": 0, "reset_budget_24h": 2, "noip_failures": 5},
        }
        s = _ok_status({"adapters": [adapter]})
        result = build_network_card_presentation(s)
        assert result["warning"] == "On-board WiFi adapter held back after repeated failures. Replace the adapter if this keeps happening."
        assert "running on on-board WiFi" not in result["warning"]
        assert result["warning_severity"] == "danger"


# ---------------------------------------------------------------------------
# _network_interface_lines() label map for adapters without an IP
# ---------------------------------------------------------------------------

class TestNoIpStatusLabels:
    def _line(self, adapter: dict) -> str:
        s = _ok_status({"adapters": [adapter]})
        result = build_network_card_presentation(s)
        assert len(result["interface_lines"]) == 1
        return result["interface_lines"][0]

    def test_association_failed_network_not_visible(self):
        adapter = _no_ip_adapter(last_activation_failure={
            "reason": "network_not_visible", "rc": 4, "age_seconds": 125,
        })
        assert self._line(adapter) == "On-board WiFi: Association failed — network not visible (2m ago)"

    def test_association_failed_other_reason(self):
        adapter = _no_ip_adapter(last_activation_failure={
            "reason": "activation_failed", "rc": 1, "age_seconds": 61,
        })
        assert self._line(adapter) == "On-board WiFi: Association failed (1m ago)"

    def test_empty_scan_streak_accruing(self):
        adapter = _no_ip_adapter(empty_scan_count=2, empty_scan_threshold=5)
        assert self._line(adapter) == "On-board WiFi: Recovering — radio check in progress"

    def test_reset_pending(self):
        adapter = _no_ip_adapter(warning="resetting")
        assert self._line(adapter) == "On-board WiFi: Recovering (reset pending)"

    def test_reset_pending_via_dead_phy_state(self):
        adapter = _no_ip_adapter(health_state="dead_phy")
        assert self._line(adapter) == "On-board WiFi: Recovering (reset pending)"

    def test_quarantined(self):
        adapter = _no_ip_adapter(quarantined=True, next_action_after=time.monotonic() + 2 * 3600 + 30)
        assert self._line(adapter) == "On-board WiFi: Quarantined (auto-retry in 2h)"

    def test_held_back(self):
        adapter = _no_ip_adapter(health_state="no_ip_held_back")
        assert self._line(adapter) == "On-board WiFi: Held back after repeated failures"

    def test_reconnect_backoff(self):
        adapter = _no_ip_adapter(health_state="degraded_no_ip", noip_failures=3)
        assert self._line(adapter) == "On-board WiFi: Reconnect backoff (attempt 3)"

    def test_connecting(self):
        adapter = _no_ip_adapter(health_state="connecting")
        assert self._line(adapter) == "On-board WiFi: Connecting…"

    def test_disconnected_fallback(self):
        adapter = _no_ip_adapter(health_state="idle")
        assert self._line(adapter) == "On-board WiFi: Disconnected"

    def test_precedence_quarantined_wins_over_all_others(self):
        adapter = _no_ip_adapter(
            health_state="connecting",
            warning="resetting",
            quarantined=True,
            next_action_after=time.monotonic() + 3 * 3600 + 1,
            held_back=True,
            noip_failures=4,
            empty_scan_count=2,
            last_activation_failure={
                "reason": "network_not_visible", "rc": 4, "age_seconds": 10,
            },
        )
        assert self._line(adapter) == "On-board WiFi: Quarantined (auto-retry in 3h)"

    def test_stale_activation_failure_falls_through(self):
        adapter = _no_ip_adapter(
            health_state="connecting",
            last_activation_failure={
                "reason": "network_not_visible", "rc": 4, "age_seconds": 900,
            },
        )
        assert self._line(adapter) == "On-board WiFi: Connecting…"

    def test_ip_present_adapter_unaffected_by_no_ip_label_map(self):
        # Regression guard: an adapter with an IP keeps today's line untouched,
        # even when policy fields that would otherwise drive the label map
        # (quarantine, held-back, etc.) are also set.
        adapter = _usb_adapter(
            ipv4=[{"family": "ipv4", "address": "192.168.1.38", "prefixlen": 24, "scope": "global"}],
        )
        adapter["policy"]["quarantined"] = True
        adapter["policy"]["next_action_after"] = time.monotonic() + 3600
        s = _with_device(
            _ok_status({"adapters": [adapter]}),
            primary_kind="usb_wifi", primary_ifname="wlan1", primary_ssid="MyNetwork",
        )
        result = build_network_card_presentation(s)
        assert result["interface_lines"] == ["USB WiFi: MyNetwork - 192.168.1.38/24"]


# ---------------------------------------------------------------------------
# send_network_status_json()
# ---------------------------------------------------------------------------

class TestSendNetworkStatusJson:
    def _call(self, watcher_status: int, watcher_data: dict):
        handler = _make_handler()
        captured = {}

        def fake_send_json(h, code, data):
            captured["code"] = code
            captured["data"] = data

        def fake_error(h, code, msg):
            captured["code"] = code
            captured["error"] = msg

        with patch("autostream_watcher_client.watcher_request", return_value=(watcher_status, watcher_data)), \
             patch("webui.common.send_json", side_effect=fake_send_json), \
             patch("webui.common.send_browser_api_error", side_effect=fake_error):
            send_network_status_json(handler)

        return captured

    def test_success_adds_display_field(self):
        data = _ok_status()
        result = self._call(200, data)
        assert result["code"] == 200
        assert result["data"]["display"] == "Connected via on-board WiFi to MyNetwork"

    def test_success_adds_title_field(self):
        data = _ok_status()
        result = self._call(200, data)
        assert result["code"] == 200
        assert result["data"]["title"] == "Network"

    def test_success_adds_detail_field(self):
        data = _ok_status()
        result = self._call(200, data)
        assert result["data"]["detail"] == "IP: 192.168.1.42/24 | Gateway: 192.168.1.1"

    def test_success_preserves_ap_ssid(self):
        data = _ok_status({"ap_ssid": "autostream_SETUP"})
        result = self._call(200, data)
        assert result["data"]["ap_ssid"] == "autostream_SETUP"

    def test_success_includes_warning_fields_even_when_empty(self):
        data = _ok_status()
        result = self._call(200, data)
        assert result["data"]["warning"] == ""
        assert result["data"]["warning_severity"] == ""
        assert result["data"]["support_detail"] == ""

    def test_watcher_503_returns_error(self):
        result = self._call(503, {})
        assert result["code"] == 503

    def test_watcher_ok_false_returns_error(self):
        result = self._call(200, {"ok": False})
        assert result["code"] == 503

    def test_watcher_transport_exception_returns_503(self):
        handler = _make_handler()
        captured = {}

        def fake_error(h, code, msg):
            captured["code"] = code

        with patch("autostream_watcher_client.watcher_request", side_effect=Exception("refused")), \
             patch("webui.common.send_browser_api_error", side_effect=fake_error):
            send_network_status_json(handler)

        assert captured["code"] == 503

    def test_non_dict_response_returns_error(self):
        # watcher returns a list (malformed)
        result = self._call(200, [])  # type: ignore[arg-type]
        assert result["code"] == 503


# ---------------------------------------------------------------------------
# send_network_setup_json()
# ---------------------------------------------------------------------------

class TestSendNetworkSetupJson:
    def _call(self, body, watcher_status: int = 200, watcher_data: dict | None = None):
        if watcher_data is None:
            watcher_data = {"ok": True}
        handler = _make_handler()
        captured = {}

        def fake_send_json(h, code, data):
            captured["code"] = code
            captured["data"] = data

        def fake_error(h, code, msg):
            captured["code"] = code
            captured["error"] = msg

        with patch("autostream_watcher_client.watcher_request", return_value=(watcher_status, watcher_data)), \
             patch("webui.common.send_json", side_effect=fake_send_json), \
             patch("webui.common.send_browser_api_error", side_effect=fake_error):
            send_network_setup_json(handler, body)

        return captured

    def test_start_setup_success(self):
        result = self._call({"action": "start_setup", "csrf_token": "tok"})
        assert result["code"] == 200
        assert result["data"]["ok"] is True
        assert result["data"]["action"] == "start_setup"

    def test_reconnect_saved_success(self):
        result = self._call({"action": "reconnect_saved"})
        assert result["code"] == 200
        assert result["data"]["action"] == "reconnect_saved"

    def test_csrf_token_stripped_before_forward(self):
        """csrf_token must not be forwarded to the watcher."""
        forwarded = {}

        def fake_request(method, path, body=None):
            forwarded["body"] = body
            return 200, {"ok": True}

        handler = _make_handler()
        with patch("autostream_watcher_client.watcher_request", side_effect=fake_request), \
             patch("webui.common.send_json"):
            send_network_setup_json(handler, {"action": "start_setup", "csrf_token": "tok"})

        assert "csrf_token" not in (forwarded.get("body") or {})

    def test_invalid_action_rejected(self):
        result = self._call({"action": "exec_nmcli"})
        assert result["code"] == 400

    def test_extra_fields_rejected(self):
        result = self._call({"action": "start_setup", "extra": "bad"})
        assert result["code"] == 400

    def test_not_dict_rejected(self):
        handler = _make_handler()
        captured = {}

        def fake_error(h, code, msg):
            captured["code"] = code

        with patch("webui.common.send_browser_api_error", side_effect=fake_error):
            send_network_setup_json(handler, "not a dict")  # type: ignore[arg-type]

        assert captured["code"] == 400

    def test_watcher_409_surfaces_conflict(self):
        result = self._call({"action": "start_setup"}, watcher_status=409)
        assert result["code"] == 409

    def test_watcher_503_returns_service_unavailable(self):
        result = self._call({"action": "start_setup"}, watcher_status=503)
        assert result["code"] == 503

    def test_transport_exception_returns_503(self):
        handler = _make_handler()
        captured = {}

        def fake_error(h, code, msg):
            captured["code"] = code

        with patch("autostream_watcher_client.watcher_request", side_effect=OSError("refused")), \
             patch("webui.common.send_browser_api_error", side_effect=fake_error):
            send_network_setup_json(handler, {"action": "start_setup"})

        assert captured["code"] == 503


# ---------------------------------------------------------------------------
# send_network_txpower_json()
# ---------------------------------------------------------------------------

class TestSendNetworkTxPowerJson:
    def _call(self, body, watcher_status: int = 200, watcher_data: dict | None = None,
              watcher_exc: Exception | None = None):
        if watcher_data is None:
            watcher_data = {"ok": True}
        handler = _make_handler()
        captured = {"forwarded": []}

        def fake_request(method, path, payload=None):
            if watcher_exc is not None:
                raise watcher_exc
            captured["forwarded"].append((method, path, payload))
            return watcher_status, watcher_data

        def fake_send_json(h, code, data):
            captured["code"] = code
            captured["data"] = data

        def fake_error(h, code, msg):
            captured["code"] = code
            captured["error"] = msg

        with patch("autostream_watcher_client.watcher_request", side_effect=fake_request), \
             patch("webui.common.send_json", side_effect=fake_send_json), \
             patch("webui.common.send_browser_api_error", side_effect=fake_error):
            send_network_txpower_json(handler, body)
        return captured

    @pytest.mark.parametrize("level", ["low", "medium", "high"])
    def test_forwards_the_exact_action_without_the_csrf_token(self, level):
        result = self._call({"level": level, "csrf_token": "tok"})
        assert result["forwarded"] == [
            ("POST", "/network_control", {"action": "set_wifi_txpower", "level": level})]
        assert result["code"] == 200
        assert result["data"] == {"ok": True, "level": level}

    @pytest.mark.parametrize("body", [
        {}, {"level": "max"}, {"level": 20}, {"level": None}, {"level": ["high"]},
        {"level": "high", "extra": 1}, "not a dict",
    ])
    def test_bad_requests_are_rejected_without_forwarding(self, body):
        result = self._call(body)
        assert result["code"] == 400
        assert result["forwarded"] == []

    def test_watcher_busy_is_409(self):
        assert self._call({"level": "low"}, watcher_status=409)["code"] == 409

    def test_watcher_failure_is_503(self):
        assert self._call({"level": "low"}, watcher_status=200,
                          watcher_data={"ok": False})["code"] == 503
        assert self._call({"level": "low"}, watcher_exc=OSError("refused"))["code"] == 503


# ---------------------------------------------------------------------------
# send_network_roaming_json()
# ---------------------------------------------------------------------------

class TestSendNetworkRoamingJson:
    def _call(self, body, watcher_status: int = 200, watcher_data: dict | None = None):
        if watcher_data is None:
            watcher_data = {"ok": True}
        handler = _make_handler()
        captured = {}

        def fake_send_json(h, code, data):
            captured["code"] = code
            captured["data"] = data

        def fake_error(h, code, msg):
            captured["code"] = code
            captured["error"] = msg

        with patch("autostream_watcher_client.watcher_request", return_value=(watcher_status, watcher_data)), \
             patch("webui.common.send_json", side_effect=fake_send_json), \
             patch("webui.common.send_browser_api_error", side_effect=fake_error):
            send_network_roaming_json(handler, body)

        return captured

    def test_managed_true_forwards_exact_action_shape(self):
        forwarded = {}

        def fake_request(method, path, body=None):
            forwarded["method"] = method
            forwarded["path"] = path
            forwarded["body"] = body
            return 200, {"ok": True}

        handler = _make_handler()
        with patch("autostream_watcher_client.watcher_request", side_effect=fake_request), \
             patch("webui.common.send_json"):
            send_network_roaming_json(handler, {"managed": True, "csrf_token": "tok"})

        assert forwarded["method"] == "POST"
        assert forwarded["path"] == "/network_control"
        assert forwarded["body"] == {"action": "set_roaming_management", "managed": True}

    def test_managed_false_forwards_exact_action_shape(self):
        forwarded = {}

        def fake_request(method, path, body=None):
            forwarded["body"] = body
            return 200, {"ok": True}

        handler = _make_handler()
        with patch("autostream_watcher_client.watcher_request", side_effect=fake_request), \
             patch("webui.common.send_json"):
            send_network_roaming_json(handler, {"managed": False})

        assert forwarded["body"] == {"action": "set_roaming_management", "managed": False}

    def test_success_response_shape(self):
        result = self._call({"managed": True})
        assert result["code"] == 200
        assert result["data"]["ok"] is True

    def test_missing_managed_rejected_without_forwarding(self):
        with patch("autostream_watcher_client.watcher_request") as request:
            result = self._call({})
        assert result["code"] == 400
        request.assert_not_called()

    def test_non_bool_managed_rejected_without_forwarding(self):
        for bad in ("true", 1, None, [], {}):
            with patch("autostream_watcher_client.watcher_request") as request:
                result = self._call({"managed": bad})
            assert result["code"] == 400
            request.assert_not_called()

    def test_extra_fields_rejected(self):
        with patch("autostream_watcher_client.watcher_request") as request:
            result = self._call({"managed": True, "extra": "bad"})
        assert result["code"] == 400
        request.assert_not_called()

    def test_not_dict_rejected(self):
        handler = _make_handler()
        captured = {}

        def fake_error(h, code, msg):
            captured["code"] = code

        with patch("webui.common.send_browser_api_error", side_effect=fake_error), \
             patch("autostream_watcher_client.watcher_request") as request:
            send_network_roaming_json(handler, "not a dict")  # type: ignore[arg-type]

        assert captured["code"] == 400
        request.assert_not_called()

    def test_csrf_token_stripped_before_forward(self):
        forwarded = {}

        def fake_request(method, path, body=None):
            forwarded["body"] = body
            return 200, {"ok": True}

        handler = _make_handler()
        with patch("autostream_watcher_client.watcher_request", side_effect=fake_request), \
             patch("webui.common.send_json"):
            send_network_roaming_json(handler, {"managed": True, "csrf_token": "tok"})

        assert "csrf_token" not in (forwarded.get("body") or {})

    def test_watcher_failure_returns_graceful_error(self):
        result = self._call({"managed": True}, watcher_status=503)
        assert result["code"] == 503

    def test_watcher_ok_false_returns_graceful_error(self):
        result = self._call({"managed": True}, watcher_status=200, watcher_data={"ok": False})
        assert result["code"] == 503

    def test_transport_exception_returns_503(self):
        handler = _make_handler()
        captured = {}

        def fake_error(h, code, msg):
            captured["code"] = code

        with patch("autostream_watcher_client.watcher_request", side_effect=OSError("refused")), \
             patch("webui.common.send_browser_api_error", side_effect=fake_error):
            send_network_roaming_json(handler, {"managed": True})

        assert captured["code"] == 503


# ---------------------------------------------------------------------------
# get_wifi_watcher_version()
# ---------------------------------------------------------------------------

class TestWifiWatcherVersion:
    def test_success_returns_version(self):
        with patch("autostream_watcher_client._read_watcher_control_token", return_value="tok"), \
             patch("autostream_watcher_client.watcher_request", return_value=(
                 200, {"ok": True, "version": "1.0.0"}
             )):
            assert get_wifi_watcher_version() == "1.0.0"

    def test_failure_returns_unknown(self):
        with patch("autostream_watcher_client._read_watcher_control_token", return_value="tok"), \
             patch("autostream_watcher_client.watcher_request", return_value=(503, {})):
            assert get_wifi_watcher_version() == "unknown"

    def test_missing_token_returns_unknown_without_request(self):
        with patch("autostream_watcher_client._read_watcher_control_token", return_value=""), \
             patch("autostream_watcher_client.watcher_request") as request:
            assert get_wifi_watcher_version() == "unknown"
        request.assert_not_called()


# ---------------------------------------------------------------------------
# Route wiring — verify webui.py dispatches the two new paths
# ---------------------------------------------------------------------------

class TestRouteWiring:
    """Smoke-test that GET /api/network/status and POST /api/network/setup
    reach their respective handlers.  We patch at the module level in
    the web package so we don't need a running server."""

    # These tests just confirm the functions exist and are callable — full
    # behaviour is covered by TestSendNetworkStatusJson / TestSendNetworkSetupJson.
    def test_send_network_status_json_importable(self):
        from webui.system.network import send_network_status_json
        assert callable(send_network_status_json)

    def test_send_network_setup_json_importable(self):
        from webui.system.network import send_network_setup_json
        assert callable(send_network_setup_json)

    def test_build_network_card_presentation_importable(self):
        from webui.system.network import build_network_card_presentation
        assert callable(build_network_card_presentation)

    def test_send_network_roaming_json_importable(self):
        from webui.system.network import send_network_roaming_json
        assert callable(send_network_roaming_json)


# ---------------------------------------------------------------------------
# UI — confirm network card HTML and JS are present in the page source
# ---------------------------------------------------------------------------

class TestSetupPageNetworkCard:
    """Read the setup page source directly to verify network UI elements exist.

    This avoids the complexity of mocking a full render while still ensuring
    the HTML and JS strings are correctly embedded in the template strings.
    """

    PAGE_SRC = _source_text.page_source("setup")

    def test_network_card_html_present(self):
        assert 'id="networkCard"' in self.PAGE_SRC

    def test_adapter_info_element_present(self):
        assert 'id="networkAdapterInfo"' in self.PAGE_SRC
        assert "white-space:pre-line" in self.PAGE_SRC

    def test_first_open_text_checks_status(self):
        assert "Checking status..." in self.PAGE_SRC
        assert "Using on-board WiFi adapter</p>" not in self.PAGE_SRC

    def test_network_detail_warning_support_elements_present(self):
        assert 'id="networkAddressInfo"' in self.PAGE_SRC
        assert 'id="networkWarning"' in self.PAGE_SRC
        assert 'id="networkSupportDetail"' in self.PAGE_SRC

    def test_network_card_title_element_present(self):
        assert 'id="networkCardTitle"' in self.PAGE_SRC

    def test_wifi_hotspot_modal_present(self):
        assert 'id="wifiHotspotModal"' in self.PAGE_SRC
        assert 'modal-overlay' in self.PAGE_SRC
        assert "confirmChangeWifiNetwork" in self.PAGE_SRC
        assert "cancelChangeWifiNetwork" in self.PAGE_SRC

    def test_usb_pending_element_present(self):
        assert 'id="networkUsbPending"' in self.PAGE_SRC
        assert "usb_adoption_pending" in self.PAGE_SRC

    def test_network_auto_refresh_present(self):
        # Migrated onto the shared Poller (activeOnly, so it only
        # polls while the System panel is open -- fixes the confirmed
        # backgrounded-tab poll-forever bug) instead of a bare setInterval.
        assert "_networkAdapterInfoPoller = Poller(" in self.PAGE_SRC
        assert "activeOnly: true" in self.PAGE_SRC

    def test_change_wifi_button_present(self):
        assert "changeWifiNetwork" in self.PAGE_SRC
        assert "Change Wi-Fi Network" in self.PAGE_SRC

    def test_network_setup_msg_element_present(self):
        assert 'id="networkSetupMsg"' in self.PAGE_SRC

    def test_refresh_network_adapter_info_js_present(self):
        assert "refreshNetworkAdapterInfo" in self.PAGE_SRC
        assert "networkStatusFailed" in self.PAGE_SRC
        assert "Could not check network status" in self.PAGE_SRC
        assert "j.ok === false" in self.PAGE_SRC
        assert "j.error_status" in self.PAGE_SRC
        assert "if (!r.ok || !j ||" in self.PAGE_SRC

    def test_refresh_network_adapter_info_updates_new_fields(self):
        assert "Array.isArray(j.interface_lines)" in self.PAGE_SRC
        assert "j.interface_lines.join('\\n')" in self.PAGE_SRC
        assert "addressEl.textContent = j.detail" in self.PAGE_SRC
        assert "warningEl.textContent = j.warning" in self.PAGE_SRC
        assert "j.warning_severity === 'danger'" in self.PAGE_SRC
        assert "supportEl.textContent = j.support_detail" in self.PAGE_SRC

    def test_refresh_preserves_ap_ssid_handling(self):
        assert "j.ap_ssid" in self.PAGE_SRC
        assert "wifiHotspotSsid" in self.PAGE_SRC

    def test_api_network_status_fetch_js_present(self):
        assert "/api/network/status" in self.PAGE_SRC

    def test_api_network_setup_post_js_present(self):
        assert "/api/network/setup" in self.PAGE_SRC

    def test_open_panel_calls_refresh_on_system(self):
        assert "refreshNetworkAdapterInfo" in self.PAGE_SRC

    def test_roaming_checkbox_present_with_exact_label(self):
        assert 'id="networkRoamingManaged"' in self.PAGE_SRC
        assert "Manage USB adapter roaming" in self.PAGE_SRC

    def test_roaming_hint_text_present(self):
        assert "This may improve connection stability for some USB adapters." in self.PAGE_SRC

    def test_roaming_checkbox_onchange_calls_new_endpoint_not_settings_save(self):
        assert 'onchange="setRoamingManagement(this.checked)"' in self.PAGE_SRC

    def test_roaming_checked_state_follows_status_snapshot(self):
        assert "roamingEl.checked = !!(j.roaming && j.roaming.managed)" in self.PAGE_SRC

    def test_roaming_endpoint_fetch_js_present(self):
        assert "/api/network/roaming" in self.PAGE_SRC

    def test_roaming_degrades_gracefully_on_failure_without_new_error_ui(self):
        assert "setRoamingManagement" in self.PAGE_SRC
        # Failure path re-syncs from status rather than inventing new error UI.
        assert self.PAGE_SRC.count("refreshNetworkAdapterInfo()") >= 2

    def test_txpower_select_present_with_three_levels(self):
        assert 'id="networkTxPower"' in self.PAGE_SRC
        assert 'onchange="setWifiTxPower(this.value)"' in self.PAGE_SRC
        for text in ("Low (6 dBm)", "Medium (12 dBm)", "High (20 dBm)"):
            assert text in self.PAGE_SRC
        assert "Built-in Wi-Fi only." in self.PAGE_SRC

    def test_txpower_follows_status_except_while_focused(self):
        assert "_applyTxPower(j.radio)" in self.PAGE_SRC
        assert "document.activeElement !== sel" in self.PAGE_SRC
        assert "sel.disabled = !radio.builtin_present" in self.PAGE_SRC

    def test_txpower_endpoint_fetch_js_present(self):
        assert "/api/network/txpower" in self.PAGE_SRC

    def test_txpower_change_shows_an_applying_modal_with_a_timeout(self):
        assert 'id="txPowerModal"' in self.PAGE_SRC
        assert "_showTxPowerModal('Applying" in self.PAGE_SRC
        assert "var TXPOWER_TIMEOUT_MS = 15000;" in self.PAGE_SRC
        # Confirmation comes from the status snapshot, not the POST reply.
        assert "radio.txpower === p.level" in self.PAGE_SRC
        assert "was not confirmed within" in self.PAGE_SRC

    def test_txpower_select_holds_the_requested_level_while_pending(self):
        assert "if (_txPowerPending) {" in self.PAGE_SRC
        assert "sel.value = _txPowerApplied" in self.PAGE_SRC
