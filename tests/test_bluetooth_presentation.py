"""tests/test_bluetooth_presentation.py

The Bluetooth card's view-model: every text and switch state of input 3's
Bluetooth rows, from the daemon's status and the board facts.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
_CORE = str(REPO_ROOT / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

import autostream_bluetooth_facts
from autostream_bluetooth_facts import ONBOARD_REFUSED_POWER_BOARD
from autostream_bluetooth_presentation import (
    BLUETOOTH_ENABLE_REFUSED_TEXT,
    bluetooth_card_view,
    onboard_refused_text,
)
from autostream_bluetooth_protocol import ADAPTER_REFUSED_MINI_UART

_LONG = (
    "Adapter: No Bluetooth adapter found — plug in a USB adapter, "
    "or enable the onboard device below."
)
_SHORT = "Adapter: No Bluetooth adapter found — plug in a USB adapter."
_BLOCKED = "Adapter: Not ready, retrying"
_REFUSED_ROW = "Adapter: Built-in radio can't be used on this board. Plug in a USB adapter."
_ADVICE = (
    "A USB Bluetooth adapter is strongly recommended: Bluetooth audio can break up on the "
    "onboard radio while streaming over Wi-Fi. Changing this restarts the appliance."
)
_SENTENCE = onboard_refused_text(ONBOARD_REFUSED_POWER_BOARD) + " Changing this restarts the appliance."
_NO_DEVICE = "No device paired"
_NOT_CONNECTED = "Not Connected"
_DEVICE = {"mac": "AA:BB:CC:DD:EE:FF", "name": "My Turntable"}

# (id, status, services_enabled, onboard_enabled, onboard_refused)
CARD_CASES = [
    ("daemon_down", None, False, False, None),
    ("absent", {"adapter_present": False}, True, False, None),
    ("absent_refused", {"adapter_present": False}, True, False, ONBOARD_REFUSED_POWER_BOARD),
    ("absent_refused_radio_on", {"adapter_present": False}, True, True,
     ONBOARD_REFUSED_POWER_BOARD),
    ("daemon_down_services_on", None, True, False, None),
    ("empty_status", {}, True, False, None),
    ("attaching_from_absent", {"adapter_present": False, "adapter_blocked": False},
     True, False, None),
    ("blocked_or_attaching_from_blocked",
     {"adapter_present": False, "adapter_blocked": True}, True, False, None),
    ("blocked_refused", {"adapter_present": False, "adapter_blocked": True},
     True, False, ONBOARD_REFUSED_POWER_BOARD),
    ("attached_usb_unpaired", {"adapter_present": True, "adapter_kind": "usb"},
     True, False, None),
    ("attached_onboard_connected",
     {"adapter_present": True, "adapter_kind": "onboard", "paired": _DEVICE,
      "link": "connected", "codec": "SBC", "sample_rate": 44100},
     True, True, None),
    ("paired_disconnected",
     {"adapter_present": True, "adapter_kind": "usb", "paired": _DEVICE,
      "link": "disconnected"},
     True, False, None),
    ("attached_kind_unknown", {"adapter_present": True, "adapter_kind": None},
     True, False, None),
    ("present_and_blocked",
     {"adapter_present": True, "adapter_kind": "usb", "adapter_blocked": True},
     True, False, None),
    ("services_off_attached", {"adapter_present": True, "adapter_kind": "usb"},
     False, False, None),
    ("discoverable_on", {"adapter_present": True, "always_discoverable": True},
     True, False, None),
    ("refused_mini_uart", {"adapter_present": False, "adapter_refused": "mini_uart"},
     True, False, None),
    ("refused_mini_uart_radio_on", {"adapter_present": False, "adapter_refused": "mini_uart"},
     True, True, ONBOARD_REFUSED_POWER_BOARD),
    ("refused_unknown_reason", {"adapter_present": False, "adapter_refused": "later"},
     True, False, None),
    ("blocked_beats_refused",
     {"adapter_present": False, "adapter_blocked": True, "adapter_refused": "mini_uart"},
     True, False, None),
    ("present_beats_refused",
     {"adapter_present": True, "adapter_kind": "usb", "adapter_refused": "mini_uart"},
     True, False, None),
]


def _view(adapter_text, *, controls, checked=False, locked=False, help_text=_ADVICE,
          paired=_NO_DEVICE, forget=False, discoverable=False, input_text=_NOT_CONNECTED):
    return {
        "adapter_text": adapter_text,
        "controls_enabled": controls,
        "onboard_checked": checked,
        "onboard_locked": locked,
        "onboard_help": help_text,
        "paired_text": paired,
        "forget_visible": forget,
        "discoverable_on": discoverable,
        "bt_input_text": input_text,
    }


_EXPECTED = {
    "daemon_down": _view(_LONG, controls=False, locked=True, discoverable=None),
    "absent": _view(_LONG, controls=False),
    "absent_refused": _view(_SHORT, controls=False, locked=True, help_text=_SENTENCE),
    "absent_refused_radio_on": _view(
        _SHORT, controls=False, checked=True, help_text=_SENTENCE),
    "daemon_down_services_on": _view(_LONG, controls=False, discoverable=None),
    "empty_status": _view(_LONG, controls=False),
    "attaching_from_absent": _view(_LONG, controls=False),
    "blocked_or_attaching_from_blocked": _view(_BLOCKED, controls=False),
    "blocked_refused": _view(_BLOCKED, controls=False, locked=True, help_text=_SENTENCE),
    "attached_usb_unpaired": _view("Adapter: USB adapter", controls=True),
    "attached_onboard_connected": _view(
        "Adapter: Onboard", controls=True, checked=True,
        paired="My Turntable · Connected - SBC 44.1 kHz", forget=True,
        input_text="My Turntable"),
    "paired_disconnected": _view(
        "Adapter: USB adapter", controls=True,
        paired="My Turntable · Not Connected", forget=True),
    "attached_kind_unknown": _view("Adapter: Detected", controls=True),
    "present_and_blocked": _view("Adapter: USB adapter", controls=True),
    "services_off_attached": _view("Adapter: USB adapter", controls=True, locked=True),
    "discoverable_on": _view("Adapter: Detected", controls=True, discoverable=True),
    "refused_mini_uart": _view(_REFUSED_ROW, controls=False),
    "refused_mini_uart_radio_on": _view(
        _REFUSED_ROW, controls=False, checked=True, help_text=_SENTENCE),
    "refused_unknown_reason": _view(_LONG, controls=False),
    "blocked_beats_refused": _view(_BLOCKED, controls=False),
    "present_beats_refused": _view("Adapter: USB adapter", controls=True),
}


@pytest.mark.parametrize(
    "case_id,status,services,onboard,refused", CARD_CASES, ids=[c[0] for c in CARD_CASES])
def test_the_card_view(case_id, status, services, onboard, refused):
    assert bluetooth_card_view(
        status, services_enabled=services, onboard_enabled=onboard,
        onboard_refused=refused) == _EXPECTED[case_id]


_KEYS = {
    "adapter_text", "controls_enabled", "onboard_checked", "onboard_locked",
    "onboard_help", "paired_text", "forget_visible", "discoverable_on", "bt_input_text",
}


@pytest.mark.parametrize("status", [None, dict(CARD_CASES[8][1])], ids=["none", "full"])
def test_the_keys_are_fixed_and_json_ready(status):
    view = bluetooth_card_view(
        status, services_enabled=True, onboard_enabled=False, onboard_refused=None)
    assert set(view) == _KEYS
    assert json.loads(json.dumps(view)) == view


@pytest.mark.parametrize(
    "case_id,status,services,onboard,refused", CARD_CASES, ids=[c[0] for c in CARD_CASES])
def test_the_view_does_not_change_its_input(case_id, status, services, onboard, refused):
    before = copy.deepcopy(status)
    bluetooth_card_view(
        status, services_enabled=services, onboard_enabled=onboard, onboard_refused=refused)
    assert status == before


def test_every_refusal_reason_has_a_sentence():
    reasons = [
        getattr(autostream_bluetooth_facts, name)
        for name in dir(autostream_bluetooth_facts) if name.startswith("ONBOARD_REFUSED_")
    ]
    assert ONBOARD_REFUSED_POWER_BOARD in reasons
    for reason in reasons:
        sentence = onboard_refused_text(reason)
        assert isinstance(sentence, str) and sentence
    assert onboard_refused_text(ONBOARD_REFUSED_POWER_BOARD) == BLUETOOTH_ENABLE_REFUSED_TEXT


def test_the_refusal_texts_are_the_owners():
    assert BLUETOOTH_ENABLE_REFUSED_TEXT == (
        "This board's built-in Bluetooth radio can't play audio reliably. "
        "Plug in a USB Bluetooth adapter.")
    view = bluetooth_card_view(
        {"adapter_present": False, "adapter_refused": ADAPTER_REFUSED_MINI_UART},
        services_enabled=True, onboard_enabled=False, onboard_refused=None)
    assert view["adapter_text"] == (
        "Adapter: Built-in radio can't be used on this board. Plug in a USB adapter.")


def test_a_blocked_adapter_says_it_is_not_ready():
    view = bluetooth_card_view(
        {"adapter_present": False, "adapter_blocked": True},
        services_enabled=True, onboard_enabled=False, onboard_refused=None)
    assert view["adapter_text"] == "Adapter: Not ready, retrying"
    assert view["controls_enabled"] is False
