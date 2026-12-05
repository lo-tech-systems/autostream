"""autostream_bluetooth_presentation.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

Presentation strings and the Bluetooth card's view for input 3. Pure: no
I/O, no dependency on the socket client. The Setup page's server render
and the status endpoint's ``ui`` object both come from
``bluetooth_card_view``; the page's script shows that object as given.
Callers import from this module, not through the socket client.
"""

from __future__ import annotations

from typing import Optional

from autostream_bluetooth_facts import ONBOARD_REFUSED_POWER_BOARD
from autostream_bluetooth_protocol import ADAPTER_REFUSED_MINI_UART

# What the web UI says when the daemon replied busy: it did not finish the
# request in time, and the next status shows whether it took effect.
BLUETOOTH_BUSY_TEXT = "Bluetooth is still working. Check again in a moment."

# Why Bluetooth will not use this board's radio: the reply to turning
# Bluetooth on where every adapter is a radio on the mini UART, and the
# onboard switch's note where the board refuses the radio.
BLUETOOTH_ENABLE_REFUSED_TEXT = (
    "This board's built-in Bluetooth radio can't play audio reliably. "
    "Plug in a USB Bluetooth adapter."
)


def _format_sample_rate_khz(sample_rate) -> Optional[str]:
    """Render a Hz integer as '44.1 kHz' / '48 kHz' (one decimal only when
    the kHz value is non-integer), or None when *sample_rate* isn't a
    positive number."""
    if not isinstance(sample_rate, (int, float)) or isinstance(sample_rate, bool) or sample_rate <= 0:
        return None
    khz = sample_rate / 1000.0
    if khz == int(khz):
        return f"{int(khz)} kHz"
    return f"{khz:.1f} kHz"


def _codec_rate_suffix(status: Optional[dict]) -> str:
    """' <CODEC> <rate>' (leading space) when *status* carries codec/rate
    fields, else ''. Setup-card-only formatting helper -- never call this
    for home-page-facing text (see module docstring)."""
    if not isinstance(status, dict):
        return ""
    codec = str(status.get("codec") or "").strip()
    rate_text = _format_sample_rate_khz(status.get("sample_rate"))
    parts = [p for p in (codec, rate_text) if p]
    return f" {' '.join(parts)}" if parts else ""


def bluetooth_paired_row_text(status: Optional[dict]) -> str:
    """Card 'Paired' row text: '<name> · Connected/Not Connected', or 'No device paired'.

    When connected and *status* carries ``codec``/``sample_rate``, appends
    the negotiated format, e.g. 'Turntable · Connected - SBC 44.1 kHz'.
    Purely additive: absent fields leave the text unchanged from before this
    existed.
    """
    paired = status.get("paired") if isinstance(status, dict) else None
    if not isinstance(paired, dict) or not str(paired.get("name") or "").strip():
        return "No device paired"
    name = str(paired.get("name")).strip()
    link = str(status.get("link") or "disconnected") if isinstance(status, dict) else "disconnected"
    if link == "connected":
        suffix = _codec_rate_suffix(status)
        format_note = f" -{suffix}" if suffix else ""
        return f"{name} · Connected{format_note}"
    return f"{name} · Not Connected"


def bluetooth_input_fragment_text(status: Optional[dict]) -> str:
    """Input-card Bluetooth fragment: the paired device's name when linked, else 'Not Connected'.

    Used as the middle segment of an input card's 'Bluetooth · <X> · <gain>'
    summary, in place of the ALSA card name and turntable flag a non-Bluetooth
    input would show there.
    """
    link = str(status.get("link") or "disconnected") if isinstance(status, dict) else "disconnected"
    if link != "connected":
        return "Not Connected"
    paired = status.get("paired") if isinstance(status, dict) else None
    name = str(paired.get("name") or "").strip() if isinstance(paired, dict) else ""
    return name or "Connected"


# Input 3's adapter row. A present adapter is named by its kind; without
# one the row says how to get one, leaving out the onboard radio where the
# board refuses it.
_ADAPTER_ROW = "Adapter: "
_ADAPTER_KIND_TEXT = {"usb": "USB adapter", "onboard": "Onboard"}
_ADAPTER_OTHER_TEXT = "Detected"
_NO_ADAPTER_TEXT = (
    "No Bluetooth adapter found \u2014 plug in a USB adapter, or enable the onboard device below."
)
_NO_ADAPTER_REFUSED_TEXT = "No Bluetooth adapter found \u2014 plug in a USB adapter."
# An adapter BlueZ has but the daemon could not put to use; it retries.
_ADAPTER_BLOCKED_TEXT = "Not ready, retrying"
# The daemon's reasons for using none of the adapters BlueZ has.
_ADAPTER_REFUSED_TEXT = {
    ADAPTER_REFUSED_MINI_UART: "Built-in radio can't be used on this board. Plug in a USB adapter.",
}

# The onboard switch's help: why the board refuses the radio, by the reason
# onboard_radio_refused gives, or else the advice to use a USB adapter.
_ONBOARD_REFUSED_TEXT = {
    ONBOARD_REFUSED_POWER_BOARD: BLUETOOTH_ENABLE_REFUSED_TEXT,
}
_ONBOARD_RESTART_NOTE = "Changing this restarts the appliance."
_ONBOARD_ADVICE = (
    "A USB Bluetooth adapter is strongly recommended: Bluetooth audio can break up on the "
    "onboard radio while streaming over Wi-Fi. " + _ONBOARD_RESTART_NOTE
)


def onboard_refused_text(reason: str) -> str:
    """The sentence for a reason ``onboard_radio_refused`` gives."""
    return _ONBOARD_REFUSED_TEXT[reason]


def _adapter_text(status: dict, onboard_refused: Optional[str]) -> str:
    """The adapter row: a present adapter by its kind, else a blocked one as
    not ready, else why the daemon uses none, else how to get one."""
    if status.get("adapter_present"):
        kind = str(status.get("adapter_kind") or "")
        return _ADAPTER_ROW + _ADAPTER_KIND_TEXT.get(kind, _ADAPTER_OTHER_TEXT)
    if status.get("adapter_blocked"):
        return _ADAPTER_ROW + _ADAPTER_BLOCKED_TEXT
    reason = status.get("adapter_refused")
    refused = _ADAPTER_REFUSED_TEXT.get(reason) if isinstance(reason, str) else None
    if refused:
        return _ADAPTER_ROW + refused
    return _ADAPTER_ROW + (_NO_ADAPTER_REFUSED_TEXT if onboard_refused else _NO_ADAPTER_TEXT)


def _onboard_help(onboard_refused: Optional[str]) -> str:
    if onboard_refused:
        return f"{onboard_refused_text(onboard_refused)} {_ONBOARD_RESTART_NOTE}"
    return _ONBOARD_ADVICE


def bluetooth_card_view(
    status: Optional[dict], *, services_enabled: bool, onboard_enabled: bool,
    onboard_refused: Optional[str],
) -> dict:
    """Every text and switch state of input 3's Bluetooth rows.

    *status* is the daemon's status, or None when it does not answer; the
    rest are the board facts: whether the Bluetooth services are enabled,
    whether the onboard radio is in use, and why it may not be (a reason
    from ``onboard_radio_refused``, or None). ``discoverable_on`` is None
    without a status, so the page's script leaves the switch as it is.
    """
    known = status if isinstance(status, dict) else {}
    return {
        "adapter_text": _adapter_text(known, onboard_refused),
        "controls_enabled": bool(known.get("adapter_present")),
        "onboard_checked": bool(onboard_enabled),
        # Where the board refuses the onboard radio it can only be turned off.
        "onboard_locked": bool(
            not services_enabled or (onboard_refused and not onboard_enabled)),
        "onboard_help": _onboard_help(onboard_refused),
        "paired_text": bluetooth_paired_row_text(status),
        "forget_visible": bool(known.get("paired")),
        "discoverable_on": (known.get("always_discoverable") is True) if isinstance(status, dict) else None,
        "bt_input_text": bluetooth_input_fragment_text(status),
    }
