#!/usr/bin/env python3
"""webui/browser/setup/cards_bluetooth.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

Input 3's Bluetooth rows and audio buffer on the Setup page, and the Bluetooth
gates and text helpers the input cards read.
"""

from __future__ import annotations

import html
from typing import Optional

from autostream_bluetooth_facts import (
    bluetooth_installed,
    bluetooth_onboard_enabled,
    bluetooth_services_enabled,
    onboard_radio_refused,
    read_boot_config,
)
from autostream_bluetooth_presentation import bluetooth_card_view
from autostream_bluetooth_protocol import (
    DEFAULT_BUFFER_MS,
    DEVICE_CONFIRMING,
    DEVICE_FOUND,
    DEVICE_PAIRED,
    DEVICE_PROVISIONAL,
    ERR_BUSY,
    MAX_BUFFER_MS,
    MIN_BUFFER_MS,
    REASON_ADAPTER_LOST,
    REASON_CANCEL,
    REASON_FORGET,
    REASON_LIMIT,
    REASON_NO_HEARTBEAT,
    REASON_PAIRED,
    WINDOW_ADOPTING,
    WINDOW_CLOSING,
    WINDOW_IDLE,
    WINDOW_OPEN,
)
from autostream_config import BLUETOOTH_INPUT_INDEX
from autostream_sysutils import get_effective_memory_info
from webui.common import settings_card_html
from webui.session_state import WebUIState
from webui.browser.setup import context


# -----------------------------------------------------------------------------
# Bluetooth input — Setup page surface (Input 3's card rows and the pairing
# modal).
#
# Three independent gates:
#   - installed:        the Bluetooth-input subsystem's unit file exists.
#                        Input 3's card and the pairing modal exist only
#                        then, whether or not the service itself is enabled.
#   - services_enabled:  the systemd unit is enabled/running (input 3's
#                        enable); the onboard switch needs it.
#   - onboard_enabled:   the onboard radio (vs. a USB adapter) is in use.
#
# Each lookup is guarded: if a check raises, the page renders its safe
# default (not installed, off, no reason) instead of failing.
# -----------------------------------------------------------------------------

# The buffer stepper's step; a value off this grid (set before the stepper)
# steps to the grid line in the button's direction.
BLUETOOTH_BUFFER_MS_STEP = 50

# The daemon's names the pairing script compares the window's replies
# against, and its busy error: given to the page, so the script does not
# type them.
BLUETOOTH_PAIRING_NAMES = {
    "WINDOW_IDLE": WINDOW_IDLE,
    "WINDOW_OPEN": WINDOW_OPEN,
    "WINDOW_ADOPTING": WINDOW_ADOPTING,
    "WINDOW_CLOSING": WINDOW_CLOSING,
    "DEVICE_FOUND": DEVICE_FOUND,
    "DEVICE_PROVISIONAL": DEVICE_PROVISIONAL,
    "DEVICE_CONFIRMING": DEVICE_CONFIRMING,
    "DEVICE_PAIRED": DEVICE_PAIRED,
    "REASON_PAIRED": REASON_PAIRED,
    "REASON_CANCEL": REASON_CANCEL,
    "REASON_LIMIT": REASON_LIMIT,
    "REASON_NO_HEARTBEAT": REASON_NO_HEARTBEAT,
    "REASON_ADAPTER_LOST": REASON_ADAPTER_LOST,
    "REASON_FORGET": REASON_FORGET,
    "ERR_BUSY": ERR_BUSY,
}

BLUETOOTH_BUFFER_HELP = (
    "This is the delay before you hear the needle drop, and how late the wireless "
    "stream may run before there is a gap. Larger values ride out wireless glitches; "
    "smaller values reduce the delay. A change applies at once, with a moment of silence."
)
BLUETOOTH_ALWAYS_DISCOVERABLE_HELP = (
    "Keeps the appliance visible to Bluetooth devices at all times, not only while the "
    "pairing screen is open. Turn this on if your player only reconnects when it can see "
    "the appliance. Pairing a new device still needs the pairing screen."
)

# Resident memory of bluetoothd, bluealsa and the autostream_bluetooth daemon
# together, measured on a running appliance.
BLUETOOTH_MEMORY_MIB = 40
# A 512 MB board reports about 460 MiB of total memory; anything under this
# gets the memory note.
BLUETOOTH_LOW_MEMORY_TOTAL_MIB = 600


def _bluetooth_installed() -> bool:
    """Whether the optional Bluetooth-input subsystem is installed."""
    try:
        return bool(bluetooth_installed())
    except Exception:
        return False


def _bluetooth_services_enabled() -> bool:
    """Whether the Bluetooth-input systemd unit is enabled/running."""
    try:
        return bool(bluetooth_services_enabled())
    except Exception:
        return False


def _bluetooth_onboard_enabled(config_text: Optional[str] = None) -> bool:
    """Whether the onboard Bluetooth radio (vs. a USB adapter) is in use."""
    try:
        return bool(bluetooth_onboard_enabled(config_text=config_text))
    except Exception:
        return False


def _bluetooth_status_from_state(state: WebUIState) -> Optional[dict]:
    """Fetch the cached Bluetooth status dict from WebUIState, defensively.

    Returns None if the helper is absent or raises -- the caller treats that
    the same as "no Bluetooth device paired / status unknown".
    """
    getter = getattr(state, "get_bluetooth_status", None)
    if not callable(getter):
        return None
    try:
        status = getter()
    except Exception:
        return None
    return status if isinstance(status, dict) else None


# The card's view when building it fails: no daemon status, and every
# board fact at its safe default.
_SAFE_CARD_VIEW = bluetooth_card_view(
    None, services_enabled=False, onboard_enabled=False, onboard_refused=None)


def _bluetooth_card_view(
    status: Optional[dict], *, services_enabled: bool, onboard_enabled: bool,
    onboard_refused: Optional[str],
) -> dict:
    """The card's view of the status and the board facts, or the safe view
    if building it raises."""
    try:
        return bluetooth_card_view(
            status, services_enabled=services_enabled, onboard_enabled=onboard_enabled,
            onboard_refused=onboard_refused,
        )
    except Exception:
        return dict(_SAFE_CARD_VIEW)


def _bluetooth_onboard_refused(config_text: Optional[str] = None) -> Optional[str]:
    """Why the onboard radio may not be enabled on this board, as a reason code,
    or None."""
    try:
        return onboard_radio_refused(config_text=config_text)
    except Exception:
        return None


def _bluetooth_boot_config() -> Optional[str]:
    """The boot config's text for the two onboard checks, or None."""
    try:
        return read_boot_config()
    except Exception:
        return None


def _bluetooth_memory_note() -> str:
    """The note shown before Bluetooth is enabled on a board with 512 MB of
    memory, or "" on a larger board or when the size cannot be read."""
    info = get_effective_memory_info()
    if info is None or info[1] >= BLUETOOTH_LOW_MEMORY_TOTAL_MIB:
        return ""
    return (f"Bluetooth uses about {BLUETOOTH_MEMORY_MIB} MB of memory. "
            "Replay buffer capacity may be reduced on this system.")


def _setup_compute_bluetooth_state(state: WebUIState) -> dict:
    """The Bluetooth facts and the card's view of them, shared by the input
    cards and the page data."""
    bt_enabled = _bluetooth_installed()
    bt_status = _bluetooth_status_from_state(state) if bt_enabled else None
    bt_services_on = _bluetooth_services_enabled() if bt_enabled else False
    bt_boot_config = _bluetooth_boot_config() if bt_enabled else None
    bt_onboard_on = _bluetooth_onboard_enabled(bt_boot_config) if bt_enabled else False
    bt_onboard_refused = _bluetooth_onboard_refused(bt_boot_config) if bt_enabled else None
    bt_buffer_ms = DEFAULT_BUFFER_MS
    try:
        if isinstance(bt_status, dict) and isinstance(bt_status.get("buffer_ms"), int):
            bt_buffer_ms = max(
                MIN_BUFFER_MS, min(MAX_BUFFER_MS, int(bt_status["buffer_ms"]))
            )
    except Exception:
        bt_buffer_ms = DEFAULT_BUFFER_MS
    bt_view = _bluetooth_card_view(
        bt_status, services_enabled=bt_services_on, onboard_enabled=bt_onboard_on,
        onboard_refused=bt_onboard_refused,
    )
    bt_memory_note = _bluetooth_memory_note() if bt_enabled else ""
    return {
        "bt_memory_note": bt_memory_note,
        "bt_enabled": bt_enabled,
        "bt_status": bt_status,
        "bt_services_on": bt_services_on,
        "bt_onboard_on": bt_onboard_on,
        "bt_buffer_ms": bt_buffer_ms,
        "bt_view": bt_view,
    }


def _bluetooth_rows_html(ctx: context.SetupCtx) -> str:
    """Input 3's Bluetooth rows, where a wired input has its device select:
    the adapter, the onboard radio switch, the paired device with Forget,
    the always-discoverable switch, and Pair a device. Every text and state
    comes from the card's view, which the status endpoint also sends."""
    view = ctx.bt_view
    adapter_text = html.escape(view["adapter_text"])
    no_adapter_grey = "" if view["controls_enabled"] else "opacity:0.4;pointer-events:none;"
    onboard_attrs = (" checked" if view["onboard_checked"] else "") + (
        " disabled" if view["onboard_locked"] else "")
    onboard_help = html.escape(view["onboard_help"])
    paired_text = html.escape(view["paired_text"])
    forget_style = "" if view["forget_visible"] else "display:none;"
    discoverable_attr = " checked" if view["discoverable_on"] is True else ""
    return f"""
            <p id="btAdapterRow" style="margin:0.5rem 0;font-size:0.9rem;">{adapter_text}</p>
            <div style="display:flex;align-items:center;gap:.75rem;margin-top:.5rem;">
              <label class="output-toggle" style="margin:0;">
                <input type="checkbox" id="btOnboardToggle"{onboard_attrs}
                  onchange="btOnboardToggleChanged(this.checked)">
                <span class="switch"></span>
              </label>
              <span>Use onboard bluetooth device</span>
            </div>
            <div id="btOnboardHelp" style="font-size:0.75rem;color:#888;margin-top:0.25rem;">
              {onboard_help}
            </div>
            <div id="btAdapterGatedRow" style="margin:0.75rem 0;{no_adapter_grey}">
              <p id="btPairedRow" style="margin:0 0 0.5rem;">{paired_text}</p>
              <button type="button" id="btnBtForget" class="pill-btn small" style="width:100%;{forget_style}"
                onclick="btForgetFromCard()">Forget</button>
              <div style="display:flex;align-items:center;gap:.75rem;margin-top:.75rem;">
                <label class="output-toggle" style="margin:0;">
                  <input type="checkbox" id="btAlwaysDiscoverableToggle"{discoverable_attr}
                    onchange="btAlwaysDiscoverableChanged(this.checked)">
                  <span class="switch"></span>
                </label>
                <span>Always discoverable</span>
              </div>
              <div id="btAlwaysDiscoverableHelp" style="font-size:0.75rem;color:#888;margin-top:0.25rem;">
                {html.escape(BLUETOOTH_ALWAYS_DISCOVERABLE_HELP)}
              </div>
              <button type="button" id="btnBtPairNew" class="pill-btn small" style="width:100%;margin-top:0.5rem;"
                onclick="openBtPairingModal()">Pair a device&hellip;</button>
            </div>"""


def _bluetooth_buffer_card_html(ctx: context.SetupCtx) -> str:
    """Input 3's Bluetooth audio buffer, after its gain and equaliser card.
    Shown with the rest of the input's settings while it is enabled."""
    v = ctx.bt_buffer_ms
    step = BLUETOOTH_BUFFER_MS_STEP
    down = " disabled" if v <= MIN_BUFFER_MS else ""
    up = " disabled" if v >= MAX_BUFFER_MS else ""
    inner_html = f"""
          <input type="hidden" name="bluetooth_present" value="1">
          <div id="btBufferWrap">
            <div class="slider-header">
              <span>Bluetooth Audio Buffer:</span>
            </div>
            <div class="value-stepper value-stepper-ends" id="btBufferStepper" role="group" aria-label="Bluetooth Audio Buffer"
                 data-min="{MIN_BUFFER_MS}" data-max="{MAX_BUFFER_MS}"
                 data-default="{DEFAULT_BUFFER_MS}">
              <button type="button" class="pill-btn" data-step="-{step}" aria-label="{step} ms less"
                onclick="btBufferStep(-{step})"{down}>&minus;{step}</button>
              <div class="value-stepper-value" aria-live="polite"><span id="btBufferVal"
                   data-ms="{v}">{v}</span><span class="unit">ms</span></div>
              <button type="button" class="pill-btn" data-step="{step}" aria-label="{step} ms more"
                onclick="btBufferStep({step})"{up}>+{step}</button>
            </div>
            <div class="helptext">{html.escape(BLUETOOTH_BUFFER_HELP)}</div>
          </div>
        """
    enabled = ctx.parsed.audio_enabled(BLUETOOTH_INPUT_INDEX)
    return (
        f'<div id="audio{BLUETOOTH_INPUT_INDEX}_buffer_card" style="display:{"block" if enabled else "none"};">'
        + settings_card_html(inner_html)
        + "</div>"
    )
