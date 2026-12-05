#!/usr/bin/env python3
"""webui/browser/setup/cards_bluetooth.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

Input 3's Bluetooth rows and audio buffer on the Setup page, the Bluetooth
gates and text helpers the input cards read, and the SD card health rows.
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
from autostream_bluetooth_presentation import (
    bluetooth_input_fragment_text,
    bluetooth_paired_row_text,
)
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
from autostream_sysutils import SDCARD_HEALTH_METHODS, get_effective_memory_info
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


def _bluetooth_paired_row_text(bt_status: Optional[dict]) -> str:
    """Card 'Paired' row text -- delegates to the single shared implementation."""
    try:
        return bluetooth_paired_row_text(bt_status)
    except Exception:
        return "No device paired"


def _bluetooth_input_fragment_text(bt_status: Optional[dict]) -> str:
    """Input-card Bluetooth fragment text -- delegates to the single shared implementation."""
    try:
        return bluetooth_input_fragment_text(bt_status)
    except Exception:
        return "Not Connected"


def _bluetooth_onboard_refused(config_text: Optional[str] = None) -> Optional[str]:
    """Why the onboard radio may not be enabled on this board, or None."""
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
    """Shared Bluetooth state used by the input cards and the Bluetooth JS
    blocks. Returns a dict rather than a dataclass to
    keep this a pure mechanical relocation of the original locals."""
    bt_enabled = _bluetooth_installed()
    bt_status = _bluetooth_status_from_state(state) if bt_enabled else None
    bt_paired = bool(bt_status and bt_status.get("paired"))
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
    bt_always_discoverable = bool(isinstance(bt_status, dict)
                                  and bt_status.get("always_discoverable") is True)
    bt_paired_row_text = _bluetooth_paired_row_text(bt_status)
    bt_memory_note = _bluetooth_memory_note() if bt_enabled else ""
    return {
        "bt_memory_note": bt_memory_note,
        "bt_enabled": bt_enabled,
        "bt_status": bt_status,
        "bt_paired": bt_paired,
        "bt_services_on": bt_services_on,
        "bt_onboard_on": bt_onboard_on,
        "bt_onboard_refused": bt_onboard_refused,
        "bt_buffer_ms": bt_buffer_ms,
        "bt_always_discoverable": bt_always_discoverable,
        "bt_paired_row_text": bt_paired_row_text,
    }


def _date_only(stamp) -> str:
    """The YYYY-MM-DD part of an ISO timestamp, or the text as given when it
    does not start with a date."""
    text = str(stamp or "").strip()
    if len(text) >= 10 and text[4] == "-" and text[7] == "-" and text[:4].isdigit():
        return text[:10]
    return text or "unknown"


def _sdcard_health_status_line(sd_health: dict) -> str:
    if not sd_health.get("tool_present"):
        return "Tool not installed"
    if not sd_health.get("timer_enabled"):
        return "Not monitored"
    percent = sd_health.get("health_percent")
    if sd_health.get("check") == "passed" and percent is not None:
        when = _date_only(sd_health.get("last_sampled_at") or sd_health.get("at"))
        return f"Monitored, {percent} % endurance remaining, last checked {when}"
    return "Not monitored"


def _sdcard_health_card_line(sd_health: dict) -> str:
    card = sd_health.get("card") or {}
    name = str(card.get("name") or "").strip()
    manfid = card.get("manfid")
    if not name or manfid is None:
        return "support unknown"
    line = f"{name}, manufacturer 0x{manfid:02x}"
    if card.get("likely_supported"):
        line += ", likely supported"
    return line


def _setup_sdcard_health_row_html(sd_health: dict) -> str:
    """SD card health monitoring row in the System card."""
    tool_present = bool(sd_health.get("tool_present"))
    timer_enabled = bool(sd_health.get("timer_enabled"))
    method = str(sd_health.get("method") or "auto")
    if method not in SDCARD_HEALTH_METHODS:
        method = "auto"

    status_line = html.escape(_sdcard_health_status_line(sd_health))
    card_line = html.escape(_sdcard_health_card_line(sd_health))

    method_options = "".join(
        f'<option value="{m}"{" selected" if m == method else ""}>{m}</option>'
        for m in sorted(SDCARD_HEALTH_METHODS)
    )
    controls_disabled = "" if tool_present else " disabled"
    button_label = "Disable" if timer_enabled else "Enable"
    button_onclick = "sdHealthDisable()" if timer_enabled else "showSdHealthModal()"

    return f"""
      <div id="sdHealthRow" style="margin-top:1.25rem;padding-top:1rem;border-top:1px solid var(--color-border-nav);">
        <p style="margin:0 0 0.35rem;font-weight:600;">SD card health monitoring</p>
        <p id="sdHealthStatusLine" style="margin:0 0 0.35rem;">{status_line}</p>
        <p id="sdHealthCardLine" style="margin:0 0 0.5rem;font-size:0.8rem;color:#888;">{card_line}</p>
        <div style="display:flex;align-items:center;gap:0.5rem;">
          <select id="sdHealthMethod"{" disabled" if timer_enabled or not tool_present else ""}>
            {method_options}
          </select>
          <button type="button" id="sdHealthActionBtn" class="pill-btn small" style="flex:0 0 auto;"{controls_disabled}
            onclick="{button_onclick}">{button_label}</button>
        </div>
      </div>"""


def _bluetooth_rows_html(ctx: context.SetupCtx) -> str:
    """Input 3's Bluetooth rows, where a wired input has its device select:
    the adapter, the onboard radio switch, the paired device with Forget,
    the always-discoverable switch, and Pair a device."""
    bt_status = ctx.bt_status
    _bt_adapter_present = bool(bt_status and bt_status.get("adapter_present"))
    _bt_adapter_kind = str((bt_status or {}).get("adapter_kind") or "") if bt_status else ""
    if not _bt_adapter_present and ctx.bt_onboard_refused:
        _bt_adapter_text = "No Bluetooth adapter found — plug in a USB adapter."
    elif not _bt_adapter_present:
        _bt_adapter_text = "No Bluetooth adapter found — plug in a USB adapter, or enable the onboard device below."
    elif _bt_adapter_kind == "usb":
        _bt_adapter_text = "USB adapter"
    elif _bt_adapter_kind == "onboard":
        _bt_adapter_text = "Onboard"
    else:
        _bt_adapter_text = "Detected"
    _bt_no_adapter_grey = "" if _bt_adapter_present else "opacity:0.4;pointer-events:none;"
    # On a board that refuses the onboard radio the switch can only be used
    # to turn it off, so it is disabled unless the radio is on already.
    _bt_onboard_locked = not ctx.bt_services_on or (bool(ctx.bt_onboard_refused) and not ctx.bt_onboard_on)
    _bt_onboard_disabled_attr = " disabled" if _bt_onboard_locked else ""
    if ctx.bt_onboard_refused:
        _bt_onboard_help = f"{ctx.bt_onboard_refused} Changing this restarts the appliance."
    else:
        _bt_onboard_help = (
            "A USB Bluetooth adapter is strongly recommended: Bluetooth audio can break up on the "
            "onboard radio while streaming over Wi-Fi. Changing this restarts the appliance."
        )
    _bt_forget_style = "" if ctx.bt_paired else "display:none;"
    return f"""
            <p id="btAdapterRow" style="margin:0.5rem 0;font-size:0.9rem;">Adapter: {html.escape(_bt_adapter_text)}</p>
            <div style="display:flex;align-items:center;gap:.75rem;margin-top:.5rem;">
              <label class="output-toggle" style="margin:0;">
                <input type="checkbox" id="btOnboardToggle"{' checked' if ctx.bt_onboard_on else ''}{_bt_onboard_disabled_attr}
                  onchange="btOnboardToggleChanged(this.checked)">
                <span class="switch"></span>
              </label>
              <span>Use onboard bluetooth device</span>
            </div>
            <div id="btOnboardHelp" style="font-size:0.75rem;color:#888;margin-top:0.25rem;">
              {html.escape(_bt_onboard_help)}
            </div>
            <div id="btAdapterGatedRow" style="margin:0.75rem 0;{_bt_no_adapter_grey}">
              <p id="btPairedRow" style="margin:0 0 0.5rem;">{html.escape(ctx.bt_paired_row_text)}</p>
              <button type="button" id="btnBtForget" class="pill-btn small" style="width:100%;{_bt_forget_style}"
                onclick="btForgetFromCard()">Forget</button>
              <div style="display:flex;align-items:center;gap:.75rem;margin-top:.75rem;">
                <label class="output-toggle" style="margin:0;">
                  <input type="checkbox" id="btAlwaysDiscoverableToggle"{' checked' if ctx.bt_always_discoverable else ''}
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
