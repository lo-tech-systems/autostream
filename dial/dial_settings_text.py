"""dial_settings_text.py: the words of the small screen's settings menu and
its cards.

Pure data and two small functions: the menu's title and rows, the software
update card's lines for each state of the core's update check, the
confirmations, and what a refused update start says. All of it must fit the
round-button panels without truncation. It imports nothing.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

SETTINGS_TITLE = "Settings"

# The menu's rows.
SETTINGS_INFO_TEXT = "Info"
SETTINGS_UPDATE_TEXT = "Software update"
SETTINGS_PIN_TEXT = "Change or set PIN"
SETTINGS_WIFI_SETUP_TEXT = "Wi-Fi setup"
SETTINGS_RESTART_TEXT = "Restart"

# The software update card: its title, the status line for each state of the
# core's update check (by its state name; the available one names the
# version), and its one wide button.
UPDATE_CARD_TITLE = SETTINGS_UPDATE_TEXT
UPDATE_STATUS_TEXT = {
    "checking": "Checking...",
    "up_to_date": "Up to date",
    "failed": "Could not check",
}
UPDATE_AVAILABLE_TEXT = "{version} is available"
UPDATE_CHECK_BUTTON_TEXT = "Check for update"
UPDATE_TO_BUTTON_TEXT = "Update to {version}"
UPDATE_STARTING_TEXT = "Starting the update..."

# The update's confirmation, on the same card.
UPDATE_CONFIRM_TITLE = "Update this dial?"
UPDATE_CONFIRM_TEXT = "It will restart when the update is done."
UPDATE_CONFIRM_BUTTON_TEXT = "Update"

# The restart's confirmation card; its button is the warning cards' Restart.
RESTART_CONFIRM_TITLE = "Restart this dial?"

# The Wi-Fi setup status, shown whenever the dial's setup hotspot is up. The
# message names the hotspot and the line under it says what to do; the
# recovery variant says instead that the dial is still looking for its saved
# network. Kept short: the round tiers allow two lines for each.
WIFI_SETUP_TITLE = "Wi-Fi setup"
WIFI_SETUP_MESSAGE = "Connect to {ssid}"
WIFI_SETUP_MESSAGE_NO_NAME = "Connect to the dial's hotspot"
WIFI_SETUP_DETAIL = "Use your phone to choose a network."
WIFI_SETUP_RECOVERY_DETAIL = "Looking for the saved network. Restart if stuck."

# The Wi-Fi setup confirmation card: one question over its title and message
# (the round card wraps each to two lines at most), and what the message says
# while the request is on its way, when the watcher is busy and when it fails.
WIFI_SETUP_CONFIRM_TITLE = "Switch to Wi-Fi setup mode"
WIFI_SETUP_CONFIRM_TEXT = "to change network?"
WIFI_SETUP_CONTINUE_TEXT = "Continue"
WIFI_SETUP_STARTING_TEXT = "Starting Wi-Fi setup..."
WIFI_SETUP_BUSY_TEXT = "Network busy. Try again in a moment."
WIFI_SETUP_FAILED_TEXT = "Could not start Wi-Fi setup."
# The setup status after Cancel: while the dial rejoins its saved network, and
# when it could not (the hotspot stays up).
WIFI_SETUP_RECONNECTING_TEXT = "Reconnecting to your Wi-Fi..."
WIFI_SETUP_RECONNECT_FAILED_TEXT = "Could not reconnect to the saved network."

# What a refused update start says on the card, by the core's reason.
UPDATE_REFUSED_TEXT = {
    "in_progress": "An update is already running",
    "cooldown": "Try again in a moment",
}
UPDATE_REFUSED_OTHER = "Could not start the update"


def wifi_setup_message(ssid: str) -> str:
    """The setup status's message: connect to the hotspot *ssid* names, or
    the same without a name while the hotspot's is not known."""
    return WIFI_SETUP_MESSAGE.format(ssid=ssid) if ssid else WIFI_SETUP_MESSAGE_NO_NAME


def update_version_line(installed: str, channel: str) -> str:
    """The installed version and channel ("Version 0.8.0, stable"), or ""
    before a check has said what is installed."""
    if not installed:
        return ""
    return f"Version {installed}, {channel}" if channel else f"Version {installed}"


def update_refused_line(reason: str) -> str:
    """The line a refused update start shows, by the core's reason."""
    return UPDATE_REFUSED_TEXT.get(reason, UPDATE_REFUSED_OTHER)
