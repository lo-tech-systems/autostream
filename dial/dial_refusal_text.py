"""dial_refusal_text.py: what a refused request says on the HD page.

Pure data: one sentence for each reason the dial itself, or its link to an
appliance, can refuse a request with (an appliance's own refusals read from
the shared texts on the page). A reason the small screen already words says
it the same way here: the keypad's failures (dial_pin_text) and the update
and Wi-Fi setup refusals (dial_settings_text).

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from dial_pin_text import PIN_FAILURES
from dial_settings_text import (
    UPDATE_REFUSED_OTHER,
    UPDATE_REFUSED_TEXT,
    WIFI_SETUP_BUSY_TEXT,
    WIFI_SETUP_FAILED_TEXT,
)

DIAL_REFUSAL_TEXT = {
    "unknown_appliance": "That appliance is no longer there.",
    "wrong_state": "Not possible right now.",
    "no_record": "There is nothing to do that with.",
    "local_only": "That can only be done on the dial's own screen.",
    "unreachable": PIN_FAILURES["unreachable"],
    "timeout": "The appliance did not answer in time.",
    "bad_reply": "The appliance's answer could not be read.",
    "backoff": "The appliance is not answering. The dial keeps trying.",
    "protocol_mismatch": "That appliance needs an update.",
    "dial_not_authorized": PIN_FAILURES["dial_not_authorized"],
    "no_answer": "The dial did not answer in time.",
    # A refused start of the dial's own update
    "in_progress": UPDATE_REFUSED_TEXT["in_progress"],
    "cooldown": UPDATE_REFUSED_TEXT["cooldown"],
    "scheduler_failed": UPDATE_REFUSED_OTHER,
    # A refused start of Wi-Fi setup
    "network_busy": WIFI_SETUP_BUSY_TEXT,
    "wifi_setup_failed": WIFI_SETUP_FAILED_TEXT,
}
