"""dial_pin_text.py: the words of the PIN keypad.

Pure data and one small function: what the keypad says while a PIN is on
its way, during a rate-limit wait, after a speaker request was refused, and
at each step of setting or changing the dial's own PIN.
The core words its PIN prompt from here (dial_core_state.pin_prompt) and the
HD page is sent the wait's wording, so every keypad says the same. It imports
nothing.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

# What the small screen's keypad asks for, above the boxes.
PIN_SPEAKER_INSTRUCTION = "Enter the PIN shown on the TV"

# What a keypad says while a PIN it sent is on its way.
PIN_BUSY_TEXT = "Pairing..."

# The line under the boxes during a rate-limit wait; {seconds} is the whole
# seconds left.
PIN_WAIT_TEXT = "Wait {seconds} seconds before retry"

PIN_WRONG_TEXT = "That PIN was not accepted. Try again."
PIN_WRONG_NEW_TEXT = "That PIN was not accepted. A new PIN is showing on the TV."

# What a rejected speaker request says under the boxes, by the reply's error.
PIN_FAILURES = {
    "pin_invalid": PIN_WRONG_TEXT,
    "invalid_pin": PIN_WRONG_TEXT,
    "pin_invalid_new": PIN_WRONG_NEW_TEXT,
    "pin_claimed": "Someone is entering a PIN for that speaker.",
    "busy": "The speaker is busy. Try the PIN again in a moment.",
    "output_in_use": "That speaker is in use by another appliance.",
    "encoder_capacity": "The appliance cannot encode another stream.",
    "unreachable": "The appliance did not answer.",
    "backend_error": "The appliance could not do that.",
    "dial_not_authorized": "This dial is not allowed on that appliance.",
}
# Any other refusal.
PIN_FAILURE_OTHER = "That did not work."

# The keypad's own reasons for being: a PIN wanted, and a wait (which has its
# own line). They say nothing under the boxes.
PIN_SILENT_ERRORS = frozenset({"pin_required", "rate_limited"})


# The dial's own PIN, set or changed on the small screen's keypad: the titles,
# the instruction for each step, the lines under the boxes, and what shows for
# a moment before it closes.
# One short title for setting and changing alike: the keypad card is narrow.
DIAL_PIN_SET_TITLE = "PIN"
DIAL_PIN_CHANGE_TITLE = "PIN"
DIAL_PIN_CURRENT_INSTRUCTION = "Enter the current PIN"
DIAL_PIN_NEW_INSTRUCTION = "Enter a new PIN"
DIAL_PIN_CONFIRM_INSTRUCTION = "Enter it again"
DIAL_PIN_WRONG_TEXT = "Wrong PIN"
DIAL_PIN_MISMATCH_TEXT = "PINs did not match"
DIAL_PIN_WEB_UI_TEXT = "Change this PIN in the web UI"
# The card that ends setting or changing the PIN, with its one Done button.
DIAL_PIN_CHANGED_TEXT = "PIN changed successfully"
DIAL_PIN_SET_DONE_TEXT = "PIN set successfully"
DIAL_PIN_SAVE_FAILED_TEXT = "Could not change the PIN"
DIAL_PIN_SAVE_FAILED_DETAIL = "The new PIN could not be saved, so the PIN is as it was."
DIAL_PIN_DONE_TEXT = "Done"


def pin_wait_line(seconds: int) -> str:
    """The line under the boxes with *seconds* of a wait left."""
    return PIN_WAIT_TEXT.format(seconds=seconds)
