"""dial_display_pin.py — DialDisplay's PIN keypad: one keypad screen and the
purposes it serves.

A mixin, not a collaborator: these methods share the manager's lock and
state by design, so they stay methods of the one DialDisplay object
(dial_display.py), grouped here to keep each file to one concern. They
read and write these manager fields, all set up in DialDisplay.__init__:

    _compositor, _core, _current_base_image, _output_detail, _outputs,
    _overlay_signal, _pin, _pin_dismissed, _pin_request, _pin_service,
    _pin_shown, _screen, _screen_request

The keypad is the same whatever it is for: its frame, card, touch zones and
key handling. A purpose (a row of _PIN_PURPOSES) supplies only what differs:
its steps and the instruction each one shows, the check that lets it open,
what the keypad shows for it at a moment (a PinReading: the title, the key
its typed digits belong to, whether something is on its way or a wait runs,
the line under the boxes and whether OK may be used), what OK does at each
step (a PinNext: the step that follows, digits held for it and its line)
and what X does.

The speaker's PIN is a single step whose OK sends the PIN on the core's
request lane. The dial's own PIN (set when there is none, changed when there
is) steps through the current PIN, a new one and the new one again, by one
table of (step, outcome) to next step, and calls the dial PIN service
(dial_pin_service) for the check and the change.

The digits typed live only in the keypad's state (PinScreenState), are
never logged, and go with it when the keypad closes.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import time
from typing import Callable, NamedTuple

from dial_core_state import PIN_LENGTH, pin_prompt
from dial_display_controls import DEADLINE_PAD_S
from dial_display_state import (
    PIN_DIAL_CHANGE,
    PIN_DIAL_SET,
    PIN_SPEAKER,
    SETTINGS_PIN_CHANGED,
    SETTINGS_PIN_FAILED,
    SETTINGS_PIN_SET,
    OutputDetailState,
    PinScreenState,
    pin_digits,
    pin_typed,
)
from dial_display_support import SETTINGS_CARD_TIMEOUT_SECONDS
from dial_display_views import PinViewState
from dial_pin_service import PANEL, VERIFY_OK, VERIFY_WAIT, VERIFY_WRONG
from dial_pin_text import (
    DIAL_PIN_CHANGE_TITLE,
    DIAL_PIN_CONFIRM_INSTRUCTION,
    DIAL_PIN_CURRENT_INSTRUCTION,
    DIAL_PIN_MISMATCH_TEXT,
    DIAL_PIN_NEW_INSTRUCTION,
    DIAL_PIN_SET_TITLE,
    DIAL_PIN_WEB_UI_TEXT,
    DIAL_PIN_WRONG_TEXT,
    PIN_BUSY_TEXT,
    PIN_SPEAKER_INSTRUCTION,
    pin_wait_line,
)
from dial_touch_layout import PIN_OK_KEY


class PinReading(NamedTuple):
    """What a purpose says the keypad shows at one moment."""
    key: str                  # what typed digits belong to; a new key starts the boxes empty
    title: str                # the header's title
    busy: bool                # something OK sent is on its way, or the purpose is done: the keys rest
    wait_s: int               # whole seconds of a wait left (the keys rest), else 0
    line: str                 # the line under the boxes, or ""
    failed: bool              # the line says why something was refused
    wake_at: "float | None"   # when the reading next changes on its own (monotonic), or None
    subject: object           # the purpose's own record, handed back to its submit and dismiss
    can_submit: bool = True   # OK may be used once the boxes are full


class PinNext(NamedTuple):
    """What OK leads to: the step that follows, the digits held for it
    (never logged), and the line it shows ("" for none)."""
    step: str
    held: str = ""
    note: str = ""


class PinPurpose(NamedTuple):
    """One thing the keypad is for. Each callable takes the display first.
    steps maps each step to its instruction, the first being where the
    keypad opens; opens (under the lock, with the first reading) says
    whether it may open and readies what it closes to; read gives the
    PinReading for the keypad's state at a time, or None once there is
    nothing left to answer (the keypad then closes); submit acts on OK with
    the state and the digits and returns a PinNext; dismiss acts on X;
    back_to is the screen the keypad closes to; follows_focus says a cleared
    focus closes it (a speaker's PIN belongs to the focused appliance, the
    dial's own does not)."""
    steps: dict
    opens: Callable
    read: Callable
    submit: Callable
    dismiss: Callable
    back_to: str
    follows_focus: bool = True


def keys_live(reading: PinReading) -> bool:
    """Whether the keys take a tap: nothing on its way and no wait running."""
    return not reading.busy and reading.wait_s == 0


def _face(reading: "PinReading | None"):
    """What a paint of *reading* shows that can change on its own, to tell
    when the keypad is due a repaint (None: it is due to close)."""
    if reading is None:
        return None
    return (reading.key, reading.busy, reading.wait_s, reading.line, reading.failed)


# ---- the speaker's PIN ------------------------------------------------------

def _speaker_prompt(display, now: float):
    """The core's PIN prompt for the outputs request as this view sees it:
    for the focused appliance, and not one this view's X turned away."""
    snap = display._core.snapshot()
    return pin_prompt(snap.outputs_request, snap.focused_id(), display._pin_dismissed, now)


def _speaker_name(display, prompt) -> str:
    """The speaker's name from the outputs the core holds, or ""."""
    held = display._core.snapshot().outputs
    if held is None or held.appliance_id != prompt.appliance_id:
        return ""
    return next((row.name for row in held.rows if row.id == prompt.output_id), "")


def _speaker_read(display, state: PinScreenState, now: float) -> "PinReading | None":
    prompt = _speaker_prompt(display, now)
    if prompt is None:
        return None
    if prompt.wait_s > 0:
        # The wait's line counts down a second at a time.
        wake_at = prompt.wait_until - (prompt.wait_s - 1)
    else:
        wake_at = prompt.until
    return PinReading(
        key=prompt.key, title=_speaker_name(display, prompt), busy=prompt.busy, wait_s=prompt.wait_s,
        line=PIN_BUSY_TEXT if prompt.busy else prompt.line, failed=prompt.failed, wake_at=wake_at,
        subject=prompt,
    )


def _speaker_opens(display, reading: PinReading, now: float) -> bool:
    """Opens over the speakers of the prompt's appliance while the speaker is
    among them, and makes that speaker's page the one the keypad closes to."""
    prompt, outputs = reading.subject, display._outputs
    if outputs is None or outputs.appliance_id != prompt.appliance_id:
        return False
    if not any(row.id == prompt.output_id for row in display._rows_of(outputs)):
        return False
    display._output_detail = OutputDetailState(
        appliance_id=prompt.appliance_id, output_id=prompt.output_id, opened_at=now,
    )
    return True


def _speaker_submit(display, reading: PinReading, state: PinScreenState, digits: str) -> PinNext:
    """Send the PIN on the request lane, as the HD page sends it; its reply
    comes back as the prompt's next outcome."""
    prompt = reading.subject
    display._core.post_intent(
        prompt.appliance_id, "output.pin.submit",
        {"id": prompt.output_id, "pin": digits, "selected": True}, pin_capable=True,
    )
    return PinNext(state.step)


def _speaker_dismiss(display, reading: PinReading) -> None:
    """Turn this request away on this view only (the HD page keeps its own)."""
    display._pin_dismissed = reading.subject.token


# ---- the dial's own PIN -----------------------------------------------------

# The steps: the current PIN (only when one is set), a new one, the new one
# again, and done, when the keypad has handed over to the settings card that
# says what came of it.
_CURRENT = "current"
_NEW = "new"
_CONFIRM = "confirm"
_DONE = "done"

# What an OK at a step came to, beside the service's VERIFY_* for the
# current PIN.
_TYPED = "typed"
_MISMATCH = "mismatch"
_SAVED = "saved"
_NOT_SAVED = "not_saved"

# How long a step waits for an OK before it closes on its own.
_STEP_TIMEOUT_S = SETTINGS_CARD_TIMEOUT_SECONDS


def _check_current(service, state: PinScreenState, digits: str, now: float) -> str:
    """The current PIN (or the factory PIN early after boot), counted under
    the panel's own key."""
    return service.verify(PANEL, digits, now).outcome


def _take_new(service, state: PinScreenState, digits: str, now: float) -> str:
    return _TYPED


def _confirm_new(service, state: PinScreenState, digits: str, now: float) -> str:
    """The new PIN again: a match is saved (a small file, written in place
    as the HTTP thread writes it)."""
    if digits != state.held:
        return _MISMATCH
    return _SAVED if service.set_pin(digits) else _NOT_SAVED


# What OK does at each step: (service, state, digits, now) -> its outcome.
_DIAL_PIN_ACTS = {
    _CURRENT: _check_current,
    _NEW: _take_new,
    _CONFIRM: _confirm_new,
}

# (step, outcome) -> (the next step, the line it shows, whether the digits
# are held for it).
_DIAL_PIN_STEPS = {
    (_CURRENT, VERIFY_OK): (_NEW, "", False),
    (_CURRENT, VERIFY_WRONG): (_CURRENT, DIAL_PIN_WRONG_TEXT, False),
    (_CURRENT, VERIFY_WAIT): (_CURRENT, DIAL_PIN_WRONG_TEXT, False),
    (_NEW, _TYPED): (_CONFIRM, "", True),
    (_CONFIRM, _MISMATCH): (_NEW, DIAL_PIN_MISMATCH_TEXT, False),
    (_CONFIRM, _SAVED): (_DONE, "", False),
    (_CONFIRM, _NOT_SAVED): (_DONE, "", False),
}

# The settings card a save ends on, by purpose and outcome.
_DIAL_PIN_RESULTS = {
    (PIN_DIAL_CHANGE, _SAVED): SETTINGS_PIN_CHANGED,
    (PIN_DIAL_SET, _SAVED): SETTINGS_PIN_SET,
    (PIN_DIAL_CHANGE, _NOT_SAVED): SETTINGS_PIN_FAILED,
    (PIN_DIAL_SET, _NOT_SAVED): SETTINGS_PIN_FAILED,
}


def _dial_reader(title: str) -> Callable:
    """The read of a dial PIN purpose with *title*. Done has nothing left to
    show: the settings card has taken over."""
    def read(display, state: PinScreenState, now: float) -> "PinReading | None":
        service = display._pin_service
        ends = state.stepped_at + _STEP_TIMEOUT_S
        if service is None or now >= ends or state.step == _DONE:
            return None
        wait_s, wake_at, line, can_submit = 0, ends, state.note, True
        if state.step == _CURRENT:
            wait_s, wait_wake = service.wait(PANEL, now)
            if wait_s:
                # The wait's line counts down a second at a time.
                line, wake_at = pin_wait_line(wait_s), min(wait_wake, ends)
            elif not service.panel_can_type():
                # A longer PIN from an older release: this keypad cannot type it.
                line, can_submit = DIAL_PIN_WEB_UI_TEXT, False
        return PinReading(
            key=state.step, title=title, busy=False, wait_s=wait_s, line=line, failed=bool(line),
            wake_at=wake_at, subject=None, can_submit=can_submit,
        )
    return read


def _dial_opens(display, reading: PinReading, now: float) -> bool:
    """Opens over the settings menu, which it closes back to."""
    return True


def _dial_submit(display, reading: PinReading, state: PinScreenState, digits: str) -> PinNext:
    outcome = _DIAL_PIN_ACTS[state.step](display._pin_service, state, digits, time.monotonic())
    step, note, hold = _DIAL_PIN_STEPS[(state.step, outcome)]
    result = _DIAL_PIN_RESULTS.get((state.purpose, outcome))
    if result is not None:
        display._ask_for_settings_card(result)
    return PinNext(step, held=digits if hold else "", note=note)


def _dial_dismiss(display, reading: PinReading) -> None:
    """Nothing to turn away: what was typed goes with the keypad."""


_DIAL_PIN_INSTRUCTIONS = {
    _CURRENT: DIAL_PIN_CURRENT_INSTRUCTION,
    _NEW: DIAL_PIN_NEW_INSTRUCTION,
    _CONFIRM: DIAL_PIN_CONFIRM_INSTRUCTION,
    _DONE: "",
}


_PIN_PURPOSES = {
    PIN_SPEAKER: PinPurpose(
        steps={"pin": PIN_SPEAKER_INSTRUCTION},
        opens=_speaker_opens, read=_speaker_read, submit=_speaker_submit, dismiss=_speaker_dismiss,
        back_to="output",
    ),
    # With a PIN set, from the current PIN; with none, from a new one.
    PIN_DIAL_CHANGE: PinPurpose(
        steps=_DIAL_PIN_INSTRUCTIONS,
        opens=_dial_opens, read=_dial_reader(DIAL_PIN_CHANGE_TITLE),
        submit=_dial_submit, dismiss=_dial_dismiss, back_to="settings", follows_focus=False,
    ),
    PIN_DIAL_SET: PinPurpose(
        steps={step: text for step, text in _DIAL_PIN_INSTRUCTIONS.items() if step != _CURRENT},
        opens=_dial_opens, read=_dial_reader(DIAL_PIN_SET_TITLE),
        submit=_dial_submit, dismiss=_dial_dismiss, back_to="settings", follows_focus=False,
    ),
}


class _PinKeypadMixin:
    # ---------------------------------------------------------------------------
    # 10. The PIN keypad
    #
    # Thread: touch (the taps), repaint (the opener, painter and timer, under self._lock
    # where noted).
    # Owns: _pin, _pin_request, _pin_dismissed, _pin_shown, _pin_service
    #
    # The touch thread is the only one that changes the digits: a tap replaces self._pin with a
    # new record, built from the one it read, as one reference assignment, and only while that
    # record is still the keypad's. The repaint thread writes it when the keypad opens and drops it
    # when another screen replaces it (ScreenPolicy.transient).
    # ---------------------------------------------------------------------------

    def _closes_on_focus_clear_of(self, screen: str) -> bool:
        """Whether a cleared focus closes *screen*: its policy's word, and
        for the keypad its purpose's (see PinPurpose.follows_focus). Plain
        reads."""
        purpose = _PIN_PURPOSES.get(getattr(self._pin, "purpose", None)) if screen == "pin" else None
        if purpose is not None:
            return purpose.follows_focus
        return self._policy_of(screen).closes_on_focus_clear

    def set_pin_service(self, service) -> None:
        """Main thread, once at startup: the dial PIN service the keypad's
        dial PIN purposes check and change the PIN through. Without one
        the dial PIN's keypad does not open."""
        self._pin_service = service

    def open_dial_pin(self) -> None:
        """Touch-thread entry (the settings menu's PIN row): the keypad over
        the menu, to change the dial's PIN when one is set or set one when
        none is. Lock-free."""
        service = self._pin_service
        if service is not None:
            self._ask_for_keypad(PIN_DIAL_CHANGE if service.pin_set() else PIN_DIAL_SET, ("settings",))

    def pin_key_tap(self, key: str) -> None:
        """Touch-thread entry (a PIN_KEY_*, PIN_DEL or PIN_OK tap): a digit
        fills the next box, delete empties the last, and OK with every box
        filled (and the purpose letting it) acts for the keypad's purpose
        and empties the boxes. Nothing while something sent is on its way
        or a wait runs. No lock; a purpose's OK goes to the core's request
        lane or the dial PIN service."""
        state = self._pin
        if state is None or self._screen != "pin":
            return
        purpose = _PIN_PURPOSES[state.purpose]
        reading = purpose.read(self, state, time.monotonic())
        if reading is None or not keys_live(reading):
            return
        if key == PIN_OK_KEY:
            digits = pin_digits(state, reading.key)
            if len(digits) != PIN_LENGTH or not reading.can_submit:
                return
            after = purpose.submit(self, reading, state, digits)
            new = dataclasses.replace(state, step=after.step, digits="", key=reading.key, held=after.held,
                                      note=after.note, stepped_at=time.monotonic())
        else:
            new = pin_typed(state, reading.key, key, PIN_LENGTH)
        if self._pin is state:
            self._pin = new
        self._overlay_signal.set()

    def pin_close(self) -> None:
        """Touch-thread entry (a PIN_CLOSE tap): the purpose's dismissal, then
        back to the screen the keypad closes to. Lock-free."""
        state = self._pin
        if state is not None and self._screen == "pin":
            purpose = _PIN_PURPOSES[state.purpose]
            reading = purpose.read(self, state, time.monotonic())
            if reading is not None:
                purpose.dismiss(self, reading)
        self._request_back("pin")

    def _cancel_keypad_locked(self) -> None:
        """Turn the open keypad away as a tap on its close button does, for
        a caller that is itself about to close it. Caller holds self._lock."""
        state = self._pin
        reading = self._pin_reading(time.monotonic()) if state is not None else None
        if reading is not None:
            _PIN_PURPOSES[state.purpose].dismiss(self, reading)

    def _ask_for_keypad(self, purpose: str, over: tuple[str, ...]) -> None:
        """Ask for the keypad for *purpose* over the screens in *over*.
        Lock-free, like the hints' requests."""
        self._pin_request = (purpose, over)
        self._screen_request = "pin"
        self._overlay_signal.set()

    def _pin_back_to(self) -> str:
        """The screen the keypad closes to: its purpose's. Plain reads."""
        state = self._pin
        if state is None:
            return self._policy_of("pin").back_to
        return _PIN_PURPOSES[state.purpose].back_to

    def _pin_reading(self, now: float) -> "PinReading | None":
        """What the open keypad's purpose says now, or None with no keypad
        open or nothing left to answer. Plain reads."""
        state = self._pin
        if state is None:
            return None
        return _PIN_PURPOSES[state.purpose].read(self, state, now)

    # ---- repaint thread ----

    def _open_pin_locked(self) -> bool:
        """The keypad row's opener: open for the purpose last asked for
        (_ask_for_keypad), only while one of the screens it named is showing
        and the purpose has something to answer, at its first step with the
        boxes empty. Caller holds self._lock."""
        request, self._pin_request = self._pin_request, None
        if request is None:
            return False
        name, over = request
        if self._screen not in over:
            return False
        purpose = _PIN_PURPOSES[name]
        now = time.monotonic()
        state = PinScreenState(purpose=name, step=next(iter(purpose.steps)), digits="", key="", opened_at=now,
                               stepped_at=now)
        reading = purpose.read(self, state, now)
        if reading is None or not purpose.opens(self, reading, now):
            return False
        self._pin = dataclasses.replace(state, key=reading.key)
        self._pin_shown = _face(reading)
        self._screen = "pin"
        return True

    def _display_pin_locked(self) -> None:
        """Compose and push the keypad from its state and what its purpose
        says now, over the current artwork blurred and dimmed like the
        speaker page. A purpose with nothing left to answer closes it
        instead. Caller holds self._lock."""
        state = self._pin
        reading = self._pin_reading(time.monotonic())
        self._pin_shown = _face(reading)
        if reading is None:
            self._screen_request = self._pin_back_to()
            self._overlay_signal.set()
            return
        live = keys_live(reading)
        digits = pin_digits(state, reading.key)
        view = PinViewState(
            title=reading.title, instruction=_PIN_PURPOSES[state.purpose].steps[state.step],
            digits=digits, length=PIN_LENGTH, line=reading.line, failed=reading.failed,
            keys_live=live, ok_live=live and reading.can_submit and len(digits) == PIN_LENGTH,
            pressed=self._pressed_zone(),
        )
        self._paint_locked(self._compositor.compose_pin, after=(view,), base=self._current_base_image,
                           look=self._list_look())

    def _pin_deadline(self) -> "float | None":
        """When the open keypad next changes on its own (a wait's next
        second, the end of what it answers). Plain reads."""
        if self._screen != "pin":
            return None
        reading = self._pin_reading(time.monotonic())
        if reading is None or reading.wake_at is None:
            return None
        return reading.wake_at + DEADLINE_PAD_S

    def _pin_fire(self) -> bool:
        """Whether the open keypad is due a repaint: what it shows has changed
        on its own since it was last painted or signalled (a wait counted
        down, or nothing left to answer, which the repaint closes). One-shot
        per change."""
        if self._screen != "pin":
            return False
        face = _face(self._pin_reading(time.monotonic()))
        if face == self._pin_shown:
            return False
        self._pin_shown = face
        return True
