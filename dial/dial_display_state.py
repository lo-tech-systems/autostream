"""dial_display_state.py: the display's own screen state and the pure maps behind it.

One frozen record per secondary screen (what is open, the first row it
shows and its inactivity clock), and the pure maps from core rows to list rows and hint
text. The records are immutable, so the touch thread reads them lock-free.
No Pillow, no threading, no clock.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, NamedTuple

from dial_display_views import (
    DEFAULT_MARK,
    ListScrollView,
    ListState,
    NEEDS_UPDATE_TEXT,
    NOT_AUTHORISED_TEXT,
    PAIR_IN_AUTOSTREAM_TEXT,
    PLAY_GLYPH,
    START_FAILURE_LINES,
    START_FAILURE_LINE_FALLBACK,
    START_FAILURE_TITLE,
    format_mmss,
)
from dial_eq_model import DERIVED_EQ_IDS
from dial_info import INFO_LABELS
from dial_touch_layout import PIN_DELETE_KEY
from dial_values import clamp

if TYPE_CHECKING:
    from dial_core_state import EqState, OutputRow, PickerRow, SelectorRow
    from dial_layout_metrics import LayoutMetrics


@dataclass(frozen=True)
class ListScreenState:
    """Immutable snapshot of a row-list screen's rows and paging: the
    appliance selector and the replay picker, as last built when a poll tick
    ended (_refresh_list_rows).

    rows: every row on the screen's list (SelectorRow or PickerRow), ALL
        rows, not just the ones on screen; the compositor's ListState (built
        separately, at repaint time) slices out the rows showing. The
        selector's are every AUTHORIZED or
        confirmed-UNAUTHORIZED identified appliance on the merged roster,
        idle or playing; the picker's are every held, authorized,
        repeat-capable appliance.
    first: the index of the first row on screen (see clamp_first() for
        where it may sit). Preserved across each rebuild (clamped to the new
        row count) so an open list does not jump back to the top every ~6s
        poll tick; reset to 0 only when the screen is freshly opened (see
        open_selector()/_apply_screen_requests_locked()).
    opened_at: monotonic time of the open, or of the last touch activity
        while open (see _apply_touch_activity_locked) — what
        SELECTOR_TIMEOUT_SECONDS counts down from.
    """
    rows: tuple
    first: int
    opened_at: float


@dataclass(frozen=True)
class ApplianceScreenState:
    """Immutable record of the appliance-bound page that is open (the repeat
    page, the EQ page or the outputs list): which appliance it shows, the
    inactivity clock and, for the outputs list, its first row on screen. Built once, when
    the page opens, from the last-published roster snapshot, and never
    rebuilt while it stays open: what the page shows (the repeat store's
    record, the EQ readings, the outputs rows) comes fresh from the core's
    snapshot on every repaint.

    back_to: the screen a back from the page goes to, set by its opener ("" for
        the policy row's own). The outputs list is opened from any of the main
        pages and closes back to the one it came from."""
    appliance_id: str
    service_name: str
    opened_at: float
    first: int = 0
    back_to: str = ""


@dataclass(frozen=True)
class ScreenRequest:
    """A screen asked for on the touch thread (or by the fold, or a timer),
    for the repaint thread's request fold to open: the screen's name and what
    its opener needs (None when it needs nothing). Written as one reference,
    so a reader sees the screen and its payload together or neither, and
    consumed by the one fold. The payload is the opener's own type:
    InfoValueAsk for "info_value", PinAsk for "pin", the output's id for
    "output", the settings cards' own request for "settings_card"."""
    screen: str
    payload: object = None


class InfoValueAsk(NamedTuple):
    """What the info value page is asked to show: the info field at *index*,
    or *hint* ((label, text), a notice over the screens in *over*)."""
    index: "int | None" = None
    hint: "tuple[str, str] | None" = None
    over: "tuple[str, ...]" = ()


class PinAsk(NamedTuple):
    """The keypad asked for: its purpose, and the screens it may open over."""
    purpose: str
    over: "tuple[str, ...]"


@dataclass(frozen=True)
class InfoRow:
    """One row of the idle screen's read-only info page — see InfoState."""
    label: str
    value: str          # "-" when a source failed or has nothing to report


@dataclass(frozen=True)
class InfoState:
    """Immutable snapshot of the info page's rows and position. rows: all
    seven fields (the same "every row, sliced at paint time" shape
    ListScreenState uses); first: the first row on screen; opened_at: what
    SELECTOR_TIMEOUT_SECONDS counts down from; back_to: where a back goes,
    set by the opener ("" for the policy row's own; the settings menu on the
    tiers that have one, which the page is opened from)."""
    rows: tuple[InfoRow, ...]
    first: int
    opened_at: float
    back_to: str = ""


# The seven info fields, shown at once and filled in within about a second
# of opening — see DialDisplay.open_info()/_gather_info().
INFO_TITLE = "Info"
INFO_PLACEHOLDER_ROWS: tuple[InfoRow, ...] = tuple(InfoRow(label=label, value="-") for label in INFO_LABELS)


@dataclass(frozen=True)
class InfoValueState:
    """The compact info page's own drill-in: which field is showing (an
    absolute index into InfoState.rows, read fresh at paint — see
    DialDisplay._display_info_value_locked, so a gather landing while the
    view is open still shows up) and the inactivity clock.

    hint: (label, text) when the view was opened from the appliance
    selector to explain an unauthorised row (see selector_pick) instead of
    showing an info field; such a view ignores index and its back returns to
    the screen it opened over.

    back_to: where a back goes, set by the opener: the screen a hint was
    opened over, "" (the policy row's own, the info list) for an info field."""
    index: int
    opened_at: float
    hint: "tuple[str, str] | None" = None
    back_to: str = ""


@dataclass(frozen=True)
class OutputDetailState:
    """The per-output page: the output it was opened for. Its row is read
    from the outputs state at every paint, so a level change or a
    disappearance shows without this being rebuilt.

    page: the main page the speakers list was opened from, where the page
        goes when its inactivity timeout lapses (a back goes to the list)."""
    appliance_id: str
    output_id: str
    opened_at: float
    page: str = "main"


# The PIN keypad's purposes (see dial_display_pin): a speaker's PIN, and the
# dial's own PIN, set when there is none and changed when there is.
PIN_SPEAKER = "speaker"
PIN_DIAL_SET = "dial_set"
PIN_DIAL_CHANGE = "dial_change"


@dataclass(frozen=True)
class PinScreenState:
    """The PIN keypad on screen: what it is for (purpose) and at which of
    that purpose's steps, the digits typed, the key of what they were typed
    against, and the clock.

    key: the purpose's key for what the keypad is answering (for a speaker,
        the PIN prompt's "token:state:error"). Digits typed under one key are
        not carried to another: a new outcome starts the boxes empty.
    digits: only ever here, never logged; dropped with the state when the
        keypad closes.
    held: digits an earlier step carried forward (the new dial PIN, for its
        confirmation), held and dropped like digits.
    note: the line the last OK left for this step ("" for none).
    stepped_at: when this step began (monotonic).
    back_to: the screen the keypad closes to, its purpose's, set by the opener."""
    purpose: str
    step: str
    digits: str
    key: str
    opened_at: float
    held: str = ""
    note: str = ""
    stepped_at: float = 0.0
    back_to: str = ""


def pin_digits(state: PinScreenState, key: str) -> str:
    """The digits *state* shows while its purpose's key is *key*: none once
    the key has moved on."""
    return state.digits if state.key == key else ""


def pin_typed(state: PinScreenState, key: str, tapped: str, length: int) -> PinScreenState:
    """*state* after the key *tapped* while its purpose's key is *key*: a
    digit fills the next box (up to *length*), delete empties the last
    filled one. Any other key changes nothing but the key."""
    digits = pin_digits(state, key)
    if tapped == PIN_DELETE_KEY:
        digits = digits[:-1]
    elif tapped.isdigit() and len(digits) < length:
        digits += tapped
    return replace(state, digits=digits, key=key)


@dataclass(frozen=True)
class WarningScreenState:
    """A status page on screen: which status, and the clock every
    screen state carries. Its text is read at paint time from the
    descriptor and the manager's latest reading, so a later reading
    shows without reopening."""
    warning_id: str
    opened_at: float


@dataclass(frozen=True)
class RestartingState:
    """The "Restarting..." screen shown from a Restart tap until the reboot
    takes the panel down — or until RESTARTING_TIMEOUT_SECONDS, whichever
    comes first."""
    opened_at: float


# The settings menu's cards (the tiers with round buttons), by step: the
# software update card, its confirmation, the restart's confirmation, the
# Wi-Fi setup confirmation, and what came of setting or changing the dial's PIN.
SETTINGS_UPDATE = "update"
SETTINGS_UPDATE_CONFIRM = "update_confirm"
SETTINGS_RESTART = "restart"
SETTINGS_WIFI_SETUP = "wifi_setup"
SETTINGS_PIN_CHANGED = "pin_changed"
SETTINGS_PIN_SET = "pin_set"
SETTINGS_PIN_FAILED = "pin_failed"


@dataclass(frozen=True)
class SettingsCardState:
    """A settings card on screen: its step (SETTINGS_*), the line a refused
    update start left ("" for none), whether an update start is on its way
    (the card then offers no button), and the clock. Its text is read at
    paint time, the update card's from the core's update check."""
    step: str
    note: str
    starting: bool
    opened_at: float


# ---------------------------------------------------------------------------
# List position (shared by every list screen, which move the same way over
# different row types). A list shows rows_per_page rows from its first one.
# On the tiers that page, a tap moves a whole page, so the first row is
# always the start of a page; on the tiers that scroll, it moves the
# configured number of rows, and the first row can be any row that keeps the
# card full.
# ---------------------------------------------------------------------------

def rows_per_page_for(width: int, height: int, metrics: "LayoutMetrics") -> int:
    return metrics.rows_per_page


def last_first(row_count: int, rows_per_page: int, scrolls: bool) -> int:
    """The furthest a list of *row_count* rows can move down: the start of
    its last page, or on a list that *scrolls*, the row that brings the last
    row to the bottom of the card. 0 when everything fits."""
    if row_count <= rows_per_page:
        return 0
    if scrolls:
        return row_count - rows_per_page
    return (row_count - 1) // rows_per_page * rows_per_page


def clamp_first(first: int, row_count: int, rows_per_page: int, scrolls: bool = False) -> int:
    """Clamp *first* into [0, last_first()]."""
    return clamp(first, 0, last_first(row_count, rows_per_page, scrolls))


def wrap_first(first: int, row_count: int, rows_per_page: int) -> int:
    """*first* on a list that wraps by whole pages: the page holding it,
    looped back to the first page after the last. The compact tier's own
    rule (see _apply_screen_requests_locked): its picker's "more" advance
    loops round instead of clamping, since compact has no previous-page
    control to get back with otherwise."""
    pages = max(1, -(-row_count // rows_per_page)) if row_count else 1
    return first // rows_per_page % pages * rows_per_page


def window_slice(rows: tuple, first: int, rows_per_page: int) -> tuple:
    """The rows on screen: *rows_per_page* of them from *first*."""
    return rows[first:first + rows_per_page]


def list_state_for(state, rows_per_page: int, placeholder: str, to_row, pressed=None, rows=None,
                   scroll_pos: "float | None" = None) -> ListState:
    """Build the compositor's ListState for the rows *state* shows, or a
    single non-selected *placeholder* row when there are no rows. *to_row*
    maps one row of *state* to the row tuple ListState carries. *rows*
    replaces state.rows for a screen whose rows are not its own (the
    outputs list reads the core's). *pressed* is the (zone, index) pair
    from the unified pressed channel, passed through unchanged — the
    compositor resolves it against this screen's own geometry, so a zone
    from another screen simply washes nothing. *scroll_pos*, while the list
    slides, is where it is drawn (in rows from the top): every row is
    passed with it, as ListState.scroll."""
    if rows is None and state is not None:
        rows = state.rows
    if state is None or not rows:
        return ListState(rows=((placeholder, False),), has_prev=False, has_next=False, pressed=pressed)
    scroll = None if scroll_pos is None else ListScrollView(rows=tuple(to_row(row) for row in rows), pos=scroll_pos)
    return ListState(
        rows=tuple(to_row(row) for row in window_slice(rows, state.first, rows_per_page)),
        has_prev=state.first > 0,
        has_next=state.first + rows_per_page < len(rows),
        pressed=pressed,
        scroll=scroll,
    )


def selector_list_row(row: SelectorRow) -> tuple:
    if row.needs_update:
        return (row.label, False, NEEDS_UPDATE_TEXT)
    if not row.authorized:
        return (row.label, False, NOT_AUTHORISED_TEXT)
    return (row.label, row.current, PLAY_GLYPH) if row.playing else (row.label, row.current)


def unauthorised_hint(label: str) -> tuple[str, str]:
    """The (title, text) the value view shows for a tap on an unauthorised
    selector row."""
    return NOT_AUTHORISED_TEXT, f"Allow this dial in {label}'s web UI (Setup, Dials)"


def needs_update_hint(label: str) -> tuple[str, str]:
    """The (title, text) the value view shows for a tap on a selector row
    whose appliance runs another protocol than this dial's."""
    return NEEDS_UPDATE_TEXT, f"{label} and this dial need the same software version"


def pairing_hint(label: str) -> tuple[str, str]:
    """The (title, text) the value view shows for a speaker that must be
    paired in the appliance's web UI, on a panel too small for the keypad."""
    return PAIR_IN_AUTOSTREAM_TEXT, f"Enter the PIN in {label}'s web UI"


def start_failure_hint(name: str, reason: str) -> tuple[str, str]:
    """The (title, text) the value view shows for a speaker that could not
    start. The name is appliance text: it is put in by replacement, never
    handed to a format call."""
    line = START_FAILURE_LINES.get(reason, START_FAILURE_LINE_FALLBACK)
    return START_FAILURE_TITLE, line.replace("{name}", name)


def picker_list_row(row: PickerRow) -> tuple:
    return (row.label, False, format_mmss(row.seconds))


_OUTPUT_ROW_MARKS = {True: DEFAULT_MARK, False: ""}
# What a speaker that paused itself shows in place of its level
PAUSED_TEXT = "Paused"
# What a muted speaker shows there
MUTED_TEXT = "Muted"
# What a speaker switched off while it still ends its session shows there
STOPPING_TEXT = "Stopping"


def output_list_row(row: "OutputRow") -> tuple:
    """One outputs-list row: the level rides in the same secondary-text
    slot the picker uses for durations, right-aligned by the existing row
    renderer; a disabled output shows nothing on the right, and a speaker
    that paused itself shows PAUSED_TEXT, a muted one MUTED_TEXT, and one
    switched off that is still ending its session STOPPING_TEXT. No row is ever "current" (no wash)
    and none carries the play marker — the outputs list has no notion of
    either. The default output carries the trailing default mark."""
    if row.selected:
        # No level while one switched on is still to report the level it starts at
        right = (PAUSED_TEXT if row.paused else MUTED_TEXT if row.muted
                 else "" if row.volume is None else str(row.volume))
    else:
        right = STOPPING_TEXT if row.stopping else ""
    return (row.name, False, right, _OUTPUT_ROW_MARKS[row.is_default])


def eq_loaded(eq: "EqState") -> bool:
    """Whether the EQ page has a reading it can draw: one has landed and it
    carries a band the page knows."""
    return eq.loaded and any(b.id in DERIVED_EQ_IDS for b in eq.bands)


def offerable(rows: "tuple[OutputRow, ...]") -> "tuple[OutputRow, ...]":
    """*rows* without the outputs another appliance has taken."""
    return tuple(r for r in rows if not r.remote_in_use)


def held_outputs(snapshot, state: "ApplianceScreenState | None"):
    """The core's outputs state for the appliance the outputs screen *state*
    shows, or None when the core holds none for it."""
    held = snapshot.outputs
    if state is None or held is None or held.appliance_id != state.appliance_id:
        return None
    return held


def held_eq(snapshot, state: "ApplianceScreenState | None"):
    """The core's EQ state for the appliance the EQ page *state* shows, or
    None when the core holds none for it."""
    held = snapshot.eq
    if state is None or held is None or held.appliance_id != state.appliance_id:
        return None
    return held
