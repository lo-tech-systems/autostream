"""dial_touch_zones.py — the touch zones, geometry names and the split rule
the dial's touch layouts are built from.

The lowest layer of the touch geometry: the TouchZone values, the Rect type,
the hit-test geometry names, the ZoneRect table entry and _split, the one
partition rule every layout uses. dial_touch_layout (and the layout modules
beside it) build their tables from these; dial_touch_layout re-exports them,
so callers keep importing from there.

REMAINDER POLICY: an active width does not always divide evenly between the
zones sharing a split (DOWN and UP, after the dead-zone gap between them is
subtracted). _split computes each active zone's size with floor division so
all zones in a split are equal (or as equal as integer division allows),
then adds whatever pixels are left over into the LAST gap between zones.
Leftover pixels therefore always land in a dead zone, never in a tappable
rectangle. The union of the returned active zone rectangles plus the implied
dead-zone bands exactly tiles the panel with no gap and no overlap.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

class TouchZone(str, Enum):
    """The touch zones across both surfaces (see the module docstring's
    SURFACES paragraph). Compares equal to its own string value, so callers
    may use TouchZone.MUTE or the literal "mute" interchangeably.

    OUTPUTS, MUTE, DOWN, UP, NAME, DOTS: the main (now-playing) surface.
    DOTS opens the repeat screen; it is carved from the left of the NAME
    zone. OUTPUTS is the top-right volume-cluster readout, opening the
    outputs list; MUTE is the mute button (a round button on the round
    tiers, the top-right cell of the compact 2x2).
    LIST_BACK, LIST_DOWN, LIST_UP, LIST_ROW: the selector/picker surface,
    also reused by the outputs list.
    REPEAT_PLAY, REPEAT_START, REPEAT_STOP: the repeat screen's own
    surface (plus DOTS and NAME, reused there from the main surface).
    OUTPUT_BACK, OUTPUT_TOGGLE, OUTPUT_UP, OUTPUT_DOWN: the per-output
    detail surface (plus NAME, reused from the main surface).
    IDLE_REPLAY: the idle-screen surface (the whole panel below the top
    band, when the idle affordance is showing).
    IDLE_BELL: the idle screen's own small top-right warning bell, live
    only while there is a warning to show (see IdleLayout.info); a tap
    opens the warnings card.
    BAND_BELL: the bell beside the volume readout in the top band, on every
    screen that shares the top band (main, repeat, EQ).
    DOTS_BELL: the bell at the right of the compact playing screen's dots
    quadrant. ARTWORK_BELL: the bell in the corner of resting artwork (the
    same corner as IDLE_BELL), live on the hidden surface. All four bells
    are live only while the dial has a warning to show.
    IDLE_SETTINGS: the idle screen's settings control, a tap on which opens
    the info list (see GEOMETRY_INFO): the round cog top left.
    CARD_BUTTON_0..2: a warning or status card's button cells, left to
    right; which action each runs is the card's own business.
    CARD_CLOSE, CARD_NEXT, CARD_ACTION: a card's buttons by role on the
    tiers with round buttons (the round X top left, the round chevron top
    right, the one wide button along the bottom).
    ARTWORK: the main surface's inter-band strip (between the top and
    bottom bands); a tap hides the bands for a few seconds.
    EQ_BASS_DOWN, EQ_BASS_UP, EQ_TREBLE_DOWN, EQ_TREBLE_UP: the EQ page's
    own surface (plus DOTS/NAME/OUTPUTS, reused from the main surface) --
    the bass and treble bars' own minus/plus steppers.
    PIN_KEY_0..PIN_KEY_9, PIN_DEL, PIN_OK, PIN_CLOSE: the PIN keypad's own
    surface (the tiers with round buttons): its digit keys, delete, OK and
    the round X that puts it away.
    """

    MUTE = "mute"
    DOWN = "down"
    UP = "up"
    NAME = "name"
    DOTS = "dots"
    LIST_BACK = "list_back"
    LIST_DOWN = "list_down"
    LIST_UP = "list_up"
    LIST_ROW = "list_row"
    REPEAT_PLAY = "repeat_play"
    REPEAT_START = "repeat_start"
    REPEAT_STOP = "repeat_stop"
    IDLE_REPLAY = "idle_replay"
    IDLE_BELL = "idle_bell"
    BAND_BELL = "band_bell"
    DOTS_BELL = "dots_bell"
    ARTWORK_BELL = "artwork_bell"
    OUTPUTS = "outputs"
    OUTPUT_BACK = "output_back"
    OUTPUT_TOGGLE = "output_toggle"
    OUTPUT_UP = "output_up"
    OUTPUT_DOWN = "output_down"
    ARTWORK = "artwork"
    EQ_BASS_DOWN = "eq_bass_down"
    EQ_BASS_UP = "eq_bass_up"
    EQ_TREBLE_DOWN = "eq_treble_down"
    EQ_TREBLE_UP = "eq_treble_up"
    IDLE_SETTINGS = "idle_settings"
    CARD_CLOSE = "card_close"
    CARD_NEXT = "card_next"
    CARD_ACTION = "card_action"
    CARD_BUTTON_0 = "card_button_0"
    CARD_BUTTON_1 = "card_button_1"
    CARD_BUTTON_2 = "card_button_2"
    PIN_KEY_0 = "pin_key_0"
    PIN_KEY_1 = "pin_key_1"
    PIN_KEY_2 = "pin_key_2"
    PIN_KEY_3 = "pin_key_3"
    PIN_KEY_4 = "pin_key_4"
    PIN_KEY_5 = "pin_key_5"
    PIN_KEY_6 = "pin_key_6"
    PIN_KEY_7 = "pin_key_7"
    PIN_KEY_8 = "pin_key_8"
    PIN_KEY_9 = "pin_key_9"
    PIN_DEL = "pin_del"
    PIN_OK = "pin_ok"
    PIN_CLOSE = "pin_close"


Rect = tuple[int, int, int, int]  # (x0, y0, x1, y1), x1/y1 exclusive

# The bell zones: live only while the dial has a warning to show (the one
# bell gate in the touch state machine).
BELL_ZONES = frozenset((
    TouchZone.IDLE_BELL, TouchZone.BAND_BELL, TouchZone.DOTS_BELL, TouchZone.ARTWORK_BELL,
))

# A card's button zones, left to right; dial_touch_wiring routes any of these to the
# display's card dispatch, which reads the index as the cell tapped.
CARD_BUTTON_ZONES = (TouchZone.CARD_BUTTON_0, TouchZone.CARD_BUTTON_1, TouchZone.CARD_BUTTON_2)
# A card's buttons by role, on the tiers with round buttons, each the zone
# of one role code letter (see dial_warning_page.card_roles).
CARD_ROLE_ZONES = {"c": TouchZone.CARD_CLOSE, "n": TouchZone.CARD_NEXT, "a": TouchZone.CARD_ACTION}

# The PIN keypad's keys, left to right and top to bottom as drawn, and the
# zone each one is. A key is named by what it types: a digit, or delete and
# OK by these two names.
PIN_DELETE_KEY = "del"
PIN_OK_KEY = "ok"
PIN_KEYS = ("1", "2", "3", "4", "5", "6", "7", "8", "9", PIN_DELETE_KEY, "0", PIN_OK_KEY)
PIN_KEY_ZONES = {
    **{str(n): TouchZone(f"pin_key_{n}") for n in range(10)},
    PIN_DELETE_KEY: TouchZone.PIN_DEL,
    PIN_OK_KEY: TouchZone.PIN_OK,
}


# Hit-test geometries. These name a geometry, not a screen: the touch layer
# maps its own surfaces onto them many-to-one (two surfaces share MAIN, two
# share LIST — see dial_touch.py's surface-to-geometry map).
GEOMETRY_MAIN = "main"
GEOMETRY_LIST = "list"
GEOMETRY_REPEAT = "repeat"
# The repeat screen's OWN replaying-layout geometry: Restart/Stop where the
# enable layout has its "Repeat Play" control (see _repeat_replay_zone_rects).
GEOMETRY_REPEAT_REPLAY = "repeat_replay"
GEOMETRY_IDLE = "idle"
GEOMETRY_OUTPUT = "output"
# The info page's own table: off the compact tier, the list table with
# every LIST_ROW entry removed, so a row press never arms, flashes or
# dispatches (rows are dead at the geometry level, not just in the
# manager); on compact the rows ARE tappable — this is the list table
# unchanged there, since the compact info page's own rows open a value view
# (see _info_zone_rects/info_row_tap).
GEOMETRY_INFO = "info"
# The compact info page's own drill-in, reached from a GEOMETRY_INFO row on
# that tier only: one entry, the whole panel, LIST_BACK — a tap anywhere
# returns to the list (close_list()'s existing back_to resolution already
# does the rest). Tier-agnostic and pure like every table here.
GEOMETRY_INFO_VALUE = "info_value"
# The EQ page's own table: rich/large only (see eq_layout_for and the
# snapshot's eq_available) -- DOTS/NAME/OUTPUTS reused from the main geometry, plus
# the bass/treble bar steppers.
GEOMETRY_EQ = "eq"
# A warning or status card's tables, one per button count (1, 2 or 3 cells
# under the message row), laid out by warning_layout_for() (the whole panel). The message
# row is display-only and has no entry.
GEOMETRY_CARD1 = "card1"
GEOMETRY_CARD2 = "card2"
GEOMETRY_CARD3 = "card3"
# On the tiers with round buttons a card's table is chosen by the roles its
# buttons fill instead (close, next, action: see CARD_ROLE_ZONES), keyed by
# the role code ("" for a card with no buttons).
ROLE_CLOSE = "c"
ROLE_NEXT = "n"
ROLE_ACTION = "a"
CARD_ROLE_CODES = ("", ROLE_CLOSE, ROLE_NEXT, ROLE_ACTION, "cn", "ca", "na", "cna")
GEOMETRY_CARD_ROLES = {code: f"card_roles_{code or 'none'}" for code in CARD_ROLE_CODES}
# The resting artwork's corner bell: one entry, the idle screen's own corner
# square. Hit-tested alone, ahead of the reveal-on-touch rule, while the
# artwork rests with no controls drawn (see the touch state machine).
GEOMETRY_ARTWORK_BELL = "artwork_bell"
# The PIN keypad (the tiers with round buttons): its round X, then the twelve
# keys, each lighting its circle and reaching its whole cell of the grid.
GEOMETRY_PIN = "pin"
# An empty table: the "Restarting..." screen has nothing tappable at all, and
# a surface mapped here can never arm a zone. Kept as a named geometry (not
# an absent one) so the surface map never has to fall back to MAIN.
GEOMETRY_NONE = "none"


@dataclass(frozen=True)
class ZoneRect:
    """One tappable rectangle on a geometry: the zone it resolves to, its
    rect in compose-space, and, for LIST_ROW only, the row index. Index is
    carried on the entry rather than encoded in the zone because only
    LIST_ROW ever has one, and the touch layer already reports (zone,
    index) as a pair. reach, when set, is the larger rect a touch lands in
    (always containing rect): the control takes a slightly-off finger
    without being drawn any bigger. Tables list reaching entries ahead of
    whatever they reach over, so first-match order settles the overlap."""

    zone: TouchZone
    rect: Rect
    index: int | None = None
    reach: Rect | None = None

    @property
    def touch_rect(self) -> Rect:
        """The rect hit_test() tests: reach when set, else rect."""
        return self.reach if self.reach is not None else self.rect


def _split(total: int, margin: int, weights: list[int]) -> list[tuple[int, int]]:
    """Partition [0, total) into len(weights) active bands separated by
    len(weights)-1 dead-zone gaps of width 2*margin, sized proportionally to
    *weights*, with any leftover pixels (from integer-division remainders)
    folded into the final gap rather than into a band.

    Returns the active band (start, end) pairs in order — the gaps
    themselves are implied by the space between consecutive returned bands
    (and are not returned, since callers only need the tappable rectangles).
    """
    n = len(weights)
    gap_width = 2 * margin
    total_zone_width = total - (n - 1) * gap_width
    weight_sum = sum(weights)

    bases = [total_zone_width * w // weight_sum for w in weights]
    remainder = total_zone_width - sum(bases)

    bands: list[tuple[int, int]] = []
    cursor = 0
    for i, base in enumerate(bases):
        start = cursor
        end = cursor + base
        bands.append((start, end))
        cursor = end
        if i < n - 1:
            gap = gap_width + (remainder if i == n - 2 else 0)
            cursor += gap
    return bands
