"""dial_display_support.py — the display manager's own constants and small
helpers, shared by DialDisplay (dial_display.py) and the mixin modules its
method groups live in, so that none of them has to import the manager.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import math

from dial_display_views import OverlayState
from dial_display_state import picker_list_row, selector_list_row
from dial_touch_surfaces import SURFACE_CARD1, SURFACE_CARD2, SURFACE_CARD3

DEFAULT_DISPLAY_LOGO_PATH = "/opt/autostream/images/autostream-logo-centred-dark.png"
# Shown on the idle screen in place of the plain logo whenever a held
# recording can be replayed (the arrows-on-disc "replay available" logo).
DEFAULT_DISPLAY_REPLAY_LOGO_PATH = "/opt/autostream/images/autostream-logo-replay-dark.png"

DISPLAY_IDLE_SLEEP_SECONDS = 5 * 60
# How long the appliance-selector screen stays open with no touch activity
# before it closes back to the main (now-playing) screen. Refreshed by any
# touch activity while open — see _apply_touch_activity_locked. The replay
# picker uses the same timeout; the repeat screen has none of its own — see
# _check_secondary_timeout.
SELECTOR_TIMEOUT_SECONDS = 18
# A settings card waits longer: an update check can take half a minute, and
# its outcome should still be on screen when it lands.
SETTINGS_CARD_TIMEOUT_SECONDS = 60

# The page-dots cycle order — see cycle_pages(). "main" is always available
# (the fallback every cycle lands on); "repeat" and "eq" are skipped when
# _repeat_page_available() / the snapshot's eq_available say there is nothing
# to show.
_PAGE_ORDER = ("main", "repeat", "eq")

# The idle screen's offline flash: the Wi-Fi glyph alternates grey/red,
# switching every half period (a 1 Hz cycle). The repaint loop schedules
# itself onto these boundaries (the wifi_flash timer); nothing else ticks
# for it.
WIFI_FLASH_HALF_PERIOD_S = 0.5

# The mute cell's alert pulse while muted or everything is paused: a smooth
# fade from see-through red to solid and back once per period, the HD page's
# own pace, painted at a fixed step (20 frames a second). A step recomposes
# only the cell (the compositor's _pulse_frame), so only the cell is sent.
ALERT_PULSE_PERIOD_S = 2.4
ALERT_PULSE_STEP_S = 0.05


def _alert_pulse_level(now: float) -> float:
    """The alert wash's strength at *now*, 0.0 (see-through) to 1.0 (solid),
    eased so it lingers at both ends. Taken at the start of *now*'s step, so
    every paint within one step draws the same frame."""
    # The nudge keeps a time on a step boundary from rounding into the step before
    step = math.floor(now / ALERT_PULSE_STEP_S + 1e-6) * ALERT_PULSE_STEP_S
    return 0.5 - 0.5 * math.cos(2.0 * math.pi * (step % ALERT_PULSE_PERIOD_S) / ALERT_PULSE_PERIOD_S)

# A busy card's three dots: the bright one steps left to right once a
# second. The repaint loop wakes onto each step (the busy_dots timer);
# only the strip the dots sit in changes, so only that is sent.
BUSY_DOT_STEP_S = 1.0
BUSY_DOT_COUNT = 3


def busy_dot(now: float) -> int:
    """Which of the busy dots is bright at *now*."""
    return int(now / BUSY_DOT_STEP_S + 1e-6) % BUSY_DOT_COUNT

# The "Restarting..." screen is meant to end when the reboot takes the panel
# down. If the reboot request itself failed (nginx down, helper refused),
# fall back to main after this long so the dial is never stuck on it.
RESTARTING_TIMEOUT_SECONDS = 90.0

# The overlay an artwork tap's hide window substitutes for whatever the
# touch side has published: nothing drawn. See _effective_overlay_locked().
_HIDDEN_OVERLAY = OverlayState()

# Rich/large artist-row fallback text (see _effective_overlay_locked): shown
# in the artist line's own slot when the tier draws one but the focus is idle
# or pending, so there is no real artist to put there. Compact draws no
# artist row and base keeps its own, so the constant is never read there.
IDLE_ARTIST_TEXT = "Idle"


# The screens a hint on the value page may open over, by what asks for it.
_HINT_OVER_DEFAULT = ("selector", "output")
_LATE_PIN_OVER = ("outputs", "output")
_START_FAILURE_OVER = ("main", "outputs", "output")


# How each repeat-store state draws the repeat page: (layout, start_enabled,
# stop_enabled, stop_pressed). A state with no live replay draws the enable
# layout; hold, replaying and fading_out draw the Restart/Stop row, with
# Stop drawn pressed once the fade-out has begun.
_REPEAT_LAYOUTS = {
    "recording": ("enable", False, False, False),
    "pending": ("enable", False, False, False),
    "idle": ("enable", False, False, False),
    "hold": ("replaying", True, False, False),
    "replaying": ("replaying", True, True, False),
    "fading_out": ("replaying", False, True, True),
}


def _repeat_layout_key(snapshot, appliance_id: str):
    """What of *appliance_id*'s repeat record in *snapshot* the repeat page
    draws, other than the replay counter (which repaints on its own second):
    whether it is available, its state and whether it is armed."""
    entry = snapshot.appliance(appliance_id)
    rec = entry.repeat if entry is not None else None
    return None if rec is None else (rec.available, rec.state, rec.armed)


# The row-list screens built from a ListScreenState: the placeholder shown
# with no rows, and the mapping from a core row to a list row.
_ROW_LISTS = {
    "selector": ("No devices", selector_list_row),
    "picker": ("Nothing to replay", picker_list_row),
}

# Where each row-list screen's rows come from in a core snapshot (the filters
# are in dial_core_state).
_ROW_SOURCES = {
    "selector": lambda snapshot: snapshot.selector_rows(),
    "picker": lambda snapshot: snapshot.picker_rows(),
}


# How a fold that finds nothing playing treats a screen.
IDLE_KEEP = "keep"                       # the screen stays; its own timeout closes it
IDLE_KEEP_WITH_FOCUS = "keep_with_focus" # kept only while an idle focus gives it something to show


def _card_surface(buttons: int) -> str:
    """The touch surface of a card with *buttons* buttons (one to three)."""
    return (SURFACE_CARD1, SURFACE_CARD2, SURFACE_CARD3)[min(3, buttons) - 1]
