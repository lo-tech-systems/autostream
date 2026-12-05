"""dial_display.py — the dial's screen: the view over the appliance model.

Owns the panel: threading of the repaint loop, screen policy (the table of
screens, their timeouts and what a fold that finds nothing playing does to
each), composing and transmitting frames, panel sleep and wake from
snapshots, the artwork-tap reveal slide, the replay timer line, the pressed
channel, the artwork decode and fit cache, and the touch surface the touch
source reads. It holds no appliance state of its own.

Everything about the appliances belongs to the core (dial_core.py): the
appliances as their peer clients hold them, authorization gating, focus, the
now-playing line and its artwork bytes, the repeat and outputs/EQ state, the
Wi-Fi link, SD health and update watch, and the warning manager. The core
runs on its own thread and publishes immutable snapshots. This manager
subscribes to them and its repaint thread folds each into the screen
(_apply_snapshot): a finished fold shows its artwork or logo, rows and
idle sleep; a playing appliance wakes a sleeping panel; a snapshot nothing
on screen depends on paints nothing. What the core's warning sources and
request replies mean for a screen reaches it as queued effects.

Display failure must always degrade to a no-op display; it must never affect
volume control. Backend hardware code lives in dial_display_adafruit.py;
Pillow-only image policy lives in dial_display_image.py.

Threads. The touch thread calls only the lock-free entries (section 3): plain
writes and a repaint signal, never self._lock. The repaint thread runs the loop
and its timers, folds the core's snapshots and requests, and takes self._lock
to paint. The HTTP thread calls the facade and update_config, which take the
lock. The core's thread reads a few plain-read hooks (_holds_idle_state,
_compact_tier). The lock may enclose a backend push; the lock order is in
DialDisplay.__init__.

DialDisplay is ordered by thread. Its sections are below; all but the first
two are mixin classes in their own modules, kept as methods of the one object
because they share its lock and state, so that no file carries more than
one concern:

  1. Construction: the field table and the lock order.
  2. Lifecycle and HTTP facade.
  3. Touch-thread entries, and the plain-read helpers they share
     (dial_display_touch_entries).
  4. Repaint thread: the loop and its timers (dial_display_loop).
  5. Repaint thread: request folding and the screen openers, under the lock
     (dial_display_screens).
  6. Painters, under the lock (dial_display_painters).
  7. Panel: backend, geometry and transmit, under the lock
     (dial_display_panel).
  8. Snapshot fold and effects (dial_display_fold).
  9. Warnings, idle and sleep (dial_display_idle).
 10. The PIN keypad: the screen and the purposes it serves (dial_display_pin).
 11. The settings menu and its cards, on the tiers with round buttons
     (dial_display_settings).

The constants and small helpers those modules share with this one live in
dial_display_support.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import functools
import io
import logging
import threading
import time
from dataclasses import dataclass
from typing import Callable, NamedTuple

from PIL import Image

from dial_display_compositor import (
    DialDisplayCompositor,
)
from dial_display_views import OverlayState
from dial_display_draw import _unfinish
from dial_display_controls import ControlsReveal
from dial_display_list_scroll import ListScroll
from dial_display_repeat_line import RepeatLine
from dial_display_backend import DisplayBackend, NoOpBackend, backend_factory_for
from dial_display_profiles import effective_spi_speed, get_profile_or_default, panel_layout_for
from dial_display_state import (
    ApplianceScreenState,
    InfoState,
    InfoValueState,
    ListScreenState,
    OutputDetailState,
    PinScreenState,
    RestartingState,
    SettingsCardState,
    WarningScreenState,
)
import dial_artwork
from dial_core import DialCore, CoreIO
from dial_warning_page import WarningsPageState
from dial_warning_text import WARNING_DESCRIPTORS
from dial_touch_surfaces import (
    SURFACE_EQ,
    SURFACE_INFO,
    SURFACE_INFO_VALUE,
    SURFACE_OUTPUT,
    SURFACE_OUTPUTS,
    SURFACE_PICKER,
    SURFACE_REPEAT,
    SURFACE_REPEAT_REPLAY,
    SURFACE_CARD_ROLES,
    SURFACE_NONE,
    SURFACE_PIN,
    SURFACE_SELECTOR,
    SURFACE_SETTINGS,
)
from dial_touch_layout import TouchZone
from dial_display_support import (
    DEFAULT_DISPLAY_LOGO_PATH,
    DEFAULT_DISPLAY_REPLAY_LOGO_PATH,
    DISPLAY_IDLE_SLEEP_SECONDS,
    SELECTOR_TIMEOUT_SECONDS,
    SETTINGS_CARD_TIMEOUT_SECONDS,
    RESTARTING_TIMEOUT_SECONDS,
    _HINT_OVER_DEFAULT,
    IDLE_KEEP,
    IDLE_KEEP_WITH_FOCUS,
    _card_surface,
)
from dial_display_press import PressHold
from dial_display_touch_entries import _TouchEntriesMixin
from dial_display_painters import _PaintersMixin
from dial_display_panel import _PanelMixin
from dial_display_fold import _SnapshotFoldMixin
from dial_display_loop import _RepaintLoopMixin
from dial_display_screens import _ScreenOpenersMixin
from dial_display_idle import _IdleMixin
from dial_display_pin import _PinKeypadMixin
from dial_display_settings import _SettingsMixin
from dial_warnings import KIND_STATUS, WarningDescriptor

# Names the manager's tests and tools read from this module, though its own
# code no longer uses them since its method groups moved to mixin modules.
from dial_core_state import eq_gain
from dial_display_controls import DEADLINE_PAD_S
from dial_display_image import load_logo
from dial_display_support import ALERT_PULSE_PERIOD_S, ALERT_PULSE_STEP_S, IDLE_ARTIST_TEXT, _alert_pulse_level
from dial_layout_metrics import CONTENT_LARGE, CONTENT_RICH
from dial_warnings import ACTION_CLOSE, ACTION_NEXT, ACTION_RESTART

__all__ = [
    "DialDisplay", "DisplayRuntimeStatus", "SCREEN_POLICIES", "ScreenPolicy", "create_dial_display",
    "eq_gain", "ALERT_PULSE_PERIOD_S", "IDLE_ARTIST_TEXT", "_alert_pulse_level", "CONTENT_LARGE",
    "CONTENT_RICH", "ACTION_CLOSE", "ACTION_NEXT", "ACTION_RESTART", "DEADLINE_PAD_S", "load_logo",
    "ALERT_PULSE_STEP_S",
]


# ---------------------------------------------------------------------------
# Screen policy table
#
# One policy row per screen, read by the manager wherever the screen showing
# decides what happens: what the touch side is told, how it is painted,
# whether and when it times out, what a fold that finds nothing playing does
# to it, and what a close hands back to. Adding a screen is adding a row
# here plus its own opener and painter; nothing else in the manager should
# need to name screens.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ScreenPolicy:
    """One screen's policy — see the module note above. `open`/`paint` are
    unbound DialDisplay methods; `open` returns False to refuse the request
    and leave the current screen in place (e.g. the repeat screen with
    nothing to show for it)."""
    state_attr: str | None            # the manager attribute holding this screen's state, or None (main)
    surface: tuple[str, bool, bool, bool] | None  # (surface, name_active, dots_active, outputs_active) for touch, or None: computed (main)
    open: object                      # unbound DialDisplay method (self) -> bool
    paint: object                     # unbound DialDisplay method (self) -> None, or None: main's own paint path
    paged: bool                       # a paged list: page requests apply, rows are sliced per page
    inactivity_timeout_s: float | None
    touch_extends_timeout: bool       # touch activity re-stamps opened_at
    when_nothing_plays: str           # IDLE_KEEP | IDLE_KEEP_WITH_FOCUS
    defers_sleep: bool                # open (or requested) screen holds off the idle-sleep countdown
    close_reveals_overlay: bool       # a DOTS toggle-close arms the one-shot main-overlay reveal
    closes_on_focus_clear: bool       # a manual-focus clear pops it
    back_to: str                      # the screen a back/close request returns to
    bound_to_appliance: bool = False  # closed by the poll when its appliance stops being focused/reporting
    # A second surface tuple this screen reports, in place of `surface`,
    # while its own replaying-style layout is the one actually painted and
    # the resolved content tier gives that layout its own geometry (the
    # compact tier's repeat screen — see touch_surface() and
    # self._repeat_layout_shown). None: this screen never has one.
    replay_surface: tuple[str, bool, bool, bool] | None = None
    # A screen that only answers the one it opened over (the PIN keypad): its
    # state is dropped as soon as another screen shows, and a close that its
    # back_to screen refuses goes to main rather than leave it up.
    transient: bool = False
    # A list screen's own parts, so the manager names no list screen: the builder
    # of its ListState (unbound DialDisplay method (self, metrics) -> ListState,
    # called at paint under the lock) and what a tap on one of its rows does
    # (unbound DialDisplay method (self, index) -> None, called on the touch
    # thread). None: not a list screen.
    list_state: object = None
    row_tap: object = None


def _defers_sleep(screen: str, request: "str | None") -> bool:
    """Whether the open screen, or the screen requested but not yet applied
    (an open_* call just ran on the touch thread), holds off the idle-sleep
    countdown. Plain reads."""
    return _policy(screen).defers_sleep or (request is not None and _policy(request).defers_sleep)


class _Signal(threading.Event):
    """The repaint thread's wake-up. `set` asks for a repaint; `poke` only
    wakes the thread so it reads the core's newest snapshot, and a wake that
    nothing but pokes caused paints nothing (the snapshot's own effects
    decide whether anything must be drawn)."""

    def __init__(self) -> None:
        super().__init__()
        self._request_lock = threading.Lock()
        self._requested = False

    def set(self) -> None:
        with self._request_lock:
            self._requested = True
            super().set()

    def poke(self) -> None:
        super().set()

    def clear(self) -> None:
        with self._request_lock:
            self._requested = False
            super().clear()

    def consume(self) -> bool:
        """Clear the signal; True when a repaint had been asked for since
        the last call."""
        with self._request_lock:
            requested, self._requested = self._requested, False
            super().clear()
        return requested


# ---------------------------------------------------------------------------
# Runtime status
# ---------------------------------------------------------------------------

@dataclass
class DisplayRuntimeStatus:
    fitted: bool
    rotate: bool
    screen_type: str
    bgr: bool
    always_show_controls: bool
    active: bool
    backend: str
    backend_loaded: bool
    showing: str
    last_error: str
    last_error_at: float | None
    display_sleeping: bool
    display_idle_seconds: int

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


def _no_deadline() -> None:
    """The deadline of a timer that never schedules a wake of its own."""
    return None


class _Timer(NamedTuple):
    """One of the repaint loop's timers. *deadline* is when the loop must
    next wake for it (None: nothing scheduled); *fire* is its work on a
    timeout wake, and a truthy result asks for a repaint."""
    name: str
    deadline: Callable[[], "float | None"]
    fire: Callable[[], "bool | None"]


# ---------------------------------------------------------------------------
# Display manager
# ---------------------------------------------------------------------------

class DialDisplay(_TouchEntriesMixin, _PaintersMixin, _PanelMixin, _SnapshotFoldMixin,
                  _RepaintLoopMixin, _ScreenOpenersMixin, _IdleMixin, _PinKeypadMixin, _SettingsMixin):
    # ---------------------------------------------------------------------------
    # 1. Construction
    #
    # Thread: main.
    # Owns: every field (see the table in __init__) and the LOCK ORDER
    # ---------------------------------------------------------------------------

    def __init__(
        self,
        config,
        core: "DialCore",
        logo_path: str = DEFAULT_DISPLAY_LOGO_PATH,
        replay_logo_path: str = DEFAULT_DISPLAY_REPLAY_LOGO_PATH,
        backend_factory=NoOpBackend,
        backend_factory_builder=None,
    ) -> None:
        # FIELD TABLE. "Plain read" is a read with no lock: one reference or number,
        # atomic under the GIL, so a stale value costs at most one extra tick.
        #
        #   _lock                        the one lock; it may enclose a backend push.
        #   _config, _layout, _mm_per_px written under _lock (here, update_config on the
        #                                HTTP thread); plain reads from any thread.
        #   _backend*, _active_screen_type, _showing, _last_error*, _last_frame,
        #   _panel_words                 under _lock (repaint and HTTP threads);
        #                                _backend_open and _showing are also plain reads.
        #   _source_artwork_key, _current_rendered_image, _current_base_image
        #                                under _lock (repaint thread; HTTP via update_config).
        #   _idle_started_at, _display_sleeping
        #                                under _lock; _display_sleeping is also a plain
        #                                read (touch thread, core thread).
        #   _noncomposited_generation    bumped under _lock; plain read by the touch thread.
        #   _overlay_snapshot            written by set_overlay() under the leaf lock;
        #                                plain read.
        #   _overlay_signal              any thread.
        #   _core, _subscription, _repaint_thread, _repaint_stop_event
        #                                lifecycle: set by start() and stop().
        #   _applied, _tick_shown_level  repaint thread, under _apply_lock.
        #   _wifi_setup_window_end       repaint thread only (the effects drain and its timer row).
        #   _touch_activity_pending, _screen_request, _page_request, _pressed,
        #   _repeat_close_reveal, _info_value_index, _info_value_hint(_over),
        #   _output_open_id, _warnings_next, _info_gather_seq
        #                                requests: plain writes from the touch thread and, as the
        #                                effects drain and the timer rows apply what the core
        #                                queued, the repaint thread (no other thread writes one:
        #                                workers post effects instead).
        #                                The repaint thread folds or clears them under _lock.
        #   _press_hold                  the pressed channel's release and shown-at: the touch
        #                                thread marks press and release, the repaint thread
        #                                records pushed frames and holds the folding of a
        #                                released press's requests until it has been shown.
        #   _screen and every state attribute (_selector, _picker, _info, _info_value,
        #   _repeat_screen, _outputs, _eq, _output_detail, _restarting,
        #   _warning_screen, _warnings_page), _info_value_return, _outputs_return,
        #   _repeat_layout_shown
        #                                written under _lock: the repaint thread, the idle
        #                                tick, and the HTTP thread (update_config). The
        #                                touch entries and touch_surface() read them plain.
        #   _pin                         the keypad's state: like the state attributes
        #                                above, except that its taps on the touch thread
        #                                replace it whole (see dial_display_pin).
        #   _pin_request, _pin_dismissed requests: plain writes from the touch thread and
        #                                the fold; the opener consumes _pin_request.
        #   _pin_shown                   repaint thread only.
        #   _pin_service                 set once at startup by set_pin_service().
        #   _settings, _settings_card    the settings menu's and its cards' state: like the
        #                                state attributes above.
        #   _settings_card_request       a request: plain writes from the touch thread and the
        #                                update start's worker; the cards' opener consumes it.
        #   _controls, _repeat_line      collaborators; their modules' tables say who
        #                                writes what.
        #   _get_info_rows               set once at startup by set_info_provider().
        #   _timers                      built below; run by the repaint thread.
        #
        # LOCK ORDER (binding): self._lock may enclose the SPI/backend push
        # (see _display_locked). self._overlay_snapshot_lock is a small LEAF
        # lock used only by set_overlay() to guard the write of a new
        # OverlayState snapshot; it is ALWAYS acquired standalone and is
        # NEVER acquired while self._lock is held, and self._lock is NEVER
        # acquired while it is held. Readers of the snapshot (this class and
        # the repaint thread) never take it at all — a plain attribute read
        # of self._overlay_snapshot is a single object-reference read, which
        # is atomic under the GIL, so no lock is needed to read it safely.
        # This is what keeps touch cadence off self._lock: set_overlay() is
        # the only thing the touch thread ever calls into here, and it never
        # touches self._lock — the touch thread never takes self._lock.
        self._lock = threading.Lock()
        self._config = config
        # Panel size, density and layout: one PanelLayout per config object
        # (dial_display_profiles.panel_layout_for()).
        self._layout = panel_layout_for(config)
        # Physical pixel pitch, always self._layout.mm_per_px;
        # kept as its own attribute because tests and _layout_metrics() read it.
        self._mm_per_px = self._layout.mm_per_px
        # The SPI speed key in force, for noticing a change in update_config().
        self._spi_speed = effective_spi_speed(get_profile_or_default(config.screen_type), config.spi_speed)
        self._logo_path = logo_path
        self._replay_logo_path = replay_logo_path
        self._backend_factory = backend_factory
        # Optional screen_type -> backend-factory resolver for a live screen_type
        # swap. Injected, so this module imports no concrete backend; tests that
        # never swap leave it unset.
        self._backend_factory_builder = backend_factory_builder
        # Pixel work lives in the compositor, which is stateless: one shared
        # instance is safe. This manager does the I/O (fetch, decode, load_logo).
        self._compositor = DialDisplayCompositor()

        self._backend: DisplayBackend | None = None
        self._backend_name = "noop"
        # Profile key of the backend open now ("" when none); self._config.screen_type
        # is what was requested.
        self._active_screen_type = ""
        self._backend_open = False
        self._backend_loaded = False
        self._showing = "noop"
        self._last_error = ""
        self._last_error_at: float | None = None

        # Artwork identity dedupe: only the current rendered image is kept.
        self._source_artwork_key = ""
        self._current_rendered_image = None

        # The frame last pushed to the panel (post-compose, rotate, BGR),
        # kept for screenshots. Never mutated after a push; cleared whenever the
        # panel no longer shows it (disable, sleep, clear, backend swap).
        self._last_frame: Image.Image | None = None
        # The panel frame's bytes as words for the change-region planner, keyed by
        # identity to self._last_frame: (frame, words) or None. A cache, never
        # authority: when the pair no longer names self._last_frame the view is
        # rebuilt, so the places that drop self._last_frame need not know of it.
        self._panel_words = None

        # Set while the logo shows with nothing playing; cleared on activity or disable.
        self._idle_started_at: float | None = None
        self._display_sleeping = False

        self._log_limiter = dial_artwork.RateLimitedLogger()

        self._overlay_snapshot_lock = threading.Lock()
        self._overlay_snapshot = OverlayState()
        self._overlay_signal = _Signal()
        # (service, volume, muted) shown at the end of the last playing tick.
        self._tick_shown_level: tuple = (None, None, False)
        # The appliance model: it folds the appliances on its own thread and
        # publishes snapshots. While started, this view subscribes and its repaint
        # thread folds each into the screen (_apply_snapshot). The caller builds,
        # starts and stops the core.
        self._core = core
        self._core.set_io(CoreIO(
            on_artwork_error=self._record_error, log_limiter=self._log_limiter,
        ))
        self._core.set_eq_veto(self._compact_tier)
        self._core.set_idle_hold(self._holds_idle_state)
        self._subscription: int | None = None
        # The last snapshot folded into the screen, and the lock that keeps two
        # threads (the repaint thread; a test driving the core) from folding at once.
        self._applied = self._core.snapshot()
        self._apply_lock = threading.Lock()
        self._touch_activity_pending = False
        self._repaint_thread: threading.Thread | None = None
        self._repaint_stop_event = threading.Event()
        # The last base image handed to _display_locked (pre-overlay, pre-rotate/BGR):
        # logo or panel-fitted artwork. The repaint thread recomposes it against the
        # newest overlay snapshot when only the overlay changed.
        self._current_base_image = None

        # See _mark_noncomposited_locked().
        self._noncomposited_generation = 0

        # The controls windows and the reveal slide (dial_display_controls).
        self._controls = ControlsReveal()
        # A list's scroll slide (dial_display_list_scroll).
        self._list_scroll = ListScroll()

        # ---- Screen state ------------------------------------------------
        # "main" is the now-playing screen; the other names are the keys of
        # SCREEN_POLICIES.
        self._screen = "main"
        # Last-built rows, refreshed every fold whether or not the list is open
        # (_refresh_list_rows), so opening it never waits. None until the first fold.
        self._selector: ListScreenState | None = None
        # Built once when the repeat screen opens; None while another screen shows.
        self._repeat_screen: ApplianceScreenState | None = None
        # "enable" or "replaying", stamped by _display_repeat_locked from the view
        # it just built; touch_surface() reads it for the compact tier's replay surface.
        self._repeat_layout_shown: str = "enable"
        # The replaying counter's painted-second reference and the main page's
        # replay timer line (dial_display_repeat_line).
        self._repeat_line = RepeatLine()
        # The replay picker's rows and paging, refreshed like self._selector.
        self._picker: ListScreenState | None = None
        # The info page's state: written by its opener (_open_info_locked) and by
        # _gather_info's fold-in (a short-lived daemon thread; one assignment under
        # the lock, no I/O while held).
        self._info: InfoState | None = None
        # Bumped by open_info() each time the page (re)opens; a landing gather
        # drops its result if its captured value no longer matches.
        self._info_gather_seq = 0
        # The compact info page's drill-in state, kept beside self._info (not cleared
        # when the value view opens: the view reads its rows from self._info).
        self._info_value: InfoValueState | None = None
        # The row a LIST_ROW tap on the compact info list chose, consumed by the
        # value view's opener.
        self._info_value_index: int | None = None
        # The (label, text) hint a tap on an unauthorised row asks the value view
        # to show, consumed by the opener like self._info_value_index.
        self._info_value_hint: tuple[str, str] | None = None
        # The screens the pending hint may open over; reset by _open_info_value_locked.
        self._info_value_hint_over: tuple[str, ...] = _HINT_OVER_DEFAULT
        # The screen a hint view returns to: the one it opened over.
        self._info_value_return: str = "selector"
        # Zero-arg callable -> tuple[InfoRow, ...], wired by set_info_provider()
        # after the HTTP server exists. None: _gather_info() uses the placeholders.
        self._get_info_rows = None
        # The outputs list's state (appliance, page, clock). Its rows are the
        # core's, less the outputs another appliance has taken, read at use.
        self._outputs: ApplianceScreenState | None = None
        # The EQ page's state (appliance, clock); its bands are the core's.
        self._eq: "ApplianceScreenState | None" = None

        # The per-output detail page's state.
        self._output_detail: OutputDetailState | None = None
        # The row a LIST_ROW tap on the outputs list chose, consumed by the
        # detail page's opener.
        self._output_open_id: str | None = None
        # The restarting screen's state.
        self._restarting: "RestartingState | None" = None
        # The status page on screen, if any (shared by every status row).
        self._warning_screen: "WarningScreenState | None" = None
        # The warnings card on screen, if any, and a Next tap the touch thread
        # made that the repaint thread has not yet folded in.
        self._warnings_page: "WarningsPageState | None" = None
        self._warnings_next = False
        # The PIN keypad's state while it is up; the (purpose, screens it may
        # open over) it was last asked for; the speaker request this view's X
        # turned away (its token); what its last paint showed, for its timer;
        # and the dial PIN service (set_pin_service()).
        self._pin: "PinScreenState | None" = None
        self._pin_request: "tuple[str, tuple[str, ...]] | None" = None
        self._pin_dismissed: "float | None" = None
        self._pin_shown = None
        self._pin_service = None
        # The settings menu's state, the settings card's, and the card last
        # asked for (see dial_display_settings).
        self._settings: "ListScreenState | None" = None
        self._settings_card: "SettingsCardState | None" = None
        self._settings_card_request = None
        # Monotonic time the wait for the Wi-Fi setup screen runs out after the
        # watcher queued the request; None when no queued request is waiting.
        # Written by the repaint thread only (the effects drain, its timer row).
        self._wifi_setup_window_end: "float | None" = None
        # The (zone, index) pressed on whichever screen shows: one channel for
        # every screen, resolved at compose time against that screen's geometry.
        # index is meaningful only for LIST_ROW.
        self._pressed: "tuple[TouchZone, int | None] | None" = None
        # Whether that press has been released and since when a frame has shown it:
        # what a quick tap's screen change waits on (see dial_display_press).
        self._press_hold = PressHold()
        # One-shot, touch thread only (set by cycle_pages() when a page closes via
        # a DOTS tap, read by consume_repeat_close_reveal()): tells the touch side
        # to reveal the main screen's volume overlay on return.
        self._repeat_close_reveal = False
        # The page the outputs list goes back to ("main", "repeat" or "eq"),
        # recorded by _open_outputs_locked() and kept across the per-output detail
        # page. See _back_target().
        self._outputs_return = "main"
        # Pending touch-thread requests: plain str/int writes, folded into the
        # screen state by _apply_screen_requests_locked. None: no request.
        self._screen_request: str | None = None
        self._page_request = 0

        # The repaint loop's timers, in the order they run on a timeout wake.
        # Each row's callables are methods of this display, so they look up the
        # lock and the collaborators when called.
        self._timers = (
            _Timer("secondary_timeout", _no_deadline, self._check_secondary_timeout),
            _Timer("repeat_line", self._repeat_line_deadline, self._repeat_line_fire),
            _Timer("controls_hidden", self._controls_hidden_deadline, self._controls_hidden_fire),
            _Timer("controls_shown", self._controls_shown_deadline, self._controls_shown_fire),
            _Timer("wifi_flash", self._wifi_flash_deadline, self._wifi_flashing),
            _Timer("alert_pulse", self._alert_pulse_deadline, self._pulse_drawn),
            _Timer("busy_dots", self._busy_dots_deadline, self._busy_dots_showing),
            _Timer("due_status", _no_deadline, self._request_due_status),
            _Timer("reveal", self._reveal_deadline, self._reveal_fire),
            _Timer("list_scroll", self._list_scroll_deadline, self._list_scroll_fire),
            _Timer("pin", self._pin_deadline, self._pin_fire),
            _Timer("wifi_setup_window", self._wifi_setup_window_deadline, self._wifi_setup_window_fire),
            _Timer("press_hold", self._press_hold_deadline, self._press_hold_fire),
            # Last: its deadline drops a timer that has run out.
            _Timer("replay_timer", self._replay_timer_next, self._replay_timer_fire),
        )

    # ---------------------------------------------------------------------------
    # 2. Lifecycle and HTTP facade
    #
    # Thread: main, HTTP (these take self._lock).
    # Owns: _config, _layout, _mm_per_px, _subscription, _repaint_thread, _get_info_rows
    # ---------------------------------------------------------------------------

    def start(self) -> None:
        with self._lock:
            if self._config.fitted:
                self._enable_locked()
        self._repaint_stop_event.clear()
        if self._subscription is None:
            self._subscription = self._core.subscribe(self._core_changed)
        try:
            self._repaint_thread = threading.Thread(
                target=self._repaint_run, daemon=True, name="dial-display-repaint",
            )
            self._repaint_thread.start()
        except Exception as e:
            logging.warning("dial display: failed to start repaint thread: %s", e)
            self._repaint_thread = None
        # Fold in whatever the core has published already.
        self._overlay_signal.poke()

    def stop(self) -> None:
        self._repaint_stop_event.set()
        # Wake the repaint thread out of its Event.wait() so it notices
        # _repaint_stop_event promptly rather than at its next timeout tick.
        self._overlay_signal.set()
        if self._subscription is not None:
            self._core.unsubscribe(self._subscription)
            self._subscription = None
        if self._repaint_thread is not None:
            try:
                self._repaint_thread.join(timeout=2)
            except RuntimeError:
                pass
        with self._lock:
            self._disable_locked()

    def get_status(self) -> dict:
        with self._lock:
            if self._idle_started_at is None:
                idle_seconds = 0
            else:
                idle_seconds = min(
                    DISPLAY_IDLE_SLEEP_SECONDS,
                    int(time.monotonic() - self._idle_started_at),
                )
            return DisplayRuntimeStatus(
                fitted=self._config.fitted,
                rotate=self._config.rotate,
                # The ACTIVE profile, not the configured one: after a failed
                # swap the configured key is the one that would not open, so
                # reporting it here would hide exactly the drift this field
                # exists to expose. Empty while no backend is open.
                screen_type=self._active_screen_type,
                bgr=self._config.bgr,
                always_show_controls=self._config.always_show_controls,
                active=self._backend_open and self._backend_name != "noop",
                backend=self._backend_name,
                backend_loaded=self._backend_loaded,
                showing=self._showing,
                last_error=self._last_error,
                last_error_at=self._last_error_at,
                display_sleeping=self._display_sleeping,
                display_idle_seconds=idle_seconds,
            ).to_dict()

    def latest_frame_png(self) -> bytes | None:
        """The frame most recently pushed to the panel, PNG-encoded as the
        viewer sees it (rotation and colour-order undone), or None when no
        frame is on the panel (never enabled, cleared, asleep). Takes
        self._lock only to snapshot the reference and the two orientation
        flags; the encode runs outside every lock. Never raises."""
        with self._lock:
            frame = self._last_frame
            rotate, bgr = self._config.rotate, self._config.bgr
        if frame is None:
            return None
        try:
            frame = _unfinish(frame, rotate, bgr)
            buf = io.BytesIO()
            frame.save(buf, format="PNG", compress_level=6)
            return buf.getvalue()
        except Exception as e:
            logging.debug("dial display: screenshot encode failed: %s", e)
            return None

    def update_config(self, config) -> dict:
        with self._lock:
            old_config = self._config
            self._config = config
            old_layout = self._layout.layout
            old_speed = self._spi_speed
            self._layout = panel_layout_for(config)
            self._spi_speed = effective_spi_speed(get_profile_or_default(config.screen_type), config.spi_speed)
            self._mm_per_px = self._layout.mm_per_px
            screen_type_changed = old_config.screen_type != config.screen_type
            spi_speed_changed = old_speed != self._spi_speed
            # A screen_type change already drops every cache via the swap
            # branch below, so this is the layout changing under the same
            # screen_type: the one change that leaves every cached frame and
            # list/zone layout built for the other layout without being
            # caught by that path.
            layout_changed = old_layout != self._layout.layout
            if screen_type_changed or spi_speed_changed:
                # Rebuild unconditionally, NOT only when fitted: a screen_type
                # or speed change accepted while the display is off must still
                # be in force when it is later switched on. Rebuilding only
                # under `fitted` leaves the stale factory in place, and the
                # later enable sees no change to react to — so it would
                # silently open the previous profile or clock while status and
                # disk both report the new one.
                self._rebuild_backend_factory_locked(config.screen_type, config.spi_speed)
            if config.fitted:
                if (screen_type_changed or spi_speed_changed) and self._backend_open:
                    # A speed change reopens the backend at the new clock
                    # through the same swap: it pops to the main screen,
                    # shows the logo and redraws.
                    # Swap branch takes precedence over the rotate/bgr
                    # redisplay branch below — for this same update_config()
                    # call the two are mutually exclusive. Redisplaying a
                    # cached frame composed at the OLD backend's dimensions
                    # against the new backend would push a wrong-size frame
                    # (the backend would silently letterbox it), so the swap
                    # clears the cache instead and lets the next poll (or the
                    # logo render below) recompose at the new dims.
                    self._swap_backend_locked()
                else:
                    self._enable_locked()
                    # _enable_locked() is a no-op when the backend is already
                    # open, so a rotate/bgr/always_show_controls-only toggle
                    # needs its own path here — re-display the current frame
                    # under the new settings immediately rather than waiting
                    # for the next poll. Never runs alongside a screen_type
                    # change (see the swap branch above).
                    if layout_changed and self._backend_open and old_config.fitted:
                        # The layout changed under the open backend: every
                        # cached frame was composed for the old layout, and
                        # every list page and zone was laid out in it. Drop
                        # the caches and the frame the panel holds, abandon
                        # the controls window and any list scroll, close the
                        # secondary screens (a keypad closes as cancelled),
                        # show the logo in the new layout at once, and let the
                        # next poll refetch artwork for it.
                        self._source_artwork_key = ""
                        self._current_rendered_image = None
                        self._current_base_image = None
                        self._last_frame = None
                        self._controls.abandon()
                        self._list_scroll.stop()
                        if self._screen == "pin":
                            self._cancel_keypad_locked()
                        self._close_secondary_locked()
                        self._render_logo_locked()
                        self._core.request_fold()
                    else:
                        redisplay_changed = (
                            old_config.fitted and not screen_type_changed
                            and (
                                old_config.rotate != config.rotate
                                or old_config.bgr != config.bgr
                                or old_config.always_show_controls != config.always_show_controls
                            )
                        )
                        if redisplay_changed and self._backend_open:
                            self._redisplay_current_locked()
            else:
                self._disable_locked()
            # The lists' look is drawn into the frame, so a change to it needs
            # a fresh compose rather than a re-push of the cached frame.
            look_changed = (
                old_config.list_background_dim != config.list_background_dim
                or old_config.list_card_transparency != config.list_card_transparency
            )
        if look_changed and config.fitted:
            self._overlay_signal.set()
        return self.get_status()

    def enable(self) -> None:
        with self._lock:
            self._enable_locked()

    def disable(self) -> None:
        with self._lock:
            self._disable_locked()

    def clear(self) -> None:
        with self._lock:
            self._clear_locked()

    def show_logo(self) -> None:
        with self._lock:
            if not (self._backend_open and self._backend is not None):
                return
            if self._showing == "logo":
                return
            self._render_logo_locked()

    def show_starting(self) -> None:
        """Paint the boot splash ("Starting...") as the panel's very first
        frame. Called once by dial_main before any display thread exists:
        opens the backend if it is not open yet (the same single backend
        start() would otherwise open — start()'s own open is then a no-op)
        without the usual logo first frame, and pushes the splash. The
        first poll replaces it: show_logo()/_show_artwork dedupe on
        "logo"/"artwork" and this marks self._showing "starting", so
        neither mistakes the splash for already showing something. A
        repaint tick before that first poll leaves it alone because no base
        image exists yet. Unfitted: a no-op. A failed backend open degrades
        exactly as start() does (backend_open_failed recorded, no-op
        display). Never raises."""
        with self._lock:
            try:
                if not self._config.fitted:
                    return
                if not self._backend_open:
                    self._enable_locked(render_logo=False)
                if not (self._backend_open and self._backend is not None):
                    return
                self._display_starting_locked()
            except Exception:
                logging.warning("dial display: boot splash failed", exc_info=True)

    def display(self, image) -> None:
        with self._lock:
            self._display_locked(image)

    def set_info_provider(self, fn) -> None:
        """Startup wiring (dial_main.py, after the HTTP server exists): a
        zero-arg callable returning an iterable of (label, value) pairs —
        dial_info.gather_dial_info, bound to this dial's own name/version.
        Plain attribute write."""
        self._get_info_rows = fn

    @property
    def core(self) -> DialCore:
        """The appliance model this view paints."""
        return self._core

    def fold_for_tests(self) -> None:
        """Test hook: fold the appliances once on this thread and fold the
        result into the screen: the core's fold, then the snapshot it ends
        in. The core's own thread and the repaint thread do the same in
        production; this is the entry for a caller that has neither running."""
        self._core.fold_once()
        self._apply_pending_snapshot()


    # ---- policy lookups, for the method groups in the mixin modules ----

    def _policy_of(self, name: str) -> "ScreenPolicy":
        """The policy row for screen/request name *name* (see _policy())."""
        return _policy(name)

    def _policies(self):
        """Every screen's policy row, for the mixin modules."""
        return SCREEN_POLICIES.values()

    def _defers_sleep_of(self, screen: str, request: "str | None") -> bool:
        """_defers_sleep() for the mixin modules, which cannot import it."""
        return _defers_sleep(screen, request)


# The table itself is defined after the class body so its `open`/`paint`
# entries can name the class's own (unbound) methods directly.
SCREEN_POLICIES: dict[str, ScreenPolicy] = {
    "main": ScreenPolicy(
        state_attr=None, surface=None,
        open=DialDisplay._open_main_locked, paint=None, paged=False,
        inactivity_timeout_s=None, touch_extends_timeout=False,
        when_nothing_plays=IDLE_KEEP, defers_sleep=False,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="main",
    ),
    "selector": ScreenPolicy(
        state_attr="_selector", surface=(SURFACE_SELECTOR, False, False, False),
        open=functools.partial(DialDisplay._open_list_locked, screen="selector", keep_page_on_return=True), paint=DialDisplay._display_list_locked, paged=True,
        inactivity_timeout_s=SELECTOR_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="main",
        list_state=functools.partial(DialDisplay._build_row_list_state_locked, screen="selector"),
        row_tap=DialDisplay.selector_pick,
    ),
    "picker": ScreenPolicy(
        state_attr="_picker", surface=(SURFACE_PICKER, False, False, False),
        open=functools.partial(DialDisplay._open_list_locked, screen="picker"), paint=DialDisplay._display_list_locked, paged=True,
        # Touch activity extends every list screen's clock.
        inactivity_timeout_s=SELECTOR_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="main",
        list_state=functools.partial(DialDisplay._build_row_list_state_locked, screen="picker"),
        row_tap=DialDisplay.picker_pick,
    ),
    "info": ScreenPolicy(
        state_attr="_info", surface=(SURFACE_INFO, False, False, False),
        open=DialDisplay._open_info_locked, paint=DialDisplay._display_list_locked, paged=True,
        inactivity_timeout_s=SELECTOR_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="main",
        list_state=DialDisplay._build_info_list_state_locked, row_tap=DialDisplay.info_list_row_tap,
    ),
    # The compact info page's own drill-in — a tapped field's own
    # full-screen value, closed by a tap anywhere (LIST_BACK) or its own
    # timeout, back to the list it opened from at the same page.
    "info_value": ScreenPolicy(
        state_attr="_info_value", surface=(SURFACE_INFO_VALUE, False, False, False),
        open=DialDisplay._open_info_value_locked, paint=DialDisplay._display_info_value_locked, paged=False,
        inactivity_timeout_s=SELECTOR_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="info",
    ),
    "repeat": ScreenPolicy(
        state_attr="_repeat_screen", surface=(SURFACE_REPEAT, True, True, True),
        open=DialDisplay._open_repeat_locked, paint=DialDisplay._display_repeat_locked, paged=False,
        inactivity_timeout_s=None, touch_extends_timeout=False,
        when_nothing_plays=IDLE_KEEP_WITH_FOCUS, defers_sleep=False,
        close_reveals_overlay=True, closes_on_focus_clear=True, back_to="main",
        # The replaying layout: Restart/Stop in place of the enable layout's
        # "Repeat Play" control (on compact, time/back where DOTS would be)
        # — see GEOMETRY_REPEAT_REPLAY and touch_surface().
        replay_surface=(SURFACE_REPEAT_REPLAY, True, True, True),
    ),
    # The EQ page: a third page, reached from the same dots as the repeat
    # screen (see cycle_pages()), rich/large only. No inactivity timeout —
    # the dots (or the poll's own closes) are its only exit, same as
    # repeat.
    "eq": ScreenPolicy(
        state_attr="_eq", surface=(SURFACE_EQ, True, True, True),
        open=DialDisplay._open_eq_locked, paint=DialDisplay._display_eq_locked, paged=False,
        inactivity_timeout_s=None, touch_extends_timeout=False,
        when_nothing_plays=IDLE_KEEP_WITH_FOCUS, defers_sleep=False,
        close_reveals_overlay=True, closes_on_focus_clear=True, back_to="main",
        bound_to_appliance=True,
    ),
    "outputs": ScreenPolicy(
        state_attr="_outputs", surface=(SURFACE_OUTPUTS, False, False, False),
        open=DialDisplay._open_outputs_locked, paint=DialDisplay._display_list_locked, paged=True,
        inactivity_timeout_s=SELECTOR_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=True, back_to="main",
        bound_to_appliance=True,
        list_state=DialDisplay._build_outputs_list_state_locked, row_tap=DialDisplay.outputs_row_tap,
    ),
    "output": ScreenPolicy(
        state_attr="_output_detail", surface=(SURFACE_OUTPUT, True, False, False),
        open=DialDisplay._open_output_locked, paint=DialDisplay._display_output_locked, paged=False,
        inactivity_timeout_s=SELECTOR_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=True, back_to="outputs",
        bound_to_appliance=True,
    ),
    # The PIN keypad (the tiers with round buttons), over a speaker's page or
    # the speakers list. No timeout of its own: it closes when what it
    # answers lapses (its purpose has nothing left to read), on X, or with
    # its appliance's focus, back to its purpose's screen.
    "pin": ScreenPolicy(
        state_attr="_pin", surface=(SURFACE_PIN, False, False, False),
        open=DialDisplay._open_pin_locked, paint=DialDisplay._display_pin_locked, paged=False,
        inactivity_timeout_s=None, touch_extends_timeout=False,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=True, back_to="output",
        transient=True,
    ),
    # The settings menu (the tiers with round buttons), from the idle
    # screen's settings button; its rows open the info page and the cards
    # below.
    "settings": ScreenPolicy(
        state_attr="_settings", surface=(SURFACE_SETTINGS, False, False, False),
        open=DialDisplay._open_settings_locked, paint=DialDisplay._display_list_locked, paged=True,
        inactivity_timeout_s=SELECTOR_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="main",
        list_state=DialDisplay._build_settings_list_state_locked, row_tap=DialDisplay.settings_row_tap,
    ),
    # A settings card: software update, or a confirmation. Its X steps back
    # (a card action, see dial_display_settings); its touch surface is the
    # card for the roles its buttons fill (see touch_surface()).
    "settings_card": ScreenPolicy(
        state_attr="_settings_card", surface=(SURFACE_CARD_ROLES["c"], False, False, False),
        open=DialDisplay._open_settings_card_locked, paint=DialDisplay._display_card_locked, paged=False,
        inactivity_timeout_s=SETTINGS_CARD_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="settings",
        transient=True,
    ),
    # The warnings card: reached from the bell, one entry at a time. Closed
    # by Close, by its entries clearing or by its own timeout, and (like the
    # idle screen it sits over) it lets the panel sleep. Its touch surface
    # is the card for the entry's button count (see touch_surface()).
    "warnings": ScreenPolicy(
        state_attr="_warnings_page", surface=None,
        open=DialDisplay._open_warnings_locked, paint=DialDisplay._display_card_locked, paged=False,
        inactivity_timeout_s=SELECTOR_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=False,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="main",
    ),
    # "Restarting...": nothing tappable; ends when the reboot takes the
    # panel down, or falls back to main after RESTARTING_TIMEOUT_SECONDS if
    # the reboot request failed.
    "restarting": ScreenPolicy(
        state_attr="_restarting", surface=(SURFACE_NONE, False, False, False),
        open=DialDisplay._open_restarting_locked, paint=DialDisplay._display_restarting_locked, paged=False,
        inactivity_timeout_s=RESTARTING_TIMEOUT_SECONDS, touch_extends_timeout=False,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="main",
    ),
}


def _status_policy_row(desc: WarningDescriptor) -> ScreenPolicy:
    """The policy row of a status page: opened by the warning manager,
    painted from its descriptor, closed by its Close button or by its source
    clearing the condition. No inactivity timeout: a status stays until
    acted on or cleared. defers_sleep=False: the page sleeps with the normal
    idle timer like the screen it sits over, and comes back on wake if still
    due. Its touch surface is the card for its button count, or the one
    inert surface (SURFACE_NONE) when it has none."""
    surface = _card_surface(len(desc.buttons)) if desc.buttons else SURFACE_NONE
    return ScreenPolicy(
        state_attr="_warning_screen", surface=(surface, False, False, False),
        open=functools.partial(DialDisplay._open_status_locked, warning_id=desc.id),
        paint=DialDisplay._display_card_locked, paged=False,
        inactivity_timeout_s=None, touch_extends_timeout=False,
        when_nothing_plays=IDLE_KEEP, defers_sleep=False,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="main",
    )


for _desc in WARNING_DESCRIPTORS:
    if _desc.kind == KIND_STATUS:
        SCREEN_POLICIES[_desc.screen] = _status_policy_row(_desc)
del _desc


def _policy(name: str) -> ScreenPolicy:
    """The policy row for screen/request name *name*. An unknown name is a
    programming error and raises KeyError — no runtime path can produce one,
    since self._screen and every screen request are only ever set to a
    table key by the entry points above."""
    return SCREEN_POLICIES[name]


def create_dial_display(cfg, core) -> DialDisplay:
    """Build the display manager for dial_main.py wiring, painting *core*
    (built, started and stopped by the caller).

    Builds the backend factory from the configured profile (cfg.display.
    screen_type) at startup, falling back to the default profile if the key
    is unresolvable; whether it is ever opened is controlled by the fitted
    flag in DialDisplay.enable()/update_config(), not by this factory
    choice. Also wires the screen_type -> factory resolver so a live
    screen_type change can rebuild and swap the backend without a restart.
    """
    return DialDisplay(
        config=cfg.display,
        backend_factory=backend_factory_for(cfg.display.screen_type, cfg.display.spi_speed),
        backend_factory_builder=backend_factory_for,
        core=core,
    )
