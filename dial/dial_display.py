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

DialDisplay is ordered by thread. Its sections are below; four of them are
mixin classes in their own modules, kept as methods of the one object
because they share its lock and state, so that no file carries more than
one concern:

  1. Construction: the field table and the lock order.
  2. Lifecycle and HTTP facade.
  3. Touch-thread entries, and the plain-read helpers they share
     (dial_display_touch_entries).
  4. Repaint thread: the loop and its timers.
  5. Repaint thread: request folding and the screen openers, under the lock.
  6. Painters, under the lock (dial_display_painters).
  7. Panel: backend, geometry and transmit, under the lock
     (dial_display_panel).
  8. Snapshot fold and effects (dial_display_fold).
  9. Warnings, idle and sleep.

The constants and small helpers those modules share with this one live in
dial_display_support.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import functools
import io
import logging
import math
import threading
import time
from dataclasses import dataclass
from typing import Callable, NamedTuple

from PIL import Image

from dial_display_compositor import (
    DialDisplayCompositor,
)
from dial_display_views import (
    BellBadge,
    OverlayState,
    WIFI_GREY,
    WIFI_OFF,
    WIFI_RED,
    WIFI_SIGNAL,
)
from dial_display_draw import _unfinish
from dial_display_controls import DEADLINE_PAD_S, ControlsReveal
from dial_display_repeat_line import RepeatLine
from dial_display_image import load_logo
from dial_display_backend import DisplayBackend, NoOpBackend, backend_factory_for
from dial_display_profiles import layout_context_for
from dial_display_state import (
    ApplianceScreenState,
    INFO_PLACEHOLDER_ROWS,
    InfoState,
    InfoValueState,
    ListScreenState,
    OutputDetailState,
    RestartingState,
    WarningScreenState,
    clamp_page,
    wrap_page,
)
import dial_artwork
from dial_core import DialCore, CoreIO
from dial_network import (
    LINK_CONNECTED,
    LINK_DOWN,
)
from dial_values import clamp
from dial_warning_bell import Bell, whole_bell
from dial_warning_page import Card, WarningsPageState, status_card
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
    SURFACE_RESTARTING,
    SURFACE_SELECTOR,
)
from dial_touch_layout import TouchZone
from dial_display_support import (
    DEFAULT_DISPLAY_LOGO_PATH,
    DEFAULT_DISPLAY_REPLAY_LOGO_PATH,
    DISPLAY_IDLE_SLEEP_SECONDS,
    SELECTOR_TIMEOUT_SECONDS,
    _PAGE_ORDER,
    WIFI_FLASH_HALF_PERIOD_S,
    ALERT_PULSE_STEP_S,
    RESTARTING_TIMEOUT_SECONDS,
    _HINT_OVER_DEFAULT,
    _ROW_SOURCES,
    IDLE_KEEP,
    IDLE_KEEP_WITH_FOCUS,
    _card_surface,
)
from dial_display_touch_entries import _TouchEntriesMixin
from dial_display_painters import _PaintersMixin
from dial_display_panel import _PanelMixin
from dial_display_fold import _SnapshotFoldMixin
from dial_warnings import KIND_STATUS, WarningDescriptor

# Names the manager's tests and tools read from this module, though its own
# code no longer uses them since its method groups moved to mixin modules.
from dial_core_state import eq_gain
from dial_display_support import ALERT_PULSE_PERIOD_S, IDLE_ARTIST_TEXT, _alert_pulse_level
from dial_layout_metrics import CONTENT_LARGE, CONTENT_RICH
from dial_warnings import ACTION_CLOSE, ACTION_NEXT, ACTION_RESTART

__all__ = [
    "DialDisplay", "DisplayRuntimeStatus", "SCREEN_POLICIES", "ScreenPolicy", "create_dial_display",
    "eq_gain", "ALERT_PULSE_PERIOD_S", "IDLE_ARTIST_TEXT", "_alert_pulse_level", "CONTENT_LARGE",
    "CONTENT_RICH", "ACTION_CLOSE", "ACTION_NEXT", "ACTION_RESTART",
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

class DialDisplay(_TouchEntriesMixin, _PaintersMixin, _PanelMixin, _SnapshotFoldMixin):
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
        #   _touch_activity_pending, _screen_request, _page_request, _pressed,
        #   _repeat_close_reveal, _info_value_index, _info_value_hint(_over),
        #   _output_open_id, _warnings_next, _info_gather_seq
        #                                requests: plain writes from the touch thread.
        #                                The repaint thread folds or clears them under _lock.
        #   _screen and every state attribute (_selector, _picker, _info, _info_value,
        #   _repeat_screen, _outputs, _eq, _output_detail, _restarting,
        #   _warning_screen, _warnings_page), _info_value_return, _outputs_return,
        #   _repeat_layout_shown
        #                                written under _lock: the repaint thread, the idle
        #                                tick, and the HTTP thread (update_config). The
        #                                touch entries and touch_surface() read them plain.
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
        # Logical (compose) size, physical size and density per logical pixel:
        # one LayoutContext per config object (dial_display_profiles.layout_context_for()).
        self._layout = layout_context_for(config)
        # Physical pixel pitch per logical pixel, always self._layout.mm_per_px;
        # kept as its own attribute because tests and _layout_metrics() read it.
        self._mm_per_px = self._layout.mm_per_px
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

        # The frame last pushed to the panel (post-compose, resample, rotate, BGR),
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
        # The (zone, index) pressed on whichever screen shows: one channel for
        # every screen, resolved at compose time against that screen's geometry.
        # index is meaningful only for LIST_ROW.
        self._pressed: "tuple[TouchZone, int | None] | None" = None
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
            _Timer("due_status", _no_deadline, self._request_due_status),
            _Timer("reveal", self._reveal_deadline, self._reveal_fire),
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
            self._layout = layout_context_for(config)
            self._mm_per_px = self._layout.mm_per_px
            screen_type_changed = old_config.screen_type != config.screen_type
            # A screen_type change already drops every cache via the swap
            # branch below; screen_size_inches alone changes only density,
            # not the logical size, and the existing redisplay_changed path
            # re-pushes the still-valid cached frame for it. So this is
            # narrowed to layout_size alone — the one field that can change
            # what size every cached frame and list/zone layout was built
            # at without also being caught by one of those two paths.
            layout_changed = old_config.layout_size != config.layout_size
            if screen_type_changed:
                # Rebuild unconditionally, NOT only when fitted: a screen_type
                # change accepted while the display is off must still be in
                # force when it is later switched on. Rebuilding only under
                # `fitted` leaves the stale factory in place, and the later
                # enable sees no screen_type change to react to — so it would
                # silently open the previous profile while status and disk
                # both report the new one.
                self._rebuild_backend_factory_locked(config.screen_type)
            if config.fitted:
                if screen_type_changed and self._backend_open:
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
                        # The logical size or density changed under the open
                        # backend: every cached frame was composed at the old
                        # size, and every list page and zone was laid out in
                        # it. Drop the caches, pop to main, show the logo at
                        # the new size at once, and let the next poll refetch
                        # artwork at that size.
                        self._source_artwork_key = ""
                        self._current_rendered_image = None
                        self._current_base_image = None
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
                                or old_config.screen_size_inches != config.screen_size_inches
                            )
                        )
                        if redisplay_changed and self._backend_open:
                            self._redisplay_current_locked()
            else:
                self._disable_locked()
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


    # ---------------------------------------------------------------------------
    # 4. Repaint thread: loop and timers
    #
    # Thread: repaint.
    # Owns: _timers, _repaint_stop_event
    #
    # A dedicated thread, separate from the core's, so a touch-driven overlay update never waits
    # behind the fold cadence and never has to be dispatched from the touch thread itself. The timer
    # rows (deadline and fire methods) are lock-free: plain reads, and the one-shot clears noted on
    # each. The exception is _reveal_fire, which takes the lock for its compare-and-clear.
    # ---------------------------------------------------------------------------

    def _repaint_run(self) -> None:
        while not self._repaint_stop_event.is_set():
            # Wait no longer than the next moment something on screen must
            # change on its own (the replaying counter's next second, a
            # controls-hide window ending, the next frame of the artwork-tap
            # reveal), see _next_repaint_deadline().
            # Never longer than a second either way, so stop() and the
            # once-a-second housekeeping below are still noticed promptly
            # when nothing is scheduled.
            deadline = self._next_repaint_deadline()
            now = time.monotonic()
            timeout = 1.0 if deadline is None else clamp(deadline - now, 0.0, 1.0)
            signaled = self._overlay_signal.wait(timeout=timeout)
            if self._repaint_stop_event.is_set():
                break
            if not signaled:
                # Plain timeout — nothing to do beyond the timers' own
                # work, then go back to waiting. This periodic wake exists
                # only so stop() is noticed promptly even if no overlay
                # signal ever arrives.
                self._run_timers()
                continue
            self._repaint_once()

    def _repaint_once(self) -> None:
        """One wake of the repaint loop that something signalled."""
        # Coalesce: clear the event BEFORE doing any work. Any
        # set_overlay() call that lands after this clear() (including
        # one that lands while we are still repainting below, under
        # self._lock) leaves the event set again, so the next
        # iteration's wait() returns immediately — several rapid
        # signals that land before we get here collapse into this one
        # wake, and _display_locked() below always reads whatever the
        # NEWEST snapshot is at the moment it actually composes, not
        # whichever one triggered this particular wake.
        requested = self._overlay_signal.consume()
        # Fold in what the core has published. A wake that only the core
        # caused paints nothing unless that snapshot says something on
        # screen changed (the fold then paints, or asks for a repaint).
        self._apply_pending_snapshot()
        if not requested:
            return
        with self._lock:
            woke = self._repaint_current_locked()
        if woke:
            self._core.request_fold()

    def _run_timers(self) -> None:
        """The timeout branch: every timer's work, in row order, then one repaint request if any of
        them asked for one."""
        wake = False
        for timer in self._timers:
            if timer.fire():
                wake = True
        if wake:
            self._overlay_signal.set()

    def fire_timer_for_tests(self, name: str) -> None:
        """Test hook: run one timer's work, as the timeout branch does."""
        timer = {t.name: t for t in self._timers}[name]
        if timer.fire():
            self._overlay_signal.set()

    def _next_repaint_deadline(self) -> "float | None":
        """The earliest monotonic time something on screen must change on its own: the earliest
        deadline of the timers, in row order. None when nothing is scheduled, and the caller falls
        back to its own housekeeping cadence. Lock-free plain reads, the discipline
        _check_secondary_timeout() uses."""
        deadlines = []
        for timer in self._timers:
            due = timer.deadline()
            if due is not None:
                deadlines.append(due)
        return min(deadlines) if deadlines else None

    def _repeat_line_deadline(self) -> "float | None":
        """When the replaying counter next needs a paint: the repeat screen's line, while it is the
        screen showing. Lock-free plain reads of the core's published snapshot."""
        if self._screen == "repeat" and self._repeat_screen is not None:
            now = time.monotonic()
            return self._repeat_line.counter_due(self._repeat_record(self._repeat_screen.appliance_id), now)
        return None

    def _repeat_line_fire(self) -> bool:
        """Whether the repeat screen is due a recompose because the replaying counter's current
        second is not the one last painted. Due-ness is decided against the painted second, never
        against where in the second this wake landed, so a late wake or a status re-sync still
        paints the second owed, and a housekeeping wake with the painted second current forces no
        repaint. No HTTP call: the interpolation is local
        (dial_repeat_store.interpolated_position()) and the next fold corrects drift. False while
        the repeat screen is not showing."""
        if self._screen != "repeat":
            return False
        screen = self._repeat_screen
        if screen is None:
            return False
        now = time.monotonic()
        due = self._repeat_line.counter_due(self._repeat_record(screen.appliance_id), now)
        return due is not None and due <= now

    def _controls_hidden_deadline(self) -> "float | None":
        """When an artwork-tap hide window ends and the bands must come back."""
        return self._controls.hidden_deadline(time.monotonic())

    def _controls_hidden_fire(self) -> bool:
        """True exactly when an artwork-tap hide window (hide_controls()) has just ended, so the
        bands return without waiting for a touch or fold. One-shot: expire_hidden() resets the
        deadline to 0.0 (its "not hidden" value), so it does not re-signal every housekeeping tick.
        The repaint this wakes finds the controls back and starts the slide-in."""
        controls = self._controls
        return bool(controls.hidden_until and controls.expire_hidden(time.monotonic()))

    def _controls_shown_deadline(self) -> "float | None":
        """When a compact screen's own controls window ends and the bands
        must step aside."""
        return self._controls.shown_deadline(time.monotonic(), self._compact_tier())

    def _controls_shown_fire(self) -> bool:
        """True exactly when a compact screen's controls window (ControlsReveal.show_compact()) has
        just lapsed, so the bands step aside without waiting for a touch or fold. One-shot:
        expire_shown() resets the deadline to 0.0, the value _compact_controls_hidden() reads as
        hidden. False off the compact tier."""
        controls = self._controls
        return bool(controls.shown_until and controls.expire_shown(time.monotonic(), self._compact_tier()))

    def _wifi_flash_deadline(self) -> "float | None":
        """The idle screen's next flash boundary while it is flashing, so the
        repaint loop wakes onto it."""
        if not self._wifi_flashing():
            return None
        now = time.monotonic()
        half = WIFI_FLASH_HALF_PERIOD_S
        return (math.floor(now / half) + 1) * half + DEADLINE_PAD_S

    def _alert_pulsing(self) -> bool:
        """True while the main screen shows the mute cell's alert (muted, or everything paused):
        the only time the pulse is drawn and the loop has to wake for it. Lock-free plain reads (a
        stale read costs one extra repaint, which sends nothing when the frame is unchanged)."""
        return self._screen == "main" and any(self._alert()) and self._held_overlay(time.monotonic())

    def _idle_bell_pulsing(self) -> bool:
        """True while the idle screen shows the bell (in place of the settings cog), whose glyph
        pulses slowly at the alert's pace. Gated like the Wi-Fi flash: only on screen, with the
        backend open and the panel awake. Lock-free plain reads."""
        return (
            self._screen == "main" and self._core.snapshot().now_playing is None
            and self._backend_open and not self._display_sleeping
            and self._bell_badge() is not None
        )

    def _pulse_drawn(self) -> bool:
        """True while either slow pulse is on screen (the mute/pause alert, or the idle bell)."""
        return self._alert_pulsing() or self._idle_bell_pulsing()

    def _alert_pulse_deadline(self) -> "float | None":
        """The pulse's next step while it is drawn, so the repaint loop wakes onto it."""
        if not self._pulse_drawn():
            return None
        step = ALERT_PULSE_STEP_S
        return (math.floor(time.monotonic() / step) + 1) * step + DEADLINE_PAD_S

    def _reveal_deadline(self) -> "float | None":
        """When the next frame of a reveal slide, or its settled frame, is due."""
        return self._controls.reveal_deadline(time.monotonic())

    def _reveal_fire(self) -> bool:
        """True while a reveal slide is running, and once more the moment it has ended, so the
        settled frame paints at once. The loop's wait has already been sized onto the next frame.
        One-shot at the end: the slide's start is cleared by a compare-and-clear under self._lock
        (the loop does not hold it at this point), which leaves a slide the painters stamped since
        the start was read."""
        controls = self._controls
        started = controls.started_at
        if not started:
            return False
        if controls.slide_over(started, time.monotonic()):
            with self._lock:
                controls.clear_slide_if(started)
        return True

    def _replay_timer_deadline(self, now: float) -> "float | None":
        """When the main page's replay timer line next needs a paint (_replay_timer_locked()), or
        None when no timer is on screen. Plain reads and lock-free plain writes, the same discipline
        as RepeatLine.arm(); reads the core's published snapshot."""
        if self._repeat_line.timer_id is None or self._screen != "main" or self._display_sleeping:
            return None
        return self._repeat_line.timer_deadline(now, self._repeat_record)

    def _replay_timer_next(self) -> "float | None":
        """The replay timer line's deadline at the current time."""
        return self._replay_timer_deadline(time.monotonic())

    def _replay_timer_fire(self) -> bool:
        """Whether the main page's replay timer line is due a repaint (see
        _replay_timer_deadline())."""
        now = time.monotonic()
        deadline = self._replay_timer_deadline(now)
        if deadline is not None and deadline <= now:
            self._repeat_line.timer_fired(now)
            return True
        return False

    # ---------------------------------------------------------------------------
    # 5. Repaint thread: request folding and openers
    #
    # Thread: repaint, HTTP (under self._lock).
    # Owns: _screen and every state attribute, _outputs_return, _info_value_return
    # ---------------------------------------------------------------------------

    def _apply_touch_activity_locked(self) -> bool:
        """Apply a pending touch-activity notification. Caller holds self._lock; runs on the repaint
        thread.

        Returns True when this call woke the display from sleep; the caller then asks the core for a
        fold (core.request_fold()) AFTER releasing self._lock."""
        if not self._touch_activity_pending:
            return False
        self._touch_activity_pending = False
        self._idle_started_at = None
        policy = _policy(self._screen)
        if policy.touch_extends_timeout:
            # Touch activity while this screen is open extends its own
            # inactivity timeout — see ScreenPolicy.touch_extends_timeout
            # and the _repaint_run timeout branch below.
            state = getattr(self, policy.state_attr)
            if state is not None:
                setattr(self, policy.state_attr, dataclasses.replace(state, opened_at=time.monotonic()))
        if self._display_sleeping:
            self._wake_locked()
            return True
        return False

    def _apply_screen_requests_locked(self) -> None:
        """Fold pending touch-thread requests (open_selector(), close_list(), list_page(),
        cycle_pages(), open_picker() and the rest) into self._screen and the per-screen state, via
        the screen policy table. The requested row's `open` decides whether the switch happens (it
        can refuse and leave the current screen showing); a switch clears the pressed channel; a
        pending page delta applies to the showing row when it is paged. Caller holds self._lock;
        runs on the repaint thread only."""
        previous_screen = self._screen
        request = self._screen_request
        self._screen_request = None
        delta = self._page_request
        self._page_request = 0
        if self._warnings_next:
            self._warnings_next = False
            if self._warnings_page is not None:
                self._warnings_page = self._warnings_page.stepped(self._bell())

        if request is not None:
            opened = _policy(request).open(self)
            if previous_screen in ("outputs", "output") and request in ("repeat", "eq"):
                # Back from the outputs screens to the page that opened
                # them. That page may have nothing left to show (the replay
                # was dropped, the EQ capability went away): fall back to
                # main rather than leave the list up. Either way the
                # outputs screens' own state goes with them.
                if opened:
                    self._outputs = None
                    self._output_detail = None
                    self._output_open_id = None
                else:
                    self._close_secondary_locked()

        if self._screen != previous_screen:
            # A press on a zone the new screen shares with the old one
            # (e.g. DOTS/NAME/MUTE, shared between the main and repeat
            # screens) must not carry its wash onto the screen it opens.
            self._pressed = None
            # A screen the user just opened (repeat) or was returned to
            # (main after DOTS, or after a stop — see _apply_repeat_outcome())
            # shows its own controls for a fresh window on the compact
            # tier; a no-op off it.
            self._controls.show_compact(time.monotonic())
            # A hide window and any reveal slide belong to the screen they
            # started on; a screen change abandons both rather than
            # resuming them later.
            self._controls.abandon()

        policy = _policy(self._screen)
        if delta and policy.paged:
            active = getattr(self, policy.state_attr)
            if active is not None:
                rows_per_page = self._rows_per_page()
                page_fn = wrap_page if self._compact_tier() else clamp_page
                new_page = page_fn(active.page + delta, len(self._rows_of(active)), rows_per_page)
                if new_page != active.page:
                    setattr(self, policy.state_attr, dataclasses.replace(active, page=new_page))

    def _check_secondary_timeout(self) -> None:
        """Close the screen showing after its own inactivity timeout
        (ScreenPolicy.inactivity_timeout_s; a screen with none is never closed from here). Runs as a
        timer row on the repaint thread's timeout wake, so it fires even when nothing signals a
        repaint.

        self._screen and the per-screen state are read lock-free: every write is under self._lock
        and a plain reference assignment, so a stale read costs at most one extra tick. The close
        itself is applied under the lock."""
        policy = _policy(self._screen)
        if policy.inactivity_timeout_s is None:
            return
        state = getattr(self, policy.state_attr)
        if state is None:
            return
        if time.monotonic() - state.opened_at >= policy.inactivity_timeout_s:
            if self._screen in ("outputs", "output") and self._outputs_return != "main":
                # Timing out of the outputs screens goes back to the main
                # page they were opened from, like closing the list does.
                if self._screen_request is None:
                    self._request_back("outputs")
                return
            with self._lock:
                self._close_secondary_locked()

    def _close_secondary_locked(self) -> None:
        """Pop to the main screen from any secondary screen. Caller holds self._lock. Called from
        request folding and the idle tick on the repaint thread, from sleep, disable and a backend
        swap (so a later wake never resumes on a stale secondary screen), when the focused appliance
        changes under a bound screen, and as the fallback for a stale selector_pick(), picker_pick()
        or outputs_row_tap() index.

        Every screen's state_attr is cleared from the policy table, so a screen added to the table
        is popped without a further edit."""
        self._screen = "main"
        for policy in SCREEN_POLICIES.values():
            if policy.state_attr is not None:
                setattr(self, policy.state_attr, None)
        self._output_open_id = None
        self._pressed = None
        self._overlay_signal.set()

    def _open_main_locked(self) -> bool:
        """The "main" row's opener: pop to main."""
        self._close_secondary_locked()
        return True

    def _open_list_locked(self, screen: str, keep_page_on_return: bool = False) -> bool:
        """The opener of the row-list screen *screen* ("selector" or "picker"): open, or re-open, at
        page 0 with a restarted inactivity clock, with the rows of the core's current snapshot.
        Returning to the main screen clears every screen's state, and a tick rebuilds the rows only
        every few seconds when nothing changes, so the rows are not carried over: a list opened
        straight after a return would show its placeholder until the next tick. It does not clear
        another screen's state on a direct switch; _close_secondary_locked is the one place that
        does. With *keep_page_on_return*, a return from the unauthorised-row hint keeps the page the
        row was tapped on."""
        attr = _policy(screen).state_attr
        prev = getattr(self, attr)
        rows = _ROW_SOURCES[screen](self._core.snapshot())
        page = prev.page if (keep_page_on_return and self._screen == "info_value" and prev is not None) else 0
        setattr(self, attr, ListScreenState(rows=rows, page=page, opened_at=time.monotonic()))
        self._screen = screen
        return True

    def _open_info_locked(self) -> bool:
        """The info row's opener: open at once with whatever rows the last
        gather left (or the placeholders, on a fresh open), a restarted
        inactivity clock, and page 0 — except when this is a return from
        the compact info page's own value view (self._screen ==
        "info_value"), which preserves the list's page instead of
        resetting it, so tapping back from a later page does not jump the
        list back to its first one. The actual data lands separately, from
        the daemon thread open_info() already started — see _gather_info()."""
        rows = self._info.rows if self._info is not None else INFO_PLACEHOLDER_ROWS
        page = self._info.page if (self._screen == "info_value" and self._info is not None) else 0
        self._info = InfoState(
            rows=rows, page=page, opened_at=time.monotonic(),
        )
        self._screen = "info"
        return True

    def _open_info_value_locked(self) -> bool:
        """The compact info page's own drill-in opener: refuse (the list
        stays showing) when the info list is not open or the touch-chosen
        index (self._info_value_index, set by info_row_tap()) no longer
        names a row in it — either way self._info is left untouched, since
        the view is the list's child and its own back_to returns there.

        A pending hint (self._info_value_hint, from an unauthorised selector
        row, a speaker that needs pairing or one that could not start) opens
        the view over the screen it came from instead, only while one of the
        screens the hint named (self._info_value_hint_over) is showing; that
        screen's state is left untouched."""
        hint, self._info_value_hint = self._info_value_hint, None
        over, self._info_value_hint_over = self._info_value_hint_over, _HINT_OVER_DEFAULT
        if hint is not None:
            if self._screen not in over:
                return False
            self._info_value_return = self._screen
            self._info_value = InfoValueState(index=0, opened_at=time.monotonic(), hint=hint)
            self._screen = "info_value"
            return True
        state, index = self._info, self._info_value_index
        self._info_value_index = None
        if self._screen != "info" or state is None or index is None or not (0 <= index < len(state.rows)):
            return False
        self._info_value = InfoValueState(index=index, opened_at=time.monotonic())
        self._screen = "info_value"
        return True

    def _open_repeat_locked(self) -> bool:
        """The repeat row's opener: open the page for the focused/reporting
        appliance in the newest snapshot's roster, or refuse (leaving the
        current screen in place) when there is none or it has dropped out
        of the roster. Caller holds self._lock."""
        entry = self._focused_entry(self._core.snapshot())
        if entry is None:
            return False
        screen = ApplianceScreenState(entry.appliance_id, entry.service_name, time.monotonic())
        # A fresh open re-anchors the counter: the first replaying frame
        # paints whatever second is current, never held against a value
        # painted before the screen was last closed.
        self._repeat_line.reset_counter()
        self._repeat_screen = screen
        self._screen = "repeat"
        return True

    def _open_eq_locked(self) -> bool:
        """The EQ row's opener: refuse when there is no focused/reporting
        appliance advertising the capability, or the current tier has no EQ
        page (see the snapshot's eq_available); otherwise open. The
        readings are the core's, which holds the last one while the page is
        watched, so a quick cycle away and back does not blank the bars."""
        if not self._core.snapshot().eq_available:
            return False
        entry = self._capable_target_lockfree("dial_eq")
        if entry is None:
            return False
        self._eq = ApplianceScreenState(entry.appliance_id, entry.service_name, time.monotonic())
        self._screen = "eq"
        return True

    def _open_outputs_locked(self) -> bool:
        """The outputs row's opener: refuse when there is no focused/
        reporting appliance advertising the capability (see
        _capable_target_lockfree()); otherwise open at page 0. The rows are
        the core's, which holds the last fetched list while the screen is
        watched, so a quick close/reopen does not flash back to
        "Loading"."""
        entry = self._capable_target_lockfree("dial_outputs")
        if entry is None:
            return False
        if self._screen in _PAGE_ORDER:
            # Opened from one of the three main pages: close back to it.
            # (Coming back up from the per-output detail page keeps the
            # page the list was first opened from.)
            self._outputs_return = self._screen
        elif self._screen != "output":
            self._outputs_return = "main"
        self._outputs = ApplianceScreenState(entry.appliance_id, entry.service_name, time.monotonic())
        self._screen = "outputs"
        return True

    def _open_output_locked(self) -> bool:
        """The per-output detail row's opener: refuse when the outputs
        list is not open or the touch-chosen row id (self._output_open_id,
        set by outputs_row_tap()) is no longer in its rows — either way the
        current screen (the outputs list) stays showing."""
        state, output_id = self._outputs, self._output_open_id
        self._output_open_id = None
        if output_id is None and self._screen == "info_value" and self._output_detail is not None:
            # Back from a hint that opened over this page: the page's own
            # state is still here, so show it again with a fresh clock.
            output_id = self._output_detail.output_id
        if state is None or output_id is None or not any(r.id == output_id for r in self._rows_of(state)):
            return False
        self._output_detail = OutputDetailState(
            appliance_id=state.appliance_id, output_id=output_id, opened_at=time.monotonic(),
        )
        self._screen = "output"
        return True

    def _open_status_locked(self, warning_id: str) -> bool:
        """Every status row's opener (bound per row with functools.partial
        in the policy table): refuse while the dial is restarting (that
        screen must stay until the reboot lands or times out) and while a
        higher-priority status is already up; otherwise open with a fresh
        clock. A page that is already showing this status is reopened in
        place (same screen, fresh clock). An interrupting status first pops
        whatever secondary screen is up (the warnings card included) and
        wakes a sleeping panel."""
        if self._screen == "restarting":
            return False
        warnings = self._core.warnings
        desc = warnings.descriptor(warning_id)
        if desc is None:
            return False
        showing = self._warning_screen
        showing_desc = warnings.descriptor(showing.warning_id) if showing is not None else None
        if (
            showing_desc is not None and showing.warning_id != warning_id
            and showing_desc.priority > desc.priority
            and warnings.is_active(showing.warning_id)
        ):
            return False
        if desc.interrupting:
            if self._screen != "main":
                self._close_secondary_locked()
            if self._display_sleeping:
                self._wake_locked()
                if self._screen_request == desc.screen:
                    self._screen_request = None
        self._warning_screen = WarningScreenState(warning_id=warning_id, opened_at=time.monotonic())
        self._screen = desc.screen
        return True

    def _open_warnings_locked(self) -> bool:
        """The warnings row's opener: the card of what the bell holds, on
        its first entry. Refused while the dial is restarting or a status
        page is up, and when the bell is empty."""
        if self._screen == "restarting" or self._warning_screen is not None:
            return False
        page = WarningsPageState.open(self._bell(), time.monotonic())
        if page is None:
            return False
        self._warnings_page = page
        self._screen = "warnings"
        return True

    def _open_restarting_locked(self) -> bool:
        """The restarting row's opener: always opens, and drops the warnings
        card's own state on the way (this is the one screen reached directly
        from it, and it never returns there)."""
        self._warning_screen = None
        self._warnings_page = None
        self._restarting = RestartingState(opened_at=time.monotonic())
        self._screen = "restarting"
        return True


    # ---------------------------------------------------------------------------
    # 9. Warnings, idle and sleep
    #
    # Thread: repaint; _holds_idle_state is read on the core thread.
    # Owns: _warning_screen, _warnings_page, _idle_started_at, _display_sleeping
    # ---------------------------------------------------------------------------

    def _request_due_status(self, wake: bool = False) -> None:
        """Request the page of the due status, if any. An interrupting status is requested over a
        secondary screen (the opener pops it), over a lower-priority status page and over a pending
        request other than the restart screen's, and with wake=True into a sleeping panel (the
        opener wakes it); it is not requested again while its own page is up. Also called from the
        repaint thread's timeout branch (the due_status timer), so a status the opener refused is
        requested again. Callable with or without self._lock: plain reads and one plain request
        write, the same writes the core's source effects make."""
        desc = self._core.warnings.due_status()
        if desc is None:
            return
        if desc.interrupting:
            if self._screen in ("restarting", desc.screen) or self._screen_request == "restarting":
                return
            if self._display_sleeping and not wake:
                return
        elif self._display_sleeping or self._screen != "main" or self._screen_request is not None:
            return
        self._screen_request = desc.screen
        self._overlay_signal.set()

    def _bell(self, snap=None) -> Bell:
        """What the bell holds: the dial's own warnings and those of every
        appliance on its roster, from *snap* (the core's latest by default)."""
        return whole_bell(snap if snap is not None else self._core.snapshot(), self._core.warnings.descriptors())

    def _bell_badge(self, snap=None) -> "BellBadge | None":
        """The bell as the compositor draws it, None when it holds nothing."""
        bell = self._bell(snap)
        return BellBadge(bell.severity, bell.count) if bell.count else None

    def _warnings_card(self, bell: Bell) -> tuple:
        """(page, card) for the warnings page against *bell*: the page with
        its entry still on show, and that entry's card; (None, None) when
        there is no page or no entry of it remains."""
        page = self._warnings_page.synced(bell) if self._warnings_page is not None else None
        return page, (page.card(bell) if page is not None else None)

    def _status_card(self) -> "Card | None":
        """The card of the status page on screen, None when there is none or
        its status has ended."""
        showing = self._warning_screen
        warnings = self._core.warnings
        desc = warnings.descriptor(showing.warning_id) if showing is not None else None
        if desc is None or not warnings.is_active(desc.id):
            return None
        return status_card(desc, warnings.reading(desc.id))

    def _wifi_link(self) -> str:
        """The latest link verdict, or "unknown" before the first poll.
        Plain reference read, safe from any thread."""
        view = self._core.snapshot().network
        return view.link if view is not None else "unknown"

    def _wifi_flashing(self) -> bool:
        """True exactly while the idle screen is on screen and the link is down: the only time the
        flash is drawn and the loop has to wake for it. Lock-free plain reads (a stale read costs
        one extra repaint)."""
        return (
            self._screen == "main" and self._core.snapshot().now_playing is None
            and self._backend_open and not self._display_sleeping
            and self._wifi_link() == LINK_DOWN
        )

    @staticmethod
    def _wifi_alarm_phase(now: float) -> bool:
        """Which half of the flash *now* falls in: True is the emphasised
        half (red after a lost link, blank while still connecting), False
        the grey half."""
        return int(now // WIFI_FLASH_HALF_PERIOD_S) % 2 == 0

    def _idle_wifi_args_locked(self) -> "tuple[int, str]":
        """(wifi_bars, wifi_style) for compose_idle(): steady lit arcs while connected; while down,
        the flash's current half, grey, and on the emphasised half red (the link was lost after
        having connected since boot) or nothing (never connected yet: the dial is still connecting,
        which is not an alarm); a steady all-grey glyph while the link is ignored or unknown. Caller
        holds self._lock."""
        view = self._core.snapshot().network
        if view is None:
            return 0, WIFI_GREY
        if view.link == LINK_CONNECTED:
            return view.bars, WIFI_SIGNAL
        if view.link == LINK_DOWN:
            if not self._wifi_alarm_phase(time.monotonic()):
                return 0, WIFI_GREY
            return 0, (WIFI_RED if self._core.snapshot().wifi_ever_connected else WIFI_OFF)
        return 0, WIFI_GREY

    def _display_idle_locked(self) -> None:
        """Compose and push the idle-screen frame: the "replay available" logo whenever the idle
        affordance is due, else the plain logo stored as the current base. Either way it carries the
        Wi-Fi status glyph top-left (steady bars while connected; while down, the grey/red flash
        after a lost link or the grey/blank flash while still connecting) and the warning bell
        top-right while the bell holds anything, with no volume/mute overlay. Reached whenever
        nothing is playing (_idle_chassis_due_locked). Degrades to the plain base if the replay
        image cannot be loaded. Caller holds self._lock; a no-op if the backend is closed or nothing
        has been rendered."""
        if not (self._backend_open and self._backend is not None):
            return
        if self._current_base_image is None:
            return
        # The idle screen draws no controls; the next now-playing frame has
        # nothing comparable before it and must not slide in or out.
        self._controls.abandon_slide()
        metrics = self._layout_metrics()
        base = (
            (load_logo(self._replay_logo_path, metrics.width, metrics.height) if self._core.snapshot().idle_affordance else None)
            or self._current_base_image
        )
        wifi_bars, wifi_style = self._idle_wifi_args_locked()
        bell = self._bell_badge()
        self._paint_locked(
            self._compositor.compose_idle, base, metrics=metrics,
            wifi_bars=wifi_bars, wifi_style=wifi_style, bell=bell,
            bell_level=_alert_pulse_level(time.monotonic()) if bell is not None else 1.0,
            pressed=self._pressed_zone(),
        )

    def _holds_idle_state(self, focus_cleared: bool) -> bool:
        """True when a fold finding nothing playing must leave what the core reports as it is: the
        panel is asleep, is about to sleep on this tick's idle clock, or has a list up (or being
        opened) that its own timeout closes. The same decision _apply_idle_tick acts on, taking the
        screen a cleared focus closes as already closed. Plain reads; runs on the core thread."""
        if self._display_sleeping:
            return True
        screen = self._screen
        if focus_cleared and _policy(screen).closes_on_focus_clear:
            screen = "main"
        if _defers_sleep(screen, self._screen_request):
            return True
        started = self._idle_started_at
        return started is not None and time.monotonic() - started >= DISPLAY_IDLE_SLEEP_SECONDS

    def _sleep_locked(self) -> None:
        # Pop to the main screen before the backlight goes off — the
        # appliance list must never be the last thing left on screen
        # (see also the empty-target branch in _apply_idle_tick, which is the
        # only path that can reach sleep with a fresh reason to check).
        self._close_secondary_locked()
        if self._backend_open and self._backend is not None:
            try:
                self._backend.sleep()
            except Exception as e:
                self._record_error_locked("display_sleep_failed")
                logging.debug("dial display: backend sleep raised: %s", e)
        self._display_sleeping = True
        self._showing = "sleeping"
        self._source_artwork_key = ""
        self._current_rendered_image = None
        self._last_frame = None
        logging.info("dial display: idle %ds — sleeping", DISPLAY_IDLE_SLEEP_SECONDS)
        self._mark_noncomposited_locked()

    def _wake_locked(self) -> None:
        if self._backend_open and self._backend is not None:
            try:
                self._backend.wake()
            except Exception as e:
                self._record_error_locked("display_wake_failed")
                logging.debug("dial display: backend wake raised: %s", e)
        self._display_sleeping = False
        # The cached-artwork fast path in _show_artwork and the show_logo
        # dedupe both skip rendering when _showing looks unchanged — force
        # the next render to actually paint by clearing the known artwork
        # url and setting a showing value neither path treats as "already
        # shown".
        self._showing = "waking"
        self._source_artwork_key = ""
        logging.info("dial display: activity resumed — waking")
        # A status that was popped by sleep, or became due while asleep,
        # comes straight back: the request lands before the repaint that
        # follows this wake folds its screen requests.
        self._request_due_status()

    # ---- policy lookups, for the method groups in the mixin modules ----

    def _policy_of(self, name: str) -> "ScreenPolicy":
        """The policy row for screen/request name *name* (see _policy())."""
        return _policy(name)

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
    ),
    "picker": ScreenPolicy(
        state_attr="_picker", surface=(SURFACE_PICKER, False, False, False),
        open=functools.partial(DialDisplay._open_list_locked, screen="picker"), paint=DialDisplay._display_list_locked, paged=True,
        # Touch activity extends every list screen's clock.
        inactivity_timeout_s=SELECTOR_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="main",
    ),
    "info": ScreenPolicy(
        state_attr="_info", surface=(SURFACE_INFO, False, False, False),
        open=DialDisplay._open_info_locked, paint=DialDisplay._display_list_locked, paged=True,
        inactivity_timeout_s=SELECTOR_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=False, back_to="main",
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
    ),
    "output": ScreenPolicy(
        state_attr="_output_detail", surface=(SURFACE_OUTPUT, True, False, False),
        open=DialDisplay._open_output_locked, paint=DialDisplay._display_output_locked, paged=False,
        inactivity_timeout_s=SELECTOR_TIMEOUT_SECONDS, touch_extends_timeout=True,
        when_nothing_plays=IDLE_KEEP, defers_sleep=True,
        close_reveals_overlay=False, closes_on_focus_clear=True, back_to="outputs",
        bound_to_appliance=True,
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
        state_attr="_restarting", surface=(SURFACE_RESTARTING, False, False, False),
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
    due. Its touch surface is the card for its button count, or the inert
    one named after it when it has none."""
    surface = _card_surface(len(desc.buttons)) if desc.buttons else desc.screen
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
        backend_factory=backend_factory_for(cfg.display.screen_type),
        backend_factory_builder=backend_factory_for,
        core=core,
    )
