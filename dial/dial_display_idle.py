"""dial_display_idle.py — DialDisplay's warnings, idle and sleep.

A mixin, not a collaborator: these methods share the manager's lock and
state by design, so they stay methods of the one DialDisplay object
(dial_display.py), grouped here to keep each file to one concern. They
read and write these manager fields, all set up in DialDisplay.__init__:

    _backend, _backend_open, _compositor, _controls, _core,
    _current_base_image, _current_rendered_image, _display_sleeping,
    _idle_started_at, _last_frame, _lock, _overlay_signal,
    _replay_logo_path, _screen, _screen_request, _showing,
    _source_artwork_key, _warning_screen, _warnings_page

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import logging
import time

from dial_display_views import (
    BellBadge,
    WIFI_GREY,
    WIFI_OFF,
    WIFI_RED,
    WIFI_SIGNAL,
)
from dial_display_image import load_logo
from dial_display_state import ScreenRequest
from dial_network import (
    LINK_CONNECTED,
    LINK_DOWN,
)
from dial_warning_bell import Bell, whole_bell
from dial_warning_page import Card, status_card
from dial_display_support import DISPLAY_IDLE_SLEEP_SECONDS, WIFI_FLASH_HALF_PERIOD_S, _alert_pulse_level


class _IdleMixin:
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
            if self._screen in ("restarting", desc.screen) or self._requested_screen() == "restarting":
                return
            if self._display_sleeping and not wake:
                return
        elif self._display_sleeping or self._screen != "main" or self._screen_request is not None:
            return
        self._screen_request = ScreenRequest(desc.screen)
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

    def _screen_card(self) -> "Card | None":
        """The card of the card screen showing other than the warnings page:
        a settings card, else the status page's (see _status_card)."""
        if self._screen == "settings_card":
            return self._settings_card_shown()
        return self._status_card()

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
        if focus_cleared and self._closes_on_focus_clear_of(screen):
            screen = "main"
        if self._defers_sleep_of(screen, self._requested_screen()):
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
