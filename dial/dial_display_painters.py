"""dial_display_painters.py — DialDisplay's painters, under the lock.

A mixin, not a collaborator: these methods share the manager's lock and
state by design, so they stay methods of the one DialDisplay object
(dial_display.py), grouped here to keep each file to one concern. They
read and write these manager fields, all set up in DialDisplay.__init__:

    _backend, _backend_open, _compositor, _config, _controls, _core,
    _current_base_image, _current_rendered_image, _eq, _info, _info_value,
    _lock, _log_limiter, _logo_path, _output_detail, _outputs,
    _overlay_signal, _overlay_snapshot, _policy_of, _pressed,
    _repeat_layout_shown, _repeat_line, _repeat_screen, _screen,
    _screen_request, _selector, _showing, _source_artwork_key,
    _warnings_page

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import dataclasses
import logging
import time

from PIL import Image

from dial_display_views import (
    EqViewState,
    InfoValueView,
    ListState,
    OUTPUTS_TITLE,
    OutputViewState,
    OverlayState,
    PICKER_TITLE,
    ROW_MARK_NONE,
    ROW_MARK_PLAY,
    RepeatViewState,
    SELECTOR_TITLE,
    WarningView,
)
from dial_display_image import load_logo
from dial_display_palette import TRANSITION_RGB
from dial_display_state import (
    ApplianceScreenState,
    INFO_PLACEHOLDER_ROWS,
    INFO_TITLE,
    eq_loaded,
    held_eq,
    held_outputs,
    list_state_for,
    offerable,
    output_list_row,
    rows_per_page_for,
)
from dial_core_state import (
    OutputRow,
    awaiting_title,
    title_fallback,
    eq_gain,
)
from dial_mdns import appliance_display_name
from dial_layout_metrics import (
    CONTENT_COMPACT,
    CONTENT_LARGE,
    CONTENT_RICH,
    LayoutMetrics,
)
from dial_touch_layout import CARD_BUTTON_ZONES
from dial_display_support import (
    _alert_pulse_level,
    _HIDDEN_OVERLAY,
    IDLE_ARTIST_TEXT,
    _REPEAT_LAYOUTS,
    _ROW_LISTS,
)


class _PaintersMixin:
    # ---------------------------------------------------------------------------
    # 6. Painters
    #
    # Thread: repaint, HTTP (under self._lock).
    # Owns: _current_base_image, _repeat_layout_shown, the collaborators' lock-owned fields
    # ---------------------------------------------------------------------------

    def _repaint_current_locked(self) -> bool:
        """Recompose and push the current screen, for a repaint where only the overlay or the screen
        itself changed. A no-op if the backend is closed.

        Returns True when applying pending touch activity woke the display
        (_apply_touch_activity_locked), so the caller can run the wake-pass side effects outside
        self._lock."""
        # Wake first if touch asked for it, so the backlight is on before
        # the frame is pushed rather than one repaint later.
        woke = self._apply_touch_activity_locked()
        # Fold any pending open_selector()/close_list()/list_page()
        # request into self._screen/self._selector before deciding what to
        # paint — see _apply_screen_requests_locked().
        self._apply_screen_requests_locked()
        if not (self._backend_open and self._backend is not None):
            return woke
        policy = self._policy_of(self._screen)
        if policy.paint is not None:
            policy.paint(self)
            return woke
        # Main has no policy paint of its own — the idle chassis vs. bare
        # artwork/logo choice depends on artwork, affordance and now-
        # playing, none of which the table carries.
        if self._current_base_image is None:
            return woke
        if self._idle_chassis_due_locked():
            self._display_idle_locked()
            return woke
        self._display_locked(self._current_base_image)
        return woke

    def _idle_chassis_due_locked(self) -> bool:
        """True whenever the idle screen's own compose path (compose_idle: the corner glyphs, no
        volume/mute overlay) replaces the ordinary overlay compose: whenever nothing is playing, not
        only while the "tap to replay" affordance is due. Which base image it shows (the
        replay-available logo or the plain one) is decided by the affordance alone
        (_display_idle_locked). touch_surface()'s "idle" surface follows the same rule."""
        return self._screen == "main" and self._core.snapshot().now_playing is None

    def _display_locked(self, image) -> None:
        """Compose and write *image* to the backend: the one hand-off every frame reaches on its way
        to hardware. Caller holds self._lock.

        *image* is an already panel-sized base (logo, cached artwork or a freshly fitted frame); the
        compositor here applies only overlay, rotate and BGR, so self._current_rendered_image stays
        untransformed and a rotate or bgr toggle can re-display it without refetching. The compose
        reads the CURRENT overlay snapshot with no lock (see LOCK ORDER in __init__), so a
        fold-driven repaint landing mid-touch recomposes the overlay rather than wiping it. *image*
        is cached as self._current_base_image so the repaint thread can recompose it against a newer
        overlay later.

        Whether the overlay is held is decided in _effective_overlay_locked() from the snapshot's
        now_playing, not from *image*. While a reveal slide runs (ControlsReveal.advance()) the
        compose also receives how far it has got, from the one clock read this frame makes, so a
        repaint landing mid-slide composes under the chrome at its current position and a frame
        landing after the end draws the bare frame."""
        if not (self._backend_open and self._backend is not None):
            return
        self._current_base_image = image
        metrics = self._layout_metrics()
        now = time.monotonic()
        snapshot = self._overlay_snapshot
        steady = (snapshot.visible or self._held_overlay(now)) and not self._controls.hidden(now)
        slide_ok = (
            self._screen == "main"
            and self._slide_tier()
            and self._frame_controllable(self._core.snapshot())
        )
        animating, progress = self._controls.advance(now, steady, slide_ok)
        overlay = self._effective_overlay_locked(snapshot, now=now, animating=animating)
        timer = self._replay_timer_locked(now) if self._screen == "main" else None
        self._paint_locked(
            self._compositor.compose, image, metrics=metrics, panel_size=True,
            is_artwork=False,
            overlay=overlay,
            reveal_progress=progress,
            timer_text=timer[0] if timer else None,
            timer_alpha=timer[1] if timer else 1.0,
        )
        if timer:
            # The same reference the repeat screen's own counter advances
            # against (see _display_repeat_locked()); that screen re-anchors
            # it whenever it opens.
            self._repeat_line.frame_painted(timer[2], time.monotonic() if timer[1] < 1.0 else None)
        if animating:
            # Paced from the moment the frame has actually left, so the
            # loop's wait between slide frames is a real gap with the lock
            # released, however long the transmit took.
            self._controls.frame_sent(time.monotonic())

    def _repaint_base_locked(self, image, *, idle_ok: bool) -> None:
        """Publish a freshly chosen base image (artwork or logo) from the repaint thread without
        switching away from a secondary screen. On the main screen it composes straight to hardware:
        the idle-chassis path when *idle_ok* and nothing plays, otherwise the ordinary overlay
        compose. While a secondary screen is up it only refreshes the cached base and signals a
        repaint; the repeat, EQ and warning screens draw the base behind them, and the flat list and
        info screens ignore it. Caller holds self._lock."""
        self._current_base_image = image
        if self._screen != "main":
            self._overlay_signal.set()
            return
        if idle_ok and self._idle_chassis_due_locked():
            self._display_idle_locked()
        else:
            self._display_locked(image)

    def _show_transition_locked(self) -> None:
        """A plain dark base while the newly shown appliance's artwork or logo is fetched, so the
        previous appliance's artwork never lingers under the new name (_maybe_show_transition()
        calls this when the reporting appliance changes). Caller holds self._lock; a no-op when no
        backend is open. Drops the artwork cache so the fetch that follows always paints, and marks
        self._showing "waiting" so neither show_logo()'s nor _show_artwork()'s dedupe mistakes it
        for already showing something."""
        if not (self._backend_open and self._backend is not None):
            return
        width, height = self._logical_dims()
        self._source_artwork_key = ""
        self._current_rendered_image = None
        self._showing = "waiting"
        self._display_locked(Image.new("RGB", (width, height), TRANSITION_RGB))

    def _effective_overlay_locked(
        self, snapshot: OverlayState, now: float | None = None, animating: bool | None = None,
    ) -> OverlayState:
        """Merge now-playing state into the touch-published overlay snapshot at compose time.

        The touch side publishes only CONTROL state (visible, muted-if-known) via set_overlay(); it
        knows nothing of the track or the volume. This fills in what only the fold knows: artist,
        title, album, the optimistic volume (dial_volume.shown_volume()), the mute (shown_muted()),
        the appliance name (set whenever a controllable appliance is shown, whatever the number of
        authorised appliances), the page dots, the bell and the pressed zone (from the unified
        channel self._pressed; the snapshot's own pressed field is ignored).

        The overlay is forced visible when held (_held_overlay()): a stale visible=False snapshot,
        or a dismiss landing while held, is harmless, and the overlay stays drawn across a track
        change, when the base swaps to the placeholder logo but now_playing stays set. An
        artwork-tap hide window hides the overlay whatever the snapshot says, except while the slide
        is still drawing it on its way off (ControlsReveal.animating()). It does not check
        self._backend_open: _display_locked has already returned if the backend is closed. *now* and
        *animating* let the caller pass the one clock read and slide decision its compose was built
        on; either omitted is worked out here.

        Returns *snapshot* (carrying the bell) when it is neither visible nor held: compose() treats
        an invisible overlay as a strict no-op."""
        if now is None:
            now = time.monotonic()
        if animating is None:
            animating = self._controls.animating(now)
        held = self._held_overlay(now)
        # The reveal slide's own frames: the chrome is still on its way off
        # the panel, so the overlay is merged (the compositor slides it)
        # even though the snapshot or the hide window says hidden. Same
        # guards as held, so a cleared now-playing or a sleeping panel
        # mid-slide draws nothing.
        snap = self._core.snapshot()
        now_playing = snap.now_playing
        revealing = self._frame_controllable(snap) and animating
        # An artwork tap's hide window wins over a touch-published visible
        # snapshot: the user asked for the artwork, whichever mode the
        # controls are in. The touch side is told the same (see dial_touch_wiring's
        # ARTWORK dispatch) so its session matches.
        bell = self._bell_badge(snap)
        if self._controls.hidden(now) and not revealing:
            return _HIDDEN_OVERLAY if bell is None else dataclasses.replace(_HIDDEN_OVERLAY, bell=bell)
        if not (snapshot.visible or held or revealing):
            return snapshot if bell is None else dataclasses.replace(snapshot, bell=bell)
        artist = now_playing.artist if now_playing is not None else ""
        if now_playing is not None and self._layout_metrics().content_tier in (CONTENT_RICH, CONTENT_LARGE):
            # Rich/large only: base keeps its own artist row and compact draws
            # none. An idle or
            # pending focus (nothing actually playing) reads as idle; a
            # playing appliance with no identified title yet reads as
            # playing rather than blank. Idle wins over the no-title check;
            # a playing appliance with a real title keeps its artist
            # whatever the artwork state.
            if not now_playing.playing:
                artist = IDLE_ARTIST_TEXT
            elif awaiting_title(now_playing):
                artist = title_fallback(now_playing)
        title = now_playing.title if now_playing is not None else ""
        album = now_playing.album if now_playing is not None else ""
        name, volume = self._readout(now_playing.service_name) if now_playing is not None else ("", None)
        muted, paused = self._alert()
        pressed = self._pressed_zone()
        # Belt and braces: dots are meaningful only on the main screen —
        # _repaint_current_locked never reaches this merge for the repeat/
        # selector/picker screens anyway (they bypass _display_locked
        # entirely), but the explicit screen check here means a stray call
        # can never show them somewhere they should not appear.
        dots = snap.dots_active and self._screen == "main"
        return dataclasses.replace(
            snapshot, visible=True, artist=artist, title=title, album=album, volume=volume, muted=muted,
            name=name, dots=dots, pressed=pressed, eq_pages=snap.eq_available, bell=bell,
            paused=paused, pulse=_alert_pulse_level(now) if muted or paused else 1.0,
        )

    def _paint_locked(self, compose, *lead, metrics=None, after=(), panel_size=False, **options) -> None:
        """Compose one screen with the compositor method *compose* and push it
        (_push_frame_locked()). The call is compose(*lead, width, height, *after, rotate, bgr,
        metrics, **options) at the logical size of *metrics* (the current layout when None). With
        *panel_size* the compositor is also told the backend's physical size, read inside the guard.
        Caller holds self._lock and has checked the backend is open. Never raises."""
        if metrics is None:
            metrics = self._layout_metrics()

        def build():
            extra = dict(options, output_size=(self._backend.width, self._backend.height)) if panel_size else options
            return compose(
                *lead, metrics.width, metrics.height, *after,
                rotate=self._config.rotate, bgr=self._config.bgr, metrics=metrics, **extra,
            )

        self._push_frame_locked(build)

    def _redisplay_current_locked(self) -> None:
        """Re-display the current frame synchronously, for a rotate or bgr change while fitted and
        open, so the new orientation shows at once."""
        if not (self._backend_open and self._backend is not None):
            return
        if self._current_rendered_image is not None:
            self._display_locked(self._current_rendered_image)
        else:
            self._render_logo_locked()

    def _render_logo_locked(self) -> None:
        width, height = self._logical_dims()
        image = load_logo(self._logo_path, width, height)
        if image is None:
            self._record_error_locked("logo_unavailable")
            self._log_limiter.log(
                logging.WARNING, "logo_unavailable",
                "dial display: logo unavailable at %s", self._logo_path,
            )
            self._clear_locked()
            return
        was_showing = self._showing
        # On the main screen this uses the idle-chassis path when a replay is
        # available (the replay-available logo, no controls overlay) and the
        # ordinary path otherwise; while a secondary screen is up it refreshes
        # the base behind that screen without switching away from it.
        self._repaint_base_locked(image, idle_ok=True)
        self._source_artwork_key = ""
        self._current_rendered_image = None
        self._showing = "logo"
        if was_showing == "artwork":
            logging.info("dial display: showing logo (no usable artwork)")

    def _display_list_locked(self) -> None:
        """Compose and push whichever list-chassis screen is open (the appliance selector, the
        replay picker, the outputs list or the read-only info page). Bypasses _display_locked(), so
        self._current_base_image survives a list visit and the frame never picks up the main
        overlay. Caller holds self._lock; the backend-open check is _repaint_current_locked's.

        Passes self._current_base_image as compose_list()'s `base` unconditionally: only the compact
        tier's picker frame draws it (dimmed); every other tier, and the info page, ignore it."""
        metrics = self._layout_metrics()
        if self._screen == "outputs":
            list_state = self._build_outputs_list_state_locked(metrics.width, metrics.height, metrics=metrics)
        elif self._screen == "info":
            list_state = self._build_info_list_state_locked(metrics.width, metrics.height, metrics=metrics)
        elif self._screen == "settings":
            list_state = self._build_settings_list_state_locked(metrics)
        else:
            screen = self._screen if self._screen in _ROW_LISTS else "selector"
            list_state = self._build_row_list_state_locked(screen, metrics.width, metrics.height, metrics=metrics)
        self._paint_locked(
            self._compositor.compose_list, metrics=metrics, after=(list_state,), base=self._current_base_image,
            look=self._list_look(),
        )
        if list_state.scroll is not None:
            self._list_scroll.sent(time.monotonic())

    def _list_scroll_pos_locked(self, state) -> "float | None":
        """Where the open list *state* is drawn while it slides (see ListScroll), or None when it
        is settled. Caller holds self._lock."""
        if state is None:
            return None
        return self._list_scroll.position(self._screen, state.first, time.monotonic())

    def _build_row_list_state_locked(self, screen: str, width: int, height: int, metrics: "LayoutMetrics | None" = None) -> ListState:
        """Build the compositor's ListState for the current page of the row-list screen *screen*
        ("selector" or "picker"). Caller holds self._lock; repaint thread only. The picker's rows
        carry the buffer length in their secondary slot, formatted "m:ss". The pressed zone comes
        from the unified pressed channel (self._pressed)."""
        placeholder, to_row = _ROW_LISTS[screen]
        list_state = list_state_for(
            getattr(self, self._policy_of(screen).state_attr), rows_per_page_for(width, height, metrics=metrics),
            placeholder, to_row, pressed=self._pressed,
            scroll_pos=self._list_scroll_pos_locked(getattr(self, self._policy_of(screen).state_attr)),
        )
        # The header's title; the replay picker's rows each open a replay.
        title = PICKER_TITLE if screen == "picker" else SELECTOR_TITLE
        return dataclasses.replace(list_state, title=title,
                                   row_mark=ROW_MARK_PLAY if screen == "picker" else ROW_MARK_NONE)

    def _build_info_list_state_locked(self, width: int, height: int, metrics: "LayoutMetrics | None" = None) -> ListState:
        """Build the compositor's ListState for the info page's current page: read-only rows, all
        pages held in self._info.rows as the selector's and the picker's are in ListScreenState.
        title and plain_background mark the read-only variant: the compact tier's title band reads
        "Info", and the frame sits on the flat chassis colour, since the page has no artwork of its
        own to dim.

        Row shape is tier-aware: the compact tier's rows are names only, (label, False), since a tap
        opens the field's value view (info_row_tap(), InfoValueState); every other tier draws the
        value inline, (label, False, value)."""
        if metrics is None:
            metrics = self._layout_metrics()
        compact = metrics.content_tier == CONTENT_COMPACT
        to_row = (lambda row: (row.label, False)) if compact else (lambda row: (row.label, False, row.value))
        list_state = list_state_for(
            self._info, rows_per_page_for(width, height, metrics=metrics), "-",
            to_row, pressed=self._pressed, scroll_pos=self._list_scroll_pos_locked(self._info),
        )
        return dataclasses.replace(list_state, title=INFO_TITLE, plain_background=True)

    def _row_with_optimistic_locked(self, row: "OutputRow") -> "OutputRow":
        """*row* with the core's pending optimistic override folded in when it names this row:
        paint-time only, never written back. Shared by the outputs list and the per-output detail
        view, so a toggle or volume step reads the same on both the instant it lands."""
        override = self._core.outputs_override()
        if override is not None and override[0] == row.id:
            return dataclasses.replace(row, selected=override[1], volume=override[2])
        return row

    def _build_outputs_list_state_locked(self, width: int, height: int, metrics: "LayoutMetrics | None" = None) -> ListState:
        """Build the compositor's ListState for the outputs list's current page. "Loading" until the
        first fetch has landed, "No outputs" once it has and there is nothing to show. The
        optimistic override is applied to the rows before they become row tuples, so the tap that
        set it reads back at once."""
        state = self._outputs
        held = held_outputs(self._core.snapshot(), state)
        placeholder = "Loading" if (held is None or not held.loaded) else "No outputs"
        rows = tuple(self._row_with_optimistic_locked(r) for r in offerable(held.rows)) if held is not None else ()
        list_state = list_state_for(
            state, rows_per_page_for(width, height, metrics=metrics), placeholder,
            output_list_row, pressed=self._pressed, rows=rows, scroll_pos=self._list_scroll_pos_locked(state),
        )
        return dataclasses.replace(list_state, title=OUTPUTS_TITLE)

    def _display_output_locked(self) -> None:
        """Compose and push the per-output detail frame, the compose_output() counterpart to
        _display_repeat_locked(). Like the other secondary screens it bypasses _display_locked() and
        has its own dark-chassis compose path. Caller holds self._lock."""
        view = self._build_output_view_locked(time.monotonic())
        # The round tiers draw the page over the current artwork, blurred and
        # dimmed like the speakers list; the band tiers ignore it.
        self._paint_locked(self._compositor.compose_output, after=(view,), base=self._current_base_image,
                           look=self._list_look())

    def _build_output_view_locked(self, now: float) -> "OutputViewState":
        """Build the compositor's OutputViewState for the open per-output detail page, reading the
        output's row fresh from the core's outputs (through the optimistic override) at every paint.
        A detail whose row has disappeared draws a disabled placeholder rather than raising; the
        fold navigates away."""
        detail, state = self._output_detail, self._outputs
        name = appliance_display_name(state.service_name) if state is not None else ""
        pressed = self._pressed_zone()
        row = None
        if detail is not None and state is not None:
            row = next((r for r in self._rows_of(state) if r.id == detail.output_id), None)
        if row is None:
            return OutputViewState(name=name, output_name="", selected=False, level=None, pressed=pressed)
        row = self._row_with_optimistic_locked(row)
        level = row.volume if row.selected else None
        return OutputViewState(
            name=name, output_name=row.name, selected=row.selected, level=level, pressed=pressed,
        )

    def _display_info_value_locked(self) -> None:
        """Compose and push the compact info page's drill-in frame, the compose_info_value()
        counterpart to _display_output_locked(). Reads the tapped field's label and value fresh from
        self._info.rows at every paint, so a gather landing while it is open shows on the next
        repaint; an index that has fallen out of range paints a blank value rather than raising.
        Bypasses _display_locked(). Caller holds self._lock."""
        view_state = self._info_value
        if view_state is not None and view_state.hint is not None:
            view = InfoValueView(label=view_state.hint[0], value=view_state.hint[1])
        else:
            rows = self._info.rows if self._info is not None else INFO_PLACEHOLDER_ROWS
            row = rows[view_state.index] if view_state is not None and 0 <= view_state.index < len(rows) else None
            view = InfoValueView(label=row.label if row else "", value=row.value if row else "-")
        self._paint_locked(self._compositor.compose_info_value, after=(view,))

    def _display_card_locked(self) -> None:
        """Compose and push the card on screen (the warnings page, a status page or a settings
        card) on a flat chassis fill (the base image is not shown). Text comes from the live bell,
        the status descriptor and its latest reading, or the settings card and the core's update
        check, so a fresh reading shows on the next repaint. A card whose entries have all cleared,
        or whose status has ended, closes the page instead. Bypasses _display_locked(). Caller
        holds self._lock."""
        if self._screen == "warnings":
            page, card = self._warnings_card(self._bell())
            self._warnings_page = page.painted() if page is not None else None
        else:
            card = self._screen_card()
        if card is None:
            self._screen_request = self._policy_of(self._screen).back_to
            self._overlay_signal.set()
            return
        zone = self._pressed_zone()
        view = WarningView(
            title=card.title, message=card.message, buttons=tuple(label for label, _ in card.buttons),
            pressed=CARD_BUTTON_ZONES.index(zone) if zone in CARD_BUTTON_ZONES else None,
            percent=card.percent, source=card.source, severity=card.severity,
            detail=card.detail, actions=tuple(action for _, action in card.buttons),
            pressed_zone=zone,
        )
        self._paint_locked(self._compositor.compose_warning, after=(view,))

    def _display_restarting_locked(self) -> None:
        """Compose and push the "Restarting..." frame. Caller holds
        self._lock."""
        self._paint_locked(self._compositor.compose_restarting)

    def _display_starting_locked(self) -> None:
        """Compose and push the "Starting..." frame and mark it as what is
        showing. Caller holds self._lock and has checked the backend is
        open. Leaves the base-image cache empty on purpose: the first poll
        must paint the logo or artwork over this, not find a stale base."""
        self._paint_locked(self._compositor.compose_starting)
        self._showing = "starting"

    def _display_repeat_locked(self) -> None:
        """Compose and push the repeat-screen frame, the compose_repeat() counterpart to
        _display_locked(). Like the other secondary screens it bypasses _display_locked() and never
        picks up the main overlay. Caller holds self._lock.

        Passes self._current_base_image as `base`: both layouts draw it behind their bands (on
        compact, dimmed behind the grid). Stamps self._repeat_layout_shown from the freshly built
        view, for touch_surface(), and commits the view's counter_second as the repeat line's
        painted second, the reference the counter's timer advances against (None for a layout with
        no running counter, so the next replaying frame re-anchors).

        An artwork-tap hide window hides the enable layout's bands, or a running replay's, as it
        hides main's, with the same slide on the rich and large tiers (ControlsReveal.advance());
        a replay's counter keeps counting underneath. The window ends at the first paint that finds
        neither (a replay stopped, so Restart must be tappable again), and that paint does not
        animate, so the controls snap back. The touch surface is the ordinary one for the whole of
        a slide-in (touch_surface())."""
        now = time.monotonic()
        view = dataclasses.replace(self._build_repeat_view_locked(self._repeat_screen, now), bell=self._bell_badge())
        self._repeat_layout_shown = view.layout
        metrics = self._layout_metrics()
        revealable = view.layout == "enable" or (view.layout == "replaying" and view.counter_second is not None)
        if self._controls.hidden(now) and not revealable:
            self._controls.end_hide()
        steady = not self._compact_controls_hidden() and not self._controls.hidden(now)
        animating, progress = self._controls.advance(now, steady, revealable and self._slide_tier())
        controls = steady or animating
        self._paint_locked(
            self._compositor.compose_repeat, metrics=metrics, after=(view,), panel_size=True,
            base=self._current_base_image, controls=controls, reveal_progress=progress,
        )
        if animating:
            self._controls.frame_sent(time.monotonic())
        # Committed whether or not the push succeeded, and whether or not
        # the line is visible: a write failure is already recorded and the
        # next second's tick repaints the whole line anyway, whereas
        # retrying the same second on every wake against a failing panel
        # would spin; and a hidden counter keeps counting, the tick
        # advancing against this reference, so it must always move.
        self._repeat_line.commit_counter(view.counter_second)

    def _build_repeat_view_locked(self, screen: "ApplianceScreenState | None", now: float) -> RepeatViewState:
        """Build the compositor's RepeatViewState from the repeat store's current record for
        *screen*: no or unavailable record, or a live source (recording, pending, idle), draws the
        enable layout (the top band plus the "Repeat Play" row); hold, replaying and fading_out draw
        the replaying layout (the Restart/Stop row and the position line). The "Repeat Play"
        switch reads `armed`, never `state`. The volume feeds the top band's readout, addressed at
        *screen*'s own appliance, since the screens can disagree about the focused appliance until
        the next fold. Caller holds self._lock (called from _display_repeat_locked)."""
        pressed = self._pressed_zone()
        # Feeds the shared top band's third page dot — see
        # OverlayState.eq_pages/_effective_overlay_locked for the identical
        # main-screen computation.
        eq_pages = self._core.snapshot().eq_available
        if screen is None:
            return RepeatViewState(
                name="", layout="enable", armed=False, line="",
                start_enabled=False, stop_enabled=False, stop_pressed=False, pressed=pressed,
                eq_pages=eq_pages,
            )
        name, volume = self._readout(screen.service_name)
        rec = self._repeat_record(screen.appliance_id)
        if rec is None or not rec.available:
            layout, start_enabled, stop_enabled, stop_pressed = _REPEAT_LAYOUTS["idle"]
        else:
            # An unlisted state reads as fading_out.
            layout, start_enabled, stop_enabled, stop_pressed = _REPEAT_LAYOUTS.get(
                rec.state, _REPEAT_LAYOUTS["fading_out"])
        line, second = "", None
        if layout == "replaying":
            # hold reads 0:00 (nothing is running for the counter-latency
            # clamp to apply to); replaying carries the counter's second,
            # which _display_repeat_locked() commits; fading_out freezes at
            # the last observed position.
            line, second = self._repeat_line.position_line(rec, now)
        return RepeatViewState(
            name=name, layout=layout, armed=rec is not None and rec.available and rec.armed, line=line,
            start_enabled=start_enabled, stop_enabled=stop_enabled, stop_pressed=stop_pressed,
            volume=volume, pressed=pressed, eq_pages=eq_pages,
            counter_second=second,
        )

    def _replay_timer_locked(self, now: float) -> "tuple[str, float, int | None] | None":
        """The main page's replay timer line right now, as (text, alpha, counter second), or None
        when none is drawn. Only for the appliance the pick was for, while it is the one shown, and
        never on the compact tier. Caller holds self._lock; repaint thread (reads the core's
        published snapshot, as _build_repeat_view_locked() does)."""
        if self._repeat_line.timer_id is None or self._compact_tier():
            return None
        return self._repeat_line.timer_line(now, self._repeat_record, self._core.snapshot().focused_id())

    def _display_eq_locked(self) -> None:
        """Compose and push the EQ-page frame, the compose_eq() counterpart to
        _display_repeat_locked(). Bypasses _display_locked() and never picks up the main overlay.
        Caller holds self._lock."""
        view = dataclasses.replace(self._build_eq_view_locked(self._eq, time.monotonic()), bell=self._bell_badge())
        # The round tiers draw the page over the current artwork, blurred and
        # dimmed like the speakers list; the band tiers ignore it.
        self._paint_locked(self._compositor.compose_eq, after=(view,), base=self._current_base_image,
                           look=self._list_look())

    def _build_eq_view_locked(self, screen: "ApplianceScreenState | None", now: float) -> EqViewState:
        """Build the compositor's EqViewState from *screen*, reading bass and treble through the
        optimistic override (_shown_eq()) so a tapped stepper moves on the same frame as the tap.
        The volume feeds the top band's readout, addressed at *screen*'s own appliance. Caller holds
        self._lock (called from _display_eq_locked)."""
        pressed = self._pressed_zone()
        if screen is None:
            return EqViewState(name="", bass_db=None, treble_db=None, loaded=False, pressed=pressed)
        name, volume = self._readout(screen.service_name)
        held = held_eq(self._core.snapshot(), screen)
        return EqViewState(
            name=name,
            bass_db=self._shown_eq(screen, "bass"),
            treble_db=self._shown_eq(screen, "treble"),
            loaded=held is not None and eq_loaded(held),
            volume=volume, pressed=pressed,
        )

    def _shown_eq(self, state: "ApplianceScreenState", control: str) -> "int | None":
        """The bass or treble value *control* should show on the page *state*: the core's pending
        optimistic override for *control* when it has not expired, else the core's last reading for
        the page's appliance (None until the first fetch lands)."""
        pairs, expires_at = self._core.eq_override()
        if pairs and expires_at > time.monotonic():
            for band_id, gain in pairs:
                if band_id == control:
                    return gain
        held = held_eq(self._core.snapshot(), state)
        return eq_gain(held.bands, control) if held is not None else None
