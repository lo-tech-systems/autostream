"""dial_display_panel.py — DialDisplay's panel: backend, geometry and transmit, under the lock.

A mixin, not a collaborator: these methods share the manager's lock and
state by design, so they stay methods of the one DialDisplay object
(dial_display.py), grouped here to keep each file to one concern. They
read and write these manager fields, all set up in DialDisplay.__init__:

    _active_screen_type, _backend, _backend_factory,
    _backend_factory_builder, _backend_loaded, _backend_name,
    _backend_open, _config, _controls, _current_rendered_image,
    _display_sleeping, _idle_started_at, _last_error, _last_error_at,
    _last_frame, _layout, _lock, _log_limiter, _noncomposited_generation,
    _panel_words, _pressed, _showing, _source_artwork_key

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import logging
import time

from PIL import Image, ImageChops

from dial_display_image import resample_filter
from dial_display_backend import DEFAULT_PANEL_HEIGHT, DEFAULT_PANEL_WIDTH
from dial_display_windows import bounding_box, dirty_windows, frame_words, plan_windows


class _PanelMixin:
    # ---------------------------------------------------------------------------
    # 7. Panel: backend, geometry, transmit
    #
    # Thread: repaint, HTTP (under self._lock).
    # Owns: _backend*, _active_screen_type, _showing, _last_frame, _panel_words, _last_error*,
    #        _noncomposited_generation
    # ---------------------------------------------------------------------------

    def _enable_locked(self, *, render_logo: bool = True) -> None:
        if self._backend_open:
            return
        backend = self._backend_factory()
        try:
            backend.open()
        except Exception as e:
            self._record_error_locked("backend_open_failed")
            logging.warning("dial display: backend open failed — degrading to no-op: %s", e)
            return
        self._backend = backend
        self._backend_name = getattr(backend, "name", "noop")
        self._active_screen_type = self._config.screen_type
        self._backend_open = True
        self._backend_loaded = True
        # A successful open clears any stale failure, so a successful screen_type
        # swap does not keep reporting an old error and hide drift.
        self._last_error = ""
        self._last_error_at = None
        # A newly opened panel holds nothing we know about, whatever was
        # cached before: the first push after an open is always a whole
        # frame, never a window diffed against a stale frame.
        self._last_frame = None
        logging.info(
            "dial display: backend %s open (%dx%d)",
            self._backend_name, backend.width, backend.height,
        )
        # Opening here is the awake state — reset any stale idle timer/sleep
        # flag from before this open. The logo is the normal first frame; the
        # boot splash (show_starting) opens with render_logo=False and pushes
        # its own frame instead, so the panel's first image is the splash
        # rather than a logo that the splash immediately covers.
        self._idle_started_at = None
        self._display_sleeping = False
        if render_logo:
            self._render_logo_locked()

    def _rebuild_backend_factory_locked(self, screen_type: str) -> None:
        """Rebuild self._backend_factory for *screen_type* via the injected resolver, so the next
        _enable_locked() opens the right backend. A no-op when no resolver was supplied."""
        if self._backend_factory_builder is None:
            return
        self._backend_factory = self._backend_factory_builder(screen_type)

    def _drop_backend_locked(self, during: str) -> None:
        """Close the open backend (a close that raises is logged, with
        *during* ("" or " during swap") in the message) and forget the
        panel: the backend, its name and screen type, and the cached frame
        and its source identity, which were composed at the old panel's
        dimensions and must not survive into a degraded or reopened state.
        Caller holds self._lock."""
        if self._backend_open and self._backend is not None:
            try:
                self._backend.close()
            except Exception as e:
                logging.debug("dial display: backend close raised%s: %s", during, e)
        self._backend = None
        self._backend_open = False
        self._backend_loaded = False
        self._backend_name = "noop"
        self._active_screen_type = ""
        self._showing = "noop"
        self._source_artwork_key = ""
        self._current_rendered_image = None
        self._last_frame = None

    def _swap_backend_locked(self) -> None:
        """Close the open backend and reopen via the already rebuilt factory, for a screen_type
        change while fitted and open. A failed open takes _enable_locked()'s degrade-to-noop path."""
        self._drop_backend_locked(" during swap")
        # A reopen after a screen_type swap starts on the main screen, not
        # wherever the list happened to be — the old panel's geometry is
        # gone anyway.
        self._close_secondary_locked()
        self._enable_locked()

    def _disable_locked(self) -> None:
        self._drop_backend_locked("")
        self._idle_started_at = None
        self._display_sleeping = False
        # A later re-enable starts on the main screen.
        self._close_secondary_locked()

    def _clear_locked(self) -> None:
        if self._backend_open and self._backend is not None:
            try:
                self._backend.clear()
            except Exception as e:
                logging.debug("dial display: backend clear raised: %s", e)
        self._showing = "noop"
        self._last_frame = None
        self._mark_noncomposited_locked()

    def _mark_noncomposited_locked(self) -> None:
        """Record that the display moved to a state with none of the touch overlay on screen
        (cleared or asleep), for the touch side to notice on its own schedule. Called from
        _clear_locked() and _sleep_locked() with self._lock held.

        It must not call into the touch session: any handler would want the overlay leaf lock, and
        taking that under self._lock is the mirror image of the hazard the LOCK ORDER forbids. The
        caller may also be the HTTP thread (update_config), which has no business running
        touch-session logic. So this is pure state, a generation counter the touch thread's loop
        polls (noncomposited_generation()) and reacts to on its own thread."""
        self._noncomposited_generation += 1
        # A press latched against geometry that just went dark must not
        # carry a wash into whatever comes back on screen next.
        self._pressed = None
        # Nothing is on screen for a hide window or a slide to belong to.
        self._controls.abandon()

    def _record_error_locked(self, error_id: str) -> None:
        self._last_error = error_id
        self._last_error_at = time.time()

    def _record_error(self, error_id: str) -> None:
        with self._lock:
            self._record_error_locked(error_id)

    def _active_panel_dims(self) -> tuple[int, int]:
        """The open backend's panel dimensions, or the default profile's when no backend is open.
        May be called with or without self._lock.

        The HTTP thread can swap or close the backend concurrently (update_config), so the reference
        is snapshotted into a local first. The result is advisory: a frame composed against it can
        still be superseded by a swap, which is why the size is re-checked under the lock before the
        frame is pushed (see _apply_artwork)."""
        backend = self._backend
        if self._backend_open and backend is not None:
            return backend.width, backend.height
        return DEFAULT_PANEL_WIDTH, DEFAULT_PANEL_HEIGHT

    def _logical_dims(self) -> tuple[int, int]:
        """The compose-space size every frame is built and hit-tested in: the chosen layout size
        when one is set, else the open backend's dimensions (the default profile's when none is
        open). Plain attribute reads, with or without self._lock."""
        if self._layout.size_chosen:
            return self._layout.logical_size
        return self._active_panel_dims()

    def _push_frame_locked(self, compose) -> None:
        """Compose one frame at the logical size and push it to the backend, resampling to the
        panel's physical size when the two differ, and record a write failure the same way for every
        screen. *compose* is a zero-argument callable returning the finished frame; it runs inside
        the guard so a compositor failure is handled like a backend or resample failure. Caller
        holds self._lock and has checked the backend is open. Never raises.

        The transmit is _transmit_locked(), which sends only the part that differs from the frame on
        the panel when the backend can write a window. A transmit failure drops self._last_frame,
        since the panel may hold part of the new frame and the next push must write all of it. A
        compose failure sends nothing and leaves self._last_frame as it was."""
        try:
            composed = compose()
            physical = (self._backend.width, self._backend.height)
            if composed.size != physical:
                composed = composed.resize(physical, resample_filter(composed.size, physical))
        except Exception as e:
            self._record_write_failure_locked(e)
            return
        try:
            self._transmit_locked(composed)
        except Exception as e:
            self._last_frame = None
            self._record_write_failure_locked(e)
            return
        self._last_frame = composed

    def _record_write_failure_locked(self, e: BaseException) -> None:
        self._record_error_locked("display_write_failed")
        self._log_limiter.log(
            logging.WARNING, "display_write_failed",
            "dial display: backend write failed: %s", e,
        )

    def _transmit_locked(self, composed) -> None:
        """Send *composed*, already at the panel's size and orientation, to the backend. When the
        backend can write a window, only the regions that differ from the frame on the panel are
        written: as many rectangles as the cost model says pay for themselves
        (dial_display_windows), or, if planning fails, the bounding box split in up to a few places
        (dirty_windows). An identical frame sends nothing.

        A whole-frame write is used instead whenever the backend cannot window-write, nothing is
        known to be on the panel, the frames are not comparable (size or mode), the window write
        reports it could not run, or anything in the windowed path fails: a diff or window problem
        costs the saving, never the frame. Raises only what the whole-frame display() raises; the
        caller records that."""
        backend = self._backend
        last = self._last_frame
        if (
            not getattr(backend, "supports_window_write", False)
            or not isinstance(composed, Image.Image)
            or not isinstance(last, Image.Image)
            or last.size != composed.size
            or last.mode != composed.mode
        ):
            self._panel_words = None
            backend.display(composed)
            return
        try:
            boxes, new_words = self._plan_transmit_locked(composed, last)
            if boxes is None:
                # No planner (a plan failure): the
                # bounding-box path, with its own vertical split.
                diff = ImageChops.difference(composed, last)
                bbox = diff.getbbox()
                if bbox is None:
                    return
                boxes = dirty_windows(diff, bbox)
            elif not boxes:
                self._panel_words = (composed, new_words)
                return
            written = True
            for box in boxes:
                left, upper, right, lower = box
                # The boxes are half-open on the right and bottom; the
                # panel's address window is inclusive at both corners.
                # Written top to bottom, as planned.
                if not backend.display_window(composed.crop(box), left, upper, right - 1, lower - 1):
                    written = False
                    break
            if written:
                self._panel_words = (composed, new_words)
                return
        except Exception as e:
            self._log_limiter.log(
                logging.WARNING, "display_window_failed",
                "dial display: window write failed, writing the whole frame: %s", e,
            )
        self._panel_words = None
        backend.display(composed)

    def _plan_transmit_locked(self, composed, last):
        """(boxes, new_words) for the change-region planner: *boxes* is the windows to write, top to
        bottom (empty: the frames are identical), and *new_words* the planner's view of *composed*,
        for the caller to cache once it is on the panel. (None, None) when the planner is
        unavailable, and the caller takes the bounding-box path. The previous frame's words come
        from the cache when it still names *last*, else from *last*. A planner failure is logged
        (rate-limited) and reported as unavailable. Never raises. Caller holds self._lock."""
        try:
            if composed.mode != "RGB":
                return None, None
            new_words = frame_words(composed, *composed.size)
            if new_words is None:
                return None, None
            cached = self._panel_words
            if cached is not None and cached[0] is last:
                last_words = cached[1]
            else:
                last_words = frame_words(last, *last.size)
                if last_words is None:
                    return None, None
            boxes = plan_windows(new_words, last_words, *composed.size)
            if boxes is None:
                boxes = [bounding_box(new_words, last_words, *composed.size)]
            return boxes, new_words
        except Exception as e:
            self._log_limiter.log(
                logging.WARNING, "display_plan_failed",
                "dial display: change-region planning failed, using the bounding box: %s", e,
            )
            return None, None
