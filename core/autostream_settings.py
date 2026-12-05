#!/usr/bin/env python3
"""autostream_settings.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

In-memory settings store for the autostream main-appliance process.

One SettingsStore is created at process startup and shared between the
coordinator (autostream_core) and the Web UI (autostream_webui / WebUIState).
It is the sole authoritative owner of the main configuration during process
operation.  The background save thread writes dirty changes to disk every five
seconds.  Synchronous save_now() is available for durability-sensitive
operations such as first-boot Finish and reboot.

Lock order -- never hold the SettingsStore._lock while:
  - performing disk I/O (use CONFIG_IO_LOCK through save_config instead)
  - calling run_admin_cmd()
  - calling OwnTone APIs
  - connecting to the monitor daemon
  - waiting for coordinator or restart completion
"""
from __future__ import annotations

import copy
import logging
import threading
from typing import Callable, NamedTuple, Optional

from autostream_config import (
    AutostreamConfig,
    clear_bluetooth_move_note,
    load_config,
    parse_config,
    save_config,
)
from autostream_settings_schema import LiveClass, get_field_spec, template_leaf

# Default interval for the background dirty-save cycle.
SETTINGS_SAVE_INTERVAL_SECONDS = 5.0


class SetOutcome(NamedTuple):
    """Return shape of ``SettingsStore.set()``.

    persisted:        True once the write is durably queued -- either
                       written synchronously or marked dirty for the next
                       debounced flush (``set()`` never leaves a successful
                       mutation un-queued, so this is unconditionally True
                       for any call that returns rather than raises).
    live:              True iff the row's ``live_fn`` adapter push actually
                       ran (row has one, and a ``state`` was supplied to push
                       against) and returned truthy.
    live_error:        Set iff a ``live_fn`` ran against a supplied ``state``
                       and did not succeed; None otherwise -- including the
                       "row has no live_fn" / "no state to push to" cases,
                       which are not errors. Deliberately keyed off
                       ``live_fn`` rather than ``live_class``; see
                       ``_set_normalized``'s dispatch comment for why
                       re-gating on ``live_class`` would be a behaviour
                       change. A live function that raised
                       ``LiveEffectRefused`` gives its message.
    reload_scheduled:  True iff the field's live_class is RELOAD.
    """

    persisted: bool
    live: bool
    live_error: Optional[str]
    reload_scheduled: bool


class LiveEffectRefused(Exception):
    """Raised by a live function that refused for a reason the user should
    read: the message is that sentence, and becomes the outcome's
    live_error."""


class SettingsStore:
    """Canonical in-memory raw configuration and parsed snapshots.

    Provides:
    - snapshot() -> AutostreamConfig: immutable parsed view of current settings
    - raw_snapshot() -> dict: deep copy of raw JSON (for code needing unknown keys)
    - update(mutator) -> AutostreamConfig: atomic field-level mutation
    - save_now() -> bool: synchronous durability barrier
    - close(*, save=True): orderly shutdown
    - reload_from_disk(*, discard=False): explicit external-change handling

    Startup loads the raw JSON once.  Missing config is represented by {}
    plus parsed defaults; it is not an initialisation error.

    The background thread wakes every _save_interval_seconds.  If the store
    is dirty it copies the raw dict under the store lock, releases the lock,
    then writes via _writer (defaults to save_config).  On success it clears
    the dirty flag only if no newer mutation arrived during the write.  On
    failure it logs the error, leaves the store dirty, and retries next cycle.
    """

    def __init__(
        self,
        config_path: str,
        *,
        _save_interval_seconds: float = SETTINGS_SAVE_INTERVAL_SECONDS,
        _writer: Optional[Callable[[str, dict], None]] = None,
        _stop_event: Optional[threading.Event] = None,
    ) -> None:
        """Initialise the store and start the background save thread.

        Parameters
        ----------
        config_path:
            Path to the main autostream JSON configuration file.
        _save_interval_seconds:
            Interval between periodic save attempts.  Defaults to 5 s.
            Tests may pass a short value (e.g. 0.05) for fast operation.
        _writer:
            Persistence callable (path, data) -> None.  Defaults to
            save_config from autostream_config.  Inject a stub in tests.
        _stop_event:
            External threading.Event to stop the background thread.
            If None, a private event is created.
        """
        self._config_path = config_path
        self._save_interval = float(_save_interval_seconds)
        self._writer: Callable[[str, dict], None] = _writer or save_config
        self._stop_event = _stop_event or threading.Event()

        # In-memory state — protected by _lock.
        self._lock = threading.Lock()
        self._raw: dict = {}
        self._dirty: bool = False
        # Monotonically increasing; used to detect mutations that arrive while
        # a save is in progress so that dirty state is not prematurely cleared.
        self._generation: int = 0
        # Called with the new generation after each commit, outside _lock.
        self._commit_hooks: list[Callable[[int], None]] = []
        # Serialises all disk writes (save_now threads and _run_save_cycle).
        # Ensures a timed-out save_now thread that eventually completes cannot
        # write stale data after a newer save cycle has already written.
        self._write_lock = threading.Lock()

        # Load initial raw config (errors become {} + parsed defaults).
        try:
            self._raw = load_config(config_path)
        except Exception:
            logging.warning(
                "Settings: could not load %s at startup; using defaults.",
                config_path,
                exc_info=True,
            )
            self._raw = {}

        # Start background save thread.
        self._thread: Optional[threading.Thread] = threading.Thread(
            target=self._save_worker,
            name="settings-save",
            daemon=True,
        )
        self._thread.start()

    # ── Read ─────────────────────────────────────────────────────────────────

    def snapshot(self) -> AutostreamConfig:
        """Return a fresh immutable parsed snapshot of the current settings.

        Each call produces a new AutostreamConfig from a deep copy of the
        canonical raw dict so that mutable nested structures (OwnTone offsets,
        track-ID provider settings) cannot affect canonical state.
        """
        with self._lock:
            raw_copy = copy.deepcopy(self._raw)
        return parse_config(raw_copy)

    def raw_snapshot(self) -> dict:
        """Return a deep copy of the canonical raw configuration dict.

        For use by code that genuinely needs to preserve unknown/raw keys
        (e.g. the atomic save path).  Callers must not retain a reference to
        the returned dict across subsequent mutations.
        """
        with self._lock:
            return copy.deepcopy(self._raw)

    @property
    def generation(self) -> int:
        """How many commits the settings have had since the store started. An
        int read: no lock."""
        return self._generation

    @property
    def config_path(self) -> str:
        """The path to the configuration file managed by this store."""
        return self._config_path

    # ── Write ────────────────────────────────────────────────────────────────

    def add_commit_hook(self, fn: Callable[[int], None]) -> None:
        """Register *fn*, called with the new generation after each commit.

        The hook runs on the committing thread after the store's lock is
        released, so it may take other locks.  An exception from a hook is
        logged at DEBUG and swallowed; it never fails the commit.
        """
        self._commit_hooks.append(fn)

    def _run_commit_hooks(self, generation: int) -> None:
        for hook in list(self._commit_hooks):
            try:
                hook(generation)
            except Exception:
                logging.debug("Settings: commit hook failed", exc_info=True)

    def update(self, mutator: Callable[[dict], None]) -> AutostreamConfig:
        """Apply *mutator* to a copy of the raw config, commit, and return a snapshot.

        The mutator receives a deep copy of the raw dict and may modify it in
        place.  If the mutator raises the canonical state is unchanged.  On
        success the canonical raw dict is replaced with the mutated copy, the
        generation counter is incremented, and the store is marked dirty.

        The lock is held for the duration of the deep copy, the mutator call,
        and the state update.  Mutators must be fast and must not perform I/O,
        OwnTone API calls, or other blocking operations.
        """
        with self._lock:
            raw_copy = copy.deepcopy(self._raw)
            mutator(raw_copy)          # raises → canonical state unchanged
            clear_bluetooth_move_note(self._raw, raw_copy)
            self._raw = raw_copy
            self._generation += 1
            self._dirty = True
            generation = self._generation
        self._run_commit_hooks(generation)
        return self.snapshot()

    def set(self, path: str, value: object, *, state: object = None) -> "SetOutcome":
        """Look up *path* in ``SETTINGS_SCHEMA``, validate/coerce *value*,
        commit it via :meth:`update`, and dispatch on the row's
        ``live_class``.

        ``state`` is the Web UI's ``WebUIState``-shaped object each existing
        ``live_fn`` closure already expects (see
        ``autostream_settings_schema.py``'s module docstring for why those
        closures live in the web package, not here) -- pass it
        whenever a LIVE-class field's adapter push should actually run.
        Omitting it (the default) still validates, commits, and reports
        ``reload_scheduled`` correctly; only the live push is skipped, with
        ``live=False`` and no error (there was nothing to push to).

        Raises whatever the row's ``validate``/``cross_validate`` callable
        raises (typically ``ValueError`` or
        ``autostream_settings_schema.CrossFieldValidationError``) -- callers
        translate that into their own response shape, exactly as they did
        before this method existed.
        """
        spec = get_field_spec(path)
        if spec is None or spec.section is None or spec.key is None:
            raise KeyError(f"Unknown settings field: {path}")
        normalized = spec.validate(value) if spec.validate is not None else value
        return self._set_normalized(spec, normalized, state=state, path=path)

    def _set_normalized(
        self, spec, normalized: object, *, state: object = None, path: Optional[str] = None,
    ) -> "SetOutcome":
        """Commit an *already-validated* value for schema row *spec*.

        Internal escape hatch for the handful of call sites (currently
        ``send_settings_post_json``'s audio1.capture_device-may-be-cleared-
        while-disabled special case, and ``apply_output_offset``'s dynamic
        negative-offset tightening) whose value normalisation is more than a
        straight ``spec.validate(value)`` call away -- lets a caller commit
        an "already normalised" value directly, bypassing ``set()``'s own
        validation step.

        ``path`` is required for a template row (e.g.
        ``"owntone.offsets.*"``) so the default write knows which concrete
        key inside the row's ``section``/``key`` container to set -- see
        ``autostream_settings_schema.template_leaf()``. Non-template callers
        may omit it.
        """
        section, key = spec.section, spec.key
        leaf = template_leaf(spec.path, path) if path is not None else None

        def _mutator(raw: dict) -> None:
            if spec.mutate is not None:
                spec.mutate(raw, section, key, normalized)
            elif leaf is not None:
                raw.setdefault(section, {}).setdefault(key, {})[leaf] = normalized
            else:
                raw.setdefault(section, {})[key] = normalized
            if spec.cross_validate is not None:
                spec.cross_validate(raw, section, key, normalized)

        self.update(_mutator)

        # Live-push dispatch fires whenever the row carries a live_fn, exactly
        # as every existing call site already did -- deliberately NOT gated
        # on live_class here, since several existing rows (e.g. the
        # track-identification fields) carry a live_fn but were never
        # classified LiveClass.LIVE at registration time, and re-gating on
        # live_class would silently stop calling their live_fn, a real
        # behaviour change. live_class only drives reload_scheduled below,
        # which is a new, additive piece of information.
        live = False
        live_error: Optional[str] = None
        if spec.live_fn is not None and state is not None:
            try:
                live = bool(spec.live_fn(state, normalized))
            except LiveEffectRefused as exc:
                live = False
                live_error = str(exc)
            except Exception:
                logging.exception(
                    "Settings: live effect failed for %s", spec.path
                )
                live = False
            if not live and live_error is None:
                live_error = "Live effect could not be applied"
        reload_scheduled = spec.live_class == LiveClass.RELOAD

        return SetOutcome(
            persisted=True, live=live, live_error=live_error,
            reload_scheduled=reload_scheduled,
        )

    def save_now(self, timeout: float = 10.0) -> bool:
        """Synchronously write the current configuration to disk.

        Takes a safe copy under the store lock, releases the lock, then calls
        the persistence writer in a daemon thread so the call can time out.
        The thread holds _write_lock for the duration of the disk write, which
        serialises concurrent writes from _run_save_cycle: whichever holds the
        lock last writes last, so a timed-out thread that eventually finishes
        cannot overwrite a newer save that ran while it was stalled.
        Clears the dirty flag only when the generation at snapshot time matches
        the current generation (i.e. no new mutation arrived during the write).

        Returns True on success, False on failure or timeout.  Failures are
        logged; the in-memory value remains active and dirty for the next save
        cycle.
        """
        with self._lock:
            raw_copy = copy.deepcopy(self._raw)
            gen_at_start = self._generation

        _result: list[bool] = []
        _cancel = threading.Event()

        def _write() -> None:
            with self._write_lock:
                # Re-check generation after acquiring the write lock: a newer
                # save may have run while we were queued behind it.
                with self._lock:
                    if self._generation != gen_at_start:
                        return
                if _cancel.is_set():
                    return
                try:
                    self._writer(self._config_path, raw_copy)
                    _result.append(True)
                except Exception:
                    logging.error("Settings: save_now failed", exc_info=True)
                    _result.append(False)

        t = threading.Thread(target=_write, daemon=True)
        t.start()
        t.join(timeout)

        if t.is_alive():
            _cancel.set()
            logging.error("Settings: save_now timed out after %.1fs", timeout)
            return False

        if not _result or not _result[0]:
            return False

        with self._lock:
            if self._generation == gen_at_start:
                self._dirty = False
        return True

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def reload_from_disk(self, *, discard: bool = False) -> None:
        """Reload the raw configuration from disk.

        Must not be called during normal operation to pick up live Web UI
        changes; use the store's in-memory snapshot instead.  Appropriate at
        startup or after external writes (installer, recovery tools).

        Raises ValueError if the store is dirty and ``discard`` is False.
        Passes ``discard=True`` to replace dirty in-memory state with what is
        on disk (e.g. factory reset preparation).
        """
        with self._lock:
            if self._dirty and not discard:
                raise ValueError(
                    "Settings: cannot reload from disk while dirty; "
                    "call save_now() first or pass discard=True."
                )

        raw = load_config(self._config_path)

        with self._lock:
            self._raw = raw
            self._dirty = False
            self._generation += 1
            generation = self._generation
        self._run_commit_hooks(generation)

    def close(self, *, save: bool = True) -> None:
        """Stop the background save thread and optionally make a final save.

        Safe to call multiple times; subsequent calls are no-ops after the
        thread exits.  Callers from the main process shutdown path should
        pass ``save=True`` (the default) to flush any dirty state.
        """
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=15.0)
            self._thread = None
        if save:
            with self._lock:
                is_dirty = self._dirty
            if is_dirty:
                self.save_now()

    # ── Background thread ────────────────────────────────────────────────────

    def _save_worker(self) -> None:
        """Background thread body: save config every interval when dirty."""
        while not self._stop_event.wait(self._save_interval):
            self._run_save_cycle()
        # Thread exits when stop event is set.  Final save is handled by close().

    def _run_save_cycle(self) -> None:
        """Attempt one dirty-save cycle; log and leave dirty on failure."""
        with self._lock:
            if not self._dirty:
                return
            raw_copy = copy.deepcopy(self._raw)
            gen_at_start = self._generation
        # _lock released before acquiring _write_lock to avoid inversion with
        # the lock order used inside save_now's _write thread.

        with self._write_lock:
            # Re-check after queuing: a save_now thread may have written the
            # same generation while we were waiting for the write lock.
            with self._lock:
                if not self._dirty or self._generation != gen_at_start:
                    return

            try:
                self._writer(self._config_path, raw_copy)
            except Exception:
                logging.error(
                    "Settings: periodic save to %s failed; will retry.",
                    self._config_path,
                    exc_info=True,
                )
                return

            with self._lock:
                if self._generation == gen_at_start:
                    self._dirty = False
                    logging.debug("Settings: periodic save complete.")
                # else: a new mutation arrived during the write; store stays dirty.


class SettingsView:
    """The settings as the web pages see them: read-only. A write is an
    AttributeError; writes go through the intent rows."""

    __slots__ = ("_store",)

    def __init__(self, store: SettingsStore) -> None:
        self._store = store

    def snapshot(self) -> AutostreamConfig:
        """The store's current parsed settings (see SettingsStore.snapshot)."""
        return self._store.snapshot()

    def raw_snapshot(self) -> dict:
        """A deep copy of the store's raw configuration dict."""
        return self._store.raw_snapshot()

    @property
    def generation(self) -> int:
        """How many commits the settings have had since the store started."""
        return self._store.generation

    @property
    def config_path(self) -> str:
        """The path to the configuration file managed by the store."""
        return self._store.config_path


def writable_store(settings: object) -> Optional[SettingsStore]:
    """The store behind a view, a store itself, else None. For intent handlers
    (L2); the web modules may not import it (it is not on their allowlist)."""
    if isinstance(settings, SettingsStore):
        return settings
    if isinstance(settings, SettingsView):
        return settings._store
    return None


_process_store: Optional[SettingsStore] = None
_process_store_lock = threading.Lock()


def bind_process_store(store: Optional[SettingsStore]) -> None:
    """Bootstrap: the store the process runs on. None unbinds."""
    global _process_store
    with _process_store_lock:
        _process_store = store


def process_store() -> Optional[SettingsStore]:
    """The process's store, for an intent handler whose caller passes no
    settings in its context. None before bootstrap, or in a test that bound
    none."""
    with _process_store_lock:
        return _process_store


def as_view(value: object) -> object:
    """A store wrapped in a SettingsView; a view, None or any other object (a
    test's MagicMock) returned as it is, for the caller to refuse."""
    if isinstance(value, SettingsStore):
        return SettingsView(value)
    return value
