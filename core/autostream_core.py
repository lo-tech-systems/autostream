#!/usr/bin/env python3
"""autostream_core.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

Engine behind autostream.  Connects to autostream_monitor (the C++ daemon)
via a Unix domain socket to manage audio capture, resampling, silence
detection, and FIFO writing.  Python retains responsibility for OwnTone
HTTP control, now-playing metadata, and optional track recognition.

The daemon is expected to be running as a systemd service before this
script starts.  The socket path defaults to /tmp/autostream_monitor.sock
and can be overridden with the AUTOSTREAM_MONITOR_SOCKET environment
variable.

This module is the process bootstrap and the coordinator loop: it sets up the
settings store, logging and the output authority, starts the background
services and the web UI, then polls the daemon twice a second and hands each
cycle's changes to the modules that act on them (the session tracker, the
per-input monitors, the self-heal and the published parts).  Monitor start-up
and resync, the per-input state, track identification, the background
services and the dial push client are in their own modules.
"""

import importlib
import logging
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

import autostream_session_flag as session_flag
import autostream_audio_monitor as audio_monitor
from autostream_dvr import controller as dvr_controller
import autostream_identification as identification
import autostream_input_status as input_status
import autostream_logging as log_setup
import autostream_monitor_client as monitor_client
import autostream_playback_tracking as playback_tracking
import autostream_repeat
import autostream_repeat_idle as repeat_idle
import autostream_runtime as runtime
import autostream_selfheal as selfheal
import autostream_appliances as appliances
import autostream_services as services
import autostream_session
import autostream_startup as startup
import autostream_state
import autostream_intents as intents
from autostream_intents import Intent
from autostream_state import Origin
from autostream_state.outputs import WRITE_TIMEOUT_S, PlayerServiceBackend, get_authority
from autostream_config import STATE_PATH
from autostream_playback_stats import DEFAULT_FLUSH_INTERVAL_SECONDS
from autostream_settings import as_view
from autostream_sysutils import (
    audit_static_system_facts,
    get_install_state,
    log_lifecycle,
)


# --------------------------------------------------------------------------- #
# Where the locks and events live. The coordinator holds none of its own; each #
# belongs to the module that guards the state it protects.                    #
# --------------------------------------------------------------------------- #
#
# Process-wide signals (not tied to any store):
#   stop_flag, reload_flag                    -- in autostream_runtime
#
# Domain locks held across read, build and publish of one part:
#   input_status._inputs_publish_lock         -- the inputs part
#   playback_tracking._playback_publish_lock  -- the playback part
#
# Independent, single-purpose locks:
#   (_monitors_lock and _track_id_request_gate are in autostream_runtime;
#    the session flag lock is in autostream_session_flag)
#   (the now-playing republish-request lock is in autostream_runtime)
#   (the repeat-block overlay lock is in autostream_repeat)
#
# Class-level:
#   MonitorClient._lock                       -- serializes daemon-socket
#                                                 commands across coordinator
#                                                 + track-ID worker threads
#   audio_monitor.AudioMonitor._ti_state_lock -- identification dispatch
#                                                 state vs. _apply_track_id_service


_monitor_writer = autostream_state.store().claim("monitor", "autostream_core")

# DVR controller: one for the process. Inert while
# buffered playback controls are off (the dvr block's enabled flag
# gates scheduling and enrichment in the naming core).
_dvr_controller = None


def _get_dvr_controller():
    global _dvr_controller
    if _dvr_controller is None:
        import autostream_monitor_control as monitor_control
        _dvr_controller = dvr_controller.DvrController(
            service_getter=lambda: runtime._track_id_service,
            gate=runtime._track_id_request_gate,
            submit=runtime._task_pool.submit,
        )
        monitor_control.set_dvr_debug_provider(
            lambda: _dvr_controller.debug)
    return _dvr_controller


def _current_track_from_state():
    """Current-track selection over the published repeat block, for
    receiver commands arriving between poll cycles. The ack overlay
    keeps that block's position and segment current, so selection
    here sees the same state a scrub would act on."""
    snap = autostream_state.store().snapshot()
    block = snap.repeat.block or {}
    dvr = block.get("dvr") if isinstance(block, dict) else None
    dvr = dvr if isinstance(dvr, dict) else None
    source = snap.session.source
    monitor = None
    if (source or "").startswith("input"):
        try:
            index = int(source[len("input"):])
        except ValueError:
            index = None
        monitor = next(
            (m for m in runtime.monitors_snapshot()
             if m.input_index == index), None)
    return _get_dvr_controller().select_current_track(
        monitor, source, dvr)


_OUTPUT_HEALTH_BLOCKS = ("fifo", "underruns", "ring_drops", "output_thread", "realtime")


def _realtime_problem(status: dict) -> Optional[str]:
    """What is wrong with the monitor's real-time setup, from one get_status
    reply, or None when it is in force (or the block is absent: an older
    monitor). Real-time scheduling refused for a thread, or memory not
    locked, leaves the audio threads open to the stalls they exist to
    avoid."""
    rt = status.get("realtime")
    if not isinstance(rt, dict):
        return None
    problems = []
    failed = rt.get("threads_failed")
    if isinstance(failed, int) and not isinstance(failed, bool) and failed > 0:
        problems.append(f"{failed} audio thread(s) refused real-time scheduling")
    if rt.get("memory_locked") is False:
        problems.append("its memory is not locked")
    return "; ".join(problems) or None


def _output_health_from_status(status: dict) -> dict:
    """The daemon's loss and timing counter blocks from one get_status reply,
    keyed by block name. A block that is absent or not a dict is left out, so
    a status without any of them gives {}."""
    return {
        name: status[name]
        for name in _OUTPUT_HEALTH_BLOCKS
        if isinstance(status.get(name), dict)
    }


def _set_monitor_runtime_info(
    *,
    monitor_build: Optional[str] = None,
    log_level: Optional[str] = None,
    connected: Optional[bool] = None,
    last_seen_at: Optional[float] = None,
    output_trim_db: Optional[float] = None,
    output_health: Optional[dict] = None,
) -> None:
    """Update the published autostream_monitor runtime metadata. Called from
    the coordinator thread only. A field left as None keeps its value; an
    empty output_health clears it."""
    cur = autostream_state.store().snapshot().monitor
    pending = _monitor_writer.publish(autostream_state.MonitorRuntimeInfo(
        monitor_build=(
            str(monitor_build).strip()
            if monitor_build is not None
            else cur.monitor_build
        ) or "unknown",
        log_level=(
            str(log_level).strip()
            if log_level is not None
            else cur.log_level
        ) or "unknown",
        connected=bool(cur.connected if connected is None else connected),
        last_seen_at=(
            cur.last_seen_at
            if last_seen_at is None
            else float(last_seen_at)
        ),
        output_trim_db=cur.output_trim_db if output_trim_db is None else float(output_trim_db),
        output_health=(
            cur.output_health
            if output_health is None
            else (output_health or None)
        ),
    ))
    pending.notify()
    if autostream_state.store().snapshot().monitor.connected != cur.connected:
        # The Setup readout shows "not running" while the daemon is away.
        input_status.publish_inputs()


# Every module that binds intent rows when it is imported.
_HANDLER_MODULES = (
    "autostream_align",
    "autostream_appliance_state",
    "autostream_live_config",
    "autostream_log_policy",
    "autostream_monitor_control",
    "autostream_output_intents",
    "autostream_output_policy",
    "autostream_playback_tracking",
)


def _bind_intent_handlers() -> None:
    """Import the modules that handle intents; each binds its rows when
    imported."""
    for name in _HANDLER_MODULES:
        importlib.import_module(name)


_bind_intent_handlers()


_settings_writer = autostream_state.store().claim("settings", "autostream_core")


def _publish_settings_generation(generation: int) -> None:
    """Commit hook for the settings store: record the newest generation,
    never letting a late hook move it backwards."""
    _settings_writer.update(
        lambda cur: autostream_state.SettingsPart(max(cur.generation, generation))
    ).notify()


# --------------------------------------------------------------------------- #
# Top-level entry points                                                       #
# --------------------------------------------------------------------------- #

# --------------------------------------------------------------------------- #
# Named-interval table                                                        #
# --------------------------------------------------------------------------- #
# One small table of (name, period, callback) rows, consulted once per        #
# coordinator-loop tick, immediately before time.sleep(). This is the "one    #
# way to run a periodic task" convention for anything slower than the loop's  #
# own 500ms cadence. Adding a new periodic task means adding one row here,    #
# not spawning a thread or hand-rolling a counter.                           #
#
# Tick-frequency checks that already carry their own internal rate limit
# (the OwnTone zero-output reconcile and hang watchdog) are intentionally
# not put on this table -- they are cheap enough, and already self-limiting
# enough, that a dedicated table row would add indirection without benefit.
@dataclass
class _NamedInterval:
    """One row in the named-interval table.

    `callback` runs at most once every `period_s`, driven synchronously from
    the coordinator loop's own tick -- no dedicated thread or timer.
    """

    name: str
    period_s: float
    callback: Callable[[], None]
    last_run: float = 0.0


class _IntervalTable:
    """A tiny in-process scheduler: a list of `_NamedInterval` rows, checked
    once per coordinator-loop tick via `tick()`.

    Not a thread of its own -- `tick()` must be called synchronously from the
    existing loop body, immediately before the loop's own sleep.
    """

    def __init__(self) -> None:
        self._intervals: list[_NamedInterval] = []

    def register(self, name: str, period_s: float, callback: Callable[[], None]) -> None:
        self._intervals.append(_NamedInterval(name=name, period_s=period_s, callback=callback))

    def tick(self, now: Optional[float] = None) -> None:
        """Run any row whose period has elapsed since it last ran.

        A freshly-registered row (never run, `last_run == 0.0`) fires on the
        first tick it's eligible for, matching the cadence a plain
        `if <condition>: callback()` check would have had at startup.
        """
        now = time.time() if now is None else now
        for interval in self._intervals:
            if now - interval.last_run >= interval.period_s:
                interval.last_run = now
                interval.callback()


@dataclass(frozen=True)
class _TickSnapshot:
    """Read-only per-tick snapshot of one poll cycle's status/repeat/
    replay-origin state, built once immediately after those values are
    read from get_status() and consulted by the ingest call sites below
    instead of each one re-deriving them from three loose locals.

    Populated from exactly the same source reads, at exactly the same
    point in the coordinator loop, that fed those calls before this
    snapshot existed -- a mechanical wrapper, not a logic change.
    TIMING-SENSITIVE: constructed once per 500ms tick.
    """

    status_by_index: dict
    repeat_status: Optional[dict]
    replay_origin_idx: Optional[int]

    def status_for(self, input_index: int) -> Optional[dict]:
        return self.status_by_index.get(input_index)

    def is_replay_origin(self, input_index: int) -> bool:
        return input_index == self.replay_origin_idx


def _teardown_had_session(monitors, session_tracker) -> bool:
    """Whether a session was playing when the coordinator stopped: a live
    capture, or a repeat replay. Teardown ends a replay along with a capture,
    so the speakers are switched off for both; left on, they would play
    nothing with no session to control them."""
    if any(m.is_capturing for m in monitors):
        return True
    return session_tracker.active_source is not None


@dataclass
class _BootstrapResult:
    """Everything run_autostream()'s startup-retry and coordinator-loop
    phases need out of one-time process bootstrap. See _bootstrap()."""

    settings: object
    own_settings: bool
    cfg: object
    webui_thread: object
    socket_path: str
    version: str
    poll_interval: float
    switch_silence_seconds: float


def _start_output_authority(cfg, settings) -> None:
    """Start the output authority on the player named in the configuration.
    Only starts its threads: the first read and the choice of event source
    are the authority's own, so the web server is never held up by the player."""
    import autostream_live_config
    autostream_live_config.bind_settings_store(settings)
    import autostream_output_policy
    policy = autostream_output_policy.get_policy()
    policy.bind_settings(autostream_live_config.output_policy_settings)
    policy.bind_dvr(
        lambda: autostream_live_config.buffered_playback_settings().enabled,
        current_track_fn=_current_track_from_state)
    get_authority().set_policy(policy)
    get_authority().set_include_tv_reader(autostream_live_config.include_tv_for)
    get_authority().set_spread_reader(autostream_live_config.speaker_volume_applies_to_all)
    autostream_live_config._push_default_set(settings)
    get_authority().start(PlayerServiceBackend(cfg.owntone.base_url))


def _bootstrap(config_path: str, start_webui, settings) -> _BootstrapResult:
    """Run-once process bootstrap: settings store, signal handlers, logging,
    startup log-level policy, static-facts audit, playback-tracker init,
    install-state read, optional Web UI thread start, poll-cadence
    constants, stale-Avahi cleanup, peer follower start.

    Split out of run_autostream() -- every line here runs exactly once and
    has no loop-carried state dependency on the startup-retry or
    coordinator-loop phases.
    """
    from autostream_settings import SettingsStore as _SettingsStore
    own_settings = settings is None
    if settings is None:
        settings = _SettingsStore(config_path)
    settings.add_commit_hook(_publish_settings_generation)

    startup.install_signal_handlers()
    cfg = settings.snapshot()
    log_setup.setup_logging(cfg.general.log_file, cfg.general.log_level)
    try:
        # apply_startup_log_level drives set_log_level(_startup=True), whose
        # fan-out already forwards the level to the Wi-Fi watcher -- no
        # separate startup forward call is needed here.
        import autostream_log_policy
        autostream_log_policy.apply_startup_log_level(config_path, settings=settings)
    except Exception:
        logging.warning("apply_startup_log_level: import or apply failed; continuing")
    audit_static_system_facts()
    playback_tracking.ensure_playback_tracker(cfg)
    _install_state = get_install_state(Path("/var/lib/autostream/install-state.env"))
    version = _install_state.get("AUTOSTREAM_RELEASE_TAG", "")
    # Always logged, whatever the level (see log_lifecycle()): a log bundle
    # must say which release was running and when it started.
    log_lifecycle(
        "autostream starting (release %s, python %s, log level %s)",
        version or "unknown", sys.version.split()[0],
        log_setup.get_live_platform_log_level(),
    )

    _bind_intent_handlers()
    _start_output_authority(cfg, settings)

    # Optionally start the web UI.  Let any startup failure propagate so the
    # process exits nonzero and systemd can restart it.
    webui_thread = None
    if start_webui is not None:
        import autostream_live_config
        import webui.browser.owntone as webui_owntone
        import webui.server as webui_server
        import webui.system.updates as webui_updates
        services.start(runtime.lifecycle(), settings,
                       config_path=config_path, state_path=STATE_PATH,
                       app_version=webui_updates.get_app_version)
        webui_thread = start_webui(webui_server.WebUIDeps(
            config_path=config_path,
            state_path=STATE_PATH,
            settings=as_view(settings),
            startup=lambda state: autostream_live_config.apply_mdns_grace_period_startup(
                state, on_restart=lambda s: webui_owntone.start_owntone_restart_async(s, delay_s=0.75)),
        ))

    socket_path = monitor_client.get_monitor_socket_path()
    poll_interval = 0.5          # seconds between get_status() polls
    switch_silence_seconds = 5.0 # how long current input must be silent before switching

    # Remove a stale session flag left by a crash of the previous process.
    session_flag.reset_at_startup()
    appliances.start(runtime.lifecycle(), settings)

    return _BootstrapResult(
        settings=settings,
        own_settings=own_settings,
        cfg=cfg,
        webui_thread=webui_thread,
        socket_path=socket_path,
        version=version,
        poll_interval=poll_interval,
        switch_silence_seconds=switch_silence_seconds,
    )


def run_autostream(config_path: str, start_webui=None, settings=None) -> None:
    """Run autostream using the given config file path.

    Connects to the autostream_monitor daemon, configures inputs, and runs
    the coordinator loop until a stop signal is received.

    If start_webui is provided it is called with one webui.server.WebUIDeps
    (the paths, a read-only view of the settings and the start-up hook) to
    start the optional web UI in a background thread.

    If settings is None a SettingsStore is created internally and closed when
    the coordinator exits.  Pass an externally-owned store to share the same
    in-memory config between the coordinator and the Web UI.
    """
    bootstrap = _bootstrap(config_path, start_webui, settings)
    settings = bootstrap.settings
    _own_settings = bootstrap.own_settings
    cfg = bootstrap.cfg
    webui_thread = bootstrap.webui_thread
    socket_path = bootstrap.socket_path
    POLL_INTERVAL = bootstrap.poll_interval
    SWITCH_SILENCE_SECONDS = bootstrap.switch_silence_seconds

    # Fresh at process start; carried forward (not reconstructed) across
    # every outer-loop pass below so its restart rate limit survives both
    # reconnects and reloads -- see selfheal.carry_forward_hang_watchdog.
    owntone_hang_watchdog = selfheal.OwntoneHangWatchdog()

    # Outer loop: runs once normally; repeats after a config reload.
    while not runtime.stop_flag.is_set():
        client = monitor_client.MonitorClient(socket_path)

        # ── Startup / configuration phase ────────────────────────────────────
        startup_result = startup.await_startup(config_path, settings, client, webui_thread, cfg, start_webui, socket_path)
        cfg = startup_result.cfg
        fifo_path = startup_result.fifo_path
        monitors = startup_result.monitors
        if startup_result.abort:
            return
        import autostream_live_config
        autostream_live_config._push_default_set(settings)
        if cfg.owntone.base_url != get_authority().base_url:
            get_authority().set_backend(PlayerServiceBackend(cfg.owntone.base_url))

        if runtime.stop_flag.is_set() or monitors is None:
            client.close()
            break

        runtime._track_id_service = identification.build_track_id_service(cfg)
        audio_monitor.publish_track_service(runtime._track_id_service is not None)
        for m in monitors:
            m._apply_track_id_service(runtime._track_id_service)

        logging.info(
            "autostream_core is now running with %d input(s). Press Ctrl+C to exit.",
            len(monitors),
        )

        current: Optional[audio_monitor.AudioMonitor] = None
        reconnect_at: float = 0.0
        # Whether this connection's real-time setup has been checked: once
        # per connection, so a restarted monitor is checked again.
        realtime_checked = False
        _reloading = False
        # Unified playback-session tracker: fresh instance
        # each time this point is reached (startup and every config reload),
        # and explicitly .reset() on reconnect/resync below, so a stale
        # pre-reload/pre-reconnect source can never manufacture a spurious
        # event once polling resumes.
        session_tracker = autostream_session.SessionTracker()
        # Same "log the recovery, not just the failure" rationale as
        # _owntone_recovery_log above, applied to the monitor daemon socket
        # connection: covers both the connect() retry and the get_status()
        # failure path below, since either one leaving the loop unable to
        # reach the daemon is the same observable outage to an operator.
        monitor_daemon_recovery_log = runtime.RecoveryLog("autostream_monitor connection")
        # Hang watchdog is the deliberate exception: its restart rate limit
        # carries forward across both reload and reconnect (see
        # selfheal.carry_forward_hang_watchdog and the reconnect branch below).
        owntone_hang_watchdog = selfheal.carry_forward_hang_watchdog(owntone_hang_watchdog)

        # Named-interval table: lower-frequency work registers a row here
        # instead of being interleaved ad hoc in the loop body below. Fresh
        # per (re)start, matching session_tracker/owntone_*_tracker above --
        # a row's last-run time must not carry across a reload/reconnect.
        def _flush_stats() -> None:
            t = runtime._playback_tracker
            if t is not None:
                t.maybe_flush()

        interval_table = _IntervalTable()
        interval_table.register("stats_flush", DEFAULT_FLUSH_INTERVAL_SECONDS, _flush_stats)
        interval_table.register("repeat_no_speaker_stop", repeat_idle.CHECK_PERIOD_SECONDS,
                                repeat_idle.run_check)

        # One change per poll cycle: opened after the daemon answers, closed
        # once the cycle's state is published, and closed first thing in the
        # finally below if the cycle raises before that.
        tick_batch = None
        try:
            while not runtime.stop_flag.is_set():

                # ── Web UI health check ───────────────────────────────────────
                startup.check_webui_thread(webui_thread)

                # ── Config reload requested by Web UI ────────────────────────
                if runtime.reload_flag.is_set():
                    runtime.reload_flag.clear()
                    _reloading = True
                    logging.info("Config reload requested; tearing down monitors.")
                    break

                # ── Reconnect if the socket was lost ─────────────────────────
                if not client.is_connected():
                    now = time.time()
                    if now < reconnect_at:
                        time.sleep(min(1.0, reconnect_at - now))
                        continue

                    if not client.connect():
                        _set_monitor_runtime_info(connected=False)
                        monitor_daemon_recovery_log.fail(now)
                        logging.warning(
                            "autostream_monitor unavailable; retrying in 5 s.",
                        )
                        reconnect_at = time.time() + 5.0
                        continue

                    realtime_checked = False

                    # Reconnected: re-send the full configuration because the
                    # daemon may have restarted and lost its state.
                    if not startup.resync_monitor_daemon(
                        client,
                        monitors,
                        fifo_path,
                        cfg.owntone.base_url,
                        cfg.output_eq,
                        cfg.repeat.enabled,
                        cfg.repeat.codec,
                        cfg.repeat.target_minutes,
                        startup.fresh_audio_path(settings),
                        buffered_enabled=cfg.buffered_playback.enabled,
                        loop_mode=cfg.buffered_playback.loop_mode,
                        max_recorded_silence_seconds=(
                            cfg.buffered_playback
                            .max_recorded_silence_seconds),
                        auto_clear_seconds=(
                            cfg.buffered_playback.auto_clear_seconds),
                    ):
                        _set_monitor_runtime_info(connected=False)
                        reconnect_at = time.time() + 5.0
                        current = None
                        continue

                # ── Poll status ───────────────────────────────────────────────
                    startup.log_pipe_source_ready(cfg.owntone.base_url, after_reconnect=True)

                    for m in monitors:
                        m._owntone_enabled_ok = False
                        m._owntone_last_attempt = 0.0
                        m._outputs_restarts_seen = None
                    session_tracker.reset()
                    # The hang watchdog's 10-minute restart rate limit is
                    # intentionally NOT reset here -- it is a hard global
                    # safety limit that must survive a flapping daemon
                    # connection, not something a reconnect should clear.

                # The one reader of the windowed peaks (the Setup level
                # meter's poll_peak_dbfs, output clipping): restart them.
                repeat_ack_generation = autostream_repeat.dvr_ack_generation()
                status = client.get_status(reset_peaks=True)
                if status is None:
                    _set_monitor_runtime_info(connected=False, output_health={})
                    monitor_daemon_recovery_log.fail(time.time())
                    logging.warning("get_status() failed; will reconnect.")
                    reconnect_at = time.time() + 2.0
                    continue

                monitor_daemon_recovery_log.ok(time.time())
                if not realtime_checked:
                    realtime_checked = True
                    problem = _realtime_problem(status)
                    if problem:
                        logging.warning(
                            "autostream_monitor real-time setup not in force: %s; "
                            "audio may stall under load.", problem,
                        )
                tick_batch = autostream_state.store().batch()
                _set_monitor_runtime_info(
                    monitor_build=str(status.get("monitor_build") or "").strip() or "unknown",
                    log_level=str(status.get("log_level") or "").strip() or "unknown",
                    connected=True,
                    last_seen_at=time.time(),
                    output_trim_db=status.get("output_auto_trim_db"),
                    output_health=_output_health_from_status(status),
                )

                status_by_index = {
                    e["index"]: e for e in status.get("inputs", [])
                }

                # Publish the top-level "repeat" block from this same snapshot
                # to the repeat state part and take a local copy
                # so the transition/gating/tracker logic below all reason
                # about the one poll cycle's view, not a value that could be
                # overwritten by a later poll before this cycle finishes.
                repeat_status = status.get("repeat")
                repeat_status = repeat_status if isinstance(repeat_status, dict) else None
                # DVR segment naming: schedule recognition for
                # newly closed / sufficiently recorded segments and
                # attach cached names before publishing. Inert (block
                # untouched) while buffered controls are off.
                _dvr_origin = autostream_state.repeat_recording_origin(
                    repeat_status)
                _dvr_artwork_cache = None
                for _m in monitors:
                    if _m.input_index == _dvr_origin:
                        _dvr_artwork_cache = _m._artwork_cache
                        break
                dvr_block = _get_dvr_controller().poll(
                    status.get("dvr"), client,
                    origin_input=_dvr_origin or 0,
                    artwork_cache=_dvr_artwork_cache,
                )
                # A probe-confirmed predicted switch identified the
                # current track without a silence gap; reset the live
                # periodic re-check timer on the origin monitor.
                for _switch in (_get_dvr_controller().namer
                                .take_pending_predicted_switches()):
                    for _m in monitors:
                        if _m.input_index == _dvr_origin:
                            _m.note_predicted_track_switch(_switch)
                            break
                autostream_repeat.publish_from_daemon(
                    repeat_status, dvr_block,
                    ack_generation=repeat_ack_generation)

                # Computed once per poll cycle from this same snapshot
                # and reused below for _ingest_status()'s
                # actively-sourcing seq check, the OwnTone retry replay_origin
                # gate, and the track-ID actively-sourcing gate -- all must
                # agree on which input (if any) is the replay origin for THIS
                # cycle, not a later, possibly-stale repeat_status.
                replay_origin_idx = autostream_state.replay_origin_input(repeat_status)

                # Read-only per-tick snapshot bundling the three values just
                # computed above, so the ingest call sites below (and the
                # OwnTone-retry / track-ID-trigger calls further down) read
                # from one object instead of re-deriving from three loose
                # locals. See _TickSnapshot.
                tick_snapshot = _TickSnapshot(
                    status_by_index=status_by_index,
                    repeat_status=repeat_status,
                    replay_origin_idx=replay_origin_idx,
                )

                # Two-pass update so that callbacks see the final state of ALL
                # monitors, not a partially-updated snapshot.  This prevents
                # spurious OwnTone stop/disable when one input hands off to
                # another in the same poll cycle.
                started: list[audio_monitor.AudioMonitor] = []
                stopped: list[audio_monitor.AudioMonitor] = []

                for m in monitors:
                    status_entry = tick_snapshot.status_for(m.input_index)
                    if status_entry is not None:
                        transition = m._ingest_status(
                            status_entry,
                            replay_origin=tick_snapshot.is_replay_origin(m.input_index),
                        )
                        if transition == "started":
                            started.append(m)
                        elif transition == "stopped":
                            stopped.append(m)

                # Keep playback-hours tracking aligned to actual audible
                # activity, rather than the broader capture window that
                # includes the silence timeout used to detect playback end.
                for m in monitors:
                    m._sync_playback_tracker_state(tick_snapshot.repeat_status)
                playback_tracking.publish_playback()

                # Per-input duties only (track-ID scheduling + logging); see
                # _on_capture_started/_on_capture_stopped docstrings. Fire
                # stopped callbacks first so the capture state is
                # already correct when started callbacks check it.
                for m in stopped:
                    m._on_capture_stopped(client)
                for m in started:
                    m._on_capture_started()
                input_status.publish_inputs()

                # ── Unified playback-session tracker ───────────────────────────
                # Single call site: derives the {input1, input2, input3, replay}
                # source vector from this SAME snapshot and fires exactly one
                # of session_started / session_ended / source_changed / None,
                # dispatched by autostream_session.dispatch_session_event(). This is the sole
                # place session-level OwnTone output-enable/stop and
                # now-playing publish_start/publish_end run -- see
                # autostream_session.SessionTracker's module comment for the full event
                # semantics.
                session_prev_source = session_tracker.active_source
                session_event, session_prev_monitor, session_new_monitor, session_source = (
                    session_tracker.update(monitors, repeat_status, dvr_block)
                )
                autostream_session.dispatch_session_event(
                    session_event, session_prev_monitor, session_new_monitor,
                    cfg.owntone.base_url, new_source=session_source,
                )
                autostream_session.publish(
                    session_source is not None, session_source,
                    edge=session_event is not None)

                # The session flag is a consumer of the session state (so
                # repeat replay counts, not just live capture); the sync is
                # idempotent and only touches the file on a transition.
                session_flag.sync(session_source is not None)

                tick_batch.close()

                # Reset the replay origin's identification only now that the
                # session is marked inactive and the flag removed: a
                # client reading the state must never see the session active
                # together with an already-reset identification.
                autostream_session.teardown_identification_after_replay_end(
                    session_event, session_prev_source,
                    session_prev_monitor, session_new_monitor,
                )

                # ── Output restart check + hang watchdog ───────────────────────
                # Both run every cycle (not gated on started/stopped/session
                # events above) so a mid-session state loss on an otherwise
                # steady-state "still playing" cycle is still caught.
                selfheal.SelfHeal.note_outputs(
                    session_new_monitor,
                    session_source is not None,
                    time.time(),
                )
                # A newly enabled output or a just-recovered backend has
                # requested the current now-playing bundle be re-sent (see
                # runtime.request_nowplaying_republish()); consume
                # at most one request per cycle.
                if runtime.consume_nowplaying_republish():
                    autostream_session.republish_current_nowplaying(
                        session_new_monitor, session_source is not None,
                    )
                # One current-track selection drives Now Playing
                # metadata, receiver progress and scrubbing.
                current_track = _get_dvr_controller() \
                    .select_current_track(
                        session_new_monitor, session_source, dvr_block)
                autostream_session.publish_current_track(
                    session_new_monitor, current_track)
                autostream_session.update_nowplaying_progress(
                    session_new_monitor, session_source,
                    tick_snapshot.repeat_status,
                    status.get("output_rate"),
                    current_track,
                )
                selfheal.maybe_run_owntone_hang_watchdog(
                    owntone_hang_watchdog,
                    status,
                    session_source is not None,
                    cfg.owntone.base_url,
                    time.time(),
                    unresponsive_for=get_authority().unresponsive_for(),
                )

                # ── Multi-input coordination ──────────────────────────────────
                if len(monitors) == 1:
                    monitors[0].allow_capture = True
                    current = monitors[0]
                else:
                    # Rank inputs that are currently above their silence threshold
                    # by level, highest first.
                    loud = sorted(
                        [m for m in monitors if not m.is_silent],
                        key=lambda m: m.level_dbfs,
                        reverse=True,
                    )
                    candidate = loud[0] if loud else None
                    new_current = current

                    if current is None or not current.is_capturing:
                        # Nothing playing: pick any loud candidate.
                        if candidate is not None:
                            new_current = candidate
                    else:
                        silent_for = current.seconds_since_last_activity
                        if (
                            candidate is not None
                            and candidate is not current
                            and SWITCH_SILENCE_SECONDS <= silent_for < current.silence_seconds
                        ):
                            # Current has been silent long enough but not timed
                            # out yet; hand off to the louder candidate.
                            new_current = candidate

                    if new_current is not current:
                        for m in monitors:
                            m.allow_capture = m is new_current
                        current = new_current
                        if current is not None:
                            logging.info(
                                "Switched active input to %s.", current.input_device,
                            )
                        else:
                            logging.info("No active input selected.")

                # ── Flush pending allow_capture changes and OwnTone retries ───
                # tick_snapshot was already built above from this same poll
                # cycle's status/replay-origin read, before the ingest loop.
                now = time.time()
                for m in monitors:
                    m.apply_allow_capture(client)
                    m._maybe_retry_owntone(
                        now,
                        replay_origin=tick_snapshot.is_replay_origin(m.input_index),
                        monitor_status=status,
                    )
                    m.maybe_trigger_track_identification(
                        client, now, replay_origin=tick_snapshot.is_replay_origin(m.input_index),
                    )

                # ── Named-interval table ───────────────────────────────────────
                # Lower-frequency work (currently: stats flush) runs from here,
                # immediately before the tick sleep. See _IntervalTable above.
                interval_table.tick()

                time.sleep(POLL_INTERVAL)

        except Exception:
            logging.exception("Unexpected coordinator error; running cleanup before exit")
            raise

        finally:
            if tick_batch is not None:
                tick_batch.close()
            tracker = runtime._playback_tracker
            teardown_owntone_base_url = next(
                (m.owntone_base_url for m in monitors if m.owntone_base_url),
                "",
            )
            if _teardown_had_session(monitors, session_tracker) and teardown_owntone_base_url:
                # stop_and_disable_all is a stop and then a deselect of
                # everything, each bounded by its own write timeout.
                intents.submit(
                    Intent("outputs.deselect_all", {}, Origin.SESSION, "coordinator"),
                    wait=2 * WRITE_TIMEOUT_S,
                )
            # Disarm repeat before stop_input below: the
            # daemon also discards the buffer on stop_input of the origin
            # input, so this is belt-and-braces, and its failure (old binary,
            # or the socket already being gone) must never break teardown.
            try:
                client.set_repeat_armed(False)
            except Exception:
                logging.debug("set_repeat_armed(False) during teardown failed", exc_info=True)
            for m in monitors:
                if tracker is not None:
                    tracker.on_playback_stopped(m.input_index)
                    tracker.on_wear_stopped(m.input_index)
                client.stop_input(m.input_index)
                m.stop()
            if tracker is not None:
                tracker.save()
            playback_tracking.publish_playback()
            with runtime._monitors_lock:
                runtime.all_monitors.clear()
            input_status.publish_inputs()
            session_flag.sync(False)
            client.close()
            if not _reloading:
                log_lifecycle("autostream stopped cleanly")
                services.stop_discovery()

        if not _reloading:
            break
        # _reloading: continue outer loop → startup phase runs again with fresh config

    get_authority().stop()

    # Final flush: persist any pending in-memory changes before process exit.
    # Also covers the case where the coordinator loop was never entered (stop_flag
    # set during the startup phase before stop_discovery ran in the finally).
    services.stop_discovery()
    try:
        settings.save_now()
    except Exception:
        logging.warning("Settings: final save failed", exc_info=True)
    if _own_settings:
        settings.close(save=False)  # save already attempted above


def main() -> None:
    """CLI entry point for running autostream without the web UI."""
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} PATH_TO_CONFIG.json")
        sys.exit(1)

    run_autostream(sys.argv[1])


if __name__ == "__main__":
    main()
