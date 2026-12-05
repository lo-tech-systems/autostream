#!/usr/bin/python3
"""bluetooth_pump.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

The ALSA loopback feeder for the autostream_bluetooth daemon. Holds the
loopback playback PCM
(``hw:CARD=ASBT,DEV=0``) open for the daemon's lifetime and, depending on
whether an A2DP transport is currently active, feeds it either zero-fill
silence or a copy of the BlueALSA capture stream.

The playback handle is never closed between transports. The loopback's
capture side keeps its own clock whatever the playback side does: when the
writes stop it reads the stale ring for a moment and then zeros, so a gap
does not stall the monitor, but it does play a fragment of old audio, and
a closed playback side would cost the monitor a reopen on the next rate
change. Holding the ring at its target with zeros is cheap and gives the
monitor clean silence; kernels other than the one measured are not relied
on to behave the same.

The pump also runs the rate servo (``bluetooth_servo.py``) on snd-aloop's
rate shift control (``bluetooth_rate_shift.py``), so the cable consumes
audio at the source's clock and the queued level stays at the target over a
long session. The control is put at neutral at start and at stop.

Both handles are nonblocking and the pump never waits on either: each wake
is one sleep, a drain of the capture, one look at the playback ring and one
write, planned by the feed machine (``bluetooth_feed.py``). The machine
holds the ring at a target level derived from a configurable buffer in
milliseconds (``buffer_ms``, ``set_buffer_ms()``), which is both the delay
the Bluetooth input adds and how late the source may run before a gap. The
ALSA ring is requested a few periods larger than the target so writes have
somewhere to land; if the device negotiates a smaller ring, the target is
clamped to what fits and the effective value is logged (never surfaced to
callers). A ``set_buffer_ms()`` call takes effect on the next wake: the
playback is reopened at the new size, which costs a moment of silence.

``python3-alsaaudio`` is imported lazily (inside ``start()``, not at module
import time) because dev machines and the WSL test runner do not have it
installed; ``alsaaudio_module`` is injectable so tests can supply a fake.
"""
from __future__ import annotations

import logging
import math
import threading
import time
from enum import Enum
from typing import Callable, Optional

import bluetooth_feed as feed_mod
import bluetooth_loop as loop_mod
import bluetooth_rate_shift as rate_shift_mod
import bluetooth_servo as servo_mod

logger = logging.getLogger(__name__)

DEFAULT_PLAYBACK_DEVICE = "hw:CARD=ASBT,DEV=0"
DEFAULT_RATE = 44100
DEFAULT_CHANNELS = 2
DEFAULT_PERIOD_FRAMES = 512
BYTES_PER_SAMPLE = 2  # S16_LE

# Rate-follow fallback: if opening BlueALSA capture at
# the rate the transport claims (or the pump's currently-expected rate) fails,
# retry through these two rates before giving up for this step (44.1 kHz is
# by far the common A2DP case; 48 kHz is the other one BlueZ negotiates).
CAPTURE_RATE_FALLBACKS = (44100, 48000)

# Throttle for the capture open/read failure warnings so a persistently
# absent/misbehaving transport does not spam the log every ~12ms period.
STALL_LOG_THROTTLE_SECONDS = 30.0

# Configurable audio buffer: nominal milliseconds, the level the feed holds
# (see module docstring / bluetooth_feed.Geometry).
DEFAULT_BUFFER_MS = 300
MIN_BUFFER_MS = 100
MAX_BUFFER_MS = 500

# The ALSA ring is requested this many periods larger than the target, so
# the pump writes ahead of the cable's clock.
PLAYBACK_HEADROOM_PERIODS = feed_mod.PLAYBACK_HEADROOM_PERIODS

# The BlueALSA capture ring. Every wake drains it, so it only has to cover
# the pump's own wake interval; 16 periods is cheap insurance against the
# pump thread being held up (a long GIL hold or a GC pause).
CAPTURE_RING_PERIODS = 16

# Pace of capture open retries: each open is a D-Bus exchange with
# bluealsad, so a missing transport is not asked for every period.
CAPTURE_REOPEN_PACE_S = 0.5

# The rate servo starts each transport of a device from the source clock
# offset it learned on that device's last transport (in memory only; empty
# at daemon start). False starts every transport from neutral.
SERVO_SEED_FROM_MEMORY = True

# Consecutive failed control writes after which the servo gives up.
SERVO_WRITE_FAILURE_LIMIT = 3

# Retry pacing for a loopback playback open refused over a parameter
# mismatch (see _open_playback): the shared snd-aloop cable takes its
# rate/format from whichever end opened first, so if the capture side is
# currently holding it at parameters other than the pump's, reopening is
# pointless until that side releases/reopens. Retrying on this pace keeps
# the pump responsive to the cable freeing up without busy-spinning.
PLAYBACK_PIN_RETRY_SECONDS = 2.0

# How long stop() waits for the pump thread. A thread still running after
# this keeps its handles: closing them under it could fault the write in
# flight.
STOP_JOIN_TIMEOUT_S = 5.0

# ALSA rate negotiation can report a timer-derived neighbour of the real
# rate (e.g. 47999 for a 48000 cable); treat rates within this distance as
# equal when verifying granted parameters.
RATE_MATCH_TOLERANCE_HZ = 2

# pyalsaaudio's PCM state for an underrun; exported by the module as
# PCM_STATE_XRUN.
PCM_STATE_XRUN = 4

# What the feed needs from pyalsaaudio (all present in 0.10.0).
REQUIRED_PCM_METHODS = ("state", "htimestamp", "info")


class PlaybackState(Enum):
    """Whether the pump holds the loopback playback. The rate and buffer of
    the last good open are recorded beside it by the same writer."""

    CLOSED = "closed"          # not opened yet, or stopped
    OPEN = "open"              # a verified handle the pump writes to
    LOCKED_OUT = "locked_out"  # the last open was refused; retried on its pace


class PlaybackEvent(Enum):
    """What moves the playback state."""

    OPENED = "opened"    # an open was granted and verified
    REFUSED = "refused"  # an open was refused over a parameter mismatch
    STOPPED = "stopped"  # stop() closed the handle after the pump thread ended


# (state, event) -> next state, every pair listed. The state is the outcome
# of the last open attempt, so the next state follows from the event; a
# reopen keeps OPEN until its result arrives.
_PLAYBACK_NEXT = {
    (PlaybackState.CLOSED, PlaybackEvent.OPENED): PlaybackState.OPEN,
    (PlaybackState.CLOSED, PlaybackEvent.REFUSED): PlaybackState.LOCKED_OUT,
    (PlaybackState.CLOSED, PlaybackEvent.STOPPED): PlaybackState.CLOSED,
    (PlaybackState.OPEN, PlaybackEvent.OPENED): PlaybackState.OPEN,
    (PlaybackState.OPEN, PlaybackEvent.REFUSED): PlaybackState.LOCKED_OUT,
    (PlaybackState.OPEN, PlaybackEvent.STOPPED): PlaybackState.CLOSED,
    (PlaybackState.LOCKED_OUT, PlaybackEvent.OPENED): PlaybackState.OPEN,
    (PlaybackState.LOCKED_OUT, PlaybackEvent.REFUSED): PlaybackState.LOCKED_OUT,
    (PlaybackState.LOCKED_OUT, PlaybackEvent.STOPPED): PlaybackState.CLOSED,
}


def compute_prefill_periods(buffer_ms: int, rate: int, period_frames: int) -> int:
    """Whole ALSA periods needed to cover *buffer_ms* at *rate*, rounded up.

    Pure function shared by the pump and its tests so the rounding rule
    lives in exactly one place: ``ceil(buffer_ms * rate / 1000 /
    period_frames)`` (e.g. 200 ms @ 44100 Hz / 512-frame periods -> 18
    periods; 200 ms @ 48000 Hz -> 19 periods). The playback ring is
    requested this many periods plus the headroom.
    """
    return math.ceil(buffer_ms * rate / 1000 / period_frames)


class AlsaUnavailable(RuntimeError):
    """Raised when python3-alsaaudio is not importable."""


def _import_alsaaudio():
    try:
        import alsaaudio
    except ImportError as e:
        raise AlsaUnavailable(f"python3-alsaaudio is required: {e}") from e
    return alsaaudio


def missing_alsaaudio_features(alsaaudio) -> list:
    """The pyalsaaudio features the feed needs that *alsaaudio* lacks."""
    missing = [] if hasattr(alsaaudio, "PCM_NONBLOCK") else ["PCM_NONBLOCK"]
    pcm_class = getattr(alsaaudio, "PCM", None)
    missing += [f"PCM.{name}()" for name in REQUIRED_PCM_METHODS
                if not hasattr(pcm_class, name)]
    return missing


def bluealsa_capture_device(mac: str) -> str:
    """The BlueALSA capture PCM name for a connected A2DP source."""
    return f"bluealsa:DEV={mac},PROFILE=a2dp"


class LoopbackPump:
    """Feeds the loopback playback side for the daemon's lifetime.

    ``set_active_source()`` is called by the ``AudioSourceMachine`` below as
    transports come and go and devices are adopted — the pump never polls
    for transport state. ``alsaaudio_module`` is injectable for tests; production
    code imports the real python3-alsaaudio lazily in ``start()``. ``clock``
    and ``sleep`` are injectable so tests can run the wake loop on
    simulated time.
    """

    def __init__(
        self,
        playback_device: str = DEFAULT_PLAYBACK_DEVICE,
        rate: int = DEFAULT_RATE,
        channels: int = DEFAULT_CHANNELS,
        period_frames: int = DEFAULT_PERIOD_FRAMES,
        buffer_ms: int = DEFAULT_BUFFER_MS,
        alsaaudio_module=None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        rate_shift_factory: Optional[Callable] = None,
    ) -> None:
        self._playback_device = playback_device
        self._rate = rate
        self._channels = channels
        self._period_frames = period_frames
        self._buffer_ms = buffer_ms
        self._alsaaudio = alsaaudio_module  # resolved (real or fake) at start()
        self._clock = clock
        self._sleep = sleep

        self._lock = threading.Lock()
        self._active_capture_device: Optional[str] = None
        self._capture_rate = rate
        # What the playback is open at: the rate here and the buffer below, from
        # the last good open, written together by _playback_event. ``self._rate``
        # and ``self._buffer_ms`` are the wanted values; a wake reopens when they
        # differ.
        self._playback_rate = rate

        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._playback_pcm = None
        self._playback_state = PlaybackState.CLOSED
        self._capture_pcm = None
        # The device the open capture handle reads, so a change of source
        # closes it before the new one is opened.
        self._capture_device: Optional[str] = None
        self._capture_retry_at = 0.0
        self._last_stall_log = -math.inf
        # Pacing for the next playback open after a refused one (see
        # PLAYBACK_PIN_RETRY_SECONDS), and a separate log throttle so the
        # mismatch warning stays visible without spamming. Whether the pump is
        # locked out is _playback_state.
        self._playback_retry_at = 0.0
        self._last_pin_log = -math.inf
        self._pin_recovery_log = loop_mod.RecoveryLog("bluetooth loopback playback open")

        self._geometry: Optional[feed_mod.Geometry] = None
        # The buffer of the last good open (see _playback_rate); set_buffer_ms()
        # changes only the configured one, and the next wake reopens to match.
        self._open_buffer_ms: Optional[int] = None
        self._feed: Optional[feed_mod.FeedMachine] = None
        self._next_sleep = period_frames / float(rate or DEFAULT_RATE)
        self._pump_error: Optional[str] = None
        # What status() reports, as raw values from the end of the last wake
        # (see _publish); status() builds the dictionary from them.
        self._status_values: tuple = ()

        # The rate servo and the control it turns. ``rate_shift_factory``
        # builds the control for the playback device (injectable for tests).
        self._rate_shift_factory = rate_shift_factory or rate_shift_mod.RateShiftControl
        self._rate_shift = None
        self._rate_shift_written: Optional[int] = None
        self._servo_write_failures = 0
        self._servo = servo_mod.RateServo(rate, int(round(buffer_ms * rate / 1000.0)))
        # Learned source clock offsets by capture device (which carries the
        # MAC), and the device the servo is tracking now.
        self._servo_seed: dict[str, float] = {}
        self._seed_device: Optional[str] = None
        self._publish()

    # ---- control surface (called from bluetooth_service on bluez callbacks) ----

    def set_active_source(self, capture_device: Optional[str], rate: Optional[int] = None) -> None:
        """Set (or, with None, clear) the BlueALSA capture device to copy from.

        None reverts the pump to zero-fill on the next wake; the current
        capture handle (if any) is closed by the pump thread itself, never
        here, so this call never blocks on ALSA I/O.
        """
        with self._lock:
            self._active_capture_device = capture_device
            if rate:
                self._capture_rate = rate

    def set_buffer_ms(self, buffer_ms: int) -> None:
        """Update the configured audio buffer (thread-safe). The pump thread
        reopens the playback at the new size on its next wake, playing or
        not; the source's clock is unchanged, so the servo keeps what it has
        learned."""
        with self._lock:
            self._buffer_ms = buffer_ms

    def is_streaming(self) -> bool:
        with self._lock:
            return self._active_capture_device is not None and self._capture_pcm is not None

    def get_negotiated_rate(self) -> Optional[int]:
        """The rate the playback PCM is currently open at (thread-safe) --
        the ground truth of what BlueALSA negotiated. Meaningful only while
        streaming; callers should gate on ``is_streaming()``."""
        with self._lock:
            return self._playback_rate

    def holds_loopback(self) -> bool:
        """True while the pump holds a verified open on the loopback
        playback end (thread-safe) -- i.e. the shared cable currently
        carries the pump's rate/format, so a capture-side open will
        negotiate to matching parameters. False during startup, and while
        a parameter mismatch has the pump paused/retrying."""
        with self._lock:
            return self._playback_state is PlaybackState.OPEN

    def playback_locked_out(self) -> bool:
        """True while the shared loopback cable is held at incompatible
        parameters by its other end and the pump is pausing rather than
        writing garbled audio (thread-safe). False before the first open
        attempt and after stop(), and clears itself once a reopen succeeds.
        Recovery requires the other end to release/renegotiate the cable —
        the pump alone cannot force it."""
        with self._lock:
            return self._playback_state is PlaybackState.LOCKED_OUT

    def current_source(self) -> Optional[str]:
        """The capture device currently set (thread-safe), or None."""
        with self._lock:
            return self._active_capture_device

    def has_active_source(self) -> bool:
        """True once a capture device has been *set* (``set_active_source``),
        even before the pump thread has actually opened it — distinct from
        ``is_streaming()``, which additionally requires the capture PCM to be
        open. Used by the pair-success hook to tell "nothing armed yet" apart
        from "armed but not yet opened"."""
        with self._lock:
            return self._active_capture_device is not None

    def status(self) -> dict:
        """The status as of the end of the pump thread's last wake
        (thread-safe). Built on each call from the values that wake kept,
        so every caller gets its own dictionary."""
        with self._lock:
            values = self._status_values
        (feed_snapshot, buffer_ms, playback_open, servo_state, servo_ppm,
         source_ppm, drain_ms, rate_shift, disabled_reason, pump_error) = values
        if feed_snapshot is not None:
            status = feed_mod.status_from_snapshot(feed_snapshot)
        else:
            status = {
                "feed": feed_mod.FEED_IDLE, "level_ms": None,
                "target_ms": buffer_ms, "backlog_ms": 0, "stalls": 0,
                "underruns": 0, "open_xruns": 0, "capture_overruns": 0,
                "backlog_skips": 0, "late_drops": 0, "late_dropped_ms": 0,
                "stalled_for_ms": None,
            }
        if not playback_open:
            status["level_ms"] = None
        status["servo"] = servo_state
        status["servo_ppm"] = round(servo_ppm, 1)
        status["source_ppm"] = None if source_ppm is None else round(source_ppm, 1)
        status["servo_drain_ms"] = round(drain_ms)
        status["rate_shift"] = rate_shift
        status["servo_disabled_reason"] = disabled_reason
        status["pump_error"] = pump_error
        return status

    # ---- lifecycle ----

    def start(self) -> None:
        """Open the loopback and start the pump thread. A pyalsaaudio
        without what the feed needs leaves the pump stopped with
        ``pump_error`` set, so the daemon keeps pairing and its socket
        alive without audio rather than crash-looping."""
        if self._thread is not None:
            raise RuntimeError("LoopbackPump.start() called twice")
        alsaaudio = self._alsaaudio or _import_alsaaudio()
        self._alsaaudio = alsaaudio
        missing = missing_alsaaudio_features(alsaaudio)
        if missing:
            self._pump_error = "python3-alsaaudio {} lacks {}".format(
                getattr(alsaaudio, "__version__", "(unknown version)"), ", ".join(missing))
            logger.error("bluetooth pump: %s; Bluetooth audio is unavailable", self._pump_error)
            self._publish()
            return
        self._open_rate_shift()
        self._open_playback(alsaaudio)
        self._publish()
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name="bt-pump", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop the pump thread, then close the capture, the rate shift
        control (left neutral) and the playback. A thread that does not stop
        in time keeps its handles, and a later call tries again."""
        self._stop_event.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=STOP_JOIN_TIMEOUT_S)
            if thread.is_alive():
                logger.warning("bluetooth pump: the pump thread did not stop within %.0fs; "
                               "leaving the loopback handles open", STOP_JOIN_TIMEOUT_S)
                return
            self._thread = None
        self._close_capture()
        self._close_rate_shift()
        if self._playback_pcm is not None:
            try:
                self._playback_pcm.close()
            except Exception:
                pass
        self._playback_event(PlaybackEvent.STOPPED)

    # ---- opening the loopback ----

    def _verify_playback_params(self, pcm, granted_rate, granted_format, alsaaudio):
        """Compare what the device actually granted against what was
        requested. Ground truth is ``pcm.info()`` where available; the
        ``setrate()``/``setformat()`` return values are the fallback for
        pyalsaaudio builds whose ``info()`` lacks rate/format fields. When
        neither source can prove a mismatch, the open is trusted.

        Returns a human-readable mismatch description, or None when the
        parameters match. This matters specifically on the shared snd-aloop
        cable: rate and format there are pinned by whichever end opened
        first, and ALSA grants the pinned values rather than failing the
        open -- S16-framed writes into a cable pinned at another rate or a
        wider format come out the capture side as noise, so a mismatched
        open must never be written to.
        """
        actual_rate: Optional[int] = None
        format_matches: Optional[bool] = None

        info = None
        try:
            info = pcm.info()
        except Exception:
            pass
        if isinstance(info, dict):
            r = info.get("rate")
            if isinstance(r, int) and not isinstance(r, bool) and r > 0:
                actual_rate = r
            fname = info.get("format_name")
            if isinstance(fname, str) and fname:
                format_matches = fname == "S16_LE"

        if actual_rate is None and isinstance(granted_rate, int) \
                and not isinstance(granted_rate, bool) and granted_rate > 0:
            actual_rate = granted_rate
        if format_matches is None and granted_format is not None:
            format_matches = granted_format == alsaaudio.PCM_FORMAT_S16_LE

        problems = []
        if actual_rate is not None and abs(actual_rate - self._rate) > RATE_MATCH_TOLERANCE_HZ:
            problems.append(f"rate {actual_rate} Hz (wanted {self._rate} Hz)")
        if format_matches is False:
            problems.append("format not S16_LE")
        return "; ".join(problems) if problems else None

    def _log_pin(self, msg: str, *args) -> None:
        now = self._clock()
        if now - self._last_pin_log >= STALL_LOG_THROTTLE_SECONDS:
            logger.warning(msg, *args)
            self._last_pin_log = now

    def _open_playback(self, alsaaudio, log_level: int = logging.INFO):
        """Open, verify, and prefill the loopback playback PCM.

        Returns the open PCM, or None when the device would not grant the
        requested rate/format (the shared cable is currently pinned by its
        other end at incompatible parameters). None means "do not write":
        the playback state becomes LOCKED_OUT and the wake loop retries on
        PLAYBACK_PIN_RETRY_SECONDS pacing until the cable frees up. This is the one deliberate exception to the
        never-close-DEV=0 rule -- writing through a mismatched open would
        deliver noise to the capture side, which is strictly worse than the
        capture clock pausing until parameters agree.

        This is the only place an open's outcome is recorded: it sends
        OPENED with the handle and the buffer it opened for (the rate is
        ``self._rate``), or REFUSED, to ``_playback_event``. Callers assign
        nothing.
        """
        with self._lock:
            buffer_ms = self._buffer_ms
        requested_periods = (compute_prefill_periods(buffer_ms, self._rate, self._period_frames)
                             + PLAYBACK_HEADROOM_PERIODS)

        pcm = alsaaudio.PCM(
            alsaaudio.PCM_PLAYBACK, alsaaudio.PCM_NONBLOCK,
            device=self._playback_device, periods=requested_periods,
        )
        try:
            # Channel count is not verified: both loopback substream ends
            # are stereo by construction (the monitor's capture open is
            # hardcoded to 2 channels), so a channel pin cannot differ.
            pcm.setchannels(self._channels)
            granted_rate = pcm.setrate(self._rate)
            granted_format = pcm.setformat(alsaaudio.PCM_FORMAT_S16_LE)
            pcm.setperiodsize(self._period_frames)
            mismatch = self._verify_playback_params(pcm, granted_rate, granted_format, alsaaudio)
        except Exception as e:
            mismatch = f"parameter negotiation failed ({e})"

        if mismatch:
            self._pin_recovery_log.fail(self._clock())
            self._log_pin(
                "bluetooth pump: loopback playback open refused -- %s on '%s'; "
                "the loopback is held at incompatible parameters by its other "
                "end; retrying every %.0fs (audio is paused, not garbled)",
                mismatch, self._playback_device, PLAYBACK_PIN_RETRY_SECONDS,
            )
            try:
                pcm.close()
            except Exception:
                pass
            self._playback_retry_at = self._clock() + PLAYBACK_PIN_RETRY_SECONDS
            self._playback_event(PlaybackEvent.REFUSED)
            return None

        self._pin_recovery_log.ok(self._clock())

        try:
            info = pcm.info()
        except Exception:
            info = {}
        geometry = feed_mod.Geometry.from_open(
            info, buffer_ms, self._rate, self._period_frames, self._channels)
        # A smaller ring than requested clamps the target to what fits. Never
        # surfaced beyond this log line: callers only see the buffer_ms they
        # configured.
        logger.log(
            log_level,
            "bluetooth pump: loopback playback opened at %d Hz (buffer_ms=%d -> target %d "
            "frames%s, ring %d frames)",
            self._rate, buffer_ms, geometry.target_frames,
            " (clamped to the negotiated ring)" if geometry.target_clamped else "",
            geometry.ring_frames,
        )

        # Prefill the ring to the target in one nonblocking write: in
        # PREPARED the whole ring is free, and the monitor's capture clock
        # runs from the first moment.
        try:
            pcm.write(bytes(geometry.target_frames * geometry.frame_bytes))
        except Exception as e:
            logger.debug("bluetooth pump: loopback prefill failed: %s", e)
        self._install_geometry(geometry)
        self._playback_event(PlaybackEvent.OPENED, pcm, buffer_ms)
        return pcm

    def _install_geometry(self, geometry: feed_mod.Geometry) -> None:
        self._geometry = geometry
        if self._feed is None:
            self._feed = feed_mod.FeedMachine(geometry)
        else:
            self._feed.retarget(geometry)
        self._servo.retarget(geometry.rate, geometry.target_frames)

    def _playback_event(self, event: PlaybackEvent, pcm=None,
                        buffer_ms: Optional[int] = None) -> None:
        """Move the playback state on *event*. The one writer of the state,
        the handle and what the playback is open at: OPENED brings the
        verified *pcm* and the *buffer_ms* it was opened for, at
        ``self._rate``; REFUSED and STOPPED clear the handle and keep the
        record of the last good open."""
        with self._lock:
            self._playback_state = _PLAYBACK_NEXT[(self._playback_state, event)]
            self._playback_pcm = pcm if event is PlaybackEvent.OPENED else None
            if event is PlaybackEvent.OPENED:
                self._playback_rate = self._rate
                self._open_buffer_ms = buffer_ms

    def _retry_playback(self) -> None:
        """While the playback is not open (not opened yet, or its open
        refused over a parameter mismatch), retry no more often than
        PLAYBACK_PIN_RETRY_SECONDS; the wake's sleep keeps real-time pace."""
        if self._clock() < self._playback_retry_at:
            return
        self._open_playback(self._alsaaudio)

    def _maybe_reopen_playback(self, rate: int) -> None:
        """Reopen the loopback playback PCM at *rate* if it differs from the
        rate it is currently open at (rate follow).

        A brief close/reopen exactly at transport-start, while the pump is
        about to resume writing (now at the new rate), is acceptable and
        unavoidable: ALSA PCMs cannot change sample rate without being
        reopened. The feed waits for audio again on the new geometry.
        """
        if rate == self._playback_rate:
            return
        logger.info(
            "bluetooth pump: reopening loopback playback at %d Hz (was %d Hz)",
            rate, self._playback_rate,
        )
        self._rate = rate
        self._reopen_playback()
        # The control's unit means something else at the new rate: start
        # the servo over and forget what this device taught it.
        self._servo.reset()
        if self._seed_device is not None:
            self._servo_seed.pop(self._seed_device, None)
        with self._lock:
            device = self._active_capture_device
        if device is not None:
            self._servo_seed.pop(device, None)
        self._seed_device = None

    def _maybe_apply_buffer(self) -> None:
        """Reopen the playback when the configured buffer differs from the
        one it is open at. The feed waits for audio again behind a fade and
        opens a start-up catch-up window; the servo is held through it and
        keeps its integrator and the seeds."""
        with self._lock:
            wanted = self._buffer_ms
        if wanted == self._open_buffer_ms:
            return
        logger.info("bluetooth pump: buffer changed to %d ms (was %d ms); reopening the "
                    "loopback playback", wanted, self._open_buffer_ms)
        self._servo.hold()
        self._reopen_playback()

    def _reopen_playback(self) -> None:
        """Close the playback and open it again at ``self._rate`` and the
        configured buffer; a refused open leaves the pin retry to the wake loop."""
        try:
            self._playback_pcm.close()
        except Exception:
            pass
        self._open_playback(self._alsaaudio)

    # ---- the capture ----

    def _open_capture(self, alsaaudio, device: str, rate: int):
        pcm = alsaaudio.PCM(
            alsaaudio.PCM_CAPTURE, alsaaudio.PCM_NONBLOCK, device=device,
            periods=CAPTURE_RING_PERIODS,
        )
        pcm.setchannels(self._channels)
        pcm.setrate(rate)
        pcm.setformat(alsaaudio.PCM_FORMAT_S16_LE)
        pcm.setperiodsize(self._period_frames)
        return pcm

    def _open_capture_with_fallback(self, alsaaudio, device: str, wanted_rate: int):
        """Open BlueALSA capture at *wanted_rate*, falling back through
        ``CAPTURE_RATE_FALLBACKS`` on failure.

        Returns ``(pcm, rate)`` for the rate that actually opened. Raises the
        last exception seen if every rate fails.
        """
        rates = [wanted_rate] if wanted_rate else []
        for r in CAPTURE_RATE_FALLBACKS:
            if r not in rates:
                rates.append(r)

        last_exc: Optional[Exception] = None
        for r in rates:
            try:
                return self._open_capture(alsaaudio, device, r), r
            except Exception as e:
                last_exc = e
                continue
        assert last_exc is not None
        raise last_exc

    def _maybe_open_capture(self, device: str, rate: int, now: float) -> None:
        if now < self._capture_retry_at:
            return
        try:
            pcm, opened_rate = self._open_capture_with_fallback(self._alsaaudio, device, rate)
        except Exception as e:
            self._log_stall("Failed to open BlueALSA capture %s: %s", device, e)
            self._capture_retry_at = now + CAPTURE_REOPEN_PACE_S
            return
        with self._lock:
            self._capture_pcm = pcm
        self._capture_device = device
        logger.info("bluetooth pump: capture opened device=%s rate=%d", device, opened_rate)
        try:
            info = pcm.info()
            logger.debug("bluetooth pump: capture ring %s frames (%s periods)",
                         info.get("buffer_size"), info.get("periods"))
        except Exception:
            pass
        self._maybe_reopen_playback(opened_rate)

    def _close_capture(self) -> None:
        if self._capture_pcm is not None:
            try:
                self._capture_pcm.close()
            except Exception:
                pass
            with self._lock:
                self._capture_pcm = None
        self._capture_device = None

    def _read_capture(self, device: Optional[str]):
        """Drain the capture: up to a ring's worth of nonblocking reads,
        stopping when it is empty. Returns (data, overrun, error)."""
        pcm = self._capture_pcm
        if pcm is None:
            return b"", False, None
        chunks = []
        overrun = False
        error = None
        for _ in range(CAPTURE_RING_PERIODS + 1):
            try:
                length, data = pcm.read()
            except Exception as e:
                self._log_stall("BlueALSA capture read failed on %s: %s", device, e)
                error = str(e) or type(e).__name__
                break
            if length < 0:
                # -EPIPE: the capture ring overran; reading on continues.
                overrun = True
                break
            if length == 0 or not data:
                break
            chunks.append(data)
        return b"".join(chunks), overrun, error

    # ---- the playback ring ----

    def _observe_ring(self):
        """(ring level in frames or None, xrun). In XRUN the avail figure
        is garbage and the next write empties the ring anyway."""
        pcm = self._playback_pcm
        try:
            if pcm.state() == getattr(self._alsaaudio, "PCM_STATE_XRUN", PCM_STATE_XRUN):
                return None, True
            avail = pcm.htimestamp()[2]
        except Exception:
            return None, False
        size = self._geometry.ring_frames
        return max(0, min(size, size - int(avail))), False

    def _write_playback(self, data: bytes) -> int:
        """One nonblocking write; returns the frames the ring accepted."""
        try:
            n = self._playback_pcm.write(data)
        except Exception as e:
            self._log_stall("bluetooth pump: loopback playback write failed: %s", e)
            return 0
        return n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else 0

    # ---- the rate servo ----

    def _open_rate_shift(self) -> None:
        """Open the cable's rate shift control and put it at neutral. The
        value may have been left by an earlier run or restored by
        alsa-restore at boot, so it is read first and logged."""
        control = None
        try:
            control = self._rate_shift_factory(self._playback_device)
            control.open()
            found = control.read()
            control.write(servo_mod.NEUTRAL_VALUE)
        except Exception as e:
            if control is not None:
                try:
                    control.close()
                except Exception:
                    pass
            self._servo.set_unavailable()
            logger.warning("bluetooth pump: rate servo unavailable (%s); the feed runs "
                           "without it", e)
            return
        self._rate_shift = control
        self._rate_shift_written = servo_mod.NEUTRAL_VALUE
        logger.debug("bluetooth pump: rate shift was %d; reset to %d",
                     found, servo_mod.NEUTRAL_VALUE)

    def _close_rate_shift(self) -> None:
        """Leave the cable neutral for the monitor while the daemon is down."""
        control = self._rate_shift
        if control is None:
            return
        try:
            control.write(servo_mod.NEUTRAL_VALUE)
            self._rate_shift_written = servo_mod.NEUTRAL_VALUE
        except Exception as e:
            logger.debug("bluetooth pump: rate shift reset at stop failed: %s", e)
        try:
            control.close()
        except Exception:
            pass
        self._rate_shift = None

    def _apply_servo(self, plan: feed_mod.Plan, now: float) -> None:
        """Carry out the plan's servo action, tick the servo and write the
        control when its value changes."""
        handler = _SERVO_ACTIONS.get(plan.servo_action)
        if handler is not None:
            handler(self, plan)
        value = self._servo.tick(now)
        if value is not None:
            self._write_rate_shift(value)

    def _servo_reset(self, plan: feed_mod.Plan) -> None:
        learned = self._servo.reset()
        if learned is not None and self._seed_device is not None:
            self._remember_seed(self._seed_device, learned)
        self._seed_device = None
        # Repair a value changed behind the servo's back (alsa-restore).
        control = self._rate_shift
        if control is not None and self._servo.state != servo_mod.SERVO_UNAVAILABLE:
            try:
                if control.read() != self._servo.value:
                    self._write_rate_shift(self._servo.value)
            except Exception as e:
                self._rate_shift_failed(e)

    def _servo_start(self, plan: feed_mod.Plan) -> None:
        device = self._capture_device
        seed = 0.0
        if SERVO_SEED_FROM_MEMORY and self._servo.state == servo_mod.SERVO_OFF:
            seed = self._servo_seed.get(device, 0.0)
        self._servo.start(seed)
        self._seed_device = device

    def _servo_hold(self, plan: feed_mod.Plan) -> None:
        self._servo.hold()
        if plan.event == feed_mod.EV_CAPTURE_ERROR and self._seed_device is not None:
            learned = self._servo.learned()
            if learned is not None:
                self._remember_seed(self._seed_device, learned)

    def _servo_sample(self, plan: feed_mod.Plan) -> None:
        self._servo.sample(plan.level)

    def _remember_seed(self, device: str, integrator: float) -> None:
        if SERVO_SEED_FROM_MEMORY:
            self._servo_seed[device] = integrator

    def _write_rate_shift(self, value: int) -> None:
        control = self._rate_shift
        if control is None:
            return
        try:
            control.write(value)
        except Exception as e:
            self._rate_shift_failed(e)
            return
        self._rate_shift_written = value
        self._servo_write_failures = 0

    def _rate_shift_failed(self, error: Exception) -> None:
        self._servo_write_failures += 1
        if self._servo_write_failures < SERVO_WRITE_FAILURE_LIMIT:
            return
        self._servo.set_unavailable()
        logger.warning("bluetooth pump: rate servo unavailable (%d control writes failed: %s); "
                       "the feed runs without it", self._servo_write_failures, error)

    # ---- the wake loop ----

    def _log_stall(self, msg: str, *args) -> None:
        now = self._clock()
        if now - self._last_stall_log >= STALL_LOG_THROTTLE_SECONDS:
            logger.warning(msg, *args)
            self._last_stall_log = now

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._step()
            except Exception as e:
                # The pump thread must never die: a dead pump stalls the
                # loopback capture clock for the monitor. Log (throttled),
                # back off briefly, carry on.
                self._log_stall("pump step failed: %s", e)
                self._sleep(0.05)

    def _step(self) -> None:
        """One wake: sleep, drain the capture, look at the ring, ask the
        feed machine, carry out its plan, publish the status. Exposed
        separately from ``_run`` so tests can drive it deterministically
        (one call == one wake) without a real background thread.
        """
        self._sleep(self._next_sleep)
        self._next_sleep = self._period_frames / float(self._rate or DEFAULT_RATE)
        if self._playback_state is not PlaybackState.OPEN:
            self._retry_playback()
            self._publish()
            return
        self._maybe_apply_buffer()
        if self._playback_state is not PlaybackState.OPEN:
            self._publish()
            return

        with self._lock:
            wanted_device = self._active_capture_device
            wanted_rate = self._capture_rate
        # An open capture on another device than the one wanted reads as
        # the source clearing, so the feed closes it before opening the new.
        capture_open = self._capture_pcm is not None
        source_wanted = wanted_device is not None and (
            not capture_open or self._capture_device == wanted_device)

        data, overrun, error = self._read_capture(self._capture_device)
        ring_level, xrun = self._observe_ring()
        now = self._clock()
        plan = self._feed.step(feed_mod.Observation(
            now=now, source_wanted=source_wanted, capture_open=capture_open,
            ring_level=ring_level, xrun=xrun, data=data, overrun=overrun,
            capture_error=error,
        ))
        for level, msg, args in plan.log:
            logger.log(level, msg, *args)

        if plan.write:
            self._feed.written(self._write_playback(plan.write), plan.write_is_pending)
        if plan.close_capture:
            self._close_capture()
            if error is not None:
                self._capture_retry_at = now + CAPTURE_REOPEN_PACE_S
        if plan.open_capture and source_wanted and self._capture_pcm is None:
            self._maybe_open_capture(wanted_device, wanted_rate, now)
        self._apply_servo(plan, now)
        self._next_sleep = plan.sleep_s
        self._publish()

    # ---- status ----

    def _publish(self) -> None:
        """Keep the raw values status() reports. This runs on every wake and
        the status is asked for far less often, so nothing is built or
        rounded here. The order is the one status() unpacks."""
        feed = self._feed
        servo = self._servo
        values = (
            None if feed is None else feed.snapshot(),
            self._buffer_ms,
            self._playback_state is PlaybackState.OPEN,
            servo.state,
            servo.ppm,
            servo.source_ppm,
            servo.drain_ms,
            self._rate_shift_written,
            servo.disabled_reason,
            self._pump_error,
        )
        with self._lock:
            self._status_values = values


_SERVO_ACTIONS = {
    feed_mod.SERVO_RESET: LoopbackPump._servo_reset,
    feed_mod.SERVO_START: LoopbackPump._servo_start,
    feed_mod.SERVO_HOLD: LoopbackPump._servo_hold,
    feed_mod.SERVO_SAMPLE: LoopbackPump._servo_sample,
}


# ---------------------------------------------------------------------------
# The audio source machine: which transport, if any, the pump copies from.
# Driven on the daemon's loop thread from transport signals and adoptions;
# its only effect is set_active_source() on the pump.
# ---------------------------------------------------------------------------

SOURCE_OFF = "off"          # no pump (services disabled, or not started yet)
SOURCE_SILENT = "silent"    # pump running, no transport active: zero-fill
SOURCE_HELD = "held"        # a transport is active but is not the paired device's
SOURCE_LIVE = "live"        # the paired device's transport feeds the loopback

EV_PUMP_START = "pump_start"
EV_PUMP_STOP = "pump_stop"
EV_TRANSPORT_ACTIVE = "transport_active"
EV_TRANSPORT_IDLE = "transport_idle"
EV_TRANSPORT_REMOVED = "transport_removed"
EV_ADOPT = "adopt"
EV_FORGET = "forget"


class AudioSourceMachine:
    """Off / Silent / Held / Live over the active transports.

    ``audio_mac()`` answers the paired device and nothing else, so a device
    that paired in but was not yet tapped is Held: its transport may be up,
    but the pump keeps zero-filling and the paired device keeps playing.
    ``pump`` needs ``set_active_source(device, rate=None)`` and
    ``current_source()``; it is bound when the pump starts.
    """

    def __init__(self, *, audio_mac: Callable[[], Optional[str]]) -> None:
        self._audio_mac = audio_mac
        self._pump = None
        self.state = SOURCE_OFF
        self.live_mac: Optional[str] = None
        # Every transport currently active, by MAC, with its rate.
        self._active: dict[str, Optional[int]] = {}

    def bind(self, pump) -> None:
        self._pump = pump
        self.handle(EV_PUMP_START)

    @property
    def held_mac(self) -> Optional[str]:
        if self.state != SOURCE_HELD:
            return None
        return next((m for m in self._active if m != self.live_mac), None)

    # ---- the dispatcher ----

    def handle(self, event: str, mac: Optional[str] = None, rate: Optional[int] = None) -> None:
        mac = mac.upper() if mac else None
        if mac and event in _TRACK:
            _TRACK[event](self._active, mac, rate)
        handler = _SOURCE_TABLE.get((self.state, event)) or _SOURCE_TABLE.get((_ANY_SOURCE, event))
        if handler is not None:
            handler(self, mac, rate)

    # ---- handlers ----

    def _start(self, mac, rate) -> None:
        self.state = SOURCE_SILENT

    def _stop(self, mac, rate) -> None:
        self.state = SOURCE_OFF
        self.live_mac = None
        self._active.clear()

    def _arrive(self, mac, rate) -> None:
        if mac == self._paired():
            self._go_live(mac, rate)
        elif self.state == SOURCE_SILENT:
            self.state = SOURCE_HELD
            logger.info("bluetooth pump: holding %s (not the paired device)", mac)

    def _active_while_live(self, mac, rate) -> None:
        if mac != self._paired():
            logger.debug("bluetooth pump: %s active while %s is live; ignored", mac, self.live_mac)
            return
        device = bluealsa_capture_device(mac)
        if mac != self.live_mac or self._pump.current_source() != device:
            # The paired device's transport came back (a pause long enough
            # for it to go idle, or a second transport object): take it again.
            logger.info("bluetooth pump: transport active again for %s - re-arming source", mac)
            self._go_live(mac, rate)

    def _depart(self, mac, rate) -> None:
        if mac == self.live_mac:
            logger.info("bluetooth pump: transport inactive for %s - clearing source", mac)
            self._pump.set_active_source(None)
            self.live_mac = None
        self._rest()

    def _adopt(self, mac, rate) -> None:
        if mac in self._active and mac == self._paired():
            self._go_live(mac, self._active[mac])

    def _forget(self, mac, rate) -> None:
        if self.live_mac is not None:
            self._pump.set_active_source(None)
            self.live_mac = None
        self._rest()

    # ---- helpers ----

    def _paired(self) -> Optional[str]:
        paired = self._audio_mac()
        return paired.upper() if paired else None

    def _go_live(self, mac: str, rate: Optional[int]) -> None:
        logger.info("bluetooth pump: transport active (mac=%s, rate=%s) - arming source", mac, rate)
        self._pump.set_active_source(bluealsa_capture_device(mac), rate=rate)
        self.live_mac = mac
        self.state = SOURCE_LIVE

    def _rest(self) -> None:
        if self.live_mac is not None:
            self.state = SOURCE_LIVE
        else:
            self.state = SOURCE_HELD if self._active else SOURCE_SILENT


_ANY_SOURCE = "any"

# Bookkeeping applied before the table, so every handler sees the set of
# active transports as it is after the event.
_TRACK = {
    EV_TRANSPORT_ACTIVE: lambda active, mac, rate: active.__setitem__(mac, rate),
    EV_TRANSPORT_IDLE: lambda active, mac, rate: active.pop(mac, None),
    EV_TRANSPORT_REMOVED: lambda active, mac, rate: active.pop(mac, None),
}

_SOURCE_TABLE: dict = {
    (SOURCE_OFF, EV_PUMP_START): AudioSourceMachine._start,
    (SOURCE_SILENT, EV_TRANSPORT_ACTIVE): AudioSourceMachine._arrive,
    (SOURCE_HELD, EV_TRANSPORT_ACTIVE): AudioSourceMachine._arrive,
    (SOURCE_HELD, EV_TRANSPORT_IDLE): AudioSourceMachine._depart,
    (SOURCE_HELD, EV_TRANSPORT_REMOVED): AudioSourceMachine._depart,
    (SOURCE_HELD, EV_ADOPT): AudioSourceMachine._adopt,
    (SOURCE_HELD, EV_FORGET): AudioSourceMachine._forget,
    (SOURCE_LIVE, EV_TRANSPORT_ACTIVE): AudioSourceMachine._active_while_live,
    (SOURCE_LIVE, EV_TRANSPORT_IDLE): AudioSourceMachine._depart,
    (SOURCE_LIVE, EV_TRANSPORT_REMOVED): AudioSourceMachine._depart,
    (SOURCE_LIVE, EV_ADOPT): AudioSourceMachine._adopt,
    (SOURCE_LIVE, EV_FORGET): AudioSourceMachine._forget,
    (_ANY_SOURCE, EV_PUMP_STOP): AudioSourceMachine._stop,
}
