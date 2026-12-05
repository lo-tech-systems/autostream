#!/usr/bin/python3
"""bluetooth_feed.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

The feed machine for the Bluetooth loopback pump: turns one observation of
the loopback playback ring and the BlueALSA capture into a plan of what to
write, which handle to open or close, what to tell the rate servo and how
long to sleep. No ALSA, no threads, no clock of its own: the pump gathers
the observation, carries out the plan and reports back what the write
accepted.

One level drives every decision: the audio queued between the capture and
the cable, which is the playback ring's fill plus ``pending``, the audio
read from the capture that did not fit in the ring yet. The pump reads the
capture on every wake whatever the ring holds and never blocks on either
side, so bursts from the source land in ``pending`` instead of overrunning
the capture ring.

States:

    IDLE      no source set; the ring is held at the target with zeros
    WAITING   source set, capture open or being opened, no audio yet;
              the ring is held at the target with zeros
    AUDIO     copying the capture to the ring; the level is the source's
              lateness or earliness against the target
    STALLED   source set, audio stopped, silence inserted; the ring is held
              at the target with zeros until audio returns

A stall is declared when the level falls to the reserve: the ring is then
refilled to the target behind a short fade, so a late source costs one
faded gap and the latency is the target again afterwards. Every transition
between audio and silence is faded (a speaker safety requirement), except
after a playback underrun, where the kernel has already played zeros.

Catch-up: a source that was only late sends the audio the gap replaced as
soon as it can, which would leave the level that much above the target.
When audio starts (from WAITING, which covers a source's start-up burst)
or resumes after a stall, a window opens for up to CATCHUP_WINDOW_S. While
it is open the ring is filled only to the target plus a margin, so any
surplus collects in ``pending``, and the servo is held. Once the level has
made no new peak for CATCHUP_SETTLE_S (or the window runs out), the mean
level since the peak, less the target and the margin, is cut once from the
head of ``pending``: it is the oldest audio, whose time has passed. The mean
over a settle period, not one reading, because a source that sends in
clumps makes the level a sawtooth. A source that lost the audio has no
surplus, so nothing is cut. The servo then starts sampling again.

Threads: the pump thread. ``LoopbackPump`` builds and retargets the
machine whenever the playback opens, which inside its ``start()`` is on
the daemon's loop thread before the pump thread exists, and calls
``step`` on each wake with the playback open and ``written`` after each
write. ``status_from_snapshot`` runs on the loop thread, in
``LoopbackPump.status()``, on a snapshot the pump published under its
lock. Holds no lock. Owns the pending audio, the fader, the catch-up
window and the wake logs' throttles; no thread or timer. Entry points:
``FeedMachine`` (``step``, ``written``, ``retarget``, ``snapshot``),
``Geometry.from_open`` and ``status_from_snapshot``.
"""
from __future__ import annotations

import logging
import math
import sys
from array import array
from dataclasses import dataclass, field
from typing import Optional

import bluetooth_loop as loop_mod

BYTES_PER_SAMPLE = 2  # S16_LE

# What must still be queued when a stall is declared: the observed ring
# level steps down one period at each of the cable's 8 to 16 ms timer
# periods, and wake latency and the refill write come out of this.
STALL_RESERVE_PERIODS = 3
# Write room above the target in the playback ring; bursts live in pending.
PLAYBACK_HEADROOM_PERIODS = 4
# The backlog store. Bounds the latency any source backlog or unservoed
# drift can add; when exceeded, a faded cut back to half of it.
PENDING_MAX_SECONDS = 2
FADE_SECONDS = 0.005
BACKLOG_LOG_MS = 100
# Catch-up after a stall or at start: recordings showed arrival back on
# time 0.1 to 2.9 s after every gap. The settle period spans about ten of
# the CD player's clumps (60 to 100 ms pauses). The margin is the ring
# reading's lag.
CATCHUP_WINDOW_S = 5.0
CATCHUP_SETTLE_S = 1.0
CATCHUP_MARGIN_PERIODS = 1

STALL_INFO_THROTTLE_S = 30.0
UNDERRUN_LOG_THROTTLE_S = 30.0
BACKLOG_LOG_THROTTLE_S = 60.0
RESUME_METER_S = 1.0

FEED_IDLE = "idle"
FEED_WAITING = "waiting"
FEED_AUDIO = "audio"
FEED_STALLED = "stalled"

EV_SOURCE_CLEARED = "source_cleared"
EV_SOURCE_SET = "source_set"
EV_XRUN = "xrun"
EV_CAPTURE_ERROR = "capture_error"
EV_DATA = "data"
EV_LEVEL_LOW = "level_low"
EV_TICK = "tick"

SERVO_RESET = "reset"
SERVO_START = "start"
SERVO_HOLD = "hold"
SERVO_SAMPLE = "sample"


@dataclass(frozen=True)
class Geometry:
    """Frame counts for one playback open. ``target_frames`` (T) is the
    level the pump holds, ``reserve_frames`` (R) the level at which a
    stall is declared."""

    rate: int
    period_frames: int
    channels: int
    ring_frames: int
    target_frames: int
    reserve_frames: int
    fade_frames: int
    pending_max_frames: int
    requested_target_frames: int = 0

    @property
    def frame_bytes(self) -> int:
        return self.channels * BYTES_PER_SAMPLE

    @property
    def period_s(self) -> float:
        return self.period_frames / float(self.rate)

    @property
    def target_clamped(self) -> bool:
        return self.target_frames < self.requested_target_frames

    def ms(self, frames: int) -> int:
        return int(round(frames * 1000.0 / self.rate))

    @classmethod
    def from_open(cls, info, buffer_ms: int, rate: int, period_frames: int,
                  channels: int) -> "Geometry":
        """Sizes from what the playback open granted. The ring is read
        back from ``info()['buffer_size']``; when it is smaller than the
        target needs, the target is clamped to two periods below it."""
        target = int(round(buffer_ms * rate / 1000.0))
        ring = info.get("buffer_size") if isinstance(info, dict) else None
        if not isinstance(ring, int) or isinstance(ring, bool) or ring <= 0:
            ring = (math.ceil(target / period_frames) + PLAYBACK_HEADROOM_PERIODS) * period_frames
        clamped = min(target, ring - 2 * period_frames)
        return cls(
            rate=rate,
            period_frames=period_frames,
            channels=channels,
            ring_frames=ring,
            target_frames=max(clamped, 0),
            reserve_frames=STALL_RESERVE_PERIODS * period_frames,
            fade_frames=int(FADE_SECONDS * rate + 0.5),
            pending_max_frames=PENDING_MAX_SECONDS * rate,
            requested_target_frames=target,
        )


@dataclass
class Observation:
    """One wake's view: whether a source is wanted, the capture handle,
    the ring (None when there is no reading), and what the capture
    returned."""

    now: float
    source_wanted: bool
    capture_open: bool
    ring_level: Optional[int]
    xrun: bool = False
    data: bytes = b""
    overrun: bool = False
    capture_error: Optional[str] = None


@dataclass
class Plan:
    """What the pump does this wake, in order: one nonblocking write,
    close or open the capture, the servo action, then sleep."""

    state: str
    event: str
    level: int
    write: bytes = b""
    write_is_pending: bool = False
    sleep_s: float = 0.0
    open_capture: bool = False
    close_capture: bool = False
    servo_action: Optional[str] = None
    log: list = field(default_factory=list)


@dataclass
class Catchup:
    """An open catch-up window. ``after_stall`` says what opened it (a
    resume, or audio starting), which sets how its close is logged."""

    opened_at: float
    after_stall: bool
    peak: int = -1
    peak_at: float = 0.0
    level_sum: int = 0
    samples: int = 0


class Fader:
    """Linear 5 ms fades on interleaved S16 audio, applied only at
    transitions. ``remember`` keeps the last frame the ring accepted, which
    is where a ramp out has to start from."""

    def __init__(self, fade_frames: int, channels: int) -> None:
        self._fade = max(1, fade_frames)
        self._channels = channels
        self._frame_bytes = channels * BYTES_PER_SAMPLE
        self._last = (0,) * channels
        self._left = 0

    @property
    def armed(self) -> bool:
        return self._left > 0

    @property
    def last_frame(self) -> tuple:
        return self._last

    def remember(self, accepted: bytes) -> None:
        if len(accepted) < self._frame_bytes:
            return
        self._last = tuple(_samples(accepted[-self._frame_bytes:]))

    def ramp_out(self) -> bytes:
        """``fade`` frames from the last accepted frame down towards 0; the
        first equals that frame and the frame after the ramp is 0."""
        out = array("h", bytes(self._fade * self._frame_bytes))
        fade = self._fade
        for i in range(fade):
            gain = fade - i
            base = i * self._channels
            for c, sample in enumerate(self._last):
                out[base + c] = sample * gain // fade
        return _to_bytes(out)

    def arm(self) -> None:
        self._left = self._fade

    def fade_in(self, data: bytes) -> bytes:
        """Multiply the head of *data* by the rest of a 0 to 1 ramp; a
        short chunk carries the ramp on into the next."""
        if self._left <= 0 or not data:
            return data
        samples = _samples(data)
        frames = len(samples) // self._channels
        n = min(frames, self._left)
        fade = self._fade
        done = fade - self._left
        for i in range(n):
            gain = done + i
            base = i * self._channels
            for c in range(self._channels):
                samples[base + c] = samples[base + c] * gain // fade
        self._left -= n
        return _to_bytes(samples)


def _samples(data: bytes) -> array:
    a = array("h", data)
    if sys.byteorder != "little":
        a.byteswap()
    return a


def _to_bytes(a: array) -> bytes:
    if sys.byteorder != "little":
        a.byteswap()
    return a.tobytes()


def status_from_snapshot(snapshot: tuple) -> dict:
    """The feed's status from a ``FeedMachine.snapshot()``."""
    (state, level, g, pending_frames, stalls, underruns, open_xruns,
     capture_overruns, backlog_skips, late_drops, late_dropped_frames,
     stalled_since, now) = snapshot
    return {
        "feed": state,
        "level_ms": None if level is None else g.ms(level),
        "target_ms": g.ms(g.target_frames),
        "backlog_ms": g.ms(pending_frames),
        "stalls": stalls,
        "underruns": underruns,
        "open_xruns": open_xruns,
        "capture_overruns": capture_overruns,
        "backlog_skips": backlog_skips,
        "late_drops": late_drops,
        "late_dropped_ms": g.ms(late_dropped_frames),
        "stalled_for_ms": (round((now - stalled_since) * 1000)
                           if state == FEED_STALLED and stalled_since is not None
                           else None),
    }


class FeedMachine:
    """See the module docstring. ``step(obs)`` returns a Plan; after the
    write the pump calls ``written(frames, is_pending)``."""

    def __init__(self, geometry: Geometry) -> None:
        self.state = FEED_IDLE
        self._pending = bytearray()
        self._last_write = b""
        self._apply_geometry(geometry)

        self.stalls = 0
        self.underruns = 0
        self.open_xruns = 0
        self.capture_overruns = 0
        self.backlog_skips = 0
        self.late_drops = 0
        self.late_dropped_frames = 0
        self.catchup: Optional[Catchup] = None
        self.stalled_since: Optional[float] = None
        self._level: Optional[int] = None
        self._now = 0.0

        self._capture_opened_at: Optional[float] = None
        self._last_data_at: Optional[float] = None
        self._stall_info_log = loop_mod.LogThrottle(STALL_INFO_THROTTLE_S)
        self._pair_level = logging.INFO
        self._underrun_log = loop_mod.LogThrottle(UNDERRUN_LOG_THROTTLE_S)
        self._backlog_log = loop_mod.LogThrottle(BACKLOG_LOG_THROTTLE_S)
        self._skip_log = loop_mod.LogThrottle(BACKLOG_LOG_THROTTLE_S)
        self._meter_start: Optional[float] = None
        self._meter_frames = 0
        self._wake_log: list = []

    def _apply_geometry(self, geometry: Geometry) -> None:
        self.g = geometry
        self._fb = geometry.frame_bytes
        self._margin = CATCHUP_MARGIN_PERIODS * geometry.period_frames
        self.fader = Fader(geometry.fade_frames, geometry.channels)

    # ---- the pump's calls ----

    def retarget(self, geometry: Geometry) -> None:
        """The playback was reopened (a rate follow): new sizes, nothing
        old plays, and the feed waits for audio again behind a fade."""
        self._apply_geometry(geometry)
        self.discard_pending()
        self.catchup = None
        if self.state != FEED_IDLE:
            self.state = FEED_WAITING
            self.fader.arm()

    def discard_pending(self) -> None:
        self._pending.clear()

    @property
    def pending_frames(self) -> int:
        return len(self._pending) // self._fb

    def step(self, obs: Observation) -> Plan:
        self._now = obs.now
        self._wake_log = []
        self._track_capture(obs)
        if obs.data:
            self._append(obs.data, obs.now)
        ring = 0 if obs.xrun else (obs.ring_level or 0)
        level = ring + self.pending_frames
        self._level = None if (obs.xrun or obs.ring_level is None) else level
        event = self._classify(obs, level)
        handler = _FEED_TABLE.get((self.state, event)) or _TICK_HANDLERS[self.state]
        plan = Plan(state=self.state, event=event, level=level)
        if obs.overrun:
            # The capture ring was overwritten, so the next chunk follows a
            # hole. The -32 is often the first read of a wake, with nothing
            # read before it, so it is handled whatever the event; this
            # wake's data (if any) precedes the hole and is not faded.
            self.fader.arm()
            self.capture_overruns += 1
            plan.log.append((logging.DEBUG, "bluetooth pump: capture overrun (%d since start)",
                             (self.capture_overruns,)))
        handler(self, obs, plan, ring)
        plan.state = self.state
        plan.sleep_s = self._sleep_for(plan.level)
        self._wake_logs(plan)
        self._last_write = plan.write
        return plan

    def written(self, frames: int, is_pending: bool) -> None:
        """The write accepted *frames*: remember its last frame for the
        next ramp out, and trim pending when the write was its head."""
        if frames <= 0:
            return
        accepted = self._last_write[:frames * self._fb]
        self.fader.remember(accepted)
        if is_pending:
            del self._pending[:len(accepted)]

    def snapshot(self) -> tuple:
        """The raw values the status reports, as they are now. Cheap enough
        for every wake: no dictionary, no rounding. The order is the one
        status_from_snapshot() unpacks."""
        return (self.state, self._level, self.g, self.pending_frames,
                self.stalls, self.underruns, self.open_xruns,
                self.capture_overruns, self.backlog_skips, self.late_drops,
                self.late_dropped_frames, self.stalled_since, self._now)

    def status(self) -> dict:
        return status_from_snapshot(self.snapshot())

    # ---- classification ----

    def _classify(self, obs: Observation, level: int) -> str:
        if not obs.source_wanted and self.state != FEED_IDLE:
            return EV_SOURCE_CLEARED
        if obs.source_wanted and self.state == FEED_IDLE:
            return EV_SOURCE_SET
        if obs.xrun:
            return EV_XRUN
        if obs.capture_error is not None:
            return EV_CAPTURE_ERROR
        if self._pending:
            return EV_DATA
        if self.state == FEED_AUDIO and level <= self.g.reserve_frames:
            return EV_LEVEL_LOW
        return EV_TICK

    # ---- handlers (one per table row) ----

    def _tick_hold(self, obs, plan, ring) -> None:
        self._zeros_to_target(plan)

    def _source_set(self, obs, plan, ring) -> None:
        self.state = FEED_WAITING
        plan.open_capture = not obs.capture_open
        self.fader.arm()
        plan.servo_action = SERVO_RESET
        self._zeros_to_target(plan)

    def _waiting_tick(self, obs, plan, ring) -> None:
        self._zeros_to_target(plan)
        plan.open_capture = not obs.capture_open

    def _waiting_data(self, obs, plan, ring) -> None:
        self.state = FEED_AUDIO
        self.catchup = Catchup(opened_at=obs.now, after_stall=False)
        opened = self._capture_opened_at if self._capture_opened_at is not None else obs.now
        plan.log.append((logging.INFO, "bluetooth pump: capture started %d ms after open",
                         (round((obs.now - opened) * 1000),)))
        self._audio_data(obs, plan, ring)

    def _audio_data(self, obs, plan, ring) -> None:
        closed = self._run_catchup(plan)
        self._write_pending(plan)
        plan.servo_action = self._audio_servo_action(closed)

    def _audio_tick(self, obs, plan, ring) -> None:
        plan.servo_action = self._audio_servo_action(self._run_catchup(plan))

    def _audio_level_low(self, obs, plan, ring) -> None:
        self.state = FEED_STALLED
        self.catchup = None
        silent_for = obs.now - (self._last_data_at if self._last_data_at is not None else obs.now)
        frames = self._ramp_out_block(plan)
        self.fader.arm()
        plan.servo_action = SERVO_HOLD
        self.stalls += 1
        self.stalled_since = obs.now
        self._meter_start = None
        self._pair_level = logging.INFO if self._stall_info_log.due(obs.now) else logging.DEBUG
        plan.log.append((
            self._pair_level,
            "bluetooth pump: capture stalled: no audio for %d ms; %d ms of silence "
            "written (latency restored to %d ms)",
            (round(silent_for * 1000), self.g.ms(frames), self.g.ms(self.g.target_frames)),
        ))

    def _stalled_data(self, obs, plan, ring) -> None:
        self.state = FEED_AUDIO
        self.catchup = Catchup(opened_at=obs.now, after_stall=True)
        since = self.stalled_since if self.stalled_since is not None else obs.now
        plan.log.append((self._pair_level, "bluetooth pump: capture resumed after %.1f s",
                         (obs.now - since,)))
        self._meter_start = obs.now
        self._meter_frames = len(obs.data) // self._fb
        self._audio_data(obs, plan, ring)

    def _source_cleared(self, obs, plan, ring) -> None:
        was_audio = self.state == FEED_AUDIO
        self.catchup = None
        self.discard_pending()
        plan.level = ring
        if was_audio:
            self._ramp_out_block(plan)
        else:
            self._zeros_to_target(plan)
        self.state = FEED_IDLE
        plan.close_capture = True
        plan.servo_action = SERVO_RESET

    def _xrun_quiet(self, obs, plan, ring) -> None:
        # The ring held zeros, so nothing was heard: usually the capture
        # open took longer than the ring lasts.
        self.discard_pending()
        plan.level = 0
        self._zeros_to_target(plan)
        self.open_xruns += 1
        plan.log.append((logging.DEBUG, "bluetooth pump: loopback underrun while %s (%d since start)",
                         (self.state, self.open_xruns)))

    def _xrun_audio(self, obs, plan, ring) -> None:
        if self.state == FEED_AUDIO:
            self.stalled_since = obs.now
        self.state = FEED_STALLED
        self.catchup = None
        self.discard_pending()
        plan.level = 0
        self._zeros_to_target(plan)
        self.underruns += 1
        plan.servo_action = SERVO_HOLD
        self.fader.arm()
        if self._underrun_log.due(obs.now):
            plan.log.append((
                logging.WARNING,
                "bluetooth pump: loopback underrun: pump late by more than %d ms; ring "
                "refilled (%d since start)",
                (self.g.ms(self.g.reserve_frames), self.underruns),
            ))

    def _capture_error(self, obs, plan, ring) -> None:
        was_audio = self.state == FEED_AUDIO
        self.catchup = None
        self.discard_pending()
        plan.level = ring
        if was_audio:
            self._ramp_out_block(plan)
        else:
            self._zeros_to_target(plan)
        self.state = FEED_WAITING
        plan.close_capture = True
        self.fader.arm()
        plan.servo_action = SERVO_HOLD

    # ---- blocks ----

    def _zeros_to_target(self, plan: Plan) -> None:
        frames = max(0, self.g.target_frames - plan.level)
        plan.write = bytes(frames * self._fb)
        plan.write_is_pending = False

    def _ramp_out_block(self, plan: Plan) -> int:
        """A fade from the last accepted frame to 0, then zeros up to the
        target. At or above the target it is one fade, so the level may
        overshoot the target by that much."""
        fade = self.g.fade_frames
        frames = fade + max(0, self.g.target_frames - plan.level - fade)
        plan.write = self.fader.ramp_out() + bytes((frames - fade) * self._fb)
        plan.write_is_pending = False
        return frames

    def _write_pending(self, plan: Plan) -> None:
        # The ring part of the level reads high by up to a period, so allow
        # one period more than it says is free; the write takes what fits.
        # During a catch-up window the ring stops at the target plus the
        # margin, so a surplus stays in pending where it can be cut.
        ring = plan.level - self.pending_frames
        limit = (self.g.ring_frames if self.catchup is None
                 else self.g.target_frames + self._margin)
        room = max(0, limit - ring + self.g.period_frames)
        plan.write = bytes(self._pending[:room * self._fb])
        plan.write_is_pending = True

    # ---- catch-up ----

    def _run_catchup(self, plan: Plan) -> bool:
        """Advance an open window; True on the wake it closes. Closing cuts
        once from the head of pending: the mean level since the peak, less
        the target and the margin. A surplus raises the mean; a source's
        clumps and early packets average out."""
        c = self.catchup
        if c is None:
            return False
        if plan.level > c.peak:
            c.peak, c.peak_at, c.level_sum, c.samples = plan.level, self._now, 0, 0
        else:
            c.level_sum += plan.level
            c.samples += 1
        if (self._now - c.peak_at < CATCHUP_SETTLE_S
                and self._now - c.opened_at < CATCHUP_WINDOW_S):
            return False
        self.catchup = None
        mean = c.level_sum // c.samples if c.samples else plan.level
        cut = min(mean - self.g.target_frames - self._margin, self.pending_frames)
        if cut > 0:
            ring = plan.level - self.pending_frames
            self._drop_head(cut)
            plan.level = ring + self.pending_frames
            self.late_drops += 1
            self.late_dropped_frames += cut
        if c.after_stall:
            plan.log.append((self._pair_level,
                             "bluetooth pump: caught up after the gap: %d ms of late audio dropped",
                             (self.g.ms(max(cut, 0)),)))
        else:
            plan.log.append((logging.DEBUG, "bluetooth pump: start-up backlog: %d ms dropped",
                             (self.g.ms(max(cut, 0)),)))
        return True

    def _audio_servo_action(self, closed: bool) -> str:
        if self.catchup is not None:
            return SERVO_HOLD
        return SERVO_START if closed else SERVO_SAMPLE

    def _drop_head(self, frames: int) -> None:
        """Discard *frames* from the head of pending. The join is the same
        as a stall and resume: a ramp from the last written frame to 0,
        then the kept audio faded in."""
        kept = bytes(self._pending[frames * self._fb:])
        self.fader.arm()
        self._pending = bytearray(self.fader.ramp_out() + self.fader.fade_in(kept))

    # ---- capture data ----

    def _track_capture(self, obs: Observation) -> None:
        if not obs.capture_open:
            self._capture_opened_at = None
        elif self._capture_opened_at is None:
            self._capture_opened_at = obs.now

    def _append(self, data: bytes, now: float) -> None:
        self._last_data_at = now
        if self._meter_start is not None and now - self._meter_start < RESUME_METER_S:
            self._meter_frames += len(data) // self._fb
        if self.fader.armed:
            data = self.fader.fade_in(data)
        self._pending += data
        if len(self._pending) > self.g.pending_max_frames * self._fb:
            self._cut_backlog(now)

    def _cut_backlog(self, now: float) -> None:
        """Discard the oldest audio down to half the cap (``_drop_head``)."""
        self._drop_head(self.pending_frames - self.g.pending_max_frames // 2)
        self.backlog_skips += 1
        if self._skip_log.due(now):
            self._wake_log.append((logging.DEBUG,
                                   "bluetooth pump: source backlog over %d s; oldest audio cut "
                                   "(%d since start)", (PENDING_MAX_SECONDS, self.backlog_skips)))

    # ---- per-wake bookkeeping ----

    def _sleep_for(self, level: int) -> float:
        period = self.g.period_s
        if self.state == FEED_AUDIO and level < self.g.reserve_frames + 2 * self.g.period_frames:
            return period / 2
        return period

    def _wake_logs(self, plan: Plan) -> None:
        plan.log[:0] = self._wake_log
        if self._meter_start is not None and self._now - self._meter_start >= RESUME_METER_S:
            plan.log.append((logging.DEBUG,
                             "bluetooth pump: resume delivery: %d ms of audio in the first %d ms",
                             (self.g.ms(self._meter_frames),
                              round((self._now - self._meter_start) * 1000))))
            self._meter_start = None
        backlog_ms = self.g.ms(self.pending_frames)
        if (self.state == FEED_AUDIO and backlog_ms > BACKLOG_LOG_MS
                and self._backlog_log.due(self._now)):
            plan.log.append((logging.DEBUG,
                             "bluetooth pump: source backlog %d ms (latency %d ms); the rate "
                             "servo is trimming it", (backlog_ms, self.g.ms(plan.level))))


_TICK_HANDLERS = {
    FEED_IDLE: FeedMachine._tick_hold,
    FEED_WAITING: FeedMachine._waiting_tick,
    FEED_AUDIO: FeedMachine._audio_tick,
    FEED_STALLED: FeedMachine._tick_hold,
}

# (state, event) -> handler. A missing entry means "stay, do the state's
# TICK handler".
_FEED_TABLE = {
    (FEED_IDLE, EV_SOURCE_SET): FeedMachine._source_set,
    (FEED_WAITING, EV_DATA): FeedMachine._waiting_data,
    (FEED_AUDIO, EV_DATA): FeedMachine._audio_data,
    (FEED_AUDIO, EV_LEVEL_LOW): FeedMachine._audio_level_low,
    (FEED_STALLED, EV_DATA): FeedMachine._stalled_data,
    (FEED_WAITING, EV_SOURCE_CLEARED): FeedMachine._source_cleared,
    (FEED_AUDIO, EV_SOURCE_CLEARED): FeedMachine._source_cleared,
    (FEED_STALLED, EV_SOURCE_CLEARED): FeedMachine._source_cleared,
    (FEED_IDLE, EV_XRUN): FeedMachine._xrun_quiet,
    (FEED_WAITING, EV_XRUN): FeedMachine._xrun_quiet,
    (FEED_AUDIO, EV_XRUN): FeedMachine._xrun_audio,
    (FEED_STALLED, EV_XRUN): FeedMachine._xrun_audio,
    (FEED_WAITING, EV_CAPTURE_ERROR): FeedMachine._capture_error,
    (FEED_AUDIO, EV_CAPTURE_ERROR): FeedMachine._capture_error,
    (FEED_STALLED, EV_CAPTURE_ERROR): FeedMachine._capture_error,
}
