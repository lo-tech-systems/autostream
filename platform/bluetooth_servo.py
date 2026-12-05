#!/usr/bin/python3
"""bluetooth_servo.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

The rate servo for the Bluetooth loopback: steers snd-aloop's rate shift so
the cable consumes audio at the source's clock, which keeps the pump's
queued level at its target over a long session.

Plant: ``d(level)/dt = a * (d - u)`` frames per second, with ``a = rate *
1e-6`` (frames per second per ppm), ``d`` the source's clock offset in ppm
(unknown) and ``u`` the cable's commanded offset in ppm (positive runs the
cable faster). The error is ``level - target``.

Control: a PI loop once a second on the level, low-pass filtered with a
10 s time constant against A2DP's bursty delivery. Both gains come from one
time constant and a damping factor, so the loop is critically damped with
the same time behaviour at every sample rate:

    Kp = 2 * damping / (a * tau)        Ki = 1 / (a * tau ** 2)

The output is slew limited (bounding what the monitor's rate estimator
sees), clamped to plus or minus SERVO_MAX_PPM (the integrator freezes while
clamped), and quantised to the control's unit of 10 ppm. After a
transport the output slews back to 0 rather than stepping.

Drain: a step in the level (late audio that arrived after the feed's
catch-up, say) is not a clock offset, and a PI loop draining one moves its
integrator, which is also the clock estimate and the device's seed, a long
way. So when the filtered error passes DRAIN_START_MS (DRAIN_RESUME_START_MS
for a minute after a stall, when the integrator is already the clock and
anything left standing is late audio) the step becomes a
plan: the setpoint moves by the error (``offset``, frames) and walks back to
the target, with the rate that takes fed forward into the output. The loop
then sees only what the plan does not explain; a step still arriving in the
plan's first DRAIN_TOPUP_S tops it up. The rate is sized to finish in about
DRAIN_TARGET_S, between DRAIN_MIN_PPM and DRAIN_MAX_PPM, so a large step
does not take an hour; it moves at DRAIN_SLEW_PPM_PER_S and eases off as
the plan runs out, so the level lands on the target. The feed-forward sits
outside the loop's slew and clamp, so the loop keeps its full range and
its runaway guard. One plan per stretch of tracking (a stall starts a new
one), so a clock beyond the band, or a control with no effect, is still the
integrator's and the runaway guard's.

A stall ends a drain: the feed refills to the target behind the gap, so
``hold()`` drops the plan and its feed-forward (the written value follows at
the next tracking tick).

The drain's ceiling is set by the monitor, not by pitch: its rate estimator
follows the cable with a lag of about a minute (a 10 s window smoothed at
0.15), and the difference, about the drain rate times that lag (1000 ppm:
some 70 ms), passes downstream into the FIFO and OwnTone's buffer, and back
as the drain eases off. A deficit drains at the minimum to keep that small
in the direction that runs those buffers down. 1000 ppm (1.7 cents), even
on top of the loop's 500, is far inside the monitor's 3.5% rate classes and
its 0.5% off-nominal warning.

Seeds: ``learned()`` gives the integrator as it was after SEED_MIN_TRACK_S of
tracking with no stall, no drain, and the estimate holding within
SEED_SETTLE_PPM, so a disturbance late in a transport does not change what
is saved. A source that stalls more often
than that never offers one, and its earlier seed stands.

States:

    OFF           not steering; u slews to 0 (no source, or waiting for one)
    TRACKING      sampling the level and steering (audio flowing)
    HOLD          output kept, no sampling: the pump is topping the ring up
                  with silence, so the level says nothing about the clock
    UNAVAILABLE   the control cannot be used; never leaves this state
    DISABLED      the runaway guard tripped; back to OFF at the next reset

Pure: no ALSA, and it starts no thread. ``tick()`` returns a new control
value when one should be written; the caller writes it.

Threads: the pump thread, through ``LoopbackPump``; it holds no lock. The
pump builds it, and its ``start()`` may call ``retarget`` and
``set_unavailable``, on the daemon's loop thread before the pump thread
exists. Owns the loop's state, the integrator, the drain plan, the seed
and the runaway guard; no thread or timer (``tick`` is given the time).
Entry points: ``start``, ``sample``, ``hold``, ``reset``, ``retarget``,
``set_unavailable``, ``tick``, ``learned`` and the read-only properties.
The pump commands it from the feed's plan and from its own device events
only (see ``bluetooth_pump.py``).
"""
from __future__ import annotations

import logging
import math
from typing import Optional

logger = logging.getLogger(__name__)

NEUTRAL_VALUE = 100000

SERVO_TICK_S = 1.0
SERVO_FILTER_TAU_S = 10.0
SERVO_TIME_CONSTANT_S = 300.0
SERVO_DAMPING = 1.0
# Consumer source clocks sit within about 100 ppm; 500 ppm is 0.9 cents of
# pitch and far inside the monitor's own rate bands.
SERVO_MAX_PPM = 500.0
# Slew and gain must agree on an integrator plant: at this slew the
# overshoot of a full-range correction is about 550 frames.
SERVO_SLEW_PPM_PER_S = 5.0
SERVO_RUNAWAY_S = 120
# A device's offset is remembered only from a transport that tracked this
# long (the integrator is about half converged at 60 s) and only when it is
# a plausible clock; otherwise the device's earlier seed stands.
SEED_MIN_TRACK_S = 300
SEED_MAX_PPM = 200.0
SEED_SETTLE_PPM = 10.0
# A clock offset leaves no standing error once the integrator has it, and
# under 260 ppm one stays inside this band even from a seed of 0, so a
# filtered error beyond it is a step in the level. 200 ppm is 0.35 cents and
# moves the level about 0.2 ms a second at 44.1 kHz.
DRAIN_START_MS = 40
# Resuming after a stall the integrator is the estimate from before it, so
# whatever stands above the target once the feed's catch-up is done is late
# audio, not clock: for this long a plan starts at the lower threshold.
DRAIN_RESUME_START_MS = 10
DRAIN_RESUME_S = 60
DRAIN_TARGET_S = 180
DRAIN_MIN_PPM = 200.0
DRAIN_MAX_PPM = 1000.0
# 0.12% a minute
DRAIN_SLEW_PPM_PER_S = 20.0
# The filter has shown all but 1% of a step after five of its time
# constants, and late audio arrives within seconds, so for that long after it
# starts a plan takes in the whole filtered error; anything later is the
# clock's (a clock inside the band adds at most a few ms in that time).
DRAIN_TOPUP_S = 50
SERVO_REPORT_AFTER_S = 300
SERVO_LOG_EVERY_S = 60

SERVO_OFF = "off"
SERVO_TRACKING = "tracking"
SERVO_HOLD = "hold"
SERVO_UNAVAILABLE = "unavailable"
SERVO_DISABLED = "disabled"


def rate_shift_value(ppm: float) -> int:
    """The control value that runs the cable *ppm* faster than nominal.
    The one place the sign convention lives: the cable advances ``nominal
    * 100000 / value`` frames per second."""
    return int(round(NEUTRAL_VALUE / (1.0 + ppm * 1e-6)))


def ppm_of_value(value: int) -> float:
    """Inverse of ``rate_shift_value``."""
    return (NEUTRAL_VALUE / float(value) - 1.0) * 1e6


def _clamp(x: float, limit: float) -> float:
    return max(-limit, min(limit, x))


class RateServo:
    """See the module docstring. ``rate_hz`` and ``target_frames`` come
    from the playback open; ``retarget()`` replaces them after a reopen."""

    def __init__(self, rate_hz: int, target_frames: int) -> None:
        self._alpha_f = 1.0 - math.exp(-SERVO_TICK_S / SERVO_FILTER_TAU_S)
        self.retarget(rate_hz, target_frames)
        self._state = SERVO_OFF
        self._u = 0.0
        self._value = NEUTRAL_VALUE
        self._integrator = 0.0
        self._filtered = 0.0
        self._acc = 0.0
        self._n = 0
        self._last_mean: Optional[float] = None
        self._saturated = False
        self._next_tick: Optional[float] = None
        self._disabled_reason: Optional[dict] = None
        self._new_transport()

    # ---- configuration ----

    def retarget(self, rate_hz: int, target_frames: int) -> None:
        self._rate = rate_hz
        self._target = target_frames
        a = rate_hz * 1e-6
        self._a = a
        self._kp = 2.0 * SERVO_DAMPING / (a * SERVO_TIME_CONSTANT_S)
        self._ki = 1.0 / (a * SERVO_TIME_CONSTANT_S ** 2)
        self._drain_start = DRAIN_START_MS * rate_hz / 1000.0
        self._drain_resume_start = DRAIN_RESUME_START_MS * rate_hz / 1000.0
        # The plan is in frames at the old rate and target
        self._clear_drain()

    # ---- properties ----

    @property
    def state(self) -> str:
        return self._state

    @property
    def ppm(self) -> float:
        """The commanded cable offset: the loop's u plus any drain."""
        return self._u + self._ff

    @property
    def integrator(self) -> float:
        return self._integrator

    @property
    def source_ppm(self) -> Optional[float]:
        """The estimated source clock offset, while tracking."""
        return self._integrator if self._state == SERVO_TRACKING else None

    @property
    def value(self) -> int:
        return self._value

    @property
    def saturated(self) -> bool:
        return self._saturated

    @property
    def drain_ms(self) -> float:
        """What is left of a drain plan in ms, signed; 0 when none is running."""
        return self._offset * 1000.0 / self._rate

    @property
    def drains(self) -> int:
        """Drains started this transport."""
        return self._drains

    @property
    def disabled_reason(self) -> Optional[dict]:
        return self._disabled_reason

    @property
    def gains(self) -> tuple:
        return self._kp, self._ki

    # ---- actions from the feed ----

    def set_unavailable(self) -> None:
        self._state = SERVO_UNAVAILABLE
        self._clear_drain()
        self._u = 0.0
        self._value = NEUTRAL_VALUE

    def learned(self) -> Optional[float]:
        """A seed for this device, or None: not tracking or held, or no
        settled value yet (see ``_note_settled``), or the settled value is
        beyond SEED_MAX_PPM. The latest settled value stands through any
        later disturbance."""
        if self._state not in (SERVO_TRACKING, SERVO_HOLD):
            return None
        return self._good_seed

    def reset(self) -> Optional[float]:
        """Transport stopped: back to OFF. Returns ``learned()`` from before
        the reset, for the caller's seed table."""
        learned = self.learned()
        if self._state != SERVO_UNAVAILABLE:
            self._state = SERVO_OFF
        self._filtered = 0.0
        self._acc = 0.0
        self._n = 0
        self._integrator = 0.0
        self._disabled_reason = None
        self._new_transport()
        return learned

    def start(self, seed: float = 0.0) -> None:
        """Audio flowing: track. From OFF the integrator starts at *seed*
        (the device's offset from an earlier transport, or 0); from HOLD it
        is kept. The output carries on from where it is under the slew."""
        if self._state == SERVO_OFF:
            self._integrator = float(seed)
            self._resume_left = 0
        elif self._state == SERVO_HOLD:
            self._resume_left = int(DRAIN_RESUME_S / SERVO_TICK_S)
        else:
            return
        self._state = SERVO_TRACKING
        self._filtered = 0.0
        self._acc = 0.0
        self._n = 0
        # After a stall the feed has refilled to the target and made its
        # own cut, so a plan no longer describes the level
        self._clear_drain()
        self._settled_ticks = 0

    def hold(self) -> None:
        """Output kept, no sampling; a drain ends here (see the module
        docstring)."""
        if self._state == SERVO_TRACKING:
            self._state = SERVO_HOLD
            self._clear_drain()

    def sample(self, level: int) -> None:
        if self._state == SERVO_TRACKING:
            self._acc += level
            self._n += 1

    # ---- the once-a-second tick ----

    def tick(self, now: float) -> Optional[int]:
        """Call every wake; acts once per SERVO_TICK_S. Returns the new
        control value when it changed, else None."""
        if self._next_tick is None:
            self._next_tick = now + SERVO_TICK_S
            return None
        if now < self._next_tick:
            return None
        self._next_tick += SERVO_TICK_S
        if self._next_tick <= now:
            self._next_tick = now + SERVO_TICK_S
        handler = _TICKS.get(self._state)
        if handler is None:
            return None
        return handler(self)

    def _tick_off(self) -> Optional[int]:
        self._u -= _clamp(self._u, SERVO_SLEW_PPM_PER_S * SERVO_TICK_S)
        self._saturated = False
        return self._output()

    def _tick_tracking(self) -> Optional[int]:
        if self._n == 0:
            return None
        mean = self._acc / self._n
        self._acc = 0.0
        self._n = 0
        self._last_mean = mean
        previous_error = self._level_error()
        self._filtered += self._alpha_f * (mean - self._target - self._offset - self._filtered)
        was_draining = self._draining()
        if self._resume_left > 0:
            self._resume_left -= 1
        self._plan_drain()
        self._ff += _clamp(self._ff_goal() - self._ff, DRAIN_SLEW_PPM_PER_S * SERVO_TICK_S)
        if not self._saturated:
            self._integrator += self._ki * self._filtered * SERVO_TICK_S
        u_raw = self._kp * self._filtered + self._integrator
        u = self._u + _clamp(u_raw - self._u, SERVO_SLEW_PPM_PER_S * SERVO_TICK_S)
        self._saturated = abs(u) >= SERVO_MAX_PPM
        self._u = _clamp(u, SERVO_MAX_PPM)
        self._run_drain(was_draining)
        self._tracked_ticks += 1
        self._note_settled()
        if self._saturated and not self._clamp_warned:
            self._clamp_warned = True
            logger.warning(
                "rate servo: source clock offset beyond %d ppm; following at the limit",
                SERVO_MAX_PPM,
            )
        if self._runaway(previous_error):
            return self._trip()
        value = self._output()
        self._report()
        return value

    # ---- drain and settling ----

    def _draining(self) -> bool:
        return self._offset != 0.0 or self._ff != 0.0

    def _clear_drain(self) -> None:
        """No plan or feed-forward, and a new plan may start."""
        self._offset = 0.0
        self._ff = 0.0
        self._drain_rate = 0.0
        self._drain_ticks = 0
        self._drain_used = False

    def _size_drain(self) -> None:
        """The plan's rate: what finishes it in about DRAIN_TARGET_S, within
        DRAIN_MIN_PPM and DRAIN_MAX_PPM (the minimum for a deficit). Set when
        the plan is set or topped up, then held, so it does not tail off."""
        ceiling = DRAIN_MAX_PPM if self._offset > 0.0 else DRAIN_MIN_PPM
        rate = abs(self._offset) / (self._a * DRAIN_TARGET_S)
        self._drain_rate = max(DRAIN_MIN_PPM, min(ceiling, rate))

    def _start_threshold(self) -> float:
        """DRAIN_RESUME_START_MS in the DRAIN_RESUME_S after a resume from
        a stall, else DRAIN_START_MS."""
        return self._drain_resume_start if self._resume_left > 0 else self._drain_start

    def _plan_drain(self) -> None:
        """Start a plan for a step beyond the start threshold (see
        ``_start_threshold``), or let a young one take in the rest of the
        step as the filter shows it."""
        f = self._filtered
        if self._offset != 0.0:
            self._drain_ticks += 1
            if self._drain_ticks * SERVO_TICK_S > DRAIN_TOPUP_S:
                return
        elif self._drain_used or abs(f) <= self._start_threshold():
            return
        else:
            self._drain_used = True
            self._drains += 1
            self._settled_ticks = 0
            logger.info("rate servo: level %+d ms off the target; draining it over about %d s",
                        round(f * 1000.0 / self._rate), DRAIN_TARGET_S)
        self._offset += f
        self._filtered = 0.0
        self._size_drain()

    def _ff_goal(self) -> float:
        """The plan's rate towards it, easing to 0 in time for the slew to
        bring the feed-forward down as the plan runs out."""
        if self._offset == 0.0:
            return 0.0
        braking = self._a * self._ff * self._ff / (2.0 * DRAIN_SLEW_PPM_PER_S)
        if abs(self._offset) <= braking:
            return 0.0
        return math.copysign(self._drain_rate, self._offset)

    def _run_drain(self, was_draining: bool) -> None:
        """Walk the setpoint back by what the feed-forward drained."""
        if self._offset != 0.0:
            remaining = self._offset - self._a * self._ff * SERVO_TICK_S
            self._offset = 0.0 if remaining * self._offset <= 0.0 else remaining
        if was_draining and not self._draining():
            logger.debug("rate servo: drain ended; clock estimate %+.1f ppm",
                         self._integrator)

    def _note_settled(self) -> None:
        """Count settled ticks: no plan running, and the estimate within
        SEED_SETTLE_PPM of where the count began (the loop draining a step
        it was left moves the estimate, and that is not a clock)."""
        if self._draining():
            return
        if self._settled_ticks == 0 or abs(self._integrator - self._settle_ref) > SEED_SETTLE_PPM:
            self._settled_ticks = 0
            self._settle_ref = self._integrator
        self._settled_ticks += 1
        if self._settled_ticks * SERVO_TICK_S >= SEED_MIN_TRACK_S:
            # A settled estimate beyond the range is not a plausible clock,
            # so this transport has no seed to offer (the device's earlier
            # one stands)
            within = abs(self._integrator) <= SEED_MAX_PPM
            self._good_seed = self._integrator if within else None

    def _output(self) -> Optional[int]:
        value = rate_shift_value(self._u + self._ff)
        if value == self._value:
            return None
        self._value = value
        self._writes += 1
        return value

    # ---- runaway guard ----

    def _level_error(self) -> float:
        """The filtered error with any drain plan put back: the level's
        whole distance from the target, which a plan only re-labels."""
        return self._filtered + self._offset

    def _runaway(self, previous_error: float) -> bool:
        """True once the output has sat at the clamp for SERVO_RUNAWAY_S
        consecutive ticks while the level error kept above the size it
        had when the run began and grew over it: a source beyond the range,
        or a control that does nothing or pushes the wrong way."""
        size = abs(self._level_error())
        if not self._saturated:
            self._run_ticks = 0
            return False
        if self._run_ticks == 0:
            self._run_start_error = previous_error
            self._run_ticks = 1
            return False
        if size <= abs(self._run_start_error):
            self._run_ticks = 0
            return False
        self._run_ticks += 1
        return self._run_ticks > SERVO_RUNAWAY_S

    def _trip(self) -> int:
        elapsed = self._run_ticks * SERVO_TICK_S
        slope = (self._level_error() - self._run_start_error) / elapsed
        self._disabled_reason = {
            "u": round(self._u, 1),
            "drain_ppm": round(self._ff, 1),
            "error_slope_frames_per_s": round(slope, 2),
        }
        logger.warning(
            "rate servo disabled for this transport: source clock offset beyond the "
            "servo's range or the control has no effect (u %+.0f ppm, drain %+.0f ppm, "
            "error slope %+.1f frames/s)", self._u, self._ff, slope,
        )
        self._state = SERVO_DISABLED
        self._clear_drain()
        self._u = 0.0
        self._saturated = False
        self._value = NEUTRAL_VALUE
        return NEUTRAL_VALUE

    # ---- reporting ----

    def _new_transport(self) -> None:
        self._clamp_warned = False
        self._reported = False
        self._tracked_ticks = 0
        self._run_ticks = 0
        self._run_start_error = 0.0
        self._writes = 0
        self._log_ticks = 0
        self._settled_ticks = 0
        self._settle_ref = 0.0
        self._good_seed: Optional[float] = None
        self._drains = 0
        self._resume_left = 0
        self._clear_drain()

    def _report(self) -> None:
        if not self._reported and self._tracked_ticks * SERVO_TICK_S >= SERVO_REPORT_AFTER_S:
            self._reported = True
            logger.debug("rate servo: source clock about %+d ppm (rate shift %d)",
                         round(self._integrator), self._value)
        self._log_ticks += 1
        if self._log_ticks * SERVO_TICK_S >= SERVO_LOG_EVERY_S:
            logger.debug(
                "rate servo: level %d target %d f %+.0f u %+.1f drain %+.0f (%+.0f ms "
                "left) I %+.1f value %d (%d control writes in the last minute)",
                round(self._last_mean or 0), self._target, self._filtered, self._u,
                self._ff, self.drain_ms, self._integrator, self._value, self._writes,
            )
            self._log_ticks = 0
            self._writes = 0


_TICKS = {
    SERVO_OFF: RateServo._tick_off,
    SERVO_TRACKING: RateServo._tick_tracking,
}
