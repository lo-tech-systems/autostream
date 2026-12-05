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

States:

    OFF           not steering; u slews to 0 (no source, or waiting for one)
    TRACKING      sampling the level and steering (audio flowing)
    HOLD          output kept, no sampling: the pump is topping the ring up
                  with silence, so the level says nothing about the clock
    UNAVAILABLE   the control cannot be used; never leaves this state
    DISABLED      the runaway guard tripped; back to OFF at the next reset

Pure: no ALSA and no threads. ``tick()`` returns a new control value when
one should be written; the caller writes it.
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

    # ---- properties ----

    @property
    def state(self) -> str:
        return self._state

    @property
    def ppm(self) -> float:
        """u, the commanded cable offset."""
        return self._u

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
    def disabled_reason(self) -> Optional[dict]:
        return self._disabled_reason

    @property
    def gains(self) -> tuple:
        return self._kp, self._ki

    # ---- actions from the feed ----

    def set_unavailable(self) -> None:
        self._state = SERVO_UNAVAILABLE
        self._u = 0.0
        self._value = NEUTRAL_VALUE

    def learned(self) -> Optional[float]:
        """The integrator as a seed for this device, or None when it is not
        one: not tracking or held, tracked for less than SEED_MIN_TRACK_S
        since the last reset, or beyond SEED_MAX_PPM."""
        if self._state not in (SERVO_TRACKING, SERVO_HOLD):
            return None
        if self._tracked_ticks * SERVO_TICK_S < SEED_MIN_TRACK_S:
            return None
        if abs(self._integrator) > SEED_MAX_PPM:
            return None
        return self._integrator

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
        elif self._state != SERVO_HOLD:
            return
        self._state = SERVO_TRACKING
        self._filtered = 0.0
        self._acc = 0.0
        self._n = 0

    def hold(self) -> None:
        if self._state == SERVO_TRACKING:
            self._state = SERVO_HOLD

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
        previous_error = self._filtered
        self._filtered += self._alpha_f * (mean - self._target - self._filtered)
        if not self._saturated:
            self._integrator += self._ki * self._filtered * SERVO_TICK_S
        u_raw = self._kp * self._filtered + self._integrator
        slew = SERVO_SLEW_PPM_PER_S * SERVO_TICK_S
        u = self._u + _clamp(u_raw - self._u, slew)
        self._saturated = abs(u) >= SERVO_MAX_PPM
        self._u = _clamp(u, SERVO_MAX_PPM)
        self._tracked_ticks += 1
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

    def _output(self) -> Optional[int]:
        value = rate_shift_value(self._u)
        if value == self._value:
            return None
        self._value = value
        self._writes += 1
        return value

    # ---- runaway guard ----

    def _runaway(self, previous_error: float) -> bool:
        """True once the output has sat at the clamp for SERVO_RUNAWAY_S
        consecutive ticks while the filtered error kept above the size it
        had when the run began and grew over it: a source beyond the range,
        or a control that does nothing or pushes the wrong way."""
        size = abs(self._filtered)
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
        slope = (self._filtered - self._run_start_error) / elapsed
        self._disabled_reason = {
            "u": round(self._u, 1),
            "error_slope_frames_per_s": round(slope, 2),
        }
        logger.warning(
            "rate servo disabled for this transport: source clock offset beyond the "
            "servo's range or the control has no effect (u %+.0f ppm, error slope "
            "%+.1f frames/s)", self._u, slope,
        )
        self._state = SERVO_DISABLED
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

    def _report(self) -> None:
        if not self._reported and self._tracked_ticks * SERVO_TICK_S >= SERVO_REPORT_AFTER_S:
            self._reported = True
            logger.debug("rate servo: source clock about %+d ppm (rate shift %d)",
                         round(self._integrator), self._value)
        self._log_ticks += 1
        if self._log_ticks * SERVO_TICK_S >= SERVO_LOG_EVERY_S:
            logger.debug(
                "rate servo: level %d target %d f %+.0f u %+.1f I %+.1f value %d "
                "(%d control writes in the last minute)",
                round(self._last_mean or 0), self._target, self._filtered, self._u,
                self._integrator, self._value, self._writes,
            )
            self._log_ticks = 0
            self._writes = 0


_TICKS = {
    SERVO_OFF: RateServo._tick_off,
    SERVO_TRACKING: RateServo._tick_tracking,
}
