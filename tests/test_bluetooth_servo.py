"""Tests for the Bluetooth rate servo (platform/bluetooth_servo.py).

The controller is pure, so it is driven here against a one-line plant: the
level moves by ``a * (d - u)`` frames each second, where ``d`` is the
source's clock offset and ``u`` the offset the written control value
actually commands (quantised, as the real control is).
"""
from __future__ import annotations

import logging
import math
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
_PLATFORM = str(REPO_ROOT / "platform")
if _PLATFORM not in sys.path:
    sys.path.insert(0, _PLATFORM)

import bluetooth_servo as servo_mod  # noqa: E402

T = 8820


def _plant(servo, d_ppm, seconds, *, rate=44100, level=T, t0=0.0, sign=1.0, trace=None):
    """Run *seconds* one-second ticks; returns (level, t). ``sign=-1``
    models a control that pushes the wrong way."""
    a = rate * 1e-6
    t = t0
    if servo._next_tick is None:
        servo.tick(t)
    for _ in range(int(seconds)):
        servo.sample(round(level))
        t += 1.0
        servo.tick(t)
        u_actual = servo_mod.ppm_of_value(servo.value)
        level += a * (d_ppm - sign * u_actual)
        if trace is not None:
            trace.append((t, level, servo.ppm, servo.value))
    return level, t


def _tracking(rate=44100, target=T, seed=0.0):
    s = servo_mod.RateServo(rate, target)
    s.start(seed)
    return s


class TestValueConversion:
    def test_neutral(self):
        assert servo_mod.rate_shift_value(0) == 100000

    def test_plus_100_ppm_runs_the_cable_faster(self):
        assert servo_mod.rate_shift_value(100) == 99990

    def test_minus_100_ppm(self):
        assert servo_mod.rate_shift_value(-100) == 100010

    @pytest.mark.parametrize("ppm", [-500, -123.4, -10, 0, 10, 77, 500])
    def test_round_trip_within_half_a_unit(self, ppm):
        back = servo_mod.ppm_of_value(servo_mod.rate_shift_value(ppm))
        assert abs(back - ppm) <= 5.01

    def test_clamp_range_values(self):
        assert servo_mod.rate_shift_value(servo_mod.SERVO_MAX_PPM) == 99950
        assert servo_mod.rate_shift_value(-servo_mod.SERVO_MAX_PPM) == 100050

    def test_a_huge_error_never_leaves_the_clamp_range(self):
        s = _tracking()
        values = []
        _plant(s, 5000, 600, trace=values)
        assert all(99950 <= v <= 100050 for _, _, _, v in values)


class TestGains:
    def test_gains_at_44100(self):
        kp, ki = servo_mod.RateServo(44100, T).gains
        assert kp == pytest.approx(0.1512, abs=5e-4)
        assert ki == pytest.approx(2.52e-4, rel=1e-2)

    def test_same_time_behaviour_at_48000(self):
        tr44, tr48 = [], []
        _plant(_tracking(44100, 8820), 100, 1500, rate=44100, level=8820, trace=tr44)
        _plant(_tracking(48000, 9600), 100, 1500, rate=48000, level=9600, trace=tr48)
        for (_, _, u44, _), (_, _, u48, _) in zip(tr44, tr48):
            assert abs(u44 - u48) <= 10.0

    def test_step_converges_to_the_source_offset(self):
        s = _tracking()
        level, _ = _plant(s, 100, 2400)
        assert abs(s.ppm - 100) <= 10
        assert abs(s.integrator - 100) <= 10
        assert abs(level - T) < 150


class TestSlewAndClamp:
    def test_no_tick_moves_u_more_than_the_slew_or_the_value_more_than_a_unit(self):
        s = _tracking()
        trace = []
        _plant(s, 400, 900, level=T + 3000, trace=trace)
        prev_u, prev_v = 0.0, 100000
        for _, _, u, v in trace:
            assert abs(u - prev_u) <= servo_mod.SERVO_SLEW_PPM_PER_S + 1e-9
            assert abs(v - prev_v) <= 1
            prev_u, prev_v = u, v

    def test_off_slews_to_zero_rather_than_stepping(self):
        s = _tracking()
        _plant(s, 100, 1200)
        u_before = s.ppm
        assert u_before > 50
        s.reset()
        t = 2000.0
        s._next_tick = t
        seen = []
        for _ in range(40):
            s.tick(t)
            seen.append(s.ppm)
            t += 1.0
        assert seen[0] == pytest.approx(u_before - 5, abs=1e-9)
        assert all(a - b <= 5 + 1e-9 for a, b in zip([u_before] + seen, seen))
        assert seen[-1] == 0.0
        assert s.value == 100000

    def test_anti_windup_freezes_the_integrator_at_the_clamp(self):
        s = _tracking()
        _plant(s, 5000, 150)
        assert s.saturated
        before = s.integrator
        _plant(s, 5000, 40, t0=150.0)
        assert s.integrator == before

    def test_clamp_warning_once_per_transport(self, caplog):
        s = _tracking()
        with caplog.at_level(logging.WARNING, logger="bluetooth_servo"):
            _plant(s, 700, 300)
        warnings = [r for r in caplog.records if "following at the limit" in r.getMessage()]
        assert len(warnings) == 1


class TestStatesAndSeed:
    def test_hold_keeps_the_integrator_and_the_output(self):
        s = _tracking()
        _plant(s, 100, 600)
        i, u = s.integrator, s.ppm
        s.hold()
        assert s.state == servo_mod.SERVO_HOLD
        s.sample(0)                       # ignored while held
        _, t = _plant(s, 0, 30, t0=600.0)
        assert s.integrator == i and s.ppm == u
        assert s.source_ppm is None
        s.start()
        assert s.state == servo_mod.SERVO_TRACKING and s.integrator == i

    def test_reset_returns_the_learned_integrator_and_clears(self):
        s = _tracking()
        _plant(s, 80, 900)
        learned = s.integrator
        assert s.reset() == learned
        assert s.state == servo_mod.SERVO_OFF and s.integrator == 0.0

    def test_reset_from_off_learns_nothing(self):
        s = servo_mod.RateServo(44100, T)
        assert s.reset() is None

    def test_start_with_a_seed_steers_to_it_at_the_slew(self):
        s = servo_mod.RateServo(44100, T)
        s.start(seed=60.0)
        assert s.integrator == 60.0
        _plant(s, 60, math.ceil(60 / servo_mod.SERVO_SLEW_PPM_PER_S))
        assert abs(s.ppm - 60.0) <= 10.0

    def test_seeded_start_keeps_the_level_close(self):
        s = servo_mod.RateServo(44100, T)
        s.start(seed=100.0)
        trace = []
        _plant(s, 100, 1200, trace=trace)
        assert max(abs(level - T) for _, level, _, _ in trace) < 150

    def test_unavailable_never_ticks_or_tracks(self):
        s = servo_mod.RateServo(44100, T)
        s.set_unavailable()
        s.start()
        s.reset()
        assert s.state == servo_mod.SERVO_UNAVAILABLE
        assert s.tick(0.0) is None and s.tick(5.0) is None

    def test_tick_acts_once_per_second(self):
        s = _tracking()
        s.tick(0.0)
        s.sample(T + 5000)
        s.tick(0.5)
        assert s.ppm == 0.0
        s.tick(1.0)
        assert s.ppm == servo_mod.SERVO_SLEW_PPM_PER_S


class TestRunawayGuard:
    def test_trips_for_a_source_beyond_the_range(self, caplog):
        s = _tracking()
        with caplog.at_level(logging.WARNING, logger="bluetooth_servo"):
            trace = []
            _plant(s, 800, 900, trace=trace)
        assert s.state == servo_mod.SERVO_DISABLED
        assert s.value == 100000
        reason = s.disabled_reason
        assert reason["u"] == pytest.approx(500.0)
        # A far source: the error grows at about a * (|d| - 500).
        assert reason["error_slope_frames_per_s"] == pytest.approx(0.0441 * 300, rel=0.35)
        assert sum("disabled for this transport" in r.getMessage() for r in caplog.records) == 1

    def test_trips_for_a_control_with_the_wrong_sign(self):
        s = _tracking()
        _plant(s, 50, 900, sign=-1.0)
        assert s.state == servo_mod.SERVO_DISABLED
        # Pushing the wrong way: the slope is near a * (|d| + 500).
        assert s.disabled_reason["error_slope_frames_per_s"] > 0.0441 * 400

    def test_trips_only_after_the_runaway_time_at_the_clamp(self):
        s = _tracking()
        trace = []
        _plant(s, 800, 900, trace=trace)
        first_clamp = next(t for t, _, u, _ in trace if abs(u) >= 500)
        trip = next(t for t, _, _, v in trace if t > first_clamp and v == 100000)
        assert trip - first_clamp >= servo_mod.SERVO_RUNAWAY_S

    def test_does_not_trip_inside_the_range(self):
        s = _tracking()
        _plant(s, 450, 1800, level=T + 4000)
        assert s.state == servo_mod.SERVO_TRACKING

    def test_disabled_holds_until_reset(self):
        s = _tracking()
        _plant(s, 800, 900)
        s.hold()
        s.start()
        assert s.state == servo_mod.SERVO_DISABLED
        assert s.reset() is None
        assert s.state == servo_mod.SERVO_OFF and s.disabled_reason is None


class TestReporting:
    def test_report_after_five_minutes_and_the_minute_line(self, caplog):
        s = _tracking()
        with caplog.at_level(logging.DEBUG, logger="bluetooth_servo"):
            _plant(s, 40, 400)
        messages = [r.getMessage() for r in caplog.records]
        reports = [m for m in messages if "source clock about" in m]
        assert len(reports) == 1
        minute = [m for m in messages if "control writes in the last minute" in m]
        assert len(minute) == 6
