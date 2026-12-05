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


def _loop_only(seed=0.0):
    """A tracking servo whose one drain is already spent, for tests of the
    PI loop alone (a clock far out would otherwise start one)."""
    s = _tracking(seed=seed)
    s._drain_used = True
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
        s = _loop_only()
        values = []
        _plant(s, 5000, 600, trace=values)
        assert all(99950 <= v <= 100050 for _, _, _, v in values)

    def test_with_a_drain_the_output_stays_within_both_ranges(self):
        s = _tracking()
        values = []
        _plant(s, 5000, 600, trace=values)
        top = servo_mod.SERVO_MAX_PPM + servo_mod.DRAIN_MAX_PPM
        lo, hi = servo_mod.rate_shift_value(top), servo_mod.rate_shift_value(-top)
        assert all(lo <= v <= hi for _, _, _, v in values)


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
        s = _loop_only()
        trace = []
        _plant(s, 400, 900, trace=trace)
        prev_u, prev_v = 0.0, 100000
        for _, _, u, v in trace:
            assert abs(u - prev_u) <= servo_mod.SERVO_SLEW_PPM_PER_S + 1e-9
            assert abs(v - prev_v) <= 1
            prev_u, prev_v = u, v

    def test_a_drain_moves_the_output_at_most_both_slews_a_tick(self):
        s = _tracking()
        trace = []
        _plant(s, 400, 900, level=T + 3000, trace=trace)
        assert s.drains == 1
        limit = servo_mod.SERVO_SLEW_PPM_PER_S + servo_mod.DRAIN_SLEW_PPM_PER_S
        prev_u, prev_v = 0.0, 100000
        for _, _, u, v in trace:
            assert abs(u - prev_u) <= limit + 1e-9
            assert abs(v - prev_v) <= math.ceil(limit / 10)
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
        s = _loop_only()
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
        s = _tracking(seed=80.0)
        _plant(s, 80, 900)
        learned = s.integrator
        assert s.reset() == learned
        assert s.state == servo_mod.SERVO_OFF and s.integrator == 0.0

    def test_a_converging_estimate_is_not_settled(self):
        s = _tracking()
        _plant(s, 80, 900)
        assert s.integrator < 70
        assert s.learned() is None

    def test_reset_from_off_learns_nothing(self):
        s = servo_mod.RateServo(44100, T)
        assert s.reset() is None

    def test_a_short_transport_learns_nothing(self):
        s = _tracking()
        _plant(s, 80, servo_mod.SEED_MIN_TRACK_S - 10)
        assert s.learned() is None and s.reset() is None

    def test_an_offset_beyond_the_seed_range_is_not_learned(self):
        s = _tracking(seed=80.0)
        _, t = _plant(s, 80, servo_mod.SEED_MIN_TRACK_S + 10)
        s._integrator = s._settle_ref = servo_mod.SEED_MAX_PPM + 5
        _, t = _plant(s, servo_mod.SEED_MAX_PPM + 5, 1, level=T, t0=t)
        assert s.learned() is None
        s._integrator = s._settle_ref = servo_mod.SEED_MAX_PPM - 5
        _plant(s, servo_mod.SEED_MAX_PPM - 5, 1, level=T, t0=t)
        assert s.learned() == pytest.approx(servo_mod.SEED_MAX_PPM - 5, abs=1.0)

    def test_a_wrong_seed_is_corrected_once_settled(self):
        s = _tracking(seed=150.0)
        _plant(s, -8, 1800)
        assert s.drains == 0
        assert s.learned() == pytest.approx(-8, abs=10.0)

    def test_a_stall_late_in_a_transport_keeps_the_settled_seed(self):
        s = _tracking(seed=80.0)
        level, t = _plant(s, 80, 900)
        settled = s.learned()
        assert settled == pytest.approx(80, abs=10.0)
        s.hold()
        s.start()
        # The feed's cut leaves a surplus, which a drain then removes
        _plant(s, 80, 200, level=T + 3000, t0=t)
        assert s.drains == 1
        assert s.learned() == settled and s.reset() == settled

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


def _step_run(d_ppm, step_ms, seconds, *, ramp_s=0, seed=None, rate=44100):
    """A level step on a tracking servo whose integrator already has the
    source (or *seed*): *step_ms* arrives at once, or spread over *ramp_s*
    seconds as late audio does. Returns the servo and a per-second trace of
    (level - target, u, integrator, drain_ms); ``s.ff_peak`` is the largest
    feed-forward seen, signed."""
    a = rate * 1e-6
    target = rate // 5
    s = servo_mod.RateServo(rate, target)
    s.start(d_ppm if seed is None else seed)
    step = step_ms * rate / 1000.0
    level = float(target) + (0.0 if ramp_s else step)
    t = 0.0
    s.tick(t)
    s._u = s.integrator
    s._value = servo_mod.rate_shift_value(s._u)
    trace = []
    s.ff_peak = 0.0
    for second in range(seconds):
        if second < ramp_s:
            level += step / ramp_s
        s.sample(round(level))
        t += 1.0
        s.tick(t)
        level += a * (d_ppm - servo_mod.ppm_of_value(s.value))
        trace.append((level - target, s.ppm, s.integrator, s.drain_ms))
        if abs(s._ff) > abs(s.ff_peak):
            s.ff_peak = s._ff
    return s, trace


class TestDrain:
    @pytest.mark.parametrize("step_ms,ramp_s", [(85, 0), (85, 5), (-85, 0), (-85, 5)])
    def test_a_level_step_drains_without_moving_the_clock_estimate(self, step_ms, ramp_s):
        s, trace = _step_run(-8, step_ms, 1500, ramp_s=ramp_s)
        assert s.drains == 1
        assert all(abs(i - -8) <= 10.0 for _, _, i, _ in trace)
        assert max(abs(u) for _, u, _, _ in trace) < servo_mod.DRAIN_MAX_PPM
        began = next(n for n, row in enumerate(trace) if row[3] != 0.0)
        end = next(n for n, row in enumerate(trace) if n > began and row[3] == 0.0)
        assert abs(trace[end][0]) <= 2 * 44.1
        # Past the plan the level does not swing beyond 5 ms the other way
        sign = 1 if step_ms > 0 else -1
        assert min(sign * e for e, _, _, _ in trace[end:]) > -5 * 44.1
        assert abs(trace[-1][0]) <= 2 * 44.1

    @pytest.mark.parametrize("step_ms,peak,lo_s,hi_s", [
        # Sized to finish in about DRAIN_TARGET_S from the last top-up, by
        # when some 10 ms of 85 has gone: about 420 ppm
        (85, 420, 150, 260),
        # A step just past the start of a plan: about 250 ppm
        (45, 250, 150, 260),
        # Large steps run at the ceiling: 500 ms at 1000 ppm is about 500 s
        (500, servo_mod.DRAIN_MAX_PPM, 480, 600),
        # A deficit runs at the floor however large
        (-85, -servo_mod.DRAIN_MIN_PPM, 380, 520),
    ])
    def test_the_drain_rate_escalates_with_the_step(self, step_ms, peak, lo_s, hi_s):
        s, trace = _step_run(-8, step_ms, 1800)
        busy = [u for _, u, _, d in trace if d != 0.0]
        assert s.ff_peak == pytest.approx(peak, abs=30)
        assert lo_s <= len(busy) <= hi_s
        assert all(abs(i - -8) <= 10.0 for _, _, i, _ in trace)
        assert abs(trace[-1][0]) <= 2 * 44.1

    @pytest.mark.parametrize("d_ppm", [100, -100, 260])
    def test_a_clock_offset_starts_no_drain(self, d_ppm):
        s = _tracking()
        _plant(s, d_ppm, 3000)
        assert s.drains == 0
        assert s.integrator == pytest.approx(d_ppm, abs=5.0)

    def test_an_offset_beyond_the_band_still_converges(self):
        s = _tracking()
        _plant(s, 450, 3000)
        assert s.integrator == pytest.approx(450, abs=15.0)

    def test_a_step_inside_the_band_is_left_to_the_loop(self):
        s, trace = _step_run(-8, 30, 1500)
        assert s.drains == 0
        # The PI alone moves the estimate by about step / (2 a tau)
        assert max(i for _, _, i, _ in trace) - -8 < 60
        assert abs(trace[-1][0]) < 5 * 44.1

    def test_a_stall_clears_the_plan_and_allows_another(self):
        s, _ = _step_run(-8, 85, 60)
        assert s.drain_ms > 0
        s.hold()
        s.start()
        assert s.drain_ms == 0.0
        _plant(s, -8, 120, level=T + 85 * 44.1, t0=1000.0)
        assert s.drains == 2

    def test_a_second_step_without_a_stall_is_the_loops(self):
        s, _ = _step_run(-8, 85, 120)
        _plant(s, -8, 120, level=T + 85 * 44.1, t0=1000.0)
        assert s.drains == 1
        assert s.integrator > 10

    def test_a_second_step_restarts_the_settling_time(self):
        # The plan ends near 450 s, so settled from about 750 s
        s, trace = _step_run(-8, 85, 1000)
        assert s.drain_ms == 0.0
        level, t = T + trace[-1][0], 1000.0
        settled = s.learned()
        assert settled == pytest.approx(-8, abs=5.0)
        # A step the loop drains swings the estimate by tens of ppm; what is
        # saved stays within the band either side of the window it began in
        _plant(s, -8, 600, level=level + 85 * 44.1, t0=t)
        assert s.integrator - settled > 30
        assert s.learned() == pytest.approx(settled, abs=2 * servo_mod.SEED_SETTLE_PPM)

    def test_a_step_after_the_top_up_time_is_left_to_the_loop(self):
        s, trace = _step_run(-8, 85, 80)
        plan = s.drain_ms
        level = T + trace[-1][0]
        _plant(s, -8, 20, level=level + 30 * 44.1, t0=1000.0)
        # The plan only walked back; the new 30 ms went to the loop
        assert s.drain_ms < plan
        assert s._filtered > 10 * 44.1

    def test_a_far_clock_with_a_step_drains_and_converges(self):
        # The drain sits outside the loop's clamp, so the loop keeps its
        # whole range to learn the clock
        s = _tracking()
        _plant(s, 450, 3000, level=T + 4000)
        assert s.drains == 1 and s.drain_ms == 0.0
        assert s.state == servo_mod.SERVO_TRACKING
        assert s.integrator == pytest.approx(450, abs=15.0)

    def test_a_control_with_no_effect_still_trips_with_a_drain(self):
        s = _tracking()
        _plant(s, 0, 900, level=T + 85 * 44.1, sign=0.0)
        assert s.drains == 1
        assert s.state == servo_mod.SERVO_DISABLED and s.drain_ms == 0.0

    def test_retarget_clears_the_plan(self):
        s, _ = _step_run(-8, 85, 60)
        assert s.drain_ms > 0
        s.retarget(44100, T)
        assert s.drain_ms == 0.0 and s.ppm == s._u

    def test_a_stall_at_the_ceiling_ends_the_drain_cleanly(self):
        s, trace = _step_run(-8, 500, 100)
        assert s.ff_peak == pytest.approx(servo_mod.DRAIN_MAX_PPM)
        s.hold()
        assert s.drain_ms == 0.0 and s.ppm == s._u
        s.start()
        # The feed refilled to the target behind the gap
        rows = []
        _plant(s, -8, 900, t0=1000.0, trace=rows)
        assert max(abs(level - T) for _, level, _, _ in rows) < 3 * 44.1
        assert s.integrator == pytest.approx(-8, abs=10.0)

    def _resumed(self):
        """Tracking a -8 ppm source, then a stall and a resume."""
        s = _tracking(seed=-8.0)
        level, t = _plant(s, -8, 300)
        s.hold()
        s.start()
        return s, t

    def test_after_a_stall_a_small_residue_is_drained(self):
        s, t = self._resumed()
        rows = []
        _plant(s, -8, 600, level=T + 30 * 44.1, t0=t, trace=rows)
        assert s.drains == 1
        assert s.integrator == pytest.approx(-8, abs=4.0)
        assert abs(rows[-1][1] - T) <= 2 * 44.1

    def test_after_a_stall_a_residue_under_the_resume_threshold_is_the_loops(self):
        s, t = self._resumed()
        _plant(s, -8, 600, level=T + 5 * 44.1, t0=t)
        assert s.drains == 0

    def test_the_resume_threshold_lasts_a_minute(self):
        s, t = self._resumed()
        level, t = _plant(s, -8, servo_mod.DRAIN_RESUME_S + 10, t0=t)
        _plant(s, -8, 300, level=level + 30 * 44.1, t0=t)
        assert s.drains == 0

    def test_each_stall_opens_a_new_resume_window(self):
        s, t = self._resumed()
        level, t = _plant(s, -8, servo_mod.DRAIN_RESUME_S + 10, t0=t)
        s.hold()
        s.start()
        _plant(s, -8, 300, level=level + 30 * 44.1, t0=t)
        assert s.drains == 1

    def test_a_reset_then_start_keeps_the_full_threshold(self):
        s, t = self._resumed()
        s.reset()
        s.start(seed=-8.0)
        _plant(s, -8, 300, level=T + 30 * 44.1, t0=t)
        assert s.drains == 0

    def test_a_wrong_estimate_at_resume_with_no_residue_starts_no_drain(self):
        # 100 ppm out: under P alone that stands at about 15 ms after a
        # minute, past the window's end
        s = _tracking(seed=92.0)
        _, t = _plant(s, -8, 5)
        s.hold()
        s.start()
        _plant(s, -8, 600, t0=t)
        assert s.drains == 0

    def test_after_a_stall_a_deficit_drains_at_the_floor(self):
        s, t = self._resumed()
        rows = []
        _plant(s, -8, 600, level=T - 30 * 44.1, t0=t, trace=rows)
        assert s.drains == 1
        assert s.integrator == pytest.approx(-8, abs=4.0)
        assert min(u for _, _, u, _ in rows) == pytest.approx(-8 - servo_mod.DRAIN_MIN_PPM, abs=40)

    def test_a_transport_start_keeps_the_full_threshold(self):
        s = _tracking(seed=-8.0)
        _plant(s, -8, 600, level=T + 30 * 44.1)
        assert s.drains == 0

    def test_a_top_up_resizes_the_rate(self):
        # Late audio still arriving: the plan grows and its rate with it
        early, _ = _step_run(-8, 300, 15, ramp_s=40)
        later, _ = _step_run(-8, 300, 60, ramp_s=40)
        assert 0 < early._drain_rate < later._drain_rate

    def test_unavailable_drops_the_drain(self):
        s, _ = _step_run(-8, 85, 60)
        s.set_unavailable()
        assert s.drain_ms == 0.0 and s.ppm == 0.0 and s.value == servo_mod.NEUTRAL_VALUE

    def test_a_far_clock_with_a_drain_still_trips_in_time(self):
        s = _tracking()
        _plant(s, 800, 900)
        assert s.drains == 1
        assert s.state == servo_mod.SERVO_DISABLED

    def test_a_trip_clears_the_plan(self):
        s, _ = _step_run(-8, 85, 60)
        s._run_ticks = 1
        assert s._trip() == servo_mod.NEUTRAL_VALUE
        assert s.state == servo_mod.SERVO_DISABLED and s.drain_ms == 0.0 and s.ppm == 0.0

    def test_a_drain_restarts_the_settling_time(self):
        s = _tracking(seed=-8.0)
        level, t = _plant(s, -8, 600)
        before = s.learned()
        assert before == pytest.approx(-8, abs=3.0)
        level, t = _plant(s, -8, 120, level=level + 85 * 44.1, t0=t)
        # Only the few ticks before the filter shows the step count
        assert s.drains == 1 and s.learned() == pytest.approx(before, abs=2.0)
        assert s.drain_ms != 0.0
        # Settled again 300 s after the plan ends: refreshed
        _plant(s, -8, 800, level=level, t0=t)
        assert s.drain_ms == 0.0
        assert s.learned() != pytest.approx(before, abs=1e-6)
        assert s.learned() == pytest.approx(-8, abs=5.0)

    def test_drain_logs_once_at_start(self, caplog):
        with caplog.at_level(logging.INFO, logger=servo_mod.__name__):
            _step_run(-8, 85, 900)
        starts = [r for r in caplog.records if "draining it over" in r.getMessage()]
        assert len(starts) == 1


class TestRunawayGuard:
    def test_trips_for_a_source_beyond_the_range(self, caplog):
        s = _loop_only()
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


# ---------------------------------------------------------------------------
# Simulations: the feed machine and the servo on the simulated aloop ring
# (8, 12 or 16 ms period timer, 0 to 8 ms wake jitter), fed by an A2DP
# source model: 20 ms packets arriving up to 30 ms early or late, and a
# 100 ms catch-up burst every 30 s.
#
# The instantaneous level swings by the bursts (a 100 ms hold-back is 4410
# frames), so the excursion bound is on the one-second mean the servo
# samples. 300 ppm is near the edge of what a 300 s time constant settles
# in 20 minutes, so that case runs for 40.
# ---------------------------------------------------------------------------

import collections  # noqa: E402

for _p in (REPO_ROOT / "tests",):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import bluetooth_feed as feed_mod  # noqa: E402
from _bluetooth_ring import FakeRateShift, FeedRig, a2dp_source  # noqa: E402


def _second_means(levels):
    buckets = collections.defaultdict(list)
    for t, level in levels:
        buckets[int(t)].append(level)
    return {k: sum(v) / len(v) for k, v in buckets.items()}


def _simulate(d_ppm, minutes, *, servo=True, seed=3):
    end = minutes * 60.0
    rate_shift = FakeRateShift()
    rig = FeedRig(
        feed_mod, source=a2dp_source(start_s=0.5, end_s=end + 5, ppm=d_ppm, seed=seed),
        jitter_s=0.008, seed=seed,
        servo=servo_mod.RateServo(44100, T) if servo else None, rate_shift=rate_shift,
    )
    u_tail = []
    rig.stall_plans = []
    while rig.clock.now < end:
        plan = rig.wake()
        if plan.event == feed_mod.EV_LEVEL_LOW:
            rig.stall_plans.append((rig.clock.now, plan))
        if servo and rig.clock.now > end - 300:
            u_tail.append(rig.servo.ppm)
    return rig, rate_shift, u_tail


@pytest.mark.slow
@pytest.mark.parametrize("d_ppm,minutes,bound", [
    (100, 20, 1500), (-100, 20, 1500), (0, 20, 1500), (30, 20, 1500), (-300, 40, 2000),
])
def test_simulated_servo_session(d_ppm, minutes, bound):
    rig, rate_shift, u_tail = _simulate(d_ppm, minutes)
    feed, capture = rig.feed, rig.capture
    assert feed.stalls == 0
    assert feed.underruns == 0 and rig.ring.xruns == 0
    assert capture.overruns == 0 and feed.capture_overruns == 0
    assert feed.backlog_skips == 0
    means = _second_means(rig.levels)
    assert max(abs(m - T) for m in means.values()) < bound
    tail = [m for k, m in means.items() if k >= minutes * 60 - 300]
    assert abs(sum(tail) / len(tail) - T) < 300
    assert abs(sum(u_tail) / len(u_tail) - d_ppm) <= 10.0
    # A2DP's clumps are not a level step
    if abs(d_ppm) <= 100:
        assert rig.servo.drains == 0
    steps =[abs(a - b) for a, b in zip([100000] + rate_shift.writes, rate_shift.writes)]
    assert steps and max(steps) == 1
    # No audio lost: every delivered frame was written or is still queued.
    assert capture.lost == 0
    assert capture.delivered == rig.audio_written + feed.pending_frames + capture.avail


def _gapped(source, gaps):
    """*source* with every packet due inside a gap held to its end: an
    outage the source catches up after."""
    last = 0.0
    for at, frames in source:
        for g0, g1 in gaps:
            if g0 <= at < g1:
                at = g1
        at = max(at, last)
        last = at
        yield at, frames


@pytest.mark.slow
@pytest.mark.parametrize("seed", [1, 3])
def test_simulated_stalls_leave_the_clock_estimate_close(seed):
    # Eight 1.5 s outages two minutes apart on a 30 ppm source: each resume
    # leaves late audio standing, which is drained, not learned as clock.
    end = 1500.0
    gaps = [(400 + 120 * k, 401.5 + 120 * k) for k in range(8)]
    servo = servo_mod.RateServo(44100, T)
    rig = FeedRig(
        feed_mod, source=_gapped(a2dp_source(start_s=0.5, end_s=end + 5, ppm=30, seed=seed), gaps),
        jitter_s=0.008, seed=seed, servo=servo, rate_shift=FakeRateShift(),
    )
    while rig.clock.now < end:
        rig.wake()
    assert rig.feed.stalls >= 8
    assert servo.drains >= 1
    assert servo.integrator == pytest.approx(30, abs=20)


@pytest.mark.slow
def test_simulated_hour_without_the_servo_stalls_only_at_the_drift_rate():
    rig, _, _ = _simulate(-100, 60, servo=False)
    feed = rig.feed
    # A 100 ppm slow source loses 4.4 frames a second: a stall when the
    # level, less the source's 100 ms hold-back, reaches the reserve. The
    # held-back audio then arrives as a backlog and the catch-up cuts it,
    # so each stall leaves the latency at the target rather than above it,
    # and the next stall follows at the drift rate from there.
    assert 2 <= feed.stalls <= 4
    assert feed.underruns == 0 and rig.ring.xruns == 0
    assert feed.backlog_skips == 0
    stall_times = [t for t, _ in rig.stall_plans]
    assert len(stall_times) == feed.stalls
    assert stall_times[0] > 5 * 60
    assert all(b - a > 10 * 60 for a, b in zip(stall_times, stall_times[1:]))
    assert feed.late_drops == feed.stalls
    assert feed.status()["late_dropped_ms"] <= 100 * feed.stalls
    # Each stall restores the latency to the target.
    for _, plan in rig.stall_plans:
        assert plan.level + len(plan.write) // 4 == T



@pytest.mark.slow
def test_coarse_six_hours_fast_source_without_the_servo_cuts_once():
    # One step per second, pending only: the ring stays full, the cable's
    # second of audio cancels a second of delivery, and a +100 ppm source
    # leaves 4.41 frames a second over, which can only queue in pending.
    m = feed_mod.FeedMachine(G44)
    sample = (1000).to_bytes(2, "little", signed=True) * 2
    full = G44.ring_frames
    m.step(feed_mod.Observation(now=0.0, source_wanted=True, capture_open=False, ring_level=full))
    owed = 0.0
    skips_at = []
    for second in range(1, 6 * 3600 + 1):
        owed += 44100 * 100e-6
        frames = int(owed)
        owed -= frames
        m.step(feed_mod.Observation(now=float(second), source_wanted=True, capture_open=True,
                                    ring_level=full, data=sample * frames))
        m.written(0, True)
        if m.backlog_skips > len(skips_at):
            skips_at.append(second / 3600.0)
            assert m.pending_frames == 44100 + G44.fade_frames
    assert len(skips_at) == 1
    assert 5.4 < skips_at[0] < 5.7


G44 = feed_mod.Geometry.from_open({"buffer_size": 22 * 512}, 200, 44100, 512, 2)
