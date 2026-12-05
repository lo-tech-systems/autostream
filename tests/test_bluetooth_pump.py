"""Tests for the loopback feeder (platform/bluetooth_pump.py).

Drives ``LoopbackPump._step()`` directly (one call == one wake) on
simulated time, against a fake alsaaudio module whose playback handle is
the aloop ring model in _bluetooth_ring (period timer on a jiffy grid) and
whose capture handles are fed by scripted sources. Nothing here needs a
real thread or a real ALSA device.
"""
from __future__ import annotations

import itertools
import logging
import sys
import threading
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform", REPO_ROOT / "tests"):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

import bluetooth_feed as feed_mod  # noqa: E402
import bluetooth_pump as pump_mod  # noqa: E402
import bluetooth_protocol as proto_mod  # noqa: E402
import bluetooth_servo as servo_mod  # noqa: E402
from _bluetooth_ring import (  # noqa: E402
    FakeAlsa, FakeClock, FakeRateShift, a2dp_source, frame_values, steady,
)

MAC_A = "AA:BB:CC:DD:EE:01"
MAC_B = "AA:BB:CC:DD:EE:02"
DEV_A = pump_mod.bluealsa_capture_device(MAC_A)
DEV_B = pump_mod.bluealsa_capture_device(MAC_B)
PERIOD_S = 512 / 44100.0
T = 8820
FB = 4


def _make_pump(rate: int = 44100, buffer_ms: int = 200, **pump_kwargs):
    """A pump with its playback opened as start() does, but no thread."""
    clock = FakeClock(start=100.0)
    fake = FakeAlsa(clock)
    pump = pump_mod.LoopbackPump(rate=rate, buffer_ms=buffer_ms, alsaaudio_module=fake,
                                 clock=clock.monotonic, sleep=clock.sleep, **pump_kwargs)
    pump._open_playback(fake)
    pump._publish()
    return pump, fake, clock


def _streaming_source(start_delay=0.02, seconds=30.0, frames=512):
    """A capture that delivers a period every period, starting just after
    it is opened."""
    return lambda t0: steady(t0 + start_delay, t0 + seconds, PERIOD_S, frames)


def _run(pump, clock, seconds):
    end = clock.now + seconds
    while clock.now < end:
        pump._step()


def _retried_at_48000():
    """A pump at 44100 whose rate-follow reopen to 48000 was refused (the
    cable pinned at 44100), then retried successfully once the cable
    freed up."""
    pump, fake, clock = _make_pump()
    fake.sources[DEV_A] = _streaming_source()
    fake.sources[DEV_B] = _streaming_source()
    fake.playback_grant_rate = 44100
    pump.set_active_source(DEV_A, rate=48000)
    pump._step()
    assert pump.playback_locked_out() and len(fake.playbacks()) == 2
    fake.playback_grant_rate = None
    clock.advance(pump_mod.PLAYBACK_PIN_RETRY_SECONDS)
    pump._step()
    assert pump.holds_loopback() and fake.playbacks()[-1].rate_set == 48000
    return pump, fake, clock


class TestZeroFillWhenNoTransport:
    def test_open_prefills_the_target_in_one_write(self):
        pump, fake, _ = _make_pump()
        ring = fake.playbacks()[0]
        assert ring.write_calls == 1 and ring.fill == T
        assert ring.mode == fake.PCM_NONBLOCK

    def test_ring_is_held_at_the_target_with_zeros(self):
        pump, fake, clock = _make_pump()
        ring = fake.playbacks()[0]
        for _ in range(200):
            pump._step()
            assert T - 512 <= ring.fill <= T
        assert not any(ring.written)
        assert ring.xruns == 0

    def test_never_closes_playback_handle_while_idle(self):
        pump, fake, clock = _make_pump()
        _run(pump, clock, 2.0)
        assert fake.playbacks()[0].closed is False

    def test_no_capture_pcm_opened_without_a_source(self):
        pump, fake, clock = _make_pump()
        _run(pump, clock, 0.5)
        assert fake.captures() == []


class TestTransportActiveCopiesCapture:
    def test_opens_capture_nonblocking_with_a_16_period_ring(self):
        pump, fake, _ = _make_pump()
        pump.set_active_source(DEV_A)
        pump._step()
        capture = fake.captures()[0]
        assert capture.device == DEV_A
        assert capture.mode == fake.PCM_NONBLOCK
        assert capture.periods_requested == pump_mod.CAPTURE_RING_PERIODS == 16

    def test_capture_data_copied_to_playback(self):
        pump, fake, clock = _make_pump()
        fake.sources[DEV_A] = _streaming_source()
        pump.set_active_source(DEV_A)
        _run(pump, clock, 2.0)
        ring = fake.playbacks()[0]
        capture = fake.captures()[0]
        assert pump.status()["feed"] == feed_mod.FEED_AUDIO
        assert capture.read_frames > 40000
        values = [v for v in frame_values(bytes(ring.written)) if v]
        assert values[-200:] == frame_values(bytes(capture.read_bytes))[-200:]

    def test_capture_reused_across_wakes_not_reopened(self):
        pump, fake, clock = _make_pump()
        fake.sources[DEV_A] = _streaming_source()
        pump.set_active_source(DEV_A)
        _run(pump, clock, 0.5)
        assert len(fake.captures()) == 1

    def test_is_streaming_true_once_capture_open(self):
        pump, fake, _ = _make_pump()
        assert pump.is_streaming() is False
        pump.set_active_source(DEV_A)
        pump._step()
        assert pump.is_streaming() is True

    def test_a_wake_never_blocks_and_always_drains_the_capture(self):
        pump, fake, clock = _make_pump()
        burst_at = {}

        def source(t0):
            burst_at["t"] = t0 + 0.5
            return steady(t0 + 0.02, t0 + 0.5, PERIOD_S, 512) + [(t0 + 0.5, 6615)]

        fake.sources[DEV_A] = source
        pump.set_active_source(DEV_A)
        _run(pump, clock, 0.48)
        ring = fake.playbacks()[0]
        capture = fake.captures()[0]
        ring.appl += ring.buffer_size - ring.fill        # the ring is full
        while clock.now < burst_at["t"]:
            pump._step()
        assert capture.avail == 0
        assert pump._feed.pending_frames > 0
        assert capture.overruns == 0
        _run(pump, clock, 2.0)
        assert pump._feed.pending_frames == 0

    def test_switching_device_closes_the_old_capture_before_opening_the_new(self):
        pump, fake, clock = _make_pump()
        fake.sources[DEV_A] = _streaming_source()
        fake.sources[DEV_B] = _streaming_source()
        pump.set_active_source(DEV_A)
        _run(pump, clock, 0.3)
        pump.set_active_source(DEV_B)
        _run(pump, clock, 0.3)
        a, b = fake.captures()
        assert (a.device, b.device) == (DEV_A, DEV_B)
        assert a.closed and not b.closed


class TestSourceCleared:
    def test_clearing_a_quiet_source_closes_capture_and_ramps_within_one_wake(self):
        pump, fake, clock = _make_pump()
        # The source goes quiet; 60 ms later (well inside the tolerance) it
        # is cleared.
        fake.sources[DEV_A] = lambda t0: steady(t0 + 0.02, t0 + 0.2, PERIOD_S, 512)
        pump.set_active_source(DEV_A)
        _run(pump, clock, 0.26)
        assert pump.status()["feed"] == feed_mod.FEED_AUDIO
        ring = fake.playbacks()[0]
        capture = fake.captures()[0]
        before = len(ring.written)
        pump.set_active_source(None)
        pump._step()
        assert capture.closed
        assert pump.is_streaming() is False
        fade = pump._geometry.fade_frames
        tail = frame_values(bytes(ring.written[before:]))
        assert tail[0] != 0 and tail[fade - 1] != 0 and tail[fade] == 0

    def test_zero_fill_resumes_after_clearing(self):
        pump, fake, clock = _make_pump()
        fake.sources[DEV_A] = _streaming_source()
        pump.set_active_source(DEV_A)
        _run(pump, clock, 0.3)
        pump.set_active_source(None)
        _run(pump, clock, 2.0)
        assert pump.status()["feed"] == feed_mod.FEED_IDLE
        assert fake.playbacks()[0].xruns == 0


class TestCaptureFailures:
    def test_read_error_closes_and_reopens_on_the_pace(self):
        pump, fake, clock = _make_pump()
        fake.sources[DEV_A] = _streaming_source()
        pump.set_active_source(DEV_A)
        _run(pump, clock, 0.3)
        first = fake.captures()[0]
        first.enodev = OSError(19, "No such device")
        pump._step()
        failed_at = clock.now
        assert first.closed and pump.status()["feed"] == feed_mod.FEED_WAITING
        while clock.now < failed_at + pump_mod.CAPTURE_REOPEN_PACE_S - 0.02:
            pump._step()
            assert len(fake.captures()) == 1
        _run(pump, clock, 0.1)
        assert len(fake.captures()) == 2

    def test_open_failure_holds_zeros_and_retries_on_the_pace(self):
        pump, fake, clock = _make_pump()
        fake.open_capture_should_fail = OSError("no such device")
        attempts = {"n": 0}
        real = pump._open_capture_with_fallback

        def counting(*args):
            attempts["n"] += 1
            return real(*args)

        pump._open_capture_with_fallback = counting
        pump.set_active_source(DEV_A)
        _run(pump, clock, 1.2)
        assert attempts["n"] == 3
        ring = fake.playbacks()[0]
        assert not any(ring.written) and ring.xruns == 0
        assert pump.status()["feed"] == feed_mod.FEED_WAITING

    def test_capture_overrun_reads_on_without_closing(self):
        pump, fake, clock = _make_pump()
        fake.sources[DEV_A] = _streaming_source()
        pump.set_active_source(DEV_A)
        _run(pump, clock, 0.3)
        capture = fake.captures()[0]
        capture._overrun_pending = True
        _run(pump, clock, 0.1)
        assert not capture.closed
        assert pump.status()["capture_overruns"] == 1


class TestPumpLateness:
    def test_a_late_pump_underruns_once_and_refills(self, caplog):
        pump, fake, clock = _make_pump()
        fake.sources[DEV_A] = _streaming_source()
        pump.set_active_source(DEV_A)
        _run(pump, clock, 0.5)
        clock.advance(0.4)                       # the pump thread did not run
        with caplog.at_level(logging.WARNING, logger="bluetooth_pump"):
            pump._step()
        st = pump.status()
        assert st["underruns"] == 1 and st["feed"] == feed_mod.FEED_STALLED
        assert any("loopback underrun" in r.getMessage() for r in caplog.records)
        assert fake.playbacks()[0].fill >= T - 512

    def test_frames_written_match_the_clock_over_a_stall_and_refill(self):
        pump, fake, clock = _make_pump()
        fake.sources[DEV_A] = lambda t0: (steady(t0 + 0.02, t0 + 1.0, PERIOD_S, 512)
                                          + steady(t0 + 1.5, t0 + 3.0, PERIOD_S, 512))
        start = clock.now
        pump.set_active_source(DEV_A)
        _run(pump, clock, 3.0)
        ring = fake.playbacks()[0]
        assert pump.status()["stalls"] == 1
        assert ring.xruns == 0
        # The cable never ran dry: it consumed a period per period throughout.
        expected = (clock.now - start) * 44100
        assert abs(ring.consumed - expected) <= 2 * 512


class TestRunLoop:
    def test_run_loop_survives_step_exception(self):
        pump, fake, clock = _make_pump()
        calls = {"n": 0}

        def boom():
            calls["n"] += 1
            if calls["n"] >= 3:
                pump._stop_event.set()
            raise RuntimeError("boom")

        pump._step = boom  # type: ignore[method-assign]
        pump._run()  # must return (stop set), never raise
        assert calls["n"] == 3


class TestStartGuards:
    def test_missing_pyalsaaudio_features_set_pump_error_and_open_nothing(self, caplog):
        clock = FakeClock()
        fake = FakeAlsa(clock)
        del fake.PCM.state
        pump = pump_mod.LoopbackPump(alsaaudio_module=fake, clock=clock.monotonic,
                                     sleep=clock.sleep)
        with caplog.at_level(logging.ERROR, logger="bluetooth_pump"):
            pump.start()
        assert fake.opened == []
        assert not pump.holds_loopback()
        assert "PCM.state()" in pump.status()["pump_error"]
        assert pump._thread is None
        assert any(r.levelno == logging.ERROR for r in caplog.records)

    def test_every_missing_feature_is_named(self):
        assert pump_mod.missing_alsaaudio_features(FakeAlsa(FakeClock())) == []
        assert pump_mod.missing_alsaaudio_features(object()) == [
            "PCM_NONBLOCK", "PCM.state()", "PCM.htimestamp()", "PCM.info()"]


class TestStop:
    def _started(self, run):
        clock = FakeClock()
        rs = FakeRateShift()
        fake = FakeAlsa(clock)
        pump = pump_mod.LoopbackPump(alsaaudio_module=fake, clock=clock.monotonic,
                                     sleep=clock.sleep, rate_shift_factory=lambda dev: rs)
        pump._run = run
        pump.start()
        return pump, fake, rs

    def test_stop_closes_the_handles_and_leaves_the_state_closed(self):
        pump, fake, rs = self._started(lambda: None)
        pump.stop()
        assert fake.playbacks()[0].closed
        assert rs.closed
        assert pump._thread is None
        assert pump._playback_state is pump_mod.PlaybackState.CLOSED
        assert not pump.holds_loopback()
        assert not pump.playback_locked_out()

    def test_stop_leaves_the_handles_open_when_the_pump_thread_will_not_stop(
            self, monkeypatch, caplog):
        release = threading.Event()
        monkeypatch.setattr(pump_mod, "STOP_JOIN_TIMEOUT_S", 0.05)
        pump, fake, rs = self._started(lambda: release.wait(10))
        capture = fake.PCM(fake.PCM_CAPTURE, fake.PCM_NONBLOCK, device=DEV_A, periods=16)
        pump._capture_pcm = capture
        try:
            with caplog.at_level(logging.WARNING, logger="bluetooth_pump"):
                pump.stop()
            assert fake.playbacks()[0].closed is False
            assert capture.closed is False
            assert not rs.closed
            assert rs.writes == [100000]
            assert pump.holds_loopback()
            assert pump._thread is not None
            assert len([r for r in caplog.records if "did not stop within" in r.getMessage()]) == 1
            release.set()
            pump._thread.join(1)
            pump.stop()
            assert fake.playbacks()[0].closed
            assert capture.closed
            assert rs.closed
            assert pump._thread is None
        finally:
            release.set()


STATUS_KEY_ORDER = list(proto_mod.PUMP_STATUS_KEYS)
STATUS_KEYS = set(STATUS_KEY_ORDER)


class TestStatus:
    def test_the_idle_feed_fields_are_the_protocols(self):
        pump = pump_mod.LoopbackPump(alsaaudio_module=FakeAlsa(FakeClock()), buffer_ms=250)
        st = pump.status()
        assert {k: st[k] for k in proto_mod.FEED_IDLE_STATUS} == dict(
            proto_mod.FEED_IDLE_STATUS, target_ms=250)
        assert proto_mod.FEED_IDLE_STATUS["feed"] == feed_mod.FEED_IDLE

    def test_snapshot_carries_every_key(self):
        pump, fake, clock = _make_pump()
        _run(pump, clock, 0.1)
        st = pump.status()
        assert set(st) == STATUS_KEYS
        assert st["target_ms"] == 200 and st["pump_error"] is None
        assert 188 <= st["level_ms"] <= 200

    def test_keys_keep_their_order(self):
        pump, fake, clock = _make_pump()
        _run(pump, clock, 0.1)
        assert list(pump.status()) == STATUS_KEY_ORDER
        idle = pump_mod.LoopbackPump(alsaaudio_module=FakeAlsa(FakeClock()))
        assert list(idle.status()) == STATUS_KEY_ORDER

    def test_status_is_the_last_wake_not_live_values(self):
        pump, fake, clock = _make_pump()
        _run(pump, clock, 0.1)
        before = pump.status()["stalls"]
        pump._feed.stalls += 5
        assert pump.status()["stalls"] == before
        pump._publish()
        assert pump.status()["stalls"] == before + 5

    def test_each_call_returns_its_own_dict(self):
        pump, fake, clock = _make_pump()
        _run(pump, clock, 0.1)
        a = pump.status()
        a["stalls"] = 99
        assert pump.status()["stalls"] != 99

    def test_values_and_rounding_match_the_feed_and_servo(self):
        pump, fake, clock, rs = _servo_pump()
        fake.sources[DEV_A] = _source_at(200)
        pump.set_active_source(DEV_A)
        _run(pump, clock, 60.0)
        st = pump.status()
        assert {k: st[k] for k in STATUS_KEY_ORDER[:12]} == pump._feed.status()
        assert st["servo"] == pump._servo.state
        assert st["servo_ppm"] == round(pump._servo.ppm, 1)
        assert st["source_ppm"] == (None if pump._servo.source_ppm is None
                                    else round(pump._servo.source_ppm, 1))
        assert st["servo_drain_ms"] == round(pump._servo.drain_ms)
        assert st["rate_shift"] == pump._rate_shift_written

    def test_idle_target_follows_the_buffer_at_the_next_publish(self):
        pump = pump_mod.LoopbackPump(alsaaudio_module=FakeAlsa(FakeClock()), buffer_ms=200)
        pump.set_buffer_ms(400)
        assert pump.status()["target_ms"] == 200
        pump._publish()
        assert pump.status()["target_ms"] == 400

    def test_status_before_start(self):
        pump = pump_mod.LoopbackPump(alsaaudio_module=FakeAlsa(FakeClock()))
        st = pump.status()
        assert set(st) == STATUS_KEYS and st["level_ms"] is None


def _servo_pump(connected=True, value=100000):
    """A pump whose rate shift control is a recording fake; connected, the
    simulated cable follows the control's value."""
    clock = FakeClock(start=100.0)
    rs = FakeRateShift(value=value)
    fake = FakeAlsa(clock, rate_shift=rs if connected else None, record=False)
    pump = pump_mod.LoopbackPump(alsaaudio_module=fake, clock=clock.monotonic,
                                 sleep=clock.sleep, rate_shift_factory=lambda dev: rs)
    pump._open_rate_shift()
    pump._open_playback(fake)
    return pump, fake, clock, rs


def _source_at(ppm, seconds=900.0):
    return lambda t0: list(a2dp_source(start_s=t0 + 0.05, end_s=t0 + seconds, ppm=ppm,
                                       jitter_ms=5.0, burst_every_s=1e9))


class TestRateServoWiring:
    def test_start_reads_then_writes_neutral_and_stop_writes_it_again(self, caplog):
        clock = FakeClock()
        rs = FakeRateShift(value=99990)
        fake = FakeAlsa(clock)
        pump = pump_mod.LoopbackPump(alsaaudio_module=fake, clock=clock.monotonic,
                                     sleep=clock.sleep, rate_shift_factory=lambda dev: rs)
        pump._run = lambda: None
        with caplog.at_level(logging.DEBUG, logger="bluetooth_pump"):
            pump.start()
        assert rs.reads == 1 and rs.writes == [100000]
        assert any("rate shift was 99990" in r.getMessage() for r in caplog.records)
        assert pump.status()["rate_shift"] == 100000
        pump.stop()
        assert rs.writes == [100000, 100000] and rs.closed

    def test_a_control_that_will_not_open_leaves_the_pump_running(self, caplog):
        clock = FakeClock()
        rs = FakeRateShift()
        rs.fail_open = RuntimeError("element not found")
        fake = FakeAlsa(clock)
        pump = pump_mod.LoopbackPump(alsaaudio_module=fake, clock=clock.monotonic,
                                     sleep=clock.sleep, rate_shift_factory=lambda dev: rs)
        pump._run = lambda: None
        with caplog.at_level(logging.WARNING, logger="bluetooth_pump"):
            pump.start()
        assert pump.holds_loopback()
        assert pump.status()["servo"] == "unavailable"
        assert sum("rate servo unavailable" in r.getMessage() for r in caplog.records) == 1
        pump.stop()

    def test_three_failed_writes_make_the_servo_unavailable(self, caplog):
        pump, fake, clock, rs = _servo_pump()
        rs.fail_writes = 3
        with caplog.at_level(logging.WARNING, logger="bluetooth_pump"):
            pump._write_rate_shift(99999)
            pump._write_rate_shift(99999)
            assert pump._servo.state != "unavailable"
            pump._write_rate_shift(99999)
        assert pump._servo.state == "unavailable"
        assert sum("rate servo unavailable" in r.getMessage() for r in caplog.records) == 1
        _run(pump, clock, 0.5)                     # the pump carries on
        assert pump.holds_loopback()

    def test_the_servo_tracks_a_source_and_moves_the_control_one_unit_at_a_time(self):
        pump, fake, clock, rs = _servo_pump()
        fake.sources[DEV_A] = _source_at(200)
        pump.set_active_source(DEV_A)
        _run(pump, clock, 120.0)
        st = pump.status()
        assert st["servo"] == "tracking" and st["source_ppm"] is not None
        assert rs.writes[-1] < 100000                  # the cable runs faster
        steps = [abs(a - b) for a, b in zip(rs.writes, rs.writes[1:])]
        assert steps and max(steps) == 1
        assert st["stalls"] == 0 and st["underruns"] == 0

    def test_transport_stop_slews_the_control_back_to_neutral(self):
        pump, fake, clock, rs = _servo_pump()
        fake.sources[DEV_A] = _source_at(300)
        pump.set_active_source(DEV_A)
        _run(pump, clock, 120.0)
        assert rs.value < 100000
        pump.set_active_source(None)
        _run(pump, clock, 120.0)
        assert rs.value == 100000 and pump.status()["servo"] == "off"
        steps = [abs(a - b) for a, b in zip(rs.writes, rs.writes[1:])]
        assert max(steps) == 1

    def test_a_control_with_no_effect_trips_the_runaway_guard(self, caplog):
        pump, fake, clock, rs = _servo_pump(connected=False)
        fake.sources[DEV_A] = _source_at(1000)
        pump.set_active_source(DEV_A)
        with caplog.at_level(logging.WARNING):
            _run(pump, clock, 420.0)
        st = pump.status()
        assert st["servo"] == "disabled"
        assert set(st["servo_disabled_reason"]) == {"u", "drain_ppm", "error_slope_frames_per_s"}
        assert rs.writes[-1] == 100000 and st["rate_shift"] == 100000
        assert any("rate servo disabled" in r.getMessage() for r in caplog.records)

    def test_reset_repairs_a_control_changed_behind_the_servo(self):
        pump, fake, clock, rs = _servo_pump()
        rs.value = 99990                          # alsa-restore, say
        pump.set_active_source(DEV_A)
        pump._step()
        assert rs.writes[-1] == 100000


class TestServoSeed:
    # The servo is held through the start-up catch-up window, and a seed is
    # kept only after SEED_MIN_TRACK_S of settled tracking, which the tests
    # stand in for by setting the count and noting one more settled tick.
    @staticmethod
    def _settle(servo, integrator, tracked_s=servo_mod.SEED_MIN_TRACK_S):
        servo._integrator = integrator
        servo._settle_ref = integrator
        servo._settled_ticks = int(tracked_s / servo_mod.SERVO_TICK_S) - 1
        servo._note_settled()

    def _learn(self, pump, clock, device, integrator, tracked_s=servo_mod.SEED_MIN_TRACK_S):
        pump.set_active_source(device)
        _run(pump, clock, 2.0)
        assert pump._servo.state == "tracking"
        self._settle(pump._servo, integrator, tracked_s)
        pump.set_active_source(None)
        _run(pump, clock, 0.1)

    def _start(self, pump, clock, device):
        pump.set_active_source(device)
        _run(pump, clock, 2.0)
        return pump._servo.integrator

    def _pump(self):
        pump, fake, clock, rs = _servo_pump()
        fake.sources[DEV_A] = _streaming_source()
        fake.sources[DEV_B] = _streaming_source()
        return pump, clock

    def test_a_fresh_pump_has_no_seeds(self):
        pump, _ = self._pump()
        assert pump._servo_seed == {}

    def test_the_same_device_starts_from_its_learned_offset(self):
        pump, clock = self._pump()
        self._learn(pump, clock, DEV_A, 42.0)
        assert pump._servo_seed == {DEV_A: pytest.approx(42.0, abs=0.5)}
        assert self._start(pump, clock, DEV_A) == pytest.approx(42.0, abs=0.5)

    def test_another_device_starts_from_zero(self):
        pump, clock = self._pump()
        self._learn(pump, clock, DEV_A, 42.0)
        assert self._start(pump, clock, DEV_B) == pytest.approx(0.0, abs=0.5)

    def test_seeding_can_be_turned_off(self, monkeypatch):
        monkeypatch.setattr(pump_mod, "SERVO_SEED_FROM_MEMORY", False)
        pump, clock = self._pump()
        self._learn(pump, clock, DEV_A, 42.0)
        assert pump._servo_seed == {}
        assert self._start(pump, clock, DEV_A) == pytest.approx(0.0, abs=0.5)

    def test_a_capture_error_saves_the_seed(self):
        pump, clock = self._pump()
        pump.set_active_source(DEV_A)
        _run(pump, clock, 2.0)
        self._settle(pump._servo, 37.0)
        pump._capture_pcm.enodev = OSError(19, "No such device")
        pump._step()
        assert pump._servo.state == "hold"
        assert pump._servo_seed[DEV_A] == pytest.approx(37.0, abs=0.5)

    def test_a_short_transport_keeps_the_earlier_seed(self):
        pump, clock = self._pump()
        self._learn(pump, clock, DEV_A, 42.0)
        self._learn(pump, clock, DEV_A, 150.0, tracked_s=servo_mod.SEED_MIN_TRACK_S - 1)
        assert pump._servo_seed == {DEV_A: pytest.approx(42.0, abs=0.5)}

    def test_an_implausible_offset_is_not_remembered(self):
        pump, clock = self._pump()
        self._learn(pump, clock, DEV_A, 42.0)
        self._learn(pump, clock, DEV_A, servo_mod.SEED_MAX_PPM + 1)
        assert pump._servo_seed == {DEV_A: pytest.approx(42.0, abs=0.5)}

    def test_a_rate_follow_reopen_forgets_the_device(self):
        pump, clock = self._pump()
        self._learn(pump, clock, DEV_A, 42.0)
        pump.set_active_source(DEV_A, rate=48000)
        pump._step()
        assert DEV_A not in pump._servo_seed


class TestBlueAlsaCaptureDeviceName:
    def test_device_string_format(self):
        assert pump_mod.bluealsa_capture_device("AA:BB:CC:DD:EE:01") == \
            "bluealsa:DEV=AA:BB:CC:DD:EE:01,PROFILE=a2dp"


# ---------------------------------------------------------------------------
# Rate follow: non-44100 transports reopen both PCMs
# at the negotiated rate; capture-open failure falls back through 44100/48000.
# ---------------------------------------------------------------------------

class TestRateFollow:
    def test_non_default_rate_reopens_both_playback_and_capture(self):
        pump, fake, clock = _make_pump()
        pump.set_active_source(DEV_A, rate=48000)
        pump._step()
        capture = fake.captures()[-1]
        assert capture.rate_set == 48000
        original, new = fake.playbacks()
        assert original.closed is True
        assert new.rate_set == 48000
        assert pump._playback_pcm is new
        assert pump._geometry.rate == 48000 and pump._geometry.target_frames == 9600
        assert new.fill == 9600

    def test_reopen_returns_the_feed_to_waiting_and_drops_pending(self):
        pump, fake, clock = _make_pump()
        pump.set_active_source(DEV_A, rate=48000)
        pump._feed._pending += b"\x01\x00" * 1000
        pump._step()
        assert pump._feed.pending_frames == 0
        assert pump._feed.state == feed_mod.FEED_WAITING

    def test_default_rate_never_reopens_playback(self):
        pump, fake, _ = _make_pump()
        pump.set_active_source(DEV_A, rate=44100)
        pump._step()
        assert fake.playbacks()[0].closed is False
        assert len(fake.playbacks()) == 1

    def test_reopen_only_happens_once_per_transport_start(self):
        pump, fake, clock = _make_pump()
        pump.set_active_source(DEV_A, rate=48000)
        _run(pump, clock, 0.1)
        assert len(fake.playbacks()) == 2
        assert len(fake.captures()) == 1

    def test_capture_open_fails_at_wanted_rate_falls_back_to_44100(self):
        pump, fake, _ = _make_pump()
        real_open_capture = pump._open_capture

        def flaky_open_capture(alsaaudio, dev, rate):
            if rate == 96000:
                raise OSError("unsupported rate")
            return real_open_capture(alsaaudio, dev, rate)

        pump._open_capture = flaky_open_capture
        pump.set_active_source(DEV_A, rate=96000)
        pump._step()
        assert fake.captures()[-1].rate_set == 44100
        assert pump._playback_rate == 44100

    def test_capture_open_fails_at_44100_falls_back_to_48000(self):
        pump, fake, _ = _make_pump()
        real_open_capture = pump._open_capture

        def flaky_open_capture(alsaaudio, dev, rate):
            if rate in (96000, 44100):
                raise OSError("unsupported rate")
            return real_open_capture(alsaaudio, dev, rate)

        pump._open_capture = flaky_open_capture
        pump.set_active_source(DEV_A, rate=96000)
        pump._step()
        assert fake.captures()[-1].rate_set == 48000

    def test_all_fallback_rates_fail_holds_zeros(self):
        pump, fake, clock = _make_pump()
        fake.open_capture_should_fail = OSError("no such device")
        pump.set_active_source(DEV_A, rate=48000)
        _run(pump, clock, 0.3)
        playback = fake.playbacks()[0]
        assert not any(playback.written)
        assert playback.closed is False  # never reopened since capture never opened

    def test_a_retried_open_after_a_refused_rate_change_records_the_new_rate(self):
        pump, fake, clock = _retried_at_48000()
        assert pump.get_negotiated_rate() == 48000
        assert pump._playback_rate == 48000

    def test_the_same_source_again_after_a_retried_open_does_not_reopen_the_playback(self):
        pump, fake, clock = _retried_at_48000()
        pump.set_active_source(None)
        _run(pump, clock, 0.5)
        assert pump._capture_pcm is None
        pump.set_active_source(DEV_A, rate=48000)
        _run(pump, clock, 0.5)
        assert len(fake.captures()) == 2
        assert len(fake.playbacks()) == 3

    def test_a_44100_source_after_a_retried_48000_open_reopens_at_44100(self):
        pump, fake, clock = _retried_at_48000()
        pump.set_active_source(DEV_B, rate=44100)
        _run(pump, clock, 0.5)
        assert fake.captures()[-1].device == DEV_B
        assert fake.captures()[-1].rate_set == 44100
        assert len(fake.playbacks()) == 4
        assert fake.playbacks()[-1].rate_set == 44100
        assert pump.get_negotiated_rate() == 44100


# ---------------------------------------------------------------------------
# Configurable audio buffer: ring sizing from buffer_ms, the clamp, and
# set_buffer_ms()'s "takes effect on next reopen only" contract.
# ---------------------------------------------------------------------------

class TestComputePrefillPeriods:
    def test_200ms_at_44100hz_512_frame_periods_rounds_up_to_18(self):
        assert pump_mod.compute_prefill_periods(200, 44100, 512) == 18

    def test_200ms_at_48000hz_512_frame_periods_rounds_up_to_19(self):
        assert pump_mod.compute_prefill_periods(200, 48000, 512) == 19

    def test_100ms_at_44100hz_512_frame_periods(self):
        # 100 * 44100 / 1000 / 512 = 8.613... -> 9
        assert pump_mod.compute_prefill_periods(100, 44100, 512) == 9

    def test_500ms_at_48000hz_512_frame_periods(self):
        # 500 * 48000 / 1000 / 512 = 46.875 -> 47
        assert pump_mod.compute_prefill_periods(500, 48000, 512) == 47

    def test_exact_multiple_does_not_round_up_further(self):
        # 512000 frames worth -> exactly 1000 periods at 512 frames/period.
        assert pump_mod.compute_prefill_periods(1000, 512000, 512) == 1000


class TestPlaybackRing:
    def test_open_playback_requests_target_periods_plus_headroom(self):
        _, fake, _ = _make_pump(rate=44100, buffer_ms=200)
        assert fake.playbacks()[0].periods_requested == 18 + pump_mod.PLAYBACK_HEADROOM_PERIODS

    def test_open_playback_at_48000_requests_19_plus_headroom(self):
        _, fake, _ = _make_pump(rate=48000, buffer_ms=200)
        assert fake.playbacks()[0].periods_requested == 19 + pump_mod.PLAYBACK_HEADROOM_PERIODS

    def test_smaller_negotiated_ring_clamps_the_target(self, caplog):
        clock = FakeClock()
        fake = FakeAlsa(clock)
        fake.playback_periods_granted = 10
        pump = pump_mod.LoopbackPump(buffer_ms=200, alsaaudio_module=fake,
                                     clock=clock.monotonic, sleep=clock.sleep)
        with caplog.at_level(logging.INFO, logger="bluetooth_pump"):
            pump._open_playback(fake)
        assert pump._geometry.target_frames == 8 * 512
        assert fake.playbacks()[0].fill == 8 * 512
        assert any("clamped" in r.getMessage() for r in caplog.records)


class TestSetBufferMs:
    """The setting applies on the pump thread's next wake: the playback is
    reopened at the new size, the feed waits for audio again, and the servo
    is held with its integrator and the per-device seeds kept."""

    def test_set_buffer_ms_does_not_reopen_playback_on_the_callers_thread(self):
        pump, fake, _ = _make_pump()
        pump.set_buffer_ms(500)
        assert fake.playbacks()[0].closed is False
        assert len(fake.playbacks()) == 1

    def test_the_next_wake_reopens_at_the_new_size(self):
        pump, fake, _ = _make_pump()
        pump.set_buffer_ms(300)
        pump._step()
        original, new = fake.playbacks()
        assert original.closed is True
        assert pump._playback_pcm is new
        assert pump._geometry.target_frames == 13230 and new.fill == 13230
        assert pump.status()["target_ms"] == 300

    def test_an_unchanged_value_does_not_reopen(self):
        pump, fake, _ = _make_pump()
        pump.set_buffer_ms(pump._open_buffer_ms)
        pump._step()
        assert len(fake.playbacks()) == 1

    def test_a_change_while_playing_holds_the_servo_and_keeps_the_seeds(self):
        pump, fake, clock, _ = _servo_pump()
        fake.sources[DEV_A] = _streaming_source()
        pump.set_active_source(DEV_A)
        _run(pump, clock, 2.0)
        assert pump._servo.state == servo_mod.SERVO_TRACKING
        pump._servo._integrator = 42.0
        pump._servo_seed[DEV_B] = 17.0
        pump.set_buffer_ms(pump._open_buffer_ms + 50)
        pump._step()
        assert pump._servo.state == servo_mod.SERVO_HOLD
        assert pump._servo.integrator == 42.0
        assert pump._servo_seed == {DEV_B: 17.0}
        # The same wake read the source again: audio, behind a start-up window.
        assert pump._feed.catchup is not None and not pump._feed.catchup.after_stall
        _run(pump, clock, 2.0)
        assert pump._servo.state == servo_mod.SERVO_TRACKING
        assert pump._servo.integrator == pytest.approx(42.0, abs=0.5)

    def test_set_buffer_ms_takes_effect_on_next_rate_triggered_reopen(self):
        pump, fake, _ = _make_pump()
        pump.set_buffer_ms(500)
        pump.set_active_source(DEV_A, rate=48000)
        pump._step()
        new_playback = fake.playbacks()[-1]
        assert new_playback.periods_requested == 47 + pump_mod.PLAYBACK_HEADROOM_PERIODS
        assert pump._geometry.target_frames == 24000
        assert new_playback.fill == 24000

    def test_set_buffer_ms_thread_safe_read_back(self):
        pump, _, _ = _make_pump()
        pump.set_buffer_ms(350)
        assert pump._buffer_ms == 350


class TestGrantedParamVerification:
    """A loopback cable pinned by its other end grants different parameters
    than requested; the pump must refuse the open (pause, no writes) rather
    than write S16/44.1k-framed data through it."""

    def _make_blocked_pump(self, **grants):
        clock = FakeClock()
        fake = FakeAlsa(clock)
        for k, v in grants.items():
            setattr(fake, k, v)
        pump = pump_mod.LoopbackPump(alsaaudio_module=fake, buffer_ms=200, clock=clock.monotonic,
                                     sleep=clock.sleep)
        pump._open_playback(fake)
        return pump, fake, clock

    def test_rate_mismatch_refuses_open_and_closes_pcm(self):
        pump, fake, _ = self._make_blocked_pump(playback_grant_rate=48000)
        assert pump._playback_pcm is None
        assert not pump.holds_loopback()
        refused = fake.opened[0]
        assert refused.closed
        assert refused.write_calls == 0   # nothing written through a mismatched open

    def test_locked_out_false_before_any_open_attempt(self):
        # Only a *refused* open counts as locked out.
        pump = pump_mod.LoopbackPump(alsaaudio_module=FakeAlsa(FakeClock()))
        assert not pump.playback_locked_out()

    def test_locked_out_true_after_refused_open(self):
        pump, _, _ = self._make_blocked_pump(playback_grant_rate=48000)
        assert pump.playback_locked_out()

    def test_locked_out_false_once_healthy(self):
        pump, _, _ = self._make_blocked_pump(
            playback_grant_rate=44100, playback_grant_format_name="S16_LE",
        )
        assert not pump.playback_locked_out()

    def test_locked_out_clears_after_reopen_succeeds(self):
        pump, fake, clock = self._make_blocked_pump(playback_grant_rate=48000)
        assert pump.playback_locked_out()
        fake.playback_grant_rate = None
        pump._playback_retry_at = 0.0
        pump._step()
        assert not pump.playback_locked_out()

    def test_recovery_warning_fires_once_reopen_succeeds(self, caplog):
        """First success after a refused-open streak must emit exactly one
        WARNING summarizing the recovery -- production runs at WARN level,
        so the refusal warnings alone would otherwise show no evidence the
        loopback ever came back."""
        pump, fake, _ = self._make_blocked_pump(playback_grant_rate=48000)
        fake.playback_grant_rate = None
        pump._playback_retry_at = 0.0
        with caplog.at_level("WARNING", logger="root"):
            pump._step()
        assert not pump.playback_locked_out()
        recovered = [r for r in caplog.records if "recovered after" in r.getMessage()]
        assert len(recovered) == 1
        assert "bluetooth loopback playback open recovered after" in recovered[0].getMessage()

    def test_no_recovery_warning_when_open_succeeds_first_time(self, caplog):
        with caplog.at_level("WARNING", logger="root"):
            pump, _, _ = self._make_blocked_pump()
        assert pump._playback_pcm is not None
        assert not any("recovered after" in r.getMessage() for r in caplog.records)

    def test_format_mismatch_refuses_open(self):
        pump, _, _ = self._make_blocked_pump(playback_grant_format_name="S32_LE")
        assert pump._playback_pcm is None
        assert not pump.holds_loopback()

    def test_rate_within_tolerance_is_accepted(self):
        # snd-aloop reports timer-derived neighbours (e.g. 44099 for 44100).
        pump, _, _ = self._make_blocked_pump(playback_grant_rate=44099)
        assert pump.holds_loopback()

    def test_exact_grant_is_accepted(self):
        pump, _, _ = self._make_blocked_pump(
            playback_grant_rate=44100, playback_grant_format_name="S16_LE",
        )
        assert pump.holds_loopback()

    def test_setter_return_used_when_info_lacks_rate(self):
        # info() without rate/format: setrate()'s return still catches it.
        clock = FakeClock()
        fake = FakeAlsa(clock)
        fake.playback_grant_rate = 48000
        real_open = fake._open

        def _open(kind, mode, device, periods):
            pcm = real_open(kind, mode, device, periods)
            if kind == fake.PCM_PLAYBACK:
                real_info = pcm.info

                def _info_without_rate():
                    d = real_info()
                    d.pop("rate", None)
                    d.pop("format_name", None)
                    return d

                pcm.info = _info_without_rate  # type: ignore[method-assign]
            return pcm

        fake._open = _open  # type: ignore[method-assign]
        pump = pump_mod.LoopbackPump(alsaaudio_module=fake, clock=clock.monotonic,
                                     sleep=clock.sleep)
        assert pump._open_playback(fake) is None

    def test_setformat_return_used_when_info_lacks_format(self):
        clock = FakeClock()
        fake = FakeAlsa(clock)
        real_open = fake._open

        def _open(kind, mode, device, periods):
            pcm = real_open(kind, mode, device, periods)
            if kind == fake.PCM_PLAYBACK:
                real_info = pcm.info
                pcm.info = lambda: {k: v for k, v in real_info().items() if k != "format_name"}
                pcm.setformat = lambda f: "s32le"  # type: ignore[method-assign]
            return pcm

        fake._open = _open  # type: ignore[method-assign]
        pump = pump_mod.LoopbackPump(alsaaudio_module=fake, clock=clock.monotonic,
                                     sleep=clock.sleep)
        assert pump._open_playback(fake) is None

    def test_wakes_while_blocked_neither_write_nor_raise(self):
        pump, fake, clock = self._make_blocked_pump(playback_grant_rate=48000)
        pump._playback_retry_at = float("inf")
        pump.set_active_source(DEV_A)
        for _ in range(3):
            pump._step()
        assert all(p.write_calls == 0 for p in fake.playbacks())
        assert fake.captures() == []

    def test_reopen_succeeds_once_cable_frees_up(self):
        pump, fake, clock = self._make_blocked_pump(playback_grant_rate=48000)
        fake.playback_grant_rate = None
        pump._playback_retry_at = 0.0
        pump._step()
        assert pump.holds_loopback()
        assert fake.playbacks()[-1].fill == T

    def test_refused_reopen_is_retried_on_its_pace(self):
        pump, fake, clock = self._make_blocked_pump(playback_grant_rate=48000)
        opened = len(fake.opened)
        _run(pump, clock, pump_mod.PLAYBACK_PIN_RETRY_SECONDS - 0.1)
        assert len(fake.opened) == opened
        _run(pump, clock, 0.2)
        assert len(fake.opened) == opened + 1


PlaybackState = pump_mod.PlaybackState
PlaybackEvent = pump_mod.PlaybackEvent

# (state, event, expected next state), every pair.
PLAYBACK_TABLE = [
    (PlaybackState.CLOSED, PlaybackEvent.OPENED, PlaybackState.OPEN),
    (PlaybackState.CLOSED, PlaybackEvent.REFUSED, PlaybackState.LOCKED_OUT),
    (PlaybackState.CLOSED, PlaybackEvent.STOPPED, PlaybackState.CLOSED),
    (PlaybackState.OPEN, PlaybackEvent.OPENED, PlaybackState.OPEN),
    (PlaybackState.OPEN, PlaybackEvent.REFUSED, PlaybackState.LOCKED_OUT),
    (PlaybackState.OPEN, PlaybackEvent.STOPPED, PlaybackState.CLOSED),
    (PlaybackState.LOCKED_OUT, PlaybackEvent.OPENED, PlaybackState.OPEN),
    (PlaybackState.LOCKED_OUT, PlaybackEvent.REFUSED, PlaybackState.LOCKED_OUT),
    (PlaybackState.LOCKED_OUT, PlaybackEvent.STOPPED, PlaybackState.CLOSED),
]


class TestPlaybackState:
    def test_the_table_lists_every_pair(self):
        assert set(pump_mod._PLAYBACK_NEXT) == set(
            itertools.product(PlaybackState, PlaybackEvent))
        assert len(PLAYBACK_TABLE) == 9

    @pytest.mark.parametrize("state, event, expected", PLAYBACK_TABLE)
    def test_each_event_from_each_state(self, state, event, expected):
        pump = pump_mod.LoopbackPump(alsaaudio_module=FakeAlsa(FakeClock()))
        pump._playback_state = state
        pump._playback_pcm = object() if state is PlaybackState.OPEN else None
        pump._open_buffer_ms = 200
        pump._rate = 48000
        handle = object() if event is PlaybackEvent.OPENED else None
        pump._playback_event(event, handle, 250)
        assert pump._playback_state is expected
        assert pump.holds_loopback() == (expected is PlaybackState.OPEN)
        assert pump.playback_locked_out() == (expected is PlaybackState.LOCKED_OUT)
        if event is PlaybackEvent.OPENED:
            assert pump._playback_pcm is handle
            assert pump._playback_rate == 48000
            assert pump._open_buffer_ms == 250
        else:
            assert pump._playback_pcm is None
            assert pump._playback_rate == 44100
            assert pump._open_buffer_ms == 200

    def test_the_open_paths_send_the_events(self):
        clock = FakeClock()
        fake = FakeAlsa(clock)
        pump = pump_mod.LoopbackPump(alsaaudio_module=fake, buffer_ms=200,
                                     clock=clock.monotonic, sleep=clock.sleep)
        assert pump._playback_state is PlaybackState.CLOSED
        assert not pump.holds_loopback()
        assert not pump.playback_locked_out()

        fake.playback_grant_rate = 48000
        pump._open_playback(fake)
        assert pump._playback_state is PlaybackState.LOCKED_OUT
        assert pump.get_negotiated_rate() == 44100
        assert pump._open_buffer_ms is None

        clock.advance(pump_mod.PLAYBACK_PIN_RETRY_SECONDS)
        pump._step()
        assert pump._playback_state is PlaybackState.LOCKED_OUT
        assert len(fake.playbacks()) == 2

        fake.playback_grant_rate = None
        clock.advance(pump_mod.PLAYBACK_PIN_RETRY_SECONDS)
        pump._step()
        assert pump._playback_state is PlaybackState.OPEN
        assert pump._open_buffer_ms == 200

        pump.set_buffer_ms(300)
        pump._step()
        assert pump._playback_state is PlaybackState.OPEN
        assert pump._open_buffer_ms == 300
        assert len(fake.playbacks()) == 4

        fake.playback_grant_format_name = "S32_LE"
        pump.set_buffer_ms(400)
        pump._step()
        assert pump._playback_state is PlaybackState.LOCKED_OUT
        assert pump._open_buffer_ms == 300

        pump.stop()
        assert pump._playback_state is PlaybackState.CLOSED
        assert not pump.holds_loopback()
        assert not pump.playback_locked_out()


# ---------------------------------------------------------------------------
# The audio source machine: Off / Silent / Held / Live.
# ---------------------------------------------------------------------------

PAIRED = "AA:BB:CC:DD:EE:01"
OTHER = "AA:BB:CC:DD:EE:02"


class _SourcePump:
    def __init__(self):
        self.source = None
        self.rate = None
        self.sets = []

    def set_active_source(self, device, rate=None):
        self.sets.append((device, rate))
        self.source = device
        if rate:
            self.rate = rate

    def current_source(self):
        return self.source


def _source(paired=PAIRED):
    holder = {"mac": paired}
    machine = pump_mod.AudioSourceMachine(audio_mac=lambda: holder["mac"])
    pump = _SourcePump()
    machine.bind(pump)
    return machine, pump, holder


def _dev(mac):
    return pump_mod.bluealsa_capture_device(mac)


def _silent():
    return _source()


def _held():
    m, p, h = _source()
    m.handle(pump_mod.EV_TRANSPORT_ACTIVE, OTHER, 44100)
    return m, p, h


def _live():
    m, p, h = _source()
    m.handle(pump_mod.EV_TRANSPORT_ACTIVE, PAIRED, 44100)
    return m, p, h


SOURCE_SETUPS = {"silent": _silent, "held": _held, "live": _live}

# (setup, event, mac, next state, expected pump source afterwards)
SOURCE_ROWS = [
    ("silent", pump_mod.EV_TRANSPORT_ACTIVE, PAIRED, pump_mod.SOURCE_LIVE, _dev(PAIRED)),
    ("silent", pump_mod.EV_TRANSPORT_ACTIVE, OTHER, pump_mod.SOURCE_HELD, None),
    ("held", pump_mod.EV_ADOPT, OTHER, pump_mod.SOURCE_HELD, None),
    ("held", pump_mod.EV_TRANSPORT_IDLE, OTHER, pump_mod.SOURCE_SILENT, None),
    ("held", pump_mod.EV_TRANSPORT_REMOVED, OTHER, pump_mod.SOURCE_SILENT, None),
    ("held", pump_mod.EV_TRANSPORT_ACTIVE, PAIRED, pump_mod.SOURCE_LIVE, _dev(PAIRED)),
    ("live", pump_mod.EV_TRANSPORT_IDLE, PAIRED, pump_mod.SOURCE_SILENT, None),
    ("live", pump_mod.EV_TRANSPORT_REMOVED, PAIRED, pump_mod.SOURCE_SILENT, None),
    ("live", pump_mod.EV_TRANSPORT_ACTIVE, OTHER, pump_mod.SOURCE_LIVE, _dev(PAIRED)),
    # Its transport is still up until the forgotten device is removed.
    ("live", pump_mod.EV_FORGET, None, pump_mod.SOURCE_HELD, None),
    ("live", pump_mod.EV_PUMP_STOP, None, pump_mod.SOURCE_OFF, _dev(PAIRED)),
    ("silent", pump_mod.EV_PUMP_STOP, None, pump_mod.SOURCE_OFF, None),
]


@pytest.mark.parametrize("setup,event,mac,next_state,source", SOURCE_ROWS,
                         ids=[f"{r[0]}-{r[1]}-{i}" for i, r in enumerate(SOURCE_ROWS)])
def test_source_row(setup, event, mac, next_state, source):
    m, pump, _ = SOURCE_SETUPS[setup]()
    m.handle(event, mac)
    assert m.state == next_state
    assert pump.source == source


class TestAudioSourceMachine:
    def test_off_until_the_pump_is_bound(self):
        m = pump_mod.AudioSourceMachine(audio_mac=lambda: PAIRED)
        assert m.state == pump_mod.SOURCE_OFF
        m.handle(pump_mod.EV_TRANSPORT_ACTIVE, PAIRED, 44100)
        assert m.state == pump_mod.SOURCE_OFF

    def test_held_zero_fills_while_its_transport_is_active(self):
        m, pump, _ = _held()
        assert pump.sets == []
        assert m.held_mac == OTHER

    def test_adopt_releases_the_hold_at_once_with_the_transport_rate(self):
        m, pump, holder = _source(paired=None)
        m.handle(pump_mod.EV_TRANSPORT_ACTIVE, OTHER, 48000)
        holder["mac"] = OTHER
        m.handle(pump_mod.EV_ADOPT, OTHER)
        assert m.state == pump_mod.SOURCE_LIVE
        assert pump.sets == [(_dev(OTHER), 48000)]
        assert m.held_mac is None

    def test_adopt_switches_from_the_old_paired_device(self):
        m, pump, holder = _live()
        m.handle(pump_mod.EV_TRANSPORT_ACTIVE, OTHER, 48000)
        holder["mac"] = OTHER
        m.handle(pump_mod.EV_ADOPT, OTHER)
        assert pump.source == _dev(OTHER)
        m.handle(pump_mod.EV_TRANSPORT_REMOVED, PAIRED)
        assert m.state == pump_mod.SOURCE_LIVE and pump.source == _dev(OTHER)

    def test_re_attach_when_the_pump_lost_its_source(self):
        m, pump, _ = _live()
        pump.source = None                      # cleared behind the machine's back
        m.handle(pump_mod.EV_TRANSPORT_ACTIVE, PAIRED)
        assert pump.source == _dev(PAIRED)
        assert len(pump.sets) == 2

    def test_no_re_arm_while_already_feeding_from_the_paired_device(self):
        m, pump, _ = _live()
        m.handle(pump_mod.EV_TRANSPORT_ACTIVE, PAIRED)
        assert len(pump.sets) == 1

    def test_live_falls_back_to_held_when_another_transport_is_still_up(self):
        m, pump, _ = _live()
        m.handle(pump_mod.EV_TRANSPORT_ACTIVE, OTHER)
        m.handle(pump_mod.EV_TRANSPORT_IDLE, PAIRED)
        assert m.state == pump_mod.SOURCE_HELD and m.held_mac == OTHER

    def test_another_transport_going_idle_leaves_live_alone(self):
        m, pump, _ = _live()
        m.handle(pump_mod.EV_TRANSPORT_ACTIVE, OTHER)
        m.handle(pump_mod.EV_TRANSPORT_IDLE, OTHER)
        assert m.state == pump_mod.SOURCE_LIVE and pump.source == _dev(PAIRED)

    def test_forget_leaves_the_old_transport_held(self):
        m, pump, holder = _live()
        holder["mac"] = None
        m.handle(pump_mod.EV_FORGET)
        assert m.state == pump_mod.SOURCE_HELD and pump.source is None

    def test_current_source_reports_what_was_set(self):
        pump, _, _ = _make_pump()
        assert pump.current_source() is None
        pump.set_active_source(_dev(PAIRED))
        assert pump.current_source() == _dev(PAIRED)
