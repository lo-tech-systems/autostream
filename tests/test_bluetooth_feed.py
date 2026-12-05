"""Tests for the Bluetooth feed machine (platform/bluetooth_feed.py).

The machine is pure: most tests hand it observations directly; the timing
tests wire it to the simulated aloop ring and capture in _bluetooth_ring.
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform", REPO_ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import bluetooth_feed as fm  # noqa: E402
from _bluetooth_ring import FeedRig, frame_values, scripted, steady  # noqa: E402

RING = 22 * 512
G = fm.Geometry.from_open({"buffer_size": RING}, 200, 44100, 512, 2)
T, R, P, FADE = G.target_frames, G.reserve_frames, G.period_frames, G.fade_frames
FB = 4


def audio(frames: int, value: int = 1000) -> bytes:
    return value.to_bytes(2, "little", signed=True) * 2 * frames


def counted(frames: int, start: int = 1) -> bytes:
    out = bytearray()
    for i in range(frames):
        out += ((start + i) % 30000 + 1).to_bytes(2, "little", signed=True) * 2
    return bytes(out)


def obs(now=1.0, *, wanted=True, cap=True, ring=T, data=b"", xrun=False,
        overrun=False, error=None):
    return fm.Observation(now=now, source_wanted=wanted, capture_open=cap,
                          ring_level=ring, xrun=xrun, data=data, overrun=overrun,
                          capture_error=error)


def step(m, o, accept=True):
    """One wake: the write is accepted in full (or not at all)."""
    plan = m.step(o)
    if plan.write:
        m.written(len(plan.write) // FB if accept else 0, plan.write_is_pending)
    return plan


def waiting():
    m = fm.FeedMachine(G)
    step(m, obs(0.0, cap=False))
    return m


def in_audio(value=1000):
    """In AUDIO with the start-up catch-up window closed (nothing to cut)."""
    m = waiting()
    step(m, obs(0.01, data=audio(P, value)))
    step(m, obs(0.02, data=audio(P, value)))
    step(m, obs(0.02 + fm.CATCHUP_SETTLE_S))
    assert m.catchup is None
    return m


def stalled():
    m = in_audio()
    step(m, obs(0.3, ring=R))
    return m


SETUPS = {"idle": lambda: fm.FeedMachine(G), "waiting": waiting, "audio": in_audio,
          "stalled": stalled}


class TestGeometry:
    def test_44100(self):
        assert (T, R, FADE, G.ring_frames, G.pending_max_frames) == (8820, 1536, 221, 11264, 88200)
        assert not G.target_clamped

    def test_48000(self):
        g = fm.Geometry.from_open({"buffer_size": 23 * 512}, 200, 48000, 512, 2)
        assert (g.target_frames, g.reserve_frames, g.fade_frames, g.pending_max_frames) == \
            (9600, 1536, 240, 96000)

    def test_small_ring_clamps_the_target(self):
        g = fm.Geometry.from_open({"buffer_size": 10 * 512}, 200, 44100, 512, 2)
        assert g.target_frames == 8 * 512
        assert g.target_clamped

    def test_missing_buffer_size_assumes_the_request(self):
        g = fm.Geometry.from_open({}, 200, 44100, 512, 2)
        assert g.ring_frames == RING and g.target_frames == T


# (setup, observation, next state, servo action, closes capture, opens capture)
ROWS = [
    ("idle", obs(cap=False, wanted=False, ring=8000), "idle", None, False, False),
    ("idle", obs(cap=False), "waiting", fm.SERVO_RESET, False, True),
    ("waiting", obs(cap=False), "waiting", None, False, True),
    ("waiting", obs(), "waiting", None, False, False),
    ("waiting", obs(data=audio(P)), "audio", fm.SERVO_HOLD, False, False),
    ("audio", obs(data=audio(P)), "audio", fm.SERVO_SAMPLE, False, False),
    ("audio", obs(), "audio", fm.SERVO_SAMPLE, False, False),
    ("audio", obs(ring=R), "stalled", fm.SERVO_HOLD, False, False),
    ("stalled", obs(ring=T - 400), "stalled", None, False, False),
    ("stalled", obs(data=audio(P)), "audio", fm.SERVO_HOLD, False, False),
    ("waiting", obs(wanted=False), "idle", fm.SERVO_RESET, True, False),
    ("audio", obs(wanted=False), "idle", fm.SERVO_RESET, True, False),
    ("stalled", obs(wanted=False), "idle", fm.SERVO_RESET, True, False),
    ("idle", obs(wanted=False, cap=False, xrun=True), "idle", None, False, False),
    ("waiting", obs(xrun=True), "waiting", None, False, False),
    ("audio", obs(xrun=True, data=audio(P)), "stalled", fm.SERVO_HOLD, False, False),
    ("stalled", obs(xrun=True), "stalled", fm.SERVO_HOLD, False, False),
    ("waiting", obs(error="ENODEV"), "waiting", fm.SERVO_HOLD, True, False),
    ("audio", obs(error="ENODEV", data=audio(P)), "waiting", fm.SERVO_HOLD, True, False),
    ("stalled", obs(error="ENODEV"), "waiting", fm.SERVO_HOLD, True, False),
]


@pytest.mark.parametrize("setup,o,state,servo,closes,opens", ROWS,
                         ids=[f"{r[0]}-{i}" for i, r in enumerate(ROWS)])
def test_feed_row(setup, o, state, servo, closes, opens):
    m = SETUPS[setup]()
    plan = m.step(o)
    assert m.state == state
    assert plan.servo_action == servo
    assert plan.close_capture is closes
    assert plan.open_capture is opens
    if o.xrun or o.capture_error or not o.source_wanted:
        assert m.pending_frames == 0


class TestZeroTopUps:
    @pytest.mark.parametrize("ring,frames", [(8000, T - 8000), (T, 0), (T + 900, 0), (0, T)])
    def test_zeros_fill_to_the_target_never_more(self, ring, frames):
        m = fm.FeedMachine(G)
        plan = m.step(obs(wanted=False, cap=False, ring=ring))
        assert len(plan.write) == frames * FB
        assert not any(plan.write)

    def test_held_level_stays_within_a_period_of_the_target(self):
        rig = FeedRig(fm, source_at=99.0, stale_frames=300, jitter_s=0.004)
        for _ in range(300):
            rig.wake()
            assert T - P <= rig.ring.fill <= T


class TestStall:
    def test_stall_writes_exactly_the_shortfall_from_the_last_accepted_frame(self):
        m = in_audio(value=1000)
        step(m, obs(0.25, data=audio(P, 2000)))       # accepted: last frame 2000
        plan = m.step(obs(0.26, ring=T + 2000, data=audio(P, 3000)))
        m.written(0, plan.write_is_pending)            # 3000 never reached the ring
        m.discard_pending()
        plan = m.step(obs(0.4, ring=1400))
        assert m.state == fm.FEED_STALLED and m.stalls == 1
        assert len(plan.write) == (T - 1400) * FB
        values = frame_values(plan.write)
        assert values[0] == 2000
        assert values[FADE - 1] > 0 and values[FADE] == 0
        assert all(v == 0 for v in values[FADE:])
        assert all(a >= b for a, b in zip(values, values[1:]))

    def test_triggers_once(self):
        m = in_audio()
        step(m, obs(0.4, ring=R))
        plan = m.step(obs(0.41, ring=R - 200))
        assert m.stalls == 1 and plan.event == fm.EV_TICK

    def test_level_is_the_target_after_the_stall(self):
        m = in_audio()
        plan = m.step(obs(0.4, ring=1000))
        assert 1000 + len(plan.write) // FB == T

    # The first chunk lands on top of the zeros held at the target, so this
    # steady source runs one chunk above it: 177 ms of tolerance, not 165.
    @pytest.mark.parametrize("gap_ms,stalls", [(50, 0), (100, 0), (160, 0), (185, 1)])
    def test_lateness_below_the_tolerance_inserts_nothing(self, gap_ms, stalls):
        period_s = P / 44100.0
        before = steady(0.2, 3.0, period_s, P)
        after = steady(3.0 + gap_ms / 1000.0, 5.0, period_s, P)
        rig = FeedRig(fm, source=scripted(before + after), jitter_s=0.0)
        rig.run_until(5.0)
        assert rig.feed.stalls == stalls
        assert rig.feed.underruns == 0 and rig.ring.xruns == 0


class TestRampOutBlock:
    @pytest.mark.parametrize("ring", [T, T + 500, T - 100])
    def test_at_or_near_the_target_it_is_one_fade(self, ring):
        m = in_audio(value=4000)
        plan = m.step(obs(1.0, wanted=False, ring=ring))
        frames = len(plan.write) // FB
        assert frames == FADE
        values = frame_values(plan.write)
        assert values[0] == 4000 and values[-1] > 0
        assert values[-1] <= 4000 // FADE + 1


class TestFadeMemory:
    def test_partial_write_remembers_the_accepted_frame(self):
        m = in_audio()
        plan = m.step(obs(0.3, data=audio(10, 111) + audio(10, 222)))
        m.written(10, plan.write_is_pending)
        assert m.fader.last_frame == (111, 111)
        assert m.pending_frames == 10

    def test_zero_frame_write_keeps_the_previous_value(self):
        m = in_audio(value=555)
        plan = m.step(obs(0.3, data=audio(10, 777)))
        m.written(0, plan.write_is_pending)
        assert m.fader.last_frame == (555, 555)

    def test_zero_block_never_trims_pending_but_is_remembered(self):
        m = in_audio(value=555)
        plan = m.step(obs(0.3, ring=RING, data=audio(5 * P, 9)))
        m.written(0, True)
        held = m.pending_frames
        m._last_write = bytes(100 * FB)
        m.written(100, False)
        assert m.pending_frames == held
        assert m.fader.last_frame == (0, 0)


class TestResume:
    def test_fade_in_starts_at_zero_and_reaches_unity_at_the_fade(self):
        m = stalled()
        plan = m.step(obs(1.0, data=audio(P, 3000)))
        values = frame_values(plan.write)
        assert values[0] == 0
        assert values[FADE] == 3000 and values[FADE - 1] < 3000
        assert all(a <= b for a, b in zip(values[:FADE + 1], values[1:FADE + 1]))

    def test_short_first_chunk_continues_the_ramp(self):
        m = stalled()
        first = frame_values(step(m, obs(1.0, data=audio(100, 3000))).write)
        second = frame_values(step(m, obs(1.01, ring=T, data=audio(200, 3000))).write)
        ramp = first + second
        assert ramp[0] == 0 and ramp[FADE] == 3000
        assert all(a <= b for a, b in zip(ramp, ramp[1:]))

    def test_resume_figures_and_meter(self, caplog):
        m = in_audio()
        step(m, obs(1.0, ring=R))
        plan = step(m, obs(3.5, data=audio(P)))
        assert m.audio_since == 3.5
        assert any("resumed after 2.5 s" in (msg % args) for _, msg, args in plan.log)
        step(m, obs(4.0, data=audio(P)))
        plan = step(m, obs(4.6))
        delivery = [msg % args for _, msg, args in plan.log if "resume delivery" in msg]
        assert delivery == ["bluetooth pump: resume delivery: 23 ms of audio in the first 1100 ms"]


class TestFirstFrameAfterEveryResumePath:
    def _first(self, m, now):
        plan = m.step(obs(now, data=audio(P, 5000)))
        return frame_values(plan.write)[0]

    def test_source_set_then_first_data(self):
        assert self._first(waiting(), 0.5) == 0

    def test_level_low_then_resume(self):
        assert self._first(stalled(), 0.5) == 0

    def test_xrun_in_audio_then_data(self):
        m = in_audio()
        step(m, obs(0.3, xrun=True, ring=None))
        assert self._first(m, 0.5) == 0

    def test_capture_error_then_reopen_and_data(self):
        m = in_audio()
        step(m, obs(0.3, error="ENODEV"))
        plan = step(m, obs(0.4, cap=False))
        assert plan.open_capture
        assert self._first(m, 0.9) == 0


class TestSleepPlan:
    HALF = P / 44100.0 / 2

    @pytest.mark.parametrize("setup", ["idle", "waiting", "stalled"])
    def test_one_period_outside_audio(self, setup):
        m = SETUPS[setup]()
        plan = m.step(obs(5.0, wanted=setup != "idle", ring=R))
        assert plan.sleep_s == pytest.approx(2 * self.HALF)

    def test_audio_sleeps_a_period_with_room(self):
        assert in_audio().step(obs(1.0, ring=R + 2 * P)).sleep_s == pytest.approx(2 * self.HALF)

    def test_audio_sleeps_half_a_period_near_the_reserve(self):
        assert in_audio().step(obs(1.0, ring=R + 2 * P - 1)).sleep_s == pytest.approx(self.HALF)

    @pytest.mark.parametrize("seed", range(12))
    def test_a_source_that_stops_dead_never_underruns_before_the_stall(self, seed):
        period_s = P / 44100.0
        rig = FeedRig(fm, source=scripted(steady(0.2, 2.0 + seed * 0.0037, period_s, P)),
                      jitter_s=0.008, seed=seed)
        rig.run_until(3.5)
        assert rig.feed.stalls == 1
        assert rig.feed.underruns == 0 and rig.ring.xruns == 0


class TestTransitions:
    def test_source_cleared_in_audio_with_pending(self):
        m = in_audio(value=700)
        step(m, obs(0.3, ring=RING, data=audio(4 * P)), accept=False)
        assert m.pending_frames > 0
        plan = m.step(obs(0.4, wanted=False, ring=5000))
        assert m.pending_frames == 0
        assert len(plan.write) // FB == T - 5000
        assert frame_values(plan.write)[0] == 700
        assert plan.close_capture and m.state == fm.FEED_IDLE

    def test_xrun_in_audio_refills_with_plain_zeros(self, caplog):
        m = in_audio()
        step(m, obs(0.3, ring=RING, data=audio(4 * P)), accept=False)
        plan = m.step(obs(0.4, xrun=True, ring=None))
        assert m.pending_frames == 0
        assert len(plan.write) == T * FB and not any(plan.write)
        assert m.underruns == 1 and m.state == fm.FEED_STALLED and m.fader.armed
        assert [lvl for lvl, _, _ in plan.log] == [logging.WARNING]
        assert m.status()["level_ms"] is None

    @pytest.mark.parametrize("setup", ["idle", "waiting"])
    def test_xrun_before_audio_counts_as_an_open_xrun(self, setup):
        m = SETUPS[setup]()
        plan = m.step(obs(0.5, wanted=setup != "idle", xrun=True, ring=None))
        assert m.open_xruns == 1 and m.underruns == 0
        assert len(plan.write) == T * FB
        assert all(lvl == logging.DEBUG for lvl, _, _ in plan.log)

    def test_capture_error_in_audio(self):
        m = in_audio(value=900)
        plan = m.step(obs(0.3, ring=4000, error="ENODEV", data=audio(P)))
        assert m.pending_frames == 0 and m.state == fm.FEED_WAITING
        assert len(plan.write) // FB == T - 4000
        assert frame_values(plan.write)[0] == 900
        assert plan.close_capture and m.fader.armed

    def test_capture_overrun_is_counted_and_the_next_chunk_faded(self):
        m = in_audio(value=1000)
        step(m, obs(0.3, data=audio(P), overrun=True))
        assert m.capture_overruns == 1 and m.state == fm.FEED_AUDIO
        plan = m.step(obs(0.31, data=audio(P, 1000)))
        assert frame_values(plan.write)[0] == 0

    def test_an_overrun_on_a_wake_without_data_still_fades_the_next_chunk(self):
        m = in_audio(value=1000)
        plan = step(m, obs(0.3, overrun=True))
        assert plan.event == fm.EV_TICK and m.capture_overruns == 1
        plan = m.step(obs(0.31, data=audio(P, 1000)))
        assert frame_values(plan.write)[0] == 0


class TestCatchup:
    """The window after a stall or at start: the ring stops at the target
    plus one period, a surplus waits in pending and is cut once, from the
    mean level since the peak, once the level has settled."""

    MARGIN = fm.CATCHUP_MARGIN_PERIODS * P

    def _resumed(self, frames, at=0.4):
        """Stalled, then *frames* of audio arrive at once with the ring at
        the target (where the stall refill left it)."""
        m = stalled()
        plan = step(m, obs(at, ring=T, data=counted(frames)))
        return m, plan

    def _wake(self, m, now, ring=None):
        return step(m, obs(now, ring=T + self.MARGIN if ring is None else ring))

    def test_a_backlog_after_a_stall_is_cut_once_from_the_head(self, caplog):
        m, plan = self._resumed(4000)
        assert m.catchup is not None and plan.servo_action == fm.SERVO_HOLD
        # The ring was let fill only to the target plus the margin (and the
        # one period of slack the ring reading needs).
        assert len(plan.write) // FB == self.MARGIN + P
        held = [self._wake(m, t) for t in (0.5, 0.6)]
        assert all(p.servo_action == fm.SERVO_HOLD for p in held)
        assert all(len(p.write) // FB <= P for p in held)
        pending_before = m.pending_frames
        closing = self._wake(m, 0.4 + fm.CATCHUP_SETTLE_S + 0.01)
        assert m.catchup is None and closing.servo_action == fm.SERVO_START
        assert m.late_drops == 1
        cut = m.late_dropped_frames
        assert 0 < cut <= pending_before
        # What is left is the join's ramp and at most one wake's write.
        assert m.pending_frames <= FADE + P
        assert any("caught up after the gap" in msg for _, msg, _ in closing.log)
        assert self._wake(m, 1.0).servo_action == fm.SERVO_SAMPLE

    def test_no_backlog_cuts_nothing(self):
        m, _ = self._resumed(P)
        for t in (0.5, 0.9, 1.45):
            step(m, obs(t, ring=T, data=audio(P)))
        assert m.catchup is None
        assert m.late_drops == 0 and m.late_dropped_frames == 0

    def test_ordinary_early_packets_are_not_cut(self):
        # The level jumps a few periods above the target and falls back:
        # the low since the peak is back at the target, so nothing is cut.
        m, _ = self._resumed(4 * P)
        for t, ring in ((0.45, T + P), (0.5, T), (0.6, T), (1.0, T), (1.45, T)):
            self._wake(m, t, ring=ring)
        assert m.catchup is None and m.late_drops == 0

    def test_a_second_stall_inside_the_window_cancels_it(self):
        m, _ = self._resumed(4000)
        self._wake(m, 0.45)
        m.discard_pending()
        plan = step(m, obs(0.5, ring=R))
        assert plan.state == fm.FEED_STALLED and m.catchup is None
        assert m.late_drops == 0

    def test_the_window_closes_when_it_runs_out(self):
        m, _ = self._resumed(P)
        t, level = 0.4, T + P
        while m.catchup is not None:
            t += 0.2
            level += 50  # still rising: the settle rule never closes it
            step(m, obs(t, ring=level, data=audio(1)))
        assert t == pytest.approx(0.4 + fm.CATCHUP_WINDOW_S, abs=0.21)

    @pytest.mark.parametrize("event", [
        dict(xrun=True), dict(error="ENODEV"), dict(wanted=False),
    ])
    def test_lifecycle_events_cancel_the_window(self, event):
        m, _ = self._resumed(4000)
        step(m, obs(0.45, **event))
        assert m.catchup is None

    def test_retarget_cancels_the_window(self):
        m, _ = self._resumed(4000)
        m.retarget(G)
        assert m.catchup is None and m.state == fm.FEED_WAITING

    def test_a_start_up_burst_is_cut_and_logged_at_debug(self):
        m = waiting()
        plan = step(m, obs(0.1, data=counted(6000)))
        assert m.catchup is not None and not m.catchup.after_stall
        assert plan.servo_action == fm.SERVO_HOLD
        closing = self._wake(m, 0.1 + fm.CATCHUP_SETTLE_S + 0.01)
        assert m.late_drops == 1 and closing.servo_action == fm.SERVO_START
        assert any(lvl == logging.DEBUG and "start-up backlog" in msg
                   for lvl, msg, _ in closing.log)

    def test_the_cut_is_counted_in_the_status(self):
        m, _ = self._resumed(4000)
        self._wake(m, 1.45)
        assert m.status()["late_drops"] == 1
        assert m.status()["late_dropped_ms"] == round(m.late_dropped_frames * 1000 / 44100)


class TestPendingCap:
    def test_a_backlog_past_the_cap_is_cut_to_half_with_a_faded_join(self):
        m = in_audio(value=1200)
        data = counted(int(2.5 * 44100))
        plan = m.step(obs(0.3, ring=RING, data=data))
        assert m.backlog_skips == 1
        assert m.pending_frames == 44100 + FADE
        head = frame_values(bytes(m._pending[:2 * FADE * FB]))
        assert head[0] == 1200 and head[FADE - 1] > 0
        assert head[FADE] == 0
        assert all(a <= b for a, b in zip(head[FADE:2 * FADE - 1], head[FADE + 1:2 * FADE]))
        assert bytes(m._pending[-FB:]) == data[-FB:]
        assert m.status()["backlog_ms"] == round((44100 + FADE) * 1000 / 44100)
        assert any("oldest audio cut" in msg for _, msg, _ in plan.log)


class TestLogging:
    def test_stall_and_resume_pairs_are_info_then_debug_within_30_s(self):
        m = in_audio()
        levels = []
        for t in (1.0, 5.0, 40.0):
            p1 = step(m, obs(t, ring=R))
            p2 = step(m, obs(t + 1, data=audio(P)))
            levels.append([lvl for lvl, msg, _ in p1.log + p2.log
                           if "stalled" in msg or "resumed" in msg])
        assert levels == [[logging.INFO] * 2, [logging.DEBUG] * 2, [logging.INFO] * 2]

    def test_underrun_warning_is_throttled(self):
        m = in_audio()
        warned = []
        for t in (1.0, 2.0, 40.0):
            plan = m.step(obs(t, xrun=True, ring=None))
            warned.append(any(lvl == logging.WARNING for lvl, _, _ in plan.log))
            step(m, obs(t + 0.1, data=audio(P)))
        assert warned == [True, False, True] and m.underruns == 3

    def test_capture_started_is_info(self):
        m = fm.FeedMachine(G)
        step(m, obs(1.0, cap=False))
        step(m, obs(1.1))
        plan = step(m, obs(1.4, data=audio(P)))
        assert [(lvl, msg % args) for lvl, msg, args in plan.log] == \
            [(logging.INFO, "bluetooth pump: capture started 300 ms after open")]

    def test_backlog_line_is_debug_once_a_minute(self):
        m = in_audio()
        seen = []
        for i in range(10):
            plan = m.step(obs(1.0 + i * 10, ring=RING, data=audio(6000)))
            m.written(0, True)
            seen += [msg % args for _, msg, args in plan.log if "source backlog" in msg]
        assert len(seen) == 2
        assert "the rate servo is trimming it" in seen[0]


class TestStatus:
    def test_status_keys(self):
        st = stalled().status()
        assert set(st) == {"feed", "level_ms", "target_ms", "backlog_ms", "stalls", "underruns",
                           "open_xruns", "capture_overruns", "backlog_skips", "late_drops",
                           "late_dropped_ms", "stalled_for_ms"}
        assert st["feed"] == "stalled" and st["target_ms"] == 200 and st["stalls"] == 1
        assert st["stalled_for_ms"] == 0

    def test_status_is_built_from_the_snapshot_taken_then(self):
        m = stalled()
        snap = m.snapshot()
        m.stalls += 1
        assert fm.status_from_snapshot(snap)["stalls"] == 1
        assert m.status()["stalls"] == 2
