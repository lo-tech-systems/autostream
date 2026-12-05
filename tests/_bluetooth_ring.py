"""Shared fakes for the Bluetooth pump, feed and servo tests: a simulated
clock (also the daemon tests' clock), an snd-aloop playback ring driven
by a jiffies period timer, a BlueALSA capture fed by a scripted or
modelled source, and a recording rate shift control.

The playback ring follows aloop: the pointer moves by a whole period each
time the period timer fires, and the timer fires on a 4 ms jiffy grid, so
consecutive firings are 8, 12 or 16 ms apart for 512-frame periods at
44.1 kHz. The cable's rate follows the rate shift value it is given.
"""
from __future__ import annotations

import errno
import math
import random
from typing import Iterable, Optional

PCM_STATE_PREPARED = 2
PCM_STATE_RUNNING = 3
PCM_STATE_XRUN = 4

JIFFY_S = 0.004
BYTES_PER_FRAME = 4  # stereo S16_LE


class FakeClock:
    """Simulated monotonic time. ``sleep`` advances it (plus an optional
    wake jitter, uniform 0 to ``jitter_s``) and moves every attached
    device up to the new time."""

    def __init__(self, start: float = 100.0, jitter_s: float = 0.0, seed: int = 1) -> None:
        self.now = start
        self.jitter_s = jitter_s
        self._rng = random.Random(seed)
        self._devices: list = []

    def attach(self, device) -> None:
        self._devices.append(device)

    def monotonic(self) -> float:
        return self.now

    def __call__(self) -> float:
        """The time now, so the clock can stand in for ``time.monotonic``."""
        return self.now

    def sleep(self, seconds: float) -> None:
        extra = self._rng.uniform(0.0, self.jitter_s) if self.jitter_s else 0.0
        self.advance(seconds + extra)

    def advance(self, seconds: float) -> None:
        self.now += max(0.0, seconds)
        for device in self._devices:
            device.advance_to(self.now)


class FakeRateShift:
    """Records writes; ``fail_open`` / ``fail_writes`` make it refuse."""

    class Unavailable(RuntimeError):
        pass

    def __init__(self, playback_device: str = "hw:CARD=ASBT,DEV=0", value: int = 100000) -> None:
        self.playback_device = playback_device
        self.value = value
        self.writes: list[int] = []
        self.reads = 0
        self.opened = False
        self.closed = False
        self.fail_open: Optional[Exception] = None
        self.fail_writes = 0

    def open(self) -> None:
        if self.fail_open is not None:
            raise self.fail_open
        self.opened = True

    def read(self) -> int:
        self.reads += 1
        return self.value

    def write(self, value: int) -> None:
        if self.fail_writes:
            self.fail_writes -= 1
            raise self.Unavailable("write refused")
        self.writes.append(value)
        self.value = value

    def close(self) -> None:
        self.closed = True


class _PcmParams:
    """pyalsaaudio's parameter setters, recorded. ``granted_rate`` and
    ``granted_format_name`` stand for a device that grants something other
    than what was asked (a loopback cable pinned by its other end)."""

    granted_rate: Optional[int] = None
    granted_format_name: Optional[str] = None
    channels_set = None
    rate_set = None
    format_set = None
    periodsize_set = None

    def setchannels(self, n):
        self.channels_set = n

    def setrate(self, r):
        self.rate_set = r
        if hasattr(self, "rate") and self.granted_rate is None:
            self.rate = r
        return self.granted_rate

    def setformat(self, f):
        self.format_set = f

    def setperiodsize(self, p):
        self.periodsize_set = p


class FakePlaybackPcm(_PcmParams):
    """The loopback playback end. ``record`` keeps every accepted byte
    (short tests); long simulations count frames only."""

    def __init__(self, clock: FakeClock, *, periods: int, periodsize: int = 512,
                 rate: int = 44100, channels: int = 2, record: bool = True,
                 rate_shift: Optional[FakeRateShift] = None, stale_frames: int = 0) -> None:
        self.clock = clock
        self.periods = periods
        self.periodsize = periodsize
        self.rate = rate
        self.channels = channels
        self.buffer_size = periods * periodsize
        self.record = record
        self.rate_shift = rate_shift
        self.stale_frames = stale_frames
        self.appl = 0
        self.hw = 0
        self._state = PCM_STATE_PREPARED
        self._due: Optional[float] = None
        self._next_fire: Optional[float] = None
        self.written = bytearray()
        self.write_calls = 0
        self.consumed = 0
        self.xruns = 0
        self.closed = False
        clock.attach(self)

    # -- the cable --

    def _period_s(self) -> float:
        value = self.rate_shift.value if self.rate_shift is not None else 100000
        return self.periodsize / (self.rate * 100000.0 / value)

    def _schedule(self) -> None:
        self._due += self._period_s()
        self._next_fire = math.ceil(self._due / JIFFY_S - 1e-9) * JIFFY_S

    def advance_to(self, now: float) -> None:
        while self._state == PCM_STATE_RUNNING and self._next_fire is not None \
                and self._next_fire <= now:
            fill = self.appl - self.hw
            if fill <= self.periodsize:
                self.consumed += fill
                self.hw = self.appl
                self._state = PCM_STATE_XRUN
                self.xruns += 1
                self._next_fire = None
                return
            self.hw += self.periodsize
            self.consumed += self.periodsize
            self._schedule()

    # -- pyalsaaudio surface --

    def state(self) -> int:
        return self._state

    def htimestamp(self):
        avail = self.buffer_size - (self.appl - self.hw)
        return (0, 0, max(0, avail - self.stale_frames))

    def info(self) -> dict:
        return {"buffer_size": self.buffer_size, "period_size": self.periodsize,
                "periods": self.periods, "rate": self.granted_rate or self.rate,
                "format_name": self.granted_format_name or "S16_LE"}

    @property
    def fill(self) -> int:
        return self.appl - self.hw

    def write(self, data: bytes) -> int:
        if self.closed:
            raise RuntimeError("write on closed PCM")
        self.write_calls += 1
        frames = len(data) // BYTES_PER_FRAME
        if self._state == PCM_STATE_XRUN:
            self.appl = self.hw
            self._state = PCM_STATE_PREPARED
        n = min(frames, self.buffer_size - (self.appl - self.hw))
        if n <= 0:
            return 0
        self.appl += n
        if self.record:
            self.written += data[:n * BYTES_PER_FRAME]
        if self._state == PCM_STATE_PREPARED:
            self._state = PCM_STATE_RUNNING
            self._due = self.clock.now
            self._schedule()
        return n

    def close(self) -> None:
        self.closed = True


class FakeCapturePcm(_PcmParams):
    """The BlueALSA capture. ``source`` yields ``(at_s, frames)``
    deliveries in time order; each arrives in a ring of ``periods *
    periodsize`` frames. A delivery that does not fit overruns: the next
    read returns -32 once and the ring's content is lost, as the ioplug
    does on re-prepare."""

    def __init__(self, clock: FakeClock, *, periods: int = 16, periodsize: int = 512,
                 source: Iterable = (), pattern: bytes = b"\x10\x01\x20\x02",
                 record: bool = False) -> None:
        self.clock = clock
        self.periods = periods
        self.periodsize = periodsize
        self.capacity = periods * periodsize
        self._source = iter(source)
        self._next = next(self._source, None)
        self.pattern = pattern
        self.avail = 0
        self.overruns = 0
        self._overrun_pending = False
        self.delivered = 0
        self.lost = 0
        self.read_frames = 0
        self.enodev: Optional[Exception] = None
        self.closed = False
        self.record = record
        self.read_bytes = bytearray()
        self._counter = 0
        clock.attach(self)

    def advance_to(self, now: float) -> None:
        while self._next is not None and self._next[0] <= now:
            frames = self._next[1]
            self.delivered += frames
            if self._overrun_pending or frames > self.capacity - self.avail:
                # Until the -32 is read, nothing more lands in the ring.
                if not self._overrun_pending:
                    self.overruns += 1
                self._overrun_pending = True
                self.lost += frames
            else:
                self.avail += frames
            self._next = next(self._source, None)

    def info(self) -> dict:
        return {"buffer_size": self.capacity, "period_size": self.periodsize,
                "periods": self.periods}

    def _bytes(self, frames: int) -> bytes:
        if not self.record:
            return self.pattern * frames
        out = bytearray()
        for _ in range(frames):
            self._counter = self._counter % 30000 + 1
            out += self._counter.to_bytes(2, "little", signed=True) * 2
        return bytes(out)

    def read(self):
        if self.closed:
            raise RuntimeError("read on closed PCM")
        if self.enodev is not None:
            raise self.enodev
        if self._overrun_pending:
            self._overrun_pending = False
            self.lost += self.avail
            self.avail = 0
            return (-errno.EPIPE, b"")
        if self.avail <= 0:
            return (0, b"")
        n = min(self.periodsize, self.avail)
        self.avail -= n
        self.read_frames += n
        data = self._bytes(n)
        if self.record:
            self.read_bytes += data
        return (n, data)

    def close(self) -> None:
        self.closed = True


class FakeAlsa:
    """A fake pyalsaaudio module over the simulated ring and capture.
    ``sources[device]`` is the capture's deliveries, or a callable taking
    the open time and returning them; every handle opened is kept in
    ``opened``."""

    PCM_PLAYBACK = "playback"
    PCM_CAPTURE = "capture"
    PCM_NORMAL = 0
    PCM_NONBLOCK = 1
    PCM_FORMAT_S16_LE = "s16le"
    PCM_STATE_XRUN = PCM_STATE_XRUN
    __version__ = "fake"

    def __init__(self, clock: FakeClock, *, periodsize: int = 512, record: bool = True,
                 rate_shift: Optional[FakeRateShift] = None) -> None:
        self.clock = clock
        self.periodsize = periodsize
        self.record = record
        self.rate_shift = rate_shift
        self.opened: list = []
        self.sources: dict = {}
        self.open_capture_should_fail: Optional[Exception] = None
        self.playback_grant_rate: Optional[int] = None
        self.playback_grant_format_name: Optional[str] = None
        self.playback_periods_granted: Optional[int] = None
        world = self

        class PCM:
            state = FakePlaybackPcm.state
            htimestamp = FakePlaybackPcm.htimestamp
            info = FakePlaybackPcm.info

            def __new__(cls, kind, mode, device="default", periods=None):
                return world._open(kind, mode, device, periods)

        self.PCM = PCM

    def _open(self, kind, mode, device, periods):
        if kind == self.PCM_CAPTURE:
            if self.open_capture_should_fail is not None:
                raise self.open_capture_should_fail
            source = self.sources.get(device, ())
            if callable(source):
                source = source(self.clock.now)
            pcm = FakeCapturePcm(self.clock, periods=periods or 4, periodsize=self.periodsize,
                                 source=source, record=self.record)
        else:
            pcm = FakePlaybackPcm(self.clock, periods=self.playback_periods_granted or periods,
                                  periodsize=self.periodsize, record=self.record,
                                  rate_shift=self.rate_shift)
            pcm.granted_rate = self.playback_grant_rate
            pcm.granted_format_name = self.playback_grant_format_name
        pcm.kind = kind
        pcm.mode = mode
        pcm.device = device
        pcm.periods_requested = periods
        self.opened.append(pcm)
        return pcm

    def playbacks(self) -> list:
        return [p for p in self.opened if p.kind == self.PCM_PLAYBACK]

    def captures(self) -> list:
        return [p for p in self.opened if p.kind == self.PCM_CAPTURE]


def a2dp_source(*, start_s: float, end_s: float, ppm: float = 0.0, rate: int = 44100,
                packet_ms: float = 20.0, jitter_ms: float = 30.0,
                burst_every_s: float = 30.0, burst_ms: float = 100.0,
                seed: int = 7):
    """A source clock ``ppm`` off nominal sending 20 ms packets, each
    arriving up to ``jitter_ms`` early or late (in order), and every
    ``burst_every_s`` holding ``burst_ms`` of packets back and sending them
    together: the catch-up burst."""
    rng = random.Random(seed)
    frames = int(round(rate * packet_ms / 1000.0))
    interval = packet_ms / 1000.0 / (1.0 + ppm * 1e-6)
    due = start_s
    last = start_s
    next_burst = start_s + burst_every_s
    while due < end_s:
        at = due + rng.uniform(-jitter_ms, jitter_ms) / 1000.0
        if next_burst <= due < next_burst + burst_ms / 1000.0:
            at = next_burst + burst_ms / 1000.0
        elif due >= next_burst + burst_ms / 1000.0:
            next_burst += burst_every_s
        at = max(at, last)
        last = at
        yield (at, frames)
        due += interval


def scripted(deliveries: Iterable) -> list:
    """``[(at_s, frames), ...]`` sorted, for short scripted tests."""
    return sorted(deliveries)


def steady(start_s: float, end_s: float, every_s: float, frames: int) -> list:
    out = []
    t = start_s
    while t < end_s:
        out.append((t, frames))
        t += every_s
    return out


def frame_values(data: bytes) -> list:
    """Left-channel samples of S16 stereo bytes, for assertions."""
    return [int.from_bytes(data[i:i + 2], "little", signed=True)
            for i in range(0, len(data), BYTES_PER_FRAME)]


class FeedRig:
    """The feed machine (and optionally the servo) wired to the fakes the
    way the pump wires them, without the pump's handle management: one
    ``wake()`` is one pump wake. Used by the feed tests and the long
    simulations."""

    def __init__(self, feed_mod, *, source=(), buffer_ms: int = 200, rate: int = 44100,
                 periodsize: int = 512, jitter_s: float = 0.0, seed: int = 1,
                 servo=None, rate_shift: Optional[FakeRateShift] = None,
                 record: bool = False, source_at: float = 0.0, stale_frames: int = 0) -> None:
        self.feed_mod = feed_mod
        self.clock = FakeClock(start=0.0, jitter_s=jitter_s, seed=seed)
        periods = math.ceil(round(buffer_ms * rate / 1000) / periodsize) \
            + feed_mod.PLAYBACK_HEADROOM_PERIODS
        self.rate_shift = rate_shift
        self.ring = FakePlaybackPcm(self.clock, periods=periods, periodsize=periodsize,
                                    rate=rate, record=record, rate_shift=rate_shift,
                                    stale_frames=stale_frames)
        self.capture = FakeCapturePcm(self.clock, periodsize=periodsize, source=source,
                                      record=record)
        self.geometry = feed_mod.Geometry.from_open(self.ring.info(), buffer_ms, rate,
                                                    periodsize, 2)
        self.feed = feed_mod.FeedMachine(self.geometry)
        self.servo = servo
        self.source_at = source_at
        self.capture_open = False
        self.sleep = 0.0
        self.levels: list = []
        self.audio_written = 0
        self.plans: list = []
        self.keep_plans = False
        self.ring.write(bytes(self.geometry.target_frames * BYTES_PER_FRAME))

    def wake(self):
        self.clock.sleep(self.sleep)
        now = self.clock.now
        data = []
        overrun = False
        if self.capture_open:
            for _ in range(self.capture.periods + 1):
                n, chunk = self.capture.read()
                if n < 0:
                    overrun = True
                    break
                if n == 0:
                    break
                data.append(chunk)
        xrun = self.ring.state() == PCM_STATE_XRUN
        level = None if xrun else self.ring.buffer_size - self.ring.htimestamp()[2]
        fm = self.feed_mod
        plan = self.feed.step(fm.Observation(
            now=now, source_wanted=now >= self.source_at, capture_open=self.capture_open,
            ring_level=level, xrun=xrun, data=b"".join(data), overrun=overrun,
        ))
        if plan.write:
            n = self.ring.write(plan.write)
            self.feed.written(n, plan.write_is_pending)
            if plan.write_is_pending:
                self.audio_written += n
        if plan.close_capture:
            self.capture_open = False
        if plan.open_capture:
            self.capture_open = True
        if self.servo is not None:
            self._servo(plan, now)
        if self.feed.state == fm.FEED_AUDIO:
            self.levels.append((now, plan.level))
        if self.keep_plans:
            self.plans.append(plan)
        self.sleep = plan.sleep_s
        return plan

    def _servo(self, plan, now) -> None:
        fm = self.feed_mod
        action = plan.servo_action
        if action == fm.SERVO_RESET:
            self.servo.reset()
        elif action == fm.SERVO_START:
            self.servo.start(0.0)
        elif action == fm.SERVO_HOLD:
            self.servo.hold()
        elif action == fm.SERVO_SAMPLE:
            self.servo.sample(plan.level)
        value = self.servo.tick(now)
        if value is not None and self.rate_shift is not None:
            self.rate_shift.write(value)

    def run_until(self, until: float) -> None:
        while self.clock.now < until:
            self.wake()
