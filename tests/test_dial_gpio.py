"""Tests for core/autostream_dial_gpio.py on its python-gpiod path: the
quadrature decoder, the line settings asked for, the edge-event thread, the
touch interrupt wait and the gpiozero fallback.  No real GPIO: gpiod is a
fake module throughout.

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import enum
import logging
import os
import sys
from datetime import timedelta
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).parent.parent
_CORE = str(REPO_ROOT / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

import autostream_dial_gpio as gpio  # noqa: E402

CW, CCW = 1, -1
CW_SEQ = [(0, 1), (0, 0), (1, 0), (1, 1)]
CCW_SEQ = [(1, 0), (0, 0), (0, 1), (1, 1)]


def _feed(decoder, seq):
    return [decoder.step(s) for s in seq]


class TestQuadratureDecoder:
    def test_clean_clockwise_detent(self):
        assert _feed(gpio.QuadratureDecoder(), CW_SEQ) == [0, 0, 0, CW]

    def test_clean_anticlockwise_detent(self):
        assert _feed(gpio.QuadratureDecoder(), CCW_SEQ) == [0, 0, 0, CCW]

    def test_several_detents(self):
        d = gpio.QuadratureDecoder()
        assert [t for t in _feed(d, CW_SEQ * 3 + CCW_SEQ * 2) if t] == [CW, CW, CW, CCW, CCW]

    def test_bounce_on_one_line_nets_to_nothing_extra(self):
        d = gpio.QuadratureDecoder()
        seq = [(0, 1), (1, 1), (0, 1), (0, 0), (0, 1), (0, 0), (1, 0), (1, 1)]
        assert [t for t in _feed(d, seq) if t] == [CW]

    def test_half_step_and_back_is_nothing(self):
        d = gpio.QuadratureDecoder()
        assert _feed(d, [(0, 1), (0, 0), (0, 1), (1, 1)]) == [0, 0, 0, 0]
        assert d.count == 0
        assert _feed(d, CW_SEQ)[-1] == CW

    def test_both_lines_changing_at_once_is_invalid(self):
        d = gpio.QuadratureDecoder()
        assert d.step((0, 0)) is None
        assert d.levels == (1, 1)

    def test_resync_takes_the_true_state(self):
        d = gpio.QuadratureDecoder()
        d.step((0, 1))
        d.resync((0, 0))
        assert (d.levels, d.count) == ((0, 0), 0)

    def test_same_levels_is_no_step(self):
        assert gpio.QuadratureDecoder().step((1, 1)) == 0


# ---------------------------------------------------------------------------
# A fake python-gpiod 2.x
# ---------------------------------------------------------------------------

class Direction(enum.Enum):
    INPUT = 1


class Bias(enum.Enum):
    PULL_UP = 1


class Edge(enum.Enum):
    RISING = 1
    FALLING = 2
    BOTH = 3


class Value(enum.Enum):
    INACTIVE = 0
    ACTIVE = 1


class EventType(enum.Enum):
    RISING_EDGE = 1
    FALLING_EDGE = 2


def _event(offset, rising):
    return SimpleNamespace(line_offset=offset,
                           event_type=EventType.RISING_EDGE if rising else EventType.FALLING_EDGE)


class FakeRequest:
    def __init__(self, config):
        self.config = config
        self.values = {}
        self.events = []
        self.released = False
        self.waits = []
        self.fd = 99

    def get_values(self, offsets):
        return [Value(self.values.get(o, 1)) for o in offsets]

    def get_value(self, offset):
        return Value(self.values.get(offset, 1))

    def read_edge_events(self):
        events, self.events = self.events, []
        return events

    def wait_edge_events(self, timeout):
        self.waits.append(timeout)
        return bool(self.events)

    def release(self):
        self.released = True


class FakeChip:
    label = "pinctrl-bcm2835"
    opened: list = []

    def __init__(self, path):
        self.path = path
        self.closed = False
        self.requests = []
        FakeChip.opened.append(self)

    def get_info(self):
        return SimpleNamespace(label=self.label)

    def request_lines(self, consumer, config):
        req = FakeRequest(config)
        self.requests.append((consumer, req))
        return req

    def close(self):
        self.closed = True


@pytest.fixture()
def fake_gpiod():
    FakeChip.opened = []
    mod = ModuleType("gpiod")
    mod.api_version = "2.2.1"
    mod.Chip = FakeChip
    mod.LineSettings = lambda **kw: SimpleNamespace(**kw)
    line = ModuleType("gpiod.line")
    line.Direction, line.Bias, line.Edge, line.Value = Direction, Bias, Edge, Value
    mod.line = line
    loop = MagicMock()
    with patch.dict(sys.modules, {"gpiod": mod, "gpiod.line": line}), \
         patch.object(gpio.glob, "glob", return_value=["/dev/gpiochip0"]), \
         patch.object(gpio, "_event_loop", return_value=loop):
        yield SimpleNamespace(mod=mod, loop=loop)


def _only_request():
    (chip,) = [c for c in FakeChip.opened if c.requests]
    (consumer, req), = chip.requests
    assert consumer == gpio.CONSUMER
    return chip, req


class TestLineSettings:
    def test_encoder_asks_for_both_edges_pull_up_and_no_debounce(self, fake_gpiod):
        enc = gpio.setup_rotary_encoder(17, 18, lambda: None, lambda: None)
        assert isinstance(enc, gpio.GpiodEncoder)
        _, req = _only_request()
        ((offsets, settings),) = req.config.items()
        assert offsets == (17, 18)
        assert (settings.direction, settings.bias, settings.edge_detection) == \
            (Direction.INPUT, Bias.PULL_UP, Edge.BOTH)
        assert not hasattr(settings, "debounce_period")
        fake_gpiod.loop.add.assert_called_once_with(req, enc.on_events)

    def test_button_asks_for_falling_edges_with_the_kernel_debounce(self, fake_gpiod):
        btn = gpio.setup_button(27, lambda: None, bounce_time=0.1)
        assert isinstance(btn, gpio.GpiodButton)
        _, req = _only_request()
        ((offset, settings),) = req.config.items()
        assert offset == 27
        assert settings.edge_detection is Edge.FALLING
        assert settings.bias is Bias.PULL_UP
        assert settings.debounce_period == timedelta(seconds=0.1)

    def test_the_soc_chip_is_picked_by_label(self, fake_gpiod):
        class Other(FakeChip):
            pass

        labels = {"/dev/gpiochip0": "raspberrypi-exp-gpio", "/dev/gpiochip1": "pinctrl-rp1"}

        def make(path):
            chip = FakeChip(path)
            chip.label = labels[path]
            return chip

        fake_gpiod.mod.Chip = make
        with patch.object(gpio.glob, "glob", return_value=list(labels)):
            gpio.setup_button(27, lambda: None)
        used = [c for c in FakeChip.opened if c.requests]
        assert [c.path for c in used] == ["/dev/gpiochip1"]
        assert [c.closed for c in FakeChip.opened if not c.requests] == [True]

    def test_no_soc_chip_is_a_failed_init(self, fake_gpiod, caplog):
        with patch.object(gpio.glob, "glob", return_value=[]), caplog.at_level(logging.WARNING):
            assert gpio.setup_button(27, lambda: None) is None
        assert "GPIO init failed" in caplog.text

    def test_close_releases_the_lines(self, fake_gpiod):
        btn = gpio.setup_button(27, lambda: None)
        chip, req = _only_request()
        btn.close()
        assert req.released and chip.closed
        fake_gpiod.loop.remove.assert_called_once_with(req)


class TestEncoderEvents:
    def _encoder(self, fake_gpiod):
        turns = []
        enc = gpio.setup_rotary_encoder(17, 18, lambda: turns.append(CW), lambda: turns.append(CCW))
        _, req = _only_request()
        return enc, req, turns

    @staticmethod
    def _edges(seq, start=(1, 1)):
        """Edge events for a level sequence on (clk=17, dt=18)."""
        events, prev = [], start
        for levels in seq:
            for i, offset in enumerate((17, 18)):
                if levels[i] != prev[i]:
                    events.append(_event(offset, levels[i] == 1))
            prev = levels
        return events

    def test_clockwise_and_anticlockwise_detents(self, fake_gpiod):
        enc, req, turns = self._encoder(fake_gpiod)
        enc.on_events(self._edges(CW_SEQ + CCW_SEQ))
        assert turns == [CW, CCW]

    def test_a_dropped_event_resyncs_from_the_line_values(self, fake_gpiod):
        enc, req, turns = self._encoder(fake_gpiod)
        # clk falls, then (dt's fall lost) clk rises: the decoder sees 01 -> 11
        # as a valid step back; then a lone dt rise from an unseen 00 state.
        req.values = {17: 1, 18: 0}
        enc.on_events([_event(17, False), _event(18, True), _event(17, True)])
        assert enc.decoder.levels in gpio._GRAY
        # Whatever was lost, the next clean detent from rest still counts.
        req.values = {17: 1, 18: 1}
        enc.decoder.resync((1, 1))
        enc.on_events(self._edges(CW_SEQ))
        assert turns[-1:] == [CW]

    def test_an_impossible_jump_resyncs_from_get_values(self, fake_gpiod):
        enc, req, turns = self._encoder(fake_gpiod)
        req.values = {17: 0, 18: 0}
        enc.decoder.levels = (1, 1)
        # An event set that makes both lines differ from the last known state
        # in one step (11 -> 00) is invalid: the true levels are read back.
        enc.decoder.step = MagicMock(side_effect=[None])
        enc.on_events([_event(17, False)])
        assert enc.decoder.levels == (0, 0)
        assert turns == []


class TestButtonEvents:
    def test_each_debounced_falling_edge_is_one_press(self, fake_gpiod):
        presses = []
        btn = gpio.setup_button(27, lambda: presses.append(1))
        btn.on_events([_event(27, False), _event(27, True), _event(27, False)])
        assert presses == [1, 1]


class TestEdgeEventLoop:
    def test_dispatches_pending_events_to_the_handler(self):
        r, w = os.pipe()
        try:
            request = SimpleNamespace(fd=r, read_edge_events=lambda: (os.read(r, 1), ["edge"])[1])
            seen = []
            loop = gpio.EdgeEventLoop()
            with patch.object(gpio.threading, "Thread"):
                loop.add(request, seen.append)
            loop.run_once(timeout=0.5)        # consumes the registration wake
            os.write(w, b"e")
            loop.run_once(timeout=0.5)
            assert seen == [["edge"]]
        finally:
            os.close(r)
            os.close(w)

    def test_idle_waits_with_no_timeout(self):
        calls = []

        def fake_select(rlist, wlist, xlist, timeout=None):
            calls.append(timeout)
            return [], [], []

        loop = gpio.EdgeEventLoop(select_fn=fake_select)
        loop.run_once()
        assert calls == [None]

    def test_a_raising_handler_does_not_stop_dispatch(self):
        r, w = os.pipe()
        try:
            request = SimpleNamespace(fd=r, read_edge_events=lambda: os.read(r, 1) and ["x"])
            loop = gpio.EdgeEventLoop()
            with patch.object(gpio.threading, "Thread"):
                loop.add(request, lambda events: 1 / 0)
            os.write(w, b"e")
            loop.run_once(timeout=0.5)
            loop.run_once(timeout=0.5)
        finally:
            os.close(r)
            os.close(w)


class TestTouchIrq:
    def test_wait_maps_onto_the_kernel_edge_wait_and_drains(self, fake_gpiod):
        irq = gpio.open_touch_irq(26)
        _, req = _only_request()
        ((offset, settings),) = req.config.items()
        assert (offset, settings.edge_detection) == (26, Edge.FALLING)
        req.values = {26: 1}
        assert irq.is_active is False
        assert irq.wait_for_active(timeout=0.25) is False
        assert req.waits == [timedelta(seconds=0.25)]
        req.events = [_event(26, False)]
        req.values = {26: 0}
        assert irq.wait_for_active(timeout=0.25) is True
        assert irq.is_active is True

    def test_an_already_active_line_returns_without_waiting(self, fake_gpiod):
        irq = gpio.open_touch_irq(26)
        _, req = _only_request()
        req.values = {26: 0}
        assert irq.wait_for_active(timeout=1.0) is True
        assert req.waits == []
        req.events = [_event(26, False)]
        req.values = {26: 1}
        irq.wait_for_active(timeout=1.0)
        assert req.events == []          # drained

    def test_the_touch_source_builds_its_irq_through_the_helper(self, fake_gpiod):
        _DIAL = str(REPO_ROOT / "dial")
        if _DIAL not in sys.path:
            sys.path.insert(0, _DIAL)
        import dial_touch_source
        made = dial_touch_source.TouchEventSource._make_default_irq(object())
        assert isinstance(made, gpio.GpiodIrq)


class TestFallback:
    def test_without_gpiod_2_the_gpiozero_path_runs_and_warns_once(self, caplog):
        fake_zero = MagicMock()
        old = ModuleType("gpiod")
        old.__version__ = "1.6.3"
        with patch.dict(sys.modules, {"gpiod": old, "gpiozero": fake_zero}), \
             patch.object(gpio, "_fallback_warned", False), caplog.at_level(logging.WARNING):
            gpio.setup_rotary_encoder(17, 18, lambda: None, lambda: None)
            gpio.setup_button(27, lambda: None)
        assert fake_zero.RotaryEncoder.called and fake_zero.Button.called
        warnings = [r for r in caplog.records if "python3-libgpiod" in r.getMessage()]
        assert len(warnings) == 1 and warnings[0].levelno == logging.WARNING

    def test_without_gpiod_the_touch_irq_is_gpiozeros(self):
        fake_zero = MagicMock()
        with patch.dict(sys.modules, {"gpiod": None, "gpiozero": fake_zero}), \
             patch.object(gpio, "_fallback_warned", True):
            gpio.open_touch_irq(26)
        fake_zero.DigitalInputDevice.assert_called_once_with(26, pull_up=True)
