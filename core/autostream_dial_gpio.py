"""autostream_dial_gpio.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

GPIO helpers for dial hardware: the rotary encoder, the button and the
touch controller's interrupt line.

The lines are read through python-gpiod 2.x (the kernel's GPIO character
device, edge events delivered by the kernel). One daemon thread waits in
select() on every requested line and wakes only when an edge arrives, so an
idle dial spends nothing on its inputs. The encoder's quadrature is decoded
here (QuadratureDecoder); the button's contact bounce is filtered by the
kernel (a line event is reported once the level has been stable for the
bounce time).

When python-gpiod 2.x is not installed the helpers fall back to gpiozero,
as before, and say so once at warning: that path's alert thread polls the
lines continuously.
"""

from __future__ import annotations

import glob
import logging
import os
import select
import threading
from datetime import timedelta
from typing import Callable, Optional

logger = logging.getLogger(__name__)

CONSUMER = "autostream-dial"
# The SoC GPIO controller on every supported board: its line offsets are the
# BCM GPIO numbers the dial's config holds.
SOC_CHIP_LABELS = ("pinctrl-bcm2835", "pinctrl-bcm2711", "pinctrl-rp1")
GPIOCHIP_GLOB = "/dev/gpiochip*"

_fallback_warned = False


# ---------------------------------------------------------------------------
# Quadrature decoding (pure)
# ---------------------------------------------------------------------------

# Line levels (clk, dt) in Gray order for one clockwise detent: both lines
# rest high (pulled up) between detents, and clk falls first when turning
# clockwise.  Turning the other way walks the sequence backwards.
_GRAY = ((1, 1), (0, 1), (0, 0), (1, 0))
_DETENT = (1, 1)
_STEPS_PER_DETENT = 4


class QuadratureDecoder:
    """Full-step decoder: one detent (four valid Gray steps ending back at
    rest) is one click; a half step and back, or contact bounce on one line,
    nets to nothing.

    ``step(levels)`` takes the (clk, dt) levels after an edge and returns +1
    (clockwise), -1 (anticlockwise) or 0, or None when the move was not a
    valid Gray step (both lines appear to have changed: an edge was lost),
    in which case the caller re-reads both lines and ``resync``s.
    """

    def __init__(self, levels: tuple = _DETENT) -> None:
        self.resync(levels)

    def resync(self, levels: tuple) -> None:
        """Take *levels* as the true state and start counting afresh."""
        self.levels = tuple(levels)
        self.count = 0

    def step(self, levels: tuple) -> Optional[int]:
        levels = tuple(levels)
        if levels == self.levels:
            return 0
        if levels not in _GRAY or self.levels not in _GRAY:
            return None
        delta = (_GRAY.index(levels) - _GRAY.index(self.levels)) % 4
        if delta == 2:
            return None
        self.levels = levels
        self.count += 1 if delta == 1 else -1
        if levels != _DETENT:
            return 0
        count, self.count = self.count, 0
        if count == _STEPS_PER_DETENT:
            return 1
        if count == -_STEPS_PER_DETENT:
            return -1
        return 0


# ---------------------------------------------------------------------------
# The edge-event thread
# ---------------------------------------------------------------------------

class EdgeEventLoop:
    """One daemon thread that waits in select() on every registered line
    request's fd and hands each request's pending edge events to its
    handler.  No timeout: it sleeps until an edge (or a registration
    change) wakes it."""

    def __init__(self, select_fn: Callable = select.select) -> None:
        self._select = select_fn
        self._lock = threading.Lock()
        self._handlers: dict = {}
        self._wake_r, self._wake_w = os.pipe()
        self._thread: Optional[threading.Thread] = None

    def add(self, request, handler: Callable) -> None:
        with self._lock:
            self._handlers[request.fd] = (request, handler)
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, daemon=True, name="dial-gpio")
                self._thread.start()
        os.write(self._wake_w, b"x")

    def remove(self, request) -> None:
        with self._lock:
            self._handlers.pop(request.fd, None)
        os.write(self._wake_w, b"x")

    def run_once(self, timeout: Optional[float] = None) -> None:
        """Wait for one batch of ready fds and dispatch it (the thread's
        body; also the test hook)."""
        with self._lock:
            fds = list(self._handlers)
        ready, _, _ = self._select(fds + [self._wake_r], [], [], timeout)
        for fd in ready:
            if fd == self._wake_r:
                os.read(self._wake_r, 64)
                continue
            with self._lock:
                entry = self._handlers.get(fd)
            if entry is None:
                continue
            request, handler = entry
            try:
                events = request.read_edge_events()
            except OSError as e:
                logger.debug("dial gpio: reading edge events failed: %s", e)
                continue
            try:
                handler(events)
            except Exception:
                logger.debug("dial gpio: edge handler raised", exc_info=True)

    def _run(self) -> None:
        while True:
            try:
                self.run_once()
            except Exception:
                logger.debug("dial gpio: event loop error", exc_info=True)


_loop: Optional[EdgeEventLoop] = None
_loop_lock = threading.Lock()


def _event_loop() -> EdgeEventLoop:
    global _loop
    with _loop_lock:
        if _loop is None:
            _loop = EdgeEventLoop()
        return _loop


# ---------------------------------------------------------------------------
# gpiod line requests
# ---------------------------------------------------------------------------

def _gpiod():
    """The python-gpiod module when it is the 2.x API, else None."""
    try:
        import gpiod
    except Exception:
        return None
    version = str(getattr(gpiod, "api_version", "") or getattr(gpiod, "__version__", ""))
    try:
        major = int(version.split(".")[0])
    except ValueError:
        return None
    return gpiod if major >= 2 else None


def _warn_fallback(what: str) -> None:
    global _fallback_warned
    if _fallback_warned:
        return
    _fallback_warned = True
    logger.warning(
        "%s: python3-libgpiod (python-gpiod 2.x) is not available; using gpiozero, "
        "whose alert thread polls the GPIO lines continuously and costs CPU while idle", what)


def _open_soc_chip(gpiod):
    """The SoC GPIO chip (by label), opened; None when none is found."""
    for path in sorted(glob.glob(GPIOCHIP_GLOB)):
        try:
            chip = gpiod.Chip(path)
        except OSError:
            continue
        try:
            if chip.get_info().label.startswith(SOC_CHIP_LABELS):
                return chip
        except Exception:
            pass
        chip.close()
    return None


def _input_settings(gpiod, edge, debounce_s: float = 0.0):
    from gpiod.line import Bias, Direction
    kwargs = dict(direction=Direction.INPUT, bias=Bias.PULL_UP, edge_detection=edge)
    if debounce_s > 0:
        kwargs["debounce_period"] = timedelta(seconds=debounce_s)
    return gpiod.LineSettings(**kwargs)


def _request(gpiod, config: dict):
    """(chip, request) for *config* ({offsets: LineSettings}) on the SoC
    chip.  Raises OSError when the chip or the lines cannot be had."""
    chip = _open_soc_chip(gpiod)
    if chip is None:
        raise OSError("no SoC GPIO chip found")
    try:
        return chip, chip.request_lines(consumer=CONSUMER, config=config)
    except Exception:
        chip.close()
        raise


def _level(value) -> int:
    """A gpiod line value as a level: 1 high (inactive with pull-up), 0 low."""
    return 1 if getattr(value, "value", value) else 0


class _Lines:
    """A line request held for the life of the dial (or until close())."""

    def __init__(self, chip, request, loop: Optional[EdgeEventLoop]) -> None:
        self._chip, self._request, self._loop = chip, request, loop

    @property
    def request(self):
        return self._request

    def close(self) -> None:
        if self._loop is not None:
            self._loop.remove(self._request)
        for closer in (getattr(self._request, "release", None), getattr(self._chip, "close", None)):
            try:
                if closer is not None:
                    closer()
            except Exception:
                pass


class GpiodEncoder(_Lines):
    """The rotary encoder on two lines, both edges, decoded in software."""

    def __init__(self, chip, request, clk: int, dt: int, on_cw, on_ccw,
                 loop: Optional[EdgeEventLoop] = None) -> None:
        super().__init__(chip, request, loop)
        self.clk, self.dt = clk, dt
        self._on = {1: on_cw, -1: on_ccw}
        self.decoder = QuadratureDecoder(self._read_levels())

    def _read_levels(self) -> tuple:
        clk, dt = self._request.get_values([self.clk, self.dt])
        return _level(clk), _level(dt)

    def on_events(self, events) -> None:
        levels = list(self.decoder.levels)
        for event in events:
            index = 0 if event.line_offset == self.clk else 1
            levels[index] = 1 if _is_rising(event) else 0
            turn = self.decoder.step(tuple(levels))
            if turn is None:
                self.decoder.resync(self._read_levels())
                levels = list(self.decoder.levels)
                continue
            callback = self._on.get(turn)
            if callback is not None:
                callback()


class GpiodButton(_Lines):
    """The button on one line, falling edge (pressed, active low), with the
    kernel's debounce."""

    def __init__(self, chip, request, on_press, loop: Optional[EdgeEventLoop] = None) -> None:
        super().__init__(chip, request, loop)
        self._on_press = on_press

    def on_events(self, events) -> None:
        for event in events:
            if not _is_rising(event):
                self._on_press()


class GpiodIrq(_Lines):
    """The touch controller's active-low interrupt line, with the
    ``wait_for_active`` / ``is_active`` / ``close`` shape the touch loop
    uses (as gpiozero's DigitalInputDevice had)."""

    def __init__(self, chip, request, gpio: int) -> None:
        super().__init__(chip, request, None)
        self.gpio = gpio

    @property
    def is_active(self) -> bool:
        return _level(self._request.get_value(self.gpio)) == 0

    def wait_for_active(self, timeout: Optional[float] = None) -> bool:
        if self.is_active:
            return True
        wait = None if timeout is None else timedelta(seconds=max(0.0, timeout))
        if self._request.wait_edge_events(wait):
            self._request.read_edge_events()
        return self.is_active


def _is_rising(event) -> bool:
    kind = getattr(event, "event_type", None)
    return getattr(kind, "name", str(kind)).upper().startswith("RISING")


# ---------------------------------------------------------------------------
# Entry points (unchanged signatures; the caller keeps the returned object)
# ---------------------------------------------------------------------------

def setup_rotary_encoder(clk: int, dt: int, on_cw, on_ccw):
    """Attach interrupt-driven callbacks to a rotary encoder.

    Returns the encoder object (caller must retain a reference).  Returns
    None if the GPIO cannot be initialised.
    """
    gpiod = _gpiod()
    if gpiod is None:
        _warn_fallback("setup_rotary_encoder")
        return _gpiozero_rotary_encoder(clk, dt, on_cw, on_ccw)
    try:
        from gpiod.line import Edge
        chip, request = _request(gpiod, {(clk, dt): _input_settings(gpiod, Edge.BOTH)})
        loop = _event_loop()
        encoder = GpiodEncoder(chip, request, clk, dt, on_cw, on_ccw, loop)
        loop.add(request, encoder.on_events)
        return encoder
    except Exception as e:
        logger.warning("setup_rotary_encoder: GPIO init failed: %s", e)
        return None


def setup_button(gpio: int, on_press, bounce_time: float = 0.1):
    """Attach an interrupt-driven press callback to a GPIO button.

    Returns the button object (caller must retain a reference).  Returns
    None if the GPIO cannot be initialised.  A press is reported once the
    line has been low for *bounce_time*, the debounce the dial has always
    had.
    """
    gpiod = _gpiod()
    if gpiod is None:
        _warn_fallback("setup_button")
        return _gpiozero_button(gpio, on_press, bounce_time)
    try:
        from gpiod.line import Edge
        chip, request = _request(gpiod, {gpio: _input_settings(gpiod, Edge.FALLING, bounce_time)})
        loop = _event_loop()
        button = GpiodButton(chip, request, on_press, loop)
        loop.add(request, button.on_events)
        return button
    except Exception as e:
        logger.warning("setup_button: GPIO init failed: %s", e)
        return None


def open_touch_irq(gpio: int):
    """The touch controller's interrupt line (active low, pulled up), as an
    object with ``wait_for_active(timeout)``, ``is_active`` and ``close()``.
    Raises when the line cannot be had, as gpiozero did."""
    gpiod = _gpiod()
    if gpiod is None:
        _warn_fallback("touch interrupt")
        from gpiozero import DigitalInputDevice
        return DigitalInputDevice(gpio, pull_up=True)
    from gpiod.line import Edge
    chip, request = _request(gpiod, {gpio: _input_settings(gpiod, Edge.FALLING)})
    return GpiodIrq(chip, request, gpio)


# ---------------------------------------------------------------------------
# gpiozero fallback (kept while installs without python3-libgpiod remain)
# ---------------------------------------------------------------------------

def _gpiozero_rotary_encoder(clk: int, dt: int, on_cw, on_ccw):
    try:
        from gpiozero import RotaryEncoder
        enc = RotaryEncoder(clk, dt, wrap=False, max_steps=0)
        enc.when_rotated_clockwise = on_cw
        enc.when_rotated_counter_clockwise = on_ccw
        return enc
    except Exception as e:
        logger.warning("setup_rotary_encoder: GPIO init failed: %s", e)
        return None


def _gpiozero_button(gpio: int, on_press, bounce_time: float):
    try:
        from gpiozero import Button
        btn = Button(gpio, pull_up=True, bounce_time=bounce_time)
        btn.when_pressed = on_press
        return btn
    except Exception as e:
        logger.warning("setup_button: GPIO init failed: %s", e)
        return None
