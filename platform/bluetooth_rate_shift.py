#!/usr/bin/python3
"""bluetooth_rate_shift.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

Reads and writes snd-aloop's "PCM Rate Shift 100000" control, the knob the
Bluetooth rate servo turns so the loopback cable runs at the source's clock.

snd-aloop creates the control once per PCM device of the card. The value
that governs a cable lives in the setup of the *capture* device's number,
and a playback substream on device D shares its cable with the capture
substream on device 1 - D. The pump writes playback DEV=0, so the control
it needs is the one on device 1. The element is always looked up by its
interface, name and device, never by numid, which differs between kernels.

The value is in units of 1e-5 of the rate: the cable advances ``nominal *
100000 / value`` frames per second, so a value above 100000 slows the cable
and one below speeds it up.

pyalsaaudio has no control API (its Mixer is the simple-mixer interface, and
a PCM-interface element is not a simple-mixer element), and spawning amixer
per adjustment costs tens of milliseconds of CPU on a Pi Zero 2 W, so this
module calls libasound directly through ctypes. It is the only module of the
daemon that touches ctypes.

Command-line check (from the deployed directory):

    python3 -I bluetooth_rate_shift.py hw:CARD=ASBT,DEV=0          # read
    python3 -I bluetooth_rate_shift.py hw:CARD=ASBT,DEV=0 100000   # write

Threads: ``LoopbackPump.start()`` opens the control on the daemon's loop
thread before the pump thread exists, and ``stop()`` closes it there only
after that thread has ended; every read and write in between is on the
pump thread. A ``RateShiftControl`` holds no lock and is used by one
thread at a time. Owns the libasound control handle; no thread or timer.
Entry points: ``RateShiftControl`` (``open``, ``read``, ``write``,
``close``) and ``main()`` for the command-line check.
"""
from __future__ import annotations

import ctypes
import sys
from typing import Optional, Tuple

CONTROL_NAME = b"PCM Rate Shift 100000"

# snd_ctl_elem_iface_t: CARD 0, HWDEP 1, MIXER 2, PCM 3.
SND_CTL_ELEM_IFACE_PCM = 3

LIBASOUND = "libasound.so.2"


class RateShiftUnavailable(RuntimeError):
    """The control cannot be used: libasound, a symbol or the element is
    missing, or a library call returned an error."""


def control_target(playback_device: str) -> Tuple[str, int]:
    """The control card name and device number for a loopback playback PCM.

    ``"hw:CARD=ASBT,DEV=0"`` gives ``("hw:CARD=ASBT", 1)``: the cable's
    setup is indexed by the capture side's device, which is the other one.
    Raises ValueError for anything that is not ``hw:CARD=<id>,DEV=<0|1>``.
    """
    if not isinstance(playback_device, str) or not playback_device.startswith("hw:"):
        raise ValueError(f"not an hw: device: {playback_device!r}")
    card = None
    dev = None
    for part in playback_device[3:].split(","):
        key, sep, value = part.partition("=")
        if not sep or not value:
            raise ValueError(f"malformed device: {playback_device!r}")
        if key == "CARD" and card is None:
            card = value
        elif key == "DEV" and dev is None:
            if value not in ("0", "1"):
                raise ValueError(f"loopback device must be 0 or 1: {playback_device!r}")
            dev = int(value)
        else:
            raise ValueError(f"malformed device: {playback_device!r}")
    if card is None or dev is None:
        raise ValueError(f"malformed device: {playback_device!r}")
    return f"hw:CARD={card}", 1 - dev


# (name, restype, argtypes) for every libasound function used.
_P = ctypes.c_void_p
_SIGNATURES = (
    ("snd_ctl_open", ctypes.c_int, [ctypes.POINTER(_P), ctypes.c_char_p, ctypes.c_int]),
    ("snd_ctl_close", ctypes.c_int, [_P]),
    ("snd_ctl_elem_id_malloc", ctypes.c_int, [ctypes.POINTER(_P)]),
    ("snd_ctl_elem_id_free", None, [_P]),
    ("snd_ctl_elem_id_set_interface", None, [_P, ctypes.c_int]),
    ("snd_ctl_elem_id_set_name", None, [_P, ctypes.c_char_p]),
    ("snd_ctl_elem_id_set_device", None, [_P, ctypes.c_uint]),
    ("snd_ctl_elem_id_set_subdevice", None, [_P, ctypes.c_uint]),
    ("snd_ctl_elem_id_set_index", None, [_P, ctypes.c_uint]),
    ("snd_ctl_elem_value_malloc", ctypes.c_int, [ctypes.POINTER(_P)]),
    ("snd_ctl_elem_value_free", None, [_P]),
    ("snd_ctl_elem_value_set_id", None, [_P, _P]),
    ("snd_ctl_elem_value_get_integer", ctypes.c_long, [_P, ctypes.c_uint]),
    ("snd_ctl_elem_value_set_integer", None, [_P, ctypes.c_uint, ctypes.c_long]),
    ("snd_ctl_elem_read", ctypes.c_int, [_P, _P]),
    ("snd_ctl_elem_write", ctypes.c_int, [_P, _P]),
)


def load_libasound():
    """libasound with every function this module uses typed, or
    RateShiftUnavailable."""
    try:
        lib = ctypes.CDLL(LIBASOUND)
    except OSError as e:
        raise RateShiftUnavailable(f"{LIBASOUND} not loadable: {e}") from e
    for name, restype, argtypes in _SIGNATURES:
        try:
            fn = getattr(lib, name)
        except AttributeError as e:
            raise RateShiftUnavailable(f"{LIBASOUND} lacks {name}") from e
        fn.restype = restype
        fn.argtypes = argtypes
    return lib


class RateShiftControl:
    """One open handle on the cable's rate shift control.

    ``open()`` resolves the element (raising RateShiftUnavailable when it is
    not there), ``read()`` and ``write()`` move one integer, ``close()``
    frees everything and is safe to call twice. ``lib_loader`` is
    injectable so tests can supply a fake function table.
    """

    def __init__(self, playback_device: str, lib_loader=load_libasound) -> None:
        self._card, self._device = control_target(playback_device)
        self._lib_loader = lib_loader
        self._lib = None
        self._ctl: Optional[ctypes.c_void_p] = None
        self._id: Optional[ctypes.c_void_p] = None
        self._value: Optional[ctypes.c_void_p] = None

    @property
    def target(self) -> Tuple[str, int]:
        return self._card, self._device

    def open(self) -> None:
        if self._ctl is not None:
            return
        lib = self._lib_loader()
        self._lib = lib
        ctl = ctypes.c_void_p()
        self._check(lib.snd_ctl_open(ctypes.byref(ctl), self._card.encode(), 0), "snd_ctl_open")
        self._ctl = ctl
        try:
            elem_id = ctypes.c_void_p()
            self._check(lib.snd_ctl_elem_id_malloc(ctypes.byref(elem_id)), "snd_ctl_elem_id_malloc")
            self._id = elem_id
            lib.snd_ctl_elem_id_set_interface(elem_id, SND_CTL_ELEM_IFACE_PCM)
            lib.snd_ctl_elem_id_set_name(elem_id, CONTROL_NAME)
            lib.snd_ctl_elem_id_set_device(elem_id, self._device)
            lib.snd_ctl_elem_id_set_subdevice(elem_id, 0)
            lib.snd_ctl_elem_id_set_index(elem_id, 0)
            value = ctypes.c_void_p()
            self._check(lib.snd_ctl_elem_value_malloc(ctypes.byref(value)), "snd_ctl_elem_value_malloc")
            self._value = value
            lib.snd_ctl_elem_value_set_id(value, elem_id)
            # A read proves the element exists (ENOENT otherwise).
            self._check(lib.snd_ctl_elem_read(ctl, value), "snd_ctl_elem_read")
        except Exception:
            self.close()
            raise

    def read(self) -> int:
        lib = self._require_open()
        self._check(lib.snd_ctl_elem_read(self._ctl, self._value), "snd_ctl_elem_read")
        return int(lib.snd_ctl_elem_value_get_integer(self._value, 0))

    def write(self, value: int) -> None:
        lib = self._require_open()
        lib.snd_ctl_elem_value_set_integer(self._value, 0, int(value))
        self._check(lib.snd_ctl_elem_write(self._ctl, self._value), "snd_ctl_elem_write")

    def close(self) -> None:
        lib = self._lib
        if lib is None:
            return
        if self._value is not None:
            lib.snd_ctl_elem_value_free(self._value)
            self._value = None
        if self._id is not None:
            lib.snd_ctl_elem_id_free(self._id)
            self._id = None
        if self._ctl is not None:
            lib.snd_ctl_close(self._ctl)
            self._ctl = None

    def _require_open(self):
        if self._ctl is None or self._value is None:
            raise RateShiftUnavailable("rate shift control is not open")
        return self._lib

    def _check(self, rc: int, call: str) -> None:
        if rc < 0:
            raise RateShiftUnavailable(
                f"{call} failed on {self._card} device {self._device}: error {rc}"
            )


def main(argv) -> int:
    if len(argv) not in (2, 3):
        print("usage: bluetooth_rate_shift.py <playback device> [value]", file=sys.stderr)
        return 2
    try:
        control = RateShiftControl(argv[1])
        control.open()
    except (ValueError, RateShiftUnavailable) as e:
        print(f"rate shift unavailable: {e}", file=sys.stderr)
        return 1
    try:
        if len(argv) == 3:
            control.write(int(argv[2]))
        print(control.read())
    except (ValueError, RateShiftUnavailable) as e:
        print(f"rate shift: {e}", file=sys.stderr)
        return 1
    finally:
        control.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
