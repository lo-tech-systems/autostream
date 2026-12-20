"""tests/test_dvr_policy_routing.py

Receiver commands with buffered playback controls on/off: on, paus/play/
plps/nitm/pitm drive the DVR transport (nitm->next, pitm->previous) and a
DVR pause has no pause timeout; off, behaviour is exactly mainline
(nitm/pitm logged, no action; pause timeout armed).
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

_CORE = str(Path(__file__).resolve().parent.parent / "core")
_TESTS = str(Path(__file__).resolve().parent)
for _p in (_CORE, _TESTS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import autostream_output_intents  # noqa: F401  (binds outputs.resume)
from autostream_backend_events import DeviceEvent
from autostream_config import OutputsConfig
from autostream_output_policy import get_policy
from autostream_state.outputs import get_authority
from output_fakes import FakeBackend, row, snap

T0 = 1000.0


class World:
    def __init__(self, dvr_enabled):
        self.authority = get_authority()
        self.backend = FakeBackend(self.authority)
        self.clock = [T0]
        self.authority._clock = lambda: self.clock[0]
        self.authority.start(self.backend)
        self.policy = get_policy()
        self.policy.bind_settings(
            lambda: OutputsConfig(device_pause_scope="all", pause_off_seconds=60))
        self.sent = []
        self.enabled = [dvr_enabled]
        self.policy.bind_dvr(
            lambda: self.enabled[0],
            lambda command, position=None: self.sent.append(command) or {"ok": True, "state": "x"},
        )
        self.authority.set_policy(self.policy)
        self.authority.merge_for_tests(
            [row(1, selected=True, volume_percent=40),
             row(2, selected=True, volume_percent=30)],
            boot="b0", now=T0)

    def deliver(self, verb, at, speaker="1"):
        self.clock[0] = at
        ev = DeviceEvent("receiver_command", speaker, f"Speaker {speaker}",
                         verb, None, 1, at, None)
        self.authority.on_device_event(ev)
        self.authority.step(now=at)

    def close(self):
        self.policy.reset_for_tests()
        self.authority.reset_for_tests()


def _world(dvr_enabled, fn):
    w = World(dvr_enabled)
    try:
        fn(w)
    finally:
        w.close()


def test_dvr_on_pause_play_drive_transport_and_hold_group():
    def run(w):
        w.deliver("paus", T0 + 1)
        assert w.sent == ["pause"]
        assert w.policy.paused_units() == ("1",)
        # No pause timeout while buffered: the recording keeps the place.
        assert w.policy.next_deadline() is None
        w.deliver("play", T0 + 3600)
        assert w.sent == ["pause", "play"]
        assert w.policy.paused_units() == ()
    _world(True, run)


def test_dvr_on_next_previous_are_transport_only():
    def run(w):
        w.deliver("nitm", T0 + 1)
        w.deliver("pitm", T0 + 2)
        assert w.sent == ["next", "previous"]
        assert w.policy.paused_units() == ()
        assert w.backend.calls == []
    _world(True, run)


def test_dvr_on_toggle_follows_dvr_paused_state():
    def run(w):
        w.deliver("plps", T0 + 1)
        w.deliver("plps", T0 + 2)
        assert w.sent == ["pause", "play"]
    _world(True, run)


def test_dvr_off_is_exact_mainline():
    def run(w):
        w.deliver("nitm", T0 + 1)
        w.deliver("pitm", T0 + 2)
        assert w.sent == []
        assert w.backend.calls == []
        w.deliver("paus", T0 + 3)
        assert w.sent == []
        assert w.policy.paused_units() == ("1",)
        # Mainline pause timeout is armed.
        assert w.policy.next_deadline() == T0 + 3 + 60
        w.deliver("play", T0 + 4)
        assert w.sent == []
        assert w.policy.paused_units() == ()
    _world(False, run)


def test_dvr_daemon_unreachable_still_holds_speakers():
    def run(w):
        w.policy.bind_dvr(lambda: True, lambda command: None)
        w.deliver("paus", T0 + 1)
        assert w.policy.paused_units() == ("1",)
    _world(True, run)


def test_all_outputs_disconnected_clears_buffer():
    def run(w):
        outputs = w.authority.snapshot().outputs if hasattr(w.authority, "snapshot") else None
        from autostream_state import store
        w.policy.on_timer(T0 + 1, store().snapshot().outputs)
        w.authority.merge_for_tests(
            [row(1, selected=False), row(2, selected=False)], boot="b0", now=T0 + 2)
        w.policy.on_timer(T0 + 2, store().snapshot().outputs)
        assert w.sent == ["clear"]
    _world(True, run)
