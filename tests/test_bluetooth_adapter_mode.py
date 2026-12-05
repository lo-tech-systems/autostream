"""Tests for the adapter mode sequences (platform/bluetooth_adapter_mode.py):
the order of the writes, the backstop timeouts, the attach set, the label
each sequence is handed to the runner with, and the resting set. Making the
writes, and tolerating a failed one, is ``bluetooth_commands``'s business and
is tested there."""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
for _p in (REPO_ROOT / "platform",):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

import bluetooth_adapter_mode as mode_mod  # noqa: E402


class Recorder:
    """A runner: records each (label, writes) sequence it is handed."""

    def __init__(self):
        self.sequences = []

    def __call__(self, label, writes):
        self.sequences.append((label, list(writes)))

    @property
    def writes(self):
        return [w for _label, writes in self.sequences for w in writes]

    @property
    def labels(self):
        return [label for label, _writes in self.sequences]


def _mode(recorder):
    return mode_mod.AdapterMode(run=recorder, hostname=lambda: "test-appliance")


def test_attach_sets_the_resting_mode_in_order():
    rec = Recorder()
    assert _mode(rec).at_attach() is None
    assert rec.labels == ["attach"]
    assert rec.writes == [
        ("Alias", "test-appliance"), ("Discoverable", False),
        ("Pairable", False), ("Connectable", True),
    ]


def test_open_sets_timeouts_before_their_flags_with_the_backstop():
    rec = Recorder()
    assert _mode(rec).open_window(300) is None
    backstop = 300 + mode_mod.BACKSTOP_SLACK_S
    assert rec.labels == ["open"]
    assert rec.writes == [
        ("PairableTimeout", backstop), ("Pairable", True),
        ("DiscoverableTimeout", backstop), ("Discoverable", True),
        ("Connectable", True),
    ]


def test_close_reasserts_connectable_last():
    rec = Recorder()
    assert _mode(rec).close_window() is None
    assert rec.labels == ["close"]
    assert rec.writes == [("Discoverable", False), ("Pairable", False), ("Connectable", True)]


def test_rest_hands_over_the_resting_set():
    rec = Recorder()
    assert _mode(rec).rest() is None
    assert rec.labels == ["rest"]
    assert rec.writes == [("Discoverable", False), ("Pairable", False), ("Connectable", True)]


def test_with_the_option_off_nothing_but_open_window_makes_the_adapter_discoverable():
    rec = Recorder()
    mode = _mode(rec)
    mode.at_attach()
    mode.close_window()
    mode.rest()
    assert ("Discoverable", True) not in rec.writes
    mode.open_window(300)
    assert ("Discoverable", True) in rec.writes


def _always(recorder, flag):
    return mode_mod.AdapterMode(run=recorder, hostname=lambda: "test-appliance",
                                always_discoverable=lambda: flag["on"])


ALWAYS_REST = [
    ("Pairable", False), ("DiscoverableTimeout", 0),
    ("Discoverable", True), ("Connectable", True),
]


def test_always_discoverable_at_attach_writes_the_timeout_before_the_flag():
    rec = Recorder()
    assert _always(rec, {"on": True}).at_attach() is None
    assert rec.labels == ["attach"]
    assert rec.writes == [("Alias", "test-appliance")] + ALWAYS_REST


def test_always_discoverable_close_returns_to_discoverable_forever():
    rec = Recorder()
    assert _always(rec, {"on": True}).close_window() is None
    assert rec.labels == ["close"]
    assert rec.writes == ALWAYS_REST


def test_rest_follows_the_option_as_it_changes():
    rec = Recorder()
    flag = {"on": True}
    mode = _always(rec, flag)
    mode.rest()
    assert rec.writes == ALWAYS_REST
    rec.sequences.clear()
    flag["on"] = False
    mode.rest()
    assert rec.writes == [("Discoverable", False), ("Pairable", False), ("Connectable", True)]


def test_rest_writes_is_the_resting_set_for_the_option():
    flag = {"on": False}
    mode = _always(Recorder(), flag)
    assert mode.rest_writes() == (("Discoverable", False), ("Pairable", False), ("Connectable", True))
    flag["on"] = True
    assert mode.rest_writes() == tuple(ALWAYS_REST)


def test_close_and_rest_hand_over_the_resting_set():
    for on in (True, False):
        rec = Recorder()
        mode = _always(rec, {"on": on})
        mode.close_window()
        mode.rest()
        assert rec.sequences == [("close", list(mode.rest_writes())),
                                 ("rest", list(mode.rest_writes()))]


def test_pairable_is_never_on_at_rest():
    for on in (True, False):
        rec = Recorder()
        mode = _always(rec, {"on": on})
        mode.at_attach()
        mode.close_window()
        mode.rest()
        assert ("Pairable", True) not in rec.writes


def test_open_window_is_the_same_with_the_option_on():
    rec_on, rec_off = Recorder(), Recorder()
    _always(rec_on, {"on": True}).open_window(300)
    _mode(rec_off).open_window(300)
    assert rec_on.writes == rec_off.writes
