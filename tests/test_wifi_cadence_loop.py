"""The monitor loop's full and cheap ticks, driven tick by tick.

Each test runs real monitor ticks against a scripted NetworkManager / kernel
world (tests/_wifi_world.py) on a fake clock, with the kernel fingerprint
read from the same world, and checks what the cadence ran and published.

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import copy
import logging
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from _wifi_fixtures import (  # noqa: F401
    _isolate_reboot_guard,
    _reset_activation_worker,
    _restore_root_log_level,
    watcher,
)
from _wifi_world import FakeNetWorld, world_patches

T0 = 100_000.0


class Clock:
    def __init__(self, t: float):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


class WorldReader:
    """A fingerprint reader that reads the scripted world."""

    def __init__(self, world, fpmod):
        self.world, self.fpmod = world, fpmod
        self.fail = False

    def read(self, extra=()):
        if self.fail:
            return self.fpmod.Fingerprint(failed=True, reason="route table unreadable")
        return self.world.fingerprint(self.fpmod)


class Driver:
    def __init__(self, watcher, world, clock, reader):
        self.w, self.world, self.clock, self.reader = watcher, world, clock, reader
        self.ts = watcher.MonitorTickState(reader=reader)
        self.full_ticks = []

    def tick(self, dt: float = 15.0) -> bool:
        """One tick, *dt* after the last; True when it ran the full pass."""
        if self.full_ticks or dt != 15.0:
            self.clock.t += dt
        before = self.world.calls["nmcli device status"]
        self.w.network_monitor_loop(run_once=True, tick_state=self.ts)
        full = self.world.calls["nmcli device status"] > before
        self.full_ticks.append(full)
        return full

    def to_quiet(self) -> None:
        for _ in range(10):
            self.tick()
            if self.ts.phase is self.w.wifi_cadence.Phase.QUIET:
                return
        raise AssertionError(f"never reached QUIET: {self.ts.phase}")

    @property
    def snapshot(self):
        return self.w.SNAPSHOT_STATE.network_status_snapshot


@pytest.fixture()
def drive(watcher):
    world = FakeNetWorld()
    clock = Clock(T0)
    with ExitStack() as stack:
        world_patches(watcher, world, stack, clock=clock)
        stack.enter_context(patch.object(watcher.wifi_fingerprint, "time",
                                         SimpleNamespace(monotonic=clock, sleep=clock.sleep)))
        reader = WorldReader(world, watcher.wifi_fingerprint)
        watcher.loop_wake.clear()
        watcher.control_action_event.clear()
        yield Driver(watcher, world, clock, reader)
    watcher.loop_wake.clear()
    watcher.control_action_event.clear()


def _phase(watcher):
    return watcher.wifi_cadence.Phase


class TestSteadyState:
    def test_boot_then_three_stable_passes_then_quiet(self, drive, watcher):
        P = _phase(watcher)
        drive.tick()
        assert drive.ts.phase is P.SETTLING
        drive.to_quiet()
        assert drive.full_ticks == [True] * 4
        assert drive.snapshot["monitor"]["phase"] == "quiet"

    def test_quiet_tick_runs_no_nmcli_and_publishes_nothing(self, drive):
        drive.to_quiet()
        calls = dict(drive.world.calls)
        snap = drive.snapshot
        assert drive.tick() is False
        assert dict(drive.world.calls) == calls
        assert drive.snapshot is snap

    def test_heartbeat_every_sixty_seconds(self, drive, watcher):
        drive.to_quiet()
        seen = [drive.tick() for _ in range(8)]
        assert seen == [False, False, False, True] * 2
        assert drive.ts.phase is _phase(watcher).QUIET

    def test_last_active_path_seen_advances_on_heartbeats(self, drive, watcher):
        drive.to_quiet()
        start = watcher.STATE.last_active_path_seen
        for _ in range(3):
            drive.tick()
        assert watcher.STATE.last_active_path_seen == start
        drive.tick()
        assert watcher.STATE.last_active_path_seen == drive.clock.t

    def test_one_gateway_nudge_per_tick(self, drive):
        drive.to_quiet()
        drive.world.nudges.clear()
        drive.tick()
        assert drive.world.nudges == [("wlan0", "192.168.1.1")]

    def test_mdns_uses_the_fingerprint_addresses_on_both_tick_kinds(self, drive, watcher):
        drive.to_quiet()
        mdns = watcher.LOOP_CTX.maybe_reannounce_mdns
        mdns.reset_mock()
        drive.tick()            # cheap
        drive.tick(); drive.tick(); drive.tick()   # the last is the heartbeat
        assert [c.args[1] for c in mdns.call_args_list] == [{"wlan0": "192.168.1.23"}] * 4

    def test_debug_level_makes_every_tick_full(self, drive, watcher):
        drive.to_quiet()
        watcher._apply_runtime_level(logging.DEBUG)
        assert all(drive.tick() for _ in range(3))


class TestChanges:
    def test_changed_fingerprint_runs_one_full_pass_and_resettles(self, drive, watcher):
        P = _phase(watcher)
        drive.to_quiet()
        drive.world.ipv4 = "192.168.1.24"
        before = drive.world.calls["nmcli device status"]
        assert drive.tick() is True
        assert drive.world.calls["nmcli device status"] == before + 1
        assert drive.ts.phase is P.SETTLING
        drive.to_quiet()

    def test_ap_pulled_is_seen_within_one_tick(self, drive, watcher):
        drive.to_quiet()
        drive.world.link_down = True
        drive.world.nm_state = "disconnected"
        assert drive.tick() is True                        # the carrier change woke it
        assert drive.ts.phase is _phase(watcher).BUSY      # and recovery keeps ticks full
        assert all(drive.tick() for _ in range(3))

    def test_router_dead_is_condemned_after_two_full_passes(self, drive, watcher):
        drive.to_quiet()
        drive.world.neigh_state = "FAILED"
        assert drive.tick() is True                        # the fingerprint saw the neighbour fail
        assert watcher.STATE.connectivity_ok is True       # one soft failure is held
        assert drive.ts.phase is _phase(watcher).BUSY
        assert drive.tick() is True
        assert watcher.STATE.connectivity_ok is False      # condemned on the second full pass

    def test_dongle_removed(self, drive, watcher):
        drive.to_quiet()
        drive.world.present = False
        assert drive.tick() is True
        assert drive.ts.phase is _phase(watcher).BUSY

    def test_signal_alone_does_not_wake_networkmanager(self, drive):
        drive.to_quiet()
        drive.world.levels = {"wlan0": -80.0}
        assert drive.tick() is False


class TestBusyKeepsTicksFull:
    def test_activation_in_flight(self, drive, watcher):
        drive.to_quiet()
        watcher.STATE.transitioning = True
        try:
            assert all(drive.tick() for _ in range(4))
            assert drive.ts.phase is _phase(watcher).BUSY
        finally:
            watcher.STATE.transitioning = False

    def test_offline_at_boot_runs_every_tick(self, drive, watcher):
        drive.world.nm_state = "disconnected"
        drive.world.ipv4 = ""
        watcher.STATE.connectivity_ok = False
        watcher.STATE.been_online_this_boot = False
        with patch.object(watcher.LOOP_CTX, "submit_client_activation", return_value=False), \
             patch.object(watcher.LOOP_CTX, "enter_setup_mode"):
            assert all(drive.tick() for _ in range(5))
        assert drive.ts.phase is _phase(watcher).BOOT


class TestFailSafe:
    def test_failed_fingerprint_runs_full_and_warns_once(self, drive, watcher, caplog):
        drive.to_quiet()
        drive.reader.fail = True
        with caplog.at_level(logging.WARNING):
            assert all(drive.tick() for _ in range(5))
        warnings = [r for r in caplog.records if "change detector unreadable" in r.getMessage()]
        assert len(warnings) == 1
        drive.reader.fail = False
        assert drive.tick() is True          # differs from the failed reading

    def test_no_detector_means_every_tick_full(self, drive, watcher):
        drive.ts.reader = None
        assert all(drive.tick() for _ in range(6))

    def test_heartbeat_overrun_forces_a_full_pass(self, drive, watcher):
        drive.to_quiet()
        with patch.object(watcher.wifi_cadence, "heartbeat_due", return_value=False):
            seen = [drive.tick() for _ in range(9)]
        assert seen[:8] == [False] * 8
        assert seen[8] is True               # 135 s without a full pass


class TestWakeAndControl:
    def test_queued_disruptive_action_wakes_and_is_consumed_next_tick(self, drive, watcher):
        drive.to_quiet()
        with watcher.state_lock:
            watcher.wifi_web._queue_control_action(watcher.WEB_CTX, "start_setup")
        assert watcher.loop_wake.is_set()
        drive.ts.woken = watcher._sleep_monitor_interval()    # returns at once
        assert drive.ts.woken is True
        with patch.object(watcher.LOOP_CTX, "process_control_action") as process:
            assert drive.tick(dt=0.5) is False   # phase A owned the tick
        process.assert_called_once_with("start_setup", {})
        assert not watcher.loop_wake.is_set()

    def test_deferred_disruptive_action_does_not_wake_again(self, drive, watcher):
        drive.to_quiet()
        watcher.STATE.transitioning = True
        try:
            with watcher.state_lock:
                watcher.wifi_web._queue_control_action(watcher.WEB_CTX, "start_setup")
            with patch.object(watcher.LOOP_CTX, "process_control_action") as process:
                drive.tick()
            process.assert_not_called()
            assert watcher.control_action_event.is_set()     # still queued
            assert not watcher.loop_wake.is_set()            # but the sleep is not cut short
        finally:
            watcher.STATE.transitioning = False
            with watcher.state_lock:
                watcher.CONTROL_STATE.pending_control_action = ""

    def test_non_disruptive_action_tick_is_full_and_publishes(self, drive, watcher):
        drive.to_quiet()
        snap = drive.snapshot
        with watcher.state_lock:
            watcher.wifi_web._queue_control_action(watcher.WEB_CTX, "set_wifi_txpower",
                                                   {"level": "high"})
        drive.ts.woken = True
        with patch.object(watcher.LOOP_CTX, "process_control_action") as process:
            assert drive.tick(dt=1.0) is True
        process.assert_called_once_with("set_wifi_txpower", {"level": "high"})
        assert drive.snapshot is not snap

    def test_worker_result_is_applied_before_the_episode_step(self, watcher):
        phase_a = watcher._monitor_phase_lists(watcher.wifi_loop.LoopState())[0]
        names = [p.func.__name__ for p in phase_a[:2]]
        assert names == ["step_apply_activation_result", "step_reconnect_episode"]


class TestSignalRefresh:
    def test_small_jitter_does_not_republish(self, drive):
        drive.to_quiet()
        snap = drive.snapshot
        drive.world.levels = {"wlan0": -57.0}
        drive.tick()
        assert drive.snapshot is snap

    def test_a_grade_change_republishes_copy_on_write(self, drive):
        drive.to_quiet()
        snap = drive.snapshot
        frozen = copy.deepcopy(snap)
        drive.world.levels = {"wlan0": -66.0}
        assert drive.tick() is False
        fresh = drive.snapshot
        assert fresh is not snap
        assert snap == frozen                                   # nothing published was written to
        assert fresh["device"]["primary_signal"]["dbm"] == -66.0
        assert fresh["device"]["primary_signal"]["grade"] == "normal"
        assert fresh["adapters"][0]["facts"]["signal_dbm"] == -66.0
        assert fresh["monitor"]["last_tick"] == "cheap"
        assert fresh["monitor"]["last_full_pass_at"] == snap["monitor"]["last_full_pass_at"]
        assert fresh["connectivity"] is snap["connectivity"]   # untouched parts are shared

    def test_full_pass_publishes_signal(self, drive):
        drive.tick()
        sig = drive.snapshot["device"]["primary_signal"]
        assert (sig["dbm"], sig["grade"], sig["band"]) == (-56.0, "strong", "2.4 GHz")
        assert drive.snapshot["monitor"]["last_tick"] == "full"

    def test_band_read_once_per_full_pass_and_never_on_cheap_ticks(self, drive):
        drive.to_quiet()
        assert drive.world.calls["iw link"] == 4
        drive.world.freq = 5180
        drive.world.levels = {"wlan0": -70.0}
        drive.tick()                                         # cheap, signal moved
        assert drive.world.calls["iw link"] == 4
        assert drive.snapshot["device"]["primary_signal"]["band"] == "2.4 GHz"
        drive.tick(); drive.tick(); drive.tick()             # the heartbeat reads it again
        assert drive.world.calls["iw link"] == 5
        assert drive.snapshot["device"]["primary_signal"]["band"] == "5 GHz"


class TestJobDue:
    def test_never_scanned_adoption_candidate_is_not_due(self, drive, watcher):
        watcher.ADOPTION_STATE.pending_usb_adoption_mac = "aa:bb:cc:dd:ee:99"
        watcher.ADOPTION_STATE.last_adoption_scan = None
        inputs = watcher._cadence_inputs(drive.ts, T0, None, False, False, False)
        assert inputs.job_due is False

    def test_scanned_candidate_rescan_is_due(self, drive, watcher):
        watcher.ADOPTION_STATE.pending_usb_adoption_mac = "aa:bb:cc:dd:ee:99"
        watcher.ADOPTION_STATE.last_adoption_scan = T0 - watcher.ADOPTION_SCAN_INTERVAL
        inputs = watcher._cadence_inputs(drive.ts, T0, None, False, False, False)
        assert inputs.job_due is True


def test_mdns_set_from_the_fingerprint_never_reads_the_address_table(watcher):
    """One source on every tick: a secondary address the table would list
    cannot make the set alternate and restart avahi at each heartbeat."""
    with patch.object(watcher.wifi_net, "list_interface_addresses",
                      side_effect=AssertionError("must not read the address table")), \
         patch.object(watcher.wifi_mdns, "restart_avahi_daemon") as restart:
        for t in range(0, 600, 15):
            watcher.wifi_mdns.maybe_reannounce_mdns(
                watcher.MDNS_CTX, float(t), {"wlan0": "192.168.1.23", "lo": "127.0.0.1"})
    restart.assert_not_called()
    assert watcher.MDNS_STATE.mdns_address_set == frozenset({("wlan0", "192.168.1.23")})
