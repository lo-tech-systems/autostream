"""Tests for platform/wifi_cadence.py: the pure monitor-pass cadence.

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
_PLATFORM = str(REPO_ROOT / "platform")
if _PLATFORM not in sys.path:
    sys.path.insert(0, _PLATFORM)

import wifi_cadence as cad  # noqa: E402
from wifi_cadence import CadenceInputs, PassOutcome, Phase  # noqa: E402

QUIET_TRIGGERS = ("fingerprint_changed", "fingerprint_failed", "control_queued", "woken",
                  "job_due", "heartbeat_due", "debug_logging")


class TestDecide:
    @pytest.mark.parametrize("phase", [Phase.BOOT, Phase.BUSY, Phase.SETTLING])
    def test_non_quiet_phases_always_run_full(self, phase):
        d = cad.decide(phase, 1, CadenceInputs())
        assert d.run_full is True
        assert d.reason == phase.value

    def test_quiet_without_a_trigger_is_cheap(self):
        d = cad.decide(Phase.QUIET, 0, CadenceInputs(healthy=True))
        assert d == cad.Decision(False, "quiet")

    @pytest.mark.parametrize("trigger", QUIET_TRIGGERS)
    def test_each_quiet_trigger_runs_full(self, trigger):
        d = cad.decide(Phase.QUIET, 0, CadenceInputs(healthy=True, **{trigger: True}))
        assert d.run_full is True
        assert d.reason

    def test_failed_fingerprint_reason(self):
        d = cad.decide(Phase.QUIET, 0, CadenceInputs(healthy=True, fingerprint_failed=True,
                                                     fingerprint_changed=True))
        assert d.reason == "fingerprint unreadable"

    def test_debug_forces_full(self):
        d = cad.decide(Phase.QUIET, 0, CadenceInputs(healthy=True, debug_logging=True))
        assert d.reason == "debug logging"

    def test_busy_or_unhealthy_in_quiet_fails_safe_to_full(self):
        assert cad.decide(Phase.QUIET, 0, CadenceInputs(busy=True, healthy=True)).reason == "busy"
        assert cad.decide(Phase.QUIET, 0, CadenceInputs(healthy=False)).reason == "unhealthy"


class TestAfterFullPass:
    OK = PassOutcome(healthy=True, busy=False, fingerprint_changed=False)
    CHANGED = PassOutcome(healthy=True, busy=False, fingerprint_changed=True)
    UNHEALTHY = PassOutcome(healthy=False, busy=False, fingerprint_changed=False)
    BUSY = PassOutcome(healthy=True, busy=True, fingerprint_changed=False)

    @pytest.mark.parametrize("phase", [Phase.BOOT, Phase.BUSY])
    def test_settles_when_healthy_and_not_busy(self, phase):
        assert cad.after_full_pass(phase, 0, self.OK) == (Phase.SETTLING, 0)
        assert cad.after_full_pass(phase, 0, self.CHANGED) == (Phase.SETTLING, 0)

    @pytest.mark.parametrize("phase", [Phase.BOOT, Phase.BUSY])
    @pytest.mark.parametrize("outcome", ["UNHEALTHY", "BUSY"])
    def test_stays_while_unhealthy_or_busy(self, phase, outcome):
        assert cad.after_full_pass(phase, 0, getattr(self, outcome)) == (phase, 0)

    @pytest.mark.parametrize("outcome", ["UNHEALTHY", "BUSY"])
    def test_settling_falls_back_to_busy(self, outcome):
        assert cad.after_full_pass(Phase.SETTLING, 2, getattr(self, outcome)) == (Phase.BUSY, 0)

    def test_settling_counts_stable_passes_to_quiet(self):
        phase, n = Phase.SETTLING, 0
        seen = []
        for _ in range(cad.STABLE_PASSES):
            phase, n = cad.after_full_pass(phase, n, self.OK)
            seen.append((phase, n))
        assert seen == [(Phase.SETTLING, 1), (Phase.SETTLING, 2), (Phase.QUIET, 0)]

    def test_a_change_resets_the_stable_count(self):
        assert cad.after_full_pass(Phase.SETTLING, 2, self.CHANGED) == (Phase.SETTLING, 0)

    def test_quiet_stays_quiet(self):
        assert cad.after_full_pass(Phase.QUIET, 0, self.OK) == (Phase.QUIET, 0)

    def test_quiet_change_goes_to_settling(self):
        assert cad.after_full_pass(Phase.QUIET, 0, self.CHANGED) == (Phase.SETTLING, 0)

    @pytest.mark.parametrize("outcome", ["UNHEALTHY", "BUSY"])
    def test_quiet_to_busy(self, outcome):
        assert cad.after_full_pass(Phase.QUIET, 0, getattr(self, outcome)) == (Phase.BUSY, 0)

    def test_three_full_passes_after_a_change_cover_every_two_pass_debounce(self):
        # From the pass that sees a change, the next STABLE_PASSES passes are
        # all full: a 2-pass debounce that starts on any of them completes.
        phase, n = cad.after_full_pass(Phase.QUIET, 0, self.CHANGED)
        full = 1
        while phase is not Phase.QUIET:
            assert cad.decide(phase, n, CadenceInputs(healthy=True)).run_full
            phase, n = cad.after_full_pass(phase, n, self.OK)
            full += 1
        assert full == 1 + cad.STABLE_PASSES


class TestTimers:
    def test_heartbeat(self):
        assert cad.heartbeat_due(100.0, None) is True
        assert cad.heartbeat_due(100.0, 41.0) is False
        assert cad.heartbeat_due(100.0, 40.0) is True

    def test_overrun_is_twice_the_heartbeat(self):
        assert cad.heartbeat_overrun(100.0, None) is False
        assert cad.heartbeat_overrun(100.0, 100.0 - 2 * cad.HEARTBEAT_INTERVAL) is False
        assert cad.heartbeat_overrun(100.0, 99.0 - 2 * cad.HEARTBEAT_INTERVAL) is True

    def _job(self, **kw):
        base = dict(survey_eligible=False, last_survey_at=None, survey_interval=60.0,
                    adoption_pending=False, last_adoption_scan=None, adoption_interval=300.0)
        base.update(kw)
        return cad.job_due(1000.0, **base)

    def test_no_job(self):
        assert self._job() is False

    def test_survey_due_only_when_eligible(self):
        assert self._job(survey_eligible=True, last_survey_at=None) is True
        assert self._job(survey_eligible=True, last_survey_at=940.0) is True
        assert self._job(survey_eligible=True, last_survey_at=941.0) is False
        assert self._job(survey_eligible=False, last_survey_at=None) is False

    def test_adoption_rescan_due_after_the_interval(self):
        assert self._job(adoption_pending=True, last_adoption_scan=700.0) is True
        assert self._job(adoption_pending=True, last_adoption_scan=701.0) is False

    def test_never_scanned_candidate_is_not_due(self):
        assert self._job(adoption_pending=True, last_adoption_scan=None) is False

    def test_scanned_without_a_pending_candidate_is_not_due(self):
        assert self._job(adoption_pending=False, last_adoption_scan=0.0) is False


class TestTrackers:
    def test_detector_warning_fires_once_at_the_threshold(self):
        streak, fired = 0, []
        for _ in range(6):
            streak, warn = cad.detector_fail_step(streak, True)
            fired.append(warn)
        assert fired == [False, False, True, False, False, False]
        assert cad.detector_fail_step(streak, False) == (0, False)

    def test_quiet_overdue_fires_once_then_hourly(self):
        since = last = None
        fires = []
        for t in range(0, 4500, 15):
            since, last, fire = cad.quiet_overdue_step(since, last, float(t), Phase.SETTLING, True)
            if fire:
                fires.append(t)
        assert fires[0] >= cad.QUIET_OVERDUE
        assert fires[0] < cad.QUIET_OVERDUE + 15
        assert len(fires) == 2 and fires[1] - fires[0] >= cad.QUIET_OVERDUE_REPEAT

    def test_quiet_overdue_resets_when_quiet_or_unhealthy(self):
        since, last, _ = cad.quiet_overdue_step(None, None, 0.0, Phase.SETTLING, True)
        assert since == 0.0
        assert cad.quiet_overdue_step(since, last, 500.0, Phase.QUIET, True)[0] is None
        assert cad.quiet_overdue_step(since, last, 500.0, Phase.BUSY, False)[0] is None
