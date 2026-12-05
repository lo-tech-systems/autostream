"""Pure monitor-pass cadence for the Wi-Fi watcher.

The watcher ticks every 15 s.  On most ticks it compares a cheap kernel
fingerprint of the network with the last one; this module decides, from
that and a few plain facts about the watcher's state, whether the tick runs
the full NetworkManager-backed pass or stays cheap, and tracks the phase
that decision depends on:

    BOOT      no full pass has been healthy yet this boot: every tick is full
    BUSY      a transition is in progress or the last full pass was
              unhealthy: every tick is full
    SETTLING  healthy after a change: every tick is full until
              STABLE_PASSES healthy, fingerprint-stable passes have run
    QUIET     steady state: a full pass only on a trigger (a fingerprint
              change or failure, a queued control action, a wake, a due job,
              the heartbeat, debug logging, or a transition or unhealthy
              verdict the phase has not caught up with), otherwise cheap

Every pass-counted debounce in the watcher completes within STABLE_PASSES
consecutive full passes, so a change is always followed by enough full
passes for its counters to finish; a cheap tick never changes the phase.

Nothing here reads ``STATE``, runs a subprocess, logs, or performs an
effect; the loop gathers the inputs, applies the verdicts and logs.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

STABLE_PASSES = 3          # healthy, fingerprint-stable full passes before going quiet
HEARTBEAT_INTERVAL = 60    # seconds between full passes while quiet
DETECTOR_FAIL_WARN = 3     # consecutive failed fingerprints before one warning line
QUIET_OVERDUE = 600        # seconds healthy without reaching QUIET before one info line
QUIET_OVERDUE_REPEAT = 3600  # seconds between repeats of that line


class Phase(Enum):
    BOOT = "boot"
    BUSY = "busy"
    SETTLING = "settling"
    QUIET = "quiet"


@dataclass(frozen=True)
class CadenceInputs:
    """The plain facts a tick decides on, gathered at the top of the tick."""
    fingerprint_changed: bool = False
    fingerprint_failed: bool = False
    busy: bool = False
    healthy: bool = False
    control_queued: bool = False
    woken: bool = False
    job_due: bool = False
    heartbeat_due: bool = False
    debug_logging: bool = False


@dataclass(frozen=True)
class Decision:
    run_full: bool
    reason: str


@dataclass(frozen=True)
class PassOutcome:
    """How things stand once a full pass has run."""
    healthy: bool
    busy: bool
    fingerprint_changed: bool


# The quiet-phase triggers, in the order the reason names the first that holds.
_QUIET_TRIGGERS = (
    ("fingerprint_failed", "fingerprint unreadable"),
    ("fingerprint_changed", "fingerprint changed"),
    ("control_queued", "control action queued"),
    ("woken", "woken"),
    ("job_due", "job due"),
    ("debug_logging", "debug logging"),
    ("heartbeat_due", "heartbeat"),
)

# Phases in which every tick is a full pass, with the reason it gives.
_ALWAYS_FULL = {
    Phase.BOOT: "boot",
    Phase.BUSY: "busy",
    Phase.SETTLING: "settling",
}


def decide(phase: Phase, stable_count: int, inputs: CadenceInputs) -> Decision:
    """Whether this tick runs the full pass, and why.

    In QUIET a transition in progress or an unhealthy last pass also runs a
    full pass: the phase normally left QUIET already, and when in doubt the
    full pass is the safe answer.
    """
    reason = _ALWAYS_FULL.get(phase)
    if reason is not None:
        return Decision(True, reason)
    if inputs.busy:
        return Decision(True, "busy")
    if not inputs.healthy:
        return Decision(True, "unhealthy")
    for attr, why in _QUIET_TRIGGERS:
        if getattr(inputs, attr):
            return Decision(True, why)
    return Decision(False, "quiet")


def after_full_pass(phase: Phase, stable_count: int,
                    outcome: PassOutcome) -> "tuple[Phase, int]":
    """The phase and stable-pass count once a full pass has run."""
    settled = outcome.healthy and not outcome.busy
    if phase in (Phase.BOOT, Phase.BUSY):
        return (Phase.SETTLING, 0) if settled else (phase, 0)
    if not settled:
        return Phase.BUSY, 0
    if outcome.fingerprint_changed:
        return Phase.SETTLING, 0
    if phase is Phase.QUIET:
        return Phase.QUIET, 0
    count = stable_count + 1
    return (Phase.QUIET, 0) if count >= STABLE_PASSES else (Phase.SETTLING, count)


def job_due(now: float, *, survey_eligible: bool, last_survey_at: Optional[float],
            survey_interval: float, adoption_pending: bool,
            last_adoption_scan: Optional[float], adoption_interval: float) -> bool:
    """True when a time-gated job of the full pass is due.

    The BSSID survey is due when its preconditions held at the last full
    pass (*survey_eligible*: roaming managed, a healthy USB client) and its
    interval has elapsed.  The adoption re-scan is due when a USB candidate
    is pending and its last scan is older than the interval; a candidate
    never scanned yet (held back while playback was active or uncertain) is
    not due, it rides the heartbeat.
    """
    survey = survey_eligible and (last_survey_at is None
                                  or now - last_survey_at >= survey_interval)
    adoption = (adoption_pending and last_adoption_scan is not None
                and now - last_adoption_scan >= adoption_interval)
    return survey or adoption


def heartbeat_due(now: float, last_full_pass_at: Optional[float]) -> bool:
    """True when the quiet-phase heartbeat is due (or no full pass has run)."""
    return last_full_pass_at is None or now - last_full_pass_at >= HEARTBEAT_INTERVAL


def heartbeat_overrun(now: float, last_full_pass_at: Optional[float]) -> bool:
    """True when no full pass has run for twice the heartbeat: whatever the
    phase says, run one (a backstop against a cadence bug or a clock jump)."""
    return last_full_pass_at is not None and now - last_full_pass_at > 2 * HEARTBEAT_INTERVAL


def detector_fail_step(streak: int, failed: bool) -> "tuple[int, bool]":
    """(new streak, warn now) for one fingerprint reading: the warning is
    due once, when DETECTOR_FAIL_WARN consecutive readings have failed."""
    if not failed:
        return 0, False
    streak += 1
    return streak, streak == DETECTOR_FAIL_WARN


def quiet_overdue_step(healthy_since: Optional[float], last_logged: Optional[float],
                       now: float, phase: Phase,
                       healthy: bool) -> "tuple[Optional[float], Optional[float], bool]":
    """Track how long the device has been healthy without reaching QUIET.

    Returns (healthy_since, last_logged, fire): *fire* is True once the
    device has been healthy and not quiet for QUIET_OVERDUE seconds, and
    again at most every QUIET_OVERDUE_REPEAT seconds while that lasts.  A
    flapping fingerprint field is the usual cause, and the line that fires
    names it.
    """
    if phase is Phase.QUIET or not healthy:
        return None, last_logged, False
    if healthy_since is None:
        return now, last_logged, False
    if now - healthy_since < QUIET_OVERDUE:
        return healthy_since, last_logged, False
    if last_logged is not None and now - last_logged < QUIET_OVERDUE_REPEAT:
        return healthy_since, last_logged, False
    return healthy_since, now, True
