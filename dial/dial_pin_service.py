"""dial_pin_service.py: the dial's own PIN, one set of rules for every route.

The management API (dial_http_server) and the panel's keypad
(dial_display_pin) both check and change the dial's PIN here:

- A new PIN is exactly PIN_LENGTH digits, whichever route sets it. A longer
  PIN stored by an older release still verifies until it is changed.
- verify() accepts the user PIN, or the factory PIN while the dial has been
  up less than FACTORY_WINDOW_S (never when the uptime cannot be read), as
  the appliance accepts its own. Every check goes through
  dial_pin_guard.authorise, so the attempt counting and back-off are the
  same everywhere; the panel counts under its own client key, PANEL, apart
  from any network address.
- commit() saves the settings file (0600) and swaps the live config; the
  config listeners then end the HD page's LAN sessions when the PIN has
  changed. set_pin() is the panel's way in to it.

The factory PIN is the first non-empty line of the boot partition's pin.txt,
read fresh at every check. Nothing here logs a PIN: only that it changed and
by which route, and for an accepted factory PIN the uptime.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import copy
import logging
import re
from typing import Callable, NamedTuple

import dial_pin_guard

PIN_LENGTH = 4
# ASCII digits only (\d would also take other scripts' digits).
_NEW_PIN = re.compile(r"[0-9]{%d}" % PIN_LENGTH)

# The panel's client key for the attempt counting: never a network address.
PANEL = "panel"

# The routes a PIN change can come by, as the log names them.
ROUTE_API = "management API"
ROUTE_RECOVERY = "PIN recovery"
ROUTE_PANEL = "panel"

# Where the installer writes the factory PIN, in the order the appliance
# reads its own.
FACTORY_PIN_PATHS = ("/boot/pin.txt", "/boot/firmware/pin.txt")
UPTIME_PATH = "/proc/uptime"
FACTORY_WINDOW_S = 30 * 60

# What a check says.
VERIFY_OK = "ok"
VERIFY_WRONG = "wrong"
VERIFY_WAIT = "wait"


class PinCheck(NamedTuple):
    """The outcome of a check (VERIFY_*), and during a wait its whole
    seconds left and when that count next drops, on the caller's clock
    (else 0 and None)."""
    outcome: str
    wait_s: int
    wake_at: "float | None"


def valid_new_pin(pin) -> bool:
    """Whether *pin* may be set as the dial's PIN: exactly PIN_LENGTH
    digits."""
    return isinstance(pin, str) and _NEW_PIN.fullmatch(pin) is not None


def panel_can_type(pin: str) -> bool:
    """Whether the panel's keypad can type the stored *pin* (none set, or
    one of PIN_LENGTH digits)."""
    return pin == "" or valid_new_pin(pin)


def factory_pin() -> str:
    """The factory PIN, read now, or "" when there is none. The first
    candidate file that exists decides, as the appliance's reading does."""
    for path in FACTORY_PIN_PATHS:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.strip():
                        return line.strip()
            return ""
        except FileNotFoundError:
            continue
        except OSError:
            return ""
    return ""


def uptime_seconds() -> "float | None":
    """Seconds since boot, or None when they cannot be read."""
    try:
        with open(UPTIME_PATH, "r", encoding="ascii") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _wait(client: str, now: float) -> tuple[int, "float | None"]:
    """(whole seconds of *client*'s back-off left, when that count next
    drops on the clock *now* is read from), or (0, None)."""
    left = dial_pin_guard.wait_left(client)
    if left <= 0:
        return 0, None
    wait_s = int(left) + 1
    return wait_s, now + (left - (wait_s - 1))


class DialPinService:
    """The dial PIN's checks and changes. *config* returns the live config;
    *update_cfg* swaps a new one in (and runs the config listeners)."""

    def __init__(self, config: Callable, update_cfg: Callable) -> None:
        self._config = config
        self._update_cfg = update_cfg

    def pin_set(self) -> bool:
        """Whether a user PIN is set."""
        return bool(self._config().pin)

    def panel_can_type(self) -> bool:
        """Whether the stored PIN is one the panel's keypad can type."""
        return panel_can_type(self._config().pin)

    def wait(self, client: str, now: float) -> tuple[int, "float | None"]:
        """*client*'s back-off as (whole seconds left, when that next
        drops on *now*'s clock), or (0, None)."""
        return _wait(client, now)

    def verify(self, client: str, supplied, now: float) -> PinCheck:
        """Check *supplied* from *client* against the user PIN, and the
        factory PIN early after boot. A client backed off is refused
        unchecked; a wrong PIN counts towards the back-off."""
        expected = self._config().pin
        also = ()
        uptime = None
        factory = factory_pin()
        if factory:
            uptime = uptime_seconds()
            if uptime is not None and uptime < FACTORY_WINDOW_S:
                also = (factory,)
        verdict = dial_pin_guard.authorise(client, supplied, expected, also=also)
        if verdict.ok:
            if also and not dial_pin_guard.pin_matches(supplied, expected):
                logging.info("dial PIN: factory PIN accepted (uptime=%.0fs)", uptime)
            return PinCheck(VERIFY_OK, 0, None)
        if verdict.wait_s:
            wait_s, wake_at = _wait(client, now)
            return PinCheck(VERIFY_WAIT, wait_s or verdict.wait_s, wake_at)
        return PinCheck(VERIFY_WRONG, 0, None)

    def commit(self, new_cfg, route: str) -> bool:
        """Save *new_cfg* (mode 0600) and make it the live config, which
        ends the HD page's LAN sessions when its PIN differs. Logs a PIN
        change with its route, never the PIN. False when the save failed
        (logged; the live config is then unchanged)."""
        from dial_config import save_config
        old = self._config().pin
        try:
            save_config(new_cfg)
        except Exception as e:
            logging.warning("save_config failed: %s", e)
            return False
        self._update_cfg(new_cfg)
        if new_cfg.pin != old:
            change = "cleared" if not new_cfg.pin else ("changed" if old else "set")
            logging.info("dial PIN %s (%s)", change, route)
        return True

    def set_pin(self, new: str, route: str = ROUTE_PANEL) -> bool:
        """Make *new* the dial's PIN. False when it is not PIN_LENGTH digits
        or the save failed."""
        if not valid_new_pin(new):
            return False
        new_cfg = copy.copy(self._config())
        new_cfg.pin = new
        return self.commit(new_cfg, route)
