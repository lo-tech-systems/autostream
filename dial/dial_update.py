"""dial_update.py: the dial's own software update, checked and started.

Two calls with fixed arguments and nothing else: the check runs the updater's
"check" verb unprivileged, and the start runs the admin helper's
"run-updater" verb, which the sudo grant names exactly. Neither takes a
channel, tag or URL; the updater reads the channel from the settings file,
so the check and the update always look at the same release. Any failure,
an exception included, comes back as a failure value, never raised.

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import json
import logging
import subprocess
from dataclasses import dataclass

import dial_admin

UPDATER_CMD = "/usr/local/libexec/autostream/autostream_dial_updater"
CHECK_TIMEOUT_S = 30
START_TIMEOUT_S = 5


@dataclass(frozen=True)
class CheckResult:
    """What a successful check found. The updater's release notes are left
    out on purpose: nothing the dial shows needs them."""
    installed: str
    candidate: str
    update_available: bool
    channel: str


def _parse_check(stdout: str) -> CheckResult | None:
    """The updater's check output as a CheckResult, or None when it is not
    a successful, well-formed reply."""
    reply = json.loads(stdout)
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        return None
    fields = (reply.get("installed"), reply.get("candidate"), reply.get("channel"))
    available = reply.get("update_available")
    if not all(isinstance(f, str) for f in fields) or not isinstance(available, bool):
        return None
    return CheckResult(fields[0], fields[1], available, fields[2])


def check_for_update() -> CheckResult | None:
    """Ask the updater whether a newer release is published (a GitHub
    look-up, up to CHECK_TIMEOUT_S). None on any failure. Blocks: run it on
    a worker thread."""
    try:
        r = subprocess.run([UPDATER_CMD, "check"], capture_output=True, text=True, timeout=CHECK_TIMEOUT_S)
        result = _parse_check(r.stdout) if r.returncode == 0 else None
    except Exception as e:
        logging.warning("update check failed: %s", e)
        return None
    if result is None:
        logging.warning("update check failed (rc=%s)", r.returncode)
    return result


def start_update() -> bool:
    """Schedule the updater's run through the admin helper. True when it
    was scheduled; the run itself reports through the update result file."""
    try:
        r = dial_admin.run_admin("run-updater", timeout=START_TIMEOUT_S, capture=True)
    except Exception as e:
        logging.warning("update start failed: %s", e)
        return False
    if r.returncode != 0:
        logging.warning("update start failed (rc=%d)", r.returncode)
        return False
    return True
