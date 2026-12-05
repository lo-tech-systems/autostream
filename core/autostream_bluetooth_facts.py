"""autostream_bluetooth_facts.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

Unprivileged, non-socket fact-checks for the optional Bluetooth-input
subsystem: whether the unit is installed at all, whether it is
enabled/running, whether the onboard radio (as opposed to a USB
adapter) is in use, and whether this board may use the onboard radio at
all.

These are plain filesystem and text-scan reads, not socket I/O to the
``autostream_bluetooth`` peer daemon, so they live here rather than in
the socket client. Callers, the web layer included, import them from
this module.
"""

from __future__ import annotations

import logging
import os
from typing import Optional

logger = logging.getLogger(__name__)

_DEFAULT_UNIT_PATH = "/etc/systemd/system/autostream_bluetooth.service"
_DEFAULT_BOOT_CONFIG_PATH = "/boot/firmware/config.txt"
_DEFAULT_SYSTEMD_DIR = "/etc/systemd/system"
# The directory `systemctl enable` links the unit into: its [Install]
# WantedBy= target, plus ".wants".
_WANTS_DIR = "multi-user.target.wants"
_DISABLE_BT_OVERLAY = "dtoverlay=disable-bt"
# A power board that takes the PL011 UART moves the onboard radio to the
# mini UART, where its audio breaks up badly enough to be unusable.
_MINIUART_BT_OVERLAY = "dtoverlay=miniuart-bt"

# Why the onboard radio may not be turned on, as onboard_radio_refused
# reports it: a power board that takes the PL011 UART leaves the radio on
# the mini UART. The card's texts turn a reason into its sentence.
ONBOARD_REFUSED_POWER_BOARD = "power_board"


def bluetooth_installed(unit_path: Optional[str] = None) -> bool:
    """Return True when the Bluetooth-input systemd unit is installed.

    The installer always writes the unit file (disabled) once the
    Bluetooth-input subsystem is present on this build; this is a plain
    filesystem check, not a systemd query, so it works even while the
    service itself is stopped/disabled. Path is overridable via
    ``AUTOSTREAM_BT_UNIT_PATH`` (or the ``unit_path`` argument, for tests).
    """
    path = (
        unit_path
        or os.environ.get("AUTOSTREAM_BT_UNIT_PATH", "").strip()
        or _DEFAULT_UNIT_PATH
    )
    try:
        return os.path.isfile(path)
    except OSError:
        return False


def bluetooth_services_enabled(
    unit_name: str = "autostream_bluetooth", systemd_dir: Optional[str] = None,
) -> bool:
    """Return True when the Bluetooth-input systemd unit is enabled.

    ``systemctl enable`` links the unit into its WantedBy target's
    ``.wants`` directory, so this is a file check, not a systemd query or a
    spawned tool: enabled when that link reaches a regular file. A missing
    link, a dangling one or a unit masked to /dev/null resolve to False, and
    nothing here raises, so callers (page renders, status routes, gating
    helpers) need no error handling. The directory is overridable via
    ``AUTOSTREAM_SYSTEMD_DIR`` (or ``systemd_dir``, for tests).
    """
    directory = (
        systemd_dir
        or os.environ.get("AUTOSTREAM_SYSTEMD_DIR", "").strip()
        or _DEFAULT_SYSTEMD_DIR
    )
    unit = unit_name if unit_name.endswith(".service") else unit_name + ".service"
    return os.path.isfile(os.path.join(directory, _WANTS_DIR, unit))


def read_boot_config(config_path: Optional[str] = None) -> Optional[str]:
    """The boot config's text, or None when it cannot be read. A caller that
    runs both checks below reads the file once with this and passes the
    text to each. Path is overridable as for ``bluetooth_onboard_enabled``.
    """
    try:
        with open(_boot_config_path(config_path), "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def bluetooth_onboard_enabled(
    config_path: Optional[str] = None, *, config_text: Optional[str] = None,
) -> bool:
    """Return True when the onboard Bluetooth radio is in use.

    The onboard radio is disabled by default on every appliance via a
    ``dtoverlay=disable-bt`` line in ``/boot/firmware/config.txt`` (written
    universally at install time); the "Use onboard bluetooth device" toggle
    removes that line to re-enable it. The file is world-readable, so this
    is a plain text scan -- a missing file (unexpected, but tolerated)
    resolves to False, matching the appliance-wide default. Path is
    overridable via ``AUTOSTREAM_BOOT_CONFIG_PATH`` (or ``config_path``, for
    tests). ``config_text`` is the file's text when the caller has already
    read it (``read_boot_config``); None reads the file.
    """
    text = config_text if config_text is not None else read_boot_config(config_path)
    if text is None:
        return False
    for line in text.split("\n"):
        if line.strip() == _DISABLE_BT_OVERLAY:
            return False
    return True


def _boot_config_path(config_path: Optional[str]) -> str:
    return (
        config_path
        or os.environ.get("AUTOSTREAM_BOOT_CONFIG_PATH", "").strip()
        or _DEFAULT_BOOT_CONFIG_PATH
    )


def onboard_radio_refused(
    config_path: Optional[str] = None, *, config_text: Optional[str] = None,
) -> Optional[str]:
    """Return why the onboard radio may not be enabled on this board, as a
    reason code (``ONBOARD_REFUSED_POWER_BOARD``), or None when it may.

    Refused when ``/boot/firmware/config.txt`` loads the ``miniuart-bt``
    overlay (with or without parameters): the board's power hardware has
    the PL011 UART, and the radio on the mini UART loses too much audio to
    be any use. Commented-out lines do not count. A missing or unreadable
    file refuses nothing. Path is overridable as for
    ``bluetooth_onboard_enabled``. ``config_text`` is the file's text when
    the caller has already read it; None reads the file, as for
    ``bluetooth_onboard_enabled``.
    """
    text = config_text if config_text is not None else read_boot_config(config_path)
    if text is None:
        return None
    for line in text.split("\n"):
        entry = line.strip()
        if entry == _MINIUART_BT_OVERLAY or entry.startswith(_MINIUART_BT_OVERLAY + ","):
            return ONBOARD_REFUSED_POWER_BOARD
    return None
