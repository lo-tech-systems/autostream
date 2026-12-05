"""autostream_bluetooth_facts.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

Unprivileged, non-socket fact-checks for the optional Bluetooth-input
subsystem: whether the unit is installed at all, whether it is
enabled/running, whether the onboard radio (as opposed to a USB
adapter) is in use, how each Bluetooth adapter is attached (USB, the
mini UART or otherwise), and whether this board may use the onboard
radio at all.

These are plain filesystem and text-scan reads, not socket I/O to the
``autostream_bluetooth`` peer daemon, so they live here rather than in
the socket client. Callers, the web layer included, import them from
this module.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Optional

from autostream_bluetooth_protocol import ADAPTER_REFUSED_MINI_UART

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

_DEFAULT_SYSFS_ROOT = "/sys"
# The device-tree compatible string of the Pi's mini UART (the "aux" UART).
# A radio behind it loses too much audio to be any use.
MINI_UART_COMPATIBLE = "brcm,bcm2835-aux-uart"
# How an adapter is attached, as hci_bus reports it.
HCI_BUS_USB = "usb"
HCI_BUS_MINI_UART = "mini_uart"
HCI_BUS_OTHER = "other"
_HCI_NAME_RE = re.compile(r"hci[0-9]+")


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


def _sysfs_root(sysfs_root: Optional[str]) -> str:
    return (
        sysfs_root
        or os.environ.get("AUTOSTREAM_SYSFS_ROOT", "").strip()
        or _DEFAULT_SYSFS_ROOT
    )


def _of_compatible(device_path: str) -> tuple:
    """The device-tree compatible strings of the device at *device_path*,
    or () when it has none or they cannot be read."""
    try:
        with open(os.path.join(device_path, "of_node", "compatible"), "rb") as f:
            data = f.read(4096)
    except OSError:
        return ()
    return tuple(part.decode("ascii", "replace") for part in data.split(b"\0") if part)


def hci_bus(hci_name: str, sysfs_root: Optional[str] = None) -> Optional[str]:
    """How the Bluetooth adapter *hci_name* (``hci0``) is attached:
    ``HCI_BUS_USB``, ``HCI_BUS_MINI_UART`` or ``HCI_BUS_OTHER``, or None
    when sysfs has no device for it.

    ``/sys/class/bluetooth/<hci>/device`` resolves into ``/sys/devices``. A
    path through a USB host is USB; otherwise the device or one of its
    parents names the UART it hangs off in its device-tree compatible
    strings. Plain file reads, no privilege. The root is overridable via
    ``AUTOSTREAM_SYSFS_ROOT`` (or ``sysfs_root``, for tests).
    """
    root = _sysfs_root(sysfs_root)
    link = os.path.join(root, "class", "bluetooth", hci_name, "device")
    devices = os.path.realpath(os.path.join(root, "devices"))
    try:
        if not os.path.exists(link):
            return None
        path = os.path.realpath(link)
    except OSError:
        return None
    if not path.startswith(devices + "/"):
        return HCI_BUS_OTHER
    if "/usb" in path[len(devices):].lower():
        return HCI_BUS_USB
    while path != devices:
        if MINI_UART_COMPATIBLE in _of_compatible(path):
            return HCI_BUS_MINI_UART
        path = os.path.dirname(path)
    return HCI_BUS_OTHER


def hci_adapters(sysfs_root: Optional[str] = None) -> dict:
    """Every Bluetooth adapter sysfs lists, by name, with ``hci_bus``'s
    answer for it. Connection entries (``hci0:12``) are not adapters."""
    root = _sysfs_root(sysfs_root)
    try:
        names = os.listdir(os.path.join(root, "class", "bluetooth"))
    except OSError:
        return {}
    return {name: hci_bus(name, root) for name in sorted(names) if _HCI_NAME_RE.fullmatch(name)}


def bluetooth_radio_refused(sysfs_root: Optional[str] = None) -> Optional[str]:
    """Why Bluetooth input may not be turned on, as a reason code
    (``ADAPTER_REFUSED_MINI_UART``), or None when it may.

    Refused when the board has an adapter and every one is on the mini
    UART: none of them can carry audio. With no adapter at all it may be
    turned on, so a USB adapter can be plugged in afterwards.
    """
    buses = list(hci_adapters(sysfs_root).values())
    if buses and all(bus == HCI_BUS_MINI_UART for bus in buses):
        return ADAPTER_REFUSED_MINI_UART
    return None
