"""Fake sysfs trees for the Bluetooth adapter checks: /sys/class/bluetooth
entries linked into /sys/devices the way the kernel links them, with the
device-tree compatible strings a Pi's UARTs and USB host carry."""
from __future__ import annotations

import os
from pathlib import Path

# (device path under devices/, {node under devices/: compatible bytes}, of_node as a link)
MINI_UART = ("platform/soc/3f215040.serial/serial1/serial1-0", {
    "platform/soc/3f215040.serial": b"brcm,bcm2835-aux-uart\0",
    "platform/soc/3f215040.serial/serial1/serial1-0": b"brcm,bcm43438-bt\0",
}, False)
MINI_UART_PI4 = ("platform/soc/fe215040.serial/serial1/serial1-0", {
    "platform/soc/fe215040.serial": b"brcm,bcm2835-aux-uart\0",
}, False)
MINI_UART_LINKED = (MINI_UART[0], MINI_UART[1], True)
PL011 = ("platform/soc/3f201000.serial/serial0/serial0-0", {
    "platform/soc/3f201000.serial": b"arm,pl011\0arm,primecell\0",
    "platform/soc/3f201000.serial/serial0/serial0-0": b"brcm,bcm43438-bt\0",
}, False)
USB = ("platform/soc/3f980000.usb/usb1/1-1/1-1.2/1-1.2:1.0", {
    "platform/soc/3f980000.usb": b"brcm,bcm2708-usb\0",
}, False)


def build_sysfs(root: Path, adapters: dict) -> str:
    """Make a sysfs tree under *root*: for each adapter name, a device
    directory with bluetooth/<name> in it, class/bluetooth/<name> linked to
    that, and <name>/device linked back to the device, as the kernel does.
    A layout of None makes a class entry with no device. Returns the root."""
    (root / "devices").mkdir(parents=True, exist_ok=True)
    (root / "class" / "bluetooth").mkdir(parents=True, exist_ok=True)
    for name, layout in adapters.items():
        entry = root / "class" / "bluetooth" / name
        if layout is None:
            entry.mkdir()
            continue
        device_rel, compatibles, linked = layout
        device = root / "devices" / device_rel
        hci = device / "bluetooth" / name
        hci.mkdir(parents=True)
        os.symlink(os.path.relpath(hci, entry.parent), entry)
        os.symlink("../..", hci / "device")
        for node_rel, value in compatibles.items():
            node = root / "devices" / node_rel
            node.mkdir(parents=True, exist_ok=True)
            if (node / "of_node").exists():
                continue
            if linked:
                target = root / "firmware" / "devicetree" / "base" / node_rel.replace("/", "_")
                target.mkdir(parents=True)
                (target / "compatible").write_bytes(value)
                os.symlink(target, node / "of_node")
            else:
                (node / "of_node").mkdir()
                (node / "of_node" / "compatible").write_bytes(value)
    return str(root)
