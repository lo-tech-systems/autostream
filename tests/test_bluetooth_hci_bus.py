"""The adapter check that says how each Bluetooth adapter is attached, in
its three copies (the board facts, the Bluetooth daemon and the root admin
script), run through one table of fake sysfs trees."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
for _s in (str(REPO_ROOT / "core"), str(REPO_ROOT / "platform"), str(REPO_ROOT / "tests")):
    if _s not in sys.path:
        sys.path.insert(0, _s)

import autostream_bluetooth_facts as facts  # noqa: E402
from _hci_sysfs import (  # noqa: E402
    MINI_UART, MINI_UART_LINKED, MINI_UART_PI4, PL011, USB, build_sysfs,
)
from autostream_bluetooth_protocol import ADAPTER_REFUSED_MINI_UART  # noqa: E402
import bluetooth_bluez as bluez  # noqa: E402
from conftest import load_supervisor_script  # noqa: E402

admin = load_supervisor_script("autostream_admin", "admin_hci_bus")

# (id, adapters, expected hci_adapters, refused, the daemon's choice)
TABLE = [
    ("mini_uart_only", {"hci0": MINI_UART}, {"hci0": "mini_uart"}, True, None),
    ("mini_uart_pi4", {"hci0": MINI_UART_PI4}, {"hci0": "mini_uart"}, True, None),
    ("mini_uart_of_node_linked", {"hci0": MINI_UART_LINKED}, {"hci0": "mini_uart"}, True, None),
    ("pl011_only", {"hci0": PL011}, {"hci0": "other"}, False, "/org/bluez/hci0"),
    ("usb_only", {"hci0": USB}, {"hci0": "usb"}, False, "/org/bluez/hci0"),
    ("mini_uart_and_usb", {"hci0": MINI_UART, "hci1": USB},
     {"hci0": "mini_uart", "hci1": "usb"}, False, "/org/bluez/hci1"),
    ("usb_then_mini_uart", {"hci0": USB, "hci1": MINI_UART},
     {"hci0": "usb", "hci1": "mini_uart"}, False, "/org/bluez/hci0"),
    ("pl011_and_usb", {"hci0": PL011, "hci1": USB},
     {"hci0": "other", "hci1": "usb"}, False, "/org/bluez/hci1"),
    ("mini_uart_and_pl011", {"hci0": MINI_UART, "hci1": PL011},
     {"hci0": "mini_uart", "hci1": "other"}, False, "/org/bluez/hci1"),
    ("none", {}, {}, False, None),
    ("no_device_link", {"hci0": None}, {"hci0": None}, False, "/org/bluez/hci0"),
    ("connection_entry", {"hci0": MINI_UART, "hci0:12": None}, {"hci0": "mini_uart"}, True, None),
]
IDS = [row[0] for row in TABLE]


@pytest.fixture(params=TABLE, ids=IDS)
def row(request, tmp_path):
    _id, adapters, buses, refused, choice = request.param
    root = build_sysfs(tmp_path / "sys", adapters)
    return root, buses, refused, choice


def test_the_facts_find_each_adapters_bus(row):
    root, buses, _refused, _choice = row
    assert facts.hci_adapters(root) == buses


def test_the_facts_refuse_only_when_every_adapter_is_on_the_mini_uart(row):
    root, _buses, refused, _choice = row
    assert facts.bluetooth_radio_refused(root) == (ADAPTER_REFUSED_MINI_UART if refused else None)


def test_the_facts_read_the_root_from_the_environment(tmp_path, monkeypatch):
    root = build_sysfs(tmp_path / "sys", {"hci0": MINI_UART})
    monkeypatch.setenv("AUTOSTREAM_SYSFS_ROOT", root)
    assert facts.bluetooth_radio_refused() == "mini_uart"


def test_a_missing_root_has_no_adapters(tmp_path):
    root = str(tmp_path / "absent")
    assert facts.hci_adapters(root) == {}
    assert facts.bluetooth_radio_refused(root) is None
    assert facts.hci_bus("hci0", root) is None


def test_an_unreadable_compatible_is_not_the_mini_uart(tmp_path):
    root = build_sysfs(tmp_path / "sys", {"hci0": MINI_UART})
    compatible = (Path(root) / "devices" / "platform" / "soc" / "3f215040.serial"
                  / "of_node" / "compatible")
    compatible.unlink()
    compatible.mkdir()
    assert facts.hci_bus("hci0", root) == "other"


def test_a_device_outside_devices_is_other(tmp_path):
    root = build_sysfs(tmp_path / "sys", {})
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    entry = Path(root) / "class" / "bluetooth" / "hci0"
    entry.mkdir()
    (entry / "device").symlink_to(elsewhere)
    assert facts.hci_bus("hci0", root) == "other"


def test_the_admin_finds_each_adapters_bus(row):
    root, buses, _refused, _choice = row
    assert admin._hci_adapters(root) == buses


def test_the_admin_refuses_only_when_every_adapter_is_on_the_mini_uart(row):
    root, _buses, refused, _choice = row
    assert admin.bt_radio_refused(root) is refused


def test_the_daemon_finds_each_adapters_bus(row):
    root, buses, _refused, _choice = row
    for name, bus in buses.items():
        assert bluez.hci_bus(name, root) == bus


def test_the_daemon_never_chooses_the_mini_uart(row):
    root, buses, _refused, choice = row
    # The daemon's paths come from BlueZ: one per adapter name, in table order.
    paths = ["/org/bluez/" + name for name in buses]
    assert bluez.choose_adapter_path(paths, root) == choice


def test_the_copies_use_the_same_names():
    assert admin._MINI_UART_COMPATIBLE == facts.MINI_UART_COMPATIBLE
    assert (admin.HCI_BUS_USB, admin.HCI_BUS_MINI_UART, admin.HCI_BUS_OTHER) == (
        facts.HCI_BUS_USB, facts.HCI_BUS_MINI_UART, facts.HCI_BUS_OTHER)
    assert (bluez.MINI_UART_COMPATIBLE, bluez.HCI_BUS_USB, bluez.HCI_BUS_MINI_UART,
            bluez.HCI_BUS_OTHER) == (
        facts.MINI_UART_COMPATIBLE, facts.HCI_BUS_USB, facts.HCI_BUS_MINI_UART,
        facts.HCI_BUS_OTHER)
