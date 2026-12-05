#!/usr/bin/python3
"""bluetooth_bluez.py

Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.

The one place that talks to BlueZ over D-Bus for the autostream_bluetooth
daemon, mirroring wifi_nm.py's "one module invokes the external stack"
convention: every method that reaches BlueZ is
bounded by an explicit D-Bus call timeout, so there is no unbounded D-Bus
code path.
Calls made while the daemon serves, attaching an adapter included, are the
asynchronous form, answered by reply and error handlers on the loop; the
synchronous calls left are those of shutdown, and opening the bus once,
which reaches only the bus daemon. Proxies are addressed to the bus name
that owns BlueZ now, learnt from a watch on ``org.bluez``, so building one
never asks the bus daemon for the owner nor starts bluetoothd and waits.

``python3-dbus`` is imported lazily (inside ``BluezClient.open_bus()``, not at
module import time) because dev machines and the WSL test runner do not have
it installed. The pure helpers at module level (MAC validation, scan-result
filtering/parsing, device-path <-> MAC translation) have no dbus dependency
at all and are unit-testable directly.

Threads: the daemon's GLib loop thread only; dbus-python is used from no
other thread. The bus is opened after ``DBusGMainLoop`` is the default, so
the signal receivers, the owner watch and every reply and error handler
run on the loop. The synchronous shutdown calls run on the same thread, as
the daemon stops. Owns the bus connection, the adapter in use and the
signal subscriptions; no thread or timer. Entry points: ``BluezClient``'s
methods, called by the service, the ops and ``BluetoothOps``; the
module-level helpers are pure.
"""
from __future__ import annotations

import logging
import os
import re
from typing import Callable, Optional

import bluetooth_protocol as proto_mod

logger = logging.getLogger(__name__)

BLUEZ_SERVICE = "org.bluez"
ADAPTER_IFACE = "org.bluez.Adapter1"
DEVICE_IFACE = "org.bluez.Device1"
MEDIA_TRANSPORT_IFACE = "org.bluez.MediaTransport1"
OBJECT_MANAGER_IFACE = "org.freedesktop.DBus.ObjectManager"
PROPERTIES_IFACE = "org.freedesktop.DBus.Properties"
AGENT_MANAGER_PATH = "/org/bluez"
AGENT_MANAGER_IFACE = "org.bluez.AgentManager1"

# The bus daemon, which answers for the names on the bus.
DBUS_SERVICE = "org.freedesktop.DBus"
DBUS_PATH = "/org/freedesktop/DBus"
DBUS_IFACE = "org.freedesktop.DBus"

# Every D-Bus call is bounded (family convention, cf. wifi_nm.NMClient).
DEFAULT_CALL_TIMEOUT = 10.0      # adapter/property/discovery calls
DEFAULT_PAIR_TIMEOUT = 30.0      # Device1.Pair() — the cap on a tapped device's pairing
DEFAULT_CONNECT_TIMEOUT = 15.0   # Device1.Connect() / Disconnect()
DEFAULT_START_TIMEOUT = 25.0     # StartServiceByName: libdbus's default, which bounded it before


def is_valid_mac(mac: str) -> bool:
    """True when *mac* is a well-formed AA:BB:CC:DD:EE:FF address string."""
    return bool(proto_mod.MAC_RE.match(mac or ""))


def mac_to_object_suffix(mac: str) -> str:
    """AA:BB:CC:DD:EE:FF -> dev_AA_BB_CC_DD_EE_FF (BlueZ's device object naming)."""
    return "dev_" + mac.upper().replace(":", "_")


def _mac_in_path(path: str) -> Optional[str]:
    """The device MAC named anywhere in a BlueZ object path: the device
    itself (.../dev_AA_..._FF) or an object under it, such as a media
    transport (.../dev_AA_..._FF/sep1/fd0). None when there is none."""
    for part in (path or "").split("/"):
        if part.startswith("dev_"):
            return mac_from_path(part)
    return None


def mac_from_path(path: str) -> Optional[str]:
    """Recover AA:BB:CC:DD:EE:FF from a .../dev_AA_BB_CC_DD_EE_FF object path.

    Returns None when *path* does not look like a BlueZ device object path.
    """
    if not path:
        return None
    tail = path.rsplit("/", 1)[-1]
    if not tail.startswith("dev_"):
        return None
    parts = tail[len("dev_"):].split("_")
    if len(parts) != 6:
        return None
    mac = ":".join(parts).upper()
    return mac if is_valid_mac(mac) else None


# UUIDs signalling the remote device can act as an audio SOURCE. We are the
# A2DP *sink*; a compatible turntable advertises AudioSource (0x110A) and/or
# the generic Advanced Audio Distribution service class (0x110D). Matched
# case-insensitively against Device1.UUIDs.
_AUDIO_SOURCE_UUID = "0000110a-0000-1000-8000-00805f9b34fb"
_ADVANCED_AUDIO_UUID = "0000110d-0000-1000-8000-00805f9b34fb"
AUDIO_CAPABLE_UUIDS = frozenset({_AUDIO_SOURCE_UUID, _ADVANCED_AUDIO_UUID})

# The Bluetooth Class of Device "major device class" field occupies bits
# 8-12 of the 24-bit value; 0x04 is "Audio/Video".
_MAJOR_CLASS_MASK = 0x1F00
_AUDIO_VIDEO_MAJOR_CLASS = 0x0400


def is_audio_capable_device(props: dict) -> bool:
    """True when a scanned device's UUIDs/Class indicate an audio source.

    Pure function over BlueZ Device1 properties (as delivered by
    InterfacesAdded/GetManagedObjects), so it is unit-testable without a
    D-Bus connection. Used to filter scan results to audio sources.
    """
    uuids = props.get("UUIDs") or []
    for u in uuids:
        if str(u).lower() in AUDIO_CAPABLE_UUIDS:
            return True
    klass = props.get("Class")
    if isinstance(klass, int) and (klass & _MAJOR_CLASS_MASK) == _AUDIO_VIDEO_MAJOR_CLASS:
        return True
    return False


def transport_sample_rate(props: dict) -> Optional[int]:
    """Best-effort A2DP sample rate from a MediaTransport1 property set
    (pragmatic rate negotiation).

    Reads whatever the transport object reports under a plain numeric
    property (``Rate``/``SampleRate`` — present on some BlueZ/BlueALSA
    configurations) and returns ``None`` when it isn't determinable. Callers
    should prefer the decoded ``Configuration`` blob (see
    ``transport_codec_and_rate``) and treat this as the fallback.
    """
    for key in ("Rate", "SampleRate"):
        rate = props.get(key)
        if isinstance(rate, (int, float)) and not isinstance(rate, bool) and rate > 0:
            return int(rate)
    return None


# A2DP codec ID, per the Bluetooth Assigned Numbers "Media Codec Type"
# table used in MediaTransport1's ``Codec`` property. Vendor-specific codecs
# (aptX etc.) all share 0xFF and are not decoded further by this stack.
_CODEC_NAMES = {0x00: "SBC", 0x01: "MPEG-1/2", 0x02: "AAC", 0xFF: "Vendor"}

# SBC codec-specific-information-elements, octet 0: upper nibble = sampling
# frequency, lower nibble = channel mode (A2DP spec, single bit set for a
# negotiated Configuration rather than a Capabilities bitmask).
_SBC_SAMPLE_RATE_HZ = {0b1000: 16000, 0b0100: 32000, 0b0010: 44100, 0b0001: 48000}
_SBC_CHANNEL_MODES = {0b1000: "mono", 0b0100: "dual", 0b0010: "stereo", 0b0001: "joint_stereo"}


def decode_transport_codec(codec_byte, configuration_bytes) -> dict:
    """Decode an A2DP ``Codec`` id + ``Configuration`` blob into
    ``{"codec": str, "sample_rate": int | None, "channel_mode": str | None}``.

    Pure, dbus-free, and never raises: a missing/short/malformed
    *configuration_bytes* (any indexable sequence of ints, or ``None``)
    yields ``sample_rate``/``channel_mode`` of ``None`` rather than an
    exception. Only SBC's Configuration layout is decoded; other codecs
    report their name with ``sample_rate``/``channel_mode`` left ``None``.
    """
    try:
        codec_int = int(codec_byte)
    except (TypeError, ValueError):
        codec_int = None

    if codec_int is None:
        codec_name = "Unknown"
    else:
        codec_name = _CODEC_NAMES.get(codec_int) or f"Unknown (0x{codec_int:02X})"

    sample_rate = None
    channel_mode = None
    if codec_int == 0x00:  # SBC
        try:
            first_byte = int(configuration_bytes[0])
        except (TypeError, IndexError, ValueError, KeyError):
            first_byte = None
        if first_byte is not None:
            sample_rate = _SBC_SAMPLE_RATE_HZ.get((first_byte >> 4) & 0x0F)
            channel_mode = _SBC_CHANNEL_MODES.get(first_byte & 0x0F)

    return {"codec": codec_name, "sample_rate": sample_rate, "channel_mode": channel_mode}


def transport_codec_and_rate(props: dict) -> dict:
    """Best-effort codec name + sample rate for a MediaTransport1 property
    set, combining the decoded ``Configuration`` blob with the plain
    ``Rate``/``SampleRate`` fallback.

    Returns ``{"codec": str | None, "sample_rate": int | None}``. Rate
    precedence: decoded ``Configuration`` > plain ``Rate``/``SampleRate``
    property > ``None``. ``codec`` is ``None`` only when the transport
    exposes no ``Codec`` property at all.
    """
    codec_byte = props.get("Codec")
    codec_name = None
    sample_rate = None
    if codec_byte is not None:
        decoded = decode_transport_codec(codec_byte, props.get("Configuration") or ())
        codec_name = decoded["codec"]
        sample_rate = decoded["sample_rate"]
    if sample_rate is None:
        sample_rate = transport_sample_rate(props)
    return {"codec": codec_name, "sample_rate": sample_rate}


# MediaTransport1.State -> what it means for the audio source. "pending" is
# a stream starting that BlueALSA is about to acquire.
TRANSPORT_ACTIVE = "active"
TRANSPORT_IDLE = "idle"
TRANSPORT_REMOVED = "removed"
_TRANSPORT_STATES = {"active": TRANSPORT_ACTIVE, "pending": TRANSPORT_ACTIVE, "idle": TRANSPORT_IDLE}

# Adapter1 properties the daemon writes, with the D-Bus type each needs.
_ADAPTER_PROPERTY_TYPES = {
    "Alias": "string",
    "Discoverable": "bool",
    "Pairable": "bool",
    "Connectable": "bool",
    "DiscoverableTimeout": "uint32",
    "PairableTimeout": "uint32",
}


def parse_device_props(path: str, props: dict) -> dict:
    """Translate BlueZ Device1 properties (+ object path) into the plain dict
    shape used throughout this daemon: {mac, name, rssi, paired, audio_capable}.
    """
    mac = props.get("Address") or mac_from_path(path) or ""
    name = props.get("Alias") or props.get("Name") or ""
    rssi = props.get("RSSI")
    return {
        "mac": str(mac).upper(),
        "name": str(name),
        "rssi": int(rssi) if isinstance(rssi, (int, float)) and not isinstance(rssi, bool) else None,
        "paired": bool(props.get("Paired", False)),
        "audio_capable": is_audio_capable_device(props),
    }


def stale_device_paths(objects: dict, keep_macs, *, bonded: bool) -> list:
    """The object paths of the Device1 objects in a GetManagedObjects reply
    that are bonded (or not, as *bonded* asks) and not in *keep_macs*: what
    the cache purge (``bonded=False``) and the bond sweep (``bonded=True``)
    remove."""
    keep = {str(m).upper() for m in (keep_macs or ())}
    paths = []
    for path, ifaces in objects.items():
        if DEVICE_IFACE not in ifaces:
            continue
        props = ifaces[DEVICE_IFACE]
        mac = str(props.get("Address") or mac_from_path(str(path)) or "").upper()
        if mac and mac in keep:
            continue
        if bool(props.get("Paired", False)) != bonded:
            continue
        paths.append(str(path))
    return paths


def _converting(convert: Callable, on_result: Callable, on_error: Callable) -> Callable:
    """A reply handler passing ``convert(reply)`` to *on_result*, or the
    error to *on_error* when the reply cannot be read, so a malformed reply
    still ends the caller's work."""
    def handler(reply) -> None:
        try:
            value = convert(reply)
        except Exception as e:
            on_error(e)
            return
        on_result(value)
    return handler


# ---------------------------------------------------------------------------
# How an adapter is attached, from sysfs: a USB adapter is preferred, and a
# radio on the mini UART is never used. The same check is in
# core/autostream_bluetooth_facts.py and supervisor/autostream_admin; one
# table of sysfs trees in the tests runs through every copy.
# ---------------------------------------------------------------------------

ADAPTER_KIND_USB = "usb"
ADAPTER_KIND_ONBOARD = "onboard"
ADAPTER_KIND_UNKNOWN = "unknown"

_DEFAULT_SYSFS_ROOT = "/sys"
MINI_UART_COMPATIBLE = "brcm,bcm2835-aux-uart"
HCI_BUS_USB = "usb"
HCI_BUS_MINI_UART = "mini_uart"
HCI_BUS_OTHER = "other"
_HCI_NAME_RE = re.compile(r"hci[0-9]+")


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
    strings. Plain file reads, no privilege. *sysfs_root* is for tests.
    """
    root = sysfs_root or _DEFAULT_SYSFS_ROOT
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


def _hci_of(path: str) -> Optional[str]:
    """The adapter name in a BlueZ object path (``/org/bluez/hci0/dev_..``
    -> ``hci0``), or None for a path outside any adapter."""
    parts = path.split("/")
    if len(parts) >= 4 and parts[1:3] == ["org", "bluez"] and _HCI_NAME_RE.fullmatch(parts[3]):
        return parts[3]
    return None


def adapter_kind_for_path(adapter_path: str, sysfs_root: Optional[str] = None) -> str:
    """Classify a BlueZ adapter object path (``/org/bluez/hci0``) as
    ``"usb"``, ``"onboard"`` or ``"unknown"`` (no sysfs device)."""
    bus = hci_bus(adapter_path.rsplit("/", 1)[-1], sysfs_root)
    if bus is None:
        return ADAPTER_KIND_UNKNOWN
    return ADAPTER_KIND_USB if bus == HCI_BUS_USB else ADAPTER_KIND_ONBOARD


def choose_adapter_path(adapter_paths: list, sysfs_root: Optional[str] = None) -> Optional[str]:
    """Pick which of *adapter_paths* to use: a USB adapter first, else the
    first other one; never a radio on the mini UART. None when none may be
    used."""
    usable = []
    for path in adapter_paths:
        bus = hci_bus(path.rsplit("/", 1)[-1], sysfs_root)
        if bus == HCI_BUS_USB:
            return path
        if bus != HCI_BUS_MINI_UART:
            usable.append(path)
    return usable[0] if usable else None


class BluezUnavailable(RuntimeError):
    """Raised when python3-dbus / python3-gi are not importable, or no
    BlueZ adapter can be found."""


class BluezAdapterUnusable(BluezUnavailable):
    """BlueZ has adapters but none may be used: each is a radio on the mini
    UART. ``reason`` is the status's adapter_refused code."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _import_dbus():
    try:
        import dbus  # noqa: F401
        import dbus.mainloop.glib  # noqa: F401
        import dbus.service  # noqa: F401
        import dbus.exceptions  # noqa: F401
    except ImportError as e:
        raise BluezUnavailable(f"python3-dbus is required: {e}") from e
    return dbus


def _plain(value):
    """Recursively convert dbus-python boxed types to plain Python values.

    dbus.Array/Dictionary/String/Boolean/Int32/... all subclass their plain
    Python equivalents, but json.dumps and equality-heavy test assertions are
    friendlier against the unboxed forms, and callers of this module should
    never need to import dbus themselves to interpret a callback payload.
    """
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, bool):
        return bool(value)
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    return str(value) if not isinstance(value, (str, type(None))) else value


def _is_does_not_exist(error: Exception) -> bool:
    """True when *error* is BlueZ's DoesNotExist: the object is already gone."""
    return "DoesNotExist" in str(error).replace(" ", "")


def _has_no_owner(error: Exception) -> bool:
    """True when *error* is the bus daemon's NameHasNoOwner: nobody owns
    the name."""
    return "NameHasNoOwner" in str(error)


class BluezClient:
    """All BlueZ D-Bus interaction for the autostream_bluetooth daemon.

    Every method is bounded by an explicit timeout. dbus is imported lazily
    on first use (``open_bus()``) so this module stays importable — and its
    pure helpers testable — on systems without the D-Bus stack.

    ``open_bus()`` must be called after ``dbus.mainloop.glib.DBusGMainLoop``
    has been installed as the default main loop (bluetooth_service.py does
    this before constructing the client) so signal callbacks are delivered
    on the GLib loop the service runs.
    """

    def __init__(
        self,
        call_timeout: float = DEFAULT_CALL_TIMEOUT,
        sysfs_root: Optional[str] = None,
    ) -> None:
        self._call_timeout = call_timeout
        self._sysfs_root = sysfs_root
        self._dbus = None
        self._bus = None
        self._adapter_path: Optional[str] = None
        self._adapter_kind: Optional[str] = None
        # Who owns org.bluez now ("" for nobody, or not known yet), and the
        # adapter an attach found but has not put in use.
        self._owner = ""
        self._found_path: Optional[str] = None
        self._found_kind: Optional[str] = None
        # How each adapter seen in a signal is attached, read from sysfs once
        # per adapter, and again after BlueZ adds or removes one.
        self._hci_buses: dict = {}
        # The radios on the mini UART the last find saw powered, for the
        # attempt to power off, and those whose power-off was refused and
        # already warned about.
        self._unusable_powered: list = []
        self._power_off_refused: set = set()

        self._on_device_found: Optional[Callable[[dict], None]] = None
        self._on_props_changed: Optional[Callable[[str, dict], None]] = None
        self._on_transport: Optional[Callable[..., None]] = None
        self._on_device_removed: Optional[Callable[[str], None]] = None
        self._on_adapter_lost: Optional[Callable[[], None]] = None
        self._on_adapter_added: Optional[Callable[[], None]] = None

    # ---- setup ----

    def open_bus(self) -> None:
        """Connect to the system bus and watch who owns BlueZ's name. Once,
        at the first attach; synchronous, but it reaches only the bus
        daemon, never bluetoothd."""
        dbus = _import_dbus()
        self._dbus = dbus
        self._bus = dbus.SystemBus()
        self._bus.watch_name_owner(BLUEZ_SERVICE, self._owner_is)

    def _owner_is(self, owner) -> None:
        """News of who owns BlueZ's name, from the watch or an answer to
        ``bluez_owner_async``; the bus daemon sends both in order. When the
        owner BlueZ had changes, that bluetoothd has gone, and its adapter
        with it."""
        owner = str(owner or "")
        gone = bool(self._owner) and owner != self._owner
        self._owner = owner
        if gone:
            logger.warning("BlueZ left the system bus")
            self._lose_adapter()

    def _lose_adapter(self) -> None:
        self._adapter_path = None
        self._adapter_kind = None
        self._found_path = None
        self._found_kind = None
        if self._on_adapter_lost:
            self._on_adapter_lost()

    def _object(self, path: str):
        """A proxy for BlueZ's object at *path*, addressed to the bus name
        that owns BlueZ now: building it asks the bus daemon nothing.
        Raises ``BluezUnavailable`` when BlueZ is not on the bus."""
        if not self._owner:
            raise BluezUnavailable("BlueZ is not running")
        return self._bus.get_object(self._owner, path)

    def _skipped(self, path: str) -> bool:
        """Whether *path* is a radio on the mini UART or an object below
        one: its devices and streams are left alone."""
        hci = _hci_of(path)
        if hci is None:
            return False
        if hci not in self._hci_buses:
            self._hci_buses[hci] = hci_bus(hci, self._sysfs_root)
        return self._hci_buses[hci] == HCI_BUS_MINI_UART

    @property
    def adapter_present(self) -> bool:
        return self._adapter_path is not None

    @property
    def adapter_kind(self) -> Optional[str]:
        """``"usb"`` / ``"onboard"`` / ``"unknown"``, or ``None`` before an
        adapter has been found."""
        return self._adapter_kind

    def _object_manager(self):
        return self._dbus.Interface(self._object("/"), OBJECT_MANAGER_IFACE)

    def _agent_manager(self):
        return self._dbus.Interface(self._object(AGENT_MANAGER_PATH), AGENT_MANAGER_IFACE)

    def _device_path(self, mac: str) -> str:
        return f"{self._adapter_path}/{mac_to_object_suffix(mac)}"

    def _props_iface(self, path: str):
        return self._dbus.Interface(self._object(path), PROPERTIES_IFACE)

    # ---- attaching an adapter (bluetooth_commands.AttachAdapterOp) ----

    def bluez_owner_async(
        self, on_owner: Callable[[str], None], on_error: Callable[[Exception], None],
    ) -> None:
        """Ask the bus daemon who owns BlueZ's name: ``on_owner(name)``,
        "" when nobody does. The answer is recorded as the owner."""
        def _reply(owner) -> None:
            self._owner_is(owner)
            on_owner(self._owner)

        def _error(e: Exception) -> None:
            if _has_no_owner(e):
                self._owner_is("")
                on_owner("")
            else:
                on_error(e)

        self._bus.call_async(
            DBUS_SERVICE, DBUS_PATH, DBUS_IFACE, "GetNameOwner", "s", (BLUEZ_SERVICE,),
            _reply, _error, timeout=self._call_timeout,
        )

    def start_bluez_async(
        self, on_started: Callable[[], None], on_error: Callable[[Exception], None],
    ) -> None:
        """Ask the bus daemon to start bluetoothd (D-Bus activation), as
        building a proxy by name used to, without waiting for it."""
        self._bus.call_async(
            DBUS_SERVICE, DBUS_PATH, DBUS_IFACE, "StartServiceByName", "su", (BLUEZ_SERVICE, 0),
            lambda _reply: on_started(), on_error, timeout=DEFAULT_START_TIMEOUT,
        )

    def find_adapter_async(
        self, on_found: Callable[[], None], on_error: Callable[[Exception], None],
    ) -> None:
        """Async GetManagedObjects, then the adapter to use (a USB one over
        the onboard radio, never a radio on the mini UART), kept as found
        until ``use_found_adapter`` puts it in use. No adapter that may be
        used is ``BluezUnavailable`` through *on_error*
        (``BluezAdapterUnusable`` when BlueZ has only mini-UART radios)."""
        self._found_path = None
        self._found_kind = None
        self._unusable_powered = []
        self._object_manager().GetManagedObjects(
            dbus_interface=OBJECT_MANAGER_IFACE,
            reply_handler=_converting(self._choose_adapter, lambda _none: on_found(), on_error),
            error_handler=on_error,
            timeout=self._call_timeout,
        )

    def _choose_adapter(self, objects: dict) -> None:
        adapters = {
            str(path): _plain(ifaces[ADAPTER_IFACE])
            for path, ifaces in objects.items() if ADAPTER_IFACE in ifaces
        }
        paths = list(adapters)
        self._hci_buses = {}
        self._unusable_powered = [
            path for path in paths
            if self._skipped(path) and bool(adapters[path].get("Powered"))
        ]
        chosen = choose_adapter_path(paths, self._sysfs_root)
        if chosen is None:
            if any(self._skipped(path) for path in paths):
                raise BluezAdapterUnusable(
                    proto_mod.ADAPTER_REFUSED_MINI_UART,
                    "Only the built-in radio on the mini UART was found")
            raise BluezUnavailable("No BlueZ adapter found")
        self._found_path = chosen
        self._found_kind = adapter_kind_for_path(chosen, self._sysfs_root)
        logger.info("Using BlueZ adapter at %s (kind=%s)", chosen, self._found_kind)

    def power_on_async(
        self, on_success: Callable[[], None], on_error: Callable[[Exception], None],
    ) -> None:
        """Async Powered=True on the adapter found. Raises at once when
        none was found."""
        if self._found_path is None:
            raise BluezUnavailable("No BlueZ adapter found")
        self._props_iface(self._found_path).Set(
            ADAPTER_IFACE, "Powered", True,
            reply_handler=lambda: on_success(), error_handler=on_error,
            timeout=self._call_timeout,
        )

    def unusable_powered(self) -> list:
        """The radios on the mini UART that the last find saw powered on,
        for the attempt to power off."""
        return list(self._unusable_powered)

    def power_off_async(
        self, path: str, on_done: Callable[[], None], on_error: Callable[[Exception], None],
    ) -> None:
        """Async Powered=False on the adapter at *path*, a radio on the
        mini UART, so nothing can connect through it."""
        def _off() -> None:
            self._power_off_refused.discard(path)
            logger.info("Powered off BlueZ adapter %s, a radio on the mini UART", path)
            on_done()

        self._props_iface(path).Set(
            ADAPTER_IFACE, "Powered", False,
            reply_handler=_off, error_handler=on_error,
            timeout=self._call_timeout,
        )

    def power_off_refused(self, path: str, error: Exception) -> None:
        """A refused power-off of a radio on the mini UART: a warning the
        first time for that adapter, until a power-off of it succeeds; a
        debug line after that, as the retry asks again every interval."""
        if path in self._power_off_refused:
            logger.debug("BlueZ adapter %s on the mini UART still not powered off: %s", path, error)
            return
        self._power_off_refused.add(path)
        logger.warning("Could not power off BlueZ adapter %s, a radio on the mini UART: %s",
                       path, error)

    def register_agent_async(
        self, path: str, capability: str, on_success: Callable[[], None],
        on_error: Callable[[Exception], None],
    ) -> None:
        """Async AgentManager1.RegisterAgent; AlreadyExists (BlueZ still
        holds it from an earlier attach) is success."""
        def _on_error(e: Exception) -> None:
            if "AlreadyExists" in str(e):
                on_success()
            else:
                on_error(e)

        self._agent_manager().RegisterAgent(
            path, capability,
            reply_handler=lambda: on_success(), error_handler=_on_error,
            timeout=self._call_timeout,
        )

    def request_default_agent_async(
        self, path: str, on_success: Callable[[], None], on_error: Callable[[Exception], None],
    ) -> None:
        self._agent_manager().RequestDefaultAgent(
            path, reply_handler=lambda: on_success(), error_handler=on_error,
            timeout=self._call_timeout,
        )

    def use_found_adapter(self) -> None:
        """Put the adapter found by ``find_adapter_async`` in use:
        ``adapter_present`` is True from here until it goes."""
        self._adapter_path, self._adapter_kind = self._found_path, self._found_kind
        self._found_path = None
        self._found_kind = None

    # ---- adapter control ----

    def _boxed_adapter_value(self, name: str, value):
        """*value* boxed as the D-Bus type BlueZ expects for Adapter1.*name*."""
        boxers = {
            "string": self._dbus.String,
            "bool": self._dbus.Boolean,
            "uint32": self._dbus.UInt32,
        }
        return boxers[_ADAPTER_PROPERTY_TYPES[name]](value)

    def set_adapter_property(self, name: str, value) -> None:
        """Write one Adapter1 property, boxed as the type BlueZ expects.
        Which properties are written, and when, is
        ``bluetooth_adapter_mode``'s business; this only carries the write.
        Synchronous: shutdown only."""
        if self._adapter_path is None:
            raise BluezUnavailable("No BlueZ adapter attached")
        self._props_iface(self._adapter_path).Set(
            ADAPTER_IFACE, name, self._boxed_adapter_value(name, value), timeout=self._call_timeout
        )

    def set_adapter_property_async(
        self, name: str, value, on_success: Callable[[], None],
        on_error: Callable[[Exception], None],
    ) -> None:
        """``set_adapter_property`` answered through the handlers. Raises
        at once when no adapter is attached."""
        if self._adapter_path is None:
            raise BluezUnavailable("No BlueZ adapter attached")
        self._props_iface(self._adapter_path).Set(
            ADAPTER_IFACE, name, self._boxed_adapter_value(name, value),
            reply_handler=lambda: on_success(),
            error_handler=on_error,
            timeout=self._call_timeout,
        )

    def _adapter_iface(self):
        return self._dbus.Interface(self._object(self._adapter_path), ADAPTER_IFACE)

    def stop_discovery(self) -> None:
        try:
            self._adapter_iface().StopDiscovery(timeout=self._call_timeout)
        except self._dbus.exceptions.DBusException as e:
            if "Failed" not in str(e) and "NotReady" not in str(e):
                raise

    def start_discovery_async(
        self, on_success: Callable[[], None], on_error: Callable[[Exception], None],
    ) -> None:
        """Async StartDiscovery(); InProgress (already discovering) is success."""
        def _on_error(e: Exception) -> None:
            if "InProgress" in str(e):
                on_success()
            else:
                on_error(e)

        self._adapter_iface().StartDiscovery(
            reply_handler=lambda: on_success(), error_handler=_on_error, timeout=self._call_timeout,
        )

    def stop_discovery_async(
        self, on_success: Callable[[], None], on_error: Callable[[Exception], None],
    ) -> None:
        """Async StopDiscovery(); Failed or NotReady (not discovering, or
        the adapter not ready) is success, as in ``stop_discovery``."""
        def _on_error(e: Exception) -> None:
            if "Failed" in str(e) or "NotReady" in str(e):
                on_success()
            else:
                on_error(e)

        self._adapter_iface().StopDiscovery(
            reply_handler=lambda: on_success(), error_handler=_on_error, timeout=self._call_timeout,
        )

    # ---- device ops ----

    def _device_iface(self, mac: str):
        return self._dbus.Interface(self._object(self._device_path(mac)), DEVICE_IFACE)

    def disconnect_device(self, mac: str, timeout: float = DEFAULT_CONNECT_TIMEOUT) -> None:
        self._device_iface(mac).Disconnect(timeout=timeout)

    # ---- async device ops (loop-thread only) ----
    #
    # dbus-python's reply_handler=/error_handler= form: the call returns
    # immediately, and the matching handler is invoked once the reply (or a
    # D-Bus error/timeout) arrives on the GLib main loop these must be issued
    # from. Every one of these still carries an explicit timeout -- the
    # method call itself is non-blocking, but the *reply* is not guaranteed
    # otherwise, and an unbounded op would defeat the point of moving off a
    # worker thread.

    def pair_async(
        self,
        mac: str,
        on_success: Callable[[], None],
        on_error: Callable[[Exception], None],
        timeout: float = DEFAULT_PAIR_TIMEOUT,
    ) -> None:
        """Async Device1.Pair(). *on_success* takes no arguments (Pair()
        has no return value); *on_error* takes the raised exception."""
        self._device_iface(mac).Pair(
            reply_handler=lambda: on_success(),
            error_handler=on_error,
            timeout=timeout,
        )

    def connect_async(
        self,
        mac: str,
        on_success: Callable[[], None],
        on_error: Callable[[Exception], None],
        timeout: float = DEFAULT_CONNECT_TIMEOUT,
    ) -> None:
        self._device_iface(mac).Connect(
            reply_handler=lambda: on_success(),
            error_handler=on_error,
            timeout=timeout,
        )

    def disconnect_async(
        self,
        mac: str,
        on_success: Callable[[], None],
        on_error: Callable[[Exception], None],
        timeout: float = DEFAULT_CONNECT_TIMEOUT,
    ) -> None:
        self._device_iface(mac).Disconnect(
            reply_handler=lambda: on_success(),
            error_handler=on_error,
            timeout=timeout,
        )

    def set_trusted_async(
        self,
        mac: str,
        trusted: bool,
        on_success: Callable[[], None],
        on_error: Callable[[Exception], None],
        timeout: float = DEFAULT_CALL_TIMEOUT,
    ) -> None:
        self._props_iface(self._device_path(mac)).Set(
            DEVICE_IFACE, "Trusted", bool(trusted),
            reply_handler=lambda: on_success(),
            error_handler=on_error,
            timeout=timeout,
        )

    def remove_device_async(
        self,
        mac: str,
        on_success: Callable[[], None],
        on_error: Callable[[Exception], None],
        timeout: float = DEFAULT_CALL_TIMEOUT,
    ) -> None:
        """Async RemoveDevice(), idempotent like remove_device(): a
        DoesNotExist error (device already gone) is reported through
        *on_success*, not *on_error* -- an absent device is the goal state
        either way."""
        def _on_error(e: Exception) -> None:
            if _is_does_not_exist(e):
                on_success()
            else:
                on_error(e)

        self._adapter_iface().RemoveDevice(
            self._device_path(mac),
            reply_handler=lambda: on_success(),
            error_handler=_on_error,
            timeout=timeout,
        )

    def is_connected_async(
        self,
        mac: str,
        on_result: Callable[[bool], None],
        on_error: Callable[[Exception], None],
        timeout: float = DEFAULT_CALL_TIMEOUT,
    ) -> None:
        """Async Device1.Connected getter, for the pair-success hook: a
        Connected=True that arrived mid-pairing, before the device was
        trusted, was never attributed to anyone by ``_on_props_changed``.
        A DoesNotExist error (the device is gone) is reported as
        not-connected through *on_result* rather than through *on_error*."""
        def _on_reply(value) -> None:
            on_result(bool(value))

        def _on_error(e: Exception) -> None:
            if _is_does_not_exist(e):
                on_result(False)
            else:
                on_error(e)

        self._props_iface(self._device_path(mac)).Get(
            DEVICE_IFACE, "Connected",
            reply_handler=_on_reply,
            error_handler=_on_error,
            timeout=timeout,
        )

    def device_alias_async(
        self,
        mac: str,
        on_result: Callable[[str], None],
        on_error: Callable[[Exception], None],
        timeout: float = DEFAULT_CALL_TIMEOUT,
    ) -> None:
        """Async Device1.Alias getter (the device's own name, or its address
        when it has none), for a device that paired in before its name was
        known."""
        self._props_iface(self._device_path(mac)).Get(
            DEVICE_IFACE, "Alias",
            reply_handler=lambda value: on_result(str(value)),
            error_handler=on_error,
            timeout=timeout,
        )

    def stale_device_paths_async(
        self, keep_macs: Callable[[], set], bonded: bool, on_result: Callable[[list], None],
        on_error: Callable[[Exception], None],
    ) -> None:
        """Async GetManagedObjects, reduced by ``stale_device_paths``.
        *keep_macs* is called when the reply arrives, so it names what must
        be kept then."""
        self._object_manager().GetManagedObjects(
            dbus_interface=OBJECT_MANAGER_IFACE,
            reply_handler=_converting(
                lambda objects: stale_device_paths(objects, keep_macs(), bonded=bonded),
                on_result, on_error),
            error_handler=on_error,
            timeout=self._call_timeout,
        )

    def remove_object_async(
        self, path: str, on_success: Callable[[], None], on_error: Callable[[Exception], None],
    ) -> None:
        """Async RemoveDevice() by object path, for the purges. Every error,
        DoesNotExist included, goes to *on_error*: the purges count only the
        devices they removed."""
        self._adapter_iface().RemoveDevice(
            path, reply_handler=lambda: on_success(), error_handler=on_error,
            timeout=self._call_timeout,
        )

    def find_existing_state_async(
        self, on_result: Callable[[dict], None], on_error: Callable[[Exception], None],
    ) -> None:
        """Async snapshot of the device and transport objects already there
        (see ``existing_state``), for startup and adapter (re)attach: BlueZ
        signals only changes, so a restart mid-stream would otherwise never
        see the connected device or its transport. Objects of a radio on the
        mini UART are left out."""
        self._object_manager().GetManagedObjects(
            dbus_interface=OBJECT_MANAGER_IFACE,
            reply_handler=_converting(
                lambda objects: self.existing_state(self._usable_objects(objects)),
                on_result, on_error),
            error_handler=on_error,
            timeout=self._call_timeout,
        )

    def _usable_objects(self, objects: dict) -> dict:
        """A GetManagedObjects reply without the objects of radios on the
        mini UART."""
        return {path: ifaces for path, ifaces in objects.items() if not self._skipped(str(path))}

    @staticmethod
    def existing_state(objects: dict) -> dict:
        """``{"devices": {MAC: connected_bool}, "transports": [{"path",
        "mac", "rate", "codec"}]}`` from a GetManagedObjects reply."""
        devices: dict = {}
        transports: list = []
        for path, ifaces in objects.items():
            if DEVICE_IFACE in ifaces:
                props = _plain(ifaces[DEVICE_IFACE])
                mac = props.get("Address") or mac_from_path(str(path)) or ""
                if mac:
                    devices[str(mac).upper()] = bool(props.get("Connected", False))
            if MEDIA_TRANSPORT_IFACE in ifaces:
                transports.append(BluezClient._transport_entry(
                    str(path), _plain(ifaces[MEDIA_TRANSPORT_IFACE])))
        return {"devices": devices, "transports": transports}

    @staticmethod
    def _transport_entry(path: str, props: dict) -> dict:
        info = transport_codec_and_rate(props)
        mac = _mac_in_path(str(props.get("Device") or "")) or _mac_in_path(path)
        return {"path": path, "mac": mac, "rate": info["sample_rate"], "codec": info["codec"]}

    # ---- signals ----

    def subscribe(
        self,
        *,
        on_device_found: Callable[[dict], None],
        on_props_changed: Callable[[str, dict], None],
        on_transport: Callable[..., None],
        on_device_removed: Callable[[str], None],
        on_adapter_lost: Callable[[], None],
        on_adapter_added: Callable[[], None],
    ) -> None:
        """Register InterfacesAdded/InterfacesRemoved/PropertiesChanged
        handlers feeding the state machine. Call once: the receivers live on
        the shared system bus connection and survive an adapter re-attach. They match
        only signals sent by ``org.bluez``, whose current owner dbus-python
        tracks, so other services' signals never wake this process.

        ``on_device_found(device_dict)`` fires for newly discovered Device1
        objects (already filtered to audio-capable devices);
        ``on_props_changed(mac, changed_props)`` for Device1 property
        changes (link state, a bond completing, a name learnt);
        ``on_transport(path, mac, state, rate, codec)`` whenever a
        MediaTransport1 object appears (``state`` "active", as a new stream
        has always been treated), changes State ("active" or "idle"), or
        disappears ("removed") -- driving the pump, never polled. ``rate``/
        ``codec`` are the negotiated values when known (see
        ``transport_codec_and_rate()``), else ``None``.
        ``on_device_removed(mac)`` fires when BlueZ drops a Device1 object,
        and ``on_adapter_lost()`` when the adapter in use or the one being
        attached disappears (a dongle pulled, or bluetoothd left the bus),
        after which ``adapter_present`` is False; ``on_adapter_added()`` when
        BlueZ announces an adapter (an object gains ``Adapter1``). Device and
        transport signals of a radio on the mini UART are dropped.
        """
        self._on_device_found = on_device_found
        self._on_props_changed = on_props_changed
        self._on_transport = on_transport
        self._on_device_removed = on_device_removed
        self._on_adapter_lost = on_adapter_lost
        self._on_adapter_added = on_adapter_added

        self._bus.add_signal_receiver(
            self._handle_interfaces_added,
            bus_name=BLUEZ_SERVICE,
            dbus_interface=OBJECT_MANAGER_IFACE,
            signal_name="InterfacesAdded",
        )
        self._bus.add_signal_receiver(
            self._handle_interfaces_removed,
            bus_name=BLUEZ_SERVICE,
            dbus_interface=OBJECT_MANAGER_IFACE,
            signal_name="InterfacesRemoved",
        )
        self._bus.add_signal_receiver(
            self._handle_props_changed,
            bus_name=BLUEZ_SERVICE,
            dbus_interface=PROPERTIES_IFACE,
            signal_name="PropertiesChanged",
            path_keyword="path",
        )

    def _handle_interfaces_added(self, path, interfaces) -> None:
        path = str(path)
        if ADAPTER_IFACE in interfaces:
            self._hci_buses = {}
            if self._on_adapter_added:
                self._on_adapter_added()
        if self._skipped(path):
            return
        if DEVICE_IFACE in interfaces and self._on_device_found:
            props = _plain(interfaces[DEVICE_IFACE])
            device = parse_device_props(path, props)
            if device["audio_capable"]:
                self._on_device_found(device)
        if MEDIA_TRANSPORT_IFACE in interfaces and self._on_transport:
            entry = self._transport_entry(path, _plain(interfaces[MEDIA_TRANSPORT_IFACE]))
            self._on_transport(path, entry["mac"], TRANSPORT_ACTIVE, entry["rate"], entry["codec"])

    def _handle_interfaces_removed(self, path, interfaces) -> None:
        path = str(path)
        skipped = self._skipped(path)
        if ADAPTER_IFACE in interfaces:
            self._hci_buses = {}
        if not skipped and MEDIA_TRANSPORT_IFACE in interfaces and self._on_transport:
            self._on_transport(path, _mac_in_path(path), TRANSPORT_REMOVED, None, None)
        if not skipped and DEVICE_IFACE in interfaces and self._on_device_removed:
            mac = mac_from_path(path)
            if mac:
                self._on_device_removed(mac)
        if ADAPTER_IFACE in interfaces and path in (self._adapter_path, self._found_path):
            logger.warning("BlueZ adapter %s removed", path)
            self._lose_adapter()

    def _handle_props_changed(self, interface, changed, invalidated, path=None) -> None:
        path = str(path)
        if self._skipped(path):
            return
        if interface == DEVICE_IFACE and self._on_props_changed:
            self._on_props_changed(mac_from_path(path) or "", _plain(changed))
        elif interface == MEDIA_TRANSPORT_IFACE and self._on_transport and "State" in changed:
            state = _TRANSPORT_STATES.get(str(changed["State"]))
            if state is not None:
                self._on_transport(path, _mac_in_path(path), state, None, None)