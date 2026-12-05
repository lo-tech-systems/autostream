"""Tests for the loopback rate shift control (platform/bluetooth_rate_shift.py).

The ctypes wrapper is driven against a fake libasound function table, so the
element lookup, the error mapping and the resource handling are checked
without ALSA.
"""
from __future__ import annotations

import ctypes
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
_PLATFORM = str(REPO_ROOT / "platform")
if _PLATFORM not in sys.path:
    sys.path.insert(0, _PLATFORM)

import bluetooth_rate_shift as rs  # noqa: E402

ENOENT = -2
EIO = -5


class TestControlTarget:
    def test_dev0_targets_device_1(self):
        assert rs.control_target("hw:CARD=ASBT,DEV=0") == ("hw:CARD=ASBT", 1)

    def test_dev1_targets_device_0(self):
        assert rs.control_target("hw:CARD=ASBT,DEV=1") == ("hw:CARD=ASBT", 0)

    def test_key_order_does_not_matter(self):
        assert rs.control_target("hw:DEV=0,CARD=Loopback") == ("hw:CARD=Loopback", 1)

    @pytest.mark.parametrize("device", [
        "", "default", "plughw:CARD=ASBT,DEV=0", "hw:CARD=ASBT", "hw:DEV=0",
        "hw:CARD=ASBT,DEV=2", "hw:CARD=ASBT,DEV=x", "hw:CARD=,DEV=0",
        "hw:CARD=ASBT,DEV=0,SUBDEV=0", "hw:ASBT,0", None,
    ])
    def test_malformed_devices_raise(self, device):
        with pytest.raises(ValueError):
            rs.control_target(device)


class FakeLib:
    """Records every call; pointers are small integers handed out in
    order, freed ones are tracked so a leak shows."""

    def __init__(self, value=100000, element_present=True):
        self.value = value
        self.element_present = element_present
        self.open_rc = 0
        self.read_rc = None
        self.write_rc = 0
        self.calls = []
        self.allocated = set()
        self.freed = []
        self.id_fields = {}
        self._next = 100

    def _alloc(self, ref):
        self._next += 1
        ref._obj.value = self._next
        self.allocated.add(self._next)
        return self._next

    def snd_ctl_open(self, ref, name, mode):
        self.calls.append(("open", name, mode))
        if self.open_rc < 0:
            return self.open_rc
        self._alloc(ref)
        return 0

    def snd_ctl_close(self, ctl):
        self.freed.append(ctl.value)
        return 0

    def snd_ctl_elem_id_malloc(self, ref):
        self._alloc(ref)
        return 0

    def snd_ctl_elem_id_free(self, ptr):
        self.freed.append(ptr.value)

    def snd_ctl_elem_id_set_interface(self, ptr, iface):
        self.id_fields["iface"] = iface

    def snd_ctl_elem_id_set_name(self, ptr, name):
        self.id_fields["name"] = name

    def snd_ctl_elem_id_set_device(self, ptr, device):
        self.id_fields["device"] = device

    def snd_ctl_elem_id_set_subdevice(self, ptr, sub):
        self.id_fields["subdevice"] = sub

    def snd_ctl_elem_id_set_index(self, ptr, index):
        self.id_fields["index"] = index

    def snd_ctl_elem_value_malloc(self, ref):
        self._alloc(ref)
        return 0

    def snd_ctl_elem_value_free(self, ptr):
        self.freed.append(ptr.value)

    def snd_ctl_elem_value_set_id(self, val, elem_id):
        self.calls.append(("set_id",))

    def snd_ctl_elem_value_get_integer(self, val, idx):
        return self._staged

    def snd_ctl_elem_value_set_integer(self, val, idx, v):
        self._staged = v

    def snd_ctl_elem_read(self, ctl, val):
        self.calls.append(("read",))
        if self.read_rc is not None:
            return self.read_rc
        if not self.element_present:
            return ENOENT
        self._staged = self.value
        return 0

    def snd_ctl_elem_write(self, ctl, val):
        self.calls.append(("write", self._staged))
        if self.write_rc < 0:
            return self.write_rc
        changed = self._staged != self.value
        self.value = self._staged
        return 1 if changed else 0


def _control(lib, device="hw:CARD=ASBT,DEV=0"):
    return rs.RateShiftControl(device, lib_loader=lambda: lib)


class TestRateShiftControl:
    def test_open_looks_the_element_up_by_id(self):
        lib = FakeLib()
        c = _control(lib)
        c.open()
        assert lib.calls[0] == ("open", b"hw:CARD=ASBT", 0)
        assert lib.id_fields == {
            "iface": 3, "name": b"PCM Rate Shift 100000",
            "device": 1, "subdevice": 0, "index": 0,
        }

    def test_iface_is_pcm(self):
        assert rs.SND_CTL_ELEM_IFACE_PCM == 3

    def test_read_and_write_values(self):
        lib = FakeLib(value=99990)
        c = _control(lib)
        c.open()
        assert c.read() == 99990
        c.write(100000)
        assert lib.value == 100000
        assert c.read() == 100000

    def test_open_failure_raises(self):
        lib = FakeLib()
        lib.open_rc = ENOENT
        with pytest.raises(rs.RateShiftUnavailable):
            _control(lib).open()

    def test_missing_element_raises_and_frees_everything(self):
        lib = FakeLib(element_present=False)
        with pytest.raises(rs.RateShiftUnavailable):
            _control(lib).open()
        assert sorted(lib.freed) == sorted(lib.allocated)

    def test_negative_read_raises(self):
        lib = FakeLib()
        c = _control(lib)
        c.open()
        lib.read_rc = EIO
        with pytest.raises(rs.RateShiftUnavailable):
            c.read()

    def test_negative_write_raises(self):
        lib = FakeLib()
        c = _control(lib)
        c.open()
        lib.write_rc = EIO
        with pytest.raises(rs.RateShiftUnavailable):
            c.write(99990)

    def test_positive_write_return_is_success(self):
        lib = FakeLib(value=100000)
        c = _control(lib)
        c.open()
        c.write(99990)            # snd_ctl_elem_write returns 1 when it changed
        assert lib.value == 99990

    def test_close_frees_every_resource_once(self):
        lib = FakeLib()
        c = _control(lib)
        c.open()
        c.close()
        c.close()
        assert sorted(lib.freed) == sorted(lib.allocated)
        assert len(lib.freed) == 3

    def test_use_before_open_raises(self):
        c = _control(FakeLib())
        with pytest.raises(rs.RateShiftUnavailable):
            c.read()
        with pytest.raises(rs.RateShiftUnavailable):
            c.write(100000)

    def test_loader_failure_propagates(self):
        def loader():
            raise rs.RateShiftUnavailable("libasound.so.2 not loadable")
        with pytest.raises(rs.RateShiftUnavailable):
            rs.RateShiftControl("hw:CARD=ASBT,DEV=0", lib_loader=loader).open()

    def test_missing_library_is_unavailable(self, monkeypatch):
        def no_lib(name):
            raise OSError("not found")
        monkeypatch.setattr(rs.ctypes, "CDLL", no_lib)
        with pytest.raises(rs.RateShiftUnavailable):
            rs.load_libasound()

    def test_missing_symbol_is_unavailable(self, monkeypatch):
        class Partial:
            snd_ctl_open = staticmethod(lambda *a: 0)
        monkeypatch.setattr(rs.ctypes, "CDLL", lambda name: Partial())
        with pytest.raises(rs.RateShiftUnavailable):
            rs.load_libasound()


class TestCommandLine:
    def test_read(self, monkeypatch, capsys):
        lib = FakeLib(value=99990)
        monkeypatch.setattr(rs, "load_libasound", lambda: lib)
        monkeypatch.setattr(rs.RateShiftControl.__init__, "__defaults__", (lambda: lib,))
        assert rs.main(["x", "hw:CARD=ASBT,DEV=0"]) == 0
        assert capsys.readouterr().out.strip() == "99990"

    def test_write_then_read(self, monkeypatch, capsys):
        lib = FakeLib(value=99990)
        monkeypatch.setattr(rs.RateShiftControl.__init__, "__defaults__", (lambda: lib,))
        assert rs.main(["x", "hw:CARD=ASBT,DEV=0", "100000"]) == 0
        assert capsys.readouterr().out.strip() == "100000"
        assert lib.value == 100000

    def test_bad_device_is_reported(self, capsys):
        assert rs.main(["x", "default"]) == 1
        assert "unavailable" in capsys.readouterr().err

    def test_usage(self, capsys):
        assert rs.main(["x"]) == 2


def test_ctypes_byref_carries_the_fake_pointer():
    # The fake writes through byref()._obj, which is how a real C call
    # fills an out-pointer; pin that the idiom works on this Python.
    p = ctypes.c_void_p()
    ctypes.byref(p)._obj.value = 42
    assert p.value == 42
