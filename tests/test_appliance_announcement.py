"""Tests for autostream_appliances.py — reconcile_appliance_announcement."""
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch, call

import pytest

REPO_ROOT = Path(__file__).parent.parent
_CORE = str(REPO_ROOT / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _restore_appliances_module():
    """_make_module() re-imports autostream_appliances against stubs and leaves
    that copy in sys.modules. Put the original back after each test, so other
    tests patch the same module object the core imported."""
    import autostream_appliances  # noqa: F401  (make sure there is an original)
    original = sys.modules["autostream_appliances"]
    yield
    sys.modules["autostream_appliances"] = original


def _make_module():
    """Import autostream_appliances with external dependencies stubbed out.

    Uses explicit sys.modules manipulation so the returned module stays
    registered in sys.modules — required for patch("autostream_appliances.*")
    to resolve correctly in test bodies.
    """
    import types

    # Stub autostream_appliance_identity
    identity_stub = types.ModuleType("autostream_appliance_identity")
    identity_stub.get_appliance_id = lambda: "a1b2c3d4e5f6a1b2c3d4"
    identity_stub.get_dial_id = lambda: None

    # Stub autostream_mdns
    mdns_stub = types.ModuleType("autostream_mdns")

    class _FakeBrowser:
        def __init__(self, **kwargs):
            self._kwargs = kwargs
            self._started = False
        def start(self, shutdown_event=None): self._started = True
        def stop(self): pass
        def get_snapshot(self): return {}
        def scanner_ready(self): return True
        def grace_remaining_ms(self): return 0

    mdns_stub.MdnsBrowser = _FakeBrowser

    # Save originals
    orig_identity  = sys.modules.get("autostream_appliance_identity")
    orig_mdns = sys.modules.get("autostream_mdns")

    # Install stubs and force-reimport
    sys.modules["autostream_appliance_identity"]  = identity_stub
    sys.modules["autostream_mdns"] = mdns_stub
    sys.modules.pop("autostream_appliances", None)
    try:
        import autostream_appliances as m
    finally:
        # Restore stub entries; leave autostream_appliances pointing to m
        if orig_identity is None:
            sys.modules.pop("autostream_appliance_identity", None)
        else:
            sys.modules["autostream_appliance_identity"] = orig_identity
        if orig_mdns is None:
            sys.modules.pop("autostream_mdns", None)
        else:
            sys.modules["autostream_mdns"] = orig_mdns
    return m


# ---------------------------------------------------------------------------
# reconcile_appliance_announcement
# ---------------------------------------------------------------------------

class TestReconcileApplianceAnnouncement:
    def test_advertise_true_calls_write_service(self):
        m = _make_module()
        calls = []
        def fake_run(cmd, **kw):
            r = MagicMock()
            r.returncode = 0
            calls.append(cmd)
            return r

        with patch("autostream_appliances._run_admin", side_effect=lambda args: (calls.append(args), 0)[1]):
            ok = m.reconcile_appliance_announcement("v1.0", True)

        assert ok is True
        write_calls = [a for a in calls if a and a[0] == "write-appliance-service"]
        assert write_calls
        assert write_calls[0][-1] == "on"

    def test_advertise_false_writes_control_off(self):
        m = _make_module()
        calls = []

        with patch("autostream_appliances._run_admin", side_effect=lambda args: (calls.append(args), 0)[1]):
            ok = m.reconcile_appliance_announcement("v1.0", False)

        assert ok is True
        write_calls = [a for a in calls if a and a[0] == "write-appliance-service"]
        assert write_calls
        assert write_calls[0] == ["write-appliance-service", "v1.0", "a1b2c3d4e5f6a1b2c3d4", "off"]
        assert not any(a and a[0] == "remove-appliance-service" for a in calls)

    def test_admin_failure_returns_false(self):
        m = _make_module()

        with patch("autostream_appliances._run_admin", return_value=1):
            ok = m.reconcile_appliance_announcement("v1.0", True)

        assert ok is False

    def test_no_local_id_advertise_true_calls_remove(self):
        """When local identity unavailable and advertise=True, remove-service is called."""
        m = _make_module()
        import autostream_appliance_identity
        calls = []

        with patch("autostream_appliances.identity.get_appliance_id", return_value=None), \
             patch("autostream_appliances._run_admin", side_effect=lambda args: (calls.append(args), 0)[1]):
            ok = m.reconcile_appliance_announcement("v1.0", True)

        assert ok is True
        assert any("remove-appliance-service" in " ".join(a) for a in calls)

    def test_no_local_id_advertise_false_calls_remove(self):
        m = _make_module()
        calls = []

        with patch("autostream_appliances.identity.get_appliance_id", return_value=None), \
             patch("autostream_appliances._run_admin", side_effect=lambda args: (calls.append(args), 0)[1]):
            ok = m.reconcile_appliance_announcement("v1.0", False)

        assert ok is True
        assert any("remove-appliance-service" in " ".join(a) for a in calls)

    def test_version_passed_to_write_service(self):
        m = _make_module()
        calls = []

        with patch("autostream_appliances._run_admin", side_effect=lambda args: (calls.append(list(args)), 0)[1]):
            m.reconcile_appliance_announcement("v2.5.1", True)

        write_calls = [a for a in calls if a and a[0] == "write-appliance-service"]
        assert write_calls, "write-appliance-service not called"
        assert "v2.5.1" in write_calls[0]

    def test_none_version_becomes_unknown(self):
        m = _make_module()
        calls = []

        with patch("autostream_appliances._run_admin", side_effect=lambda args: (calls.append(list(args)), 0)[1]):
            m.reconcile_appliance_announcement(None, True)

        write_calls = [a for a in calls if a and a[0] == "write-appliance-service"]
        assert write_calls
        assert "unknown" in write_calls[0]


class TestReconcileOnlyWhenNeeded:
    """The loop reconciles every minute; the privileged helper runs only when
    the request changes or the service file has gone."""

    def _run(self, m, calls, *, exists=True, rc=0):
        def fake(args):
            calls.append(list(args))
            return rc
        return patch("autostream_appliances._run_admin", side_effect=fake), \
            patch("autostream_appliances.os.path.exists", return_value=exists)

    def test_an_unchanged_request_runs_the_helper_once(self):
        m = _make_module()
        calls = []
        admin, exists = self._run(m, calls)
        with admin, exists:
            assert m.reconcile_appliance_announcement("v1.0", True) is True
            assert m.reconcile_appliance_announcement("v1.0", True) is True
            assert m.reconcile_appliance_announcement("v1.0", True) is True
        assert len(calls) == 1

    def test_a_changed_request_runs_it_again(self):
        m = _make_module()
        calls = []
        admin, exists = self._run(m, calls)
        with admin, exists:
            m.reconcile_appliance_announcement("v1.0", True)
            m.reconcile_appliance_announcement("v1.0", False)
            m.reconcile_appliance_announcement("v1.1", False)
        assert [c[-1] for c in calls] == ["on", "off", "off"]
        assert calls[-1][1] == "v1.1"

    def test_a_missing_file_is_written_again(self):
        m = _make_module()
        calls = []
        admin, exists = self._run(m, calls)
        with admin, exists:
            m.reconcile_appliance_announcement("v1.0", True)
        admin, gone = self._run(m, calls, exists=False)
        with admin, gone:
            m.reconcile_appliance_announcement("v1.0", True)
        assert len(calls) == 2

    def test_a_failure_is_retried_next_time(self):
        m = _make_module()
        calls = []
        admin, exists = self._run(m, calls, rc=1)
        with admin, exists:
            assert m.reconcile_appliance_announcement("v1.0", True) is False
            assert m.reconcile_appliance_announcement("v1.0", True) is False
        assert len(calls) == 2

    def test_a_removal_already_done_is_not_repeated(self):
        m = _make_module()
        calls = []
        with patch("autostream_appliances.identity.get_appliance_id", return_value=None):
            admin, exists = self._run(m, calls)
            with admin, exists:
                m.reconcile_appliance_announcement("v1.0", True)
            admin, gone = self._run(m, calls, exists=False)
            with admin, gone:
                m.reconcile_appliance_announcement("v1.0", True)
                m.reconcile_appliance_announcement("v1.0", True)
        assert calls == [["remove-appliance-service"]]
