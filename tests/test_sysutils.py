"""Priority 8 — autostream_sysutils tests.

Covers atomic_write_file (mode preservation, temp cleanup, fsync, atomic
replace), run_cmd (timeout, exception), run_admin_cmd (sudo args), reboot
helpers, factory_reset_system, set_system_hostname, get_install_state,
and get_sdcard_health_percent/_parse_sdcard_health_percent.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, call, patch

import pytest

REPO_ROOT = Path(__file__).parent.parent
_CORE = str(REPO_ROOT / "core")
if _CORE not in sys.path:
    sys.path.insert(0, _CORE)

import autostream_sysutils as su


# ---------------------------------------------------------------------------
# atomic_write_file
# ---------------------------------------------------------------------------

class TestAtomicWriteFile:
    def test_file_created_with_correct_content(self, tmp_path):
        target = tmp_path / "output.txt"

        def writer(fh):
            fh.write("hello world")

        su.atomic_write_file(target, writer)
        assert target.read_text(encoding="utf-8") == "hello world"

    def test_file_created_without_preexisting(self, tmp_path):
        target = tmp_path / "new.txt"
        su.atomic_write_file(target, lambda fh: fh.write("x"))
        assert target.exists()

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes not enforced on Windows")
    def test_mode_preserved_from_existing_file(self, tmp_path):
        target = tmp_path / "existing.txt"
        target.write_text("old")
        os.chmod(target, 0o600)

        su.atomic_write_file(target, lambda fh: fh.write("new"))

        mode = oct(target.stat().st_mode)[-3:]
        assert mode == "600"

    def test_parent_directory_created(self, tmp_path):
        target = tmp_path / "subdir" / "deeply" / "nested.txt"
        su.atomic_write_file(target, lambda fh: fh.write("content"))
        assert target.exists()

    def test_temp_file_cleaned_up_after_error(self, tmp_path):
        target = tmp_path / "output.txt"

        def failing_writer(fh):
            raise OSError("simulated disk full")

        with pytest.raises(OSError, match="simulated disk full"):
            su.atomic_write_file(target, failing_writer)

        tmp_files = list(tmp_path.glob(f".{target.name}.*.tmp"))
        assert not tmp_files, "temporary file should be removed after write error"

    def test_target_not_replaced_if_write_fails(self, tmp_path):
        target = tmp_path / "output.txt"
        target.write_text("original")

        def failing_writer(fh):
            raise OSError("write error")

        with pytest.raises(OSError):
            su.atomic_write_file(target, failing_writer)

        assert target.read_text() == "original"

    def test_fsync_is_called(self, tmp_path):
        target = tmp_path / "output.txt"
        fsync_calls = []
        real_fsync = os.fsync

        def tracking_fsync(fd):
            fsync_calls.append(fd)
            real_fsync(fd)

        with patch("os.fsync", side_effect=tracking_fsync):
            su.atomic_write_file(target, lambda fh: fh.write("data"))

        assert fsync_calls, "os.fsync must be called"

    def test_replace_is_called(self, tmp_path):
        target = tmp_path / "output.txt"
        replace_calls = []
        real_replace = os.replace

        def tracking_replace(src, dst):
            replace_calls.append((src, dst))
            real_replace(src, dst)

        with patch("os.replace", side_effect=tracking_replace):
            su.atomic_write_file(target, lambda fh: fh.write("data"))

        assert replace_calls, "os.replace must be called for atomic rename"
        # destination must be the target path
        assert Path(replace_calls[0][1]) == target

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes not enforced on Windows")
    def test_explicit_mode_applies_to_a_new_file(self, tmp_path):
        target = tmp_path / "new.txt"
        su.atomic_write_file(target, lambda fh: fh.write("x"), mode=0o600)
        assert oct(target.stat().st_mode)[-3:] == "600"

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes not enforced on Windows")
    def test_explicit_mode_overrides_an_existing_files_mode(self, tmp_path):
        target = tmp_path / "existing.txt"
        target.write_text("old")
        os.chmod(target, 0o644)
        su.atomic_write_file(target, lambda fh: fh.write("new"), mode=0o600)
        assert oct(target.stat().st_mode)[-3:] == "600"

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes not enforced on Windows")
    def test_writer_sees_the_mode_already_set(self, tmp_path):
        target = tmp_path / "new.txt"
        seen = []
        su.atomic_write_file(
            target, lambda fh: seen.append(os.fstat(fh.fileno()).st_mode & 0o777), mode=0o600,
        )
        assert seen == [0o600]

    def test_failing_explicit_chmod_raises_and_leaves_no_temp_file(self, tmp_path):
        target = tmp_path / "output.txt"
        made = []
        real_mkstemp = su.tempfile.mkstemp

        def tracking_mkstemp(*args, **kwargs):
            fd, name = real_mkstemp(*args, **kwargs)
            made.append(fd)
            return fd, name

        writer = MagicMock()
        with patch("autostream_sysutils.tempfile.mkstemp", side_effect=tracking_mkstemp), \
             patch("os.chmod", side_effect=PermissionError("no")), \
             patch("os.close") as close:
            with pytest.raises(PermissionError):
                su.atomic_write_file(target, writer, mode=0o600)

        writer.assert_not_called()
        close.assert_called_once_with(made[0])
        assert not list(tmp_path.glob(".*.tmp"))
        assert not target.exists()
        os.close(made[0])


# ---------------------------------------------------------------------------
# run_cmd: timeout and exception normalization
# ---------------------------------------------------------------------------

class TestRunCmd:
    def test_successful_command_returns_zero(self):
        result = su.run_cmd([sys.executable, "-c", "pass"])
        assert result.returncode == 0

    def test_timeout_returns_rc_124(self):
        import subprocess
        with patch("subprocess.run",
                   side_effect=subprocess.TimeoutExpired(["cmd"], 1)):
            result = su.run_cmd(["sleep", "100"], timeout=0.001)
        assert result.returncode == 124

    def test_exception_returns_rc_1(self):
        with patch("subprocess.run", side_effect=OSError("os error")):
            result = su.run_cmd(["cmd"])
        assert result.returncode == 1

    def test_log_cmd_used_for_display_not_execution(self):
        import subprocess
        ran_cmds = []

        def fake_run(cmd, **kw):
            ran_cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=fake_run):
            su.run_cmd(["real", "cmd"], log_cmd=["safe", "log"])

        assert ran_cmds[0] == ["real", "cmd"]


# ---------------------------------------------------------------------------
# startup static system facts
# ---------------------------------------------------------------------------

class TestOsReleaseInfo:
    def test_parses_expected_fields(self, tmp_path):
        f = tmp_path / "os-release"
        f.write_text(
            'PRETTY_NAME="Raspberry Pi OS GNU/Linux 13 (trixie)"\n'
            'VERSION_ID="13"\n'
            "VERSION_CODENAME=trixie\n",
            encoding="utf-8",
        )
        result = su.get_os_release_info(f)
        assert result == {
            "pretty_name": "Raspberry Pi OS GNU/Linux 13 (trixie)",
            "version_id": "13",
            "version_codename": "trixie",
        }

    def test_missing_file_returns_unknowns(self, tmp_path):
        result = su.get_os_release_info(tmp_path / "missing")
        assert result == {
            "pretty_name": "unknown",
            "version_id": "unknown",
            "version_codename": "unknown",
        }


class TestNginxVersion:
    def test_parses_stderr_version(self):
        import subprocess
        cp = subprocess.CompletedProcess(
            ["nginx", "-v"],
            0,
            stdout="",
            stderr="nginx version: nginx/1.22.1\n",
        )
        with patch.object(su, "run_cmd", return_value=cp) as m_run:
            assert su.get_nginx_version() == "nginx/1.22.1"
        m_run.assert_called_once_with(
            ["nginx", "-v"],
            timeout=2.0,
            warn_on_failure=False,
        )

    def test_nonzero_returns_unknown(self):
        import subprocess
        cp = subprocess.CompletedProcess(["nginx", "-v"], 1, stdout="", stderr="nope")
        with patch.object(su, "run_cmd", return_value=cp):
            assert su.get_nginx_version() == "unknown"


class TestStaticSystemFactsAudit:
    def teardown_method(self):
        su._static_system_facts = None

    def test_get_static_system_facts_defaults_to_unknowns(self):
        su._static_system_facts = None
        assert su.get_static_system_facts() == su.StaticSystemFacts()

    def test_audit_collects_stores_and_logs_facts(self):
        with patch.object(su, "get_os_release_info", return_value={
                "pretty_name": "Raspberry Pi OS GNU/Linux 13 (trixie)",
                "version_id": "13",
                "version_codename": "trixie",
             }), \
             patch.object(su, "get_nginx_version", return_value="nginx/1.22.1"), \
             patch("autostream_system_stats.get_raspberry_pi_model",
                   return_value="Raspberry Pi 4 Model B Rev 1.5"), \
             patch.object(su.logger, "info") as m_info:
            facts = su.audit_static_system_facts()

        assert facts == su.StaticSystemFacts(
            os_pretty_name="Raspberry Pi OS GNU/Linux 13 (trixie)",
            os_version_id="13",
            os_version_codename="trixie",
            raspberry_pi_model="Raspberry Pi 4 Model B Rev 1.5",
            nginx_version="nginx/1.22.1",
        )
        assert su.get_static_system_facts() == facts
        assert m_info.call_count == 3


# ---------------------------------------------------------------------------
# run_admin_cmd: sudo wrapping
# ---------------------------------------------------------------------------

class TestRunAdminCmd:
    def test_cmd_includes_sudo_n(self):
        import subprocess
        ran_cmds = []

        def fake_run(cmd, **kw):
            ran_cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        with patch("subprocess.run", side_effect=fake_run):
            su.run_admin_cmd(["update-status"])

        cmd = ran_cmds[0]
        assert cmd[0] == "sudo"
        assert "-n" in cmd
        assert "update-status" in cmd

    def test_admin_bin_env_override(self):
        import subprocess
        ran_cmds = []

        def fake_run(cmd, **kw):
            ran_cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch.object(su, "AUTOSTREAM_ADMIN_BIN", "/custom/admin"), \
             patch("subprocess.run", side_effect=fake_run):
            su.run_admin_cmd(["status"])

        assert "/custom/admin" in ran_cmds[0]


# ---------------------------------------------------------------------------
# reboot_system
# ---------------------------------------------------------------------------

class TestRebootSystem:
    def test_reboot_calls_run_admin_cmd_with_reboot(self):
        import subprocess
        called_args = []

        def fake_admin(args, timeout=None):
            called_args.append(args)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        with patch.object(su, "run_admin_cmd", side_effect=fake_admin):
            su.reboot_system("UserRequestNormal")

        assert called_args, "run_admin_cmd must be called"
        assert "reboot" in called_args[0]
        assert "UserRequestNormal" in called_args[0]

    def test_reboot_with_delay_passes_delay_args(self):
        import subprocess
        called_args = []

        def fake_admin(args, timeout=None):
            called_args.append(args)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        with patch.object(su, "run_admin_cmd", side_effect=fake_admin):
            su.reboot_system("UserRequestNormal", delay_s=30)

        flat = called_args[0]
        assert "--delay" in flat
        assert "30" in flat

    def test_empty_reason_defaults_to_UserRequestNormal(self):
        import subprocess
        called_args = []

        def fake_admin(args, timeout=None):
            called_args.append(args)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        with patch.object(su, "run_admin_cmd", side_effect=fake_admin):
            su.reboot_system("")

        assert "UserRequestNormal" in called_args[0]


# ---------------------------------------------------------------------------
# factory_reset_system
# ---------------------------------------------------------------------------

class TestFactoryResetSystem:
    def test_success_does_not_raise(self):
        import subprocess

        def fake_admin(args, timeout=None):
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        with patch.object(su, "run_admin_cmd", side_effect=fake_admin):
            su.factory_reset_system()

    def test_failure_raises_runtime_error(self):
        import subprocess

        def fake_admin(args, timeout=None):
            return subprocess.CompletedProcess(args, 1, stdout="", stderr="failed")

        with patch.object(su, "run_admin_cmd", side_effect=fake_admin):
            with pytest.raises(RuntimeError, match="Factory reset scheduling failed"):
                su.factory_reset_system()


# ---------------------------------------------------------------------------
# set_system_hostname
# ---------------------------------------------------------------------------

class TestSetSystemHostname:
    def test_valid_hostname_calls_admin(self):
        import subprocess
        called_args = []

        def fake_admin(args, timeout=None):
            called_args.append(args)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        with patch.object(su, "run_admin_cmd", side_effect=fake_admin):
            su.set_system_hostname("autostream-01")

        assert any("sethostname" in str(a) and "autostream-01" in str(a)
                   for a in called_args)

    def test_invalid_hostname_raises_value_error(self):
        with pytest.raises(ValueError, match="Invalid hostname"):
            su.set_system_hostname("bad..hostname")

    def test_empty_hostname_is_noop(self):
        called = []
        with patch.object(su, "run_admin_cmd",
                          side_effect=lambda *a, **kw: called.append(a)):
            su.set_system_hostname("   ")
        assert not called

    def test_admin_failure_raises_runtime_error(self):
        import subprocess

        def fake_admin(args, timeout=None):
            return subprocess.CompletedProcess(args, 1, stdout="", stderr="err")

        with patch.object(su, "run_admin_cmd", side_effect=fake_admin):
            with pytest.raises(RuntimeError):
                su.set_system_hostname("valid-host")


# ---------------------------------------------------------------------------
# get_install_state: KEY=VALUE parsing
# ---------------------------------------------------------------------------

class TestGetInstallState:
    def test_parses_unquoted_values(self, tmp_path):
        f = tmp_path / "state.env"
        f.write_text("KEY=value\nFOO=bar\n", encoding="utf-8")
        result = su.get_install_state(f)
        assert result == {"KEY": "value", "FOO": "bar"}

    def test_strips_double_quotes(self, tmp_path):
        f = tmp_path / "state.env"
        f.write_text('KEY="quoted value"\n', encoding="utf-8")
        result = su.get_install_state(f)
        assert result["KEY"] == "quoted value"

    def test_strips_single_quotes(self, tmp_path):
        f = tmp_path / "state.env"
        f.write_text("KEY='quoted'\n", encoding="utf-8")
        result = su.get_install_state(f)
        assert result["KEY"] == "quoted"

    def test_skips_comment_lines(self, tmp_path):
        f = tmp_path / "state.env"
        f.write_text("# comment\nKEY=val\n", encoding="utf-8")
        result = su.get_install_state(f)
        assert "#" not in str(result)

    def test_skips_blank_lines(self, tmp_path):
        f = tmp_path / "state.env"
        f.write_text("\nKEY=val\n\n", encoding="utf-8")
        result = su.get_install_state(f)
        assert result == {"KEY": "val"}

    def test_missing_file_returns_empty(self, tmp_path):
        result = su.get_install_state(tmp_path / "nonexistent.env")
        assert result == {}


# ---------------------------------------------------------------------------
# _parse_sdcard_health_percent / get_sdcard_health_percent
# ---------------------------------------------------------------------------

class TestParseSDCardHealthPercent:
    def test_endurance_remaining_parsed(self):
        data = {"success": True, "enduranceRemainLifePercent": 75}
        result = su._parse_sdcard_health_percent(data)
        assert result == 75

    def test_health_status_percent_used_parsed(self):
        data = {"success": True, "healthStatusPercentUsed": 40}
        result = su._parse_sdcard_health_percent(data)
        assert result == 60

    def test_success_false_returns_none(self):
        data = {"success": False, "enduranceRemainLifePercent": 75}
        assert su._parse_sdcard_health_percent(data) is None

    def test_missing_success_key_returns_none(self):
        data = {"enduranceRemainLifePercent": 75}
        assert su._parse_sdcard_health_percent(data) is None

    def test_out_of_range_above_returns_none(self):
        data = {"success": True, "enduranceRemainLifePercent": 150}
        assert su._parse_sdcard_health_percent(data) is None

    def test_out_of_range_below_returns_none(self):
        data = {"success": True, "enduranceRemainLifePercent": -5}
        assert su._parse_sdcard_health_percent(data) is None

    def test_result_clamped_at_zero(self):
        data = {"success": True, "healthStatusPercentUsed": 100.1}
        result = su._parse_sdcard_health_percent(data)
        assert result == 0

    def test_result_clamped_at_100(self):
        data = {"success": True, "healthStatusPercentUsed": -0.1}
        result = su._parse_sdcard_health_percent(data)
        assert result == 100

    def test_non_numeric_endurance_returns_none(self):
        data = {"success": True, "enduranceRemainLifePercent": "n/a"}
        assert su._parse_sdcard_health_percent(data) is None

    def test_get_sdcard_health_percent_no_file_returns_none(self, tmp_path):
        missing = tmp_path / "sdcardhealth.json"
        with patch.object(su, "SDCARD_HEALTH_JSON_FILE", missing):
            result = su.get_sdcard_health_percent()
        assert result is None

    def test_get_sdcard_health_percent_valid_file(self, tmp_path):
        import json
        health_file = tmp_path / "sdcardhealth.json"
        health_file.write_text(
            json.dumps({"success": True, "enduranceRemainLifePercent": 80}),
            encoding="utf-8",
        )
        with patch.object(su, "SDCARD_HEALTH_JSON_FILE", health_file):
            result = su.get_sdcard_health_percent()
        assert result == 80

    def test_get_sdcard_health_percent_malformed_json_returns_none(self, tmp_path):
        health_file = tmp_path / "sdcardhealth.json"
        health_file.write_text("not-json", encoding="utf-8")
        with patch.object(su, "SDCARD_HEALTH_JSON_FILE", health_file):
            result = su.get_sdcard_health_percent()
        assert result is None

    def test_public_alias_is_same_function(self):
        assert su.parse_sdcard_health_percent is su._parse_sdcard_health_percent


class TestSdHealthThresholds:
    def test_thresholds_exist(self):
        assert su.SD_HEALTH_LOW_THRESHOLD == 20
        assert su.SD_HEALTH_RECOVER_THRESHOLD == 25
        assert su.SD_HEALTH_STALE_HOURS == 36

    def test_the_failing_thresholds_sit_below_the_low_ones(self):
        assert su.SD_HEALTH_FAILING_THRESHOLD == 10
        assert su.SD_HEALTH_FAILING_RECOVER_THRESHOLD == 15

    def test_card_text_for_each_level(self):
        assert su.sd_card_text("low", 18) == ("microSD card", "Replace soon", "18% of its life left.")
        assert su.sd_card_text("failing", 8) == ("microSD card", "Replace now", "8% of its life left.")

    def test_card_text_adds_the_read_date_when_it_is_known(self):
        assert su.sd_card_text("low", 18, "2026-03-03T10:00:00+00:00")[2] == (
            "18% of its life left. Read 3 Mar 2026.")
        assert su.sd_card_text("low", 18, "not a date")[2] == "18% of its life left."

    @pytest.mark.parametrize("iso,expected", [
        ("2026-03-03T10:00:00+00:00", "3 Mar 2026"), ("2025-12-25", "25 Dec 2025"),
        (None, ""), ("", ""), ("garbage", ""),
    ])
    def test_format_day(self, iso, expected):
        assert su.format_day(iso) == expected

    @pytest.mark.parametrize("percent,previous,expected", [
        (None, "failing", "ok"),
        (9, "ok", "failing"),
        (10, "ok", "low"),
        (15, "failing", "failing"),
        (16, "failing", "low"),
        (25, "failing", "low"),
        (26, "failing", "ok"),
        (19, "ok", "low"),
        (20, "ok", "ok"),
        (25, "low", "low"),
        (26, "low", "ok"),
        (12, "ok", "low"),
        (15, "low", "low"),
    ])
    def test_sd_level_thresholds_both_ways(self, percent, previous, expected):
        assert su.sd_level(percent, previous) == expected


# ---------------------------------------------------------------------------
# set_journald_persistent: DIAG-tier journald coupling
# ---------------------------------------------------------------------------

class TestSetJournaldPersistent:
    """The success marker must reflect a FULLY successful admin call, so a
    failed journald restart is retried on the next apply instead of being
    masked by drop-in file existence."""

    def _marker(self, tmp_path):
        return tmp_path / "journald-persistent.applied"

    def test_marker_match_skips_admin_call(self, tmp_path):
        marker = self._marker(tmp_path)
        marker.write_text("on\n", encoding="utf-8")
        with patch.object(su, "_JOURNALD_STATE_MARKER", marker), \
             patch.object(su, "run_admin_cmd") as m_admin:
            assert su.set_journald_persistent(True) is True
        m_admin.assert_not_called()

    def test_no_marker_calls_admin_and_writes_marker_on_success(self, tmp_path):
        marker = self._marker(tmp_path)
        ok = MagicMock(returncode=0)
        with patch.object(su, "_JOURNALD_STATE_MARKER", marker), \
             patch.object(su, "run_admin_cmd", return_value=ok) as m_admin:
            assert su.set_journald_persistent(True) is True
        m_admin.assert_called_once_with(["set-journald-persistent", "on"], timeout=15.0)
        assert marker.read_text(encoding="utf-8").strip() == "on"

    def test_admin_failure_returns_false_and_writes_no_marker(self, tmp_path):
        marker = self._marker(tmp_path)
        fail = MagicMock(returncode=1)
        with patch.object(su, "_JOURNALD_STATE_MARKER", marker), \
             patch.object(su, "run_admin_cmd", return_value=fail):
            assert su.set_journald_persistent(False) is False
        assert not marker.exists()  # next apply must retry the admin call

    def test_stale_marker_from_other_mode_calls_admin(self, tmp_path):
        marker = self._marker(tmp_path)
        marker.write_text("on\n", encoding="utf-8")
        ok = MagicMock(returncode=0)
        with patch.object(su, "_JOURNALD_STATE_MARKER", marker), \
             patch.object(su, "run_admin_cmd", return_value=ok) as m_admin:
            assert su.set_journald_persistent(False) is True
        m_admin.assert_called_once_with(["set-journald-persistent", "off"], timeout=15.0)
        assert marker.read_text(encoding="utf-8").strip() == "off"

    def test_marker_write_failure_still_returns_true(self, tmp_path):
        # Marker lives in a nonexistent dir -> write fails; the apply itself
        # succeeded, so True is returned and the next call simply retries.
        marker = tmp_path / "no-such-dir" / "journald-persistent.applied"
        ok = MagicMock(returncode=0)
        with patch.object(su, "_JOURNALD_STATE_MARKER", marker), \
             patch.object(su, "run_admin_cmd", return_value=ok):
            assert su.set_journald_persistent(True) is True
        assert not marker.exists()


# ---------------------------------------------------------------------------
# Bluetooth privileged wrappers: bt_services_enable/disable, bt_onboard_set
# ---------------------------------------------------------------------------

class TestBtServicesEnableDisable:
    def test_bt_services_enable_success(self):
        ok = MagicMock(returncode=0)
        with patch.object(su, "run_admin_cmd", return_value=ok) as m_admin:
            result, msg = su.bt_services_enable()
        m_admin.assert_called_once_with(["bt-services-enable"], timeout=30.0)
        assert result is True
        assert "enabled" in msg.lower()

    def test_bt_services_enable_failure(self):
        fail = MagicMock(returncode=1, stdout="")
        with patch.object(su, "run_admin_cmd", return_value=fail):
            result, msg = su.bt_services_enable()
        assert result is False
        assert "fail" in msg.lower()

    def test_bt_services_enable_refused(self):
        refused = MagicMock(
            returncode=3,
            stdout="2026-01-01T00:00:00+00:00 INFO bt-services-enable: received request\n"
                   "refused-mini-uart\n")
        with patch.object(su, "run_admin_cmd", return_value=refused):
            assert su.bt_services_enable() == (False, su.BT_SERVICES_REFUSED)

    def test_exit_3_without_the_token_is_a_failure(self):
        fail = MagicMock(returncode=3, stdout="")
        with patch.object(su, "run_admin_cmd", return_value=fail):
            assert su.bt_services_enable() == (False, "Failed to enable Bluetooth services.")

    def test_a_timeout_is_a_failure(self):
        fail = MagicMock(returncode=124, stdout="")
        with patch.object(su, "run_admin_cmd", return_value=fail):
            assert su.bt_services_enable() == (False, "Failed to enable Bluetooth services.")

    def test_bt_services_disable_success(self):
        ok = MagicMock(returncode=0)
        with patch.object(su, "run_admin_cmd", return_value=ok) as m_admin:
            result, msg = su.bt_services_disable()
        m_admin.assert_called_once_with(["bt-services-disable"], timeout=30.0)
        assert result is True
        assert "disabled" in msg.lower()

    def test_bt_services_disable_failure(self):
        fail = MagicMock(returncode=1)
        with patch.object(su, "run_admin_cmd", return_value=fail):
            result, msg = su.bt_services_disable()
        assert result is False
        assert "fail" in msg.lower()


_ADMIN_LOG = "2026-01-01T00:00:00+00:00 INFO "
ON_CHANGED = _ADMIN_LOG + "bt-onboard-on: removed dtoverlay=disable-bt\nreboot-required\n"
ON_SAME = _ADMIN_LOG + "bt-onboard-on: dtoverlay=disable-bt already absent (no change)\nno-change\n"
OFF_CHANGED = _ADMIN_LOG + "bt-onboard-off: restored dtoverlay=disable-bt\nreboot-required\n"
OFF_SAME = _ADMIN_LOG + "bt-onboard-off: dtoverlay=disable-bt already present (no change)\nno-change\n"


class TestBtOnboardSet:
    def test_enable_calls_bt_onboard_on_verb(self):
        ok = MagicMock(returncode=0, stdout=ON_CHANGED)
        with patch.object(su, "run_admin_cmd", return_value=ok) as m_admin:
            result, msg, reboot = su.bt_onboard_set(True)
        m_admin.assert_called_once_with(["bt-onboard-on"], timeout=30.0)
        assert result is True
        assert "reboot" in msg.lower()
        assert reboot is True

    def test_disable_calls_bt_onboard_off_verb(self):
        ok = MagicMock(returncode=0, stdout=OFF_CHANGED)
        with patch.object(su, "run_admin_cmd", return_value=ok) as m_admin:
            result, msg, reboot = su.bt_onboard_set(False)
        m_admin.assert_called_once_with(["bt-onboard-off"], timeout=30.0)
        assert result is True
        assert "reboot" in msg.lower()
        assert reboot is True

    @pytest.mark.parametrize("enabled,stdout,text", [
        (True, ON_SAME, "Onboard Bluetooth already enabled."),
        (False, OFF_SAME, "Onboard Bluetooth already disabled."),
    ])
    def test_no_change_omits_reboot_language(self, enabled, stdout, text):
        ok = MagicMock(returncode=0, stdout=stdout)
        with patch.object(su, "run_admin_cmd", return_value=ok):
            assert su.bt_onboard_set(enabled) == (True, text, False)

    def test_admin_failure_returns_false(self):
        fail = MagicMock(returncode=1, stdout="")
        with patch.object(su, "run_admin_cmd", return_value=fail):
            result, msg, reboot = su.bt_onboard_set(True)
        assert result is False
        assert "fail" in msg.lower()
        assert reboot is False

    def test_the_answer_is_the_last_line_whatever_the_log_says(self):
        ok = MagicMock(
            returncode=0, stdout=_ADMIN_LOG + "bt-onboard-on: no-change here\nreboot-required\n")
        with patch.object(su, "run_admin_cmd", return_value=ok):
            _result, _msg, reboot = su.bt_onboard_set(True)
        assert reboot is True

    def test_an_unexpected_answer_is_taken_as_a_change(self, caplog):
        ok = MagicMock(returncode=0, stdout="")
        with patch.object(su, "run_admin_cmd", return_value=ok), caplog.at_level("WARNING"):
            result, msg, reboot = su.bt_onboard_set(True)
        assert (result, reboot) == (True, True)
        assert msg == "Onboard Bluetooth enabled; a reboot is required to take effect."
        assert len([r for r in caplog.records
                    if r.levelname == "WARNING" and "unexpected admin answer" in r.getMessage()]) == 1


# ---------------------------------------------------------------------------
# get_effective_memory_info
# ---------------------------------------------------------------------------

def _write_meminfo(path, mem_total_kib, mem_available_kib, swap_total_kib=0, swap_free_kib=0):
    path.write_text(
        f"MemTotal:       {mem_total_kib} kB\n"
        f"MemAvailable:   {mem_available_kib} kB\n"
        f"SwapTotal:      {swap_total_kib} kB\n"
        f"SwapFree:       {swap_free_kib} kB\n",
        encoding="utf-8",
    )


class TestGetEffectiveMemoryInfo:
    def test_returns_raw_mem_available_no_swap_used(self, tmp_path):
        meminfo = tmp_path / "meminfo"
        _write_meminfo(meminfo, 1_000_000, 500_000, 200_000, 200_000)
        result = su.get_effective_memory_info(meminfo_path=meminfo)
        assert result == (500_000 // 1024, 1_000_000 // 1024)

    def test_returns_raw_mem_available_regardless_of_swap_used(self, tmp_path):
        # Swap heavily in use (swap_used=100_000 kB): the effective figure is
        # exactly MemAvailable, with no deduction -- this is the whole point
        # of the simplification (previously this would have been reduced).
        meminfo = tmp_path / "meminfo"
        _write_meminfo(meminfo, 1_000_000, 500_000, 200_000, 100_000)
        result = su.get_effective_memory_info(meminfo_path=meminfo)
        assert result == (500_000 // 1024, 1_000_000 // 1024)

    def test_swap_fields_absent_no_effect(self, tmp_path):
        meminfo = tmp_path / "meminfo"
        meminfo.write_text(
            "MemTotal:       1000000 kB\nMemAvailable:   500000 kB\n",
            encoding="utf-8",
        )
        result = su.get_effective_memory_info(meminfo_path=meminfo)
        assert result == (500_000 // 1024, 1_000_000 // 1024)

    def test_missing_meminfo_file_returns_none(self, tmp_path):
        result = su.get_effective_memory_info(meminfo_path=tmp_path / "missing")
        assert result is None

    def test_default_path_used_when_unset(self):
        # Sanity check that calling with no args still hits the real
        # /proc/meminfo (i.e. the default is wired through), without
        # asserting on the live system's actual memory figures.
        result = su.get_effective_memory_info()
        assert result is None or (isinstance(result, tuple) and len(result) == 2)


# ---------------------------------------------------------------------------
# SD card health monitoring
# ---------------------------------------------------------------------------

def _write_sdcard_sysfs(tmp_path, **fields) -> Path:
    d = tmp_path / "device"
    d.mkdir(exist_ok=True)
    for name, value in fields.items():
        (d / name).write_text(value, encoding="utf-8")
    return d


class TestSdcardCardIdentity:
    def test_parses_hex_fields_and_name(self, tmp_path):
        d = _write_sdcard_sysfs(tmp_path, manfid="0x000003", oemid="0x5344", name="SD64G", serial="0xdeadbeef")
        identity = su.sdcard_card_identity(d)
        assert identity["manfid"] == 0x03
        assert identity["oemid"] == 0x5344
        assert identity["name"] == "SD64G"
        assert identity["serial"] == "0xdeadbeef"

    def test_likely_supported_true_for_known_manfid(self, tmp_path):
        d = _write_sdcard_sysfs(tmp_path, manfid="0x74", name="X", serial="1")
        assert su.sdcard_card_identity(d)["likely_supported"] is True

    def test_likely_supported_false_for_unknown_manfid(self, tmp_path):
        d = _write_sdcard_sysfs(tmp_path, manfid="0x99", name="X", serial="1")
        assert su.sdcard_card_identity(d)["likely_supported"] is False

    def test_missing_sysfs_dir_never_raises(self, tmp_path):
        identity = su.sdcard_card_identity(tmp_path / "missing")
        assert identity == {
            "manfid": None, "oemid": None, "name": "", "serial": "", "likely_supported": False,
        }

    def test_missing_manfid_file_only(self, tmp_path):
        d = _write_sdcard_sysfs(tmp_path, name="X", serial="1")
        identity = su.sdcard_card_identity(d)
        assert identity["manfid"] is None
        assert identity["likely_supported"] is False

    def test_non_hex_manfid_returns_none(self, tmp_path):
        d = _write_sdcard_sysfs(tmp_path, manfid="not-hex", name="X", serial="1")
        assert su.sdcard_card_identity(d)["manfid"] is None


class TestSdcardHealthState:
    def _sysfs(self, tmp_path, serial="cardserial"):
        return _write_sdcard_sysfs(tmp_path, manfid="0x03", name="TestCard", serial=serial)

    def test_missing_status_file_tool_absent(self, tmp_path):
        sysfs = self._sysfs(tmp_path)
        with patch.object(su, "SDCARD_SYSFS_DEVICE", sysfs), \
             patch.object(su, "SDCARD_HEALTH_STATUS_FILE", tmp_path / "status.json"), \
             patch.object(su, "SDMON_BIN", tmp_path / "no-sdmon"), \
             patch.object(su, "SDCARD_HEALTH_JSON_FILE", tmp_path / "health.json"):
            state = su.sdcard_health_state()
        assert state["tool_present"] is False
        assert state["timer_enabled"] is False
        assert state["method"] == "auto"
        assert state["check"] == "none"
        assert state["serial"] == ""
        assert state["card"]["name"] == "TestCard"
        assert state["health_percent"] is None
        assert state["last_sampled_at"] is None

    def test_missing_status_file_tool_present(self, tmp_path):
        sysfs = self._sysfs(tmp_path)
        sdmon = tmp_path / "sdmon"
        sdmon.write_text("x", encoding="utf-8")
        with patch.object(su, "SDCARD_SYSFS_DEVICE", sysfs), \
             patch.object(su, "SDCARD_HEALTH_STATUS_FILE", tmp_path / "status.json"), \
             patch.object(su, "SDMON_BIN", sdmon), \
             patch.object(su, "SDCARD_HEALTH_JSON_FILE", tmp_path / "health.json"):
            state = su.sdcard_health_state()
        assert state["tool_present"] is True
        assert state["check"] == "none"

    def test_status_file_matching_serial(self, tmp_path):
        sysfs = self._sysfs(tmp_path, serial="abc123")
        status_file = tmp_path / "status.json"
        status_file.write_text(json.dumps({
            "tool_present": True, "timer_enabled": True, "method": "sandisk",
            "check": "passed", "serial": "abc123", "at": "2020-01-01T00:00:00+00:00",
            "reason": "",
        }), encoding="utf-8")
        health_file = tmp_path / "health.json"
        health_file.write_text(json.dumps({
            "success": True, "enduranceRemainLifePercent": 42, "date": "2020-01-01T00:00:00+00:00",
        }), encoding="utf-8")
        with patch.object(su, "SDCARD_SYSFS_DEVICE", sysfs), \
             patch.object(su, "SDCARD_HEALTH_STATUS_FILE", status_file), \
             patch.object(su, "SDCARD_HEALTH_JSON_FILE", health_file):
            state = su.sdcard_health_state()
        assert state["check"] == "passed"
        assert state["method"] == "sandisk"
        assert state["timer_enabled"] is True
        assert state["health_percent"] == 42
        assert state["last_sampled_at"] == "2020-01-01T00:00:00+00:00"

    def test_status_file_serial_mismatch_reports_none(self, tmp_path):
        sysfs = self._sysfs(tmp_path, serial="current-card")
        status_file = tmp_path / "status.json"
        status_file.write_text(json.dumps({
            "tool_present": True, "timer_enabled": True, "method": "sandisk",
            "check": "failed", "serial": "old-card", "at": "t", "reason": "bad read",
        }), encoding="utf-8")
        with patch.object(su, "SDCARD_SYSFS_DEVICE", sysfs), \
             patch.object(su, "SDCARD_HEALTH_STATUS_FILE", status_file), \
             patch.object(su, "SDCARD_HEALTH_JSON_FILE", tmp_path / "health.json"):
            state = su.sdcard_health_state()
        assert state["check"] == "none"
        assert state["reason"] == ""
        # Other recorded fields (tool/timer/method) are reported as-is --
        # only the check outcome and reason are disowned from the wrong card.
        assert state["tool_present"] is True
        assert state["timer_enabled"] is True

    def test_malformed_status_file_treated_as_missing(self, tmp_path):
        sysfs = self._sysfs(tmp_path)
        status_file = tmp_path / "status.json"
        status_file.write_text("not json", encoding="utf-8")
        with patch.object(su, "SDCARD_SYSFS_DEVICE", sysfs), \
             patch.object(su, "SDCARD_HEALTH_STATUS_FILE", status_file), \
             patch.object(su, "SDMON_BIN", tmp_path / "no-sdmon"), \
             patch.object(su, "SDCARD_HEALTH_JSON_FILE", tmp_path / "health.json"):
            state = su.sdcard_health_state()
        assert state["check"] == "none"
        assert state["tool_present"] is False

    def test_timer_disabled_masks_reading_even_with_file_present(self, tmp_path):
        # A reading left over from before monitoring was switched off must
        # never be reported as current -- disabling deletes the file too,
        # but the mask here is the last line of defence.
        sysfs = self._sysfs(tmp_path, serial="abc123")
        status_file = tmp_path / "status.json"
        status_file.write_text(json.dumps({
            "tool_present": True, "timer_enabled": False, "method": "sandisk",
            "check": "passed", "serial": "abc123", "at": "2020-01-01T00:00:00+00:00",
            "reason": "",
        }), encoding="utf-8")
        health_file = tmp_path / "health.json"
        health_file.write_text(json.dumps({
            "success": True, "enduranceRemainLifePercent": 42, "date": "2020-01-01T00:00:00+00:00",
        }), encoding="utf-8")
        with patch.object(su, "SDCARD_SYSFS_DEVICE", sysfs), \
             patch.object(su, "SDCARD_HEALTH_STATUS_FILE", status_file), \
             patch.object(su, "SDCARD_HEALTH_JSON_FILE", health_file):
            state = su.sdcard_health_state()
        assert state["timer_enabled"] is False
        assert state["health_percent"] is None
        assert state["last_sampled_at"] is None


class TestSdcardHealthReading:
    def test_enabled_returns_percent_and_date(self, tmp_path):
        status_file = tmp_path / "status.json"
        status_file.write_text(json.dumps({"timer_enabled": True}), encoding="utf-8")
        health_file = tmp_path / "health.json"
        health_file.write_text(json.dumps({"date": "2026-03-03T10:00:00+00:00"}), encoding="utf-8")
        with patch.object(su, "SDCARD_HEALTH_STATUS_FILE", status_file),              patch.object(su, "SDCARD_HEALTH_JSON_FILE", health_file),              patch.object(su, "get_sdcard_health_percent", return_value=77):
            assert su.sdcard_health_reading() == (77, "2026-03-03T10:00:00+00:00")

    def test_a_missing_date_reads_as_none(self, tmp_path):
        status_file = tmp_path / "status.json"
        status_file.write_text(json.dumps({"timer_enabled": True}), encoding="utf-8")
        with patch.object(su, "SDCARD_HEALTH_STATUS_FILE", status_file),              patch.object(su, "SDCARD_HEALTH_JSON_FILE", tmp_path / "missing.json"),              patch.object(su, "get_sdcard_health_percent", return_value=77):
            assert su.sdcard_health_reading() == (77, None)

    def test_disabled_reads_as_nothing(self, tmp_path):
        status_file = tmp_path / "status.json"
        status_file.write_text(json.dumps({"timer_enabled": False}), encoding="utf-8")
        with patch.object(su, "SDCARD_HEALTH_STATUS_FILE", status_file),              patch.object(su, "get_sdcard_health_percent", return_value=77):
            assert su.sdcard_health_reading() == (None, None)


class TestSdcardHealthDisplay:
    def test_enabled_returns_percent(self, tmp_path):
        status_file = tmp_path / "status.json"
        status_file.write_text(json.dumps({"timer_enabled": True}), encoding="utf-8")
        with patch.object(su, "SDCARD_HEALTH_STATUS_FILE", status_file), \
             patch.object(su, "get_sdcard_health_percent", return_value=77):
            assert su.sdcard_health_display() == 77

    def test_disabled_returns_none(self, tmp_path):
        status_file = tmp_path / "status.json"
        status_file.write_text(json.dumps({"timer_enabled": False}), encoding="utf-8")
        with patch.object(su, "SDCARD_HEALTH_STATUS_FILE", status_file), \
             patch.object(su, "get_sdcard_health_percent", return_value=77):
            assert su.sdcard_health_display() is None

    def test_no_status_file_returns_none(self, tmp_path):
        with patch.object(su, "SDCARD_HEALTH_STATUS_FILE", tmp_path / "missing.json"), \
             patch.object(su, "get_sdcard_health_percent", return_value=77):
            assert su.sdcard_health_display() is None


class TestSdcardHealthAdminVerbs:
    def test_check_calls_verb_with_method_and_timeout(self):
        ok = MagicMock(returncode=0, stdout=json.dumps({"success": True}))
        with patch.object(su, "run_admin_cmd", return_value=ok) as m_admin:
            ok_result, code, payload = su.sdcard_health_check("sandisk")
        m_admin.assert_called_once_with(["sdcard-health-check", "sandisk"], timeout=120.0)
        assert ok_result is True
        assert code == 0
        assert payload == {"success": True}

    def test_check_invalid_method_raises(self):
        with pytest.raises(ValueError):
            su.sdcard_health_check("bogus")

    def test_check_normalises_case(self):
        ok = MagicMock(returncode=0, stdout="")
        with patch.object(su, "run_admin_cmd", return_value=ok) as m_admin:
            su.sdcard_health_check("SanDisk")
        m_admin.assert_called_once_with(["sdcard-health-check", "sandisk"], timeout=120.0)

    def test_enable_calls_verb_with_timeout_30(self):
        ok = MagicMock(returncode=0, stdout="enabled")
        with patch.object(su, "run_admin_cmd", return_value=ok) as m_admin:
            ok_result, code, payload = su.sdcard_health_enable("auto")
        m_admin.assert_called_once_with(["sdcard-health-enable", "auto"], timeout=30.0)
        assert ok_result is True
        assert payload == {"output": "enabled"}

    def test_enable_invalid_method_raises(self):
        with pytest.raises(ValueError):
            su.sdcard_health_enable("not-a-method")

    def test_disable_calls_verb(self):
        ok = MagicMock(returncode=0, stdout="disabled")
        with patch.object(su, "run_admin_cmd", return_value=ok) as m_admin:
            ok_result, code, payload = su.sdcard_health_disable()
        m_admin.assert_called_once_with(["sdcard-health-disable"], timeout=30.0)
        assert ok_result is True

    def test_failure_returncode_reported(self):
        fail = MagicMock(returncode=3, stdout=json.dumps({"success": False, "reason": "not supported"}))
        with patch.object(su, "run_admin_cmd", return_value=fail):
            ok_result, code, payload = su.sdcard_health_check("auto")
        assert ok_result is False
        assert code == 3
        assert payload["reason"] == "not supported"

    def test_non_json_stdout_wrapped_as_output(self):
        weird = MagicMock(returncode=1, stdout="boom")
        with patch.object(su, "run_admin_cmd", return_value=weird):
            ok_result, code, payload = su.sdcard_health_disable()
        assert ok_result is False
        assert payload == {"output": "boom"}


# ---------------------------------------------------------------------------
# log_lifecycle
# ---------------------------------------------------------------------------

class TestLogLifecycle:
    """Start and stop lines reach the log whatever the configured level."""

    @pytest.fixture
    def root_capture(self):
        import io
        import logging
        root = logging.getLogger()
        saved_level, saved_handlers = root.level, root.handlers[:]
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.setFormatter(logging.Formatter("%(message)s"))
        root.handlers = [handler]
        yield root, handler, stream
        root.handlers = saved_handlers
        root.setLevel(saved_level)

    def test_written_when_the_root_logger_is_at_warning(self, root_capture):
        import logging
        root, _, stream = root_capture
        root.setLevel(logging.WARNING)
        logging.info("ordinary info")
        su.log_lifecycle("service starting (version %s)", "1.2.3")
        assert stream.getvalue() == "service starting (version 1.2.3)\n"

    def test_written_past_a_handler_level(self, root_capture):
        """A live level change also sets the handlers' levels; the
        lifecycle line must still get through."""
        import logging
        root, handler, stream = root_capture
        root.setLevel(logging.WARNING)
        handler.setLevel(logging.ERROR)
        su.log_lifecycle("service stopped cleanly")
        assert stream.getvalue() == "service stopped cleanly\n"

    def test_handler_filters_still_apply(self, root_capture):
        import logging
        root, handler, stream = root_capture
        handler.addFilter(lambda record: False)
        su.log_lifecycle("filtered out")
        assert stream.getvalue() == ""

    def test_never_raises(self, root_capture):
        import logging
        root, handler, _ = root_capture

        class Broken(logging.Handler):
            def handle(self, record):
                raise RuntimeError("disk gone")

        root.handlers = [Broken()]
        su.log_lifecycle("still fine %s", "x")


class TestProcessRunning:
    @staticmethod
    def _proc(tmp_path, entries):
        for name, comm in entries.items():
            d = tmp_path / name
            d.mkdir()
            if comm is not None:
                (d / "comm").write_text(comm, encoding="utf-8")
        return tmp_path

    def test_a_process_of_that_name_is_found(self, tmp_path):
        proc = self._proc(tmp_path, {"1": "systemd\n", "123": "owntone\n"})
        assert su.process_running("owntone", proc=proc) is True

    def test_a_longer_name_is_not_the_same_process(self, tmp_path):
        proc = self._proc(tmp_path, {"123": "owntone-mini\n"})
        assert su.process_running("owntone", proc=proc) is False

    def test_no_process_directories_means_not_running(self, tmp_path):
        assert su.process_running("owntone", proc=tmp_path) is False

    def test_an_entry_that_is_not_a_process_is_skipped(self, tmp_path):
        proc = self._proc(tmp_path, {"self": "owntone\n", "5": None})
        assert su.process_running("owntone", proc=proc) is False

    def test_a_missing_root_is_not_running(self, tmp_path):
        assert su.process_running("owntone", proc=tmp_path / "nothing") is False
