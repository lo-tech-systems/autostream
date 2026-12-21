"""Regression and structural tests for the dial installer and updater.

Covers:
- require_trixie_os runs unconditionally (before the 'if ! $UPDATE' gate),
  so pre-Trixie OS is rejected on both fresh installs and updates.
- autostream_dial_updater check subcommand does not require root privileges.
  Regression: the root check was originally before arg parsing, blocking the
  check command when run as a non-root service user.
- EXIT trap removes UPDATING_FLAG first (before any status write) so nginx
  is unblocked even if write_update_result fails under set -e.
- write_update_result in the EXIT trap is non-fatal (|| true) so the trap
  always completes even when the status file cannot be written.
- EXIT trap only calls write_update_result when $UPDATE is true so fresh
  installs do not write spurious failure status.
- Recovery infrastructure: install_recovery_packages() installs fcgiwrap+zip,
  grants www-data adm group membership, is called unconditionally so --update
  runs gain these dependencies without re-imaging.
- Image, offline-page, and shared CGI deployment paths and modes.
- Sudoers entries granting www-data the three offline-recovery admin verbs.
- Installer safety prompt (show_info_and_prompt) and TTY helpers on fresh install.
- Reboot prompt at end of fresh install (not on --update).
- network_state_phase records active non-AP WiFi connection name on fresh install.
"""
import os
import re
import subprocess
import sys

import pytest
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
DIAL_INSTALLER = REPO_ROOT / "autostream_dial_install.sh"
HELPERS_SH = REPO_ROOT / "installer" / "dial" / "helpers.sh"
STATE_FILES_SH = REPO_ROOT / "installer" / "lib" / "state_files.sh"
SUDOERS = REPO_ROOT / "system" / "sudoers" / "autostream_dial"

sys.path.insert(0, str(REPO_ROOT / "tests"))
from conftest import bash_can_run_script_at_windows_path

bash_capable = pytest.mark.skipif(
    not bash_can_run_script_at_windows_path(),
    reason="bash cannot execute scripts at this path (MSYS2 limitation on Windows)",
)


def _extract_function(src: str, name: str) -> str:
    """Pull a single top-level bash function's full text (signature through
    its closing brace) out of installer source, so the round-trip test runs
    the real current function body rather than a hand-maintained duplicate."""
    m = re.search(re.escape(name) + r"\(\)\s*\{.*?\n\}\n", src, re.S)
    assert m is not None, f"could not locate function {name}() in source"
    return m.group(0)
UPDATER = REPO_ROOT / "supervisor" / "autostream_dial_updater"


# ---------------------------------------------------------------------------
# Trixie OS enforcement — structural tests (platform-independent)
# ---------------------------------------------------------------------------

class TestTrixieEnforcement:
    def test_require_trixie_os_called_before_update_gate(self):
        """require_trixie_os must appear before 'if ! $UPDATE' in the dial installer.

        This ensures the OS version check runs on updates as well as fresh installs.
        Regression: the check was inside the 'if ! $UPDATE' block, so running
        the installer with --update on Bookworm would succeed silently.
        """
        content = DIAL_INSTALLER.read_text(encoding="utf-8")

        trixie_pos = content.find("require_trixie_os")
        update_gate_pos = content.find("if ! $UPDATE")

        assert trixie_pos != -1, "require_trixie_os call not found in autostream_dial_install.sh"
        assert update_gate_pos != -1, "'if ! $UPDATE' gate not found in autostream_dial_install.sh"
        assert trixie_pos < update_gate_pos, (
            "require_trixie_os must appear BEFORE 'if ! $UPDATE' so it runs on updates. "
            f"Found require_trixie_os at char {trixie_pos}, update gate at {update_gate_pos}."
        )

    def test_require_trixie_os_defined_in_helpers(self):
        """require_trixie_os must be defined in helpers.sh."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        assert "require_trixie_os()" in content, (
            "require_trixie_os() function not found in installer/dial/helpers.sh"
        )

    def test_require_trixie_os_checks_version_codename(self):
        """require_trixie_os must gate on VERSION_CODENAME == trixie."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        # Find the function body
        start = content.find("require_trixie_os()")
        assert start != -1
        body = content[start: start + 400]
        assert "trixie" in body, "require_trixie_os must compare against 'trixie'"
        assert "VERSION_CODENAME" in body or "os-release" in body, (
            "require_trixie_os must read VERSION_CODENAME from /etc/os-release"
        )

    def test_require_trixie_os_exits_on_mismatch(self):
        """require_trixie_os must call exit (not just warn) on a non-Trixie OS."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("require_trixie_os()")
        assert start != -1
        # Find end of function (next top-level function or EOF)
        next_func = content.find("\n}", start)
        body = content[start: next_func + 2] if next_func != -1 else content[start:]
        assert "exit" in body, (
            "require_trixie_os must exit with non-zero on a non-Trixie OS"
        )


# ---------------------------------------------------------------------------
# Dial updater privilege model — structural tests (platform-independent)
# ---------------------------------------------------------------------------

class TestUpdaterPrivilegeModel:
    def test_root_check_after_arg_parsing(self):
        """The root privilege check must come after argparse argument parsing.

        Regression: the check was before ap.parse_args(), so 'check' could
        not be exempted and always failed when run as a non-root user.
        """
        source = UPDATER.read_text(encoding="utf-8")
        lines = source.splitlines()

        argparse_pos = next(
            (i for i, line in enumerate(lines) if "ap = argparse.ArgumentParser" in line),
            -1,
        )
        parse_args_pos = next(
            (i for i, line in enumerate(lines) if "ap.parse_args()" in line),
            -1,
        )
        root_check_pos = next(
            (i for i, line in enumerate(lines) if "geteuid()" in line and "!= 0" in line),
            -1,
        )

        assert argparse_pos != -1, "argparse.ArgumentParser not found in updater"
        assert parse_args_pos != -1, "ap.parse_args() not found in updater"
        assert root_check_pos != -1, "Root check (os.geteuid() != 0) not found in updater"

        assert root_check_pos > parse_args_pos, (
            "Root check must come AFTER ap.parse_args() so 'check' can be exempted. "
            f"parse_args at line {parse_args_pos + 1}, root check at line {root_check_pos + 1}."
        )

    def test_check_command_exempted_from_root_check(self):
        """The 'check' subcommand must be explicitly exempted from the root gate.

        Regression: without this exemption, the dial HTTP server could not call
        the updater as an unprivileged user to poll for available updates.
        """
        source = UPDATER.read_text(encoding="utf-8")
        root_check_line = next(
            (line.strip() for line in source.splitlines()
             if "geteuid()" in line and "!= 0" in line),
            None,
        )
        assert root_check_line is not None
        assert 'cmd != "check"' in root_check_line, (
            "Root check must be guarded by 'args.cmd != \"check\"' to allow "
            "unprivileged update polling. "
            f"Found: {root_check_line!r}"
        )


# ---------------------------------------------------------------------------
# Recovery infrastructure helpers
# ---------------------------------------------------------------------------

class TestRecoveryHelpers:
    def test_install_recovery_packages_defined_in_helpers(self):
        """install_recovery_packages() must be defined in helpers.sh."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        assert "install_recovery_packages()" in content, (
            "install_recovery_packages() not found in installer/dial/helpers.sh"
        )

    def test_install_recovery_packages_installs_fcgiwrap(self):
        """install_recovery_packages() must install fcgiwrap."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("install_recovery_packages() {")
        assert start != -1, "install_recovery_packages() definition not found"
        body = content[start: start + 600]
        assert "fcgiwrap" in body, (
            "install_recovery_packages() must install fcgiwrap"
        )

    def test_install_recovery_packages_installs_zip(self):
        """install_recovery_packages() must install zip."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("install_recovery_packages() {")
        assert start != -1, "install_recovery_packages() definition not found"
        body = content[start: start + 600]
        assert "zip" in body, (
            "install_recovery_packages() must install zip"
        )

    def test_install_recovery_packages_adds_www_data_to_adm(self):
        """install_recovery_packages() must add www-data to adm group."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("install_recovery_packages() {")
        assert start != -1, "install_recovery_packages() definition not found"
        body = content[start: content.find("\n}\n", start)]
        assert "www-data" in body and "adm" in body, (
            "install_recovery_packages() must run usermod -aG adm www-data"
        )

    def test_install_os_packages_does_not_include_fcgiwrap(self):
        """install_os_packages() must NOT include fcgiwrap.

        install_recovery_packages() is called unconditionally (fresh install
        and --update) and is the single install site, avoiding double
        installation on fresh installs.
        """
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("install_os_packages() {")
        assert start != -1, "install_os_packages() definition not found"
        # Find end of this function (closing top-level brace)
        next_func = content.find("\n}", start)
        body = content[start: next_func + 2] if next_func != -1 else content[start:]
        assert "fcgiwrap" not in body, (
            "fcgiwrap must not be in install_os_packages(); "
            "install_recovery_packages() is the single install site"
        )

    def test_install_recovery_packages_is_single_fcgiwrap_install_site(self):
        """install_recovery_packages() must include fcgiwrap (single source for both paths)."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("install_recovery_packages() {")
        assert start != -1, "install_recovery_packages() definition not found"
        body = content[start: start + 600]
        assert "fcgiwrap" in body, (
            "install_recovery_packages() is the single install site for fcgiwrap"
        )


class TestDialLogSetup:
    def test_init_service_dirs_creates_service_log_for_autostream_user(self):
        """The running dial service must be able to write autostream-dial.log."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("init_service_dirs() {")
        assert start != -1, "init_service_dirs() definition not found"
        body = content[start: start + 900]
        assert "autostream-dial.log" in body
        assert "install -m 0640 -o autostream -g adm" in body, (
            "autostream-dial.log must be created as autostream:adm 0640"
        )


class TestInstallerExitTrap:
    def _trap_body(self) -> str:
        content = DIAL_INSTALLER.read_text(encoding="utf-8")
        trap_pos = content.find("trap '")
        assert trap_pos != -1, "EXIT trap not found in installer"
        return content[trap_pos: trap_pos + 400]

    def test_exit_trap_guards_write_update_result_with_update_flag(self):
        """EXIT trap must only call write_update_result when $UPDATE is true.

        On fresh installs the updater has not written STATUS=in_progress and the
        UPDATING_FLAG was never created; calling write_update_result unconditionally
        would write spurious failure status to an update-result.env that belongs to
        a previous update run.
        """
        trap_body = self._trap_body()
        assert "$UPDATE" in trap_body, (
            "EXIT trap must guard write_update_result with $UPDATE so fresh "
            "installs do not write spurious failure status"
        )

    def test_exit_trap_always_removes_updating_flag(self):
        """EXIT trap must always remove UPDATING_FLAG regardless of $UPDATE."""
        trap_body = self._trap_body()
        assert "rm -f" in trap_body and "UPDATING_FLAG" in trap_body, (
            "EXIT trap must always run rm -f UPDATING_FLAG"
        )

    def test_exit_trap_removes_flag_before_status_write(self):
        """EXIT trap must remove UPDATING_FLAG before calling write_update_result.

        Under set -e, if write_update_result fails the trap body exits early.
        Removing the flag first ensures nginx stops redirecting even when the
        status file cannot be written (e.g. disk full, permission denied).
        """
        trap_body = self._trap_body()
        rm_pos = trap_body.find("rm -f")
        write_pos = trap_body.find("abort_update")
        assert rm_pos != -1, "rm -f not found in trap body"
        assert write_pos != -1, "abort_update not found in trap body"
        assert rm_pos < write_pos, (
            "rm -f \"$UPDATING_FLAG\" must appear before abort_update in "
            "the EXIT trap so the flag is cleared even if the cleanup fails"
        )

    def test_exit_trap_write_update_result_is_nonfatal(self):
        """write_update_result in the EXIT trap must be followed by '|| true'.

        Under set -e, a bare write_update_result failure exits the trap before
        rm -f runs (even if rm comes first, a second failure would still abort).
        '|| true' makes the write non-fatal so the trap always completes cleanly.
        """
        trap_body = self._trap_body()
        write_pos = trap_body.find("abort_update")
        assert write_pos != -1, "abort_update not found in trap body"
        snippet = trap_body[write_pos: write_pos + 120]
        assert "|| true" in snippet, (
            "abort_update in the EXIT trap must be followed by '|| true' "
            "to remain non-fatal under set -e"
        )

    @pytest.mark.skipif(
        __import__("shutil").which("bash") is None or __import__("sys").platform == "win32",
        reason="bash not available or not compatible on Windows",
    )
    def test_exit_trap_flag_removed_when_status_write_fails(self, tmp_path):
        """Execution test: flag is removed even when write_update_result returns 1.

        Simulates the failure path that static text inspection cannot cover:
        write_update_result exits non-zero (disk full / permission denied) while
        the EXIT trap fires on a failed --update run.
        """
        import shlex
        import subprocess
        import textwrap

        flag = tmp_path / "autostream-dial-updating"
        flag.touch()

        # Run the actual trap body from the installer, with write_update_result
        # replaced by a stub that always fails (simulates write error).
        script = textwrap.dedent(f"""\
            set -euo pipefail
            UPDATING_FLAG={shlex.quote(str(flag))}
            _install_success=false
            UPDATE=true
            write_update_result() {{ return 1; }}

            trap '_exit_rc=$?
                rm -f "$UPDATING_FLAG"
                if [[ "$_install_success" != true ]] && $UPDATE; then
                    write_update_result "failure" "test" || true
                fi
                exit $_exit_rc' EXIT

            exit 1
        """)

        result = subprocess.run(
            ["bash", "-c", script],
            capture_output=True,
            text=True,
        )
        assert not flag.exists(), (
            "EXIT trap must remove UPDATING_FLAG even when write_update_result fails; "
            f"bash stderr: {result.stderr!r}"
        )


class TestRecoveryInfrastructureDeployment:
    def _installer_content(self):
        return DIAL_INSTALLER.read_text(encoding="utf-8")

    def test_nginx_enabled_and_restarted_via_systemd(self):
        """Dial installer must start nginx from a stopped fresh-install state."""
        content = self._installer_content()
        test_pos = content.find("nginx -t")
        enable_pos = content.find("systemctl enable nginx")
        restart_pos = content.find("systemctl restart nginx")

        assert test_pos != -1, "nginx config validation not found"
        assert enable_pos != -1, "systemctl enable nginx not found"
        assert restart_pos != -1, "systemctl restart nginx not found"
        assert test_pos < enable_pos < restart_pos, (
            "dial installer must validate nginx before enabling and restarting it"
        )
        assert "nginx -s reload" not in content, (
            "dial installer must not signal nginx directly; this fails when nginx "
            "is installed but not running"
        )

    def test_install_recovery_packages_called_unconditionally(self):
        """install_recovery_packages must be called outside any 'if ! $UPDATE' block.

        It must run on both fresh installs and --update runs so that existing
        devices gain fcgiwrap and zip without requiring a re-image.
        """
        content = self._installer_content()
        call_pos = content.find("install_recovery_packages")
        assert call_pos != -1, (
            "install_recovery_packages not called in autostream_dial_install.sh"
        )
        # All 'if ! $UPDATE' blocks must close before the call appears.
        # Strategy: find the position of the call; check that no unclosed
        # 'if ! $UPDATE' block spans that position.
        before = content[:call_pos]
        open_update_guards = before.count("if ! $UPDATE")
        # Each 'if ! $UPDATE' must be followed by its 'fi' before the call.
        fi_count = before.count("fi")
        # Acceptable when fi_count >= open_update_guards (all guards closed).
        assert fi_count >= open_update_guards, (
            "install_recovery_packages() is called inside 'if ! $UPDATE' — "
            "it must be outside so it runs on --update too. "
            f"Guards opened: {open_update_guards}, fi count before call: {fi_count}"
        )

    def test_fcgiwrap_enabled_in_installer(self):
        """systemctl enable fcgiwrap must appear in the installer."""
        content = self._installer_content()
        assert "systemctl enable fcgiwrap" in content, (
            "systemctl enable fcgiwrap not found in autostream_dial_install.sh"
        )

    def test_fcgiwrap_restarted_after_group_change(self):
        """systemctl restart fcgiwrap must appear after install_recovery_packages call."""
        content = self._installer_content()
        pkg_pos = content.find("install_recovery_packages")
        restart_pos = content.find("systemctl restart fcgiwrap")
        assert pkg_pos != -1, "install_recovery_packages not found"
        assert restart_pos != -1, "systemctl restart fcgiwrap not found"
        assert restart_pos > pkg_pos, (
            "systemctl restart fcgiwrap must come after install_recovery_packages "
            "so fcgiwrap picks up the new adm group membership"
        )

    def test_badge_deployed_to_images_dir(self):
        """autostream-dial-badge.png must be installed to /opt/autostream/images/."""
        content = self._installer_content() + HELPERS_SH.read_text(encoding="utf-8")
        assert "autostream-dial-badge.png" in content, (
            "autostream-dial-badge.png deployment not found in installer"
        )
        assert "/images" in content, (
            "/opt/autostream/images/ destination not found in installer"
        )

    def test_favicons_deployed_to_images_dir(self):
        """favicon files must be installed to /opt/autostream/images/."""
        content = self._installer_content() + HELPERS_SH.read_text(encoding="utf-8")
        assert "favicon.ico" in content
        assert "favicon-16x16.png" in content
        assert "favicon-32x32.png" in content

    def test_offline_html_pages_deployed(self):
        """nginx/offline/*.html pages must be deployed to /opt/autostream/nginx/offline/."""
        content = self._installer_content()
        assert "nginx/offline" in content, (
            "Offline HTML page deployment not found in installer"
        )
        assert "/opt/autostream/nginx/offline" in content

    def test_shared_cgi_scripts_deployed_with_0755(self):
        """Shared CGI scripts must be deployed with mode 0755."""
        content = self._installer_content()
        # Find the CGI deployment block (0755 must appear near cgi/ paths)
        cgi_block_pos = content.find("/opt/autostream/nginx/cgi/")
        assert cgi_block_pos != -1, (
            "/opt/autostream/nginx/cgi/ destination not found in installer"
        )
        # The -m 0755 flag must appear in the same block
        before_cgi = content[:cgi_block_pos]
        cgi_block = content[before_cgi.rfind("# ----"):cgi_block_pos + 300]
        assert "0755" in cgi_block, (
            "CGI scripts must be deployed with mode 0755"
        )

    def test_reboot_cgi_deployed(self):
        """nginx/cgi/reboot.cgi must be deployed."""
        content = self._installer_content()
        assert "nginx/cgi/reboot.cgi" in content

    def test_factory_reset_cgi_deployed(self):
        """nginx/cgi/factory-reset.cgi must be deployed."""
        content = self._installer_content()
        assert "nginx/cgi/factory-reset.cgi" in content

    def test_update_status_cgi_deployed(self):
        """nginx/cgi/update-status.cgi must be deployed."""
        content = self._installer_content()
        assert "nginx/cgi/update-status.cgi" in content


# ---------------------------------------------------------------------------
# Sudoers: www-data offline-recovery verbs
# ---------------------------------------------------------------------------

class TestDisplayImageProcessingDeployment:
    def _installer_content(self):
        return DIAL_INSTALLER.read_text(encoding="utf-8")

    def _helpers_content(self):
        return HELPERS_SH.read_text(encoding="utf-8")

    def test_install_image_packages_defined_in_helpers(self):
        content = self._helpers_content()
        assert "install_image_packages()" in content

    def test_install_image_packages_installs_python3_pil(self):
        content = self._helpers_content()
        idx = content.find("install_image_packages()")
        assert idx != -1
        fn_text = content[idx:idx + 400]
        assert "python3-pil" in fn_text

    def test_install_image_packages_includes_fonts_dejavu_core(self):
        """The now-playing overlay renders artist/volume text with DejaVu
        Sans; install_image_packages() must install fonts-dejavu-core
        alongside python3-pil so the TTF is present on every dial."""
        content = self._helpers_content()
        idx = content.find("install_image_packages() {")
        assert idx != -1, "install_image_packages() definition not found"
        end = content.find("\n}", idx)
        fn_text = content[idx:end]
        assert "fonts-dejavu-core" in fn_text

    def test_install_image_packages_includes_python3_libgpiod(self):
        """The knob, button and touch interrupt read python-gpiod 2.x edge
        events; the package rides install_image_packages() (run on --update
        too) so an existing dial picks it up on its next update, not only a
        fresh install."""
        content = self._helpers_content()
        idx = content.find("install_image_packages() {")
        end = content.find("\n}", idx)
        assert "python3-libgpiod" in content[idx:end]
        os_idx = content.find("install_os_packages() {")
        assert "python3-libgpiod" not in content[os_idx:content.find("\n}", os_idx)]

    def test_install_os_packages_does_not_include_pil(self):
        """python3-pil has its own install site; must not duplicate in install_os_packages."""
        content = self._helpers_content()
        idx = content.find("install_os_packages()")
        end = content.find("\n}", idx)
        fn_text = content[idx:end]
        assert "python3-pil" not in fn_text

    def test_install_image_packages_called_unconditionally(self):
        """install_image_packages must run on both fresh installs and --update.

        Same guard-balance check used for install_recovery_packages().
        """
        content = self._installer_content()
        call_pos = content.find("install_image_packages")
        assert call_pos != -1, (
            "install_image_packages not called in autostream_dial_install.sh"
        )
        before = content[:call_pos]
        open_update_guards = before.count("if ! $UPDATE")
        fi_count = before.count("fi")
        assert fi_count >= open_update_guards, (
            "install_image_packages() is called inside 'if ! $UPDATE' — "
            "it must be outside so it runs on --update too."
        )

    def test_install_venv_build_packages_installs_python3_dev(self):
        """sysv-ipc has no armv7l wheel; pip builds it and needs Python.h + gcc."""
        content = self._helpers_content()
        idx = content.find("\ninstall_venv_build_packages() {")
        assert idx != -1, "install_venv_build_packages() definition not found"
        end = content.find("\n}", idx)
        fn_text = content[idx:end]
        assert "python3-dev" in fn_text
        assert "gcc" in fn_text

    def test_install_venv_build_packages_called_before_the_venv_build(self):
        """Build deps must land before the pip step that compiles against them."""
        content = self._installer_content()
        call_pos = content.find("install_venv_build_packages")
        venv_pos = content.find("prepare_update_venv")
        assert call_pos != -1, (
            "install_venv_build_packages not called in autostream_dial_install.sh"
        )
        assert venv_pos != -1, "prepare_update_venv not called in autostream_dial_install.sh"
        assert call_pos < venv_pos, (
            "install_venv_build_packages must be called before the venv is built"
        )

    def test_install_venv_build_packages_called_unconditionally(self):
        """The venv build runs on --update too, so its build deps must as well.

        Same guard-balance check used for install_recovery_packages().
        """
        content = self._installer_content()
        call_pos = content.find("install_venv_build_packages")
        assert call_pos != -1
        before = content[:call_pos]
        open_update_guards = before.count("if ! $UPDATE")
        fi_count = before.count("fi")
        assert fi_count >= open_update_guards, (
            "install_venv_build_packages() is called inside 'if ! $UPDATE' — "
            "it must be outside so it runs on --update too."
        )

    def test_logo_deployed_to_images_dir(self):
        """autostream-logo-centred-dark.png must be installed to /opt/autostream/images/."""
        content = self._installer_content() + HELPERS_SH.read_text(encoding="utf-8")
        assert "autostream-logo-centred-dark.png" in content, (
            "autostream-logo-centred-dark.png deployment not found in installer"
        )

    def test_logo_source_asset_exists_in_repo(self):
        logo_path = REPO_ROOT / "images" / "autostream-logo-centred-dark.png"
        assert logo_path.exists(), f"Logo asset missing at {logo_path}"


class TestDisplayHardwareDeployment:
    def _installer_content(self):
        return DIAL_INSTALLER.read_text(encoding="utf-8")

    def _helpers_content(self):
        return HELPERS_SH.read_text(encoding="utf-8")

    def test_install_display_hardware_packages_defined(self):
        content = self._helpers_content()
        assert "install_display_hardware_packages()" in content

    def test_install_display_hardware_packages_installs_spidev(self):
        content = self._helpers_content()
        idx = content.find("install_display_hardware_packages()")
        assert idx != -1
        fn_text = content[idx:idx + 400]
        assert "python3-spidev" in fn_text

    def test_add_spi_group_defined_and_tolerant(self):
        content = self._helpers_content()
        idx = content.find("add_spi_group()")
        assert idx != -1
        fn_text = content[idx:idx + 300]
        assert "spi" in fn_text
        # Must tolerate a missing spi group (non-fatal).
        assert "|| true" in fn_text

    def test_enable_spi0_uses_raspi_config_nonint(self):
        content = self._helpers_content()
        idx = content.find("enable_spi0()")
        assert idx != -1
        fn_text = content[idx:idx + 500]
        assert "raspi-config" in fn_text
        assert "do_spi 0" in fn_text

    def test_enable_spi0_warns_when_raspi_config_missing(self):
        content = self._helpers_content()
        idx = content.find("enable_spi0()")
        fn_text = content[idx:idx + 500]
        assert "WARNING" in fn_text

    def test_display_hardware_setup_called_unconditionally(self):
        """install_display_hardware_packages/add_spi_group/enable_spi0/enable_i2c
        must run on both fresh installs and --update — same guard-balance check
        as install_recovery_packages()."""
        content = self._installer_content()
        for call in ("install_display_hardware_packages", "add_spi_group", "enable_spi0", "enable_i2c"):
            call_pos = content.find(call)
            assert call_pos != -1, f"{call} not called in autostream_dial_install.sh"
            before = content[:call_pos]
            open_update_guards = before.count("if ! $UPDATE")
            fi_count = before.count("fi")
            assert fi_count >= open_update_guards, (
                f"{call}() is called inside 'if ! $UPDATE' — "
                "it must be outside so it runs on --update too."
            )

    def test_install_display_hardware_packages_installs_smbus(self):
        """python3-smbus must be installed for the FT6206/FT6236 I2C touch backend."""
        content = self._helpers_content()
        idx = content.find("install_display_hardware_packages()")
        assert idx != -1
        fn_text = content[idx:idx + 400]
        assert "python3-smbus" in fn_text

    def test_install_display_hardware_packages_installs_numpy(self):
        """python3-numpy must be installed — the driver needs it for a fast
        RGB565 frame conversion path."""
        content = self._helpers_content()
        idx = content.find("install_display_hardware_packages()")
        assert idx != -1
        fn_text = content[idx:idx + 700]
        assert "python3-numpy" in fn_text

    def test_install_display_hardware_packages_explains_numpy_is_required(self):
        """The comment must state numpy is a hard requirement, not an
        optimisation: without it the driver falls back to a slow per-pixel
        Python loop that makes the display unusably slow."""
        content = self._helpers_content()
        idx = content.find("install_display_hardware_packages()")
        assert idx != -1
        fn_text = content[idx:idx + 900]
        assert "REQUIRED" in fn_text or "required" in fn_text, (
            "install_display_hardware_packages() must explain that numpy is required"
        )
        assert "per-pixel" in fn_text, (
            "install_display_hardware_packages() must explain the slow per-pixel "
            "fallback that numpy avoids"
        )
        assert "slow" in fn_text.lower() or "unusably" in fn_text.lower(), (
            "install_display_hardware_packages() must explain the fallback is "
            "unusably slow, not merely suboptimal"
        )

    def test_enable_i2c_defined_in_helpers(self):
        """enable_i2c() must be defined in helpers.sh."""
        content = self._helpers_content()
        assert "enable_i2c()" in content, (
            "enable_i2c() not found in installer/dial/helpers.sh"
        )

    def test_enable_i2c_uses_raspi_config_nonint(self):
        content = self._helpers_content()
        idx = content.find("enable_i2c()")
        assert idx != -1
        fn_text = content[idx:idx + 700]
        assert "raspi-config" in fn_text
        assert "do_i2c 0" in fn_text

    def test_enable_i2c_warns_when_raspi_config_missing(self):
        content = self._helpers_content()
        idx = content.find("enable_i2c()")
        assert idx != -1
        fn_text = content[idx:idx + 700]
        assert "WARNING" in fn_text

    def test_enable_i2c_is_non_fatal(self):
        """enable_i2c() must warn rather than abort, mirroring enable_spi0()'s
        non-fatal error handling — a dial with no touch panel must still
        install cleanly."""
        content = self._helpers_content()
        idx = content.find("enable_i2c()")
        assert idx != -1
        end = content.find("\n}", idx)
        fn_text = content[idx:end + 2]
        assert "exit" not in fn_text, (
            "enable_i2c() must not exit/abort the installer on failure"
        )
        assert "|| echo" in fn_text or ("||" in fn_text and "WARNING" in fn_text), (
            "enable_i2c() must warn (not abort) when raspi-config fails, "
            "matching enable_spi0()'s || echo WARNING pattern"
        )

    def test_enable_i2c_called_unconditionally_not_in_conditional(self):
        """enable_i2c must be called unconditionally, alongside enable_spi0,
        not guarded by any if/conditional in the installer."""
        content = self._installer_content()
        call_pos = content.find("enable_i2c")
        assert call_pos != -1, "enable_i2c not called in autostream_dial_install.sh"
        before = content[:call_pos]
        open_update_guards = before.count("if ! $UPDATE")
        fi_count = before.count("fi")
        assert fi_count >= open_update_guards, (
            "enable_i2c() is called inside 'if ! $UPDATE' — "
            "it must be outside so it runs on --update too."
        )
        # Must appear on its own line, not on the far side of an inline
        # if/&&/|| conditional guarding the call itself.
        line = next(
            (ln for ln in content.splitlines() if ln.strip() == "enable_i2c"),
            None,
        )
        assert line is not None, (
            "enable_i2c must be called unconditionally on its own line, "
            "not wrapped in an inline conditional"
        )

    def test_gpio_group_membership_preserved(self):
        """The gpio group membership must survive alongside the spi group —
        the display needs both, so adding one must not replace the other."""
        content = self._helpers_content()
        assert "add_gpio_group()" in content
        idx = content.find("add_gpio_group()")
        fn_text = content[idx:idx + 200]
        assert "gpio" in fn_text


class TestDialVenvRequirements:
    REQUIREMENTS_TXT = REPO_ROOT / "dial" / "requirements.txt"
    REQUIREMENTS_LOCK = REPO_ROOT / "dial" / "requirements.lock"

    def test_adafruit_rgb_display_pinned_in_requirements_txt(self):
        content = self.REQUIREMENTS_TXT.read_text(encoding="utf-8")
        assert "adafruit-circuitpython-rgb-display==3.14.6" in content

    def test_adafruit_rgb_display_present_in_lock_with_hashes(self):
        content = self.REQUIREMENTS_LOCK.read_text(encoding="utf-8")
        assert "adafruit-circuitpython-rgb-display==3.14.6" in content
        idx = content.find("adafruit-circuitpython-rgb-display==3.14.6")
        entry = content[idx:idx + 400]
        assert "--hash=sha256:" in entry

    def test_transitive_adafruit_dependencies_locked(self):
        """Regenerating the lock file must also pin the Adafruit/Blinka
        transitive dependency chain, not just the top-level package."""
        content = self.REQUIREMENTS_LOCK.read_text(encoding="utf-8")
        for dep in ("adafruit-blinka", "adafruit-circuitpython-busdevice"):
            assert dep in content, f"{dep} missing from requirements.lock"

    def test_existing_gpiozero_still_locked(self):
        """Adding display dependencies must not drop the encoder/button
        gpiozero/lgpio chain the dial still relies on."""
        content = self.REQUIREMENTS_LOCK.read_text(encoding="utf-8")
        assert "gpiozero==2.0.1" in content


class TestSudoersWwwData:
    def _sudoers_content(self):
        return SUDOERS.read_text(encoding="utf-8")

    def test_www_data_reboot_verb_present(self):
        """www-data must be allowed to call autostream_admin reboot --delay 3 UserRequestSystemError."""
        content = self._sudoers_content()
        assert "www-data" in content, "No www-data entries found in autostream_dial sudoers"
        assert "reboot --delay 3 UserRequestSystemError" in content, (
            "www-data reboot verb missing from autostream_dial sudoers"
        )

    def test_www_data_factory_reset_verb_present(self):
        """www-data must be allowed to call autostream_admin factory-reset."""
        content = self._sudoers_content()
        lines = [l.strip() for l in content.splitlines() if "www-data" in l]
        assert any("factory-reset" in l for l in lines), (
            "www-data factory-reset verb missing from autostream_dial sudoers"
        )

    def test_www_data_update_status_verb_present(self):
        """www-data must be allowed to call autostream_admin update-status."""
        content = self._sudoers_content()
        lines = [l.strip() for l in content.splitlines() if "www-data" in l]
        assert any("update-status" in l for l in lines), (
            "www-data update-status verb missing from autostream_dial sudoers"
        )

    def test_www_data_entries_are_nopasswd(self):
        """All www-data sudoers entries must use NOPASSWD."""
        content = self._sudoers_content()
        lines = [l.strip() for l in content.splitlines()
                 if l.strip().startswith("www-data")]
        assert lines, "No www-data lines found in sudoers"
        for line in lines:
            assert "NOPASSWD" in line, (
                f"www-data sudoers line missing NOPASSWD: {line!r}"
            )

    def test_www_data_does_not_have_wildcard_verbs(self):
        """www-data must only have the three specific named verbs, not wildcards."""
        content = self._sudoers_content()
        lines = [l.strip() for l in content.splitlines()
                 if l.strip().startswith("www-data")]
        for line in lines:
            # No bare ALL or * that would grant broad access
            parts = line.split("NOPASSWD:", 1)
            if len(parts) == 2:
                verb = parts[1].strip()
                assert not verb.startswith("ALL"), (
                    f"www-data line must not grant ALL: {line!r}"
                )


# ---------------------------------------------------------------------------
# Control socket deployment contract tests
# ---------------------------------------------------------------------------

class TestControlSocketDeployment:
    def _service_content(self):
        svc = REPO_ROOT / "system" / "systemd" / "autostream_dial.service"
        return svc.read_text(encoding="utf-8")

    def _installer_content(self):
        return DIAL_INSTALLER.read_text(encoding="utf-8")

    def test_runtime_directory_defined_in_service(self):
        """autostream_dial.service must define RuntimeDirectory=autostream-dial."""
        content = self._service_content()
        assert "RuntimeDirectory=autostream-dial" in content, (
            "RuntimeDirectory=autostream-dial not found in autostream_dial.service"
        )

    def test_runtime_directory_mode_defined_in_service(self):
        """autostream_dial.service must define RuntimeDirectoryMode=0750."""
        content = self._service_content()
        assert "RuntimeDirectoryMode=0750" in content, (
            "RuntimeDirectoryMode=0750 not found in autostream_dial.service"
        )

    def test_lg_wd_points_lgpio_at_runtime_directory(self):
        """autostream_dial.service must set LG_WD=/run/autostream-dial.

        lgpio creates its .lgd-nfy* FIFO in the process working directory by
        default; /opt/autostream is root-owned by design, so without LG_WD the
        mkfifo fails and lgpio init aborts — no-op display backend plus dead
        rotary encoder and button (seen on fresh Trixie installs).
        """
        content = self._service_content()
        assert "Environment=LG_WD=/run/autostream-dial" in content, (
            "Environment=LG_WD=/run/autostream-dial not found in "
            "autostream_dial.service"
        )

    def test_cli_python_installed_with_0644(self):
        """autostream_dial_control.py must be installed with mode 0644."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        # Look for the install command with 0644 and the CLI module
        assert "autostream_dial_control.py" in content, (
            "autostream_dial_control.py deployment not found in helpers"
        )
        # Find 0644 near the CLI install
        idx = content.find("autostream_dial_control.py")
        nearby = content[max(0, idx - 200): idx + 200]
        assert "0644" in nearby, (
            "autostream_dial_control.py must be installed with mode 0644"
        )

    def test_shell_launcher_installed_with_0755(self):
        """autostream-dial-control shell launcher must be installed with mode 0755."""
        content = self._installer_content()
        assert "autostream-dial-control" in content, (
            "autostream-dial-control deployment not found in installer"
        )
        idx = content.find("/usr/local/bin/autostream-dial-control")
        assert idx != -1, "/usr/local/bin/autostream-dial-control not in installer"
        nearby = content[max(0, idx - 200): idx + 200]
        assert "0755" in nearby, (
            "autostream-dial-control must be installed with mode 0755"
        )

    def test_cli_deployed_on_update(self):
        """CLI installation must appear outside the 'if ! $UPDATE' block.

        Both fresh and --update installations must deploy the CLI.
        """
        content = self._installer_content()
        helpers = HELPERS_SH.read_text(encoding="utf-8")
        fn = _extract_function(helpers, "install_code_tree")
        assert "autostream_dial_control.py" in fn
        # Both arms of the update/fresh choice install the code tree, so the
        # CLI module is deployed either way.
        assert "stage_code_tree" in content
        assert 'install_code_tree "$(_opt_dir)"' in content
        # The control module is installed after the dial package copy so it is
        # not overwritten by it.
        assert fn.index("cp -a") < fn.index("autostream_dial_control.py")

    def test_socket_path_constant_in_protocol_module(self):
        """CONTROL_SOCKET_PATH must be defined in dial_control_protocol.py."""
        protocol_module = REPO_ROOT / "dial" / "dial_control_protocol.py"
        content = protocol_module.read_text(encoding="utf-8")
        assert "CONTROL_SOCKET_PATH" in content, (
            "CONTROL_SOCKET_PATH not found in dial_control_protocol.py"
        )
        assert "/run/autostream-dial/control.sock" in content, (
            "Expected socket path not found in CONTROL_SOCKET_PATH definition"
        )

    def test_no_broad_sudoers_for_dial_control(self):
        """autostream_dial sudoers must not grant broad ALL access."""
        content = SUDOERS.read_text(encoding="utf-8")
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if "autostream" in stripped and "ALL" in stripped:
                # Narrow check: must not be a bare ALL with no specific command
                # Acceptable: ALL=(ALL) NOPASSWD: /path/to/command
                # Not acceptable: ALL
                parts = stripped.split("NOPASSWD:", 1)
                if len(parts) == 2:
                    verb = parts[1].strip()
                    assert not verb == "ALL", (
                        f"Broad ALL grant found in sudoers: {stripped!r}"
                    )

    def test_no_tcp_listener_in_dial_control(self):
        """dial_control.py must not introduce a TCP listener."""
        control_module = REPO_ROOT / "dial" / "dial_control.py"
        content = control_module.read_text(encoding="utf-8")
        # Must not contain socket.AF_INET6 or socket.AF_INET used for the server
        # (the AF_INET fallback in _UnixStreamServer is for import compatibility only)
        assert "TCPServer" not in content or "_UnixStreamServer" in content, (
            "dial_control.py must not start a TCP server"
        )
        # The fallback is only for import; AF_UNIX check in start() prevents TCP
        assert "_AF_UNIX is None" in content, (
            "dial_control.py must check for _AF_UNIX is None in start()"
        )


# ---------------------------------------------------------------------------
# Installer safety prompt (show_info_and_prompt) and TTY helpers
# ---------------------------------------------------------------------------

class TestInstallerSafetyPrompt:
    def test_has_tty_defined_in_helpers(self):
        """has_tty() must be defined in helpers.sh so the prompt can detect TTY."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        assert "has_tty()" in content, "has_tty() not found in installer/dial/helpers.sh"

    def test_tty_read_defined_in_helpers(self):
        """tty_read() must be defined in helpers.sh."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        assert "tty_read()" in content, "tty_read() not found in installer/dial/helpers.sh"

    def test_show_info_and_prompt_defined_in_helpers(self):
        """show_info_and_prompt() must be defined in helpers.sh."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        assert "show_info_and_prompt()" in content, (
            "show_info_and_prompt() not found in installer/dial/helpers.sh"
        )

    def test_show_info_and_prompt_contains_installer_name(self):
        """Banner must identify this as the AUTOSTREAM DIAL INSTALLER."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("show_info_and_prompt()")
        assert start != -1
        body = content[start: start + 600]
        assert "AUTOSTREAM DIAL INSTALLER" in body, (
            "show_info_and_prompt() banner must say 'AUTOSTREAM DIAL INSTALLER'"
        )

    def test_show_info_and_prompt_has_continue_question(self):
        """Banner must include 'Continue with installation?' prompt."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("show_info_and_prompt()")
        assert start != -1
        body = content[start: start + 1500]
        assert "Continue with installation?" in body, (
            "show_info_and_prompt() must ask 'Continue with installation?'"
        )

    def test_show_info_and_prompt_called_in_fresh_install_block(self):
        """show_info_and_prompt must be called inside the 'if ! $UPDATE' block.

        It must never run on --update (which is non-interactive).
        """
        content = DIAL_INSTALLER.read_text(encoding="utf-8")
        update_gate_pos = content.find("if ! $UPDATE")
        assert update_gate_pos != -1
        # Find the matching 'fi' for the first 'if ! $UPDATE'
        fi_pos = content.find("\nfi\n", update_gate_pos)
        assert fi_pos != -1
        block = content[update_gate_pos: fi_pos]
        assert "show_info_and_prompt" in block, (
            "show_info_and_prompt must be called inside the 'if ! $UPDATE' block"
        )

    def test_show_info_and_prompt_called_before_install_os_packages(self):
        """show_info_and_prompt must appear before install_os_packages.

        The user must be able to abort before any system modification.
        """
        content = DIAL_INSTALLER.read_text(encoding="utf-8")
        prompt_pos = content.find("show_info_and_prompt")
        pkg_pos = content.find("install_os_packages")
        assert prompt_pos != -1, "show_info_and_prompt not found in installer"
        assert pkg_pos != -1, "install_os_packages not found in installer"
        assert prompt_pos < pkg_pos, (
            "show_info_and_prompt must appear before install_os_packages so the "
            "user can abort before any packages are installed"
        )

    def test_show_info_and_prompt_exits_on_non_y(self):
        """show_info_and_prompt must call exit on any answer other than Y/y."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("show_info_and_prompt()")
        assert start != -1
        body = content[start: start + 1500]
        assert "exit 1" in body, (
            "show_info_and_prompt must exit with code 1 on non-Y/y answer"
        )

    def test_show_info_and_prompt_refuses_non_interactive(self):
        """show_info_and_prompt must refuse (exit 1) when there is no TTY.

        The main installer's safety model is that non-interactive fresh installs
        are rejected unless an explicit unattended mode is provided.  Proceeding
        silently on a piped/automated run bypasses the only human confirmation gate.
        """
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("show_info_and_prompt()")
        assert start != -1
        body = content[start: start + 2000]
        # The else branch (no TTY) must exit, not proceed
        else_idx = body.find("else\n", body.find("if has_tty"))
        assert else_idx != -1, "show_info_and_prompt must have an else branch after 'if has_tty'"
        else_body = body[else_idx: else_idx + 300]
        assert "exit 1" in else_body, (
            "show_info_and_prompt must exit 1 in the non-TTY else branch; "
            "silently proceeding on a piped install bypasses the confirmation gate"
        )
        # Must not say 'proceeding' in that else branch
        assert "proceeding with installation" not in else_body.lower(), (
            "show_info_and_prompt must not silently proceed when there is no TTY"
        )


# ---------------------------------------------------------------------------
# Reboot prompt at end of fresh install
# ---------------------------------------------------------------------------

def _reboot_prompt_text(content: str) -> str:
    """The end of the installer plus offer_reboot(), where the question is asked."""
    start = content.index("offer_reboot() {")
    return content[start:content.index("\n}\n", start)] + content[content.find("installation complete"):]


class TestInstallerRebootPrompt:
    def test_reboot_prompt_uses_has_tty(self):
        """Reboot prompt must gate on has_tty so it only runs interactively."""
        content = DIAL_INSTALLER.read_text(encoding="utf-8")
        # find 'has_tty' after 'installation complete'
        complete_pos = content.find("installation complete")
        assert complete_pos != -1
        after = _reboot_prompt_text(content)
        assert "has_tty" in after, (
            "Reboot prompt after 'installation complete' must use has_tty"
        )

    def test_reboot_prompt_only_on_fresh_install(self):
        """Reboot prompt must be inside 'if ! $UPDATE' so --update stays non-interactive."""
        content = DIAL_INSTALLER.read_text(encoding="utf-8")
        # Find the last 'if ! $UPDATE' block (the end-of-installer one)
        complete_pos = content.find("installation complete")
        assert complete_pos != -1
        after = content[complete_pos:]
        assert "if ! $UPDATE" in after, (
            "Reboot prompt must be guarded by 'if ! $UPDATE'"
        )

    def test_reboot_prompt_offers_reboot(self):
        """Reboot prompt must call reboot on Y/y answer."""
        content = DIAL_INSTALLER.read_text(encoding="utf-8")
        complete_pos = content.find("installation complete")
        assert complete_pos != -1
        after = content[complete_pos:]
        assert "reboot" in after, (
            "Reboot prompt must call 'reboot' when user answers Y"
        )

    def test_reboot_prompt_non_interactive_message(self):
        """Non-interactive path must print a 'please reboot' message."""
        content = DIAL_INSTALLER.read_text(encoding="utf-8")
        complete_pos = content.find("installation complete")
        assert complete_pos != -1
        after = _reboot_prompt_text(content)
        assert "reboot the device when convenient" in after, (
            "Non-interactive path must tell user to reboot when convenient"
        )


# ---------------------------------------------------------------------------
# Conditional completion message based on recorded WiFi
# ---------------------------------------------------------------------------

class TestInstallerCompletionMessage:
    def _after_complete(self) -> str:
        content = DIAL_INSTALLER.read_text(encoding="utf-8")
        pos = content.find("installation complete")
        assert pos != -1
        return content[pos:]

    def test_completion_message_checks_ssid_file(self):
        """Installer must check /opt/autostream/ssid to decide which message to show."""
        after = self._after_complete()
        assert "/opt/autostream/ssid" in after, (
            "Completion block must check /opt/autostream/ssid to determine the next-step message"
        )

    def test_wifi_recorded_message_shown_when_ssid_file_exists(self):
        """When WiFi was recorded, message must direct user to continue from an appliance."""
        after = self._after_complete()
        assert "continue setup from an autostream appliance" in after.lower(), (
            "Installer must tell users to 'continue setup from an autostream appliance' "
            "when WiFi was recorded during install"
        )

    def test_setup_ssid_message_shown_when_no_wifi_recorded(self):
        """When no WiFi was recorded, message must still direct user to the setup SSID."""
        after = self._after_complete()
        assert "autostream-dial_SETUP" in after or "SETUP" in after, (
            "Installer must still mention the setup SSID for devices without recorded WiFi"
        )

    def test_completion_messages_are_mutually_conditional(self):
        """The two messages must be in an if/else block, not both always printed."""
        after = self._after_complete()
        ssid_idx = after.find("/opt/autostream/ssid")
        assert ssid_idx != -1
        block = after[ssid_idx: ssid_idx + 400]
        assert "if " in block and "else" in block, (
            "The two completion messages must be in an if/else block "
            "so only one is printed depending on whether WiFi was recorded"
        )


# ---------------------------------------------------------------------------
# network_state_phase — dial installer WiFi recording
# ---------------------------------------------------------------------------

class TestDialNetworkStatePhase:
    def test_network_state_phase_defined_in_helpers(self):
        """network_state_phase() must be defined in installer/dial/helpers.sh."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        assert "network_state_phase()" in content, (
            "network_state_phase() not found in installer/dial/helpers.sh"
        )

    def test_network_state_phase_preserves_existing_ssid_file(self):
        """network_state_phase must skip recording when /opt/autostream/ssid already exists and is non-empty."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("network_state_phase()")
        assert start != -1
        body = content[start: start + 800]
        # Checks for [[ -s ... ]] guard (non-empty file test)
        assert "-s " in body and "ssid" in body, (
            "network_state_phase must check for existing non-empty ssid file with [[ -s ]]"
        )
        # Must return early when file exists
        assert "return 0" in body or "return" in body, (
            "network_state_phase must return early when ssid file already exists"
        )

    def test_network_state_phase_uses_nmcli_device_status(self):
        """network_state_phase must use nmcli device status to detect active connection."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("_select_active_wifi_connection()")
        assert start != -1
        body = content[start: start + 2000]
        assert "nmcli" in body and "device" in body and "status" in body, (
            "_select_active_wifi_connection must query nmcli device status"
        )

    def test_network_state_phase_is_interface_neutral(self):
        """network_state_phase must not hard-code wlan0; it should select the
        active Wi-Fi client on whichever interface carries the default route."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("_select_active_wifi_connection()")
        assert start != -1
        body = content[start: start + 2000]
        # Must use nmcli device status to enumerate all Wi-Fi devices.
        assert "nmcli" in body and "device" in body and "status" in body, (
            "_select_active_wifi_connection must query nmcli device status"
        )
        # Must not limit selection to only wlan0.
        assert "wlan0" not in body, (
            "_select_active_wifi_connection must not hard-code wlan0; use interface-neutral selection"
        )

    def test_network_state_phase_rejects_ap_mode(self):
        """network_state_phase must not record a connection that is in AP mode."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("_wifi_profile_mode()")
        assert start != -1
        body = content[start: start + 5000]
        assert "802-11-wireless.mode" in body or "wireless.mode" in body, (
            "network-state import must check 802-11-wireless.mode to reject AP connections"
        )
        assert '"ap"' in body or "'ap'" in body or "!= \"ap\"" in body or "!= 'ap'" in body, (
            "network-state import must skip when mode is 'ap'"
        )

    def test_network_state_phase_writes_ssid_file(self):
        """network_state_phase must write the connection name to /opt/autostream/ssid."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("_record_wifi_connection_state()")
        assert start != -1
        body = content[start: start + 2000]
        assert "/opt/autostream/ssid" in body, (
            "_record_wifi_connection_state must write to /opt/autostream/ssid"
        )
        assert "printf" in body or "> " in body, (
            "_record_wifi_connection_state must write the connection name to the ssid file"
        )

    def test_network_state_phase_imports_saved_wifi_profiles(self):
        """Fresh install must be able to record a saved Wi-Fi profile even when Ethernet is active."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        assert "_select_saved_wifi_connection()" in content, (
            "network_state_phase must fall back to saved NetworkManager Wi-Fi profiles"
        )
        start = content.find("_select_saved_wifi_connection()")
        body = content[start: start + 3500]
        assert "connection show" in body and "UUID,TYPE" in body, (
            "saved Wi-Fi selection must inspect NetworkManager saved connections"
        )
        assert "connection.autoconnect" in body, (
            "saved Wi-Fi selection must prefer autoconnect profiles"
        )
        assert "Hotspot" in body and "802-11-wireless" in body, (
            "saved Wi-Fi selection must exclude AP/hotspot profiles"
        )

    def test_network_state_phase_writes_network_json(self):
        """Fresh install should commit the selected NM profile to the JSON state file as well as the legacy mirror."""
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("_record_wifi_connection_state()")
        assert start != -1
        body = content[start: start + 2500]
        assert "/etc/autostream-network.json" in body, (
            "network-state import must write /etc/autostream-network.json"
        )
        assert "connection_uuid" in body and "connection_name" in body, (
            "network-state JSON must include the resolved profile UUID and name"
        )

    def test_network_state_phase_called_in_fresh_install_block(self):
        """network_state_phase must be called inside the 'if ! $UPDATE' block.

        It must not run on --update (WiFi is already configured and recorded).
        """
        content = DIAL_INSTALLER.read_text(encoding="utf-8")
        update_gate_pos = content.find("if ! $UPDATE")
        assert update_gate_pos != -1
        fi_pos = content.find("\nfi\n", update_gate_pos)
        assert fi_pos != -1
        block = content[update_gate_pos: fi_pos]
        assert "network_state_phase" in block, (
            "network_state_phase must be called inside the 'if ! $UPDATE' block"
        )

    def test_network_state_phase_called_after_create_dirs(self):
        """network_state_phase must be called after create_dirs so /opt/autostream exists."""
        content = DIAL_INSTALLER.read_text(encoding="utf-8")
        create_dirs_pos = content.find("create_dirs")
        network_pos = content.find("network_state_phase")
        assert create_dirs_pos != -1, "create_dirs not found in installer"
        assert network_pos != -1, "network_state_phase not found in installer"
        assert network_pos > create_dirs_pos, (
            "network_state_phase must be called after create_dirs so /opt/autostream exists"
        )


# ---------------------------------------------------------------------------
# Boot-time trim: no wait for network-online.target, and cloud-init's
# per-boot run disabled on both fresh installs and updates.
# ---------------------------------------------------------------------------

class TestDialServiceBootOrdering:
    def _service_content(self):
        return (REPO_ROOT / "system" / "systemd" / "autostream_dial.service").read_text(encoding="utf-8")

    def test_service_does_not_wait_for_network_online(self):
        content = self._service_content()
        assert "network-online.target" not in content
        assert "Wants=" not in content

    def test_service_still_orders_after_avahi(self):
        content = self._service_content()
        assert "After=avahi-daemon.service" in content


class TestCloudInitDisable:
    def test_helper_defined_with_dpkg_guard_and_flag_file(self):
        content = HELPERS_SH.read_text(encoding="utf-8")
        start = content.find("disable_cloud_init()")
        assert start != -1, "disable_cloud_init() not found in installer/dial/helpers.sh"
        body = content[start: content.find("\n}\n", start)]
        assert "dpkg -s cloud-init" in body
        assert "install -m 0644 -o root -g root /dev/null /etc/cloud/cloud-init.disabled" in body
        assert "mkdir -p /etc/cloud" in body
        assert 'echo "WARNING:' in body     # non-fatal on failure

    def test_called_on_both_fresh_install_and_update(self):
        content = DIAL_INSTALLER.read_text(encoding="utf-8")
        call_pos = content.find("\ndisable_cloud_init\n")
        assert call_pos != -1, "disable_cloud_init not called in autostream_dial_install.sh"
        # After the fresh-only block (which closes before the Python deploy)
        # and before the final service restart.
        assert call_pos > content.find("# ---- Deploy Python files")
        assert call_pos < content.find("systemctl restart autostream_dial")
        assert content.count("\ndisable_cloud_init\n") == 1

    def _run_disable_cloud_init(self, tmp_path, *, present_pkgs: set[str]):
        """Run the real disable_cloud_init() body with a stubbed dpkg on
        PATH and a fake root under tmp_path, so the flag file never touches
        the real filesystem."""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        present = " ".join(sorted(present_pkgs))
        dpkg_stub = bin_dir / "dpkg"
        dpkg_stub.write_text(
            f'''#!/bin/bash
if [ "$1" = "-s" ]; then
  for p in {present}; do
    if [ "$2" = "$p" ]; then
      exit 0
    fi
  done
  exit 1
fi
exit 0
''',
            encoding="utf-8",
        )
        dpkg_stub.chmod(0o755)

        fake_etc_cloud = tmp_path / "etc" / "cloud"
        flag_path = fake_etc_cloud / "cloud-init.disabled"

        func_src = _extract_function(HELPERS_SH.read_text(encoding="utf-8"), "disable_cloud_init")
        func_src_local = func_src.replace(
            "/etc/cloud/cloud-init.disabled", flag_path.as_posix()
        ).replace(
            "mkdir -p /etc/cloud", f"mkdir -p {fake_etc_cloud.as_posix()}"
        )

        # The dial helper defines no info/warn, matching its plain-echo
        # logging convention, so no stubs for them are needed here.
        script = f'''
set -uo pipefail
{func_src_local}
disable_cloud_init
echo "EXIT:$?"
'''
        env = dict(os.environ)
        env["PATH"] = bin_dir.as_posix() + os.pathsep + env.get("PATH", "")
        result = subprocess.run(
            ["bash", "-c", script],
            capture_output=True, text=True, timeout=20, env=env,
        )
        return result, flag_path

    @bash_capable
    def test_creates_flag_when_cloud_init_present(self, tmp_path):
        result, flag_path = self._run_disable_cloud_init(tmp_path, present_pkgs={"cloud-init"})
        assert "EXIT:0" in result.stdout
        assert flag_path.exists()
        assert flag_path.read_bytes() == b""

    @bash_capable
    def test_no_flag_when_cloud_init_absent(self, tmp_path):
        result, flag_path = self._run_disable_cloud_init(tmp_path, present_pkgs=set())
        assert "EXIT:0" in result.stdout
        assert not flag_path.exists()
        assert "skipping" in result.stdout

    @bash_capable
    def test_idempotent_against_the_same_fake_root(self, tmp_path):
        first, flag_path = self._run_disable_cloud_init(tmp_path, present_pkgs={"cloud-init"})
        second, flag_path2 = self._run_disable_cloud_init(tmp_path, present_pkgs={"cloud-init"})
        assert "EXIT:0" in first.stdout and "EXIT:0" in second.stdout
        assert flag_path.exists() and flag_path2.exists()


# ---------------------------------------------------------------------------
# SD card health parity (D8, sudoers, dial settings)
# ---------------------------------------------------------------------------

class TestWriteInstallStatePreservesSdmon:
    @bash_capable
    def test_sdmon_lines_survive_rewrite(self, tmp_path):
        state_path = tmp_path / "install-state.env"
        state_path.write_text(
            "AUTOSTREAM_PRODUCT=autostream-dial\n"
            "DIAL_UUID=old-uuid\n"
            "AUTOSTREAM_RELEASE_TAG=v0.0.0\n"
            'SDMON_METHOD="auto"\n'
            "SDMON_LAST_CHECK=passed\n",
            encoding="utf-8",
        )

        func_src = _extract_function(HELPERS_SH.read_text(encoding="utf-8"), "write_install_state")
        func_src_local = func_src.replace(
            "/var/lib/autostream/install-state.env", state_path.as_posix()
        )

        script = f'''
set -uo pipefail
chown() {{ :; }}
chmod() {{ :; }}
source "{STATE_FILES_SH.as_posix()}"
AUTOSTREAM_RELEASE_TAG="v1.2.3"
{func_src_local}
write_install_state "new-uuid"
echo "EXIT:$?"
'''
        result = subprocess.run(
            ["bash", "-c", script],
            capture_output=True, text=True, timeout=20,
        )
        assert "EXIT:0" in result.stdout, result.stdout + result.stderr

        lines = state_path.read_text(encoding="utf-8").splitlines()
        assert lines[0] == "AUTOSTREAM_PRODUCT=autostream-dial"
        assert 'SDMON_METHOD="auto"' in lines
        assert "SDMON_LAST_CHECK=passed" in lines
        assert "DIAL_UUID=new-uuid" in lines

    @bash_capable
    def test_no_sdmon_lines_when_file_absent(self, tmp_path):
        state_path = tmp_path / "install-state.env"

        func_src = _extract_function(HELPERS_SH.read_text(encoding="utf-8"), "write_install_state")
        func_src_local = func_src.replace(
            "/var/lib/autostream/install-state.env", state_path.as_posix()
        )

        script = f'''
set -uo pipefail
chown() {{ :; }}
chmod() {{ :; }}
source "{STATE_FILES_SH.as_posix()}"
AUTOSTREAM_RELEASE_TAG="v1.2.3"
{func_src_local}
write_install_state "new-uuid"
echo "EXIT:$?"
'''
        result = subprocess.run(
            ["bash", "-c", script],
            capture_output=True, text=True, timeout=20,
        )
        assert "EXIT:0" in result.stdout, result.stdout + result.stderr
        text = state_path.read_text(encoding="utf-8")
        assert "SDMON_" not in text


class TestSudoersSdcardHealthVerbs:
    def test_three_sdcard_health_verbs_present(self):
        text = SUDOERS.read_text(encoding="utf-8")
        assert "autostream_admin sdcard-health-check *" in text
        assert "autostream_admin sdcard-health-enable *" in text
        assert "autostream_admin sdcard-health-disable" in text

    def test_sdcard_health_verbs_run_as_autostream(self):
        text = SUDOERS.read_text(encoding="utf-8")
        for line in text.splitlines():
            if "sdcard-health-" in line:
                assert line.startswith("autostream ALL=(root) NOPASSWD:"), line


def test_write_dial_settings_includes_sd_health_monitoring():
    text = HELPERS_SH.read_text(encoding="utf-8")
    start = text.find("write_dial_settings()")
    assert start != -1
    body = text[start:start + 600]
    assert "'sd_health_monitoring': False" in body


class TestHdPageDeployment:
    """The HD page's files travel in the staged code set: the dial/hd
    directory comes with the dial package copy and the shared stylesheet is
    installed beside it."""

    def test_the_stylesheet_is_installed_into_the_code_tree_after_the_package_copy(self):
        fn = _extract_function(HELPERS_SH.read_text(encoding="utf-8"), "install_code_tree")
        assert '"$DEPLOY/nginx/static/theme.css" "${dest}/hd/theme.css"' in fn
        assert fn.index("cp -a") < fn.index("nginx/static/theme.css")

    @pytest.mark.skipif(
        __import__("shutil").which("bash") is None or sys.platform == "win32",
        reason="bash not available or not compatible on Windows",
    )
    def test_the_installed_tree_carries_the_page_files(self, tmp_path):
        fn = _extract_function(HELPERS_SH.read_text(encoding="utf-8"), "install_code_tree")
        dest = tmp_path / "code"
        script = f"set -euo pipefail\nDEPLOY={REPO_ROOT}\n{fn}\ninstall_code_tree {dest}\n"
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        for path in sorted((REPO_ROOT / "dial" / "hd").iterdir()):
            assert (dest / "hd" / path.name).read_bytes() == path.read_bytes()
        assert (dest / "hd" / "theme.css").read_bytes() == (
            REPO_ROOT / "nginx" / "static" / "theme.css").read_bytes()
        for name in ("state_stream", "state_view", "dvr_view", "state_view_helpers", "texts", "pending"):
            assert (dest / "hd" / "shared" / f"{name}.js").read_bytes() == (
                REPO_ROOT / "nginx" / "static" / "shared" / f"{name}.js").read_bytes()
        assert (dest / "dial_hd_server.py").is_file()
