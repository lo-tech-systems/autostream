"""The dial installer's factory PIN: written to the boot partition as the
appliance installer writes its own (exactly 4 digits, mode 0644), asked for
on an install, taken from PIN=1234 without asking, left alone on an update
unless PIN= is given, and kept off the hand-over service's command line.

Functional bash round-trips against a temporary boot directory, following
tests/test_dial_installer_spidev_bufsiz.py, plus dry runs of the installer
over recorders (tests/test_installer_handover.py).

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
"""
from __future__ import annotations

import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from conftest import bash_can_run_script_at_windows_path  # noqa: E402

bash_capable = pytest.mark.skipif(
    not bash_can_run_script_at_windows_path(),
    reason="bash cannot execute scripts at this path (MSYS2 limitation on Windows)",
)

REPO = Path(__file__).resolve().parents[1]
HELPERS = REPO / "installer" / "dial" / "helpers.sh"
INSTALLER = REPO / "autostream_dial_install.sh"


def _run(boot: Path, call: str, pin_value: str = "", update: bool = False) -> subprocess.CompletedProcess:
    script = (
        f'set -e; source "{HELPERS.as_posix()}"; '
        'info() { echo "$*"; }; warn() { echo "WARNING: $*" >&2; }; has_tty() { return 1; }; '
        f'PIN_VALUE="{pin_value}"; UPDATE={"true" if update else "false"}; '
        f'{call} "{boot.as_posix()}"'
    )
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)


@bash_capable
class TestSetDialPinFile:
    def test_writes_to_the_firmware_mount_when_there_is_one(self, tmp_path):
        (tmp_path / "firmware").mkdir()
        r = _run(tmp_path, "set_dial_pin_file 4821")
        assert r.returncode == 0, r.stderr
        path = tmp_path / "firmware" / "pin.txt"
        assert path.read_text(encoding="utf-8") == "4821\n"
        assert not (tmp_path / "pin.txt").exists()
        if sys.platform != "win32":
            assert stat.S_IMODE(path.stat().st_mode) == 0o644

    def test_else_to_the_boot_directory(self, tmp_path):
        r = _run(tmp_path, "set_dial_pin_file 4821")
        assert r.returncode == 0, r.stderr
        assert (tmp_path / "pin.txt").read_text(encoding="utf-8") == "4821\n"

    def test_no_boot_directory_is_a_warning_not_a_failure(self, tmp_path):
        r = _run(tmp_path / "absent", "set_dial_pin_file 4821")
        assert r.returncode == 0
        assert "WARNING" in r.stderr

    def test_the_pin_is_never_printed(self, tmp_path):
        r = _run(tmp_path, "set_dial_pin_file 4821")
        assert "4821" not in r.stdout + r.stderr


@bash_capable
class TestHandleDialPin:
    def test_pin_given_is_written_on_an_install(self, tmp_path):
        r = _run(tmp_path, "handle_dial_pin", pin_value="2468")
        assert r.returncode == 0, r.stderr
        assert (tmp_path / "pin.txt").read_text(encoding="utf-8") == "2468\n"

    def test_pin_given_is_written_on_an_update(self, tmp_path):
        r = _run(tmp_path, "handle_dial_pin", pin_value="2468", update=True)
        assert r.returncode == 0, r.stderr
        assert (tmp_path / "pin.txt").read_text(encoding="utf-8") == "2468\n"

    @pytest.mark.parametrize("pin", ["123", "12345", "abcd", "12-4"])
    def test_a_pin_that_is_not_four_digits_stops_the_installer(self, tmp_path, pin):
        r = _run(tmp_path, "handle_dial_pin", pin_value=pin)
        assert r.returncode == 1
        assert "exactly 4 digits" in r.stderr
        assert not (tmp_path / "pin.txt").exists()

    def test_an_update_without_pin_leaves_the_file_alone(self, tmp_path):
        (tmp_path / "pin.txt").write_text("1111\n", encoding="utf-8")
        r = _run(tmp_path, "handle_dial_pin", update=True)
        assert r.returncode == 0, r.stderr
        assert (tmp_path / "pin.txt").read_text(encoding="utf-8") == "1111\n"

    def test_an_install_without_a_terminal_sets_none(self, tmp_path):
        r = _run(tmp_path, "handle_dial_pin")
        assert r.returncode == 0, r.stderr
        assert not (tmp_path / "pin.txt").exists()
        assert "no factory PIN" in r.stderr

    def test_the_prompt_asks_for_four_digits_and_enter_skips(self):
        body = HELPERS.read_text(encoding="utf-8")
        start = body.index("prompt_for_dial_pin() {")
        prompt = body[start:body.index("\n}\n", start)]
        assert "4 digits, Enter to skip" in prompt
        assert 'DIAL_PIN_REGEX' in prompt and "DIAL_PIN_REGEX='^[0-9]{4}$'" in body


@bash_capable
class TestInstallerFlow:
    def _run(self, tmp_path, **kw):
        from test_dial_installer_hd import _dry_run, _names
        from test_installer_handover import HANDOVER_STUBS
        r, calls = _dry_run(tmp_path, extra_stubs=HANDOVER_STUBS, **kw)
        return r, _names(calls)

    def test_an_install_asks_for_it_after_the_confirmation_and_before_the_hand_over(self, tmp_path):
        r, names = self._run(tmp_path, update=False, extra_env={"FAKE_RC": "0"})
        assert r.returncode == 0, r.stderr
        assert names.index("show_info_and_prompt") < names.index("handle_dial_pin") < names.index("hand_over_to_unit")
        assert names.count("handle_dial_pin") == 1

    def test_an_install_that_cannot_hand_over_asks_once(self, tmp_path):
        r, names = self._run(tmp_path, update=False, extra_env={"FAKE_HANDOVER": "1"})
        assert r.returncode == 0, r.stderr
        assert names.count("handle_dial_pin") == 1

    def test_the_handed_over_service_does_not_ask_again(self, tmp_path):
        r, names = self._run(tmp_path, update=False, extra_env={"AUTOSTREAM_HANDED_OVER": "1"})
        assert r.returncode == 0, r.stderr
        assert "handle_dial_pin" not in names

    def test_an_update_hands_it_the_choice(self, tmp_path):
        r, names = self._run(tmp_path, update=True)
        assert r.returncode == 0, r.stderr
        assert names.count("handle_dial_pin") == 1
        assert names.index("phase prepare") < names.index("handle_dial_pin")

    def test_the_pin_argument_is_parsed_and_kept_off_the_service_command_line(self):
        text = INSTALLER.read_text(encoding="utf-8")
        assert re.search(r'PIN=\*\) PIN_VALUE="\$\{_arg#PIN=\}" ;;', text)
        call = text[text.index("if hand_over_to_unit autostream-dial-install"):]
        call = call[:call.index("; then")]
        assert '"$@"' not in call and "_unit_args" in call
        assert '[[ "${_arg}" == PIN=* ]] || _unit_args+=("${_arg}")' in text
