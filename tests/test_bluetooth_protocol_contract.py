"""tests/test_bluetooth_protocol_contract.py

The Bluetooth control socket's wire contract has one home on each side of
the import rule: platform/bluetooth_protocol.py for the daemon and
core/autostream_bluetooth_protocol.py for the web UI and the client. Both
are loaded by path. These tests check the contract is consistent and that
the two files hold the same thing.
"""
from __future__ import annotations

import ast
import importlib.util
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
DAEMON_PATH = REPO_ROOT / "platform" / "bluetooth_protocol.py"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _constants(module) -> dict:
    """The module's public constants; a compiled pattern as its text and flags."""
    return {
        name: (value.pattern, value.flags) if isinstance(value, re.Pattern) else value
        for name, value in vars(module).items()
        if name.isupper() and not name.startswith("_")
    }


def _imports(path: Path) -> set:
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module)
    return names


DAEMON = _load(DAEMON_PATH, "_contract_daemon_protocol")
CORE_PATH = REPO_ROOT / "core" / "autostream_bluetooth_protocol.py"
CORE = _load(CORE_PATH, "_contract_core_protocol")


def test_the_daemon_file_imports_only_the_standard_library():
    assert _imports(DAEMON_PATH) <= {"__future__", "re"}


def test_the_status_keys_are_unique_and_end_with_the_pumps():
    keys = DAEMON.STATUS_KEYS
    assert len(set(keys)) == len(keys)
    assert keys[-len(DAEMON.PUMP_STATUS_KEYS):] == DAEMON.PUMP_STATUS_KEYS
    assert set(DAEMON.STATUS_TRANSPORT_KEYS).isdisjoint(keys)


def test_the_feed_idle_fields_open_the_pump_keys():
    feed = tuple(DAEMON.FEED_IDLE_STATUS)
    assert DAEMON.PUMP_STATUS_KEYS[:len(feed)] == feed


def test_every_command_lists_its_fields():
    commands = {v for n, v in _constants(DAEMON).items() if n.startswith("CMD_")}
    assert set(DAEMON.REQUEST_FIELDS) == commands


def test_the_error_strings_are_distinct():
    errors = [v for n, v in _constants(DAEMON).items() if n.startswith("ERR_")]
    assert len(set(errors)) == len(errors)


def test_the_log_level_names_list_each_level_once():
    levels = {v for n, v in _constants(DAEMON).items()
              if n.startswith("LOG_LEVEL_") and n != "LOG_LEVEL_NAMES"}
    assert sorted(DAEMON.LOG_LEVEL_NAMES) == sorted(levels)


def test_the_buffer_default_is_within_its_limits():
    assert DAEMON.MIN_BUFFER_MS <= DAEMON.DEFAULT_BUFFER_MS <= DAEMON.MAX_BUFFER_MS


def test_the_version_is_dotted():
    assert re.fullmatch(r"\d+\.\d+\.\d+", DAEMON.BLUETOOTH_SERVICE_VERSION)


@pytest.mark.parametrize("mac,ok", [
    ("AA:BB:CC:DD:EE:FF", True), ("aa:bb:cc:dd:ee:0f", True),
    ("AA:BB:CC:DD:EE", False), ("AABBCCDDEEFF", False),
    ("AA-BB-CC-DD-EE-FF", False), ("AA:BB:CC:DD:EE:FG", False), ("", False),
])
def test_the_mac_pattern(mac, ok):
    assert bool(DAEMON.MAC_RE.match(mac)) is ok


def _body(path: Path) -> str:
    """The file's text after its module docstring."""
    return path.read_text(encoding="utf-8").split('"""', 2)[2]


def test_the_core_file_imports_only_the_standard_library():
    assert _imports(CORE_PATH) <= {"__future__", "re"}


def test_both_files_hold_the_same_names():
    assert sorted(_constants(CORE)) == sorted(_constants(DAEMON))


@pytest.mark.parametrize("name", sorted(_constants(DAEMON)))
def test_each_constant_has_the_same_value_in_both_files(name):
    assert _constants(CORE).get(name) == _constants(DAEMON)[name]


def test_below_the_docstring_the_files_are_the_same_text():
    assert _body(CORE_PATH) == _body(DAEMON_PATH)


def test_the_daemon_answers_before_the_client_gives_up():
    assert DAEMON.CLIENT_WAIT_S - DAEMON.REPLY_WITHIN_S >= 0.5


def test_busy_is_on_the_wire():
    assert DAEMON.ERR_BUSY == "busy"


def test_the_refusal_reason_is_on_the_wire():
    assert DAEMON.ADAPTER_REFUSED_MINI_UART == "mini_uart"
    keys = DAEMON.STATUS_KEYS
    assert keys[keys.index("adapter_blocked") + 1] == "adapter_refused"
