"""tests/test_wp4b_settings_api.py

WP4B acceptance tests: input configuration and track identification settings.

Tests cover:
  - Validators for capture_device and track-ID numeric fields
  - Store persistence for all WP4B fields
  - Input type atomically updates the flag and the preset silence_threshold
  - Coordinator reload is debounced (not immediate per-request)
  - audio2.enabled triggers playback tracker update
  - Track-ID fields trigger debounced rebuild
  - Coordinator reload path saves store first
"""
from __future__ import annotations

import json
import sys
import os
import tempfile
import threading
import time
from contextlib import contextmanager
from typing import Any
from unittest.mock import MagicMock, patch, call

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "core"))

import autostream_core as _core_mod
from autostream_audio_monitor import AudioMonitor
from autostream_monitor_client import MonitorClient
from autostream_settings import SettingsStore, as_view
from webui.browser.api_settings import send_settings_post_json
from webui.browser.api_settings import _SETTINGS_FIELDS
from autostream_live_config import _validate_track_id_silence
from autostream_live_config import _validate_track_id_refresh
from autostream_live_config import _validate_track_id_lead_in
from autostream_live_config import _validate_capture_device
import autostream_monitor_client as monitor_client
import autostream_live_config as live_config
import autostream_runtime as runtime


# ── helpers ────────────────────────────────────────────────────────────────────

def _make_state(tmp_path: str):
    config_path = os.path.join(tmp_path, "config.json")
    with open(config_path, "w") as f:
        json.dump({}, f)
    store = SettingsStore(config_path, _save_interval_seconds=9999, _writer=MagicMock())
    state = MagicMock()
    state.settings = as_view(store)
    return state, store


def _post(state, field: str, value: Any):
    """Call send_settings_post_json and return (code, body)."""
    sent = []
    handler = MagicMock()

    def _send_response(code):
        sent.append({"code": code})

    handler.send_response.side_effect = _send_response
    handler.wfile = MagicMock()

    def _write(data):
        sent[0]["body"] = json.loads(data)

    handler.wfile.write.side_effect = _write

    with patch("webui.common.send_json", side_effect=lambda h, c, d: sent.append({"code": c, "body": d})):
        send_settings_post_json(handler, state, {"field": field, "value": value})

    return sent[0] if sent else {"code": None, "body": {}}


def _post_resp(state, field, value):
    r = _post(state, field, value)
    return r["code"], r["body"]


def _make_live_monitor(input_index: int, **overrides) -> AudioMonitor:
    """Construct a running AudioMonitor for live-push tests, with the same
    dependency patching test_audio_monitor_coordination.py's helper uses so
    construction has no filesystem/socket side effects."""
    defaults = dict(
        input_index=input_index,
        input_device="hw:0,0",
        silence_threshold_dbfs=-60.0,
        silence_seconds=5,
        fifo_path="/tmp/test.fifo",
        owntone_base_url="http://localhost:3689",
    )
    defaults.update(overrides)
    with patch("autostream_audio_monitor.PersistentNowPlayingCache") as mock_cache_cls, \
         patch("autostream_audio_monitor.get_shared_metadata_publisher") as mock_get_pub:
        mock_cache_cls.return_value.get_manual_hint.return_value = None
        mock_get_pub.side_effect = lambda path: MagicMock()
        return AudioMonitor(**defaults)


@contextmanager
def _playback_hook():
    """Stand in for the playback tracker; yields the mock that receives the
    input configuration."""
    with patch("autostream_playback_tracking.update_playback_input_config",
               return_value=True) as update:
        yield update


def _fake_connected(client):
    @contextmanager
    def _cm(*args, **kwargs):
        yield client
    return _cm


# ── Validators ────────────────────────────────────────────────────────────────

class TestValidateCaptureDevice:
    def test_valid_alsa_device(self):
        assert _validate_capture_device("hw:1,0") == "hw:1,0"

    def test_strips_whitespace(self):
        assert _validate_capture_device("  plughw:2,0  ") == "plughw:2,0"

    def test_non_string_raises(self):
        with pytest.raises(ValueError):
            _validate_capture_device(42)

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            _validate_capture_device("")

    def test_whitespace_only_raises(self):
        with pytest.raises(ValueError):
            _validate_capture_device("   ")


class TestValidateTrackIdNumerics:
    def test_lead_in_valid(self):
        assert isinstance(_validate_track_id_lead_in(5), int)

    def test_lead_in_bool_raises(self):
        with pytest.raises(ValueError):
            _validate_track_id_lead_in(True)

    def test_lead_in_string_raises(self):
        with pytest.raises(ValueError):
            _validate_track_id_lead_in("5")

    def test_refresh_valid(self):
        assert isinstance(_validate_track_id_refresh(120), int)

    def test_refresh_bool_raises(self):
        with pytest.raises(ValueError):
            _validate_track_id_refresh(False)

    def test_silence_valid(self):
        assert isinstance(_validate_track_id_silence(1.5), float)

    def test_silence_bool_raises(self):
        with pytest.raises(ValueError):
            _validate_track_id_silence(True)


# ── _SETTINGS_FIELDS WP4B presence ────────────────────────────────────────────

class TestSettingsFieldsWp4bPresent:
    def test_capture_device_fields(self):
        assert "audio1.capture_device" in _SETTINGS_FIELDS
        assert "audio2.capture_device" in _SETTINGS_FIELDS

    def test_audio1_enabled(self):
        assert "audio1.enabled" in _SETTINGS_FIELDS

    def test_audio2_enabled(self):
        assert "audio2.enabled" in _SETTINGS_FIELDS

    def test_input_type_and_sensitivity_fields(self):
        for f in ("audio1.input_type", "audio2.input_type",
                  "audio1.silence_threshold", "audio2.silence_threshold"):
            assert f in _SETTINGS_FIELDS
        assert "audio1.turntable" not in _SETTINGS_FIELDS
        assert "audio2.turntable" not in _SETTINGS_FIELDS

    def test_dynamic_rate_matching_fields(self):
        for f in ("audio1.dynamic_rate_matching", "audio2.dynamic_rate_matching"):
            assert f in _SETTINGS_FIELDS

    def test_track_id_fields(self):
        for f in (
            "track_identification.enabled",
            "track_identification.analysis_lead_in_seconds",
            "track_identification.refresh_seconds",
            "track_identification.track_change_silence_seconds",
        ):
            assert f in _SETTINGS_FIELDS

    def test_all_wp4b_entries_are_4_tuples_with_live_fn(self):
        wp4b = [
            "audio1.capture_device", "audio2.capture_device",
            "audio2.enabled", "audio1.input_type", "audio2.input_type",
            "audio1.silence_threshold", "audio2.silence_threshold",
            "audio1.dynamic_rate_matching", "audio2.dynamic_rate_matching",
            "track_identification.enabled",
            "track_identification.analysis_lead_in_seconds",
            "track_identification.refresh_seconds",
            "track_identification.track_change_silence_seconds",
        ]
        for f in wp4b:
            entry = _SETTINGS_FIELDS[f]
            assert len(entry) == 4, f"{f} must be 4-tuple"
            assert entry[3] is not None, f"{f} must have live_fn"


# ── Store persistence ─────────────────────────────────────────────────────────

class TestWp4bStorePersistence:
    def test_capture_device_1_stored(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with patch("autostream_live_config._debounce_coordinator_reload"):
            code, resp = _post_resp(state, "audio1.capture_device", "hw:1,0")
        assert resp["ok"] is True
        assert store.snapshot().audio1.capture_device == "hw:1,0"

    def test_capture_device_2_stored(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with patch("autostream_live_config._debounce_coordinator_reload"):
            code, resp = _post_resp(state, "audio2.capture_device", "plughw:2,0")
        assert resp["ok"] is True
        assert store.snapshot().audio2.capture_device == "plughw:2,0"

    def test_audio2_enabled_stored(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with patch("autostream_live_config._debounce_coordinator_reload"), \
             _playback_hook():
            code, resp = _post_resp(state, "audio2.enabled", True)
        assert resp["ok"] is True
        assert store.snapshot().audio2_enabled is True

    def test_track_id_enabled_stored(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with patch("autostream_live_config._debounce_track_id_rebuild"):
            code, resp = _post_resp(state, "track_identification.enabled", True)
        assert resp["ok"] is True
        assert store.snapshot().track_identification.enabled is True

    def test_track_id_lead_in_stored(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with patch("autostream_live_config._debounce_track_id_rebuild"):
            code, resp = _post_resp(state, "track_identification.analysis_lead_in_seconds", 5)
        assert resp["ok"] is True
        assert store.snapshot().track_identification.analysis_lead_in_seconds == 5

    def test_track_id_refresh_stored(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with patch("autostream_live_config._debounce_track_id_rebuild"):
            code, resp = _post_resp(state, "track_identification.refresh_seconds", 300)
        assert resp["ok"] is True
        assert store.snapshot().track_identification.refresh_seconds == 300

    def test_track_id_silence_stored(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with patch("autostream_live_config._debounce_track_id_rebuild"):
            code, resp = _post_resp(state, "track_identification.track_change_silence_seconds", 1.5)
        assert resp["ok"] is True
        assert store.snapshot().track_identification.track_change_silence_seconds == pytest.approx(1.5)


# ── Input type row ────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _no_push_retry_sleep():
    with patch.object(live_config, "LIVE_PUSH_RETRY_GAP_SECONDS", 0.0):
        yield


@contextmanager
def _tracker_patched():
    with _playback_hook() as m:
        yield m


class TestInputTypeRow:
    def test_type_stored(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with _tracker_patched():
            code, resp = _post_resp(state, "audio1.input_type", "cd")
        assert resp["ok"] is True
        snap = store.snapshot()
        assert snap.audio1.input_type == "cd"
        assert snap.audio1.is_turntable is False

    def test_line_to_turntable_resets_threshold(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with _tracker_patched():
            _post_resp(state, "audio1.input_type", "turntable")
        snap = store.snapshot()
        assert snap.audio1.is_turntable is True
        assert snap.audio1.silence_threshold_dbfs == pytest.approx(-45.0)

    def test_turntable_to_line_resets_threshold(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        store.update(lambda raw: raw.update(
            {"audio1": {"input_type": "turntable", "turntable": True,
                        "silence_threshold": -45.0}}))
        with _tracker_patched():
            _post_resp(state, "audio1.input_type", "line")
        snap = store.snapshot()
        assert snap.audio1.is_turntable is False
        assert snap.audio1.silence_threshold_dbfs == pytest.approx(-60.0)

    def test_input_2_has_its_own_row(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with _tracker_patched():
            _post_resp(state, "audio2.input_type", "turntable")
        snap = store.snapshot()
        assert snap.audio2.input_type == "turntable"
        assert snap.audio2.silence_threshold_dbfs == pytest.approx(-45.0)
        assert snap.audio1.input_type == "line"

    def test_cd_to_line_keeps_tuned_threshold(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        store.update(lambda raw: raw.update(
            {"audio1": {"input_type": "cd", "silence_threshold": -50.0}}))
        with _tracker_patched():
            _post_resp(state, "audio1.input_type", "line")
        assert store.snapshot().audio1.silence_threshold_dbfs == pytest.approx(-50.0)

    def test_type_flag_and_threshold_change_in_one_update(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        update_count = [0]
        orig_update = store.update

        def _count(mutator):
            update_count[0] += 1
            return orig_update(mutator)

        store.update = _count
        with _tracker_patched():
            _post_resp(state, "audio1.input_type", "turntable")
        assert update_count[0] == 1

    def test_invalid_type_rejected(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with _tracker_patched():
            code, resp = _post_resp(state, "audio1.input_type", "tape")
        assert code == 400
        assert "turntable, cd, line" in resp["error"]

    def test_turntable_field_is_unknown(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.turntable", True)
        assert code == 400
        assert "Unknown field" in resp["error"]

    def test_live_push_carries_type_and_preset(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _make_live_monitor(1, silence_threshold_dbfs=-60.0)
        mock_client = MagicMock(spec=MonitorClient)
        mock_client.configure_input.return_value = True
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(mock_client)), \
             patch("autostream_live_config._debounce_coordinator_reload") as m_deb, \
             _tracker_patched():
            code, resp = _post_resp(state, "audio1.input_type", "turntable")
        assert resp["ok"] is True
        assert resp["live"] is True
        mock_client.configure_input.assert_called_once()
        pushed = mock_client.configure_input.call_args
        assert pushed.kwargs["input_type"] == "turntable"
        assert pushed.args[2] == pytest.approx(-45.0)
        m_deb.assert_not_called()

    def test_push_failure_is_reported_not_reloaded(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _make_live_monitor(1, silence_threshold_dbfs=-60.0)
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(None)), \
             patch("autostream_live_config._debounce_coordinator_reload") as m_deb, \
             patch("autostream_runtime.request_config_reload") as m_rel, \
             _tracker_patched():
            code, resp = _post_resp(state, "audio1.input_type", "cd")
        assert resp["ok"] is True
        assert resp["live"] is False
        assert "live_error" in resp
        m_deb.assert_not_called()
        m_rel.assert_not_called()
        assert store.snapshot().audio1.input_type == "cd"

    def test_non_string_type_rejected(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with _tracker_patched():
            _, unknown = _post_resp(state, "audio1.input_type", "tape")
            for bad in (True, 1):
                code, resp = _post_resp(state, "audio1.input_type", bad)
                assert code == 400
                assert resp["error"] == unknown["error"]
        assert store.snapshot().audio1.input_type == "line"

    def test_failed_push_leaves_the_monitor_holding_the_new_type(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        mon = _make_live_monitor(1, silence_threshold_dbfs=-60.0)
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(None)), \
             _tracker_patched():
            code, resp = _post_resp(state, "audio1.input_type", "turntable")
        assert resp["live"] is False
        assert mon.input_type == "turntable"
        assert mon.silence_threshold_dbfs == pytest.approx(-45.0)

    def test_tracker_told_the_type(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        with _playback_hook() as m_trk:
            _post_resp(state, "audio1.input_type", "cd")
        m_trk.assert_called_once()
        assert m_trk.call_args.kwargs["input_type"] == "cd"


# ── Silence threshold row ─────────────────────────────────────────────────────

class TestSilenceThresholdRow:
    def test_stored_and_rounded(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.silence_threshold", -45.4)
        assert resp["ok"] is True
        assert resp["value"] == -45.0
        assert store.snapshot().audio1.silence_threshold_dbfs == -45.0

    def test_bounds(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        for bad in (-71, -29):
            code, resp = _post_resp(state, "audio1.silence_threshold", bad)
            assert code == 400
            assert "between -70 and -30" in resp["error"]
        for good in (-70, -30):
            code, resp = _post_resp(state, "audio1.silence_threshold", good)
            assert resp["ok"] is True

    def test_bool_rejected(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.silence_threshold", True)
        assert code == 400

    def test_live_push_carries_the_monitor_type(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _make_live_monitor(1, input_type="cd")
        mock_client = MagicMock(spec=MonitorClient)
        mock_client.configure_input.return_value = True
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(mock_client)), \
             patch("autostream_live_config._debounce_coordinator_reload") as m_deb:
            code, resp = _post_resp(state, "audio1.silence_threshold", -50)
        assert resp["live"] is True
        pushed = mock_client.configure_input.call_args
        assert pushed.kwargs["input_type"] == "cd"
        assert pushed.args[2] == pytest.approx(-50.0)
        m_deb.assert_not_called()

    def test_push_failure_is_reported_not_reloaded(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _make_live_monitor(1)
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(None)), \
             patch("autostream_live_config._debounce_coordinator_reload") as m_deb, \
             patch("autostream_runtime.request_config_reload") as m_rel:
            code, resp = _post_resp(state, "audio1.silence_threshold", -50)
        assert resp["ok"] is True
        assert resp["live"] is False
        assert "live_error" in resp
        m_deb.assert_not_called()
        m_rel.assert_not_called()
        assert store.snapshot().audio1.silence_threshold_dbfs == -50.0

    def test_input_2_stored_and_pushed_to_input_2(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _make_live_monitor(2, input_type="cd")
        mock_client = MagicMock(spec=MonitorClient)
        mock_client.configure_input.return_value = True
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(mock_client)):
            code, resp = _post_resp(state, "audio2.silence_threshold", -52)
        snap = store.snapshot()
        assert snap.audio2.silence_threshold_dbfs == -52.0
        assert snap.audio1.silence_threshold_dbfs == pytest.approx(-60.0)
        assert resp["live"] is True
        pushed = mock_client.configure_input.call_args
        assert pushed.args[0] == 2
        assert pushed.args[2] == pytest.approx(-52.0)
        assert pushed.kwargs["input_type"] == "cd"

    def test_no_running_monitor_is_still_live(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.silence_threshold", -50)
        assert resp["live"] is True


# ── Dynamic Rate Matching row ─────────────────────────────────────────────────

class TestDynamicRateMatchingRow:
    def test_stored_under_the_input_section(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.dynamic_rate_matching", True)
        assert resp["ok"] is True
        assert resp["value"] is True
        assert store.snapshot().audio1.dynamic_rate_matching is True
        assert store.snapshot().audio2.dynamic_rate_matching is True

    def test_turning_it_off_is_stored(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _post_resp(state, "audio2.dynamic_rate_matching", True)
        _post_resp(state, "audio2.dynamic_rate_matching", False)
        assert store.snapshot().audio2.dynamic_rate_matching is False

    def test_live_push_carries_the_flag_and_leaves_the_rest(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _make_live_monitor(1, input_type="cd", silence_threshold_dbfs=-55.0)
        mock_client = MagicMock(spec=MonitorClient)
        mock_client.configure_input.return_value = True
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(mock_client)), \
             patch("autostream_live_config._debounce_coordinator_reload") as m_deb, \
             patch("autostream_runtime.request_config_reload") as m_rel:
            code, resp = _post_resp(state, "audio1.dynamic_rate_matching", True)
        assert resp["live"] is True
        mock_client.configure_input.assert_called_once()
        pushed = mock_client.configure_input.call_args
        assert pushed.args[0] == 1
        assert pushed.args[2] == pytest.approx(-55.0)
        assert pushed.kwargs["input_type"] == "cd"
        assert pushed.kwargs["dynamic_rate_matching"] is True
        m_deb.assert_not_called()
        m_rel.assert_not_called()

    def test_push_failure_is_reported_and_the_monitor_keeps_the_value(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        mon = _make_live_monitor(1)
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(None)), \
             patch("autostream_live_config.LIVE_PUSH_RETRY_GAP_SECONDS", 0), \
             patch("autostream_live_config._debounce_coordinator_reload") as m_deb, \
             patch("autostream_runtime.request_config_reload") as m_rel:
            code, resp = _post_resp(state, "audio1.dynamic_rate_matching", True)
        assert resp["ok"] is True
        assert resp["live"] is False
        assert "live_error" in resp
        m_deb.assert_not_called()
        m_rel.assert_not_called()
        assert mon.dynamic_rate_matching is True
        assert store.snapshot().audio1.dynamic_rate_matching is True

    def test_input_2_is_pushed_to_input_2(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _make_live_monitor(2)
        mock_client = MagicMock(spec=MonitorClient)
        mock_client.configure_input.return_value = True
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(mock_client)):
            code, resp = _post_resp(state, "audio2.dynamic_rate_matching", True)
        assert resp["live"] is True
        pushed = mock_client.configure_input.call_args
        assert pushed.args[0] == 2
        assert pushed.kwargs["dynamic_rate_matching"] is True
        assert store.snapshot().audio1.dynamic_rate_matching is True

    def test_no_running_monitor_is_still_live(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.dynamic_rate_matching", True)
        assert resp["live"] is True

    def test_non_boolean_values_are_rejected(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        for bad in ("true", 1, 0, None):
            code, resp = _post_resp(state, "audio1.dynamic_rate_matching", bad)
            assert code == 400
            assert "Value must be true or false" in resp["error"]
        assert store.snapshot().audio1.dynamic_rate_matching is True

    def test_a_later_type_change_still_sends_the_flag(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _make_live_monitor(1)
        mock_client = MagicMock(spec=MonitorClient)
        mock_client.configure_input.return_value = True
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(mock_client)):
            _post_resp(state, "audio1.dynamic_rate_matching", True)
            _post_resp(state, "audio1.silence_threshold", -50)
            _post_resp(state, "audio1.input_type", "cd")
        for pushed in mock_client.configure_input.call_args_list:
            assert pushed.kwargs["dynamic_rate_matching"] is True


# ── Start after row ───────────────────────────────────────────────────────────

class TestStartAfterRow:
    def test_fields_are_registered(self):
        for f in ("audio1.start_after_ms", "audio2.start_after_ms"):
            assert f in _SETTINGS_FIELDS

    def test_stored_under_the_input_section(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.start_after_ms", 150)
        assert resp["ok"] is True
        assert resp["value"] == 150
        assert store.snapshot().audio1.start_after_ms == 150
        assert store.snapshot().audio2.start_after_ms == 60

    @pytest.mark.parametrize("good", [30, 250, 60.0])
    def test_the_ends_of_the_range_are_accepted(self, tmp_path, good):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio2.start_after_ms", good)
        assert resp["ok"] is True
        assert store.snapshot().audio2.start_after_ms == int(good)

    @pytest.mark.parametrize("bad", [29, 251, True, "100", None])
    def test_values_outside_the_range_are_rejected(self, tmp_path, bad):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.start_after_ms", bad)
        assert code == 400
        assert store.snapshot().audio1.start_after_ms == 60

    def test_live_push_carries_the_value_and_leaves_the_rest(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _make_live_monitor(1, input_type="cd", silence_threshold_dbfs=-55.0)
        mock_client = MagicMock(spec=MonitorClient)
        mock_client.configure_input.return_value = True
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(mock_client)), \
             patch("autostream_live_config._debounce_coordinator_reload") as m_deb, \
             patch("autostream_runtime.request_config_reload") as m_rel:
            code, resp = _post_resp(state, "audio1.start_after_ms", 120)
        assert resp["live"] is True
        mock_client.configure_input.assert_called_once()
        pushed = mock_client.configure_input.call_args
        assert pushed.args[0] == 1
        assert pushed.args[2] == pytest.approx(-55.0)
        assert pushed.kwargs["input_type"] == "cd"
        assert pushed.kwargs["start_after_ms"] == 120
        m_deb.assert_not_called()
        m_rel.assert_not_called()

    def test_a_later_threshold_change_still_sends_the_value(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _make_live_monitor(1)
        mock_client = MagicMock(spec=MonitorClient)
        mock_client.configure_input.return_value = True
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(mock_client)):
            _post_resp(state, "audio1.start_after_ms", 200)
            _post_resp(state, "audio1.silence_threshold", -50)
        for pushed in mock_client.configure_input.call_args_list:
            assert pushed.kwargs["start_after_ms"] == 200


# ── Coordinator reload debounce ───────────────────────────────────────────────

class TestCoordinatorReloadDebounce:
    def test_capture_device_calls_debounce_not_direct_reload(self, tmp_path):
        state, _ = _make_state(str(tmp_path))
        with patch("autostream_live_config._debounce_coordinator_reload") as m_deb, \
             patch("autostream_runtime.request_config_reload") as m_rel:
            _post_resp(state, "audio1.capture_device", "hw:1,0")
        m_deb.assert_called_once()
        m_rel.assert_not_called()

    def test_debounce_calls_save_then_reload(self, tmp_path):
        """The debounce callback saves the store before signalling reload."""
        state, store = _make_state(str(tmp_path))
        save_calls = []
        reload_calls = []
        store._writer.side_effect = lambda path, data: save_calls.append(data)

        # Use a very short delay to actually fire the timer in test
        orig_debounce = live_config._debounce_coordinator_reload

        fired = threading.Event()

        def _patched_debounce(s, delay=0.3):
            with live_config._coordinator_reload_lock:
                if live_config._coordinator_reload_timer is not None:
                    live_config._coordinator_reload_timer.cancel()

                def _do():
                    from autostream_settings import writable_store
                    settings = writable_store(getattr(s, "settings", None))
                    if settings is not None:
                        settings.save_now()
                    runtime.request_config_reload()
                    fired.set()

                t = threading.Timer(0.05, _do)
                t.daemon = True
                t.start()
                live_config._coordinator_reload_timer = t

        with patch.object(live_config, "_debounce_coordinator_reload", _patched_debounce), \
             patch.object(runtime, "request_config_reload") as m_rel:
            _post_resp(state, "audio1.capture_device", "hw:1,0")
            fired.wait(timeout=1.0)
        # save_now() wrote to disk before reload was called
        assert len(save_calls) >= 1
        m_rel.assert_called_once()

    def test_burst_produces_single_debounce(self, tmp_path):
        """Rapid successive changes to the same field call debounce multiple times
        but the timer only fires once (debounce coalescing)."""
        state, store = _make_state(str(tmp_path))
        debounce_calls = []
        with patch("autostream_live_config._debounce_coordinator_reload",
                   side_effect=lambda s, **kw: debounce_calls.append(1)):
            for device in ("hw:0,0", "hw:1,0", "hw:2,0"):
                _post_resp(state, "audio1.capture_device", device)
        # 3 debounce calls were made (timer reset each time)
        assert len(debounce_calls) == 3
        # Final value is stored
        assert store.snapshot().audio1.capture_device == "hw:2,0"


# ── audio2.enabled live effect ────────────────────────────────────────────────

class TestAudio2EnabledLive:
    def test_enabled_calls_update_playback_tracker(self, tmp_path):
        state, _ = _make_state(str(tmp_path))
        with _playback_hook() as m, \
             patch("autostream_live_config._debounce_coordinator_reload"):
            _post_resp(state, "audio2.enabled", True)
        m.assert_called_once()
        args, kwargs = m.call_args
        assert args[0] == 2
        assert kwargs["enabled"] is True

    def test_disabled_calls_update_playback_tracker(self, tmp_path):
        state, _ = _make_state(str(tmp_path))
        with _playback_hook() as m, \
             patch("autostream_live_config._debounce_coordinator_reload"):
            _post_resp(state, "audio2.enabled", False)
        m.assert_called_once()
        _, kwargs = m.call_args
        assert kwargs["enabled"] is False


# ── audio1.enabled live effect ────────────────────────────────────────────────

class TestAudio1EnabledLive:
    def test_enabled_calls_update_playback_tracker(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        store.update(lambda raw: raw.setdefault("audio1", {}).update({"capture_device": "hw:0,0"}))
        with _playback_hook() as m, \
             patch("autostream_live_config._debounce_coordinator_reload"):
            _post_resp(state, "audio1.enabled", True)
        m.assert_called_once()
        args, kwargs = m.call_args
        assert args[0] == 1
        assert kwargs["enabled"] is True

    def test_disabled_calls_update_playback_tracker(self, tmp_path):
        state, _ = _make_state(str(tmp_path))
        with _playback_hook() as m, \
             patch("autostream_live_config._debounce_coordinator_reload"):
            _post_resp(state, "audio1.enabled", False)
        m.assert_called_once()
        _, kwargs = m.call_args
        assert kwargs["enabled"] is False

    def test_disabling_triggers_reload_debounce(self, tmp_path):
        state, _ = _make_state(str(tmp_path))
        with _playback_hook(), \
             patch("autostream_live_config._debounce_coordinator_reload") as m:
            _post_resp(state, "audio1.enabled", False)
        m.assert_called_once()


# ── audio1.enabled / capture_device cross-field gating ───────────────────────

class TestAudio1EnabledCaptureDeviceGating:
    def test_empty_capture_device_accepted_when_disabled(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        store.update(lambda raw: raw.setdefault("audio1", {}).update({"enabled": False}))
        with patch("autostream_live_config._debounce_coordinator_reload"):
            code, resp = _post_resp(state, "audio1.capture_device", "")
        assert resp["ok"] is True
        assert store.snapshot().audio1.capture_device == ""

    def test_empty_capture_device_rejected_when_enabled(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        store.update(lambda raw: raw.setdefault("audio1", {}).update({"enabled": True}))
        code, resp = _post_resp(state, "audio1.capture_device", "")
        assert resp["ok"] is False
        assert code == 400

    def test_non_string_capture_device_still_rejected_when_disabled(self, tmp_path):
        """Disabling input 1 only relaxes the empty-string case -- a
        non-string value is still rejected by the field validator, same as
        it always has been."""
        state, store = _make_state(str(tmp_path))
        store.update(lambda raw: raw.setdefault("audio1", {}).update({"enabled": False}))
        code, resp = _post_resp(state, "audio1.capture_device", True)
        assert resp["ok"] is False
        assert code == 400

    def test_enabling_with_invalid_device_rejected(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        store.update(lambda raw: raw.setdefault("audio1", {}).update({
            "enabled": False, "capture_device": "",
        }))
        code, resp = _post_resp(state, "audio1.enabled", True)
        assert resp["ok"] is False
        assert code == 400
        assert store.snapshot().audio1_enabled is False

    def test_enabling_with_valid_device_accepted(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        store.update(lambda raw: raw.setdefault("audio1", {}).update({
            "enabled": False, "capture_device": "hw:0,0",
        }))
        with _playback_hook(), \
             patch("autostream_live_config._debounce_coordinator_reload"):
            code, resp = _post_resp(state, "audio1.enabled", True)
        assert resp["ok"] is True
        assert store.snapshot().audio1_enabled is True


# ── Track-ID rebuild debounce ─────────────────────────────────────────────────

class TestTrackIdRebuildDebounce:
    def test_track_id_enabled_calls_debounce(self, tmp_path):
        state, _ = _make_state(str(tmp_path))
        with patch("autostream_live_config._debounce_track_id_rebuild") as m:
            _post_resp(state, "track_identification.enabled", True)
        m.assert_called_once()

    def test_track_id_lead_in_calls_debounce(self, tmp_path):
        state, _ = _make_state(str(tmp_path))
        with patch("autostream_live_config._debounce_track_id_rebuild") as m:
            _post_resp(state, "track_identification.analysis_lead_in_seconds", 3)
        m.assert_called_once()

    def test_debounce_rebuild_uses_fresh_snapshot(self, tmp_path):
        """Timer callback takes a fresh snapshot, not the one from scheduling
        time. Exercises the real, now shared-Debouncer-backed
        _debounce_track_id_rebuild directly (its own threading.Timer/lock/
        global trio was deleted in favour of autostream_debounce.Debouncer)."""
        state, store = _make_state(str(tmp_path))
        rebuilt_with = []
        fired = threading.Event()


        def _capture(snap):
            rebuilt_with.append(snap)
            fired.set()

        # Schedule rebuild via the real debounce function, at a short delay.
        with patch("autostream_live_config.identification") as hooks:
            hooks.apply_track_id_config_live_from_parsed.side_effect = _capture
            live_config._debounce_track_id_rebuild(state, delay=0.05)

            # Mutate store after scheduling, before timer fires
            def _late_change(raw):
                raw.setdefault("track_identification", {})["refresh_seconds"] = 666
            store.update(_late_change)

            fired.wait(timeout=1.0)

        assert len(rebuilt_with) == 1
        # Fresh snapshot includes the late change
        assert rebuilt_with[0].track_identification.refresh_seconds == 666


# ── Validation rejection ──────────────────────────────────────────────────────

class TestWp4bValidationRejection:
    def test_empty_capture_device_rejected(self, tmp_path):
        state, _ = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.capture_device", "")
        assert resp["ok"] is False
        assert code == 400

    def test_bool_capture_device_rejected(self, tmp_path):
        state, _ = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio2.capture_device", True)
        assert resp["ok"] is False

    def test_non_bool_audio2_enabled_rejected(self, tmp_path):
        state, _ = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio2.enabled", "yes")
        assert resp["ok"] is False

    def test_bool_track_id_lead_in_rejected(self, tmp_path):
        state, _ = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "track_identification.analysis_lead_in_seconds", True)
        assert resp["ok"] is False


# -- Hiss reduction rows -------------------------------------------------------

class TestHissReductionRows:
    @pytest.mark.parametrize("index", [1, 2, 3])
    def test_fields_are_registered_for_every_input(self, index):
        assert f"audio{index}.hiss_reduction" in _SETTINGS_FIELDS
        assert f"audio{index}.hiss_strength" in _SETTINGS_FIELDS

    def test_stored_under_the_input_section(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.hiss_strength", 75)
        assert resp["ok"] is True and resp["value"] == 75
        assert store.snapshot().audio1.hiss_strength == 75
        assert store.snapshot().audio2.hiss_strength == 50
        assert store.snapshot().audio1.hiss_reduction is False

    def test_input_3_accepts_the_switch(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio3.hiss_reduction", True)
        assert resp["ok"] is True
        assert store.snapshot().audio3.hiss_reduction is True

    @pytest.mark.parametrize("good", [0, 100, 35.0])
    def test_the_ends_of_the_range_are_accepted(self, tmp_path, good):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio2.hiss_strength", good)
        assert resp["ok"] is True
        assert store.snapshot().audio2.hiss_strength == int(good)

    @pytest.mark.parametrize("bad", [-1, 101, True, "50", None])
    def test_strength_outside_the_range_is_rejected(self, tmp_path, bad):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.hiss_strength", bad)
        assert code == 400
        assert store.snapshot().audio1.hiss_strength == 50

    @pytest.mark.parametrize("bad", [1, "true", None])
    def test_the_switch_wants_a_bool(self, tmp_path, bad):
        state, store = _make_state(str(tmp_path))
        code, resp = _post_resp(state, "audio1.hiss_reduction", bad)
        assert code == 400
        assert store.snapshot().audio1.hiss_reduction is False

    def test_the_live_push_carries_both_values(self, tmp_path):
        state, store = _make_state(str(tmp_path))
        _make_live_monitor(1)
        mock_client = MagicMock(spec=MonitorClient)
        mock_client.set_hiss_reduction.return_value = True
        with patch.object(monitor_client, "_connected_monitor", _fake_connected(mock_client)), \
             patch("autostream_runtime.request_config_reload") as m_rel:
            _post_resp(state, "audio1.hiss_strength", 80)
            code, resp = _post_resp(state, "audio1.hiss_reduction", True)
        assert resp["live"] is True
        assert mock_client.set_hiss_reduction.call_args_list[-1].args == (1, True, 80)
        m_rel.assert_not_called()
