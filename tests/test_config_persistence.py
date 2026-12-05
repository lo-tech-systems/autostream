"""Priority 1 — Configuration and state persistence tests.

Covers load_config, load_state, save_config, save_state, parse_config,
mark_configured, unconfigured, is_valid_monitor_device_id, load_and_parse,
read_pin_override, and write_pin_override.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

REPO_ROOT = Path(__file__).parent.parent
_core = str(REPO_ROOT / "core")
if _core not in sys.path:
    sys.path.insert(0, _core)

import autostream_config as c


# ---------------------------------------------------------------------------
# load_config
# ---------------------------------------------------------------------------

class TestLoadConfig:
    def test_missing_file_returns_empty_dict(self, tmp_path):
        assert c.load_config(str(tmp_path / "absent.json")) == {}

    def test_valid_config_returned(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text('{"general": {"log_level": "debug"}}')
        assert c.load_config(str(p)) == {"general": {"log_level": "debug"}}

    def test_non_dict_root_returns_empty_dict(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text("[1, 2, 3]")
        assert c.load_config(str(p)) == {}

    def test_malformed_json_raises_value_error(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text("{bad}")
        with pytest.raises(ValueError):
            c.load_config(str(p))

    def test_permission_error_raises_value_error(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text("{}")
        with patch("builtins.open", side_effect=PermissionError("no")):
            with pytest.raises(ValueError):
                c.load_config(str(p))


# ---------------------------------------------------------------------------
# load_state (largely covered by test_config.py; we add the missing paths)
# ---------------------------------------------------------------------------

class TestLoadStateMalformed:
    def test_malformed_json_raises(self, tmp_path):
        p = tmp_path / "state.json"
        p.write_text("{bad}")
        with pytest.raises(json.JSONDecodeError):
            c.load_state(str(p))


# ---------------------------------------------------------------------------
# save_config / save_state (atomic writes)
# ---------------------------------------------------------------------------

class TestSaveConfig:
    def test_round_trip(self, tmp_path):
        p = tmp_path / "cfg.json"
        data = {"general": {"log_level": "info"}, "extra": 42}
        c.save_config(str(p), data)
        assert c.load_config(str(p)) == data

    def test_preserves_sibling_keys(self, tmp_path):
        p = tmp_path / "cfg.json"
        initial = {"a": 1, "b": 2}
        c.save_config(str(p), initial)
        updated = {"a": 99, "b": 2}
        c.save_config(str(p), updated)
        result = c.load_config(str(p))
        assert result["a"] == 99
        assert result["b"] == 2

    def test_produces_valid_json(self, tmp_path):
        p = tmp_path / "cfg.json"
        c.save_config(str(p), {"x": [1, 2, 3]})
        parsed = json.loads(p.read_text())
        assert parsed == {"x": [1, 2, 3]}

    def test_write_failure_leaves_original_intact(self, tmp_path):
        p = tmp_path / "cfg.json"
        original = {"version": 1}
        c.save_config(str(p), original)
        with patch("autostream_sysutils.os.replace", side_effect=OSError("disk full")):
            with pytest.raises(Exception):
                c.save_config(str(p), {"version": 2})
        # Original must still be readable
        assert c.load_config(str(p)) == original


class TestSaveState:
    def test_round_trip(self, tmp_path):
        p = tmp_path / "state.json"
        data = {"auth": {"pin_override": "9876"}}
        c.save_state(str(p), data)
        assert c.load_state(str(p)) == data

    def test_produces_valid_json_terminated(self, tmp_path):
        p = tmp_path / "state.json"
        c.save_state(str(p), {"k": "v"})
        text = p.read_text()
        parsed = json.loads(text)
        assert parsed == {"k": "v"}


# ---------------------------------------------------------------------------
# parse_config — defaults and normalization
# ---------------------------------------------------------------------------

class TestParseConfigDefaults:
    def test_empty_dict_returns_defaults(self):
        cfg = c.parse_config({})
        # Resting log level defaults to "warning".
        assert cfg.general.log_level == "warning"
        assert cfg.general.silence_seconds == 30
        assert cfg.general.minimum_playback_seconds == 30
        assert cfg.general.fifo_path == c.FIFO_PATH
        assert cfg.owntone.base_url == "http://localhost:3689"
        assert cfg.owntone.volume_percent == 20
        assert cfg.audio1.is_turntable is False
        assert cfg.audio1.stylus_life_hours == c.DEFAULT_STYLUS_LIFE_HOURS
        assert cfg.audio1_enabled is True
        assert cfg.audio2_enabled is False
        assert cfg.updates.auto_update is False
        assert cfg.updates.update_channel == "stable"

    def test_stored_fifo_path_is_ignored(self):
        # The FIFO is a fixed appliance path, so a path carried by an older
        # config must not win: it may point into /tmp, which gets cleaned.
        cfg = c.parse_config({"general": {"fifo_path": "/tmp/autostream-pipes/autostream.fifo"}})
        assert cfg.general.fifo_path == c.FIFO_PATH

    def test_audio1_eq_and_gain_defaults(self):
        cfg = c.parse_config({})
        assert cfg.audio1.gain_db == 0.0
        assert cfg.audio1.eq_40hz_db == 0.0
        assert cfg.audio1.eq_100hz_db == 0.0
        assert cfg.audio1.eq_8khz_db == 0.0

    def test_output_eq_defaults(self):
        cfg = c.parse_config({})
        assert cfg.output_eq.gain_db == 0.0
        assert cfg.output_eq.auto_trim_enabled is False
        for i in range(1, 7):
            assert getattr(cfg.output_eq, f"peq{i}_db") == 0.0

    def test_webui_defaults(self):
        cfg = c.parse_config({})
        assert cfg.webui.show_master_volume is True
        assert cfg.webui.show_input_detail is False
        assert cfg.webui.dark_mode is False
        assert cfg.webui.hidden_outputs == ()
        assert cfg.webui.advertise_appliance is True

    def test_webui_advertise_appliance_explicit_false(self):
        cfg = c.parse_config({"webui": {"advertise_appliance": False}})
        assert cfg.webui.advertise_appliance is False

    def test_webui_advertise_appliance_explicit_true(self):
        cfg = c.parse_config({"webui": {"advertise_appliance": True}})
        assert cfg.webui.advertise_appliance is True

    def test_a_removed_output_usage_poll_key_in_the_file_is_ignored(self):
        cfg = c.parse_config({"webui": {"output_usage_poll_interval_seconds": 10}})
        assert not hasattr(cfg.webui, "output_usage_poll_interval_seconds")

    def test_update_channel_normalised_to_stable_for_unknown(self):
        cfg = c.parse_config({"updates": {"update_channel": "nightly"}})
        assert cfg.updates.update_channel == "stable"


class TestMinimumPlaybackSeconds:
    """general.minimum_playback_seconds: default, clamp, and invalid-input
    handling, mirroring the output_usage_poll_interval_seconds tests above
    and normalize_mdns_grace_period_seconds's own clamp contract."""

    def test_default_when_omitted(self):
        cfg = c.parse_config({})
        assert cfg.general.minimum_playback_seconds == 30

    def test_explicit_valid_value(self):
        cfg = c.parse_config({"general": {"minimum_playback_seconds": 8}})
        assert cfg.general.minimum_playback_seconds == 8

    def test_zero_is_valid_and_disables_hold(self):
        cfg = c.parse_config({"general": {"minimum_playback_seconds": 0}})
        assert cfg.general.minimum_playback_seconds == 0

    def test_below_min_clamps_to_min(self):
        cfg = c.parse_config({"general": {"minimum_playback_seconds": -5}})
        assert cfg.general.minimum_playback_seconds == c.MIN_MINIMUM_PLAYBACK_SECONDS

    def test_above_max_clamps_to_max(self):
        cfg = c.parse_config({"general": {"minimum_playback_seconds": 9999}})
        assert cfg.general.minimum_playback_seconds == c.MAX_MINIMUM_PLAYBACK_SECONDS

    def test_string_invalid_normalizes_to_default(self):
        cfg = c.parse_config({"general": {"minimum_playback_seconds": "bad"}})
        assert cfg.general.minimum_playback_seconds == c.DEFAULT_MINIMUM_PLAYBACK_SECONDS

    def test_min_boundary(self):
        cfg = c.parse_config({"general": {"minimum_playback_seconds": c.MIN_MINIMUM_PLAYBACK_SECONDS}})
        assert cfg.general.minimum_playback_seconds == c.MIN_MINIMUM_PLAYBACK_SECONDS

    def test_max_boundary(self):
        cfg = c.parse_config({"general": {"minimum_playback_seconds": c.MAX_MINIMUM_PLAYBACK_SECONDS}})
        assert cfg.general.minimum_playback_seconds == c.MAX_MINIMUM_PLAYBACK_SECONDS

    def test_normalize_function_clamps_to_min(self):
        assert c.normalize_minimum_playback_seconds(-100) == c.MIN_MINIMUM_PLAYBACK_SECONDS

    def test_normalize_function_clamps_to_max(self):
        assert c.normalize_minimum_playback_seconds(100000) == c.MAX_MINIMUM_PLAYBACK_SECONDS

    def test_update_channel_dev_accepted(self):
        cfg = c.parse_config({"updates": {"update_channel": "dev"}})
        assert cfg.updates.update_channel == "dev"

    def test_log_level_normalised(self):
        cfg = c.parse_config({"general": {"log_level": "DEBUG"}})
        assert cfg.general.log_level == "debug"

    def test_log_level_invalid_falls_back_to_default(self):
        # Default resting level is "warning".
        cfg = c.parse_config({"general": {"log_level": "verbose"}})
        assert cfg.general.log_level == "warning"
        assert cfg.general.log_level == c.DEFAULT_LOG_LEVEL


class TestParseConfigAudio:
    def test_audio1_turntable_flag(self):
        cfg = c.parse_config({"audio1": {"turntable": True}})
        assert cfg.audio1.is_turntable is True

    def test_audio2_enabled_flag(self):
        cfg = c.parse_config({"audio2": {"enabled": True, "capture_device": "hw:1,0"}})
        assert cfg.audio2_enabled is True
        assert cfg.audio2.capture_device == "hw:1,0"

    def test_audio1_enabled_absent_defaults_true(self):
        # Back-compat: every existing deployed config (written before this
        # flag existed) must behave identically after update.
        cfg = c.parse_config({"audio1": {"capture_device": "hw:0,0"}})
        assert cfg.audio1_enabled is True

    def test_audio1_enabled_absent_defaults_true_with_no_audio1_section(self):
        cfg = c.parse_config({})
        assert cfg.audio1_enabled is True

    def test_audio1_enabled_explicit_false(self):
        cfg = c.parse_config({"audio1": {"enabled": False}})
        assert cfg.audio1_enabled is False

    def test_audio1_enabled_explicit_true(self):
        cfg = c.parse_config({"audio1": {"enabled": True, "capture_device": "hw:0,0"}})
        assert cfg.audio1_enabled is True

    def test_legacy_eq_10khz_fallback(self):
        cfg = c.parse_config({"audio1": {"eq_10khz_db": 3.0}})
        assert cfg.audio1.eq_8khz_db == 3.0

    def test_eq_8khz_takes_precedence_over_legacy(self):
        cfg = c.parse_config({"audio1": {"eq_8khz_db": 1.5, "eq_10khz_db": 9.9}})
        assert cfg.audio1.eq_8khz_db == 1.5

    def test_turntable_without_explicit_threshold_gets_turntable_preset(self):
        cfg = c.parse_config({"audio1": {"turntable": True}})
        assert cfg.audio1.silence_threshold_dbfs == c.TURNTABLE_SILENCE_THRESHOLD_DBFS

    def test_line_level_without_explicit_threshold_gets_line_level_preset(self):
        cfg = c.parse_config({"audio1": {"turntable": False}})
        assert cfg.audio1.silence_threshold_dbfs == c.LINE_LEVEL_SILENCE_THRESHOLD_DBFS

    def test_explicit_threshold_is_not_clobbered_by_derivation(self):
        cfg = c.parse_config({"audio1": {"turntable": True, "silence_threshold": -30.0}})
        assert cfg.audio1.silence_threshold_dbfs == -30.0

    def test_stored_threshold_above_range_clamps_to_max(self):
        cfg = c.parse_config({"audio1": {"turntable": False, "silence_threshold": 0.0}})
        assert cfg.audio1.silence_threshold_dbfs == -30.0


class TestInputType:
    @staticmethod
    def _audio1(section):
        return c.parse_config({"audio1": section}).audio1

    def test_explicit_type_parsed(self):
        a = self._audio1({"input_type": "cd"})
        assert a.input_type == "cd"
        assert a.is_turntable is False
        assert a.silence_threshold_dbfs == -60.0

    def test_absent_type_derives_from_flag_true(self):
        a = self._audio1({"turntable": True})
        assert a.input_type == "turntable"
        assert a.is_turntable is True
        assert a.silence_threshold_dbfs == -45.0

    def test_absent_type_derives_from_flag_false(self):
        assert self._audio1({"turntable": False}).input_type == "line"
        assert self._audio1({}).input_type == "line"

    def test_invalid_type_falls_back_to_flag(self):
        assert self._audio1({"input_type": "tape", "turntable": True}).input_type == "turntable"
        assert self._audio1({"input_type": "tape", "turntable": False}).input_type == "line"

    def test_flag_wins_on_disagreement(self):
        assert self._audio1({"input_type": "cd", "turntable": True}).input_type == "turntable"
        assert self._audio1({"input_type": "turntable", "turntable": False}).input_type == "line"

    def test_type_without_flag_is_used(self):
        assert self._audio1({"input_type": "cd"}).input_type == "cd"

    def test_migrated_minus_66_survives(self):
        assert self._audio1({"silence_threshold": -66}).silence_threshold_dbfs == -66.0

    def test_below_range_clamps_to_min(self):
        assert self._audio1({"silence_threshold": -71}).silence_threshold_dbfs == -70.0

    def test_non_numeric_threshold_falls_back_to_preset(self):
        a = self._audio1({"input_type": "turntable", "silence_threshold": "loud"})
        assert a.silence_threshold_dbfs == -45.0

    def test_labels_and_presets(self):
        assert c.input_type_label("cd") == "CD"
        assert c.input_type_label("nonsense") == "Line"
        assert c.input_type_silence_threshold_dbfs("turntable") == -45.0


class TestDynamicRateMatching:
    @staticmethod
    def _audio1(section):
        return c.parse_config({"audio1": section}).audio1

    def test_absent_key_is_on(self):
        assert self._audio1({}).dynamic_rate_matching is True

    def test_empty_config_is_on_for_both_inputs(self):
        cfg = c.parse_config({})
        assert cfg.audio1.dynamic_rate_matching is True
        assert cfg.audio2.dynamic_rate_matching is True

    def test_true_and_false_are_read(self):
        assert self._audio1({"dynamic_rate_matching": True}).dynamic_rate_matching is True
        assert self._audio1({"dynamic_rate_matching": False}).dynamic_rate_matching is False

    def test_input_2_is_read_separately(self):
        cfg = c.parse_config({"audio2": {"dynamic_rate_matching": True}})
        assert cfg.audio2.dynamic_rate_matching is True
        assert cfg.audio1.dynamic_rate_matching is True

    def test_truthy_non_bool_reads_as_on(self):
        assert self._audio1({"dynamic_rate_matching": 1}).dynamic_rate_matching is True

    def test_hand_built_config_without_the_field_still_constructs(self):
        a = c.AudioInputConfig(
            capture_device="hw:0,0", silence_threshold_dbfs=-50.0,
            is_turntable=False, stylus_life_hours=0, belt_life_hours=0,
            belt_life_years=0, bearing_life_hours=0, bearing_life_years=0,
            gain_db=0.0, eq_40hz_db=0.0, eq_100hz_db=0.0, eq_8khz_db=0.0,
        )
        assert a.dynamic_rate_matching is True


class TestStartAfterParse:
    @staticmethod
    def _audio1(section):
        return c.parse_config({"audio1": section}).audio1

    def test_absent_key_is_the_default(self):
        cfg = c.parse_config({})
        assert cfg.audio1.start_after_ms == 60
        assert cfg.audio2.start_after_ms == 60

    def test_a_value_in_range_is_read(self):
        assert self._audio1({"start_after_ms": 150}).start_after_ms == 150

    def test_each_input_is_read_separately(self):
        cfg = c.parse_config({"audio2": {"start_after_ms": 200}})
        assert cfg.audio2.start_after_ms == 200
        assert cfg.audio1.start_after_ms == 60

    def test_out_of_range_is_clamped(self):
        assert self._audio1({"start_after_ms": 5}).start_after_ms == 30
        assert self._audio1({"start_after_ms": 1000}).start_after_ms == 250

    def test_a_float_is_rounded(self):
        assert self._audio1({"start_after_ms": 99.6}).start_after_ms == 100

    @pytest.mark.parametrize("value", [True, False, None, "fast", float("nan")])
    def test_unusable_values_give_the_default(self, value):
        assert self._audio1({"start_after_ms": value}).start_after_ms == 60


class TestSetInputType:
    def test_writes_both_keys(self):
        raw = {}
        result = c.set_input_type(raw, 1, "cd")
        assert raw["audio1"] == {
            "input_type": "cd", "turntable": False, "silence_threshold": -60.0}
        assert result == -60.0

    def test_turntable_to_line_resets_preset(self):
        raw = {"audio1": {"input_type": "turntable", "turntable": True,
                          "silence_threshold": -40.0}}
        c.set_input_type(raw, 1, "line")
        assert raw["audio1"]["silence_threshold"] == -60.0

    def test_cd_to_line_keeps_tuned_threshold(self):
        raw = {"audio1": {"input_type": "cd", "turntable": False,
                          "silence_threshold": -50.0}}
        c.set_input_type(raw, 1, "line")
        assert raw["audio1"]["silence_threshold"] == -50.0

    def test_same_preset_change_still_clamps(self):
        raw = {"audio1": {"input_type": "cd", "turntable": False,
                          "silence_threshold": -80.0}}
        c.set_input_type(raw, 1, "line")
        assert raw["audio1"]["silence_threshold"] == -70.0

    def test_set_input_mode_always_resets_to_preset(self):
        def tuned():
            return {"audio1": {"input_type": "line", "turntable": False,
                               "silence_threshold": -50.0}}
        raw = tuned()
        assert c.set_input_mode(raw, 1, False) == -60.0
        assert raw["audio1"]["silence_threshold"] == -60.0
        raw = tuned()
        assert c.set_input_type(raw, 1, "line") == -50.0
        assert raw["audio1"]["silence_threshold"] == -50.0

    def test_set_input_mode_is_a_wrapper(self):
        raw = {}
        result = c.set_input_mode(raw, 2, True)
        assert raw["audio2"]["input_type"] == "turntable"
        assert raw["audio2"]["turntable"] is True
        assert result == -45.0


class TestSetInputMode:
    def test_turntable_true_writes_both_keys_and_returns_threshold(self):
        raw = {}
        result = c.set_input_mode(raw, 1, True)
        assert raw["audio1"]["turntable"] is True
        assert raw["audio1"]["silence_threshold"] == c.TURNTABLE_SILENCE_THRESHOLD_DBFS
        assert result == c.TURNTABLE_SILENCE_THRESHOLD_DBFS

    def test_turntable_false_writes_line_level_preset(self):
        raw = {}
        result = c.set_input_mode(raw, 2, False)
        assert raw["audio2"]["turntable"] is False
        assert raw["audio2"]["silence_threshold"] == c.LINE_LEVEL_SILENCE_THRESHOLD_DBFS
        assert result == c.LINE_LEVEL_SILENCE_THRESHOLD_DBFS

    def test_preserves_other_keys_in_section(self):
        raw = {"audio1": {"capture_device": "hw:0,0"}}
        c.set_input_mode(raw, 1, True)
        assert raw["audio1"]["capture_device"] == "hw:0,0"


class TestParseConfigOwntone:
    def test_output_offsets_parsed(self):
        cfg = c.parse_config({"owntone": {"offsets": {"Living Room": 100, "Kitchen": -50}}})
        assert cfg.owntone.output_offsets_ms["Living Room"] == 100
        assert cfg.owntone.output_offsets_ms["Kitchen"] == -50

    def test_output_airplay_modes_normalised(self):
        cfg = c.parse_config({"owntone": {"airplay_modes": {"Bedroom": "AIRPLAY2", "Hall": "bad"}}})
        assert cfg.owntone.output_airplay_modes["Bedroom"] == "airplay2"
        assert cfg.owntone.output_airplay_modes["Hall"] == "default"

    def test_known_outputs_from_state(self):
        state = {"owntone": {"known_outputs": {"abc123": "My Speaker"}}}
        cfg = c.parse_config({}, state=state)
        assert cfg.owntone.known_outputs["abc123"] == "My Speaker"

    def test_non_dict_offsets_silently_ignored(self):
        cfg = c.parse_config({"owntone": {"offsets": "bad"}})
        assert cfg.owntone.output_offsets_ms == {}

    def test_default_outputs_list_parsed(self):
        cfg = c.parse_config({"owntone": {"volume_percent": 25, "default_outputs": [
            {"id": "a1", "name": "Lounge", "volume": 30},
            {"name": "Kitchen"},
        ]}})
        assert cfg.owntone.default_outputs == (
            c.DefaultOutput("a1", "Lounge", 30),
            c.DefaultOutput("", "Kitchen", 25),
        )
        assert cfg.owntone.default_outputs[1].key == "name:Kitchen"

    def test_default_outputs_win_over_legacy_name(self):
        cfg = c.parse_config({"owntone": {"output_name": "Old", "default_outputs": [
            {"id": "a1", "name": "New", "volume": 10}]}})
        assert [m.name for m in cfg.owntone.default_outputs] == ["New"]

    def test_legacy_output_name_becomes_one_member(self):
        cfg = c.parse_config({"owntone": {"output_name": "Lounge", "volume_percent": 35}})
        assert cfg.owntone.default_outputs == (c.DefaultOutput("", "Lounge", 35),)

    def test_legacy_member_takes_id_from_known_outputs(self):
        state = {"owntone": {"known_outputs": {"a1": "Lounge", "b2": "Kitchen"}}}
        cfg = c.parse_config({"owntone": {"output_name": "Lounge"}}, state=state)
        assert cfg.owntone.default_outputs[0].id == "a1"

    def test_legacy_member_id_blank_when_name_is_ambiguous(self):
        state = {"owntone": {"known_outputs": {"a1": "Lounge", "b2": "Lounge"}}}
        cfg = c.parse_config({"owntone": {"output_name": "Lounge"}}, state=state)
        assert cfg.owntone.default_outputs[0].id == ""

    def test_no_output_is_an_empty_set(self):
        assert c.parse_config({}).owntone.default_outputs == ()

    def test_malformed_entries_skipped_and_volume_clamped(self):
        cfg = c.parse_config({"owntone": {"volume_percent": 22, "default_outputs": [
            "x", {"name": ""}, {"name": "n" * 257}, {"id": "i"},
            {"name": "A", "volume": 500}, {"name": "B", "volume": "loud"},
            {"name": "C", "id": "z" * 65, "volume": -4},
        ]}})
        assert cfg.owntone.default_outputs == (
            c.DefaultOutput("", "A", 100),
            c.DefaultOutput("", "B", 22),
            c.DefaultOutput("", "C", 0),
        )

    def test_repeated_key_dropped(self):
        cfg = c.parse_config({"owntone": {"default_outputs": [
            {"id": "a1", "name": "Lounge"}, {"id": "a1", "name": "Renamed"},
            {"name": "Kitchen"}, {"name": "Kitchen"},
        ]}})
        assert [m.key for m in cfg.owntone.default_outputs] == ["a1", "name:Kitchen"]

    def test_set_is_capped(self):
        cfg = c.parse_config({"owntone": {"default_outputs": [
            {"name": f"S{i}"} for i in range(40)]}})
        assert len(cfg.owntone.default_outputs) == c.DEFAULT_OUTPUTS_MAX

    def test_empty_list_is_an_empty_set_despite_legacy_name(self):
        cfg = c.parse_config({"owntone": {"output_name": "Old", "default_outputs": []}})
        assert cfg.owntone.default_outputs == ()

    @pytest.mark.parametrize("raw,expected", [
        ({"default_outputs": [{"name": "A"}]}, True),
        ({"default_outputs": [{"name": " "}]}, False),
        ({"default_outputs": []}, False),
        ({"default_outputs": [], "output_name": "Old"}, False),
        ({"output_name": "Old"}, True),
        ({"output_name": " "}, False),
        ({}, False),
        (None, False),
    ])
    def test_has_default_output(self, raw, expected):
        assert c.has_default_output(raw) is expected


# ---------------------------------------------------------------------------
# Config/state separation — PIN in state only
# ---------------------------------------------------------------------------

class TestPinSeparation:
    def test_pin_read_from_state_file(self, tmp_path):
        sp = tmp_path / "state.json"
        sp.write_text('{"auth": {"pin_override": "1234"}}')
        pin, present = c.read_pin_override(str(sp))
        assert present is True
        assert pin == "1234"

    def test_pin_absent_returns_none_false(self, tmp_path):
        sp = tmp_path / "state.json"
        sp.write_text('{}')
        pin, present = c.read_pin_override(str(sp))
        assert present is False
        assert pin is None

    def test_write_pin_override_preserves_other_state_keys(self, tmp_path):
        sp = tmp_path / "state.json"
        sp.write_text('{"other": "value"}')
        c.write_pin_override(str(sp), "5678")
        data = json.loads(sp.read_text())
        assert data["auth"]["pin_override"] == "5678"
        assert data["other"] == "value"

    def test_malformed_state_does_not_mutate_config_dict(self, tmp_path):
        sp = tmp_path / "state.json"
        sp.write_text("[1,2,3]")  # non-object root
        pin, present = c.read_pin_override(str(sp))
        assert present is False


# ---------------------------------------------------------------------------
# is_valid_monitor_device_id
# ---------------------------------------------------------------------------

class TestMonitorDeviceId:
    @pytest.mark.parametrize("dev", [
        "hw:0,0", "hw:1,0", "hw:10,2",
        "hw:CARD=Device,DEV=0",
        "hw:card=MyCard,DEV=1",
    ])
    def test_valid_forms_accepted(self, dev):
        assert c.is_valid_monitor_device_id(dev) is True

    @pytest.mark.parametrize("dev", [
        "", "hw:", "hw:0", "hw:a,b",
        "plughw:0,0", "/dev/snd",
        "hw:0,0;rm -rf /", "hw: 0,0",
    ])
    def test_invalid_forms_rejected(self, dev):
        assert c.is_valid_monitor_device_id(dev) is False

    def test_whitespace_rejected(self):
        assert c.is_valid_monitor_device_id("hw:0, 0") is False


# ---------------------------------------------------------------------------
# mark_configured / unconfigured
# ---------------------------------------------------------------------------

class TestUnconfigured:
    def _minimal_config(self, tmp_path) -> Path:
        p = tmp_path / "cfg.json"
        p.write_text(json.dumps({
            "general": {"fifo_path": "/tmp/autostream.fifo"},
            "audio1": {"capture_device": "hw:0,0"},
            "owntone": {"output_name": "My Speaker"},
        }))
        return p

    def test_missing_file_is_unconfigured(self, tmp_path):
        assert c.unconfigured(str(tmp_path / "absent.json")) is True

    def test_valid_config_is_not_unconfigured(self, tmp_path):
        p = self._minimal_config(tmp_path)
        assert c.unconfigured(str(p)) is False

    def test_missing_output_name_is_unconfigured(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text(json.dumps({
            "general": {"fifo_path": "/tmp/x.fifo"},
            "audio1": {"capture_device": "hw:0,0"},
            "owntone": {},
        }))
        assert c.unconfigured(str(p)) is True

    def test_invalid_capture_device_is_unconfigured(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text(json.dumps({
            "general": {"fifo_path": "/tmp/x.fifo"},
            "audio1": {"capture_device": "default"},
            "owntone": {"output_name": "X"},
        }))
        assert c.unconfigured(str(p)) is True

    def test_default_outputs_without_output_name_is_not_unconfigured(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text(json.dumps({
            "general": {"fifo_path": "/tmp/x.fifo"},
            "audio1": {"capture_device": "hw:0,0"},
            "owntone": {"default_outputs": [{"id": "a1", "name": "Lounge", "volume": 20}]},
        }))
        assert c.unconfigured(str(p)) is False

    def test_empty_default_outputs_is_unconfigured(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text(json.dumps({
            "general": {"fifo_path": "/tmp/x.fifo"},
            "audio1": {"capture_device": "hw:0,0"},
            "owntone": {"default_outputs": []},
        }))
        assert c.unconfigured(str(p)) is True

    def test_mark_configured_overrides_result(self, tmp_path):
        p = self._minimal_config(tmp_path)
        c.mark_configured(str(p))
        assert c.unconfigured(str(p)) is False

    def test_empty_file_is_unconfigured(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text("")
        assert c.unconfigured(str(p)) is True

    def test_audio1_disabled_with_no_device_is_not_unconfigured(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text(json.dumps({
            "general": {"fifo_path": "/tmp/x.fifo"},
            "audio1": {"enabled": False},
            "owntone": {"output_name": "My Speaker"},
        }))
        assert c.unconfigured(str(p)) is False

    def test_audio1_disabled_with_invalid_device_is_not_unconfigured(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text(json.dumps({
            "general": {"fifo_path": "/tmp/x.fifo"},
            "audio1": {"enabled": False, "capture_device": "default"},
            "owntone": {"output_name": "My Speaker"},
        }))
        assert c.unconfigured(str(p)) is False

    def test_audio1_enabled_explicit_true_with_invalid_device_is_unconfigured(self, tmp_path):
        p = tmp_path / "cfg.json"
        p.write_text(json.dumps({
            "general": {"fifo_path": "/tmp/x.fifo"},
            "audio1": {"enabled": True, "capture_device": "default"},
            "owntone": {"output_name": "My Speaker"},
        }))
        assert c.unconfigured(str(p)) is True


# ---------------------------------------------------------------------------
# load_and_parse
# ---------------------------------------------------------------------------

class TestLoadAndParse:
    def test_combines_config_and_state(self, tmp_path):
        cp = tmp_path / "cfg.json"
        sp = tmp_path / "state.json"
        cp.write_text(json.dumps({
            "general": {"fifo_path": "/tmp/x.fifo", "log_level": "debug"},
            "owntone": {"base_url": "http://localhost:3689"},
        }))
        sp.write_text(json.dumps({
            "owntone": {"known_outputs": {"abc": "Speaker"}}
        }))
        cfg = c.load_and_parse(str(cp), str(sp))
        assert cfg.general.log_level == "debug"
        assert cfg.owntone.known_outputs["abc"] == "Speaker"

    def test_missing_state_path_is_ignored(self, tmp_path):
        cp = tmp_path / "cfg.json"
        cp.write_text("{}")
        cfg = c.load_and_parse(str(cp))
        assert cfg.owntone.known_outputs == {}

    def test_malformed_config_raises(self, tmp_path):
        cp = tmp_path / "cfg.json"
        cp.write_text("{bad}")
        with pytest.raises(ValueError):
            c.load_and_parse(str(cp))


# ---------------------------------------------------------------------------
# autostream_playback_stats re-exports
# ---------------------------------------------------------------------------

class TestPlaybackStatsReexports:
    def test_reexported_objects_are_the_same_as_config(self):
        import autostream_playback_stats as ps
        assert ps.TURNTABLE_SILENCE_THRESHOLD_DBFS is c.TURNTABLE_SILENCE_THRESHOLD_DBFS
        assert ps.LINE_LEVEL_SILENCE_THRESHOLD_DBFS is c.LINE_LEVEL_SILENCE_THRESHOLD_DBFS
        assert ps.suggested_silence_threshold_dbfs is c.suggested_silence_threshold_dbfs


class TestHissReductionParse:
    @staticmethod
    def _section(section, key="audio1"):
        return getattr(c.parse_config({key: section}), key)

    def test_absent_keys_are_off_at_fifty_on_every_input(self):
        cfg = c.parse_config({})
        for a in (cfg.audio1, cfg.audio2, cfg.audio3):
            assert a.hiss_reduction is False
            assert a.hiss_strength == 50

    @pytest.mark.parametrize("key", ["audio1", "audio2", "audio3"])
    def test_each_input_is_read_separately(self, key):
        cfg = c.parse_config({key: {"hiss_reduction": True, "hiss_strength": 80}})
        mine = getattr(cfg, key)
        assert mine.hiss_reduction is True and mine.hiss_strength == 80
        for other in {"audio1", "audio2", "audio3"} - {key}:
            assert getattr(cfg, other).hiss_reduction is False
            assert getattr(cfg, other).hiss_strength == 50

    def test_out_of_range_is_clamped(self):
        assert self._section({"hiss_strength": -5}).hiss_strength == 0
        assert self._section({"hiss_strength": 250}).hiss_strength == 100

    def test_a_float_is_rounded(self):
        assert self._section({"hiss_strength": 33.6}).hiss_strength == 34

    @pytest.mark.parametrize("value", [True, False, None, "strong", float("nan")])
    def test_unusable_values_give_the_default(self, value):
        assert self._section({"hiss_strength": value}).hiss_strength == 50
