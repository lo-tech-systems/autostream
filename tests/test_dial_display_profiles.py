"""Tests for dial_display_profiles.py — the display profile table.

Covers: table integrity (unique keys, catalogue coverage, key/dims naming
convention), the default profile reproducing today's shipped panel exactly,
and that the module never pulls in a hardware library — dial_config.py will
import this module unconditionally at process start, before the display
stack's ImportError isolation, so a hardware import here would defeat the
degrade-to-noop invariant (see dial_display_adafruit.py and dial_display.py).
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
_DIAL = str(REPO_ROOT / "dial")
if _DIAL not in sys.path:
    sys.path.insert(0, _DIAL)

import dial_display_profiles as ddp

_KNOWN_DRIVER_TAGS = {"st7735s", "st7789", "ili9341"}


# ---------------------------------------------------------------------------
# Table integrity
# ---------------------------------------------------------------------------

class TestProfileTableIntegrity:
    def test_keys_match_dict_keys(self):
        for key, profile in ddp.DISPLAY_PROFILES.items():
            assert profile.key == key

    def test_catalogue_covers_every_key(self):
        catalogue_keys = {entry["key"] for entry in ddp.list_profiles()}
        assert catalogue_keys == set(ddp.DISPLAY_PROFILES.keys())

    def test_labels_non_empty(self):
        for profile in ddp.DISPLAY_PROFILES.values():
            assert profile.label

    def test_dims_positive(self):
        for profile in ddp.DISPLAY_PROFILES.values():
            assert profile.width > 0
            assert profile.height > 0

    def test_driver_tag_known(self):
        for profile in ddp.DISPLAY_PROFILES.values():
            if profile.surface == "kiosk":
                continue
            assert profile.driver_tag in _KNOWN_DRIVER_TAGS

    def test_default_profile_key_present(self):
        assert ddp.DEFAULT_PROFILE_KEY in ddp.DISPLAY_PROFILES

    def test_key_naming_convention_matches_panel_dims(self):
        """Key must end with "<width>x<height>" in landscape WIDTHxHEIGHT
        order — the logical/compose dims, not necessarily the datasheet
        label's orientation."""
        for profile in ddp.DISPLAY_PROFILES.values():
            if profile.surface == "kiosk":
                continue
            assert profile.key.endswith(f"{profile.width}x{profile.height}")

    def test_get_profile_returns_the_table_entry(self):
        for key, profile in ddp.DISPLAY_PROFILES.items():
            assert ddp.get_profile(key) is profile

    def test_get_profile_unknown_key_raises(self):
        with pytest.raises(ddp.UnknownDisplayProfileError):
            ddp.get_profile("does-not-exist")


# ---------------------------------------------------------------------------
# Default profile reproduces today's shipped panel exactly
# ---------------------------------------------------------------------------

class TestDefaultProfile:
    def test_default_profile_matches_current_shipped_panel(self):
        profile = ddp.get_profile(ddp.DEFAULT_PROFILE_KEY)
        assert profile.width == 160
        assert profile.height == 128
        assert profile.x_offset == 0
        assert profile.y_offset == 0
        assert profile.rotation == 0
        assert profile.spi_speeds == (("standard", 16_000_000),)
        assert profile.driver_tag == "st7735s"
        assert profile.rotation_mechanism == "init_table"

    def test_init_table_profiles_only_use_supported_rotations(self):
        """An init_table panel scans in a fixed orientation, so only 0 and 180
        are meaningful — 90/270 would address the row register beyond its
        range and mangle the image rather than rotating it. Nothing enforces
        this at construction, so guard the table itself.
        """
        for profile in ddp.DISPLAY_PROFILES.values():
            if profile.rotation_mechanism == "init_table":
                assert profile.rotation in (0, 180), (
                    f"{profile.key}: rotation {profile.rotation} is not "
                    "addressable on an init_table panel"
                )

    def test_default_profile_backend_name(self):
        profile = ddp.get_profile(ddp.DEFAULT_PROFILE_KEY)
        assert ddp.backend_name_for(profile) == "adafruit_st7735s"

    def test_default_profile_key(self):
        assert ddp.DEFAULT_PROFILE_KEY == "st7735s_160x128"


# ---------------------------------------------------------------------------
# Physical-size defaults and derivation
# ---------------------------------------------------------------------------

_EXPECTED_DEFAULT_INCHES = {
    "st7735s_160x128": 1.8,
    "st7735s_128x128": 1.44,
    "st7789_240x240": 1.3,
    "st7789_320x240": 2.8,
    "ili9341_320x240": 2.8,
}

# mm_per_px_for_size(default diagonal, width, height), computed by hand
# from diagonal_mm / hypot(width, height).
_EXPECTED_MM_PER_PX = {
    "st7735s_160x128": 0.2231,
    "st7735s_128x128": 0.2021,
    "st7789_240x240": 0.0973,
    "st7789_320x240": 0.1778,
    "ili9341_320x240": 0.1778,
}


class TestPhysicalSizeDefaults:
    def test_every_profile_sets_a_positive_default(self):
        for profile in ddp.DISPLAY_PROFILES.values():
            assert profile.default_diagonal_inches > 0

    def test_confirmed_default_diagonals(self):
        for key, inches in _EXPECTED_DEFAULT_INCHES.items():
            assert ddp.DISPLAY_PROFILES[key].default_diagonal_inches == inches

    def test_mm_per_px_for_matches_confirmed_table(self):
        for key, expected in _EXPECTED_MM_PER_PX.items():
            profile = ddp.DISPLAY_PROFILES[key]
            actual = ddp.mm_per_px_for_size(profile.default_diagonal_inches, profile.width, profile.height)
            assert actual == pytest.approx(expected, abs=1e-4)

    def test_mm_per_px_for_scales_with_diagonal(self):
        profile = ddp.get_profile(ddp.DEFAULT_PROFILE_KEY)
        small = ddp.mm_per_px_for_size(1.0, profile.width, profile.height)
        large = ddp.mm_per_px_for_size(2.0, profile.width, profile.height)
        assert large == pytest.approx(small * 2, rel=1e-9)

    def test_mm_per_px_for_profile_uses_the_native_size(self):
        for key, expected in _EXPECTED_MM_PER_PX.items():
            assert ddp.mm_per_px_for_profile(ddp.DISPLAY_PROFILES[key]) == pytest.approx(expected, abs=1e-4)

    def test_list_profiles_entry_shape(self):
        for entry in ddp.list_profiles():
            assert set(entry.keys()) == {"key", "text", "layouts", "default_layout", "spi_speeds"}


# ---------------------------------------------------------------------------
# No hardware import, ever
# ---------------------------------------------------------------------------

class TestNoHardwareImport:
    def test_importing_profiles_does_not_pull_in_hardware_modules(self):
        """Stronger than a source-text check: actually import the module in
        a fresh subprocess and inspect sys.modules afterwards."""
        script = (
            "import sys; "
            f"sys.path.insert(0, {_DIAL!r}); "
            "import dial_display_profiles; "
            "hw = {'board', 'busio', 'digitalio', 'adafruit_rgb_display'}; "
            "hit = hw & set(sys.modules); "
            "print(','.join(sorted(hit)))"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True, text=True, timeout=30,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == ""

    def test_source_has_no_hardware_import_statements(self):
        """The docstring is allowed to mention these names in prose; only
        actual import statements are disallowed."""
        source_path = Path(_DIAL) / "dial_display_profiles.py"
        for line in source_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            assert not stripped.startswith("import board")
            assert not stripped.startswith("import busio")
            assert not stripped.startswith("import digitalio")
            assert not stripped.startswith("from adafruit_rgb_display")
            assert not stripped.startswith("import adafruit_rgb_display")


# ---------------------------------------------------------------------------
# Layout size: which named sizes each profile offers, and the PanelLayout
# every configuration resolves to.
# ---------------------------------------------------------------------------

from dial_layout_metrics import metrics_for  # noqa: E402


class _FakeDisplayCfg:
    """A DialDisplayConfig-shaped stand-in: panel_layout_for() reads its
    argument by attribute only, so a plain namespace exercises it without
    importing dial_config (which itself imports this module)."""

    def __init__(self, screen_type, screen_layout=None):
        self.screen_type = screen_type
        self.screen_layout = screen_layout


# The layouts each screen type offers (menu order) and its default.
_OFFERED = {
    "st7735s_160x128": (("tiny",), "tiny"),
    "st7735s_128x128": (("tiny",), "tiny"),
    "st7789_240x240": (("tiny",), "tiny"),
    "st7789_320x240": (("tiny", "small", "medium", "large"), "medium"),
    "ili9341_320x240": (("tiny", "small", "medium", "large"), "medium"),
    "hd_kiosk": ((), None),
}


class TestOfferedLayouts:
    @pytest.mark.parametrize("key", sorted(_OFFERED))
    def test_the_offered_table(self, key):
        layouts, default = _OFFERED[key]
        profile = ddp.get_profile(key)
        assert profile.layouts == layouts
        if layouts:
            assert profile.default_layout == default
            assert profile.default_layout in profile.layouts

    def test_options_carry_the_menu_text_in_order(self):
        options = ddp.layout_options(ddp.get_profile("ili9341_320x240"))
        assert options == [
            {"key": "tiny", "text": "Tiny"}, {"key": "small", "text": "Small"},
            {"key": "medium", "text": "Medium"}, {"key": "large", "text": "Large"},
        ]

    def test_a_kiosk_offers_nothing(self):
        assert ddp.layout_options(ddp.get_profile("hd_kiosk")) == []

    def test_list_profiles_publishes_the_menu_and_default(self):
        by_key = {entry["key"]: entry for entry in ddp.list_profiles()}
        for key, (layouts, default) in _OFFERED.items():
            assert [o["key"] for o in by_key[key]["layouts"]] == list(layouts)
            assert by_key[key]["default_layout"] == default

    def test_no_diagonal_is_published(self):
        assert all("default_inches" not in entry for entry in ddp.list_profiles())


class TestEffectiveLayout:
    def test_an_offered_layout_is_kept(self):
        assert ddp.effective_layout(ddp.get_profile("ili9341_320x240"), "large") == "large"

    @pytest.mark.parametrize("asked", [None, "huge", "large"])
    def test_anything_else_is_the_profiles_default(self, asked):
        # "large" is not offered on a square panel.
        assert ddp.effective_layout(ddp.get_profile("st7789_240x240"), asked) == "tiny"
        assert ddp.effective_layout(ddp.get_profile("ili9341_320x240"), None) == "medium"


class TestPanelLayoutFor:
    def test_default_layout_at_the_native_size(self):
        ctx = ddp.panel_layout_for(_FakeDisplayCfg("ili9341_320x240"))
        assert (ctx.width, ctx.height) == (320, 240)
        assert ctx.mm_per_px == pytest.approx(0.1778, abs=1e-4)
        assert ctx.layout == "medium"

    def test_a_chosen_layout_is_carried(self):
        ctx = ddp.panel_layout_for(_FakeDisplayCfg("ili9341_320x240", "small"))
        assert ctx.layout == "small"
        assert (ctx.width, ctx.height) == (320, 240)

    def test_density_is_the_profiles_own(self):
        ctx = ddp.panel_layout_for(_FakeDisplayCfg("st7735s_160x128"))
        assert ctx.mm_per_px == pytest.approx(0.2231, abs=1e-4)
        assert ctx.layout == "tiny"

    def test_unknown_screen_type_falls_back_to_default_profile(self):
        ctx = ddp.panel_layout_for(_FakeDisplayCfg("does-not-exist"))
        default = ddp.get_profile(ddp.DEFAULT_PROFILE_KEY)
        assert (ctx.width, ctx.height) == (default.width, default.height)
        assert ctx.layout == default.default_layout

    def test_a_layout_the_type_does_not_offer_resolves_to_its_default(self):
        ctx = ddp.panel_layout_for(_FakeDisplayCfg("st7789_240x240", "large"))
        assert ctx.layout == "tiny"

    def test_a_kiosk_still_resolves_a_drawable_layout(self):
        ctx = ddp.panel_layout_for(_FakeDisplayCfg("hd_kiosk"))
        assert metrics_for(ctx.width, ctx.height, ctx.layout, ctx.mm_per_px).content_tier == "large"

    def test_missing_layout_attribute_behaves_as_none(self):
        class _NoLayoutAttr:
            screen_type = "ili9341_320x240"

        assert ddp.panel_layout_for(_NoLayoutAttr()).layout == "medium"

    @pytest.mark.parametrize("key", [k for k in _OFFERED if _OFFERED[k][0]])
    def test_every_offered_layout_can_be_drawn(self, key):
        """metrics_for() raises for a layout a panel cannot draw, and
        validation is what keeps that unreachable: every offered layout must
        therefore resolve."""
        profile = ddp.get_profile(key)
        for layout in profile.layouts:
            ctx = ddp.panel_layout_for(_FakeDisplayCfg(key, layout))
            metrics_for(ctx.width, ctx.height, ctx.layout, ctx.mm_per_px)


# Metrics at every layout the 2.8 inch and 1.8 inch panels offer: tier,
# band_h, rows_per_page, row_h and touch_min_px.
_LAYOUT_METRICS_TABLE = [
    # (screen_type, layout, tier, band_h, rows, row_h, touch_min_px)
    ("ili9341_320x240", "tiny", "compact", 60, 2, 60, 45),
    ("ili9341_320x240", "small", "rich", 60, 3, 55, 45),
    ("ili9341_320x240", "medium", "rich", 48, 4, 44, 45),
    ("ili9341_320x240", "large", "rich", 40, 5, 37, 45),
    ("st7789_320x240", "medium", "rich", 48, 4, 44, 45),
    ("st7735s_160x128", "tiny", "compact", 32, 2, 32, 36),
    ("st7735s_128x128", "tiny", "compact", 32, 2, 32, 40),
    ("st7789_240x240", "tiny", "compact", 60, 2, 60, 83),
]


class TestMetricsAtOfferedLayouts:
    @pytest.mark.parametrize("screen_type,layout,tier,band_h,rows,row_h,touch_min_px", _LAYOUT_METRICS_TABLE)
    def test_pinned_metrics(self, screen_type, layout, tier, band_h, rows, row_h, touch_min_px):
        ctx = ddp.panel_layout_for(_FakeDisplayCfg(screen_type, layout))
        metrics = metrics_for(ctx.width, ctx.height, ctx.layout, ctx.mm_per_px)
        assert metrics.content_tier == tier
        assert metrics.band_h == band_h
        assert metrics.rows_per_page == rows
        assert metrics.row_h == row_h
        assert metrics.touch_min_px == touch_min_px


class TestSurface:
    def test_every_existing_profile_is_spi(self):
        for key, profile in ddp.DISPLAY_PROFILES.items():
            if key != "hd_kiosk":
                assert profile.surface == "spi"

    def test_default_surface_is_spi(self):
        profile = ddp.DisplayProfile(
            key="k", label="l", driver_tag="st7735s", width=1, height=1,
        )
        assert profile.surface == "spi"

    def test_hd_kiosk_row(self):
        profile = ddp.get_profile("hd_kiosk")
        assert profile.surface == "kiosk"
        assert profile.driver_tag == "none"
        assert (profile.width, profile.height) == (800, 480)
        assert profile.default_diagonal_inches == 5.0

    def test_hd_kiosk_is_listed_in_the_catalogue(self):
        assert "hd_kiosk" in {entry["key"] for entry in ddp.list_profiles()}

    def test_get_profile_or_default(self):
        assert ddp.get_profile_or_default("hd_kiosk").surface == "kiosk"
        assert ddp.get_profile_or_default("nope").key == ddp.DEFAULT_PROFILE_KEY
        assert ddp.get_profile_or_default(None).key == ddp.DEFAULT_PROFILE_KEY

    def test_no_spi_driver_module_exists_for_the_kiosk_tag(self):
        import dial_display_adafruit as dda
        assert ddp.get_profile("hd_kiosk").driver_tag not in dda._DRIVER_MODULES


# ---------------------------------------------------------------------------
# Display speed: the SPI clocks each profile offers and how one is resolved.
# ---------------------------------------------------------------------------

_SPEEDS = {
    "st7735s_160x128": (("standard", 16_000_000),),
    "st7735s_128x128": (("standard", 16_000_000),),
    "st7789_240x240": (("standard", 32_000_000),),
    "st7789_320x240": (("standard", 32_000_000),),
    "ili9341_320x240": (("standard", 32_000_000), ("fast", 50_000_000), ("faster", 66_666_667)),
    "hd_kiosk": (),
}


class TestSpiSpeeds:
    @pytest.mark.parametrize("key", sorted(_SPEEDS))
    def test_the_offered_table(self, key):
        assert ddp.get_profile(key).spi_speeds == _SPEEDS[key]

    def test_every_spi_profile_offers_standard_first(self):
        for profile in ddp.DISPLAY_PROFILES.values():
            if profile.surface == "spi":
                assert profile.spi_speeds[0][0] == "standard"

    def test_options_carry_the_menu_text_in_order(self):
        assert ddp.spi_speed_options(ddp.get_profile("ili9341_320x240")) == [
            {"key": "standard", "text": "Standard"}, {"key": "fast", "text": "Fast (50 MHz)"},
            {"key": "faster", "text": "Faster (66.7 MHz)"},
        ]

    def test_a_kiosk_offers_nothing(self):
        assert ddp.spi_speed_options(ddp.get_profile("hd_kiosk")) == []

    def test_list_profiles_publishes_the_menu(self):
        by_key = {entry["key"]: entry for entry in ddp.list_profiles()}
        for key, speeds in _SPEEDS.items():
            assert [o["key"] for o in by_key[key]["spi_speeds"]] == [k for k, _ in speeds]

    @pytest.mark.parametrize("asked,expected", [
        (None, "standard"), ("fast", "fast"), ("faster", "faster"), ("turbo", "standard"),
    ])
    def test_effective_speed_on_the_ili9341(self, asked, expected):
        assert ddp.effective_spi_speed(ddp.get_profile("ili9341_320x240"), asked) == expected

    def test_a_speed_the_type_does_not_offer_is_standard(self):
        assert ddp.effective_spi_speed(ddp.get_profile("st7789_240x240"), "faster") == "standard"

    def test_a_kiosk_has_no_effective_speed(self):
        assert ddp.effective_spi_speed(ddp.get_profile("hd_kiosk"), "fast") is None

    @pytest.mark.parametrize("asked,hz", [
        (None, 32_000_000), ("fast", 50_000_000), ("faster", 66_666_667), ("turbo", 32_000_000),
    ])
    def test_the_clock_in_hz(self, asked, hz):
        assert ddp.spi_speed_hz(ddp.get_profile("ili9341_320x240"), asked) == hz
