"""Tests for dial_display_adafruit.py — ST7735S backend with mocked hardware.

Covers: no hardware imports at module level, lazy import inside open(),
non-fatal open failure when the Adafruit package or board pins are absent,
correct construction of the fixed v1 wiring profile, and backlight on/off
lifecycle. No physical display or Pi hardware is required — all hardware
modules are mocked via sys.modules injection.
"""
from __future__ import annotations

import sys
import types
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

Image = pytest.importorskip("PIL.Image", reason="Pillow not installed")

REPO_ROOT = Path(__file__).parent.parent
_DIAL = str(REPO_ROOT / "dial")
if _DIAL not in sys.path:
    sys.path.insert(0, _DIAL)

# Import numpy once here, at module load, BEFORE any patch.dict(sys.modules,
# ...) block runs. Those blocks restore sys.modules to its prior contents on
# exit, so if the first numpy import in the process happened inside one (via
# a backend display() call reaching _pack_rgb565), numpy would be evicted on
# exit and the next import would try to re-initialise its C extension —
# failing with "cannot load module more than once per process" and taking
# every later numpy-dependent test with it. Seeding it here keeps it present
# for the whole session; None simply means numpy is not installed.
try:  # noqa: SIM105
    import numpy as _numpy_preloaded  # noqa: F401
except ImportError:
    _numpy_preloaded = None

import dial_display_adafruit as dda
import dial_display_backend
import dial_display_palette
import dial_spi_bus
from dial_display_adafruit import AdafruitDisplayBackend
from dial_display_profiles import DEFAULT_PROFILE_KEY, DISPLAY_PROFILES, get_profile


def _default_backend():
    return AdafruitDisplayBackend(get_profile(DEFAULT_PROFILE_KEY))


@pytest.fixture(autouse=True)
def _reset_shared_spi_bus():
    """dial_spi_bus.get_bus(spec) is a process-wide singleton per bus — reset
    it around every test in this module so one test's fake bus doesn't leak
    into the next (mirrors _install_fake_hardware_modules()'s per-test module
    fakes)."""
    dial_spi_bus._reset_for_tests()
    yield
    dial_spi_bus._reset_for_tests()


# ---------------------------------------------------------------------------
# Module-level import discipline
# ---------------------------------------------------------------------------

class TestNoModuleLevelHardwareImports:
    def test_source_has_no_top_level_hardware_imports(self):
        source_path = Path(_DIAL) / "dial_display_adafruit.py"
        text = source_path.read_text(encoding="utf-8")
        # Only the open() method body (indented) may import these.
        for line in text.splitlines():
            if line.startswith("import board") or line.startswith("import busio") \
               or line.startswith("import digitalio") \
               or line.startswith("from adafruit_rgb_display"):
                pytest.fail(f"hardware import found at module level: {line!r}")

    def test_instantiation_does_not_touch_hardware(self):
        """Constructing the backend must not import or touch any hardware module."""
        _default_backend()  # must not raise even without board/adafruit_rgb_display installed

    def test_open_failure_is_non_fatal_when_adafruit_absent(self):
        backend = _default_backend()
        with pytest.raises(Exception):
            backend.open()  # raises because 'board' is not installed in this env

    def test_backend_not_imported_when_fitted_false(self):
        """create_dial_display() must not require adafruit_rgb_display when fitted is False."""
        import dial_display

        cfg = MagicMock()
        cfg.display = MagicMock(fitted=False)
        cfg.uuid = "uuid"
        from dial_core import DialCore
        display = dial_display.create_dial_display(cfg, DialCore("uuid"))
        display.start()
        display.stop()  # must not raise even though Adafruit modules are absent


# ---------------------------------------------------------------------------
# Mocked-hardware backend behavior
# ---------------------------------------------------------------------------

def _install_fake_hardware_modules():
    """Inject fake board/busio/digitalio/adafruit_rgb_display modules."""
    board = types.ModuleType("board")
    for name in ("GPIO8", "GPIO9", "GPIO10", "GPIO11", "GPIO18", "GPIO24", "GPIO25"):
        setattr(board, name, name)

    busio = types.ModuleType("busio")
    spi_mock = MagicMock(name="SPI")
    busio.SPI = MagicMock(return_value=spi_mock)

    digitalio = types.ModuleType("digitalio")
    digitalio.DigitalInOut = MagicMock(side_effect=lambda pin: MagicMock(name=f"DigitalInOut({pin})"))

    adafruit_rgb_display = types.ModuleType("adafruit_rgb_display")
    st7735_mod = types.ModuleType("adafruit_rgb_display.st7735")
    fake_display = MagicMock(name="ST7735S_instance")
    st7735_mod.ST7735S = MagicMock(return_value=fake_display)
    adafruit_rgb_display.st7735 = st7735_mod

    modules = {
        "board": board,
        "busio": busio,
        "digitalio": digitalio,
        "adafruit_rgb_display": adafruit_rgb_display,
        "adafruit_rgb_display.st7735": st7735_mod,
    }
    return modules, busio.SPI, digitalio.DigitalInOut, st7735_mod.ST7735S, fake_display


def _install_fake_hardware_modules_with_alt_board_names():
    modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
        _install_fake_hardware_modules()
    )
    board = types.ModuleType("board")
    board.SCLK = "SCLK"
    board.MOSI = "MOSI"
    board.MISO = "MISO"
    board.CE0 = "CE0"
    board.D18 = "D18"
    board.D24 = "D24"
    board.D25 = "D25"
    modules["board"] = board
    return modules, spi_ctor, dio_ctor, st7735_ctor, fake_display


def _pushed_frame(fake_display, width, height):
    """Return the frame the backend actually pushed, as a PIL image.

    The backend has two equivalent push paths: when numpy is available it
    packs RGB565 itself and writes through the driver's _block() window
    primitive; otherwise it hands a PIL image to the driver's image().
    These tests care about the PIXELS that reached the panel, not which
    path carried them, so resolve whichever was used. Without this a test
    silently passes on a machine with no numpy and fails on one with it.
    """
    if fake_display._block.call_args is not None:
        args, _ = fake_display._block.call_args
        x0, y0, x1, y1, packed = args
        assert (x0, y0, x1, y1) == (0, 0, width - 1, height - 1)
        img = Image.new("RGB", (width, height))
        px = img.load()
        for i in range(width * height):
            hi, lo = packed[2 * i], packed[2 * i + 1]
            v = (hi << 8) | lo
            # Expand 565 back to 888 the same way the panel would.
            r = ((v >> 11) & 0x1F) << 3
            g = ((v >> 5) & 0x3F) << 2
            b = (v & 0x1F) << 3
            px[i % width, i // width] = (r, g, b)
        return img
    args, _ = fake_display.image.call_args
    return args[0]


class TestMockedHardwareBackend:
    def test_open_constructs_st7735s_with_fixed_profile(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()

        assert st7735_ctor.call_count == 1
        args, kwargs = st7735_ctor.call_args
        # Landscape dimensions with rotation=0 — the ST7735S driver's MADCTL
        # init already scans landscape, so frames are sent unrotated as one
        # full-screen write. This panel has no GRAM offsets (confirmed on
        # hardware).
        assert kwargs["width"] == 160
        assert kwargs["height"] == 128
        assert kwargs["baudrate"] == 16_000_000
        assert kwargs["polarity"] == 0
        assert kwargs["phase"] == 0
        assert kwargs["rotation"] == 0
        assert kwargs["bl"] is not None
        assert kwargs["x_offset"] == 0
        assert kwargs["y_offset"] == 0
        assert "rst" in kwargs

    def test_open_accepts_blinka_alt_board_pin_names(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules_with_alt_board_names()
        )
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()

        spi_ctor.assert_called_once_with(clock="SCLK", MOSI="MOSI", MISO="MISO")
        dio_ctor.assert_any_call("CE0")
        dio_ctor.assert_any_call("D25")
        dio_ctor.assert_any_call("D24")
        assert st7735_ctor.call_count == 1

    def test_open_passes_backlight_to_display_driver(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
        dio_ctor.assert_any_call("GPIO18")
        args, kwargs = st7735_ctor.call_args
        assert kwargs["bl"] is backend._backlight

    def test_close_turns_backlight_off_and_deinits(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
            backlight = backend._backlight
            backend.close()
        assert backlight.value is False
        backlight.deinit.assert_called_once()

    def test_display_calls_underlying_image_method(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
            sentinel_image = object()
            backend.display(sentinel_image)
        fake_display.image.assert_called_once_with(sentinel_image)

    def test_clear_calls_underlying_fill(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
            backend.clear()
        frame = _pushed_frame(fake_display, 160, 128)
        assert frame.size == (160, 128)
        # 565 quantisation keeps each channel within one step of the source.
        r, g, b = frame.getpixel((0, 0))
        assert abs(r - 14) <= 8 and abs(g - 40) <= 4 and abs(b - 65) <= 8

    def test_display_adapts_portrait_image_to_landscape_panel(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        source = Image.new("RGB", (128, 160), (255, 0, 0))
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
            backend.display(source)

        out = _pushed_frame(fake_display, 160, 128)
        assert out.size == (160, 128)
        r, g, b = out.getpixel((0, 0))
        assert abs(r - 14) <= 8 and abs(g - 40) <= 4 and abs(b - 65) <= 8

    def test_display_before_open_is_noop(self):
        backend = _default_backend()
        backend.display(object())  # must not raise

    def test_clear_before_open_is_noop(self):
        backend = _default_backend()
        backend.clear()  # must not raise

    def test_backlight_setup_failure_names_pin(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )

        def fake_digital_in_out(pin):
            if pin == "GPIO18":
                raise RuntimeError("GPIO busy")
            return MagicMock(name=f"DigitalInOut({pin})")

        modules["digitalio"].DigitalInOut = MagicMock(side_effect=fake_digital_in_out)
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            with pytest.raises(RuntimeError, match="GPIO18 backlight"):
                backend.open()

    def test_busy_display_pin_error_names_pin(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )

        def fake_digital_in_out(pin):
            if pin == "GPIO24":
                raise RuntimeError("GPIO busy")
            return MagicMock(name=f"DigitalInOut({pin})")

        modules["digitalio"].DigitalInOut = MagicMock(side_effect=fake_digital_in_out)
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            with pytest.raises(RuntimeError, match="GPIO24 reset"):
                backend.open()

    def test_sleep_turns_backlight_off_and_writes_true_black_frame(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
            backlight = backend._backlight
            backend.sleep()

        assert backlight.value is False
        frame = _pushed_frame(fake_display, 160, 128)
        assert frame.size == (160, 128)
        # Black survives 565 exactly, so this stays an equality check.
        assert frame.getpixel((0, 0)) == (0, 0, 0)
        assert frame.getpixel((0, 0)) != dial_display_palette.LOGO_BACKGROUND_RGB

    def test_wake_turns_backlight_on_and_renders_nothing(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
            backlight = backend._backlight
            backlight.value = False
            fake_display.image.reset_mock()
            backend.wake()

        assert backlight.value is True
        fake_display.image.assert_not_called()

    def test_sleep_before_open_is_noop(self):
        backend = _default_backend()
        backend.sleep()  # must not raise

    def test_wake_before_open_is_noop(self):
        backend = _default_backend()
        backend.wake()  # must not raise

    def test_busy_ce0_uses_hardware_chip_select(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )

        def fake_digital_in_out(pin):
            if pin == "GPIO8":
                raise RuntimeError("GPIO busy")
            return MagicMock(name=f"DigitalInOut({pin})")

        modules["digitalio"].DigitalInOut = MagicMock(side_effect=fake_digital_in_out)
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()

        args, kwargs = st7735_ctor.call_args
        assert args[2] is None


# ---------------------------------------------------------------------------
# Shared SPI bus ownership: the backend borrows the bus from dial_spi_bus
# and must never construct or dispose of it itself.
# ---------------------------------------------------------------------------

class TestSharedSpiBus:
    def test_open_obtains_bus_from_shared_owner_not_directly(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()

        # busio.SPI() is called exactly once — by dial_spi_bus.get_bus(),
        # not a second time directly by the backend.
        spi_ctor.assert_called_once_with(clock="GPIO11", MOSI="GPIO10", MISO="GPIO9")
        args, kwargs = st7735_ctor.call_args
        assert args[0] is spi_ctor.return_value

    def test_two_open_close_cycles_reuse_the_same_bus_object(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
            first_spi = backend._spi
            backend.close()

            backend.open()
            second_spi = backend._spi
            backend.close()

        assert first_spi is second_spi
        # Only ever constructed once across both cycles.
        spi_ctor.assert_called_once()

    def test_close_leaves_the_shared_bus_usable_not_deinitted(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
            bus = dial_spi_bus.get_bus(dial_spi_bus.DISPLAY_BUS)
            backend.close()

        # close() must not touch the shared bus at all.
        bus.deinit.assert_not_called()
        assert dial_spi_bus.get_bus(dial_spi_bus.DISPLAY_BUS) is bus

    def test_screen_type_swap_keeps_same_bus(self):
        """close() on one profile's backend followed by open() on a
        different profile's backend (a screen_type swap) must not tear the
        shared bus out from under it — the same bus object comes back."""
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        modules2, dio_ctor2, st7789_ctor, fake_display2 = (
            _install_fake_hardware_modules_for("st7789", "st7789", "ST7789")
        )
        # Keep the same fake busio module (and therefore the same SPI
        # constructor mock) across both fake-hardware installs so the two
        # backends observe the identical shared bus.
        modules2["busio"] = modules["busio"]

        with patch.dict(sys.modules, modules):
            old_backend = _default_backend()
            old_backend.open()
            old_spi = old_backend._spi
            old_backend.close()

        with patch.dict(sys.modules, modules2):
            new_backend = AdafruitDisplayBackend(get_profile("st7789_320x240"))
            new_backend.open()
            new_spi = new_backend._spi

        assert new_spi is old_spi
        spi_ctor.assert_called_once()

    def test_open_requests_display_bus_specifically(self):
        """The backend must ask dial_spi_bus for DISPLAY_BUS (SPI0), not
        just call get_bus() with any argument — a wrong spec here would put
        display frames on the touch controller's physical bus."""
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        with patch.dict(sys.modules, modules):
            with patch.object(
                dial_spi_bus, "get_bus", wraps=dial_spi_bus.get_bus
            ) as get_bus_spy:
                backend = _default_backend()
                backend.open()

        get_bus_spy.assert_called_once_with(dial_spi_bus.DISPLAY_BUS)


# ---------------------------------------------------------------------------
# Profile table integrity (also exercised standalone in
# test_dial_display_profiles.py — kept here too since the backend consumes it)
# ---------------------------------------------------------------------------

class TestProfileTableIntegrity:
    def test_keys_unique_and_default_present(self):
        assert len(DISPLAY_PROFILES) == len(set(DISPLAY_PROFILES.keys()))
        assert "st7735s_160x128" in DISPLAY_PROFILES

    def test_default_profile_reproduces_todays_constants(self):
        profile = get_profile("st7735s_160x128")
        assert (profile.width, profile.height) == (160, 128)
        assert (profile.x_offset, profile.y_offset) == (0, 0)
        assert profile.rotation == 0
        assert profile.spi_speeds == (("standard", 16_000_000),)


class TestZeroArgBackwardCompat:
    def test_zero_arg_backend_reports_default_dims_and_name(self):
        backend = _default_backend()
        assert backend.width == 160
        assert backend.height == 128
        assert backend.name == "adafruit_st7735s"


# ---------------------------------------------------------------------------
# Profile-driven driver dispatch (ST7789 / ILI9341)
# ---------------------------------------------------------------------------

def _install_fake_hardware_modules_for(driver_tag: str, module_name: str, class_name: str):
    """Inject fake board/busio/digitalio plus a fake driver module for
    *driver_tag*, without an st7735 module — dispatch must import only the
    module the profile names."""
    board = types.ModuleType("board")
    for name in ("GPIO8", "GPIO9", "GPIO10", "GPIO11", "GPIO18", "GPIO24", "GPIO25"):
        setattr(board, name, name)

    busio = types.ModuleType("busio")
    spi_mock = MagicMock(name="SPI")
    busio.SPI = MagicMock(return_value=spi_mock)

    digitalio = types.ModuleType("digitalio")
    digitalio.DigitalInOut = MagicMock(side_effect=lambda pin: MagicMock(name=f"DigitalInOut({pin})"))

    adafruit_rgb_display = types.ModuleType("adafruit_rgb_display")
    driver_mod = types.ModuleType(f"adafruit_rgb_display.{module_name}")
    fake_display = MagicMock(name=f"{class_name}_instance")
    setattr(driver_mod, class_name, MagicMock(return_value=fake_display))
    setattr(adafruit_rgb_display, module_name, driver_mod)

    modules = {
        "board": board,
        "busio": busio,
        "digitalio": digitalio,
        "adafruit_rgb_display": adafruit_rgb_display,
        f"adafruit_rgb_display.{module_name}": driver_mod,
    }
    return modules, digitalio.DigitalInOut, getattr(driver_mod, class_name), fake_display


class TestProfileDrivenDriverDispatch:
    def test_st7789_profile_constructs_st7789_with_profile_dims(self):
        profile = get_profile("st7789_320x240")
        modules, dio_ctor, st7789_ctor, fake_display = (
            _install_fake_hardware_modules_for("st7789", "st7789", "ST7789")
        )
        with patch.dict(sys.modules, modules):
            backend = AdafruitDisplayBackend(profile)
            backend.open()

        assert st7789_ctor.call_count == 1
        args, kwargs = st7789_ctor.call_args
        assert kwargs["width"] == profile.width
        assert kwargs["height"] == profile.height
        assert kwargs["x_offset"] == profile.x_offset
        assert kwargs["y_offset"] == profile.y_offset
        assert kwargs["rotation"] == profile.rotation
        assert kwargs["baudrate"] == dict(profile.spi_speeds)["standard"]
        # ST7789 does not accept bl= in the pinned library — the backend
        # must not pass it.
        assert "bl" not in kwargs
        assert backend.name == "adafruit_st7789"

    def test_st7789_backend_drives_backlight_itself(self):
        profile = get_profile("st7789_320x240")
        modules, dio_ctor, st7789_ctor, fake_display = (
            _install_fake_hardware_modules_for("st7789", "st7789", "ST7789")
        )
        with patch.dict(sys.modules, modules):
            backend = AdafruitDisplayBackend(profile)
            backend.open()

        backend._backlight.switch_to_output.assert_called_once_with(value=True)

    def test_ili9341_profile_constructs_ili9341_with_profile_dims(self):
        profile = get_profile("ili9341_320x240")
        modules, dio_ctor, ili9341_ctor, fake_display = (
            _install_fake_hardware_modules_for("ili9341", "ili9341", "ILI9341")
        )
        with patch.dict(sys.modules, modules):
            backend = AdafruitDisplayBackend(profile)
            backend.open()

        assert ili9341_ctor.call_count == 1
        args, kwargs = ili9341_ctor.call_args
        assert kwargs["width"] == profile.width
        assert kwargs["height"] == profile.height
        assert kwargs["rotation"] == profile.rotation
        assert kwargs["baudrate"] == dict(profile.spi_speeds)["standard"]
        assert "bl" not in kwargs
        # ILI9341's constructor in the pinned library declares neither offset
        # argument; passing them is a TypeError on real hardware. The mocked
        # driver would accept them silently, so assert their absence.
        assert "x_offset" not in kwargs
        assert "y_offset" not in kwargs
        assert backend.name == "adafruit_ili9341"

    def test_offset_less_driver_profiles_declare_zero_offsets(self):
        """Offsets are dropped for drivers that take none — so a non-zero
        offset in such a profile would be silently unenforceable."""
        from dial_display_adafruit import _DRIVER_TAKES_OFFSETS
        from dial_display_profiles import DISPLAY_PROFILES

        for profile in DISPLAY_PROFILES.values():
            if profile.driver_tag not in _DRIVER_TAKES_OFFSETS:
                assert profile.x_offset == 0 and profile.y_offset == 0, (
                    f"{profile.key} sets offsets its driver cannot accept"
                )

    def test_unknown_driver_tag_raises_runtime_error(self):
        from dial_display_profiles import DisplayProfile

        bogus = DisplayProfile(
            key="bogus", label="Bogus", driver_tag="not-a-real-driver",
            width=100, height=100,
        )
        backend = AdafruitDisplayBackend(bogus)
        with pytest.raises(RuntimeError, match="not-a-real-driver"):
            backend.open()


# ---------------------------------------------------------------------------
# _pack_rgb565 — our own fast RGB565 packer (replaces the driver's slower
# image_to_data()+bytes() round trip for full-frame pushes).
# ---------------------------------------------------------------------------

class TestSpiSpeedReachesTheDriver:
    def _opened_kwargs(self, backend):
        modules, dio_ctor, ili9341_ctor, fake_display = (
            _install_fake_hardware_modules_for("ili9341", "ili9341", "ILI9341")
        )
        with patch.dict(sys.modules, modules):
            backend.open()
        return ili9341_ctor.call_args.kwargs

    def test_the_constructor_hz_is_the_drivers_baudrate(self):
        backend = AdafruitDisplayBackend(get_profile("ili9341_320x240"), 66_666_667)
        assert self._opened_kwargs(backend)["baudrate"] == 66_666_667

    def test_no_hz_means_the_profiles_standard_speed(self):
        backend = AdafruitDisplayBackend(get_profile("ili9341_320x240"))
        assert self._opened_kwargs(backend)["baudrate"] == 32_000_000

    @pytest.mark.parametrize("speed,hz", [
        (None, 32_000_000), ("standard", 32_000_000), ("fast", 50_000_000), ("faster", 66_666_667),
    ])
    def test_the_factory_resolves_the_speed_to_hz(self, speed, hz):
        backend = dial_display_backend.backend_factory_for("ili9341_320x240", speed)()
        assert self._opened_kwargs(backend)["baudrate"] == hz

    def test_a_speed_the_type_does_not_offer_is_standard(self):
        profile = get_profile("st7789_240x240")
        modules, dio_ctor, st7789_ctor, fake_display = (
            _install_fake_hardware_modules_for("st7789", "st7789", "ST7789")
        )
        with patch.dict(sys.modules, modules):
            dial_display_backend.backend_factory_for("st7789_240x240", "faster")().open()
        assert st7789_ctor.call_args.kwargs["baudrate"] == dict(profile.spi_speeds)["standard"]

    def test_the_shared_profile_is_not_altered(self):
        before = get_profile("ili9341_320x240")
        dial_display_backend.backend_factory_for("ili9341_320x240", "faster")
        assert get_profile("ili9341_320x240") is before
        assert before.spi_speeds[0] == ("standard", 32_000_000)


class TestPackRgb565:
    def test_known_pixel_colors_pack_to_exact_bytes(self):
        image = Image.new("RGB", (5, 1))
        image.putpixel((0, 0), (255, 0, 0))    # pure red   -> 0xF800
        image.putpixel((1, 0), (0, 255, 0))    # pure green -> 0x07E0
        image.putpixel((2, 0), (0, 0, 255))    # pure blue  -> 0x001F
        image.putpixel((3, 0), (255, 255, 255))  # white    -> 0xFFFF
        image.putpixel((4, 0), (0, 0, 0))      # black      -> 0x0000

        packed = dda._pack_rgb565(image)

        assert packed == (
            b"\xf8\x00"  # red
            + b"\x07\xe0"  # green
            + b"\x00\x1f"  # blue
            + b"\xff\xff"  # white
            + b"\x00\x00"  # black
        )

    def test_packed_length_matches_width_times_height_times_two(self):
        image = Image.new("RGB", (160, 128), (14, 40, 65))
        packed = dda._pack_rgb565(image)
        assert len(packed) == 160 * 128 * 2

    def test_returns_none_on_packing_failure_rather_than_raising(self):
        """A non-image-like input must not raise — the caller falls back to
        the driver's own image() path instead."""
        assert dda._pack_rgb565(object()) is None


# ---------------------------------------------------------------------------
# AdafruitDisplayBackend._push_frame — uses the driver's private _block()
# window-write primitive with our packed bytes when possible, falling back
# to the driver's own image() when packing or _block is unavailable.
# ---------------------------------------------------------------------------

class TestPushFrameFastPath:
    def test_display_calls_block_with_packed_bytes_and_full_panel_bounds(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        packed_bytes = b"\x00\x01" * (160 * 128)
        frame = Image.new("RGB", (160, 128), (1, 2, 3))
        with patch.dict(sys.modules, modules):
            with patch.object(dda, "_pack_rgb565", return_value=packed_bytes) as pack_mock:
                backend = _default_backend()
                backend.open()
                backend.display(frame)

        fake_display.image.assert_not_called()
        fake_display._block.assert_called_once_with(0, 0, 159, 127, packed_bytes)
        pack_mock.assert_called_once()

    def test_display_falls_back_to_image_when_block_is_missing(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        # A driver object with no _block attribute at all (e.g. a future
        # library version that renamed/removed it) — simulate with a
        # spec-restricted mock so getattr(..., "_block", None) is really None.
        no_block_display = MagicMock(name="ST7735S_instance", spec=["image"])
        st7735_ctor.return_value = no_block_display
        packed_bytes = b"\x00\x01" * (160 * 128)
        frame = Image.new("RGB", (160, 128), (1, 2, 3))
        with patch.dict(sys.modules, modules):
            with patch.object(dda, "_pack_rgb565", return_value=packed_bytes):
                backend = _default_backend()
                backend.open()
                backend.display(frame)  # must not raise

        no_block_display.image.assert_called_once_with(frame)

    def test_display_falls_back_to_image_when_packing_fails(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        frame = Image.new("RGB", (160, 128), (1, 2, 3))
        with patch.dict(sys.modules, modules):
            with patch.object(dda, "_pack_rgb565", return_value=None):
                backend = _default_backend()
                backend.open()
                backend.display(frame)

        fake_display.image.assert_called_once_with(frame)
        fake_display._block.assert_not_called()


# ---------------------------------------------------------------------------
# AdafruitDisplayBackend.display_window writes one sub-rectangle of the
# panel through the driver's _block() primitive, the same fast path as
# _push_frame but for a caller-supplied window rather than the whole panel.
# ---------------------------------------------------------------------------

class TestDisplayWindow:
    def test_capability_flags(self):
        assert AdafruitDisplayBackend.supports_window_write is True
        assert dial_display_backend.DisplayBackend.supports_window_write is False
        assert dial_display_backend.NoOpBackend().display_window(
            Image.new("RGB", (1, 1)), 0, 0, 0, 0
        ) is False

    def test_writes_packed_region_to_the_inclusive_window(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        packed_bytes = b"\x12\x34" * 12
        region = Image.new("RGB", (4, 3), (1, 2, 3))
        with patch.dict(sys.modules, modules):
            with patch.object(dda, "_pack_rgb565", return_value=packed_bytes) as pack_mock:
                backend = _default_backend()
                backend.open()
                ok = backend.display_window(region, 10, 20, 13, 22)

        assert ok is True
        fake_display._block.assert_called_once_with(10, 20, 13, 22, packed_bytes)
        pack_mock.assert_called_once_with(region)
        fake_display.image.assert_not_called()

    def test_real_packing_of_a_sub_region(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        region = Image.new("RGB", (2, 2))
        region.putpixel((0, 0), (255, 0, 0))
        region.putpixel((1, 0), (0, 255, 0))
        region.putpixel((0, 1), (0, 0, 255))
        region.putpixel((1, 1), (255, 255, 255))
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
            ok = backend.display_window(region, 5, 6, 6, 7)

        assert ok is True
        fake_display._block.assert_called_once_with(
            5, 6, 6, 7,
            b"\xf8\x00\x07\xe0\x00\x1f\xff\xff",
        )

    def test_returns_false_and_writes_nothing_when_block_is_missing(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        no_block_display = MagicMock(name="ST7735S_instance", spec=["image"])
        st7735_ctor.return_value = no_block_display
        region = Image.new("RGB", (4, 3), (1, 2, 3))
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
            ok = backend.display_window(region, 0, 0, 3, 2)

        assert ok is False
        no_block_display.image.assert_not_called()

    def test_returns_false_when_packing_unavailable(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        region = Image.new("RGB", (4, 3), (1, 2, 3))
        with patch.dict(sys.modules, modules):
            with patch.object(dda, "_pack_rgb565", return_value=None):
                backend = _default_backend()
                backend.open()
                ok = backend.display_window(region, 0, 0, 3, 2)

        assert ok is False
        fake_display._block.assert_not_called()

    def test_before_open_returns_false(self):
        backend = _default_backend()
        region = Image.new("RGB", (4, 3), (1, 2, 3))
        assert backend.display_window(region, 0, 0, 3, 2) is False

    def test_window_outside_panel_raises_before_touching_the_bus(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        region = Image.new("RGB", (4, 3), (1, 2, 3))
        with patch.dict(sys.modules, modules):
            with patch.object(dda, "_pack_rgb565") as pack_mock:
                backend = _default_backend()
                backend.open()

                with pytest.raises(ValueError):
                    backend.display_window(region, 158, 0, 161, 2)
                with pytest.raises(ValueError):
                    backend.display_window(region, 0, 0, 3, 130)
                with pytest.raises(ValueError):
                    backend.display_window(region, 5, 0, 3, 2)  # x1 < x0

        fake_display._block.assert_not_called()
        pack_mock.assert_not_called()

    def test_region_size_mismatch_raises(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, fake_display = (
            _install_fake_hardware_modules()
        )
        region = Image.new("RGB", (4, 3), (1, 2, 3))
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()

            with pytest.raises(ValueError):
                backend.display_window(region, 0, 0, 3, 3)

        fake_display._block.assert_not_called()


# ---------------------------------------------------------------------------
# _fast_block_writer: the driver's _block() in one bus acquisition, sending
# the same bytes with the same data/command states in the same order.
# ---------------------------------------------------------------------------

class _BusLog:
    def __init__(self):
        self.events = []


class _FakeDC:
    def __init__(self, log):
        self._log = log

    @property
    def value(self):
        return None

    @value.setter
    def value(self, v):
        self._log.events.append(("dc", v))


class _FakeRawSpi:
    def __init__(self, log):
        self._log = log

    def writebytes(self, data):
        self._log.events.append(("bytes", bytes(data)))


class _FakeBusio:
    def __init__(self, log, raw=True):
        self._log = log
        self._spi = types.SimpleNamespace(_spi=_FakeRawSpi(log) if raw else None)

    def write(self, buf):
        self._log.events.append(("bytes", bytes(buf)))


class _FakeSpiDevice:
    def __init__(self, log, busio):
        self._log = log
        self.spi = busio

    def __enter__(self):
        self._log.events.append(("acquire",))
        return self.spi

    def __exit__(self, *exc):
        self._log.events.append(("release",))
        return False


class _FakeDriver:
    """Shaped like the pinned driver where the fast writer looks."""

    _COLUMN_SET = 0x2A
    _PAGE_SET = 0x2B
    _RAM_WRITE = 0x2C
    _X_START = 0
    _Y_START = 0

    def __init__(self, log=None, raw=True):
        self.log = log or _BusLog()
        self.dc_pin = _FakeDC(self.log)
        self.spi_device = _FakeSpiDevice(self.log, _FakeBusio(self.log, raw=raw))
        self.block_calls = []

    def _encode_pos(self, a, b):
        import struct
        return struct.pack(">HH", a, b)

    def _block(self, *args):
        self.block_calls.append(args)
        self.log.events.append(("block",) + args)

    def write(self, command=None, data=None):
        pass


def _expected_window(x0, y0, x1, y1, data, x_start=0, y_start=0):
    import struct
    return [
        ("dc", 0), ("bytes", bytes([0x2A])),
        ("dc", 1), ("bytes", struct.pack(">HH", x0 + x_start, x1 + x_start)),
        ("dc", 0), ("bytes", bytes([0x2B])),
        ("dc", 1), ("bytes", struct.pack(">HH", y0 + y_start, y1 + y_start)),
        ("dc", 0), ("bytes", bytes([0x2C])),
        ("dc", 1), ("bytes", data),
    ]


class TestFastBlockWriter:
    def test_one_acquisition_carries_the_whole_window(self):
        driver = _FakeDriver()
        write = dda._fast_block_writer(driver)
        assert write is not None
        write(10, 20, 13, 22, b"\x12\x34" * 12)
        events = driver.log.events
        assert events[0] == ("acquire",) and events[-1] == ("release",)
        assert events.count(("acquire",)) == 1
        assert events[1:-1] == _expected_window(10, 20, 13, 22, b"\x12\x34" * 12)
        assert driver.block_calls == []

    def test_gram_offsets_are_applied_like_block(self):
        driver = _FakeDriver()
        driver._X_START, driver._Y_START = 2, 3
        write = dda._fast_block_writer(driver)
        write(0, 0, 9, 9, b"\x00\x00")
        assert driver.log.events[1:-1] == _expected_window(0, 0, 9, 9, b"\x00\x00", 2, 3)

    def test_a_test_double_driver_keeps_block(self):
        assert dda._fast_block_writer(MagicMock(name="driver")) is None

    def test_a_driver_missing_a_piece_keeps_block(self):
        driver = _FakeDriver()
        del driver.dc_pin
        assert dda._fast_block_writer(driver) is None

    @pytest.mark.parametrize("attr, value", [("_COLUMN_SET", True), ("_X_START", "0"), ("_RAM_WRITE", 44.0)])
    def test_non_integer_constants_keep_block(self, attr, value):
        driver = _FakeDriver()
        setattr(driver, attr, value)
        assert dda._fast_block_writer(driver) is None

    def test_no_byte_writer_underneath_keeps_block(self):
        assert dda._fast_block_writer(_FakeDriver(raw=False)) is None

    def test_byte_writer_gone_at_call_time_hands_the_window_to_block(self):
        driver = _FakeDriver()
        write = dda._fast_block_writer(driver)
        driver.spi_device.spi._spi = None
        write(1, 2, 3, 4, b"\xff\xff")
        # Nothing sent on the fast path, and the bus released before
        # _block() takes it itself.
        assert driver.log.events == [("acquire",), ("release",), ("block", 1, 2, 3, 4, b"\xff\xff")]

    def test_backend_windows_and_frames_use_the_fast_writer(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, _ = _install_fake_hardware_modules()
        driver = _FakeDriver()
        st7735_ctor.return_value = driver
        packed = b"\x12\x34" * 12
        with patch.dict(sys.modules, modules):
            with patch.object(dda, "_pack_rgb565", return_value=packed):
                backend = _default_backend()
                backend.open()
                assert backend.display_window(Image.new("RGB", (4, 3)), 10, 20, 13, 22) is True
                backend.display(Image.new("RGB", (backend.width, backend.height)))
        assert driver.block_calls == []
        assert driver.log.events.count(("acquire",)) == 2
        assert ("bytes", packed) in driver.log.events

    def test_close_drops_the_fast_writer(self):
        modules, spi_ctor, dio_ctor, st7735_ctor, _ = _install_fake_hardware_modules()
        st7735_ctor.return_value = _FakeDriver()
        with patch.dict(sys.modules, modules):
            backend = _default_backend()
            backend.open()
            assert backend._write_block is not None
            backend.close()
        assert backend._write_block is None
