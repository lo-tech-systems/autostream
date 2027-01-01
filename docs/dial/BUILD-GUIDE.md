# autostream dial - Build Guide

Part of autostream from lo-tech. [Back to the autostream product page](https://www.lo-tech.co.uk/autostream/)

## Bill of Materials

| Qty | Component | Notes |
|-----|-----------|-------|
| 1 | Raspberry Pi Zero 2 W | Wi-Fi required; a Pi 3, Pi 4 or original Pi Zero W also works. An HD dial needs a Pi 3, 4 or 5 |
| 1 | Rotary encoder with pushbutton | KY-040 or equivalent; EC11 series |
| 1 | UK single-gang back-box (35 mm deep) | Standard electrical back-box |
| 1 | Single-gang faceplate | Drilled/cut to expose encoder knob |
| 1 | Micro-USB power supply (5 V, 1 A min) | Slim profile preferred for in-wall fit |
| 1 | Micro-USB extension cable or adapter | To bring power out of the back-box |
| 4 | Dupont female-female jumper wires | For encoder→GPIO connection |
| - | Short M2.5 standoffs + screws | To mount Pi Zero inside back-box |

Optional:

| Qty | Component | Notes |
|-----|-----------|-------|
| 1 | Single LED (any colour, 3 mm) | Activity indicator |
| 1 | 330 Ω resistor | Current-limit resistor for LED |

---

## GPIO Wiring

Use BCM (Broadcom) pin numbering throughout.

| Encoder pin | Pi Zero GPIO (BCM) | Physical pin |
|-------------|-------------------|--------------|
| CLK (A)     | GPIO 17           | Pin 11       |
| DT (B)      | GPIO 27           | Pin 13       |
| SW (button) | GPIO 22 *(opt)*   | Pin 15       |
| +           | 3.3 V             | Pin 1        |
| GND         | GND               | Pin 6        |

| LED pin | Pi Zero GPIO (BCM) | Physical pin |
|---------|-------------------|--------------|
| Anode (+) via 330 Ω | GPIO 24 *(opt)* | Pin 18 |
| Cathode (−) | GND | Pin 20 |

Internal pull-ups are enabled by `gpiozero`/`lgpio` - no external resistors
needed on the encoder signal lines.

The SW (button) line enables **mute/unmute**: pressing the encoder toggles the
selected outputs to zero and back. Wire GPIO 22 to use this feature; omit it or
set `sw_gpio: null` in `/etc/autostream/autostream-dial.json` to disable it.

GPIO assignments can be changed in `/etc/autostream/autostream-dial.json` after
install. The default values (CLK=17, DT=27, SW=22) match the wiring above.

---

## Optional: SPI Display Module

An optional SPI TFT display can show album artwork for the currently playing,
identified track, falling back to the autostream logo otherwise. The shipped
and hardware-validated panel is a 1.8-inch 160x128 display using the ST7735S
controller.

The 2.8-inch 320x240 ILI9341 panel with resistive touch is also
hardware-validated (see *Touch Panel* below).

The dial software also supports three other panel/controller combinations:
ST7735S at 128x128, and ST7789 at 240x240 and 320x240. Every screen type is
selected with the **Screen Type** control on the main autostream Setup > Dials
card (see `GETTING-STARTED.md`). These three have **not yet been validated on
real hardware**: treat their offsets, colour order, and timings as nominal
until confirmed on a physical panel.

Wiring is the same fixed SPI0 profile regardless of which screen type is
selected in software - there is no per-panel wiring variant:

| Display pin | Pi Zero GPIO (BCM) | Physical pin |
|-------------|--------------------|--------------|
| SCLK        | GPIO 11 (SPI0 SCLK) | Pin 23      |
| MOSI        | GPIO 10 (SPI0 MOSI) | Pin 19      |
| CS          | GPIO 8 (SPI0 CE0)   | Pin 24      |
| DC          | GPIO 25             | Pin 22      |
| RESET       | GPIO 24             | Pin 18      |
| BACKLIGHT   | GPIO 18             | Pin 12      |
| VCC         | 3.3 V               | Pin 1       |
| GND         | GND                 | Pin 6       |

**GPIO 24 conflict with the optional status LED:** the display's RESET line
and the optional activity LED (see above) both use GPIO 24. Do not wire both
at once - if a screen is fitted, set `"led_gpio": null` in
`/etc/autostream/autostream-dial.json` (the default), or move the LED to one of
the pins left free by a full build: GPIO 5, 6 or 13 (pins 29, 31, 33).

SPI0 must be enabled (the installer does this via `raspi-config nonint do_spi
0` when available) and may require a reboot before the display becomes
accessible. Enabling the screen is a software setting, separate from wiring:
after connecting the panel, use the **Has Screen Fitted** toggle on the main
autostream Setup > Dials card (see `GETTING-STARTED.md`) to turn it on. If
the panel's red and blue channels appear swapped, use the **Swap Red/Blue
(BGR)** toggle on the same page - this is a common quirk on cheap panel
breakouts and does not indicate a wiring fault. Changing the screen type or
the BGR setting applies immediately, with no restart or re-flash required.

The 1.8-inch panel, the 1.44-inch panel and the 1.3-inch panel use the plain
2x2 **Tiny** layout; only the 2.8-inch panels (ST7789 320x240 and ILI9341)
also offer round buttons, at **Small**, **Medium** (the default) and
**Large**, chosen with the **Layout** control on the same page. The Layout
control is hidden when a panel offers one layout only. A change applies at
once. See [2.8 inch screen](SCREEN-2-8-INCH.md) for what each layout shows.

The ILI9341 panel also offers a **Display Speed** control beside **Layout** on
the same page: Standard (the default), Fast (50MHz) and Faster (66.7MHz). A
faster clock makes the screen draw quicker, but not every panel and wiring
harness will carry it. Changing it reopens the display straight away and keeps
the new speed with no trial period, so if the picture turns to noise, choose
Standard again from the web page. The other panels run at their standard speed
only.

### Backlight dimming

The BACKLIGHT line stays on GPIO 18 (pin 12); there is nothing to rewire. On a Pi Zero 2 W,
Pi 3 or Pi 4 that pin can be a hardware PWM output, and the dial uses it to dim the screen
smoothly (the Day, Evening and Night levels on the dial's card). The installer adds the line
`dtoverlay=pwm,pin=18,func=2` to `/boot/firmware/config.txt`, so dimming starts after the
next restart; until then the backlight is simply on or off.

An original Pi Zero W and a Pi 5 keep the backlight on or off, and no line is
added. An HD dial does not use this pin and gets no line either.

### Touch panel wiring (optional)

A resistive touch controller (XPT2046, or an HR2046/ADS7846 clone) is wired to
**SPI1**, physically separate from the display's SPI0. Nothing is shared, so no
header pin carries two wires and a display refresh can never delay a touch
sample.

| Touch pin | Pi GPIO (BCM) | Physical pin |
|-----------|---------------|--------------|
| T_DO (MISO) | GPIO 19 (SPI1 MISO) | Pin 35 |
| T_CS        | GPIO 16             | Pin 36 |
| T_IRQ       | GPIO 26             | Pin 37 |
| T_DIN (MOSI)| GPIO 20 (SPI1 MOSI) | Pin 38 |
| T_CLK       | GPIO 21 (SPI1 SCLK) | Pin 40 |
| VCC         | 3.3 V               | Pin 1  |
| GND         | GND                 | Pin 39 |

The whole harness is one contiguous block at the end of the header (pins
35-40), reachable with ordinary jumper leads.

**T_IRQ is mandatory**, not optional. The driver waits on that line rather than
polling the controller; without it, touch will not work.

The installer enables SPI1 by adding `dtoverlay=spi1-1cs,cs0_pin=12` to
`config.txt`, and rewrites the line if an older variant is present, so an
installed or updated dial always ends up on the pin numbering documented here.
`cs0_pin=12` parks the overlay's own chip select on an unused pin: the kernel
claims whichever pin it names, and the defaults would take GPIO 18 (the display
backlight). The touch driver drives GPIO 16 itself, because the SPI library
does not manage chip select at all. **SPI1 requires a reboot** before
`/dev/spidev1.0` appears.

After wiring, select the controller from the **Touch Panel** control on the
main autostream Setup > Dials card. Changing the touch type restarts the dial
service, which takes around ten seconds.

Capacitive panels (FT6206/FT6236) use I2C instead - the installer enables I2C
unconditionally so pins 3 and 5 are reserved for them - but that path has not
yet been validated on hardware.

---

## Optional: Touch Panel

A touch panel is entirely optional and independent of the rotary encoder - a
dial can have an encoder, a touch panel, both, or neither (the encoder and
button GPIOs are nullable in `/etc/autostream/autostream-dial.json`; see
*GPIO Wiring* above). Touch **requires a screen to be fitted** - there is no
touch-only mode.

Two kinds of controller are supported in software:

**Resistive (XPT2046, and its pin-compatible clones HR2046/ADS7846).** This
is on **SPI1**, separate from the display's SPI0, with its own chip select and
interrupt line (see *Touch panel wiring* above for the pins). The display is
alone on SPI0, so a display refresh never holds up a touch sample.

**T_IRQ (GPIO 26) is mandatory, not optional.** The touch driver waits on
this line and reads the controller only while a finger is actually down
- without it there is no way to know when a touch conversion is worth
reading, and the driver has no fallback polling mode. Terminate/pull T_IRQ
per the panel/controller datasheet (resistive touch controllers typically
need an external pull-up on T_IRQ if the panel breakout doesn't already
provide one) - this build guide does not prescribe a value beyond what the
datasheet calls for.

The ILI9341 panel with an XPT2046 or HR2046 touch controller, using the
`xpt2046` driver tag (HR2046 is XPT2046-command-compatible), has been
validated on physical hardware. The position calibration constants in the
touch controller table are fixed values, so touches on another panel may land
slightly differently.

**Capacitive (FT6206/FT6236).** This is an I2C device (not SPI) using the
Pi's I2C1 bus (GPIO 2/3, physical pins 3/5) plus power/ground; consult the
specific panel breakout's pinout for its I2C address and any additional
interrupt/reset lines. The installer enables I2C unconditionally (whether or
not a capacitive panel is fitted - enabling the bus with nothing attached
costs nothing at boot). **No capacitive touch hardware has been tested with
this software at all** - the FT6206/FT6236 driver exists in code but is
unvalidated end to end; treat it as unproven until confirmed on a physical
panel.

Do not attempt to wire both a resistive and a capacitive controller to the
same dial - only one `touch_type` can be active at a time (see
`GETTING-STARTED.md`).

---

## Optional: HD Touchscreen

Instead of the small SPI display, a dial can drive a full-size touchscreen
(5 inches or larger) on a Pi 3, 4 or 5, over HDMI or the DSI connector. The
panel and its touch controller connect the way they would to any Raspberry Pi:
there is no SPI wiring, no GPIO touch harness and no back-box to fit. The
board runs a kiosk browser on the dial's own page, installed with the
installer's `--hd` flag. See [HD dial](HD-DIAL.md) for what to expect, how to install it
and how to use the screen.

---

## List settings

On the 2.8 inch panel, three settings change how the lists move and look.
They are not on the appliance's web page; set them in the dial's own settings
file, `/var/lib/autostream/dial-settings.json`, in
its `display` section:

- `list_scroll_rows`: how many rows one tap of the up and down button moves a
  list, from 1 to 4. The default is 1.
- `list_background_dim`: how far the artwork behind a list, a speaker's page
  and the bass and treble page is darkened, as a percentage from 0 to 90. The
  default is 50.
- `list_card_transparency`: how much of that artwork shows through a list's
  card, as a percentage from 0 (a solid card) to 100. The default is 69.

After editing the file, restart the dial service (`sudo systemctl restart
autostream_dial`) for the change to take effect. Saving the screen settings
from the appliance's Dials page keeps whatever you have set here.

## Back-Box Assembly

1. Feed the power cable through the cable entry at the back of the box.
2. Mount the Pi Zero 2 W on standoffs secured to the floor of the back-box.
3. Wire encoder to GPIO as above using Dupont jumpers. Keep leads short.
4. Drill the faceplate to accept the encoder shaft; secure the encoder nut.
5. Route the encoder leads inside the box so the faceplate closes cleanly.
6. Attach the faceplate; fit the encoder knob.

Ensure the box is not live (no mains cabling routed through it).
The Pi is powered only by low-voltage USB - no mains safety clearance required
for the Pi itself, but follow local electrical codes for in-wall installations.

---

## OS Preparation

The dial's own Wi-Fi management (including the setup hotspot) is installed by the dial
software in the next section - a stock Raspberry Pi OS Lite image has none of it yet. Get
the Pi reachable over SSH first so the installer can be run; the simplest way is to
pre-configure your home Wi-Fi in the Imager.

1. Flash **Raspberry Pi OS Lite (Trixie)** to a microSD card using
   Raspberry Pi Imager. Use the 64-bit image on a Pi Zero 2 W, Pi 3, Pi 4 or Pi 5, and the 32-bit image on an original Pi Zero W.
   The knob-only, small screen and 2.8 inch dials run on any of these; an HD dial needs a quad-core Pi (a Pi 3, 4 or 5).
2. In Imager's advanced settings:
   - Set hostname (e.g. `dial-hallway`)
   - Enable SSH
   - Pre-configure your home Wi-Fi credentials, so the Pi joins your network on first boot
     and is reachable for installation
3. Insert the card, connect power, and wait ~30 seconds for first boot. The Pi should now
   be reachable via ssh, e.g. `ssh pi@dial-hallway.local` (using the username you set in
   Imager and whatever hostname you chose).

---

## Installing the Dial Software

The software is installed by the autostream dial installer. On a freshly
flashed dial (after OS prep above), SSH in and run the one-line
bootstrap - it downloads the latest release and starts the installer:

```bash
curl -fsSL https://raw.githubusercontent.com/lo-tech-systems/autostream/main/dial_bootstrap.sh | sudo bash
```

The installer:
- Creates the `autostream` service user
- Installs OS packages (`avahi-daemon`, `nginx`, `dnsmasq`, etc.) and `gpiozero` into
  the dial's Python venv
- Deploys the dial Python application to `/opt/autostream/`
- Derives a stable ID (UUID) and writes `/etc/autostream/autostream-dial.json`
- Configures systemd, nginx, logrotate, and sudoers
- Starts the `autostream_dial` service, which brings up the dial's own Wi-Fi management
  (including the setup hotspot fallback described below)

Installation will take 5-10 minutes.

Running the installer again over a dial that is already installed, for example
to repair it, is safe: it keeps the dial's name, PIN, update settings and display
settings and refreshes the software. An SPI dial stays an SPI dial and an HD dial
stays an HD dial. It does not need `--update`, which is for the dial's own
updater.

---

## Wi-Fi Setup and Hotspot Fallback

Once the dial software is installed and running, it manages its own Wi-Fi connection and
falls back to a setup hotspot whenever it cannot join a known network - for example if you
skipped Wi-Fi configuration in the Imager, or later move the dial to a new location.

1. Connect your phone or laptop to the `autostream-dial_XXXX` hotspot, where `XXXX` is the
   last four hex digits (uppercase) of the AP interface's MAC address
   (`autostream-dial_SETUP` is used only as a fallback if the MAC cannot be read). The
   hotspot is open (no password required).
2. A captive-portal page opens automatically (or browse to `http://192.168.4.1`).
3. Enter your Wi-Fi credentials and tap **Save**.
4. The dial reboots, joins the network, and announces `_autostream-dial._tcp` via mDNS.

While the hotspot is up, the dial's own screen says **Wi-Fi setup** and names the
hotspot to join. To put an already configured dial into setup mode, use
**Wi-Fi setup** in its settings menu (or the pull-down on an HD dial); see
[Using the screen](SCREEN-2-8-INCH.md#wi-fi-setup).

After Wi-Fi setup, the dial is reachable at `http://dial-hallway.local` (or
whatever hostname you chose) from any device on the same network.

---

## Optional: USB Wi-Fi Adapter

autostream dial, like autostream, can use a USB Wi-Fi adapter for improved range or 5GHz access. However the bandwidth requirements are minimum and on-board Wi-Fi is likely to be adequate in most cases.

**Requirements:**

- The adapter must be supported by Raspberry Pi OS and its driver must be available.
- NetworkManager must manage the adapter (check `nmcli device status`; state must be `managed`).
- The adapter must be capable of infrastructure (client) mode.

**Limitations:**

- 5GHz availability depends on the adapter, its driver, regulatory domain settings, and the access point.
- autostream does not guarantee compatibility with every USB Wi-Fi adapter.
- The recovery hotspot always uses the built-in radio; USB is never used for the hotspot.
- USB power draw matters on Pi Zero hardware. Use a powered USB hub or a low-current adapter if the Pi resets under load.
- Autostream Dial has no local playback, so USB adapter adoption is not gated by playback state.

---

## Verifying the Installation

```bash
# Service status
systemctl status autostream_dial

# Avahi announcement
avahi-browse -t _autostream-dial._tcp

# HTTP server
curl http://localhost/configure
```

The dial itself has no browser-facing setup page - it serves only the JSON endpoints above
on port 7842 (anything else 404s). Configure the dial from the main autostream appliance's
web UI instead: **Setup > Dials**. See `GETTING-STARTED.md` for details.
