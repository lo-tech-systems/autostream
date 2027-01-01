# Dial screens

How each kind of dial screen is driven: the small SPI panels, their profiles and layouts and the frame path to the glass, and the HD dial's page in a kiosk browser.

## Two ways to draw

Every dial runs the same service and the same core ([The dial](dial.md#one-core-several-views)). What differs is the view that turns the core's snapshots into a picture:

- **SPI panels.** The dial service draws every frame itself with Pillow and pushes the changed pixels to a small panel over SPI. This is the SPI view, `dial_display.py`.
- **HD panels.** The dial service draws nothing. It serves a web page on loopback, and a kiosk browser (`cog` with WPE WebKit) shows it full screen on the panel, straight on DRM/KMS with no desktop. The page is a second view of the core.

Which one a dial uses is its display profile, a setting chosen from the appliance's Dials card. The profile names the panel's controller, size and the layouts it offers; `hd_kiosk` is the profile for an HD panel.

### Side by side

| | SPI dial | HD dial |
|---|---|---|
| Board | A Pi Zero 2 W class board | Pi 3, 4 or 5 with KMS |
| Panel link | SPI0, 16 or 32MHz (up to 66.7MHz on the ILI9341) | HDMI or DSI |
| Renderer | Pillow in the dial service, one compositor | `cog` with WPE WebKit, GLES renderer |
| Input | Rotary encoder and button; resistive or capacitive touch on some panels | The panel's touch screen, through the browser, and the knob where one is fitted |
| Frame path | Changed windows written over SPI | The browser paints; DRM/KMS scans out |
| Memory ([budget](deployment.md)) | Typically 40 to 60MiB for the dial service alone | About 140MiB more for `cog` and its helpers on a Pi 3A+ |
| Profiles | `st7735s_160x128` (default), `st7735s_128x128`, `st7789_240x240`, `st7789_320x240`, `ili9341_320x240` | `hd_kiosk` |

Memory figures are typical readings from bench boards, not limits.

Where: `dial/dial_display_profiles.py`, `dial/dial_display.py`, `dial/dial_hd_server.py`, `system/systemd/autostream_dial_kiosk.service`.

## SPI panels

### Display profiles

The profile table, `DISPLAY_PROFILES`, is pure data: the module imports no hardware library, so a broken display install can never stop the dial service starting (volume control must keep working). A profile key names the panel's logical size in landscape order; its label follows the maker's naming.

| Profile | Controller | Pixels | SPI clock | Layouts | Notes |
|---|---|---|---|---|---|
| `st7735s_160x128` | ST7735S | 160 by 128 | 16MHz | Tiny | The default, and the panel the dial was built around (1.8 inch). |
| `st7735s_128x128` | ST7735S | 128 by 128 | 16MHz | Tiny | Nominal values, untested on hardware. |
| `st7789_240x240` | ST7789 | 240 by 240 | 32MHz | Tiny | Nominal values, untested on hardware. Rotation is done in software each frame. |
| `st7789_320x240` | ST7789 | 320 by 240 | 32MHz | Tiny, Small, Medium, Large | Nominal values, untested on hardware. Rotation is done in software each frame. Medium by default. |
| `ili9341_320x240` | ILI9341 | 320 by 240 | 32, 50 or 66.7MHz | Tiny, Small, Medium, Large | 2.8 inch, with resistive touch (XPT2046 or HR2046); screen and touch are tested on real hardware. A MADCTL byte (0x28) sets landscape in the controller. Medium by default. |

### Layouts: Tiny and the round-button sizes

A layout is one of four keys, and the panel's size decides which it may offer. All sizes come from one rule, `scale_px`, which scales a pixel quantity defined on the 160 by 128 reference panel by the panel's short side, and from `metrics_for`, which turns the size, the pixel density and the chosen layout into one bundle of numbers every painter reads.

- **Tiny** is the compact tier: a two-by-two grid of controls, with no top or bottom band, no name and no volume readout. It is the only layout on the 160 by 128, 128 by 128 and 240 by 240 panels.
- **Small, Medium and Large** are the round-button tier: a top band, a bottom band of round buttons in a familiar mobile style, and the artwork or list between. They need a short side of at least 200 pixels, so only the two 320 by 240 profiles offer them. The three differ in their band and button proportions, not their content.
- **Large content.** A panel whose short side is 400 pixels or more takes the large tier's richer content; no SPI profile is that big today.
- **Touch floor.** A touch target is never smaller than 8 mm on the glass, whatever the pixel density.

<img src="diagrams/dial-screens-1.svg" width="760" alt="The four SPI panel sizes drawn to scale: 160 by 128, 128 by 128 and 240 by 240 show the Tiny layout, a two-by-two grid of controls; 320 by 240 shows a round-button layout: the artwork fills the panel, behind a top band with the page dots, name and volume and a bottom band of round buttons">

*Figure 1. The SPI panels drawn to scale, one diagram pixel to one panel pixel.* The three smaller panels show Tiny's two-by-two grid of controls; the 320 by 240 panels can also show the round-button layouts, where the artwork fills the whole panel behind two translucent bands: the top one carries the page dots, the appliance name and the volume, and the bottom one the three round buttons. [What the SPI screens look like](#what-the-spi-screens-look-like) shows the real screens. Line and box meanings are in the [legend](README.md).

### The frame path

<img src="diagrams/dial-screens-2.svg" width="760" alt="The SPI frame path: a core snapshot wakes the repaint loop, which picks the screen and builds pure view states; the compositor draws one frame for the layout's tier; the frame is compared with the last one to find changed windows; the backend writes those windows over SPI0 to the panel">

*Figure 2. One frame on an SPI dial, from snapshot to glass.* Everything above the compositor is plain data; the compositor is the one place that draws, and the window planner the one place that decides what is sent. Only the repaint thread runs this path.

1. **Wake.** A new core snapshot, or an overlay signal, wakes the repaint thread. It reads the snapshot without a lock and folds it into the screen that is up (`dial_display_fold.py`).
2. **Choose the screen.** A screen is one row of the screen policy table in `dial_display.py`. A change of screen is always one frozen `ScreenRequest(screen, payload)`, written by the touch thread or by an effect or timer on the repaint thread, and opened by the repaint thread.
3. **Describe it.** Each screen's view state (`dial_display_views.py`, no Pillow) becomes a `Frame` descriptor: background, header and body.
4. **Draw it.** `dial_display_compositor.py` runs one pipeline: background, dims, row highlights, the pressed-zone wash, header, body, buttons, then rotation and colour order. The layout's tier picks the frame builders: `dial_display_compact_frames.py` for Tiny, `dial_display_round_frames.py` and `dial_display_render_round.py` for the round-button layouts. Its geometry comes from the same tables the touch code hit-tests against.
5. **Find what changed.** `dial_display_windows.py` compares the frame with the one already on the panel, a machine word at a time, and plans the rectangles to write. Each windowed write has a fixed price (about 2 ms) plus a price per pixel (about 0.75 µs), so nearby changes are merged when one more write would cost more than the unchanged pixels a merge sends.
6. **Send it.** `dial_display_panel.py` writes those windows through the backend when it supports windowed writes, and the whole frame when it does not. The backend (`dial_display_adafruit.py`) sends pixels only, over SPI0 (`dial_spi_bus.py`), and never touches the backlight pin.

The artwork-tap reveal, which slides the controls off the artwork, is built from layers the compositor makes once, combined frame by frame as array arithmetic (`dial_display_reveal.py`), so each reveal frame is cheap and only its changed windows are sent.

### Touch and buttons

Touch panels have their own thread, `touch-event-source`, separate from the display backend, which is output only. Readings pass through a filter to `TouchStateMachine` (`dial_touch.py`), whose rule is "reveal, then arm": a first touch on hidden controls only shows them, so a tap meant to wake the screen cannot press a button. Two controllers are supported: the resistive XPT2046, on the auxiliary SPI1, and the capacitive FT6206, on I2C. The touch layout and the button layout are the same geometry the compositor draws, so what is drawn is what is hit.

### Backlight and sleep

The backlight is on GPIO 18: dimmed by PWM through sysfs where the overlay allows it, switched on and off where it does not, or left alone. One screen machine, shared with the HD dial, decides between three screens (awake, the clock, off) and the brightness for the period of the day (day, evening, night, from the sun and the sleep hours). Its timers, and each step of a fade, run on the repaint loop's timeout wake, so they add no thread.

For how the screens behave for a user, see [Using the screen](../dial/USING-THE-SCREEN.md).

Where: `dial/dial_display_profiles.py`, `dial/dial_layout_metrics.py`, `dial/dial_display.py`, `dial/dial_display_loop.py`, `dial/dial_display_compositor.py`, `dial/dial_display_windows.py`, `dial/dial_display_panel.py`, `dial/dial_display_reveal.py`, `dial/dial_touch.py`, `dial/dial_touch_controllers.py`, `dial/dial_backlight.py`, `dial/dial_screen_machine.py`.

## What the SPI screens look like

These captures were drawn by the dial's own display code, so they are exactly what the panel shows. They are sized on the page roughly in proportion to the panels. The music, artists and covers in them are invented. A selection is shown here; the full set is in [`docs/dial/images/showcase/`](../dial/images/showcase/README.md).

### 320 by 240: round-button layouts

<img src="../dial/images/showcase/spi-dial/now-playing.png" width="179" alt="The 320 by 240 dial at Medium, now playing: cover art between a top band and a bottom band of round buttons"> <img src="../dial/images/showcase/spi-dial/speakers.png" width="179" alt="The speakers list at Medium, with each room's level and the default speakers marked">

*Now playing at Medium, and the speakers list with levels and the default marked.*

<img src="../dial/images/showcase/spi-dial/appliances.png" width="179" alt="The appliance list at Medium, with the Turntable marked as playing"> <img src="../dial/images/showcase/spi-dial/idle-warnings.png" width="179" alt="The idle screen at Medium with an orange warning bell and the Wi-Fi signal">

*The appliance list with the playing one marked, and idle with the warning bell.*

The three round-button sizes show the same content with different band and button proportions:

<img src="../dial/images/showcase/spi-dial/small/now-playing.png" width="142" alt="Now playing at the Small layout, with smaller round buttons"> <img src="../dial/images/showcase/spi-dial/large/now-playing.png" width="217" alt="Now playing at the Large layout, with larger round buttons">

*Now playing at Small and at Large.*

### 240 by 240: Tiny

Tiny reaches most screens, but not the appliance and speakers lists, the equaliser, the replay timer, the speaker PIN keypad or the settings menu; those need a 320 by 240 panel or the appliance's WebUI.

<img src="../dial/images/showcase/spi-dial/compact/now-playing.png" width="73" alt="Now playing in the Tiny layout on a 240 by 240 panel: cover art with a two-by-two grid of controls"> <img src="../dial/images/showcase/spi-dial/compact/replay-picker.png" width="73" alt="The replay picker in the Tiny layout, showing two rows">

*Now playing in Tiny, and the replay picker, two rows at a time.*

### 160 by 128 and 128 by 128

There are no captures of the two smallest panels. They show the same Tiny layout as the 240 by 240 panel, scaled down by `scale_px` from the 160 by 128 reference (on which the scale rule is defined), so their screens have the arrangement of the two pictures above at fewer pixels: the two-by-two grid of controls, no bands, no name and no volume readout, as drawn in Figure 1.

## The HD dial

<img src="diagrams/dial-screens-3.svg" width="760" alt="The HD dial's stack: inside the dial service, DialCore feeds the HD server on loopback port 7843; the HD server passes the page's wake and sleep requests to the HD panel, whose screen machine drives the backlight writer; in the kiosk unit, cog with WPE WebKit renders the page, which reads state and events from the HD server and sends actions; cog draws through DRM/KMS to the HDMI or DSI panel; the backlight writer sets brightness by sysfs or DDC/CI">

*Figure 3. The HD dial's stack.* The page is the only thing the browser shows, and it talks only to the dial's own loopback server; the dial service never draws. Brightness goes from the same process straight to the panel, over DDC/CI on an HDMI panel or through a sysfs backlight where the board has one.

- **The kiosk unit.** `autostream_dial_kiosk.service` runs `cog --platform=drm` with the GLES renderer (the default DRM renderer draws a scrambled picture on a Pi 5) as the `autostream-kiosk` account on tty1, in place of the login prompt. It runs only on a board installed with `--hd` (a marker file in `/var/lib/autostream/`), waits up to six minutes for the dial's page server to answer, restarts a failed web process, and is restarted itself if it exits.
- **No desktop.** cog draws through DRM/KMS directly. There is no window system or compositor to start or to use memory.
- **Memory.** cog and its two helper processes take about 140MiB on a Pi 3A+, which is why a 512MB board is enough. The figure does not include GPU buffers.

### The page server

`HdServer` listens on `127.0.0.1:7843` only. It is never behind nginx and never on a LAN address. Every request is checked before routing: the `Host` header must name the loopback address and port, any `Origin` header must match it, the request line and body must be within their caps, and every POST must carry the header `X-Requested-With: autostream-hd`, which a cross-site form cannot set. No cross-origin headers are ever sent, and the page is served under a content security policy that forbids inline script.

The page talks only to this server (port 7844 on the development listener). It never calls an appliance itself.

| Route | What it does |
|---|---|
| `GET /api/v1/state` | The page's state. |
| `GET /api/v1/events` | The changes, as server-sent events. |
| `POST /api/v1/intents/<name>` | A change to the focused appliance, sent on by the dial. |
| `POST /api/v1/actions/<name>` | Things the dial does itself, such as focus, volume, mute and restart. |
| `POST /api/v1/settings`, `POST /api/v1/panel/<wake\|sleep\|activity>`, `GET /api/v1/info` | The pull-down settings, the panel's sleep and wake, and the information sheet. |
| `GET /api/v1/artwork/<key>`, `GET /api/v1/logo/backdrop` | The held artwork and its blurred backdrop, and the backdrop of the logo. |

The bodies, replies, errors and limits are in [HD page server routes](../reference/HD-PAGE-API.md).

The intents the page sends (`HD_INTENTS`) are `outputs.set` (a speaker on, off or its level), `output.pin.submit`, `output.eq.set`, `output.eq.reset`, `repeat.arm`, `repeat.seek` (play, or restart from the beginning), `repeat.transport` (stop), `outputs.save_default` (the Auto-Start pin on the speakers sheet) and `outputs.resume` (the pause sign in place of the mute button). Volume and mute stay on the dial's own actions, so the dial's rule for which appliance a knob turn reaches is the only way to change them.

### State, events and actions

- **State.** `build_parts()` is a pure function from a `CoreSnapshot` (plus the dial's panel and settings, the warning descriptors and the clock readings it is handed) to the two dictionaries `dial` and `focused`. It does no I/O, takes no lock and reads no clock, so the same input always gives the same output, and `dial` carries no reading that moves with the clock, so it changes only when something in it does. It carries only what the page draws, with artwork as a local key and URL rather than the appliance's address.
- **Deadlines.** The deadlines in `dial` are absolute readings on the core's clock, which the body carries as `time`, so the page estimates the dial's clock from `time` and the time since the body arrived and never compares a deadline with its own wall clock.
- **Backdrop.** The blurred backdrop behind the artwork is rendered the first time the page asks for it, on that request's own thread under the store's lock and nothing else.
- **Change hub.** The core's subscriber callback, the config listener and the panel all call `ChangeHub.publish()`, which only records the request and wakes the hub thread, so a publisher is never delayed. Requests that arrive before the hub thread runs become one sequence step. At each step, and only while a page is connected, the hub builds the two parts once from one core snapshot and compares each with the step before, so any number of clients cost one serialisation per change. With no page open it builds nothing and asks for neither outputs nor EQ.
- **Slow clients.** Each event stream client has its own handler thread, and a client that stops reading is dropped after one write timeout, leaving the core, the hub and the other clients unaffected.
- **Actions.** A POST to an action route is checked against the action's argument spec (only the named fields, each of its type and range) and then maps to one core method. Results map to HTTP status codes in the server, not in the action table.
- **Intents.** The body names the appliance and the arguments; the core sends the intent on through the peer library from a short `dial-hd-intent` thread, which the handler waits on for a bounded time.
- **Settings and panel.** Screen settings go through the management server's own config path, and sleep, wake and activity go to the panel.

### Development listener

When the dial's `hd_dev_access` setting is on (and a PIN is set), a second listener on port 7844 serves the same page and API on the LAN behind a PIN login and an in-memory session. It is called the remote view in the settings. It is the same dispatcher, so it cannot drift from the loopback one. PIN guessing shares the management server's per-address limiter. It follows the config, so it opens and closes without a restart and drops its sessions when the PIN changes. Presence and shutdown are refused there. How to turn it on is in [The HD dial](../dial/HD-DIAL.md#trying-the-page-from-a-laptop).

**Trust boundary.** The loopback listener trusts every local process. The actions only it may take (`presence`, `dial_shutdown`, `dial_restart`, `dial_update_check`, `dial_update`, `dial_wifi_setup` and `dial_wifi_setup_cancel`) take no arguments, and neither do the privileged commands and the watcher requests behind them, so nothing a caller sends reaches them. The kiosk has no session token, because the dial is a single-purpose appliance whose local processes are its own. See also [Security](security.md).

### Locking

The HD code follows the dial's [locking rules](dial.md#locking-rules). The core's snapshot is a lock-free reference read, so a request handler never holds a core or view lock while it reads or writes a socket. The hub's one condition and the panel's own small lock are never held while calling out. The DDC backlight's one condition guards only its wanted level and is never held across bus I/O; the `panel_power_off` reader runs on its worker, outside that condition.

### The page

The page is plain HTML, CSS and JavaScript in `dial/hd/`, served from a fixed table (`dial_hd_static.py`): `index.html`, `hd.css`, `hd.js` and its modules (`hd-state`, `hd-derive`, `hd-tables`, `hd-dom`, `hd-paint`, `hd-actions`, `hd-requests`, `hd-eq`, `hd-bell`, `hd-software`, `hd-clock`), and a login page for the remote view. It is designed at 800 by 480 and scales to 1024 by 600 and 1280 by 800. It holds no appliance state of its own beyond a short-lived value for a control being dragged, and it never takes effects: it reads state and events and sends actions and intents.

### Previewing the page without a dial

The page can be run on a computer, without a dial or an appliance, from the real page server: see [Previewing the HD page](../reference/HD-PAGE-PREVIEW.md).

### Brightness, sleep and the panel

- **The same screen machine.** `HdPanel` runs the screen machine the SPI dial uses: awake (the page), the clock face, or off (a black shield over the page, at level 0). The period of the day picks the brightness, and the first touch on a clock or black screen only wakes it.
- **Waking.** The idle clock starts when nothing is playing and restarts on activity. Playback starting, or an update card, wakes the panel; a warning, which only changes its bell, does not.
- **Backlight writer.** `detect_backlight()` uses a writable sysfs backlight if there is one, else DDC/CI over `i2c-dev` to an HDMI panel that answers it (brightness and power codes), else nothing. The DDC writer has its own `hd-ddc` thread and keeps only the newest wanted level, so no caller waits on the slow bus.
- **Fades.** A change of level fades over about a second, in steps on the panel's own ticker, never writing 0 before a fade to off ends. Every backlight (the small dial's PWM, sysfs and DDC) takes its level through the same perceptual brightness curve, in `level_for`.
- **Sleep dims; it never powers the panel off.** By default an HD dial goes to sleep after 5 idle minutes, and sleep is the off screen at level 0. What level 0 means depends on the backlight:
  - **sysfs backlight** (the usual DSI case): brightness 0 is written, which darkens the backlight; the panel stays powered.
  - **DDC/CI** (an HDMI panel that answers it): brightness 0 is sent, the panel's own minimum, and the panel stays powered.
  - **No backlight control**: nothing is written; the black shield covers the page.
- **Power-off is opt-in.** The setting exists for a panel whose owner knows it tolerates being powered off; on others it can cause damage, so leave it off. A DDC/CI power-off is sent only when the owner turns on the dial's `panel_power_off` setting, read on the worker each time a level is applied so a change needs no restart. The panel gives permission only when the screen went off for an idle timeout, Sleep now or a period boundary; a settings save, a live slider or a new location never does.
- **Stopping.** When the service stops it leaves the panel lit at the awake level for the current period.
- **Tests.** The place, zone, time-sync probe, wall clock, wall-clock watch and location reader are passed in by `dial_main.py`, so tests read nothing from the host. The panel never calls into the core.

The panel is never powered off unless `panel_power_off` is on.

For setting up an HD dial, see [The HD dial](../dial/HD-DIAL.md).

Where: `dial/dial_hd_server.py`, `dial/dial_hd_state.py`, `dial/dial_hd_events.py`, `dial/dial_hd_actions.py`, `dial/dial_hd_session.py`, `dial/dial_hd_static.py`, `dial/hd/`, `dial/dial_hd_panel.py`, `dial/dial_hd_backlight.py`, `dial/dial_hd_ddc.py`, `system/systemd/autostream_dial_kiosk.service`, `system/udev/99-autostream-backlight.rules`.

### What the HD page looks like

<img src="../dial/images/showcase/hd-dial/now-playing-jazz-1024x600.png" width="480" alt="The HD dial at 1024 by 600, now playing, with the cover, the volume and the speaker list by room">

*Now playing, with the speaker list. The music is invented.*

<img src="../dial/images/showcase/hd-dial/appliances-1024x600.png" width="480" alt="The HD dial's appliance list, with the Turntable playing and the CD Player idle">

*The appliance list: the Turntable playing, the CD Player idle.*

## Rules that bind it

| Rule | Why |
|---|---|
| The profile table imports no hardware; a display that fails to load falls back to no display. | Volume control must never depend on the screen. |
| Every size comes from one scale rule and one metrics bundle. | One place per fact; a new panel needs a profile row, not new numbers in painters. |
| Only the repaint thread composes and pushes frames; only the touch and repaint threads write screen requests. | No two threads draw at once, and no other thread changes the screen. |
| Drawing and touch share one geometry. | What is drawn is what is hit. |
| The HD page is a second view: snapshots and actions only, never effects. | The effects queue serves exactly one view. |
| The HD page server is on loopback only, with Host, Origin and header checks. | Only the kiosk on the same board shows it; other computers use the opt-in remote view behind a login. |
| The HD panel is never powered off by default: sleep dims it to brightness 0, and power-off is the owner's opt-in. | Powering the panel off damages it. |
