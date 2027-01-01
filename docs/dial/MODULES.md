# Dial modules

Every module in `dial/`, in groups, with its responsibility. How they fit together is on [The dial](../architecture/dial.md#modules).

**Core and model**

| Module | Responsibility |
|---|---|
| `dial_core.py` | `DialCore`: the model, the core thread that folds the peer clients' snapshots, the public action API, snapshots, subscriptions and the effects queue. Seven sections, listed in its docstring. |
| `dial_core_model.py` | The core's mutable record: `PublishedState` (exactly the snapshot's fields) and `CoreState` (what stays inside the core), and `snapshot_of`. |
| `dial_core_state.py` | The snapshot dataclasses and the pure decisions made over them (picker and selector rows, display order, start failure, PIN windows). No I/O, no threads, no locks, no clock reads. |
| `dial_core_focus.py` | The focus rule and the walk: which appliance the dial follows and reports volume from, decided from state. Pure. |
| `dial_core_requests.py` | What the dial asks of an appliance: the intent builders, the reply fold and settle rule, the request lane thread, and the request checks shared by the controls and the HD page's intents. |
| `dial_core_effects.py` | The effect and outcome types the core queues for the one view. |
| `dial_core_artwork.py` | `ArtworkFollower`: fetches the artwork the fold names on a short-lived thread. |
| `dial_artwork.py` | The artwork download that thread runs, with its size and time limits and a rate-limited failure log. |
| `dial_peer_view.py` | The pure mapping from an appliance's peer snapshot to the dial's own state types; its first group mirrors the browser's shared derivations. |
| `dial_repeat_store.py` | `RepeatRecord`, an appliance's repeat state at a moment. Pure. |
| `dial_eq_model.py` | The equaliser as the dial addresses it: the six bands, the bass and treble controls and their limits. |

**Warnings**

| Module | Responsibility |
|---|---|
| `dial_warning_text.py` | The warning table and its fixed strings (No-WiFi, SD health, update cards) and the builder for appliance-supplied warnings. Pure data, no drawing. |
| `dial_warnings.py` | The warning manager: registration, which status is due, and which warnings are active. A warning is told from a status (an update running or finished), which is a screen of its own. Nothing is stored: a warning counts for as long as its cause is there. |
| `dial_appliance_warnings.py` | What an appliance may say about itself (validated into closed sets) and the protocol-mismatch warnings the dial raises on its own. |
| `dial_warning_bell.py` | What a warning bell holds: the dial's own warnings, one appliance's, or the whole set, worst first. Pure. |
| `dial_warning_page.py` | The small screen's warnings card: which entry of a bell is on show, what Next does, and the card that the buttons resolve against. It also builds the card a status screen shows. Pure. |

**The SPI view**

| Module | Responsibility |
|---|---|
| `dial_display.py` | `DialDisplay`: screen policy, the repaint thread and its timers, request folding and the screen openers, warnings, idle, sleep and wake. Thirteen sections, listed in its docstring; all but two of them are mixins in the next modules. |
| `dial_display_touch_entries.py` | `DialDisplay`'s touch-thread entries, the pressed channel and the touch surface (a mixin). |
| `dial_display_painters.py` | `DialDisplay`'s painters (a mixin). |
| `dial_display_panel.py` | `DialDisplay`'s panel backend, geometry and transmit (a mixin). |
| `dial_display_fold.py` | `DialDisplay`'s snapshot fold and effects (a mixin). |
| `dial_display_loop.py` | `DialDisplay`'s repaint loop and its timers (a mixin). |
| `dial_display_screens.py` | `DialDisplay`'s request folding and screen openers (a mixin). |
| `dial_display_idle.py` | `DialDisplay`'s warnings, the bell, the Wi-Fi glyph and the idle frame (a mixin). |
| `dial_display_schedule.py` | `DialDisplay`'s screen schedule: feeds the screen machine its events and carries out each outcome (the entry actions of the screen, the backlight target and its fade, the black frame), and the schedule and fade timer rows (a mixin). |
| `dial_display_clock.py` | `DialDisplay`'s idle clock: the frames of the current minute by colon shade, the clock timer row, and the push through the normal transmit path (a mixin). |
| `dial_display_pin.py` | `DialDisplay`'s PIN keypad: the one keypad screen, its taps, opener, painter and timer, and the table of purposes it serves (a speaker's PIN, and setting or changing the dial's own PIN through a table of steps) (a mixin). |
| `dial_pin_text.py` | The words of the PIN keypad. Pure data and one small function. |
| `dial_display_settings.py` | `DialDisplay`'s settings menu on the round-button screens: the table of menu rows (each a label and what it opens), the software update and restart cards as a table of steps, their openers, the update start's short-lived thread and the Wi-Fi setup wait's timer row (a mixin). |
| `dial_settings_text.py` | The words of the settings menu and its cards: the rows, the update card's lines for each state of the update check, the confirmations and the refused-start lines. Pure data. |
| `dial_display_support.py` | The constants and small helpers the manager and its mixins share. |
| `dial_display_state.py` | The display's own screen records (one per secondary screen) and the pure maps from core rows to list rows and hints. |
| `dial_display_memo.py` | The one-slot memo the renderers share, so a frame redrawn from the same inputs does not repeat the expensive part. |
| `dial_display_controls.py` | `ControlsReveal`: the controls windows and the reveal slide. |
| `dial_display_press.py` | `PressHold`: how long a released tap's pressed highlight stays on the panel before the tap's effect lands. |
| `dial_display_repeat_line.py` | `RepeatLine`: the replaying counter and the replay timer line. |
| `dial_display_compositor.py` | The compositor: the frame pipeline, the choice of frame builder per screen and tier, and `compose()`. |
| `dial_display_list_strip.py` | A round-tier list mid-scroll: the screen without its rows composed once, the rows drawn once into a tall strip, and each frame a window of the strip blended over the card. |
| `dial_display_list_scroll.py` | The timing of a list's scroll slide: where it started, where it is drawn now, and when its next frame is due. Pure. |
| `dial_display_compact_frames.py` | The compact tier's frame builders, and the pressed-rect lookups that match a touch to the shape it lights. Pure. |
| `dial_display_views.py` | What the display hands the compositor: one view state per screen and the frame descriptor. PIL-free. |
| `dial_display_render.py` | The screen renderers: the header, the compact tier's bodies and the corner bell. |
| `dial_display_render_cards.py` | The card renderers: the warning and status card, and the centred one-line screens. |
| `dial_display_draw.py` | Drawing primitives: glyph tiles and their painters, washes and the frame finish. Re-exports the text primitives. |
| `dial_display_text.py` | Text primitives: fonts, text fitting, halos and labels. |
| `dial_display_round_frames.py` | The rich and large tiers' frame builders: each screen's state turned into a frame of round and stretched buttons. |
| `dial_display_render_round.py` | The rich and large tiers' own body renderers: the list and hint cards and the PIN keypad's card. |
| `dial_display_buttons.py` | The rich and large tiers' round and stretched buttons, in a familiar mobile style: the one place they are drawn, and where a screen's buttons meet the pressed zone. |
| `dial_display_reveal.py` | The artwork-tap reveal frames. |
| `dial_display_windows.py` | Change-region planning: which rectangles to write for a new frame. |
| `dial_display_image.py` | Image policy: logo, artwork decode and fit, resampling, default panel size. |
| `dial_display_palette.py` | Every colour the panel paints with. Pure data. |
| `dial_display_profiles.py` | The panel profile table. Pure data. |
| `dial_display_backend.py` | The output-only backend protocol, the no-op backend and the backend factory. |
| `dial_display_adafruit.py` | The Adafruit SPI backend (pixels only; never the backlight pin). |
| `dial_backlight.py` | The small dial's backlight on GPIO18: PWM through sysfs, on/off through Blinka, or no control, as root's verdict at service start says. |
| `dial_screen_machine.py` | The Period machine (night, evening or day, from sleep hours and the sun) and the Screen machine (awake, clock or off) that the small dial and the HD panel share, with the brightness table and the deadline of the next re-evaluation. Pure: the caller passes the clocks and applies each outcome. |
| `dial_screen_driver.py` | What both hosts of the screen machine do around it: the schedule checks (sync probe, wall-clock watch, deadline), the event a host's observation feeds, and the backlight fade arithmetic with each backlight kind's step. Pure: no lock, no clock. |
| `dial_screen_values.py` | The screen schedule's shared vocabulary and defaults: the level names, the idle choices, the brightness limits and default levels, the default sleep hours, the HH:MM parser and the perceived brightness curve. Pure. |
| `dial_sun.py` | Sun elevation, and the next sunrise and sunset within a window, from the NOAA terms; standard library only. Pure. |
| `dial_wall_clock.py` | `time_synced()` (whether network time has synchronised this boot) and `WallClockWatch`, which notices a wall-clock jump, a zone change or a change of the zone's UTC offset. Not thread-safe: its owner calls it under its own lock. |
| `dial_clock_face.py` | The seven-segment clock's geometry and the colon's fade timing, with no drawing library. Pure. |
| `dial_spi_bus.py` | The process-lifetime owner of the SPI buses the display and the resistive touch share. |

**Touch**

| Module | Responsibility |
|---|---|
| `dial_touch.py` | `TouchStateMachine`: the touch session policy: reveal-then-arm, and when a tap acts (a repeating control at touch-down and while held, every other on release if the finger is still on it). Pure, no thread. |
| `dial_touch_source.py` | `TouchEventSource`: the thread that reads the controller and drives the filter and the state machine. |
| `dial_touch_filter.py` | Sample filtering and the press lifecycle: press, move, repeat and release, each with the finger's position. Pure. |
| `dial_touch_layout.py` | The touch tables: each geometry's zone entries, built from the layouts. Pure. Re-exports the next three. |
| `dial_touch_zones.py` | The touch zones, geometry names, the zone table entry and the split rule. Pure. |
| `dial_touch_geometry.py` | Each screen's layout on every tier: bands, rows, controls and the rows of lists and cards. Pure arithmetic under the touch tables. |
| `dial_touch_layout_compact.py` | The compact tier's own layouts: the 2x2 grid, the replay picker and the info drill-in. Pure. |
| `dial_button_layout.py` | Where the rich and large tiers' buttons sit: the drawn rect and touch reach of each, the one source of their geometry. Pure. |
| `dial_layout_metrics.py` | Physical scaling: the scale rule and `LayoutMetrics`. |
| `dial_touch_surfaces.py` | The surface names and the five-field surface state the display reports. |
| `dial_touch_wiring.py` | `TouchWiring`: what a touch does at the dial (reveal, wake, zone taps, volume and mute). The touch source calls core actions through the view's taps. |
| `dial_touch_drivers.py`, `dial_touch_controllers.py` | The controller drivers (hardware imported only on open) and the controller table. |

**HD page**

| Module | Responsibility |
|---|---|
| `dial_hd_server.py` | `HdServer`: the HD page's loopback web server, the request checks, the state body, the event stream route and the settings, info, action, intent and panel routes. |
| `dial_hd_static.py` | The page's files and pictures from one fixed table, with conditional responses. |
| `dial_hd_session.py` | The development listener and its PIN-login sessions. |
| `dial_hd_backdrop.py` | `BackdropStore`: the page's blurred backdrops, rendered on first request on the handler thread and kept in memory, one per artwork key and one for the logo. |
| `dial_hd_events.py` | `ChangeHub`: turns the core's change signals into a sequence number, builds each state body once per change and feeds the event stream. |
| `dial_hd_state.py` | `build_parts()`: the pure function that turns a core snapshot into the page's two state parts, `dial` and `focused`. |
| `dial_hd_actions.py` | The page's actions as one table onto core methods, with the argument checks: focus, volume set and step, mute, putting away a start failure, closing a status card, restart, shutdown, the software update check and start, and presence. |
| `dial_refusal_text.py` | What a refused request says on the HD page. Pure data. |
| `dial/hd/hd-bell.js` | The HD page's warning bells: the dial's own in the APPLIANCES header, the card that pages through a bell's warnings, and the "Dial is healthy" card. It sits beside the page's other modules (`hd-paint.js`, `hd-actions.js` and the rest). |
| `dial/hd/hd-software.js` | The pull-down's Software update and Restart rows and the cards that confirm them. |
| `dial/hd/hd-clock.js` | The clock on the HD sleep shield: digits in the dial's time zone each minute, the hourly offset, and the colon's class flips; one timer, only while the clock shows. |
| `dial_hd_panel.py` | `HdPanel`: the HD dial's screen (awake, clock or off) and brightness, decided by the shared screen machine, and the backlight writes, faded on the panel's ticker. |
| `dial_hd_backlight.py` | The HD panel's sysfs backlight and the base class every HD backlight kind shares. |
| `dial_hd_ddc.py` | The HDMI panel's backlight over DDC/CI through i2c-dev: the packet codec, panel detection, and `DdcBacklight`, which has the same interface as the sysfs backlight and applies levels on its own worker thread; level 0 powers the panel off only when the write allows it and `panel_power_off` is on. |

**Servers and process**

| Module | Responsibility |
|---|---|
| `dial_main.py` | Entry point: builds the core first, then the display, workers, inputs and servers in named startup steps. Holds the headless stand-in and the volume and mute target resolvers. |
| `dial_http_server.py` | The management API the appliance uses (port 7842). |
| `dial_screen_settings.py` | `ScreenSettingsService`: the screen settings path both servers share. |
| `dial_http_common.py` | The request mechanics both servers share (body cap, read, JSON send). |
| `dial_pin_guard.py` | The PIN rule for both servers and the panel: one rate limiter and one constant-time compare. |
| `dial_pin_service.py` | The dial's own PIN, shared by the management API and the panel's keypad: the 4-digit rule for a new PIN, the check (the user PIN, or the factory PIN in the first 30 minutes after boot, through the rate limiter, the panel under its own key), and the change (save, swap the live config, end the HD page's LAN sessions). |
| `dial_recovery.py` | PIN recovery: the request file, the running marker, the arming rule and `RecoveryWindow`. |
| `dial_admin.py` | The one way the dial runs the privileged admin helper. |
| `dial_location.py` | `DialLocationService`: the dial's own location, read through the shared location module and changed through the admin helper, one change at a time and rate limited, with listeners the screens use to re-evaluate their schedule. |
| `dial_update.py` | The dial's own software update: the unprivileged check and the start through the admin helper, each with fixed arguments. The core runs the check on a short thread and gates the start (`DialCore.check_for_update`, `DialCore.start_update`). |
| `dial_control.py`, `dial_control_protocol.py`, `autostream_dial_control.py` | The local control socket, its shared constants and the operator CLI. |
| `dial_config.py` | Configuration loading, validation and saving from one field table. |

**Workers and platform**

| Module | Responsibility |
|---|---|
| `dial_volume.py` | The volume and mute fan-out worker and the volume and mute observation stores. |
| `dial_mdns.py` | The sighted appliances as targets for the volume control and the control socket. |
| `dial_network.py` | The dial's own Wi-Fi link view and the power requests, on the network worker. |
| `dial_sdhealth.py` | The dial's own SD card health view. |
| `dial_update_watch.py` | The software update in progress, read from the update result file. |
| `dial_info.py` | The info page's rows, gathered on a short thread. |
| `dial_led.py` | The activity LED. |
| `dial_values.py` | Small pure helpers: integer checks, clamps, small-file, env-file and JSON reads. |
