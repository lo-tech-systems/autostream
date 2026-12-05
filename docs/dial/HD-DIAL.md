# autostream dial: HD dial

An HD dial is an autostream dial with a full-size touchscreen instead of the
small SPI panel. It runs the same dial software as every other dial, so it
follows the same appliances, uses the same authorization and takes the same
updates. The difference is the screen: instead of drawing small frames to an
SPI display, the dial serves a web page to a kiosk browser on the same
board, and that browser fills the touchscreen. The browser is WPE WebKit,
started by its `cog` launcher, which draws straight to the display with no
desktop or compositor in between.

A 512 MB board such as a Pi 3 Model A+ is enough. Panels differ, especially
in how an HDMI panel answers its brightness control channel, so if yours does
not behave as this page describes, please report what you see.

## What you need

- A Raspberry Pi with a GPU that the KMS graphics driver supports: a Pi 3,
  Pi 4 or Pi 5. The kiosk is light. The browser and its two helper processes
  use about 140 MiB on a Pi 3 Model A+, so even a 512 MB board is enough. A Pi
  Zero 2 W (the board used for the small SPI dial) has the same memory but
  is not a target.
- A touchscreen of about 5 inches or larger, connected by HDMI (with USB
  touch) or by the Pi's DSI connector. The page is designed at 800x480 and
  scales up to larger panels such as 1024x600 and 1280x800. It is landscape
  only: a portrait screen shows a "Turn the screen to landscape" note.
- Raspberry Pi OS Lite, 64-bit, set up as for any other dial (see the
  [Build Guide](BUILD-GUIDE.md) for the OS and Wi-Fi steps). No SPI wiring is
  needed.
- At least one autostream appliance on the same network.

A DSI panel with a backlight can be dimmed and switched off by the dial. So can
an HDMI panel that supports the monitor control channel (DDC/CI), which many do:
the dial sets its brightness, and when the screen sleeps it turns the panel's
brightness right down. By default the panel stays powered while it sleeps; see
[Sleep and waking](#sleep-and-waking) for the setting that switches it off. An
HDMI panel that does not answer DDC/CI keeps working, but the page blacks out
the picture instead and the panel's own backlight stays on.

## Installing

Run the dial installer with the `--hd` flag on a fresh install:

```
sudo ./autostream_dial_install.sh --hd
```

On top of the normal dial install this:

- installs the kiosk browser (`cog`, with the WebKit libraries it needs, and
  `libgles2`) and a font package;
- creates an account of its own for the browser, so the browser runs apart
  from the dial's state files;
- enables the graphics driver (`vc4-kms-v3d`) in the Pi's boot
  configuration. It leaves the GPU memory split alone, because that driver
  takes its memory from the kernel's own pool;
- selects the **HD touchscreen** screen type with no touch driver (the
  browser reads the touchscreen itself);
- installs and enables the kiosk service, `autostream_dial_kiosk`, and a
  small udev rule that lets the dial control a panel's backlight;
- loads the `i2c-dev` kernel module at boot and adds the dial's service
  account to the `i2c` group, so the dial can talk to an HDMI panel's control
  channel. Nothing extra is installed, and a system without an `i2c` group
  simply skips this.

Every dial install and update, SPI or HD, also adds a boot splash. A screen
on the HDMI or DSI output shows "Starting..." while the dial boots, keeps it
until the page paints, and shows "Shutting down..." at shutdown and reboot, so
an SPI dial with a monitor attached shows it too. The dial's own small screen is
not affected. To do this the installer adds Plymouth and rebuilds the boot
files, so the first update on an existing dial takes a few minutes longer than
usual. It also quietens the console during boot; the dial's logs are unchanged.

Running the installer again over a dial that is already installed keeps the
dial's name, PIN and settings and its screen type. A plain run leaves an HD dial
an HD dial, and the `--hd` flag over an SPI dial turns it into an HD dial,
keeping its name, PIN and other settings. To turn an HD dial back into an SPI
dial, change its screen type on the appliance's Setup page.

Reboot when the installer finishes. The kiosk starts at boot and the dial
service starts its page server first. A DSI panel may need its own overlay
in the boot configuration; the installer leaves that to you, as the right
line depends on the panel.

An update does not need the flag. It reads the screen type the dial already
uses and keeps the kiosk set up. An existing SPI dial can be turned into an
HD dial by choosing **HD touchscreen** under **Screen Type** on the appliance's
Setup page, but the kiosk browser is only installed by a fresh `--hd` install,
so that choice alone shows nothing.

## Using the screen

The screen has two sides. Everything is touch; there is no keyboard, and the
mouse pointer is hidden on the dial's own screen (it stays visible when you
open the same page from a laptop).

The screen follows changes made elsewhere. If you switch a speaker, change a
volume, mute, turn repeat on or off, or adjust the equaliser on another dial or
in the appliance's web page, this screen shows it within a second or so, and so
does a new track, with its artist and cover. If a dial misses the news, for
example because it was out of reach for a moment, it catches up within a few
seconds on its own.

### Appliances and speakers

The left side lists the appliances the dial can see in its top third, with
the speakers of the followed appliance below. Each list scrolls on its own.
When a list has more to show, the card at its edge fades out and the next
heading sits over it, so you can tell there is more to scroll to. Tap an
appliance to make the dial follow it. The row for the one being followed is
highlighted, and it scrolls into view when the dial changes appliance by
itself, unless you have just scrolled that list.

Appliances that have authorised this dial are listed first, then those that
have not. Within each group, appliances that are playing come before idle ones,
then they are in name order.

- An appliance on a different release from the dial shows **Needs an update**; the dial cannot control it until both match.
- An appliance that is not answering shows **Not responding** and its
  controls are disabled while it is followed.
- An appliance that has not authorised this dial shows **Not authorised**.
  Tapping it opens a short card saying to allow the dial in that appliance's
  web UI (Setup, Dials). See [Getting Started](GETTING-STARTED.md#authorizing-the-dial).
- A speaker in use by another autostream appliance is dimmed and cannot be
  switched, with **In Use by** and the other appliance's name when it is known.
- Speakers in the appliance's Auto-Start set carry an Auto-Start label, as on the appliance's
  Home page.
- A speaker the appliance is still starting shows (Connecting) after its name, and an Auto-Start speaker that is off the network shows (offline).
- A speaker's state reads **On** or **Off**, **Paused** for one paused on the speaker itself, or **Muted** for one that is on but muted.
- Speakers have their own on/off switch and volume slider.
- The Auto-Start pin is a square button at the right of the SPEAKERS heading, the same size and shape as the dial's bell. It sets the speakers that are on as the ones that start with each session, as the pin does on the appliance's Home page (see [Playback setup](../SETUP-PLAYBACK.md#auto-start-speakers)).
- Switching on a speaker that needs pairing (a new Apple TV, for example)
  makes that device show a code, and a keypad card opens on the dial. Enter
  the code and press OK; the card says Pairing while the appliance checks it,
  and closes when the speaker is paired. The code is exactly 4 digits, and OK
  lights up once all four are in. If the code is wrong the
  card says so and you can try again. After several quick attempts it asks
  you to wait a few seconds, counting down, and the keys stay greyed out until
  it is time. Cancel closes the card, and so does leaving it alone for a
  minute and a half. The appliance's Home page waits while the dial is doing
  this.
- A speaker can ask for its code a few seconds after you switch it on, as an
  Apple TV often does. The keypad card then opens on its own, and if you have
  moved to another appliance meanwhile it is waiting when you come back.
- If a speaker you switched on from the dial does not start, a card says
  **Could not start** with the speaker's name and the likely reason. Press OK
  to clear it, on the dial's screen or on a laptop view of the same dial. A
  speaker switched on from the web UI or another dial shows nothing here.

### Now playing and volume

The right side shows the artwork, the track and artist, and a volume row. The
row reads, left to right, a mute button, a minus button, the master volume
slider and a plus button. There is no number: the slider's position shows the
level. Minus and plus step the volume by the dial's configured step size, the
same as a turn of the knob, and a press of either counts as a touch of the
dial. When every speaker playing on the followed appliance is paused, the mute
button becomes a slowly pulsing pause sign, and a tap on it starts them all
again, as Play on one of them would. A speaker that could only be muted by the
pause counts as paused. The artwork sits on a soft, blurred copy of itself, and
the logo does the same when nothing is playing. When the track changes, the
picture and its blurred backdrop fade into the new one together (a plain
change if the screen is set to reduce motion). With nothing playing the side
shows the autostream logo and **Nothing playing**. When the appliance is
playing but has not named the track yet, as the track changes or in the first
moments of playback, the track line reads **Playing**, the same word the small
screen uses, until the title arrives.

The controls are always on show: the replay row, the track line and the volume
row stay where they are however long the screen is left alone.

### Replay row

If the followed appliance can repeat and replay, a row above the track holds
its replay controls. While something is playing live, the row holds the
**Repeat Play** switch, which arms or disarms repeat, as on the small screen.
The appliance stops repeat by itself once no speaker has been on for 5
minutes, keeping the recording.
The rest of the time it holds two transport buttons and a timer, in that
order, like the front of a tape deck:

- Once a recording is held, the first button is **play** (a triangle), which
  starts the replay from the beginning. Stop is greyed out, and the timer
  shows the recording's length, for example `0:00 / 18:20`.
- While a replay runs, the first button is **back to the start** (a bar and
  two arrows), which restarts the replay without asking, and the second is
  **stop** (a square). The timer counts the position against the length, for
  example `2:05 / 18:20`. It runs behind the appliance's reported position
  by the appliance's audio start buffer, so it matches what you hear. Press
  stop and the timer stops at once and both buttons grey out; when the
  appliance confirms the replay has ended, the row shows the held recording
  again. If the stop is refused or never confirmed, the timer picks up where
  the replay now is.
- As a replay fades out at its end, both buttons are greyed out and the timer
  stands still.
- With nothing playing and nothing held, both buttons are greyed out and the
  timer reads `-:-- / -:--`.

Play and back to the start look pushed in from the moment you press them,
because the appliance takes a few seconds to answer. They come back out when
the appliance reports the replay running from the start. They also come back
out if the request is refused or gets no answer, if the appliance stops, or if
you move to another appliance, so a button never stays down.

A greyed-out button does nothing. Lengths of an hour or more show hours, for
example 1:02:05. If repeat is turned off on the appliance, the row is not
shown.

An appliance row that holds a recording shows its length as a badge. Tapping
that row follows the appliance, and its replay row then offers play. See
[Repeat and replay](USING-THE-SCREEN.md#repeat-and-replay) for what these
mean.

### Equaliser page

If the followed appliance supports it, an equaliser icon sits beside the track
line. It opens the equaliser page for that appliance: sliders for each band
(six bands), a live
graph of the resulting response, and **Reset** to put every band back to flat.
Tap the back arrow to return. The page closes by itself after a minute
without a touch, and when the screen goes to sleep.

### Pull-down settings and information

Pull the handle at the top of the screen down (or tap it) to open a sheet:

- **Brightness** slider.
- **Sleep after**: 1 min, 5 min, 15 min or Never.
- **Sleep now**, which puts the screen to sleep straight away.
- **This dial**: the Wi-Fi network and signal, IP address, the dial's name,
  firmware version, free disk space and, where monitoring is on, SD card
  health. The small screen's Info page lists the same fields in the same
  order.
- **Software**: the installed version and update channel, what the last check
  for an update found, and a button to check or update (below).
- **Wi-Fi setup**, with a **Change** button (below).
- **Restart this dial**, with a **Restart** button (below).
- A **power button** at the top right, which shuts the dial down.

Changes apply at once and are saved by the dial. The sheet closes
by itself after a minute without a touch, and when the screen goes to sleep.

To shut the dial down, press the power button. The dial asks **Shut down?**;
choose **Shut down** to go ahead or **Cancel** to leave things as they are.
Once you confirm, the screen reads **Shutting down...** and then the shutdown
screen takes over. Wait for the screen to go dark before taking the power
away, and unplug and replug the dial to start it again. If the dial does not
switch off, a card says so; press **OK** and you can try again. Only the dial's
own touchscreen can do this: the page served on the local network for
development (see below) refuses it.

The **Software** row shows whether a newer release is published for the
dial's channel. Press **Check for update** to look: the line reads
**Checking...**, then **Up to date**, the new version with **is available**,
or **Could not check** if the dial could not reach the release server. A
check made a few minutes ago is reused rather than asking again. Once a
release is found the button reads **Update to** and its version. Pressing it
asks **Update this dial?**; choose **Update** to start or **Cancel** to leave
it. The card reads **Starting the update...** for a moment, then the pull-down
closes and the **Updating...** card takes over, as it does for an update
started from the appliance's Dials page (see
[System Maintenance](SYSTEM-MAINTENANCE.md#firmware-updates)). If an update is
already running, or one was started a moment ago, a short message says so.

**Wi-Fi setup** is for moving the dial to another network. **Change** asks
**Wi-Fi setup**, **Switch to Wi-Fi setup mode to change network?**; choose
**Continue** to go ahead or **Cancel** to leave things as they are. The card
reads **Starting Wi-Fi setup mode** while the dial asks its network manager, and
then the pull-down closes and the dial's Wi-Fi setup screen takes over: the
name of its hotspot to join from a phone, with a **Cancel** button that rejoins
the previous network. That screen is described for the small screen under
[Wi-Fi setup screen](USING-THE-SCREEN.md#wi-fi-setup-screen), and it appears
here whenever the dial is in setup mode, however it got there. If the request
is refused, a short message says **Network busy. Try again in a moment.** or
**Could not start Wi-Fi setup.**

**Restart** asks **Restart this dial?**; choose **Restart** to go ahead or
**Cancel** to leave things as they are. The screen then goes dark while the
dial starts again. A second restart straight after the first is refused.

Like Shut down, Software update, Wi-Fi setup and Restart work only from the
dial's own touchscreen, never from the development page.

### Warnings

Warnings never open a card by themselves. A bell shows that something needs
a look, and a tap on it opens the card.

- **The dial's bell** sits at the right of the APPLIANCES heading. It counts
  the dial's own warnings: No WiFi, microSD card, and **Update this dial**,
  which names the appliances that run newer software than the dial. It is an
  outline with no number while there is nothing to report, and filled with the
  count once there is. Its colour follows the most urgent warning: blue for
  information, orange for a warning and red for a critical one.
- **An appliance's bell** sits on that appliance's row, with its own count and
  colour. An appliance can send warnings of its own, such as a stylus nearing
  the end of its life, a drive belt or main bearing due for service, or a low
  power-supply voltage.

Tap a bell to open a card over a dimmed page. A bar across the top of the
card, in the card's own colour, names where the warning comes from and, when the
bell holds more than one, which it is ("Turntable · 1 of 2"). A bell at the
right of the bar and a rule under it show how urgent the warning is, in the
colours above. The first line of the card names the level, as in "Warning:
Stylus wear", "Critical: microSD card" (an informational entry reads "Notice"). Under
the title and message, a smaller line gives the reason for the
warning, when there is one (for example the hours a stylus has played). **Next** moves to the following one and wraps round after the last.
No WiFi also offers **Restart**, which reboots the dial. **Close** puts the
card away and does nothing else: the bell keeps counting for as long as the
cause is there, and the warning is not hidden or postponed. A warning goes
when its cause does, for instance when you reset a counter in the appliance's
Service page or the dial gets back on the network, and the card moves on if it
was showing that one.

Tap the dial's bell when it is an outline and the card reads **Dial is
healthy**, with the dial's name and version.

A warning never wakes a sleeping screen. A software update does: its card shows
the progress, then the result, and a result (**Updated** or **Update failed**)
is put away with **Close**. These cards do appear by themselves, because they
say what the dial is doing.

**Update this dial** is shown when an appliance runs newer software than the
dial. Update the dial from the appliance's web UI. The dial cannot control
that appliance until both are on the same release.

### Sleep and waking

After the **Sleep after** time with nothing playing the screen goes black and
says "Touch to wake". On a panel with a backlight (including an HDMI panel the
dial controls over DDC/CI) the dial also turns the brightness down to its
minimum, and leaves the panel powered. The screen wakes when something starts
playing, or when you touch it, and the brightness comes straight back. A touch
on a sleeping screen only wakes it: it never presses a control, so touch again
to use what is under your finger.

Some panels do not cope well with being powered down this way. They can wake
with a ghost halo or other marks on the picture that last until the panel has
run for a while. So the dial does not power an HDMI panel off by default.

If you want the panel powered down while the screen sleeps, turn on **Switch
the panel off when asleep** on the dial's card in the appliance's **Setup**
page (see below). The dial then switches the panel off over DDC/CI when the
screen sleeps and on again when it wakes. A panel woken this way can take a
second or two to come back, and may briefly show its own source banner. The
touch layer keeps working while the panel is off, so a touch still wakes it.
The setting needs a panel that answers DDC/CI for power control; on any other
panel, and on a DSI panel, it has no effect. It takes effect straight away,
without restarting the dial.

The appliance asks you to confirm before it turns the setting on, because some
panels may be damaged by long periods powered down. Please test sleep with your
panel before relying on it:

1. Turn the setting on and let the screen sleep, or press **Sleep now** in the
   pull-down sheet.
2. Leave it asleep for a few minutes, then touch it. Check that it wakes at the
   brightness you set and that the picture is clean.
3. Repeat after a long sleep, such as overnight, and look for any ghosting or
   marks on the picture.
4. If you see any, turn the setting off. The panel is powered back on at once
   and the dial goes back to dimming it.

### If the connection drops

If the page cannot reach the dial's service for several seconds, a bar at the
top says it is reconnecting and the controls are disabled until it recovers.

## Settings on the appliance

An HD dial's card on the appliance's **Setup** page, in the **Dials** card,
shows **Brightness** and **Sleep after** in place of the rotate, colour order,
size, layout and touch rows, which only matter to an SPI panel. They are the
same settings as in the pull-down sheet. There is no **Show dial screen**
button because an HD dial has no frame to show.

**Switch the panel off when asleep** is only on the appliance's card, not in
the pull-down sheet. It is off by default. Turning it on asks you to confirm
first; turning it off does not. It is greyed out for a dial that does not have
an HD screen.

If you select **HD touchscreen** for a dial, the card reminds you that it
needs the HD kiosk install.

Everything else (name, step size, PIN, updates, authorization) is set on the
appliance as for any dial; an update can also be started from the pull-down.
See [Getting Started](GETTING-STARTED.md).

## Trying the page from a laptop

For development and testing, the dial can also serve its page on the local
network, so you can open it in a normal browser and drive the real dial
against real appliances. This is off by default and is intended for a trusted
home network.

1. Set a PIN on the dial (in its Setup card). The development listener signs
   in with the PIN, so it cannot be turned on without one, and it turns off if
   the PIN is cleared.
2. Turn it on by posting to the dial's own port, using the PIN (replace the
   address and PIN):

   ```
   curl -X POST http://<dial-address>:7842/configure \
     -H 'Content-Type: application/json' \
     -d '{"hd_dev_access": true, "current_pin": "1234"}'
   ```

   Send `false` the same way to turn it off. The setting is kept across
   restarts.
3. Open `http://<dial-address>:7844/` in a browser, enter the PIN and use the
   page as on the touchscreen.

Security notes:

- The listener is on port 7844 and is never advertised. It is not reachable
  through the appliance's web server.
- Every request except the sign-in page needs a session. A wrong PIN counts
  against the same per-address lockout as the dial's other PIN checks.
- Shutting the dial down and confirming that a person is at the dial are not
  possible from this page; the dial's own touchscreen is the only way to do
  either.
- Sessions last 12 hours, are kept in the dial's memory only (a restart signs
  everyone out), and at most eight are held at once.
- The connection is plain HTTP, so the PIN crosses the network unencrypted.
  Use it only on a network you trust and turn it off when you are done.
- The touchscreen itself is served only on the dial's own loopback address
  (`127.0.0.1`, port 7843) and cannot be reached from the network.

### What the page talks to

The page talks only to the dial's own server (`127.0.0.1`, port 7843, or port
7844 on the development listener). It never calls an appliance itself. On the
dial's own port every request must name the loopback address in its `Host`
header, and every POST must carry the header `X-Requested-With: autostream-hd`.

| Route | What it does |
|---|---|
| `GET /api/v1/state` | The page's state, built fresh for the request: `{boot, version, time, part_versions, parts}`. `parts` holds two parts. `dial` is what the dial itself knows: the appliance roster, which one is focused, warnings, panel and screen settings, the held artwork and the dial's own pending requests. `focused` is the focused appliance's own readings (session, repeat record, track, inputs, speakers and equaliser) exactly as the appliance reported them, with its id, boot, version, reachability and whether this dial may control it. It is `null` when nothing is focused. `time` is the dial's clock; deadlines in `dial` are readings on it. |
| `GET /api/v1/events?since=<boot>-<version>` | A server-sent event stream. Each `change` event carries only the parts that changed since the last one, with the id `<boot>-<version>`. A page that is not at the current version of this boot is sent `resync: true` and fetches the state. At most four pages are served at once, and nothing is built while none is connected. |
| `POST /api/v1/intents/<name>` | A change to the focused appliance, with the body `{"appliance_id": "...", "args": {...}}`. The dial sends it on to the appliance and answers with the appliance's own reply, `{ok, error, version, boot, result, retry_after_s}`, as a 200 even when the appliance refuses it. A bad body is a 400, a name outside the list below is answered `unknown_intent`, and an appliance that takes more than six seconds is a 504 `timeout`. The arguments are never logged, because they can hold a speaker's PIN. |
| `POST /api/v1/actions/<name>` | Things the dial does itself: `focus`, `volume_set`, `volume_step` (one configured step; its `direction` is 1 for up or -1 for down), `mute_toggle`, `start_failure_dismiss`, `status_close` (closes an update result card), `dial_restart`, `dial_shutdown`, `dial_update_check` (starts a check; its outcome arrives in the state's `update_check`), `dial_update` (starts the dial's own update), `dial_wifi_setup` (asks the Wi-Fi manager to put up the dial's setup hotspot; refused with `network_busy` or `wifi_setup_failed`), `dial_wifi_setup_cancel` (asks it to rejoin the previous network) and `presence`. `dial_restart`, `dial_shutdown`, `dial_update_check`, `dial_update`, `dial_wifi_setup`, `dial_wifi_setup_cancel` and `presence` are refused with `local_only` on the development listener. The answer is `{"ok": true}` or `{"ok": false, "error": "..."}` with a 4xx status; `dial_update` and `dial_wifi_setup` answer a 504 `no_answer` if the request takes more than seven seconds. |
| `POST /api/v1/settings`, `POST /api/v1/panel/<wake\|sleep\|activity>`, `GET /api/v1/info` | The pull-down settings, the panel's sleep and wake, and the information sheet. |
| `GET /api/v1/artwork/<key>`, `GET /api/v1/logo/backdrop` | The held artwork and its blurred backdrop, and the backdrop of the logo. |

The intents the page sends are `outputs.set` (a speaker on, off or its level),
`output.pin.submit`, `output.eq.set`, `output.eq.reset`, `repeat.arm`,
`repeat.seek` (play, or restart from the beginning), `repeat.transport` (stop),
`outputs.save_default` (the Auto-Start pin on the speakers sheet) and
`outputs.resume` (the pause sign in place of the mute button). Volume
and mute stay on the dial's own actions, so the dial's rule for which
appliance a knob turn reaches is the only way to change them.

### Previewing the page without a dial

`tools/hd_page_preview.py` serves the page from the dial's real HD server, with
a stand-in for the rest of the dial behind it, so you can see the page in any
state without a dial or an appliance. It is the same set-up the browser tests
use. It needs the dial's Python dependencies, as the tests do, and uses no
display or hardware. Run it from the repository root:

```
python3 tools/hd_page_preview.py --scenario replaying
```

and open the address it prints (the server listens on the loopback address
only, as it does on the dial; `--port` changes the port, 8080 by default).
`--list` prints the scenario names. They cover each state the page can draw:
playing with and without artwork, nothing playing, the replay row in its
states, the equaliser, the warning and notice cards, the PIN keypad, the
power card, an unreachable appliance and a dial that has lost its network.
The default is `playing_artwork`.

To watch the page move between states, give it a script, a JSON list of
`[delay_seconds, scenario]` steps, each played that long after the one before:

```
python3 tools/hd_page_preview.py --script tests/hd_scripts/journey.json
```

An unknown scenario name or a negative delay is refused when it starts.

The page is live. Sleep and the pull-down settings work, and a setting you
change stays changed until you stop the preview; nothing is written to disk.
Pressing play, or back to the start, in the replay row sends `repeat.seek` and
moves to the `replaying` scenario, and stop sends `repeat.transport` and moves
back to `playing_artwork`. Every other action and intent is accepted and
printed, without any PIN, and changes nothing. Stop it with Ctrl-C.

## Troubleshooting

**The screen is black after boot.** Check that the kiosk service is running
(`systemctl status autostream_dial_kiosk`) and read its log
(`journalctl -u autostream_dial_kiosk`). The service only starts where the
installer left its marker file; if you selected the HD screen type without
installing with `--hd`, there is no kiosk. The kiosk waits for the dial's page
server, so also check `systemctl status autostream_dial`. A black screen after a
long idle is usually the dial's sleep, so touch it.

**The screen shows Starting... and stays there.** The boot has finished but the
kiosk has not painted its page yet, or has failed to start. Check
`systemctl status autostream_dial_kiosk` and
`journalctl -u autostream_dial_kiosk`.

**The page says it is reconnecting.** The browser is running but the dial
service is not answering. Restart `autostream_dial` and read its log.

**The screen shows a graphics error or is very slow.** Check that the
installer's boot changes took effect (they need a reboot): `dtoverlay=vc4-kms-v3d`
should be in the boot configuration and `ls /dev/dri` should list a `card`
device. The browser's own output, including any error it prints, is in the
kiosk's log (`journalctl -u autostream_dial_kiosk`). The kiosk always starts
`cog` with its GLES renderer, so the scrambled picture that its default
renderer draws on a Pi 5 cannot appear; if you see one, check that the unit
in `/etc/systemd/system/autostream_dial_kiosk.service` has not been edited.

**Touch does nothing, or hits the wrong place.** The browser reads the
touchscreen directly, so check the panel's own USB or DSI touch connection and
that the kiosk's account is in the `input`, `video` and `render` groups
(`id autostream-kiosk`; a change of group needs the kiosk restarted).

**Brightness does nothing on an HDMI panel, or the panel never switches off.**
By default the panel is dimmed when it sleeps, not switched off; turn on
**Switch the panel off when asleep** if you want it powered down. The dial can
only control an HDMI panel that answers DDC/CI. Check that the
module is loaded (`lsmod | grep i2c_dev`), that a `/dev/i2c-*` device exists,
that the dial's account is in the `i2c` group (`id autostream`; a change of
group needs the dial service restarted, or a reboot) and that the panel's own
menu has not turned DDC/CI off. The dial logs a line naming the bus when it
finds a panel (`HD panel: DDC backlight on`). If the panel does not answer, the
screen goes black but the panel's own light stays on.

**The panel shows a ghost image or marks after waking.** Turn off **Switch the
panel off when asleep**. Some panels are left with image retention after being
powered down, and it can take a period of continuous running to clear.

**An appliance shows Not authorised.** Allow the dial on that appliance, as for
any dial: [Getting Started](GETTING-STARTED.md#authorizing-the-dial).

## Next steps

- [Using the Screen](USING-THE-SCREEN.md): the small SPI screen, with the same
  pages in a smaller form.
- [Getting Started](GETTING-STARTED.md): setting a dial up from the appliance.
- [Build Guide](BUILD-GUIDE.md): the OS and the SPI hardware.
- [Architecture](ARCHITECTURE.md): how the HD page fits into the dial software.
