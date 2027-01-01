# autostream dial: HD dial

Part of autostream from lo-tech. [Back to the autostream product page](https://www.lo-tech.co.uk/autostream/)

An HD dial is an autostream dial with a full-size touchscreen instead of the
small SPI panel. It runs the same dial software as every other dial, so it
follows the same appliances, uses the same authorization and takes the same
updates. The difference is the screen: instead of drawing small frames to an
SPI display, the screen is a web page shown full-screen by a small browser on
the dial.

A 512MB board such as a Pi 3 Model A+ is enough.

## What you need

- A Raspberry Pi with a GPU that the KMS graphics driver supports: a Pi 3,
  Pi 4 or Pi 5. The kiosk is light. The browser and its two helper processes
  use about 140MiB on a Pi 3 Model A+, so even a 512MB board is enough. A Pi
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

The dial dims the panel; it never switches it off unless you ask (see
[The clock, sleep and waking](#the-clock-sleep-and-waking)). How it dims depends on the panel:

- **DSI panel with a backlight**: the dial dims it.
- **HDMI panel that supports monitor control (DDC/CI)**, as many do: the dial sets its
  brightness through the day (Day, Evening and Night levels, as on a small dial), and turns
  it right down when the screen sleeps.
- **HDMI panel that does not**: the page blacks out the picture and the panel's own
  backlight stays on.
- **Panel the dial cannot control**: the page dims the picture itself, following the same
  levels.

## Installing

Run the dial installer with the `--hd` flag on a fresh install:

```bash
curl -fsSL https://raw.githubusercontent.com/lo-tech-systems/autostream/main/dial_bootstrap.sh | sudo bash -s -- --hd
```

This adds the kiosk browser, selects the **HD touchscreen** screen type and sets the Pi up to
drive the screen. See [what the installer changes](SYSTEM-MAINTENANCE.md#what-the-installer-changes-on-the-system).

Running the installer again over a dial that is already installed keeps the
dial's name, PIN and settings and its screen type. A plain run leaves an HD dial
an HD dial, and the `--hd` flag over an SPI dial turns it into an HD dial,
keeping its name, PIN and other settings. To turn an HD dial back into an SPI
dial, change its screen type on the appliance's Setup page.

While the dial boots, a screen on the HDMI or DSI output shows "Starting...", and it shows
"Shutting down..." at shutdown and reboot.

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

<img src="images/showcase/hd-dial/idle-1024x600.png" width="480" alt="HD dial with nothing playing: the appliances and speakers on the left, the autostream logo and volume controls on the right">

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

<img src="images/showcase/hd-dial/speakers-in-use-1024x600.png" width="480" alt="HD dial speaker list scrolled, with one speaker marked In Use by CD Player">

The left side lists the appliances the dial can see in its top third, with
the speakers of the followed appliance below. Each list scrolls on its own.
When a list has more to show, the card at its edge fades out and the next
heading sits over it, so you can tell there is more to scroll to. Tap an
appliance to make the dial follow it. The row for the one being followed is
highlighted, and it scrolls into view when the dial changes appliance by
itself, unless you have just scrolled that list.

Appliances that have authorized this dial are listed first, then those that
have not. Within each group, appliances that are playing come before idle ones,
then they are in name order.

- An appliance on a different release from the dial shows **Needs an update**; the dial cannot control it until both match.
- An appliance that is not answering shows **Not responding** and its
  controls are disabled while it is followed.
- An appliance that has not authorized this dial shows **Not authorised**.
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

<img src="images/showcase/hd-dial/now-playing-jazz-1024x600.png" width="480" alt="HD dial now playing: cover art, track and artist above the mute and volume controls">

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

<img src="images/showcase/hd-dial/replaying-1024x600.png" width="480" alt="HD dial replaying, with the back to start and stop buttons and the position timer">

If the followed appliance can repeat and replay, a row above the track holds
its replay controls. While something is playing live, the row holds the
**Repeat Play** switch, which turns Repeat Play on or off, as on the small screen.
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
  appliance confirms the replay has ended, the row shows the recording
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
[Repeat and replay](SCREEN-2-8-INCH.md#repeat-and-replay) for what these
mean.

### Equaliser page

<img src="images/showcase/hd-dial/equaliser-six-band-1024x600.png" width="480" alt="HD dial equaliser page with six band sliders and the response graph">

If the followed appliance supports it, an equaliser icon sits beside the track
line. It opens the equaliser page for that appliance: sliders for each band
(six bands), a live
graph of the resulting response, and **Reset** to put every band back to flat.
Tap the back arrow to return. The page closes by itself after a minute
without a touch, and when the screen goes dark or shows the clock.

### Pull-down settings and information

<img src="images/showcase/hd-dial/pulldown-1024x600.png" width="480" alt="HD dial pull-down panel with screen settings, software buttons and the dial's details">

Pull the handle at the top of the screen down (or tap it) to open a sheet:

- **Brightness** slider. It sets the level in use now: Day in daylight, Evening from
  sunset to sunrise and during night hours. The other levels are set on the appliance
  (see [Settings on the appliance](#settings-on-the-appliance)).
- **Idle after**: 1 min, 5 min, 15 min or Never. After this long with nothing playing
  the screen goes dark, or shows the clock.
- **Sleep now**, which goes idle straight away: the screen shows the clock if the dial
  is set to show one, and goes dark otherwise.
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
by itself after a minute without a touch, and when the screen goes dark or shows the
clock.

To shut the dial down, press the power button. The dial asks **Shut down?**;
choose **Shut down** to go ahead or **Cancel** to leave things as they are.
Once you confirm, the screen reads **Shutting down...** and then the shutdown
screen takes over. Wait for the screen to go dark before taking the power
away, and unplug and replug the dial to start it again. If the dial does not
switch off, a card says so; press **OK** and you can try again. Only the dial's
own touchscreen can do this: the development page refuses it.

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

<img src="images/showcase/hd-dial/warning-stylus-1024x600.png" width="480" alt="HD dial warning card for a turntable stylus, with Close">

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

### The clock, sleep and waking

After the **Idle after** time with nothing playing, the screen either shows a clock or
goes black and says "Touch to wake", depending on **When idle** on the dial's card on the
appliance (see below). The clock is a large 24-hour clock in light grey on black, in the
dial's time zone. Its colon stays lit for about a second and unlit for about a second,
with a brief fade between. It appears only once the dial has the time from the network.

On a panel with a backlight (including an HDMI panel the dial controls over DDC/CI) the
brightness follows the time of day: the Day level in daylight, the Evening level from
sunset to sunrise, and, during night hours if you set them, the Night level for the clock
(0 means the screen goes dark). A dark screen has its brightness turned down to the
minimum, and the panel stays powered. The screen wakes when something starts playing, or
when you touch it, and the brightness comes straight back. A touch on the clock or a dark
screen only wakes it: it never presses a control, so touch again to use what is under your
finger.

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

With this setting on, the panel is switched off only when the screen goes dark by itself:
after the **Idle after** time, when you press **Sleep now**, or when night hours begin
with the Night level at 0. That is one switch-off and one switch-on a night. Moving a
brightness slider to 0, or changing **When idle** on the dial's card, never switches the
panel off; the screen goes dark with the panel dimmed to its minimum instead.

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
shows **When idle**, **Idle after**, **Night hours** and the **Brightness** levels
(**Night**, **Evening** and **Day**) in place of the rotate, colour order, size, layout and
touch rows, which only matter to an SPI panel. **Idle after** and the level in use are the
same settings as in the pull-down sheet. There is no **Show dial screen** button because an
HD dial has no frame to show. The card also has the dial's **Location**, which sets its
time zone, sunrise and sunset, and Wi-Fi country (see
[Dials](../SETUP-DIALS.md#location)).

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

This is a developer feature. See
[Trying the HD page from a laptop](../TROUBLESHOOTING.md#trying-the-hd-page-from-a-laptop).

## Troubleshooting

**The screen is black after boot.** Check that the kiosk service is running
(`systemctl status autostream_dial_kiosk`) and read its log
(`journalctl -u autostream_dial_kiosk`). The service only starts where the
installer left its marker file; if you selected the HD screen type without
installing with `--hd`, there is no kiosk. The kiosk waits for the dial's page
server, so also check `systemctl status autostream_dial`. A black screen after a
long idle is usually the dial's sleep, or the clock during night hours with the Night
level at 0, so touch it.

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

**The clock does not appear.** Check that **When idle** is set to **Clock** on the dial's
card. The clock waits until the dial has the time from the network, so a dial that cannot
reach a time server stays dark instead. During night hours with the Night level at 0 the
clock shows at the panel's lowest brightness, or the screen goes dark if **Switch the panel
off when asleep** is on.

**The screen is dimmer in the evening.** That is the Evening level, used from sunset to
sunrise. Set it on the dial's card, or set the dial's location if sunset seems to come at
the wrong time (until a location is set, the dial uses the main city of its time zone).

**An appliance shows Not authorised.** Allow the dial on that appliance, as for
any dial: [Getting Started](GETTING-STARTED.md#authorizing-the-dial).

## Next steps

- [Using the Screen](USING-THE-SCREEN.md): the small SPI screen, with the same
  pages in a smaller form.
- [Getting Started](GETTING-STARTED.md): setting a dial up from the appliance.
- [Build Guide](BUILD-GUIDE.md): the OS and the SPI hardware.
- [Dial screens](../architecture/dial-screens.md): how the HD page fits into the dial software.
