# autostream dial: 2.8 inch screen

Part of autostream from lo-tech. [Back to the autostream product page](https://www.lo-tech.co.uk/autostream/)

This page is for the 2.8 inch panels, 320x240 (ILI9341 and ST7789). For the things
every dial screen does (idle screen, clock, warnings, Wi-Fi setup and updates),
see [Using the Screen](USING-THE-SCREEN.md).

## Layouts

These panels have four layouts, chosen with the **Layout** setting on the
appliance's **Setup > Dials** card. **Small**, **Medium** and **Large** show the
appliance name, artist and track over the artwork with round buttons in a familiar
mobile style, and differ only in how big the buttons are. They start on Medium.
**Tiny** is a plain 2x2 grid of controls, and works as described for the
[small screens](SCREEN-SMALL.md), except that a speaker's PIN page
and the settings menu are described below.

The same screen at Small, Medium and Large:

<img src="images/showcase/spi-dial/small/now-playing.png" width="142" alt="Now playing in the Small layout, with the smallest round buttons"> <img src="images/showcase/spi-dial/now-playing.png" width="179" alt="Now playing in the Medium layout"> <img src="images/showcase/spi-dial/large/now-playing.png" width="217" alt="Now playing in the Large layout, with the biggest round buttons">

The rest of this page shows Medium. A layout change takes effect at once. The
ILI9341 panel also has a **Display Speed** setting on the same card, for how fast
the screen is driven; see the
[Build Guide](BUILD-GUIDE.md#optional-spi-display-module).

## Idle and start-up screens

<img src="images/showcase/spi-dial/idle.png" width="179" alt="Idle screen showing the autostream logo full size, a round settings button top left and the Wi-Fi icon top right">

*Rich idle screen: the logo, the settings button (top left) and the Wi-Fi
icon (top right).*

<img src="images/showcase/spi-dial/starting.png" width="179" alt="Starting splash reading &quot;Starting...&quot; over three dots on a dark card">

*Rich panel: the word over three quiet dots, on a card.*

## Now playing and touch controls

While something is playing, the appliance name, artist, track and volume
show at the top and bottom of the artwork. Artwork, artist and track shown
here are stand-ins, not a real recording:

<img src="images/showcase/spi-dial/now-playing.png" width="179" alt="Now playing screen: page dots and appliance name top left, speaker icon and volume top right, track and artist over the artwork above round mute, minus and plus buttons">

*Rich now-playing screen. Top: page dots, appliance name, speaker icon and
volume. Bottom: round mute, minus and plus buttons over the artwork.*

The top and bottom bands here are two different tap targets that happen to
both show a speaker icon, easy to mix up:

- The **top-right speaker icon and volume number** open the
  [outputs list](#per-output-control) (rich panels only, see below).
- The **bell**, when the dial has warnings, sits in the top band beside the
  volume (on a compact panel, beside the page dots). Tap it to read them; see
  [The warning bell](USING-THE-SCREEN.md#the-warning-bell).
- The **round mute button** at the bottom left toggles mute. It shows the
  crossed-speaker icon; when muted, the whole button glows red, fading slowly
  between pale and solid red, so you can see the state at a glance even on a
  dim screen. While muted, the controls stay on screen without a tap.

<img src="images/showcase/spi-dial/now-playing-muted.png" width="179" alt="The same now-playing screen with the mute button glowing red to show muted">

*Muted: the mute button (bottom left) glows red. Nothing else changes:
the appliance is still selected and playing, just silent.*

When every speaker that is playing has paused itself, for example from its
own remote, the mute button shows a pause sign in place of the speaker icon,
glowing red in the same way, and the controls stay on screen. Tap it to start
all of those speakers playing again. A speaker that could only be muted
rather than paused counts as paused here. If any speaker is still playing,
the button stays the ordinary mute button.

<img src="images/showcase/spi-dial/now-playing-paused.png" width="179" alt="The same now-playing screen with the mute button showing a red pause sign">

*Everything paused: a tap on the pause sign starts the speakers again.*

Tapping the artwork itself (the middle of the screen, between the name at
the top and the buttons at the bottom) hides the controls for about six seconds, so you can see the artwork
without anything overlaid. Tap anywhere on the screen to bring them
back before the six seconds is up. If the dial has warnings, a bell on a dark
disc stays in the top-right corner of the bare artwork, and a tap on it opens
its card at once.

Other taps on this screen:

- The **appliance name** (top left, next to the page dots) opens the
  [appliance selector](#appliance-selector), rich panels only.
- **Minus** and **plus** (bottom centre and right) step the volume down or
  up by the configured step size. Hold either down to repeat.

The screen also follows changes made elsewhere. If you switch a speaker,
change a volume, mute, turn repeat on or off, or adjust the equaliser on
another dial or in the appliance's web page, this screen shows it within a
second or so, and so does a new track, with its artist and artwork. A dial
that misses the news, for example because it was out of reach for a moment,
catches up within a few seconds on its own.

## Page dots

The dots next to the appliance name show which page is open, and tapping them
moves to the next:

- **Main** (now playing): the left dot.
- **Repeat**: the middle dot, only present if a recording is available to replay.
- **EQ**: the third dot, only present if the appliance being followed supports
  bass and treble control.

Pages with nothing to show are skipped. Leaving the repeat or EQ page this way
brings you back to the now-playing screen with its controls showing.

## Appliance selector

Tapping the appliance name opens a list of every appliance the dial can see and
control:

<img src="images/showcase/spi-dial/appliances.png" width="179" alt="Appliance list: a round close button and an up and down button over a card of three rows, the first with a play glyph">

*The appliance list: a card of rows under a round close button (X) and one
up and down button. The row that is playing shows a play glyph.*

Tap a row to switch the dial's focus to that appliance. This works whether
it's currently playing or idle. Tap the X to close the list without
changing anything. The up and down button scrolls the list if there are
more appliances than fit on one screen: its left half moves it up a row and
its right half down a row, and the rows slide smoothly into place. You can
change how many rows a tap moves; see [List settings](BUILD-GUIDE.md#list-settings).

Appliances that have authorized this dial are listed first, then those that
have not. Within each group, appliances that are playing come before idle ones,
then they are in name order.

An appliance that has not authorized this dial is listed too, dimmed, with
**Not authorised** in place of the playing glyph or volume. Tapping that row
does not switch to it. Instead it opens a short full-screen hint, "Allow this
dial in &lt;appliance name&gt;'s web UI (Setup, Dials)", and going back from the
hint returns to the list. To fix it, open that appliance's web page, go to
**Setup > Dials**, find this dial's card and turn on **Allow dial to control this
appliance** (see [Getting Started](GETTING-STARTED.md#authorizing-the-dial)).
The row returns to normal once the appliance has accepted the dial and the
dial has next checked in with it.

An appliance that has not authorized the dial doesn't wake the screen or receive volume or mute.

## Repeat and replay

The repeat feature holds a recording so it can be replayed later. Before
one is running or held, the repeat page doesn't exist at all: the page
dots skip straight over it. Once a recording is available, it has two
layouts depending on state.

### Enable

Shown while a record is playing with Repeat Play available:

<img src="images/showcase/spi-dial/repeat-enable.png" width="179" alt="Repeat enable screen: the artwork with one wide Repeat Play button holding an on switch">

*Rich: the artwork, with one wide **Repeat Play** button holding its
switch. The switch is white with its knob at the right when Repeat Play is
on, and an outline with its knob at the left when it's off. Tap the
button to flip it. Tapping the artwork hides the controls for a few
seconds, as on the now-playing page. The appliance turns Repeat Play off by itself
once no speaker has been on for 5 minutes, keeping the recording.*

### Replaying

Shown once a recording is replaying, or stopped and ready to replay:

<img src="images/showcase/spi-dial/replaying.png" width="179" alt="Replaying screen: round Restart and Stop buttons either side of the position read-out">

*Rich: round Restart and Stop buttons either side of the position read-out
("elapsed / total"), which is not a button. Restart goes back to the beginning; Stop fades the replay out and leaves
the recording ready to replay. The counter matches what you hear.*

### Replay picker

From the idle screen, tapping anywhere (when a replay is actually held)
opens a picker to choose which appliance's recording to start from
the beginning:

<img src="images/showcase/spi-dial/replay-picker.png" width="179" alt="Replay picker list showing two appliances and their recording lengths">

*Rich: the same card of rows as the other lists. Each row shows an
appliance name and how much recording it's holding.*

Tapping a row starts that recording playing from the beginning straight
away and follows it on screen. On rich layouts the now-playing
screen shows the replay's position in a read-out at the top right for about
ten seconds, so you can see it has started, then fades it away.

## Per-output control

Only for appliances that support it. Opened by tapping the volume read-out (the
speaker icon and number, top right of the now-playing, repeat or EQ page). Closing
the list, or leaving it alone until it times out, takes you back to the page you
opened it from:

<img src="images/showcase/spi-dial/speakers.png" width="179" alt="Speakers list: Lounge with a dot and level 45, Kitchen at 30, Dining Room and Bedroom off">

*The speakers list: a level shows for each speaker that is switched on, and
nothing for one that is off. A speaker in the appliance's Auto-Start set has
a dot after its name.*

A speaker that was paused on the speaker itself (an Apple TV remote's Pause,
for example) shows **Paused** in place of its level. Tap it to start it again,
as its own Play would; the list stays open. A speaker that is on but muted
shows **Muted** in place of its level.

Tap any other row to open that output's own detail page:

<img src="images/showcase/spi-dial/speaker-detail.png" width="179" alt="A speaker's page: its name and an on switch on a card, with a level bar between round minus and plus buttons below">

*A speaker's own page: its switch (white, knob at the right = on), and a
level bar with its own minus and plus, independent of the appliance's master
volume.*

Tap the round X at the top left to go back to the list, or the switch row to
turn the speaker on or off. While it is off, the level bar and its buttons
are dimmed. Compact layouts have no volume read-out to tap, so this is not available
there.

### Entering a speaker's PIN

If a speaker needs pairing (a new Apple TV, for example), switching it on
makes it show a PIN on the TV, and on the 2.8 inch panel a keypad opens on
the dial:

<img src="images/showcase/spi-dial/speaker-pin.png" width="179" alt="The PIN keypad: the speaker's name and a round X top left, &quot;Enter the PIN shown on the TV&quot; over four boxes, and the number keys with delete and OK on the right">

*The keypad: the speaker's name, four boxes for the digits, and the keys.*

Type the 4 digits and press **OK**; OK only lights up once all four are in,
and the delete key takes the last digit back. While the appliance checks the
PIN the card says **Pairing...**, and when the speaker is paired the keypad
closes and the speaker's page shows **Paired** for a moment.

<img src="images/showcase/spi-dial/speaker-pin-wrong.png" width="179" alt="The keypad after a wrong PIN: red boxes and the line &quot;That PIN was not accepted. A new PIN is showing on the TV.&quot;">

*A wrong PIN: the boxes turn red and the line under them says so.*

If the PIN is wrong, the line under the boxes says so; an Apple TV usually
shows a new PIN at the same time, and the line tells you when it has. After
several quick attempts the line asks you to wait, counting the seconds down,
and the keys are greyed out until it is time. The round **X** closes the
keypad and goes back to the speaker's page; it also closes by itself if the
speaker stops waiting for a PIN. A speaker that asks for its PIN a few
seconds after you switch it on (an Apple TV often does) opens the same
keypad. The digits you type stay on the dial and are never written to its
logs.

The Tiny layout has no keypad. There the page reads **Pair in
Autostream**: enter the PIN in the appliance's web UI, where the prompt
appears, then try again. Tap anywhere to go back.

If a speaker you switched on from the dial does not start, a page reads
**Could not start** with the speaker's name and a short reason. It shows only
on the main screen, the speaker list or a speaker's page, and never wakes a
sleeping screen. Tap anywhere to go back.

## EQ page

Reached by cycling the page dots to the third page:

<img src="images/showcase/spi-dial/equaliser.png" width="179" alt="EQ page: Bass and Treble, each with a dB reading and a bar between round minus and plus buttons">

*Bass over Treble, each with its own reading in dB, a bar, and its own round
minus and plus.
The master volume still shows top right, and tapping it opens the outputs
list as on the other two pages; there's no mute control on this page.*

## Info page

Opened from the first row of the [settings menu](#settings-menu). It shows
read-only details about the dial itself: the Wi-Fi network, its signal, the IP
address, the dial's configured name, the firmware version, free disk space, and
the SD card's remaining health, where monitoring is turned on.

<img src="images/showcase/spi-dial/info-list.png" width="179" alt="Info list showing field names and values side by side, starting with WiFi and Signal">

*Rich: a card of rows, name and value together, scrolled by the up and down
button. Rows aren't tappable here, there's nothing more to drill into.*

Values fill in within about a second of opening the page. The page closes by itself
after a short while without a touch.

## Settings menu

The round settings button at the top left of the idle screen opens a menu:

<img src="images/showcase/spi-dial/settings.png" width="179" alt="Settings menu: a card of rows, the first four being Info, Software update, Change or set PIN and Wi-Fi setup, each with a chevron, under a round close button">

*The settings menu. Each row opens a page of its own, and each page's round X
comes back here. There are five rows and four fit on a page: the up and down
buttons scroll to the last, Restart.*

- **Info** opens the [Info page](#info-page).
- **Software update** checks for and starts an update of the dial's own
  software (below).
- **Change or set PIN** sets the dial's own PIN on a keypad (below).
- **Wi-Fi setup** puts the dial into its Wi-Fi setup mode so you can pick a
  different network (below).
- **Restart** restarts the dial, after asking first (below).

The round **X** closes the menu, and like the other lists it closes by itself
after a short while without a touch.

### Software update

<img src="images/showcase/spi-dial/software-update.png" width="179" alt="Software update card: &quot;0.8.1 is available&quot; over &quot;Version 0.8.0, stable&quot;, with a wide Update to 0.8.1 button">

*An update is available: the card names it, and the wide button starts it.*

The card shows the installed version and the dial's update channel, and a
status line. Opening it checks for a newer release, unless the dial checked
a few minutes ago, in which case it shows that result. The status line reads
**Checking...** while it looks, **Up to date**, the new version with **is
available**, or **Could not check** if the dial could not reach the release
server.

<img src="images/showcase/spi-dial/software-update-checking.png" width="179" alt="The same card while it looks: &quot;Checking...&quot;">

The wide button reads **Check for update**, or **Update to** and the new
version once one is found. Update asks first, on the same card:

<img src="images/showcase/spi-dial/software-update-confirm.png" width="179" alt="The confirmation: &quot;Update this dial?&quot; and &quot;It will restart when the update is done.&quot;, with a wide Update button">

Press **Update** to start it, or the round X to go back without updating.
Once it starts, the **Updating...** card takes over the screen, exactly as
for an update started from the appliance; see
[Software update cards](USING-THE-SCREEN.md#software-update-cards). If an update is already
running, or one was started a moment ago, the card says so and nothing more
happens.

### Change or set PIN

The dial's PIN protects its settings and its updates. **Change or set PIN** opens the same keypad a speaker's PIN
uses, titled **PIN**, and takes you through up to three steps:

1. **Enter the current PIN.** Only when the dial has a PIN. A wrong one says
   **Wrong PIN** and stays on this step; after several wrong tries the line
   asks you to wait, counting down, and the keys are greyed out until then.
2. **Enter a new PIN.** Exactly 4 digits.
3. **Enter it again.** If the two do not match, the keypad says **PINs did
   not match** and goes back to step 2 with both cleared.

With no PIN set it starts at step 2. When the new PIN is saved, a card says
**PIN changed successfully** (or **PIN set successfully** when there was none
before). If it could not be saved, the card says **Could not change the PIN**
and the PIN stays as it was. Either card has one wide **Done** button and a
round X, both back to the settings menu. The round X on the keypad leaves at
any step and keeps nothing.

A PIN longer than 4 digits keeps working over the
network but cannot be typed on the keypad: the first step then says **Change
this PIN in the web UI**. Change it from the appliance's Dials page to a
4-digit one.

**Forgotten the PIN?** If the dial was installed with an install PIN (the
installer asks for one, the same way the appliance's installer does), that
PIN is accepted in place of the current PIN for the first 30 minutes after
the dial starts. Restart the dial, then enter the install PIN at step 1 and
set a new one. After 30 minutes only the dial's own PIN works.

### Wi-Fi setup

**Wi-Fi setup** is for moving the dial to another network, or choosing a
different one at the same place. It asks first: **Switch to Wi-Fi setup mode**
over **to change network?**, with a round X to go back and a wide **Continue**.

<img src="images/showcase/spi-dial/wifi-setup-confirm.png" width="179" alt="Wi-Fi setup confirmation: &quot;Switch to Wi-Fi setup mode to change network?&quot; with a round close and a wide Continue button">

Press **Continue** and the card reads **Starting Wi-Fi setup mode**. The dial
leaves its network and puts up its own hotspot, which takes up to about half a
minute, and then the [Wi-Fi setup screen](USING-THE-SCREEN.md#wi-fi-setup-screen) takes over.
Until you choose a network the dial is off the network, so playback from it
stops responding.

If it did not start, the card says why and Continue comes back: **Network
busy. Try again in a moment.** when the dial was already changing its network,
or **Could not start Wi-Fi setup.** for anything else, including a request that
had not produced the setup screen after a minute.

### Restart

<img src="images/showcase/spi-dial/restart-confirm.png" width="179" alt="Restart card: &quot;Restart this dial?&quot; with a round close and a wide Restart button">

*Restart asks first.*

Press **Restart** to restart the dial, or the round X to go back. The
**Restarting...** screen then shows until the dial goes down, as for the
[No WiFi card's Restart](USING-THE-SCREEN.md#the-warning-bell). A second restart straight
after the first is refused.

## Warnings on this panel

The bell is in a round button at the top left while idle:

<img src="images/showcase/spi-dial/idle.png" width="179" alt="Idle screen with the settings button top left and the Wi-Fi icon top right">

*Idle with nothing to report: the settings button.*

<img src="images/showcase/spi-dial/idle-warnings.png" width="179" alt="The same idle screen with a bell showing the count 2 in the settings button's place">

*Idle with two warnings.*

While playing with the controls shown it sits beside the volume, and the
appliance name is shortened to make room:

<img src="images/showcase/spi-dial/now-playing-warnings.png" width="179" alt="Now playing with a bell showing the count 2 beside the appliance name">

With the controls hidden it is on a dark disc in the corner of the artwork. A tap
on the bell opens its card straight away; a tap anywhere else brings the controls
back first.

<img src="images/showcase/spi-dial/now-playing-artwork-only-warnings.png" width="179" alt="Resting artwork with the bell on a dark disc in the corner">

A card:

<img src="images/showcase/spi-dial/appliance-warning-paged.png" width="179" alt="A warnings card reading Turntable stylus and Change now, with a round close top left and a round next top right">

*One warning at a time, on a card: a round close (X) top left, a round next
(>) top right, and the bell in the warning's colour between them. At the
foot it says where the warning comes from and which of the bell's warnings
this is ("Turntable · 1 of 2"). The dial's own warnings (No WiFi, microSD
card and Update this dial) show "This Dial" as their source, whatever the
dial is called.*

<img src="images/showcase/spi-dial/no-wifi.png" width="179" alt="No WiFi card with Close and Restart">

*Rich: the card fills the panel, with Restart as one wide button along the
bottom.*

<img src="images/showcase/spi-dial/restarting.png" width="179" alt="Restarting splash reading &quot;Restarting...&quot; over three dots on a dark card">

*Shown from the moment you tap Restart until the reboot actually takes the
screen down. The rich panel shows it on a card over three quiet dots; the
others show the word alone.*

<img src="images/showcase/spi-dial/sd-health.png" width="179" alt="SD card warning for a worn microSD card">

<img src="images/showcase/spi-dial/appliance-warning.png" width="179" alt="An appliance's warning card with Close alone">

## Wi-Fi setup screens

<img src="images/showcase/spi-dial/wifi-setup.png" width="179" alt="Wi-Fi setup screen: &quot;Wi-Fi setup&quot; over &quot;autostream-dial_1A2B&quot; and &quot;Connect your phone to this network to continue set up.&quot;, with a wide Cancel button">

*Rich: the screen for a setup you asked for.*

<img src="images/showcase/spi-dial/wifi-setup-recovery.png" width="179" alt="The recovery variant: the same title and hotspot name, &quot;Looking for the saved network. Restart if stuck.&quot; and a wide Restart button">

*The dial could not reach its saved network.*

<img src="images/showcase/spi-dial/wifi-setup-first-run.png" width="179" alt="The first-run variant: the title and hotspot name with no button">

*A dial with no network saved yet.*

## Next steps

- [Using the Screen](USING-THE-SCREEN.md): what every dial screen does.
- [Getting Started](GETTING-STARTED.md): setting the dial up from the appliance's
  web interface.
- [Build Guide](BUILD-GUIDE.md): fitting the screen and touch panel.
