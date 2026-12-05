# autostream dial: Using the Screen

This guide covers the optional dial screen: what each page shows, what
happens when you tap it, and how the pages fit together. It doesn't cover
setup or configuration; see [Getting Started](GETTING-STARTED.md) for
that, and the [Build Guide](BUILD-GUIDE.md) for fitting the screen and
touch panel in the first place. It covers the small SPI screens. A dial
with a full-size HDMI or DSI touchscreen has its own page: see
[HD dial](HD-DIAL.md).

The screen has four layouts, chosen with the **Layout** setting on the
appliance's Setup, Dials page. **Tiny** is a plain 2x2 grid of controls with
no text labels beyond what's strictly needed; this guide calls it the compact
layout. **Small**, **Medium** and **Large** are the full "rich" layout: the
appliance name, artist and track over the artwork, round buttons in a familiar
mobile style, and a few extra pages that Tiny doesn't have room for. The three
differ only in how big the round buttons are, so you can pick by eye what
suits your fingers and the panel. Which layouts you are offered depends on the
screen type:

- The 2.8 inch panels (ST7789 320x240 and ILI9341) offer Tiny, Small, Medium
  and Large, and start on Medium.
- The 1.8 inch (160x128), 1.44 inch (128x128) and 1.3 inch (240x240) panels
  offer Tiny only, so the setting isn't shown for them.

A layout change takes effect at once. The ILI9341 panel also has a **Display
Speed** setting on the same page, for how fast the screen is driven; see the
[Build Guide](BUILD-GUIDE.md#optional-spi-display-module). Screenshots below
are marked rich or compact; where a page looks the same either way, only one
is shown. Where Tiny on the 1.8 inch panel differs in a way that matters, this
guide says so.

Everything in this guide needs the touch panel to interact with. A screen
fitted without a touch panel still shows the same pages, but taps do
nothing: turn the dial's rotary control to change volume, as before.

A control lights up the moment your finger touches it and stays lit while
your finger is on it, and it acts when you lift your finger, as long as you
are still on it. Slide off before lifting and the touch is cancelled: the
light goes out and nothing happens, and sliding onto another control does
not press that one. The exceptions are the controls you hold to repeat:
minus and plus (the volume, a speaker's and the equaliser's) act as soon as
you touch them and keep stepping while you hold. A very quick tap still
shows its light for a moment before the screen changes.

`[ ]` marks a couple of points I couldn't confirm from the code and have
flagged rather than guessed.

## Idle screen

Nothing playing, on any autostream appliance the dial can see, shows the
plain autostream logo:

![Idle screen showing the autostream logo full size, a round settings button top left and the Wi-Fi icon top right](images/showcase/spi-dial/idle.png)

*Rich idle screen: the logo, the settings button (top left) and the Wi-Fi
icon (top right).*

![Idle screen on the small compact panel](images/showcase/spi-dial/compact/idle.png)

*Compact idle screen: the same, just smaller.*

The idle screen has one button and one sign, rich or compact:

- **Top left, the round settings button** opens the
  [settings menu](#settings-menu) on the 2.8 inch panel, and the
  [Info page](#info-page) on the 1.3 and 1.44 inch panels.
- **While the dial has warnings, the bell** takes the settings button's place
  and pulses slowly in its colour. Tap it to read them; see
  [The warning bell](#the-warning-bell). The settings button comes back when
  the warnings have gone.
- **Top right, the Wi-Fi icon** shows the dial's own network status (see
  below). It is a sign, not a button.

Tapping anywhere else on the idle screen opens the replay picker, but only
if a held recording is actually available to replay; otherwise the tap
does nothing. See [Repeat and replay](#repeat-and-replay).

## Wi-Fi status icon

The Wi-Fi icon in the top-right corner has four looks:

![Wi-Fi icon showing three lit signal bars](images/idle-wifi-connected.png)

*Connected: steady bars, one lit for each notch of signal strength.*

The icon flashes when the link is down, alternating every second or so
between a dimmed grey glyph and one of two other looks, depending on what
kind of "down" it is:

![Wi-Fi icon dimmed to grey](images/idle-wifi-flash-grey.png)

*The grey half of the flash, shown either way while the link is down.*

![Wi-Fi icon in red](images/idle-wifi-flash-red.png)

*Lost connection: the flash's other half turns red. This means the dial
was connected at some point since it last started, and has since dropped
off the network.*

![Blank corner where the Wi-Fi icon would be](images/idle-wifi-flash-off.png)

*Still connecting: the flash's other half shows nothing at all, rather
than red. This means the dial hasn't connected since it started up (for
example, straight after a reboot), so dropping to red would wrongly
suggest something has gone wrong, when it may simply not have joined yet.*

The settings button leads to the [Info page](#info-page). When
the dial has been connected and then loses the link, it also raises a
No WiFi warning in the [bell](#no-wifi-and-restart) after a few seconds. A
dial that is still connecting for the first time raises none, so a reboot
does not look like a fault.

## Starting up

The very first frame the screen shows at boot, before the dial has even
finished starting its own backend:

![Starting splash reading "Starting..." over three dots on a dark card](images/showcase/spi-dial/starting.png)

*Rich panel: the word over three quiet dots, on a card.*

![The same starting splash on the compact panel](images/showcase/spi-dial/compact/starting.png)

*Compact panel: the same message, on its own.*

This clears itself automatically once the dial's first status check
completes, replaced by the idle screen or whatever is playing.

## Now playing and touch controls

While something is playing, the appliance name, artist, track and volume
show at the top and bottom of the artwork. Artwork, artist and track shown
here are stand-ins, not a real recording:

![Now playing screen: page dots and appliance name top left, speaker icon and volume top right, track and artist over the artwork above round mute, minus and plus buttons](images/showcase/spi-dial/now-playing.png)

*Rich now-playing screen. Top: page dots, appliance name, speaker icon and
volume. Bottom: round mute, minus and plus buttons over the artwork.*

The top and bottom bands here are two different tap targets that happen to
both show a speaker icon, easy to mix up:

- The **top-right speaker icon and volume number** open the
  [outputs list](#per-output-control) (rich panels only, see below).
- The **bell**, when the dial has warnings, sits in the top band beside the
  volume (on a compact panel, beside the page dots). Tap it to read them; see
  [The warning bell](#the-warning-bell).
- The **round mute button** at the bottom left toggles mute. It shows the
  crossed-speaker icon; when muted, the whole button glows red, fading slowly
  between pale and solid red, so you can see the state at a glance even on a
  dim screen. While muted, the controls stay on screen without a tap.

![The same now-playing screen with the mute button glowing red to show muted](images/showcase/spi-dial/now-playing-muted.png)

*Muted: the mute button (bottom left) glows red. Nothing else changes:
the appliance is still selected and playing, just silent.*

When every speaker that is playing has paused itself, for example from its
own remote, the mute button shows a pause sign in place of the speaker icon,
glowing red in the same way, and the controls stay on screen. Tap it to start
all of those speakers playing again. A speaker that could only be muted
rather than paused counts as paused here. If any speaker is still playing,
the button stays the ordinary mute button.

![The same now-playing screen with the mute button showing a red pause sign](images/showcase/spi-dial/now-playing-paused.png)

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

### Compact controls

On a compact panel, the now-playing screen has no text at all, just
artwork behind a 2x2 grid of controls, and even that grid starts hidden.
Tap anywhere to reveal it for about six seconds:

![Compact controls: page dots top left, mute top right, minus and plus along the bottom](images/showcase/spi-dial/compact/now-playing.png)

*Compact controls, revealed. Top left: page dots. Top right: mute. Bottom:
minus, plus.*

![The same compact controls with the mute cell glowing red to show muted](images/showcase/spi-dial/compact/now-playing-muted.png)

*Muted: the top-right cell glows red, as the mute button does on a larger
panel, and the grid stays up rather than hiding after six seconds.*

![The same compact controls with a red pause sign in the mute cell](images/showcase/spi-dial/compact/now-playing-paused.png)

*Everything paused: the top-right cell shows the pause sign; tap it to start
the speakers again.*

There's no appliance name and no way to open the outputs list from a
compact panel; see the notes on each of those sections below.

The compact layout shows no volume number anywhere: turning the knob changes
the volume, but nothing on the screen says by how much. On the 1.8 inch panel,
which now uses this layout, that also means the appliance selector, the
speakers list, the equaliser, the track and artist, the replay time on the
playing screen and the bell on the repeat pages are not there. On a dial
fitted without a touch panel the grid never appears, so the playing screen is
the artwork alone; use the knob for volume.

## Page dots

The two or three small dots next to the appliance name (or, on compact, on
their own in the top-left cell) show which of up to three pages is open,
and let you move between them:

- **Main** (now playing): the left dot.
- **Repeat**: the middle dot, only present if a held recording is
  available to arm or replay.
- **EQ**: the third dot, only present on rich and larger panels, and only
  if the currently-followed appliance supports bass/treble control. Never
  appears on compact panels at all, even if the appliance supports it.

Tapping the dots cycles to the next available page, skipping any page with
nothing to show, and wrapping back to main. Leaving the repeat or EQ page
this way brings you back to the now-playing screen with its volume overlay
showing, rather than bare artwork.

## Appliance selector

Rich panels only. Tapping the appliance name opens a list of every
appliance the dial can see and control:

![Appliance list: a round close button and an up and down button over a card of three rows, the first with a play glyph](images/showcase/spi-dial/appliances.png)

*The appliance list: a card of rows under a round close button (X) and one
up and down button. The row that is playing shows a play glyph.*

Tap a row to switch the dial's focus to that appliance. This works whether
it's currently playing or idle. Tap the X to close the list without
changing anything. The up and down button scrolls the list if there are
more appliances than fit on one screen: its left half moves it up a row and
its right half down a row, and the rows slide smoothly into place. You can
change how many rows a tap moves; see [List settings](#list-settings).

Appliances that have authorised this dial are listed first, then those that
have not. Within each group, appliances that are playing come before idle ones,
then they are in name order.

An appliance that has not authorised this dial is listed too, dimmed, with
**Not authorised** in place of the playing glyph or volume. Tapping that row
does not switch to it. Instead it opens a short full-screen hint, "Allow this
dial in <appliance name>'s web UI (Setup, Dials)", and going back from the
hint returns to the list. To fix it, open that appliance's web page, go to
Setup, Dials, find this dial's card and turn on **Allow dial to control this
appliance** (see [Getting Started](GETTING-STARTED.md#authorizing-the-dial)).
The row returns to normal once the appliance has accepted the dial and the
dial has next checked in with it.

The screen goes to sleep after 5 minutes with nothing playing on any
appliance the dial may control. It wakes when one of those appliances starts
playing, or when you touch it. A touch on the sleeping screen only wakes it and
never presses anything; touch again to use the control under your finger.

An appliance that has not authorised the dial no longer wakes the screen.
Playing on it does not turn a sleeping panel on, does not keep an idle panel
awake, and does not put a "Playing" view on screen. The dial does not send it
volume or mute either. An appliance that has not answered either way yet is
treated as usable until it refuses.

Compact panels have no name button and so no way to open this list: a
compact dial simply follows whichever appliance is currently reporting
playback.

## Repeat and replay

The repeat feature holds a recording so it can be replayed later. Before
one is running or held, the repeat page doesn't exist at all: the page
dots skip straight over it. Once a recording is available, it has two
layouts depending on state.

### Enable

Shown while a live source is recording, pending, or idle with repeat
switched on:

![Repeat enable screen: the artwork with one wide Repeat Play button holding an on switch](images/showcase/spi-dial/repeat-enable.png)

*Rich: the artwork, with one wide **Repeat Play** button holding its
switch. The switch is white with its knob at the right when repeat is
armed, and an outline with its knob at the left when it's disarmed. Tap the
button to flip it. Tapping the artwork hides the controls for a few
seconds, as on the now-playing page. The appliance disarms repeat by itself
once no speaker has been on for 5 minutes, keeping the recording.*

![The same enable screen on a compact panel, the "Repeat Play" row lit](images/showcase/spi-dial/compact/repeat-enable.png)

*Compact: "Repeat Play" fills the whole bottom row. While repeat is armed
the row is lit, with dark text; disarmed, the text is white on the
artwork. Tap the row to flip it, or the dots cell top left to back out.*

### Replaying

Shown once a held recording is running (or paused in Hold, ready to
start):

![Replaying screen: round Restart and Stop buttons either side of the position read-out](images/showcase/spi-dial/replaying.png)

*Rich: round Restart and Stop buttons either side of the position read-out
("elapsed / total"), which is not a button. Restart seeks back to the beginning; Stop fades the replay out and returns
to Hold. The counter runs behind the appliance's reported position by the
appliance's audio start buffer (2 seconds when the appliance does not say),
so it reads 0:00 until sound has started and matches what you hear.*

![The same replaying state on a compact panel, as a 2x2 with a restart-to-start icon and a stop square](images/showcase/spi-dial/compact/replaying.png)

*Compact: its own 2x2, with the position counter top right, a
restart-to-start icon bottom left, and a stop square bottom right.*

### Replay picker

From the idle screen, tapping anywhere (when a replay is actually held)
opens a picker to choose which appliance's held recording to start from
the beginning:

![Replay picker list showing two appliances and their held recording lengths](images/showcase/spi-dial/replay-picker.png)

*Rich: the same card of rows as the other lists. Each row shows an
appliance name and how much recording it's holding.*

![Compact replay picker: a "Replay" title over a cancel/more column and two rows](images/showcase/spi-dial/compact/replay-picker.png)

*Compact: its own smaller layout, with cancel (X) and "more" (next page,
wrapping) on the left, and the two visible rows on the right.*

Tapping a row starts that recording playing from the beginning straight
away and follows it on screen. On rich and larger panels the now-playing
screen shows the replay's position in a read-out at the top right for about
ten seconds, so you can see it has started, then fades it away.

## Per-output control

Rich panels only, and only for appliances that advertise support for it.
Opened by tapping the volume readout (the speaker icon and number, top
right of the now-playing, repeat or EQ page). Closing the list, or leaving
it alone until it times out, takes you back to the page you opened it
from:

![Speakers list: Lounge with a dot and level 45, Kitchen at 30, Dining Room and Bedroom off](images/showcase/spi-dial/speakers.png)

*The speakers list: a level shows for each speaker that is switched on, and
nothing for one that is off. A speaker in the appliance's Auto-Start set has
a dot after its name.*

A speaker that was paused on the speaker itself (an Apple TV remote's Pause,
for example) shows **Paused** in place of its level. Tap it to start it again,
as its own Play would; the list stays open. A speaker that is on but muted
shows **Muted** in place of its level.

Tap any other row to open that output's own detail page:

![A speaker's page: its name and an on switch on a card, with a level bar between round minus and plus buttons below](images/showcase/spi-dial/speaker-detail.png)

*A speaker's own page: its switch (white, knob at the right = on), and a
level bar with its own minus and plus, independent of the appliance's master
volume.*

Tap the round X at the top left to go back to the list, or the switch row to
turn the speaker on or off. While it is off, the level bar and its buttons
are dimmed. Compact panels have no volume
readout to tap, so this whole feature is unreachable there.

### Entering a speaker's PIN

If a speaker needs pairing (a new Apple TV, for example), switching it on
makes it show a PIN on the TV, and on the 2.8 inch panel a keypad opens on
the dial:

![The PIN keypad: the speaker's name and a round X top left, "Enter the PIN shown on the TV" over four boxes, and the number keys with delete and OK on the right](images/showcase/spi-dial/speaker-pin.png)

*The keypad: the speaker's name, four boxes for the digits, and the keys.*

Type the 4 digits and press **OK**; OK only lights up once all four are in,
and the delete key takes the last digit back. While the appliance checks the
PIN the card says **Pairing...**, and when the speaker is paired the keypad
closes and the speaker's page shows **Paired** for a moment.

![The keypad after a wrong PIN: red boxes and the line "That PIN was not accepted. A new PIN is showing on the TV."](images/showcase/spi-dial/speaker-pin-wrong.png)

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

Rich and larger panels only, never available on compact, even for an
appliance that supports bass/treble control. Reached by cycling the page
dots to the third page:

![EQ page: Bass and Treble, each with a dB reading and a bar between round minus and plus buttons](images/showcase/spi-dial/equaliser.png)

*Bass over Treble, each with its own reading in dB, a bar, and its own round
minus and plus.
The master volume still shows top right, and tapping it opens the outputs
list as on the other two pages; there's no mute control on this page.*

## Info page

Opened by the round settings button at the top left of the idle screen (on
the 2.8 inch panel, from the first row of the
[settings menu](#settings-menu)). It shows a handful of read-only diagnostic fields about the dial itself, in
this order: the Wi-Fi network, its signal, the IP address, the dial's
configured name, the firmware version, free disk space, and the SD card's
remaining health, where monitoring is turned on. The HD dial's pull-down lists
the same fields in the same order.

![Info list showing field names and values side by side, starting with WiFi and Signal](images/showcase/spi-dial/info-list.png)

*Rich: a card of rows, name and value together, scrolled by the up and down
button. Rows aren't tappable here, there's nothing more to drill into.*

Compact shows names only, since there isn't room for both:

![Compact info list showing just the field names, starting with WiFi and Signal](images/showcase/spi-dial/compact/info-list.png)

*Compact: field names only, in the same picker-shaped rows the replay
picker uses. Tap a row to see its value.*

![Full-screen view of a single field's value, the IPv4 address](images/showcase/spi-dial/compact/info-value.png)

*The value drill-in a compact row opens: one field, full screen.*

Values fill in within about a second of opening the page; expect to see
placeholder dashes very briefly first. The page closes by itself after a
short while without a touch.

## Settings menu

On the 2.8 inch panel the round settings button at the top left of the idle
screen opens a menu. The 1.3, 1.44 and 1.8 inch panels have no menu: their
settings button opens the [Info page](#info-page) directly.

![Settings menu: a card of rows, the first four being Info, Software update, Change or set PIN and Wi-Fi setup, each with a chevron, under a round close button](images/showcase/spi-dial/settings.png)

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

![Software update card: "0.8.1 is available" over "Version 0.8.0, stable", with a wide Update to 0.8.1 button](images/showcase/spi-dial/software-update.png)

*An update is available: the card names it, and the wide button starts it.*

The card shows the installed version and the dial's update channel, and a
status line. Opening it checks for a newer release, unless the dial checked
a few minutes ago, in which case it shows that result. The status line reads
**Checking...** while it looks, **Up to date**, the new version with **is
available**, or **Could not check** if the dial could not reach the release
server.

![The same card while it looks: "Checking..."](images/showcase/spi-dial/software-update-checking.png)

The wide button reads **Check for update**, or **Update to** and the new
version once one is found. Update asks first, on the same card:

![The confirmation: "Update this dial?" and "It will restart when the update is done.", with a wide Update button](images/showcase/spi-dial/software-update-confirm.png)

Press **Update** to start it, or the round X to go back without updating.
Once it starts, the **Updating...** card takes over the screen, exactly as
for an update started from the appliance; see
[Software update](#software-update-cards) below. If an update is already
running, or one was started a moment ago, the card says so and nothing more
happens.

### Change or set PIN

The dial's PIN protects its settings, its updates and its development page
on the network. **Change or set PIN** opens the same keypad a speaker's PIN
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

A PIN longer than 4 digits, set on an older release, keeps working over the
network but cannot be typed on the keypad: the first step then says **Change
this PIN in the web UI**. Change it from the appliance's Dials page to a
4-digit one.

**Forgotten the PIN?** If the dial was installed with a factory PIN (the
installer asks for one, the same way the appliance's installer does), that
PIN is accepted in place of the current PIN for the first 30 minutes after
the dial starts. Restart the dial, then enter the factory PIN at step 1 and
set a new one. After 30 minutes only the dial's own PIN works.

### Wi-Fi setup

**Wi-Fi setup** is for moving the dial to another network, or choosing a
different one at the same place. It asks first: **Switch to Wi-Fi setup mode**
over **to change network?**, with a round X to go back and a wide **Continue**.

![Wi-Fi setup confirmation: "Switch to Wi-Fi setup mode to change network?" with a round close and a wide Continue button](images/showcase/spi-dial/wifi-setup-confirm.png)

Press **Continue** and the card reads **Starting Wi-Fi setup mode**. The dial
leaves its network and puts up its own hotspot, which takes up to about half a
minute, and then the [Wi-Fi setup screen](#wi-fi-setup-screen) takes over.
Until you choose a network the dial is off the network, so playback from it
stops responding.

If it did not start, the card says why and Continue comes back: **Network
busy. Try again in a moment.** when the dial was already changing its network,
or **Could not start Wi-Fi setup.** for anything else, including a request that
had not produced the setup screen after a minute.

### Restart

![Restart card: "Restart this dial?" with a round close and a wide Restart button](images/showcase/spi-dial/restart-confirm.png)

*Restart asks first.*

Press **Restart** to restart the dial, or the round X to go back. The
**Restarting...** screen then shows until the dial goes down, as for the
[No WiFi card's Restart](#no-wifi-and-restart). A second restart straight
after the first is refused.

## The warning bell

When the dial has something to tell you, it shows a bell with a count. It
never opens a card on its own: a warning waits until you tap the bell. The
count includes the dial's own warnings (No WiFi, microSD card and **Update
this dial**) and the warnings of every appliance the dial lists, such as a
stylus near the end of its life. The bell's colour follows the most urgent of
them: blue for information, orange for a warning, red for a critical one. With
no warnings there is no bell.

Where the bell is drawn depends on what the screen is showing:

- **Idle:** in a round button at the top left, in place of the settings
  button, pulsing slowly.

  ![Idle screen with the settings button top left and the Wi-Fi icon top right](images/showcase/spi-dial/idle.png)

  *Idle with nothing to report: the settings button.*

  ![The same idle screen with a bell showing the count 2 in the settings button's place](images/showcase/spi-dial/idle-warnings.png)

  *Idle with two warnings.*

- **Playing, with the controls shown:** in the top band beside the volume (the
  appliance name is shortened to make room). On the compact panel it sits beside
  the page dots.

  ![Now playing with a bell showing the count 2 beside the appliance name](images/showcase/spi-dial/now-playing-warnings.png)

- **Playing, with the controls hidden:** on a dark disc in the top-right
  corner of the artwork. This is the one place where a first touch does more
  than bring the controls back: tapping the bell opens its card straight away.
  A tap anywhere else still reveals the controls first.

  ![Resting artwork with the bell on a dark disc in the corner](images/showcase/spi-dial/now-playing-artwork-only-warnings.png)

The knob still sets the volume whatever the screen is showing.

Tap the bell to open a card:

![A warnings card reading Turntable stylus and Change now, with a round close top left and a round next top right](images/showcase/spi-dial/appliance-warning-paged.png)

*One warning at a time, on a card: a round close (X) top left, a round next
(>) top right, and the bell in the warning's colour between them. At the
foot it says where the warning comes from and which of the bell's warnings
this is ("Turntable · 1 of 2"). The dial's own warnings (No WiFi, microSD
card and Update this dial) show "This Dial" as their source, whatever the
dial is called.*

On the compact layout the card has a blue band at the top with
the source and the bell, and its buttons in a row along the bottom.

- **Close** (the X) puts the card away. It does nothing else: nothing is hidden or
  postponed, and the bell keeps counting for as long as the cause is there. The
  card also closes by itself after a short while without a touch, and it does
  not keep the screen awake.
- **Next** (the >) shows the following warning and wraps round to the first after the
  last. It is only there when the bell holds more than one.
- A warning with an action of its own has it as one wide button along the
  bottom (**Restart** for No WiFi, below). On the compact layout
  it sits between Close and Next.

A warning leaves the bell when its cause goes. If the card is showing it at
the time, the card moves on to the next one, and closes if there is none. A
warning that starts while a card is open is not added to that card; it is in the
bell when you next open it. A card does not open while an update is showing or
the dial is restarting.

## No WiFi and Restart

When the dial has been connected since it last started and then loses the
network for a few seconds, it raises a **No WiFi** warning, and the Wi-Fi icon
flashes (see [above](#wi-fi-status-icon)). Open the bell to read it. If the
dial has not connected at all since it started, for example straight after a
reboot, there is no warning: it may simply not have joined yet.

![No WiFi card with Close and Restart](images/showcase/spi-dial/no-wifi.png)

*Rich: the card fills the panel, with Restart as one wide button along the
bottom.*

![The same card on the compact panel](images/showcase/spi-dial/compact/no-wifi.png)

*Compact: the same card, with Close and Restart side by side along the
bottom.*

**Close** puts the card away; the bell stays while the dial is off the
network. Getting back on the network clears the warning by itself.

**Restart** reboots the dial. It shows "Restarting..." immediately and asks
for the reboot in the background. If the network has come back by the time you
tap it, the warning has gone and nothing restarts.

![Restarting splash reading "Restarting..." over three dots on a dark card](images/showcase/spi-dial/restarting.png)

*Shown from the moment you tap Restart until the reboot actually takes the
screen down. The rich panel shows it on a card over three quiet dots; the
others show the word alone.*

## Wi-Fi setup screen

Whenever the dial is in Wi-Fi setup mode, however it got there, it shows a
screen of its own with the title **Wi-Fi setup** and the name of its hotspot:
**autostream-dial_1A2B**, with the line **Connect your phone to this network to
continue setup.** under it (a small screen may leave that line out). Join that hotspot on your phone (it is open, with no
password); a page opens where you pick the network and enter its password, and
the dial joins it. The screen goes by itself once the dial is back on a
network. Like the other status screens it appears over whatever the dial is
doing, wakes the panel, and gives way to a running software update; the
panel may still go to sleep and show it again when touched.

What the screen offers depends on why the dial is in setup mode:

- **You asked for it from the settings menu** (or from the appliance's web
  page): one **Cancel** button. It rejoins the network the dial had before,
  without restarting. The screen reads **Reconnecting to Wi-Fi** over three
  dots that step along, with no button while it tries, for up to a minute and a half. If it cannot, it
  says **Could not reconnect to the saved network.** and Cancel comes back;
  the hotspot stays up meanwhile, so you can still choose a network from the
  phone. If the dial was busy, it says **Network busy. Try again in a moment.**
- **The dial could not reach its saved network** (for example after a power
  cut while the router was off): the line **Looking for the saved network.
  Restart if stuck.** and a **Restart** button. The dial keeps looking for its
  network by itself and leaves setup mode when it finds it; Restart is for a
  radio that seems stuck.
- **The dial has no network saved yet** (a new dial): no button. Touch does
  nothing; set up a network from your phone.

While the screen is up, the No WiFi warning stays out of the bell, since the
screen already says why the dial is off the network.

![Wi-Fi setup screen: "Wi-Fi setup" over "autostream-dial_1A2B" and "Connect your phone to this network to continue set up.", with a wide Cancel button](images/showcase/spi-dial/wifi-setup.png)

*Rich: the screen for a setup you asked for.*

![The recovery variant: the same title and hotspot name, "Looking for the saved network. Restart if stuck." and a wide Restart button](images/showcase/spi-dial/wifi-setup-recovery.png)

*The dial could not reach its saved network.*

![The first-run variant: the title and hotspot name with no button](images/showcase/spi-dial/wifi-setup-first-run.png)

*A dial with no network saved yet.*

![The same screen on the compact panel](images/showcase/spi-dial/compact/wifi-setup.png)

*Compact: the same screen.*

## SD card warning

Shown in the bell when SD card health monitoring is turned on (from the
appliance's Setup page) and the card's remaining endurance drops low. The card
has a title, a message and a **Close** button. The wording is the same as on
the appliance: "Replace soon" below 20 percent, and under 10 percent the warning
counts as critical, reads "Replace now" and the bell turns red. Under the
message a smaller line gives the remaining percentage and, when it is known,
the day the card was read. That line is shown only where the whole of it fits,
so a small screen may show the message alone; the percentage is always on the
[Info page](#info-page).

![SD card warning for a worn microSD card](images/showcase/spi-dial/sd-health.png)

**Close** puts the card away and does nothing more; the warning stays in the
bell until the reading recovers. Like every warnings card it closes by itself
after a short while without a touch. The current reading is also on the
[Info page](#info-page).

## Appliance warnings

An autostream appliance can ask the dial to show a warning of its own. The
appliance sends these for maintenance and power: a stylus near or past the end
of its life, a drive belt or main bearing due for service, or a power supply
that has dipped below its voltage. They are counted in the dial's bell and shown
on the same card as the others: the appliance's name as its source (with
the warning's place, "1 of 2", when there is more than one), a bell in the
warning's colour, a title (for example "Turntable stylus"), a short message
saying what to do (for example "Change now") and **Close**, with **Next** when
the bell holds more than one.
Where there is room, a smaller line under the message says why (for example
"Played 450.0 h of its 400 h life."). It is shown whole or not at all, so a
small screen may show the message alone.

![An appliance's warning card with Close alone](images/showcase/spi-dial/appliance-warning.png)

- A warning never wakes a sleeping panel and never opens by itself.
- It leaves the bell when the appliance stops reporting it, for instance after
  you reset the counter in its Service page.
- **Close** hides nothing. While the cause is there, the bell keeps counting it.

**Update this dial** is the dial's own warning, shown in the same way. Its
message names the appliances that run newer software than the dial, for example
"Turntable, CD Player need a newer dial". It is one entry however many
appliances are ahead of the dial. Where there is room, the smaller line under
the message says where to update it ("Update it from Turntable's web UI (Setup,
Dials)"). Update the dial from the appliance's web UI, where its card in the
Dials panel shows a **Needs update** badge and an **Update firmware** button,
or on the 2.8 inch dial from [Software update](#software-update) in the
settings menu. The dial
cannot control an appliance that speaks a different protocol number, so those
appliances are listed as needing an update and are not selectable until the
dial and the appliance are on the same release.

The reverse case is a warning too. An appliance running older software than the
dial raises **Update** followed by the appliance's name, with the message "Its
software is older than this dial's. Update it from its web UI." Update the
appliance, not the dial.

## Software update cards

When the dial updates its own software (see
[System Maintenance](SYSTEM-MAINTENANCE.md#firmware-updates)), whether the
update was started from the appliance's Dials page or from the dial's own
[settings menu](#software-update), a card
appears on the screen. It can come up over whatever is showing, including a
list, and it wakes a sleeping panel. Touching the screen does nothing while
it shows, but turning the volume control and pressing it still work as normal.

**Updating...** is the card while the update runs. It has a progress bar and,
under it, a short label for the current step: **Downloading**, **Upgrading
OS**, **Installing** or **Restarting**. The bar moves forward as the update
does. If the update is retried after an interruption, the bar starts again
from the start.

When the update reaches its restart, the card gives way to the same
**Restarting...** screen that a restart from the No WiFi card uses. The panel
then goes dark while
the dial reboots, and shows **Starting...** when it comes back. While the new
version is being checked the screen carries on as normal.

Then a result card tells you how it went:

- **Updated**, with **Version <number>** under it, if the new version passed
  its check.
- **Update failed**, with **Restored <old number>** under it if the new version
  failed its check and the dial went back to the old one, or **<old number>
  kept** if the update stopped before anything was replaced.

The result card has one **Close** button. If nobody closes it, it clears
itself after an hour, since an update can take about 40 minutes and may well
be left unattended. A result is shown once: it does not come back after
Close, after it clears itself, or after the dial restarts.

These cards are the only ones that open by themselves, because they say what
the dial is doing. Warnings never do; they wait in the [bell](#the-warning-bell).

If the dial has no screen, none of this applies; follow the update from the
appliance's Dials panel instead.

## List settings

On the 2.8 inch panel, three settings change how the lists move and look.
There is no page for them in the appliance's web UI yet, so they are set in
the dial's own settings file, `/var/lib/autostream/dial-settings.json`, in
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

## Gaps I couldn't confirm from the code

- `[ ]` I couldn't confirm from the dial's own source whether a screen
  fitted without a touch panel can ever reach the repeat, EQ, outputs or
  info pages some other way (for example, automatically cycling). I've
  assumed here that all of those need a touch panel to open, since every
  route into them in the code is a tap.
- `[ ]` The screenshots here are the Medium layout. Small and Large draw the
  same pages with smaller and larger round buttons; see the Small and Large
  pictures in the showcase folder, `images/showcase/spi-dial/small` and
  `images/showcase/spi-dial/large`.

## Next steps

- [Getting Started](GETTING-STARTED.md): setting the dial up in the first
  place, from the appliance's own web interface.
- [Build Guide](BUILD-GUIDE.md): fitting the screen and touch panel.
- [HD dial](HD-DIAL.md): a dial with a full-size touchscreen.
- [System Maintenance](SYSTEM-MAINTENANCE.md): firmware updates and
  recovering a dial that won't come back online.
