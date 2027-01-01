# autostream dial: Getting Started

This guide covers setting up a dial and using it day to day. To choose a dial,
see [autostream dial](README.md).

The [HD dial](HD-DIAL.md) is the easiest to set up, because it is a plain HDMI screen with
nothing to wire or configure.

## Prerequisites

- autostream dial hardware built, installed, and powered on. See the
  [Build Guide](BUILD-GUIDE.md) if you haven't built one yet.
- The dial has joined your home Wi-Fi (first-boot hotspot setup complete).
- At least one autostream appliance on the same network.

## Where setup happens

The dial doesn't serve a setup page of its own. Everything is configured
from the **main autostream appliance's web interface**:

1. Open the autostream web UI, for example `http://autostream.local/`.
2. Go to **Setup** and open the **Dials** card.

Every dial the appliance has discovered shows up as a card there, with its
name, ID (UUID), online status, and firmware version. See
[Setup > Dials](../SETUP-DIALS.md) for what that card shows and for
authorizing a new dial (the step below).

<img src="../images/webui/setup-dials-page-1.png" width="200" alt="Setup Dials page, top: a dial's card with its name, location, volume step and screen options"> <img src="../images/webui/setup-dials-page-2.png" width="200" alt="Setup Dials page, middle: the screen, touch, idle, night hours and brightness settings"> <img src="../images/webui/setup-dials-page-3.png" width="200" alt="Setup Dials page, bottom: volume and mute actions, SD card health and the Dial PIN">

Browsing to the dial's own address (`http://<dial-hostname>.local/`) only
reaches its recovery pages (see
[System Maintenance](SYSTEM-MAINTENANCE.md)). There is no setup UI served by
the dial itself.

A dial with a full-size HDMI or DSI touchscreen (an HD dial) is set up the same
way. It is installed with an extra flag and has its own screen settings; see
[HD dial](HD-DIAL.md).

## Authorizing the dial

Before a dial can control an appliance, it must be authorized:

1. In the **Dials** card, find the new dial. It appears under its ID (UUID)
   when first discovered.
2. Turn on **Allow dial to control this appliance**.

Until authorized, that's the only control shown on the card. Turning the
toggle off later (after a confirmation prompt) revokes access. Full details
are in [Setup > Dials](../SETUP-DIALS.md).

An authorized dial can also switch the appliance's speakers on and off and,
from an HD screen, pair a speaker that asks for a PIN.

## Configuring the dial

Once authorized, the dial's card expands to show its settings. If a PIN is
set, the settings section is locked: tap the padlock next to **Settings**
and enter the PIN to unlock it. It stays unlocked while you use its
controls and any dialogs they open, and locks again when you tap the padlock,
leave the Dials card with Back, or the page is hidden (for example when you
switch to another app).

- **Change Dial Name**: opens a rename dialog. Printable ASCII, up to 64
  characters. Semicolons and pipe characters aren't allowed. The name is
  shown in the autostream UI and in mDNS discovery.
- **Step**: a slider setting how much volume changes per encoder click,
  1-10%. Default is 2%. Saves automatically.
- **Auto-update** and **Pre-release updates**: control automatic firmware
  updates and which release channel the dial follows. Saves automatically.
  See [System Maintenance](SYSTEM-MAINTENANCE.md) for what these do.
- Screen settings, shown only if your dial has the optional display fitted. They apply
  immediately, except **Touch Panel**, which briefly restarts the dial service (about ten
  seconds):
  - **Has Screen Fitted**: turns the display on.
  - **Rotate Screen**: turns the picture round.
  - **Swap Red/Blue (BGR)**: fixes swapped colours.
  - **Screen Type**: the panel you have.
  - **Layout**: how big the buttons are. See [2.8 inch screen](SCREEN-2-8-INCH.md#layouts).
  - **Display Speed**: how fast the screen is driven.
  - **Touch Panel**: the touch controller.

  See the [Build Guide](BUILD-GUIDE.md) for wiring and which panels are tested.

- **When idle**, **Idle after**, **Night hours** and **Brightness**: what the screen does
  when nothing is playing (a clock, or dark), after how long, and how bright it is by day,
  in the evening and during night hours. See
  [Dials](../SETUP-DIALS.md#screen-schedule-and-brightness) and
  [Using the Screen](USING-THE-SCREEN.md#clock-and-brightness).
- **Location**: the town the dial is in, which sets its time zone, sunrise and sunset, and
  Wi-Fi country. A dial whose location has never been set is given the appliance's when
  you open the Dials card, if the appliance's own location has been set and the
  dial's settings are unlocked. See [Dials](../SETUP-DIALS.md#location).

## Setting a PIN

A PIN stops other people changing the dial's settings from the appliance's
web UI. It protects the dial's name, step size, auto-update and channel
toggles, screen settings, and the PIN itself.

**Volume control is not PIN-protected.** The dial keeps adjusting volume
without a PIN, whether or not one is set.

To set a PIN, on the dial's card:

1. Tap **Change Dial PIN** (shown as **Set Dial PIN** if none is set yet).
2. Leave *Current PIN* blank.
3. Enter a 4-digit PIN in *New PIN* and confirm it.

To change the PIN, enter the current PIN, then the new one. To remove the
PIN, enter the current PIN and leave *New PIN* blank.

On a dial with round buttons on its screen (the 2.8 inch panel) you can also
set or change the PIN on the dial itself: tap the settings button, then
**Change or set PIN**.
Enter the current PIN if one is set, then the new PIN twice.

After five wrong tries the dial makes you wait longer each time.

## Recovering a lost PIN

If you gave the dial an install PIN when you installed it, that's the quickest
way back in. Restart the dial, and for the next 30 minutes its install PIN
works wherever the dial asks for its PIN, on the appliance's Setup page or on
the dial's own screen. Use it to set a new PIN. After 30 minutes only the
dial's own PIN works again.

Without an install PIN, the PIN can still be reset, but the process starts
from the **appliance's** web UI, not from the dial. Physical access to the
dial alone isn't enough; you also need access to the appliance's Setup page.

1. On the dial's card, tap **Reset Lost PIN**.
2. Confirm the prompt to request recovery.
3. The dialog asks you to **power-cycle the dial**: disconnect and reconnect
   its power, or switch the socket off and on. A service restart, a reboot,
   or a firmware update does not count, only an actual loss of power proves
   physical access. You have 30 minutes to do this before the request
   expires.
4. Once the dial restarts after a genuine power cycle, a 10-minute recovery
   window opens automatically. Confirm you're at the device with any
   physical input the dial has: touch the screen, turn the rotary control,
   or press the button. Whichever of these your dial has is enough.
5. Enter and confirm your new PIN.

A dial with none of these inputs (no rotary control, no button, and no
working touch panel) can never confirm presence, so it can never complete
PIN recovery. The appliance's UI won't offer to set a PIN on such a dial in
the first place.

If the 10-minute window expires before you confirm presence, the request is
used up: go back to step 1 and request recovery again. Power-cycling the
dial a second time on its own does not reopen a window.

Closing the recovery dialog at any point withdraws an outstanding request
that hasn't armed yet. If the dial has already been power-cycled and a
recovery window is open, closing the dialog does not close that window
early; it runs to completion (or until a new PIN is set) regardless.

## The encoder button: mute and unmute

Pressing the encoder shaft (the built-in push-button on most rotary
encoders) toggles mute on and off for the currently selected speakers.

- Muting sets the volume of all selected outputs to zero. It does not stop
  playback or deselect speakers.
- Unmuting restores the previous volume level.

This only works if the button is wired: see the [Build Guide](BUILD-GUIDE.md)
for wiring.

## Everyday use

Once authorized and configured, using the dial day to day needs no web UI
at all:

- **For dials with a rotary knob** (the knob-only and small screen dials):
  - **Turn** the knob to raise or lower the volume on whichever autostream
    appliance is announcing playback on the network.
  - **Press** the knob to mute or unmute (if its button is wired).
  - If your dial has the optional **LED**, it lights steadily whenever an
    autostream appliance is announcing playback, and blinks twice when the
    volume reaches its minimum or maximum.
  - If your dial has a **small screen**, it shows the album artwork for the
    identified track, or the autostream logo when nothing is playing or there
    is no artwork. See [Small screens](SCREEN-SMALL.md).
  - If the small screen has a **touch panel**, touching it shows on-screen
    mute, down and up controls; touch again (or hold, to repeat) to act. The
    controls hide 4 seconds after the last touch.
- **For dials with touch-screens** (the 2.8 inch and HD dials):
  - The screen shows the artwork, track and artist of what is playing, with
    the volume.
  - Tap the on-screen mute, minus and plus buttons to mute or change the
    volume. Minus and plus repeat while you hold them.
  - Tap through to the appliances and speakers, the equaliser, repeat and
    replay. See [2.8 inch screen](SCREEN-2-8-INCH.md) or [HD dial](HD-DIAL.md)
    for what each page shows.

If more than one autostream appliance is playing at once, a volume change or
mute from the dial goes to **all** of them at the same time, not just one.

## Next steps

- [Setup > Dials](../SETUP-DIALS.md): the appliance side of authorizing and
  revoking a dial.
- [System Maintenance](SYSTEM-MAINTENANCE.md): firmware updates and
  recovering a dial that won't come back online.
- [HD dial](HD-DIAL.md): a dial with a full-size touchscreen.
- Update dials and appliances together: see
  [Keeping everything on the same release](../SYSTEM-MAINTENANCE.md#keeping-everything-on-the-same-release).
- [Build Guide](BUILD-GUIDE.md): building or extending the hardware,
  including the optional screen, touch panel, and LED.
