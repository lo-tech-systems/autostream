# Dials

This page covers the **Dials** card on the main autostream Setup page: the
appliance side of setting up an [autostream dial](dial/README.md), a
separate rotary volume-control accessory.

The [HD dial](dial/HD-DIAL.md) is the easiest to set up, because it is a plain HDMI screen with
nothing to wire or configure.


For everything you do on the dial side (naming it, setting a PIN, the
encoder button, everyday use), see
[autostream dial: Getting Started](dial/GETTING-STARTED.md). This page only
covers what you see and do on the **appliance's** Setup page.

## Reaching the card

Open the autostream web UI and go to **Setup**. The **Dials** card lists
every dial the appliance has found. Its summary line shows a quick count,
for example *2 authorized · 1 online* or *No dials* when none have been
seen.

## What each dial's card shows

<img src="images/webui/setup-dials-page-1.png" width="200" alt="Setup Dials page, top: a dial's card with its name, location, volume step and screen options"> <img src="images/webui/setup-dials-page-2.png" width="200" alt="Setup Dials page, middle: the screen, touch, idle, night hours and brightness settings"> <img src="images/webui/setup-dials-page-3.png" width="200" alt="Setup Dials page, bottom: volume and mute actions, SD card health and the Dial PIN">

Every dial discovered on the network, authorized or not, gets its own card:

- **Name** (or the dial's ID if it has none yet) as the card title.
- A status badge: **New** (seen but not yet authorized), **Online**, or
  **Offline**.
- A **Needs update** badge while the dial is online and on a different release
  from the appliance, and a **Recovery Active** badge while a lost-PIN recovery
  window is open.
- **Firmware** version, shown next to the title only while the dial is
  authorized and online.
- **Last seen**, shown for an authorized dial that is currently offline.
- **UUID**: the dial's ID, a unique code so you can tell two dials apart, even
  before either has a name. It stays the same across reboots and firmware
  updates, and changes only if the dial is factory reset.
- **SD card health monitoring**, on dials whose firmware supports it: the
  same enable/disable control as the System page, with the dial's last
  reading.

A brand new, unauthorized dial's card shows only its status and the **Allow
dial to control this appliance** toggle. Its settings are hidden until it is
authorized.

## Authorizing a dial

Before a dial can control this appliance, it must be authorized:

1. Find the dial's card in the **Dials** card.
2. Turn on **Allow dial to control this appliance**.

<img src="images/webui/setup-dial-new.png" width="331" alt="A new dial's card with the Allow dial to control this appliance switch">

That's it. Once authorized, the card's full settings section appears
(covered in [Getting Started](dial/GETTING-STARTED.md)), and the dial can
start adjusting volume on this appliance as soon as it is playing something.

## Keeping dials and the appliance on the same release

A dial that is older than the appliance shows a **Needs update** badge in the Dials card, along with an **Update firmware** button, and the Home page shows a "Dials" warning card saying how many need updating. Such a dial cannot control the appliance until it is updated. See [Keeping everything on the same release](SYSTEM-MAINTENANCE.md#keeping-everything-on-the-same-release).

## Dial settings and the lock

If a PIN is set on a dial, the **Settings** section of its card is locked. Tap the padlock and enter the dial's PIN to unlock it. The card stays unlocked while you use its controls and the dialogs they open. It locks again when you tap the padlock, leave the Dials card with Back, or the page is hidden. Without a PIN the section is always unlocked. See [Getting Started](dial/GETTING-STARTED.md#setting-a-pin).

## Screen schedule and brightness

These rows appear for a dial whose software supports them.

- **When idle**: **Clock** shows a clock when nothing is playing; **Sleep** turns the
  screen dark. Sleep is the default.
- **Idle after**: how long the dial waits with nothing playing before it shows the clock
  or goes dark: 1 min, 5 min (the default), 15 min or Never.
- **Night hours**: turn it on and choose a start and an end time, for example 22:00 to
  06:00. During these hours the clock uses the Night level.
- **Brightness**: three sliders.
  - **Night**, 0 to 100 %: the clock during night hours. At 0 it shows **Off** and the
    screen goes dark instead. On an HD dial whose panel stays powered when asleep, 0 shows
    **Lowest**: the panel dims to its minimum and the clock stays readable.
  - **Evening**, 5 to 100 %: from sunset to sunrise, and whenever the dial is in use during
    night hours.
  - **Day**, 5 to 100 %: the rest of the time. On an HD screen the percentages follow how
    bright the screen looks, not the backlight's power.

<img src="images/webui/setup-dial-screen-schedule.png" width="360" alt="A dial's When idle, Idle after, Night hours and Brightness settings">

A slider changes the screen as you move it, if that level is the one in use. The value is
saved when you let go. Sunset and sunrise come from the dial's location (below).

On a small dial, a note under the levels says "Dimming starts after the dial next
restarts." when the dial's board can dim but has not yet restarted. If the dial reports that its backlight cannot be controlled, the note says
so instead: "This dial's backlight cannot be controlled, so the brightness levels have no
effect." On a Pi 5 the screen is either on or off, whatever the level. See
[Using the Screen](dial/USING-THE-SCREEN.md#clock-and-brightness).

## Location

Each dial has its own location, set on its card the same way as the appliance's (see
[System & Updates](SETUP-SYSTEM.md#location)): start typing a town, pick it from the list
and confirm. It sets the dial's time zone, the sunrise and sunset times its brightness
follows, and its Wi-Fi country. A new Wi-Fi country takes effect the next time the dial
restarts, and until then the card says, for example, "Wi-Fi country: GB now, IE after the
next restart." If the router's channel is not allowed in the new country, the card says so
and offers **Change anyway**.

The location row needs the dial's settings to be unlocked if the dial has a PIN. Without
a PIN, anything on your network that can reach the dial can change its location, and with
it the dial's time zone and Wi-Fi country; set a PIN to prevent that (see
[Getting Started](dial/GETTING-STARTED.md#setting-a-pin)).

## When a dial and the appliance are in different places

When you open the Dials card, the appliance compares each dial's location with its own:

- A dial with no location takes the appliance's, once the appliance's location is set and
  the dial is unlocked.
- If both have been set and they differ, a pop-up asks what to do, for example "This dial
  is set to Paris. This appliance is set to London." Choose **Set the dial to London**,
  **Set this appliance to Paris** or **Leave as they are**. Changing a location may
  reconfigure that device's Wi-Fi.
- **Leave as they are** is remembered for that pair of places. The pop-up comes back only
  if either location changes later.

## Revoking a dial

Turn **Allow dial to control this appliance** off. A confirmation prompt
("Remove authorization for this dial?") appears first. Confirming removes
the dial's access; the card falls back to its unauthorized state. Cancelling
leaves the toggle on and nothing changes.

## After the appliance is factory reset

A factory reset of the appliance erases its list of authorized dials. Every dial
shows as **New** again and has to be authorized as above.

## A dial that has been factory reset

A factory reset gives a dial a new UUID, so this appliance treats it as a new
dial: it appears with the **New** badge, and you authorize it as above. The
dial's old entry stays in the list, shown as **Offline** with the time it was
last seen. To remove it, turn off **Allow dial to control this appliance** on
that card and confirm.

## Next steps

- [autostream dial: Getting Started](dial/GETTING-STARTED.md): configuring a
  newly authorized dial, setting a PIN, the encoder button, and everyday use.
- [autostream dial: System Maintenance](dial/SYSTEM-MAINTENANCE.md): firmware
  updates and recovering an unresponsive dial.
- [autostream dial: Build Guide](dial/BUILD-GUIDE.md): building the hardware.
