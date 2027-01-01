# autostream dial: Using the Screen

The optional dial screen shows what is playing and, with a touch panel, lets you
control it. This page covers what the small SPI screens have in common. For what
each page shows and what a tap does, read the page for your panel:

| Your panel | Page |
|------------|------|
| 2.8 inch, 320x240 (ILI9341 or ST7789) | [2.8 inch screen](SCREEN-2-8-INCH.md) |
| 1.8 inch 160x128, 1.44 inch 128x128, or 1.3 inch 240x240 | [Small screens](SCREEN-SMALL.md) |

A dial with a full-size HDMI or DSI touchscreen has its own page: see
[HD dial](HD-DIAL.md). For setup, see [Getting Started](GETTING-STARTED.md); to fit
the screen and touch panel, see the [Build Guide](BUILD-GUIDE.md).

## Rotary control

The rotary control works whatever the screen is showing: turn it to change the
volume, press it to mute.

## Touch or no touch

The repeat, equaliser, outputs and info pages are all opened by a tap, so they
need a touch panel. A screen fitted without one still shows the playing screen,
but taps do nothing: use the rotary control to change volume.

With touch, a control lights up under your finger and acts when you lift it; slide
off first to cancel. The minus and plus buttons are the exception: they act at
once and repeat while you hold them.

## Idle screen

When no autostream appliance the dial can see is playing, the screen shows the
plain autostream logo, with:

- **A round settings button, top left.** While the dial has warnings, the
  [bell](#the-warning-bell) takes its place.
- **The Wi-Fi icon, top right**, showing the dial's own network status. It is a
  sign, not a button.

Tapping anywhere else opens the replay picker, but only if a recording is
available to replay.

At start-up the screen says **Starting...** until the dial's first status check
completes.

### Wi-Fi status icon

The Wi-Fi icon in the top-right corner has four looks:

<img src="images/idle-wifi-connected.png" width="80" alt="Wi-Fi icon showing three lit signal bars">

*Connected: steady bars, one lit for each notch of signal strength.*

The icon flashes when the link is down, alternating every second or so
between a dimmed grey glyph and one of two other looks, depending on what
kind of "down" it is:

<img src="images/idle-wifi-flash-grey.png" width="80" alt="Wi-Fi icon dimmed to grey">

*The grey half of the flash, shown either way while the link is down.*

<img src="images/idle-wifi-flash-red.png" width="80" alt="Wi-Fi icon in red">

*Lost connection: the flash's other half turns red. This means the dial
was connected at some point since it last started, and has since dropped
off the network.*

<img src="images/idle-wifi-flash-off.png" width="80" alt="Blank corner where the Wi-Fi icon would be">

*Still connecting: the flash's other half shows nothing at all, rather
than red. This means the dial hasn't connected since it started up (for
example, straight after a reboot), so dropping to red would wrongly
suggest something has gone wrong, when it may simply not have joined yet.*

When
the dial has been connected and then loses the link, it also raises a
No WiFi warning in the [bell](#the-warning-bell) after a few seconds. A
dial that is still connecting for the first time raises none, so a reboot
does not look like a fault.

### Clock and brightness

When nothing has been playing for a while, the screen normally goes dark. You can have it
show a clock instead: set **When idle** to **Clock** on the dial's card on the appliance's
**Setup > Dials** card (see [Dials](../SETUP-DIALS.md#screen-schedule-and-brightness)).

The clock is a 24-hour, seven-segment display in light grey on black, drawn with smooth
edges. The unlit segments show faintly. The colon stays lit for about a second, then
unlit for about a second, with a brief fade each way. The clock has nothing else on it.
Once an hour it moves by a few pixels, which helps to protect the panel from image
retention.

The clock only appears once the dial has the right time from the network. Until then the
screen stays dark, rather than show a wrong time. This normally takes a few seconds after
the dial starts.

A touch on the clock only wakes the screen; touch again to use the control under your
finger. The screen also wakes when one of your appliances starts playing, or when a
warning needs your attention, as it does when the screen is dark.

#### Brightness through the day

The screen has three brightness levels, each set on the dial's card:

- **Day**, used in daylight (90 % unless you change it).
- **Evening**, used from sunset to sunrise (65 % unless you change it). Sunset and sunrise
  come from the dial's location (see [Dials](../SETUP-DIALS.md#location)); until you set
  one, the dial uses the main city of its time zone.
- **Night**, used for the clock during the dial's night hours, if you set them (10 %
  unless you change it; 0 % is off).

During night hours, a dial that is playing or that you touch uses the Evening level, so it
is easy to read. When it goes idle again the clock comes back at the Night level, or the
screen goes dark if Night is set to 0. On an HD dial whose panel stays powered when
asleep, Night at 0 dims the panel to its lowest and keeps the clock.

Brightness changes fade over about a second. Moving a slider on the dial's card changes
the screen straight away if that level is the one in use.

Real dimming needs the dial to be on a Pi Zero 2 W, Pi 3 or Pi 4 (see the
[Build Guide](BUILD-GUIDE.md#backlight-dimming)), and starts once the dial has restarted.
On a Pi 5 the backlight is simply on or off: the levels are kept, but the screen is either
at full brightness or dark.

After the **Idle after** time (5 minutes unless you change it on the dial's card) with
nothing playing on any appliance the dial may control, the screen goes dark, or shows the
clock if you have chosen that. It
wakes when one of those appliances starts playing, or when you touch it. A touch on a dark
screen or on the clock only wakes it and never presses anything; touch again to use the
control under your finger.

## The warning bell

When the dial has something to tell you, it shows a bell with a count. It never
opens a card on its own: a warning waits until you tap the bell. The count
includes the dial's own warnings (No WiFi, microSD card and **Update this dial**)
and the warnings of every appliance the dial lists. The bell's colour follows the
most urgent of them: blue for information, orange for a warning, red for a
critical one. With no warnings there is no bell.

While idle it pulses slowly where the settings button was. While something is
playing it sits at the top of the screen.

Tap it to read the warnings, one card at a time:

- **Close** (the X) puts the card away. Nothing is hidden or postponed: the bell
  keeps counting for as long as the cause is there. The card also closes by
  itself after a short while without a touch.
- **Next** (the >) shows the following warning, and is only there when the bell
  holds more than one.
- A warning with an action of its own has it as one wide button.

A warning leaves the bell when its cause goes. A card does not open while an
update is showing or the dial is restarting.

The warnings are:

- **No WiFi**: the dial was connected since it last started and has lost the
  network for a few seconds. **Restart** reboots the dial; if the network has come
  back by the time you tap it, nothing restarts.
- **SD card**: shown when SD card health monitoring is on (from the appliance's
  Setup page) and the card's remaining endurance is low: "Replace soon" below 20
  percent, and "Replace now", in red, below 10 percent. Where there is room, a
  smaller line gives the remaining percentage.
- **Appliance warnings**: maintenance and power warnings from an appliance, such
  as a stylus near the end of its life, a drive belt or main bearing due for
  service, or a power supply that has dipped below its voltage. They name the
  appliance, and clear when it stops reporting them, for instance after you reset
  the counter in its Service page.
- **Update this dial**: one or more appliances run newer software than the dial.
  Update it from the appliance's **Setup > Dials** card, or from the settings menu
  on a 2.8 inch dial. Until then those appliances cannot be selected.
- **Update** followed by an appliance's name: that appliance runs older software
  than the dial. Update it from its web UI.

A warning never wakes a sleeping screen.

## Wi-Fi setup screen

Whenever the dial is in Wi-Fi setup mode, however it got there, the screen shows
**Wi-Fi setup** and the name of its hotspot, such as **autostream-dial_1A2B**. Join
that hotspot on your phone (it is open, with no password); a page opens where you
pick the network and enter its password. The screen goes by itself once the dial
is back on a network. It wakes the panel, and gives way to a running software
update.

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

## Software update cards

When the dial updates its own software (see
[System Maintenance](SYSTEM-MAINTENANCE.md#firmware-updates)), whether the
update was started from the appliance's Dials page or from the dial's own
[settings menu](SCREEN-2-8-INCH.md#software-update), a card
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

- **Updated**, with **Version &lt;number&gt;** under it, if the new version passed
  its check.
- **Update failed**, with **Restored &lt;old number&gt;** under it if the new version
  failed its check and the dial went back to the old one, or **&lt;old number&gt;
  kept** if the update stopped before anything was replaced.

The result card has one **Close** button. If nobody closes it, it clears
itself after an hour, since an update can take about 40 minutes and may well
be left unattended. A result is shown once: it does not come back after
Close, after it clears itself, or after the dial restarts.

These cards are the only ones that open by themselves, because they say what
the dial is doing. Warnings never do; they wait in the [bell](#the-warning-bell).

If the dial has no screen, none of this applies; follow the update from the
appliance's Dials card instead.

## Next steps

- [2.8 inch screen](SCREEN-2-8-INCH.md) or [small screens](SCREEN-SMALL.md): the pages for each panel.
- [Getting Started](GETTING-STARTED.md): setting the dial up from the appliance's
  web interface.
- [System Maintenance](SYSTEM-MAINTENANCE.md): firmware updates and recovering a
  dial that won't come back online.
