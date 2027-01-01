# System & Updates

This is the Setup panel for the appliance's hostname, its location, how long it remembers other
appliances and speakers that have gone quiet, SD card wear monitoring, and software
updates.

## Reaching the page

Open **Setup** and expand the **System** card, which opens the **System & Updates** panel.

## Hostname

The card shows the current hostname and a **Change Hostname** button. Tapping it opens a
dialog pre-filled with the current value; entering a new one and confirming applies it
immediately (letters, numbers and hyphens only - anything else is rejected with an inline
error). There's no reboot involved, but if you reach this appliance at
`<hostname>.local`, you'll need to browse to the new address afterwards.

## PIN

**Change PIN** sets your own PIN. A longer PIN is harder to guess, so choose one that is not easy to work out, especially on a network you share. Anyone who can reach the appliance's recovery page can reboot it without the PIN (see [Authentication and PIN security](TROUBLESHOOTING.md#authentication-and-pin-security)).

## Location

The **Location** card shows where the appliance is, for example "Reading, England, GB".
Until you choose a place it shows the main city of the appliance's time zone, such as
"London (from time zone)".

To change it, start typing the name of a town. After two letters a list of matching places
appears; pick one with a tap, or with the arrow keys and Enter. The list covers towns and
cities of about 15,000 people or more, so if yours is not there, choose the nearest larger
one.

<img src="images/webui/setup-location.png" width="331" alt="Location box with a list of matching towns">

Before anything changes, a dialog asks "This change may reconfigure device Wi-Fi.
Continue?". Choose **Continue** to apply the new location, or **Cancel** to leave
everything as it was.

The location sets three things:

- **Time zone.** The appliance changes its time zone straight away. Daylight saving changes
  follow the zone's own rules; there is nothing to tick.
- **Sunrise and sunset** for any dial that takes this location (see
  [Dials](SETUP-DIALS.md#location)).
- **Wi-Fi country**, which decides the Wi-Fi channels and power the radio may use. A new
  country takes effect the next time the appliance restarts: the card says "The new Wi-Fi
  country takes effect the next time this appliance restarts." and offers **Restart now**.
  Until the restart it shows, for example, "Wi-Fi country: GB now, IE after the next
  restart."

Before it changes the Wi-Fi country, the appliance checks that your router's current
channel is allowed in the new country. If it is not, the card says "Not changed: your
router's channel isn't allowed in &lt;country&gt;." The time zone and location still change. If
you are sure, for example because the appliance is about to move, choose **Change anyway**.

After the restart, the appliance checks that Wi-Fi still works. If it cannot confirm Wi-Fi
within about four minutes, it puts the old country back and restarts once more, and the
card says so (see [Troubleshooting](TROUBLESHOOTING.md#location-time-zone-and-wi-fi-country)).
An appliance on Ethernet keeps the new country.

## Network

The **Network** card shows how the appliance is connected. Two settings affect the Wi-Fi link:

- **Roaming management**: lets autostream manage a USB Wi-Fi adapter's choice of access point.
- **Wi-Fi transmit power**: **Low** (6 dBm), **Medium** (12 dBm, the default) or **High** (20 dBm) for the built-in radio. If the appliance is a long way from your router, High may help. It does not affect USB Wi-Fi adapters. A change shows "Applying..." until the appliance confirms the new level.

The card also has **Other names for this appliance**: names the appliance answers to besides its IP address, its hostname and its hostname with `.local`. If you reach the appliance by a name from your router, such as `lounge.lan`, add it here (separated by spaces or commas, up to 8). A name that is not listed gets a short message with the appliance's IP address; open that address and add the name here.

<img src="images/webui/setup-network.png" width="360" alt="Network card with the connection, transmit power, other names and Change Wi-Fi Network">

Wi-Fi power saving is already switched off by the installer. If you play to several speakers and see dropouts, Ethernet may improve streaming stability: see [Wired or wireless?](GETTING-STARTED.md#wired-or-wireless).

## mDNS Grace Period

How long to remember devices that go quiet.

A slider from 1 to 15 minutes (default 2) sets how long autostream keeps remembering an
appliance or speaker that has gone quiet before it gives up on it. This covers both other
autostream appliances that have dropped off the network and AirPlay speakers that have
stopped responding: a shorter setting notices a gone-quiet device sooner, a longer one
rides out brief network blips without dropping it too early.

## SD card health monitoring

Underneath, a status line reports one of:

- **Tool not installed** - the health-check tool isn't present on this appliance.
- **Not monitored** - the tool is installed but monitoring hasn't been turned on (or a
  scheduled check hasn't completed yet).
- **Monitored, NN % endurance remaining, last checked &lt;date&gt;** - monitoring is on and a
  reading has been recorded.

<img src="images/webui/setup-sd-health.png" width="331" alt="SD card health status, with the method list and the Disable button">

A second line shows what's known about the card itself (name and manufacturer, and whether
it's a manufacturer likely to be supported), and readings are only ever shown while
monitoring is switched on - the moment you turn it off, the percentage and last-checked
detail disappear, they aren't just left stale on screen.

### Turning it on

Pick a method from the drop-down - **auto**, or a specific card vendor (**sandisk**,
**adata**, **transcend**, **micron**, **swissbit**, **2step**, **innodisk**) if you know
your card's make - then press **Enable**. This runs a one-off probe first, using a
manufacturer-specific command to read the card's wear level, before a confirmation dialog
that warns:

> Querying the card's health uses a manufacturer command that may cause unsupported cards
> to become unresponsive. If the card stops responding, the system will restart
> automatically.

(If a previous check on this card already caused a hang, the warning instead says the
function has previously hung the system and the card may not be supported.) Monitoring is
only switched on if that probe passes; an unsupported or hung card is left with monitoring
off. Once enabled, the method drop-down locks and the button changes to **Disable**, which
asks for a plain confirmation before turning scheduled monitoring off again.

## Updates

The same panel also has an **Updates** card (Check / Install / Reboot, automatic updates,
and a pre-release channel toggle). It's covered in depth in
[System Maintenance](SYSTEM-MAINTENANCE.md) - this page only notes that it lives here.
