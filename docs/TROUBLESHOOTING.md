# Troubleshooting

Start with the problem that matches what you see. Commands, log lines and file paths are in the [Engineer reference](#engineer-reference) at the end.

---

### Before you start

autostream is reached over your home network at `http://<hostname>.local/` (for example `http://autostream.local/`).

**Use HTTP, not HTTPS.** autostream does not support HTTPS, because trusted certificates are not available for `.local` names. If your browser redirects to `https://`, turn that off for this address or use another browser.

If `.local` names don't work on your network or device, try the IP address (see [Find the IP address](#find-the-ip-address)).

---

### Find the IP address

On your router, look for a device named `autostream` or your own hostname. Over SSH, `ip addr` shows it.

---

### Same Wi-Fi network

For discovery/control to work reliably, your phone/tablet, the **autostream** Raspberry Pi, and your AirPlay speakers must be on the **same LAN/Wi-Fi**.

Check these common issues:

* **Guest Wi-Fi / “Guest network”**: often blocks device-to-device traffic (client isolation).
* **“AP isolation” / “Client isolation”** enabled on your router/AP: prevents devices from talking to each other.
* **VLANs / multiple SSIDs**: your phone might be on one network while speakers are on another.
* **Extenders / mesh nodes** with isolation settings: can block multicast/broadcast.

What to try next:

1. Put your phone/tablet on your **main** Wi-Fi (not guest).
2. Confirm your AirPlay speaker is also on that same Wi-Fi.
3. Try loading:

   ```text
   http://autostream.local/
   ```

4. If it still doesn’t load, try from another device (a laptop on the same Wi-Fi) to rule out a phone/browser issue.

---

### Forgotten PIN

Factory Reset needs the PIN, on the Setup screen and on the recovery page. There are two PINs:

* Your **install PIN**, set when the appliance was installed. It is kept in `pin.txt` on the SD card's boot partition.
* **Your PIN**, set later in [Setup > System](SETUP-SYSTEM.md). If you have set one, your install PIN is accepted only for the first 30 minutes after the appliance starts.

What to try:

1. If the appliance started recently, try your install PIN.
2. If it has been running for a while, power-cycle it and try your install PIN again within 30 minutes.
3. Once you are in Setup, you can change the PIN or use Factory Reset.

If you still cannot get in, set a new install PIN from a computer:

1. Power down the Raspberry Pi, remove the microSD card and put it in a Windows PC (using an SD adapter if needed).
2. Open the boot partition that appears in File Explorer, find `pin.txt` and replace its contents with a new PIN.
3. Save the file and eject the card safely.
4. Put the card back in the Pi, power it on, and sign in with that PIN within 30 minutes.

Once you are back in Setup, change your PIN, or use Factory Reset to return the appliance to first-run setup.

---

### Authentication and PIN security

The PIN protects setup settings: input configuration, hostname, Wi-Fi, maintenance settings, factory reset, logs and PIN change. Playing controls (speakers, volume, equaliser, mute and repeat) work without a PIN for anyone on your network, on purpose.

The PIN is never sent over the network, but autostream uses plain HTTP and is designed for a trusted home network. On a network you share, choose a PIN longer than four digits. The full list of limits is in [Security](architecture/security.md#limits-of-the-model).

---

### Resetting autostream

If the UI still works but the appliance is misconfigured, the quickest recovery path is usually **Factory Reset** from the Setup screen.

Factory Reset:

* is PIN-protected
* erases settings, including the list of authorized dials
* returns the appliance to first-run Wi-Fi setup mode

Use Factory Reset when:

* setup choices need to be redone from scratch
* speaker or input configuration is badly wrong
* Wi-Fi setup feels stuck and you want a clean restart
* the appliance is behaving oddly after a configuration change

Factory Reset is a settings reset, not a full software reinstall. If an update has failed badly or the software installation itself is damaged, use the reinstall path instead.

---

### Connecting or changing Wi-Fi

If your Wi-Fi name or password changes, or the appliance has never joined your network, it puts up its own setup hotspot.

#### Recovery steps (re-provision Wi-Fi)

1. Restart the appliance and wait about 2 minutes.
2. On your phone or tablet, look for a Wi-Fi network named like `autostream_3A7F`, and connect to it.
3. The setup page should open by itself. If it doesn't, disconnect, "forget" the network and try again. As a last resort, open `http://autostream.local/setup` in a web browser.
4. Select your home Wi-Fi and enter its password.
5. Wait for the appliance to join, reconnect your phone to your home Wi-Fi, and open `http://<hostname>.local/`.

The hotspot is there whenever the appliance is offline. A new appliance keeps it up until a network is set; one that had a network keeps it for up to 30 minutes at a time. If you miss it, power-cycle the appliance and try again.

<img src="images/webui/troubleshooting-hotspot.png" width="260" alt="Connect to WiFi page with the network list, password box and Connect button">

#### Changing to a new network from the web UI

If autostream is still reachable, or you want to move it to a different network:

1. Go to **Setup > System > Network > Change Wi-Fi Network**.
2. The setup hotspot opens for up to 30 minutes.
3. Connect to the hotspot and select the new network. For the first 15 minutes autostream will not rejoin the old network, so you have time to choose the new one even if the old one is still in range.
4. If setup is not completed within 30 minutes, autostream reconnects to the previous network.

#### "USB Wi-Fi adapter detected but could not get a network address"

A USB Wi-Fi adapter has joined the network but keeps failing to get an IP address. autostream tries it less and less often and eventually stops until the adapter is changed or removed. Check your router's DHCP and the adapter's band (2.4 or 5GHz), or try another adapter.

#### USB adapter not detected or not working

* The adapter must be supported by Raspberry Pi OS and its driver. Some need extra firmware.
* If your network is only visible through the USB adapter, the setup page says so. Unplugging the adapter then brings up the setup hotspot. Put it back and autostream reconnects within about 30 seconds; if the hotspot stays up, connect to it and use **Reconnect to saved network**.

---

### A speaker keeps dropping out

Check these first:

* **The speaker's Wi-Fi.** Move it or the access point. A HomePod pair should sit near each other.
* **The appliance's Wi-Fi.** If all speakers drop at once, look here (see below). If only one does, look at that speaker.
* **Transmit power.** If the appliance is far from the router, set **Setup > System > Network > Wi-Fi transmit power** to High (built-in Wi-Fi only).
* **Start buffer.** A longer **Start Buffer** in [Owntone Setup](SETUP-OWNTONE.md) gives a weak link more room, at the cost of a later start.

While autostream reconnects a speaker its card reads **(Connecting)**, and it keeps trying while music plays. If a speaker fails for another reason, autostream switches it off and shows **Could not start**. The timings and the log lines are in [Speaker drop-out logs](#speaker-drop-out-logs).

#### Is it the appliance's Wi-Fi?

Wi-Fi works well for most setups, but these point at the appliance's own link:

* Speakers drop out of the group, or several drop together.
* A speaker will not rejoin until you stop and start playback.
* All the speakers stutter at the same moment.

On a busy or weak network, the more speakers you play to, the likelier this is, because the appliance sends each one its own stream. A built-in radio on a Pi 3 B or Pi Zero 2 W is 2.4GHz only and has the least room (a Pi 3 B+, Pi 4 or Pi 5 also has 5GHz). The simplest test is to use Ethernet for a day. If the problems stop, keep the cable, or move the appliance closer to the router, use 5GHz or raise the transmit power. If a cable changes nothing, look at the speakers' Wi-Fi.

---

### A speaker won't pause or resume

These depend on the [Pause setting](SETUP-PERSONALISATION.md#speaker-controls) and on the speaker.

* **An Apple TV pauses as it starts.** It does this when its TV is off, and only that speaker pauses, even with **Pause all speakers** on. Switch the TV on, then press Play on the Apple TV remote, or switch the speaker off and on in autostream.
* **Restarting a paused speaker.** Press Play on it, switch it off and on in autostream, or tap it in a small dial's speaker list. Turning its own volume knob also starts it again.
* **A speaker is muted instead of paused.** A speaker that streams in real time, or an AirPlay 1 speaker, is held by silencing it, so Play brings its sound back at once. Play on it also unmutes it.
* **Pause does nothing.** Some speakers never tell autostream about their own Pause (the Edifier MS50A, for example).

---

### HomePod refuses to play (403)

HomePod OS 27 rejects a sender that does not present an AirPlay-style User-Agent, with an HTTP 403. The HomePod is still found, but cannot be switched on, and autostream may show a PIN prompt when no PIN appears on the HomePod or in the Home app.

autostream sends `AirPlay/950.7.1`, which HomePod OS 27 accepts, and sets it on every install and update. If a HomePod refuses to play:

1. Open **Setup > Playback > More Owntone Settings** and find **AirPlay User Agent** in the **AirPlay Settings** card.
2. Set it to `AirPlay/950.7.1`. owntone-mini restarts; try the HomePod again once it is back.

Don't clear the field: an empty value is not AirPlay-style. Every update resets it to the release default.

---

### Playback doesn't start, or starts on a click

Each input has an **Input type** and a **Sensitivity** setting in [Setup > Inputs](SETUP-INPUTS.md#input-type). The **Current Level** readout on the input's card shows what autostream hears, and adds "(above threshold)" when it is loud enough to count.

* **Playback doesn't start.** Open the input's card, start the source and watch the level. If it reads "no level", check the Input device and that the source is on. If the level stays below the slider, move **Sensitivity** to the left. A very quiet passage after a long silence may not restart playback until it gets a little louder; moving the slider left fixes this.
* **A click, pop or knocked cable starts playback.** Raise [Start after](SETUP-INPUTS.md#start-after) a step or two, or move **Sensitivity** to the right. To see what is starting playback, see [Seeing what started playback](#seeing-what-started-playback).

---

### Audio from an optical adapter plays slow and low, or fast and high

Music from a CD or DVD player connected through an optical (S/PDIF) USB adapter sounds off pitch, a little slow and low or a little fast and high. A CD can play about 8 percent slow, for example.

Some of these adapters deliver audio at the rate of the source plugged into them (44.1kHz for a CD, 48kHz for a DVD), whatever rate autostream asked them for. When the two differ, the speed and pitch are wrong.

The [Home page](HOME-PAGE.md) shows a warning card reading **Turn on rate matching** while this is happening. Tap it to open the input that needs it. The note under the switch says which rate is arriving.

To fix it, go to [Setup > Inputs](SETUP-INPUTS.md#dynamic-rate-matching), open that input's card and turn on **Dynamic Rate Matching**. It takes effect straight away and does not interrupt playback. autostream finds the real rate within about half a second and follows it, including if the source changes rate later.

* **The warning does not go away after turning it on.** Give it a moment. If it stays, the source may be sending a rate autostream does not recognise. Only 32, 44.1 and 48kHz are handled, and a source at any other rate is not corrected.
* **The music is right after the first half second, but starts slightly off pitch.** That is the short stretch before autostream has caught the new rate. It should not repeat once autostream has found the rate for that device, because it remembers it.
* **A CD player on an optical adapter.** Also set the input's **Input type** to CD. See [Input type](SETUP-INPUTS.md#input-type).

---

### Turntable connects but the signal is too quiet

A turntable's cartridge produces a very low-level phono signal that needs a **phono pre-amp**
before it reaches a line input, either one built into the turntable itself or an outboard box
(for example a Behringer U-PHONO UFO202 USB phono adapter). Feeding a phono-level signal straight
into a line input without pre-amplification will be far too quiet to use.

USB and Bluetooth turntables usually include the pre-amp already, so they need nothing extra.

---

### Why clipping happens

EQ boosts add level as well as tone. A bass or presence boost that sounds good on most tracks can
push a louder record or CD above full scale, which sounds hard, brittle, or obviously distorted.

Many CDs, especially heavily compressed releases, are mastered very hot and leave little headroom
in the original signal. Even a small EQ boost can be enough to clip them.

The fix usually is not "less EQ" on its own - it's giving the tone controls some headroom to work
in, by setting output gain to a negative value first. Treat EQ and output gain as one setting,
not two independent ones. See [Equaliser](EQUALISER.md) for the controls and the recommended
workflow.

---

### Distorted or clipped audio after EQ changes

Equaliser boosts and gain changes can cause clipping.

If the sound becomes harsh, crunchy, or obviously distorted after audio tuning:

1. reduce output gain
2. enable auto-trim
3. replay a loud track and let the trim settle
4. set manual output gain based on the trim value that was needed
5. reset the current trim, then leave auto-trim enabled as protection against future peaks

For the full workflow, see [Equaliser](EQUALISER.md).

---

### "CPU limit reached" when enabling an output

If the appliance's CPU cannot encode another stream at the current audio quality, enabling an
output fails with a **"CPU limit reached"** message. It means the output could not be enabled;
turn off another output, or choose a lighter audio mode, and try again.

---

### Repeat

* **"Repeat unavailable"**: there was not enough free memory when the last recording began. Close other software on the Pi, or wait, then start the source again.
* **Replay plays only the end of the record**: the appliance ran short of memory and dropped the oldest audio. This is expected under sustained low memory, not a fault.
* **Replay won't start**: check that repeat playback is enabled in **Setup > Playback**, that **Repeat Play** is on on the Home page, and that a recording has been made since it was last enabled or the appliance restarted.
* **Repeat Play turned itself off**: it does so once no speaker has been on for 5 minutes, or at once when the Pause timeout turns the last speaker off. The recording is kept: turn Repeat Play on again and switch a speaker on. The log says "No speaker on for 5 minutes: repeat stopped" or "Pause timeout left no speaker on: repeat stopped".
* **EQ changes during replay** apply at once, the same as during normal playback.

---

### Track identification

Track identification uses Shazam. It is **off by default** and needs no account or key (see [Setup > Track Identification](SETUP-TRACK-ID.md)).

#### Stays "waiting" or "analysing", or never shows a result

The Home page shows **Waiting for audio** when identification is on but nothing is playing. That is normal. Once a source is active it moves to **Analysing**. The first result takes about 25 seconds by default. If nothing changes for more than a minute:

1. Check that the toggle is on in **Setup > Track Identification**.
2. Check that the appliance has internet access and that your firewall allows `amp.shazam.com`.
3. Some recordings are not in the Shazam catalogue, such as obscure or private pressings.

The console checks are in [Track identification checks](#track-identification-checks).

#### "Not found" while a record plays

autostream tries again every 5 seconds. The track may not be in the catalogue, or the input level may be very low or noisy. Check the level on the input's card in **Setup > Inputs**.

#### Cover art is missing

Art comes from Shazam, which does not have it for every release. The title and artist still show.

#### Track changes are not detected

A track change is heard as a short silence, so gapless albums and live recordings may not show one. autostream then checks again about every 5 minutes, and the next check corrects a wrong title. When it detects a change, it shows the input's name while it identifies the new track.

#### Track changes are detected in quiet passages

Move the **Track-change Detection** slider up in **Setup > Track Identification**.

---

### Location, time zone and Wi-Fi country

Setting a location (**Setup > System > Location**, or a dial's card) changes the time zone at
once and the Wi-Fi country at the next restart.

#### "Wi-Fi could not be confirmed after the country change, so it was put back"

After a restart with a new Wi-Fi country, the device checks that it can still use Wi-Fi.
If it cannot within about four minutes, it puts the previous country back and restarts
once more. This can happen when the new country does not allow your router's channel, or
when the router was slow to come back, for example after a power cut. If the line ends
"It will be back to GB after the next restart", the restart could not happen straight
away (the device limits how often it restarts itself); restart it yourself, or wait for
the next restart.

To try again, make sure the router is up, set the location again, and use **Restart now**
while you are there, so the check happens with the router working.

While that check runs, a device that has a saved Wi-Fi network but cannot reach it does
not open its setup hotspot. If the check fails, the old country is put back and the
device restarts; the hotspot can then appear as usual. So after a country change with the
router down, expect about four and a half minutes and one extra restart before the setup
hotspot shows.

#### "...and the old setting could not be restored"

The device could not write the old Wi-Fi country back. Set the location again. If Wi-Fi
does not work at all, use Ethernet or the setup hotspot (see
[Recovery steps](#recovery-steps-re-provision-wi-fi)) to reach the device.

#### "Not changed: your router's channel isn't allowed in &lt;country&gt;"

The router is using a channel that the chosen country does not allow, so the Wi-Fi country
was left as it was. The time zone and location did change. If the device is moving to that
country, choose **Change anyway**; otherwise check the location you picked.

#### The Wi-Fi country change is waiting

"Wi-Fi country: GB now, IE after the next restart" means the change is saved and takes
effect when the device restarts. Use **Restart now** on the appliance, or restart a dial.

---

### Raspberry Pi power problems

**autostream** includes a Raspberry Pi power health check (it reads the Pi’s “throttled/undervoltage” status). Power issues can look like software/network bugs.

Symptoms that strongly suggest under-power:

* Random reboots
* Wi-Fi dropouts / network disappearing
* Audio glitches or “stuttering”
* SD card corruption / sudden boot failures after a power event

What to try next:

* Use a known-good Raspberry Pi PSU (or an equivalent, high-quality supply for your specific Pi model. Note that an expensive USB adapter is not necessarily suitable, especially with a Pi 4 or Pi 5).
* Avoid powering from a TV USB port or low-power hub.
* If you can reach the UI, check the Home page for a **Power supply** warning: a card reading "Low voltage seen" (low voltage since the last restart), or a red banner reading "Low voltage now".

---

### Multiple devices

If you have more than one autostream on the same network, give each a **unique hostname**. The usual address is `http://<hostname>.local/`, so two with the same name can give "sometimes it loads, sometimes it doesn't", or you might reach the wrong one.

To change a hostname, go to **Setup > System** and enter a new one (you need the PIN). Choose something like `autostream-lounge` or `cd-player`, then open `http://<new-hostname>.local/`. It may take a short while for the new name to appear on your network.

---

### Multi-appliance control

This applies when you have more than one autostream and use the appliance selector to control another one.

#### Appliances not appearing in the selector

All the appliances and your phone must be on the same network. Common causes:

* **Guest Wi-Fi or client isolation** blocks devices from seeing each other.
* **VLANs or separate SSIDs** stop discovery crossing between them.
* **Mesh extenders** can filter the discovery messages.

Also check:

* Every appliance has a **unique hostname**.
* **Allow control of this from other appliances** ([Setup > Personalisation](SETUP-PERSONALISATION.md)) is on for any appliance you want to appear.
* **Allow control of other appliances** is on for the appliance you are using. It is greyed out unless **Display hostname** is also on.
* An appliance that has no stable ID (a broken install, for example) cannot take part.

#### An appliance shows as unreachable after a network change

If another appliance changed network adapter or address, the selector may briefly show it as unreachable while discovery catches up. It usually recovers on its own. If it doesn't after a few minutes, restart the appliance you are using, and check your network.

#### A remote page stops responding

If the other appliance cannot be reached, the page keeps what it last showed and says so. After three failed tries it returns to your own appliance. It returns at once if the other appliance is not found, two appliances share its ID, it is not set up, or it has **Allow control of other appliances** turned off. Once it is back, pick it again from the selector.

#### Duplicate appliance ID

Two appliances that report the same ID under different hostnames are left out of the selector, and a warning is logged. See [Discovery logs](#discovery-logs).

#### If your own appliance is offline

The other appliances are reached through the one whose address you opened, including from a home screen app. If it is offline, open another appliance at its own `http://<hostname>.local/` address. To make it your default, add it to your home screen from there.

#### Output shows "In Use by &lt;name&gt;"

Another appliance is playing to that speaker, so its switch is greyed out. It clears on its own when the other appliance stops. If it persists, check that the other one has stopped, and see [Appliances not appearing in the selector](#appliances-not-appearing-in-the-selector). If the other appliance lost its network, it can stay for about half a minute.

With **Allow control of other appliances** on, tap anywhere on the card except the switch or volume slider to jump to that appliance.

---

### Update problems

An in-app update can take up to **15 minutes**, and longer when a new version of owntone-mini has to be built. A slow SD card makes it feel stalled when it is still working. If the Wi-Fi drops briefly during an update, it waits for the network and carries on. Music stops during an update and comes back after. A failed update puts the services back by itself.

What to do:

1. Let the update run for at least 15 minutes before assuming it has failed.
2. Don't remove power while it is running.
3. If the appliance restarts into an update or offline page, leave it alone and let it retry.
4. If the page does not come back after a long wait, power-cycle the appliance once.

Every appliance and dial must be on the same release, so if one is left behind, update it too (see [Keeping everything on the same release](SYSTEM-MAINTENANCE.md#keeping-everything-on-the-same-release)). How the updater works is in [The updater](architecture/updates.md).

**A first install that lost its connection.** Once you have answered its questions the install keeps running, so log in again and read `/var/log/autostream/autostream_install.log` to see how far it got. Starting a second install while one is running is refused and changes nothing; the message says how to follow the first.

If it cannot be recovered, see [Reinstalling from the console](#reinstalling-from-the-console).

---

### Reinstalling from the console

If Factory Reset is not enough, or an update has left the appliance in a bad state:

1. Run the best-effort uninstall script (see [Uninstalling](reference/UNINSTALL-SCRIPT.md#running-the-script)).
2. Reboot, then run the installer again:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/lo-tech-systems/autostream/main/bootstrap.sh | sudo bash
   ```

For the cleanest result, re-image the microSD card instead.

---

### Recovering from a problem pre-release

If a pre-release update causes issues:

1. In **Setup > System > Updates**, turn **Enable pre-release updates** off.
2. Tap **Check** in the Updates card to run a manual update check.
3. If a newer stable release is available it will be offered immediately. Install it.

**Why is an older stable release not offered as an automatic downgrade?**
autostream's version comparison only offers updates: versions strictly newer than the currently installed build. A pre-release is offered the matching final release, but not an older one, because that would be a downgrade.

**Returning immediately to a known stable build (console):**

If you cannot use the web UI, reinstall from the console:

```bash
curl -fsSL https://raw.githubusercontent.com/lo-tech-systems/autostream/main/bootstrap.sh | sudo bash
```

This downloads and installs the latest stable release, replacing the pre-release build.

---

### Getting logs

You can get logs three ways, depending on whether the web UI is reachable.

1. **Logs page** (**Info > Logs**, needs the PIN): the last 100 lines of the main log and the current log level. Tap **↻ Refresh** to reload it.
2. **Logs page > Download Log Bundle** (needs the PIN): a ZIP of the log files. This button is hidden when autostream is opened from an iPhone home screen icon; open `http://<hostname>.local/` in Safari instead, or use a computer.
3. **Recovery page > Download Logs** (needs the PIN): works when the web UI is down. See [Recovery screens](#recovery-screens-nginx-offline-pages).

A dial has no web UI of its own, so opening its address shows the recovery page with the same download. Its ZIP holds only the dial and Wi-Fi logs.

Where the files are is in [Log files](#log-files).

---

### If nothing works (quick checklist)

Run through this in order:

1. **Reboot order**

   * Reboot **autostream**
   * Reboot your Wi-Fi router/AP (only if you suspect router issues)
   * Power-cycle the AirPlay speaker(s)
2. **Same network**

   * Phone/tablet + **autostream** + speakers on the same SSID (not guest)
3. **Try both URLs**

   * `http://autostream.local/`
   * `http://<device-ip>/` (see [Find the IP address](#find-the-ip-address))
4. **Power**

   * Swap to a known-good Raspberry Pi PSU
5. **Service health**

   * If you can SSH, see [SSH/login and service checks](#sshlogin-and-service-checks)

---

## Engineer reference

For diagnosing from a console. Nothing here is needed for everyday use.

---

### SSH/login and service checks

Whether SSH is enabled depends on your OS install, but if you can SSH in, these checks are the fastest way to diagnose issues.

#### Check services (systemd)

Main service unit name from the repo:

* `autostream.service` (see `system/systemd/autostream.service`)

Useful commands:

```bash
systemctl status autostream.service
journalctl -u autostream.service --no-pager -n 200
sudo systemctl restart autostream.service
```

Wi-Fi/AP mode service:

* `autostream_wifi_watcher.service` (see `system/systemd/autostream_wifi_watcher.service`)

```bash
systemctl status autostream_wifi_watcher.service
journalctl -u autostream_wifi_watcher.service --no-pager -n 200
sudo systemctl restart autostream_wifi_watcher.service
```

DNS/DHCP helper for AP mode (used during hotspot setup):

* `autostream_dnsmasq.service` (see `system/systemd/autostream_dnsmasq.service` and `system/dnsmasq/autostream-setup.conf`)

```bash
systemctl status autostream_dnsmasq.service
journalctl -u autostream_dnsmasq.service --no-pager -n 200
sudo systemctl restart autostream_dnsmasq.service
```

Other repo-provided units you may see enabled (depending on install):

* `autostream_sdcardhealth.service` + `.timer` (enabled once a probe of the
  card succeeds), and `autostream_sdcardhealth_boot.service` (always
  enabled; detects a probe that never completed before a reboot)
* `autostream_storage_guard.service` + `.timer`
* (see `system/systemd/`)

---

### Validate configuration

The main service launches `autostream_webui.py` (see `ExecStart=` in
`system/systemd/autostream.service`). Configuration is stored as JSON under
`/etc/autostream/`.

So the first thing to verify is that the config exists and is readable:

```bash
ls -l /etc/autostream/autostream.json
```

If the UI is up but behavior is wrong, inspect `autostream.json` and compare against what the code expects in:

* `core/autostream_config.py` (parsing + defaults)
* `platform/wifi_watcher` (hostname + Wi-Fi provisioning)

Hostname (device name) check:

```bash
cat /etc/hostname
hostname
```

Wi-Fi “configured SSID marker” check (used to decide whether to enter AP mode):

```bash
ls -l /opt/autostream/ssid
cat /opt/autostream/ssid
```

> If you suspect the Wi-Fi configuration state is “stuck”, the most reliable recovery path supported by the code is still: **reboot → join the `autostream_XXXX` hotspot → re-provision at `/setup`**.

---

### Log files

* `/var/log/autostream/autostream.log` (main log)
* `/var/log/autostream/autostream_wifi_watcher.log` (Wi-Fi and hotspot)
* `/var/log/autostream/update.log` (updater)
* `/var/log/autostream/autostream_install.log` (installer)
* `/var/log/autostream/dial-install.log` (a dial's installer, on the dial)
* `/var/log/owntone.log` (owntone-mini; in both ZIP bundles, not on the Logs page)

The log bundle holds every file under `/var/log/autostream/`, rotations included, plus `/var/log/owntone.log` and its three latest rotations. A dial's bundle holds `autostream-dial.log`, `dial-*.log` and `autostream_wifi_watcher.log`, each with three rotations. A dial logs at WARNING to spare the card, so the current file is often empty; every start and stop is logged with the version.

**Core dumps.** Raspberry Pi OS does not include `systemd-coredump`, so by
default a crashed program leaves no core dump, and the installer does not add
the package. To investigate a crash, install it with
`sudo apt install systemd-coredump`; dumps are then written under
`/var/lib/systemd/coredump`, and autostream's setting limits them to 256MB in
total and keeps 512MB of the card free. Read them with `coredumpctl`, and
remove the package when you are done.

---

### Seeing what started playback

Set **Log Level** to Debug on the **Logs** page (from **Info**), wait for it to happen, then download the log bundle and look in `autostream_monitor.log`. Set the level back afterwards. Each start gets a line such as `[input1] Became active: -32.0 dB peak, -41.3 dB mean power, above -30.0 dB for 64 ms in 3 blocks within 430 ms (start after 60 ms)`, and a burst of sound that wasn't enough gets a **No start** line in the same form. autostream notices a start at the end of the piece of audio it is working on, which can add about 21 ms, or 46 ms for Bluetooth.

---

### Speaker drop-out logs

A speaker whose link stops carrying audio is given up by owntone-mini after about 4.5 to 6 seconds at the default buffer, and retried twice, 2 and 3 seconds later. Several failing together are retried on a growing gap. After that autostream switches the speaker on again after 2, 5, 10, 20 and 30 seconds, then every 30 seconds while music plays. The full rule is in [Recovery of a speaker](architecture/flows.md#recovery-of-a-speaker).

In owntone-mini's log (`journalctl -u owntone` or `/var/log/owntone.log`) the loss reads `AirPlay buffered send backlog to '<speaker>' is ... bytes, over its cap of ...; receiver not draining, failing session`, each retry `Retrying the ... device '<speaker>' in ... ms (1/2)` (with `cohort level` when several speakers failed together), and the give-up `Retries spent for '<speaker>', waiting for the supervisor`. autostream's own line is `Output '<speaker>' lost its link and the player gave up on it; trying again in 2 s`.

If owntone-mini stops answering for 20 seconds during a session while its process is still running, autostream restarts it, at most once every 10 minutes; the autostream log says `OwnTone API watchdog: the player has not answered for ... s while its process is alive; requesting a supervised restart.` An owntone-mini that has crashed is restarted by the system on its own.

---

### Discovery logs

To see which appliances are visible:

```bash
avahi-browse _autostream._tcp -t -r
journalctl -u autostream.service --since "-5 min" --no-pager | grep -E "appliances:|peer"
journalctl -u autostream.service --no-pager | grep "conflict"
```

autostream uses `avahi-browse` subprocesses to discover services on the local network. Two classes of message appear in the log:

* **`Files changed, reloading`** - this is normal. It means Avahi has reloaded its service-file configuration, typically because Autostream updated an advertisement. No action needed.

* **`avahi-browse exited rc=X; restarting`** - an isolated occurrence means the `avahi-browse` process exited unexpectedly. Autostream will retry with an increasing backoff (5 s, 10 s, 20 s, 30 s …). This is recoverable; discovery resumes automatically once the retry succeeds.

* **`avahi-browse exited; restarting`** messages emitted *during a normal shutdown* should no longer appear. If you see them during shutdown, check that you are running a recent version of Autostream.

If you see repeated unexpected exits, check the Avahi, D-Bus, and Autostream journals together:

```bash
journalctl --since "-5 min" \
  -u avahi-daemon \
  -u dbus.service \
  -u autostream.service
```

Note: the D-Bus unit name may differ on some distributions (e.g. `dbus` rather than `dbus.service`).

---

### Track identification checks

Identification runs in the `vibra-mini` service.

```bash
systemctl status vibra-mini.service
sudo systemctl start vibra-mini.service      # if it is not running
sudo journalctl -u vibra-mini.service -n 100
sudo journalctl -u autostream.service -n 100 | grep track_id
```

Its output is also in `/var/log/autostream/vibra-mini.log`, and the program is `/opt/autostream/vibra/bin/vibra-mini`. If the program is missing, installing an update rebuilds it (**Setup > System**, or `sudo /usr/local/libexec/autostream/autostream_updater apply`). Both do nothing when you are already on the latest release; then run the install command from [Getting Started](GETTING-STARTED.md#installation) again.

On a Shazam rate limit autostream waits 2 minutes, and on a 403 or 406 it waits 5 minutes. Look for the status codes with `sudo journalctl -u vibra-mini.service -n 100 | grep -E "429|403|406"`. The full list of timings is in [Track identification](architecture/track-id.md#when-identification-runs).

---

### Recovery screens (nginx offline pages)

autostream's nginx config (`system/nginx/autostream-nginx.conf`) watches for a
failed proxy to the active backend (HTTP 404/502/503/504) and redirects to a
set of static pages under `nginx/offline/`. These can appear whenever nginx
can't reach whichever backend is currently active - the main Web UI in normal
operation, or the Wi-Fi setup wizard while the appliance is in setup/hotspot
(AP) mode - so you'll most often meet them during setup, but a crashed main
UI shows the same page. This is a different thing from the setup wizard
itself; see [Connecting or changing Wi-Fi](#connecting-or-changing-wi-fi) above for the hotspot/setup
flow.

<img src="images/webui/troubleshooting-recovery-page.png" width="260" alt="Recovery page with Retry, Download Logs, Reboot and Factory Reset">

* **`/offline/` - the recovery page** (`nginx/offline/index.html`). Offers:
  * **Retry** - reloads the page.
  * **Download Logs** - see [Getting logs](#getting-logs).
  * **Reboot** - posts to `/offline/reboot` (`nginx/cgi/reboot.cgi`), which
    calls the privileged `autostream_admin reboot` helper and then redirects
    to the rebooting holding page.
  * **Factory Reset** - sits behind a confirmation step; posts to
    `/offline/factory-reset` (`nginx/cgi/factory-reset.cgi`), which calls
    `autostream_admin factory-reset` and then redirects to the resetting
    holding page. The confirmation text warns that this erases all settings,
    including Wi-Fi, and tells you to reconnect to the `autostream_XXXX`
    hotspot with the install PIN afterwards. On a dial it also gives the
    dial a new identity, so each appliance has to authorise it again.

  Factory Reset and Download Logs ask for the PIN. Reboot does not: anyone at
  the device can switch it off and on anyway. A dial with no PIN at all allows
  them only within 30 minutes of being switched on.

  Each device answers only to its IP address, its name and its name with
  `.local` (appliances also answer to names you add in Setup > Network, under
  Other names for this appliance). Any other name gets a short message with
  the address to use instead.

* **`/offline/retrying`** - shown instead of the recovery page specifically
  when the failed request's referer was `/setup`. It auto-refreshes back to
  the original URL after about 2 seconds instead of presenting buttons.
* **`/offline/rebooting`** - holding page shown after Reboot; waits at least
  90 seconds before checking whether the app has come back.
* **`/offline/resetting`** - holding page shown after Factory Reset; tells
  you to reconnect to the `autostream_XXXX` hotspot.
* **`/offline/updating`** - shown for the whole appliance while a boot-time
  update retry is in progress (a `/run/autostream-flags/autostream-updating` marker file),
  not just on backend failure.

**autostream-dial** serves the same pages at the same paths, with
dial-specific text substituted at serve time via nginx `sub_filter` (badge
image, page title, the `autostream-dial_XXXX` hotspot name, and the
`autostream-dial-logs.zip` download filename).

---

### Hotspot behaviour

The setup hotspot starts if Wi-Fi is unconfigured or still offline about 60 seconds after boot. It is suppressed if wired Ethernet is usable (link and a valid address), except for a hotspot you started yourself. It is named `autostream_XXXX` (the last four hex digits of the Wi-Fi MAC address, or `autostream_SETUP`) and uses `192.168.4.1/24`. A device that was offline at boot keeps scanning and leaves the hotspot as soon as its saved network returns. When usable Ethernet is present, autostream drops the Wi-Fi client, waiting until nothing is playing. The saved network is recorded at `/opt/autostream/ssid`. More in [Operating modes](WIFI-WATCHER.md#operating-modes) and [Hotspot purpose table](WIFI-WATCHER.md#hotspot-purpose-table).

---

### Wi-Fi and USB adapter diagnostics

#### Checking the active adapter

```bash
# What adapter is autostream currently using?
cat /etc/autostream-network.json

# All detected and managed Wi-Fi devices (name, type, state, connection)
nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status

# Legacy connection name (compatibility mirror)
cat /opt/autostream/ssid
```

The watcher binary and its helper are at:
```
/opt/autostream/autostream_wifi_watcher
/opt/autostream/autostream_wifi_network.py
```

#### Watcher journal

```bash
journalctl -u autostream_wifi_watcher -n 100 --no-pager
```

Key log messages:

| Message | Meaning |
|---|---|
| `Startup USB-first: connection established on wlanX` | USB adapter adopted at boot |
| `Active client adapter changed` | Client adapter switched |
| `Active USB adapter … absent; attempting built-in fallback` | USB unplugged; fallback in progress |
| `Built-in LAN fallback connected` | Built-in reconnected after USB loss |
| `Built-in LAN fallback failed … entering recovery hotspot` | LAN unavailable on built-in; hotspot started |
| `Auto-recovery resolved on wlanX` | USB returned while in recovery hotspot; reconnected |
| `Runtime USB adoption succeeded` | USB adopted while playback was idle |
| `Runtime USB adoption … deferred … playback active` | Adoption pending; playback in progress |

#### USB adapter checks

`nmcli device status` should list the adapter as `wifi` and `managed`. If it shows `unmanaged`, check `/etc/NetworkManager/NetworkManager.conf`. Missing firmware shows in `apt list --installed | grep firmware`.

#### LAN fallback vs. hotspot recovery

When the active USB adapter fails:

1. autostream immediately tries the configured profile on the built-in adapter.
2. If the built-in connects and validates, operation continues on built-in (LAN fallback). The System pane shows `Built-in Wi-Fi · USB connection unavailable`.
3. If built-in LAN also fails (e.g. USB-only network), the recovery hotspot opens on the built-in adapter.

#### Runtime USB adoption

autostream automatically adopts a newly inserted USB adapter while built-in Wi-Fi is active, provided:

- Ethernet is not connected.
- No USB adapter is already the active client.
- The same adapter has been present for two consecutive 15-second monitor passes.
- On the main appliance: playback is confirmed idle. If playback status is unavailable, adoption is deferred (never assumed idle).

Adoption is never delayed by playback for failure fallback - only for the optional upgrade from healthy built-in to USB.

#### dnsmasq (captive portal DHCP)

dnsmasq runs only during hotspot mode and is stopped otherwise.

```bash
systemctl status autostream_dnsmasq    # main appliance
systemctl status autostream_dial_dnsmasq  # dial
cat /run/autostream/autostream-setup.conf  # runtime config (interface binding)
```

#### Avahi after adapter handover

After switching adapters, autostream triggers an Avahi hostname check. If mDNS breaks after a handover, check:

```bash
avahi-resolve -n autostream.local
journalctl -u avahi-daemon -n 30 --no-pager
```

A transient disappearance of `_autostream._tcp` during network transition is expected; it reappears within a few seconds.

#### The Wi-Fi watcher owns reconnection (client profiles are `autoconnect=no`)

autostream configures every saved Wi-Fi **client** profile with NetworkManager
autoconnect **disabled** (`connection.autoconnect no`). This is deliberate: the
Wi-Fi watcher - not NetworkManager - is the single agent that decides which radio
carries the client and brings it up (built-in vs. USB, failover, hotspot
recovery). With autoconnect off, NetworkManager can no longer race the watcher and
reactivate a profile on a stale or wrong adapter behind its back.

- **Newly saved profiles** (created through the setup portal) are written
  `autoconnect=no` at creation.
- **Pre-existing profiles** (created by the OS or a user, or imported by the
  installer) are switched to `autoconnect=no` idempotently on **every boot** by the
  watcher, so a stray `autoconnect=yes` profile can never reappear. Hotspot/AP
  profiles are left untouched.

Check a profile's setting:

```bash
nmcli -g connection.autoconnect connection show "<profile-name-or-uuid>"   # expect: no
nmcli -t -f NAME,UUID,TYPE,AUTOCONNECT connection show                     # survey all
```

This is **expected**, not a fault. The watcher issues an explicit
`nmcli connection up` when it wants a client active, so connectivity is unaffected;
you simply won't see NetworkManager auto-joining a network on its own.

**The watcher process must be running**

Because the watcher is now the *sole* reconnection agent, a watcher that is not
running means the device will not rejoin Wi-Fi or raise a recovery hotspot on its
own. Two independent safety nets cover this:

- **Process death (crash or clean exit).** Both watcher units use
  `Restart=always` with `StartLimitIntervalSec=0`, so systemd restarts the process
  immediately and can never give up ("start-limit-hit"). Verify:

  ```bash
  systemctl show autostream_wifi_watcher.service -p Restart -p StartLimitIntervalSec
  # Restart=always
  # StartLimitIntervalSec=0
  systemctl status autostream_wifi_watcher.service        # main appliance
  systemctl status autostream_dial_wifi_watcher.service   # dial
  ```

- **A wedged (running but stuck) process.** The watcher's own guarded reboot
  domains (gateway-down, dead-PHY, and the 12-hour no-usable-path catch-all)
  reboot the device when it has been offline too long, bounded by a persistent
  cross-boot cap so it cannot loop. A systemd `WatchdogSec` for faster wedged-
  process recovery is intentionally **not** enabled yet - the monitor loop can
  block for up to ~45 s during an activation, which would trip a watchdog
  spuriously; it will be added once activation moves off the loop thread.

If Wi-Fi does not recover, first confirm the watcher service is active and check
its journal (see **Watcher journal** above); a crash-looping or inactive unit is
the thing to fix, since nothing else will rejoin the network.

---

### USB Wi-Fi dongle wedged / NO-CARRIER recovery

Some USB Wi-Fi dongles (e.g. an RTL8192EU on the `rtl8xxxu` driver) can wedge in
an `authentication timed out` loop and go `NO-CARRIER` / `state DOWN` while still
present in `/sys/class/net` and NetworkManager's device list. In this state the
radio cannot scan, so `nmcli connection up` fails with *"The Wi-Fi network could
not be found"* and a `nmcli device disconnect`/`connect` "bounce" does nothing.

**autostream** detects this automatically and recovers it with a USB-level reset:

1. Reconnect attempts first (handles genuine transients).
2. **Method A** - driver unbind/bind (write the USB interface id to
   `/sys/bus/usb/drivers/<driver>/unbind` then `/bind`).
3. **Method B** - port re-authorization (write `0` then `1` to
   `/sys/bus/usb/devices/<usb-device>/authorized`) if Method A does not revive it.
4. If resets keep failing **and the device is offline**, a guarded reboot.

Resets are **not** gated on Ethernet: a dead Wi-Fi adapter is reset and self-heals
even while Ethernet is attached (the reboot, however, stays gated on being
offline). On single-radio hardware (e.g. a Pi 2 whose only client is a USB
dongle) the reset ladder runs even in setup/hotspot mode so a dead sole radio
does not deadlock.

**Recovery priority ladder (onboard before hotspot).** When a device has both a
built-in radio and a USB dongle and the USB fails, autostream runs a single
priority ladder - **Ethernet > preferred USB > onboard client > setup hotspot** -
so the setup hotspot is a genuine *last* resort. A wedged/failed USB never traps
the device in a 30-minute hotspot on the only working radio: the built-in radio is
tried as a **client** before it is committed to hosting a recovery AP, and if a
recovery hotspot is already up on the built-in it is dropped to rejoin the saved
network as soon as that network is visible (the "exit edge"). A dead USB dongle is
no longer treated as a usable second radio, and an activation that reports *"The
Wi-Fi network could not be found"* fails fast instead of waiting out the local-IP
timeout - both so the ladder climbs to the working radio in seconds rather than
minutes.

**Reset budgets and reboot loop prevention.** A USB adapter is reset at most
**2 times per 24h** and **5 times total** before it is *quarantined* for preferred
client use (while another network path exists); USB-only hardware keeps making
slow emergency attempts every 10 minutes rather than abandoning its only radio.
Reset accounting is held in watcher memory per adapter identity and resets when
the watcher/service restarts. The user-facing `resets_24h` count decays by the
rolling 24-hour reset window; sustained healthy operation clears active recovery
timing only and does not erase the accounting ledger early. Cross-boot reboot
looping is prevented by a persistent guard at
`/var/lib/autostream/dead-phy-reboot.stamp` (max **3** dead-PHY reboots per 24h),
separate from the admin `NetworkDown` rate limit.

Quarantine clears by elapsed monotonic time only. Unplugging and reconnecting the
same adapter does not clear quarantine or grant a fresh budget; time spent
unplugged still counts toward expiry. This is deliberate because the watcher
cannot distinguish a manual reseat from a fault-induced USB bus drop. If the
`USB_MAX_RESETS_TOTAL` cap is what exhausted the budget, quarantine can outlast
the rolling `resets_24h` window.

Log lines operators are expected to see (watcher log
`/var/log/autostream/autostream_wifi_watcher.log`):

| Level | Message | Meaning |
|---|---|---|
| INFO | `Wi-Fi adapter <if> wedged (link-down xN); attempting USB reset` | Dead-PHY declared after debounce |
| INFO | `USB reset (method A/B) attempted on <if>` | A reset step was issued |
| INFO | `USB reset (method A/B) recovered <if>` | The adapter came back and reconnected |
| INFO | `Dead-PHY: built-in fallback selected and connected on <if>` | A separate built-in radio took over |
| WARNING | `USB adapter <if> quarantined (<reason>)` | Reset budget exhausted; another path is up |
| INFO | `USB adapter <if> reset budget exhausted but no other path; slow emergency reset attempt` | USB-only emergency retry |
| WARNING | `USB reset (method A/B) failed on <if>; escalating` | A reset step failed |
| WARNING | `USB rebind reset: cannot resolve sysfs paths for <if>` | sysfs paths could not be resolved (ladder falls through to reboot) |
| WARNING | `Single-radio hotspot cannot start because the only radio <if> appears dead; using USB reset ladder instead` | Single-radio setup-mode recovery |
| WARNING | `Dead Wi-Fi adapter <if> offline > Ns; requesting reboot` | Offline beyond the 30-minute dead-PHY threshold |
| WARNING | `Persistent dead-PHY reboot guard suppresses reboot for <if>; leaving no-active-path catch-all in effect` | Cross-boot reboot cap reached; the 12-hour no-active-path catch-all still applies |

**Manual field workaround** (if you are on the device console and need to revive a
wedged dongle immediately):

```bash
# Find the USB interface id and driver:
ls -l /sys/class/net/wlan0/device           # -> .../1-1.5:1.0
basename "$(readlink -f /sys/class/net/wlan0/device/driver)"   # -> rtl8xxxu

# Method A - driver unbind/bind:
echo 1-1.5:1.0 | sudo tee /sys/bus/usb/drivers/rtl8xxxu/unbind
echo 1-1.5:1.0 | sudo tee /sys/bus/usb/drivers/rtl8xxxu/bind

# Method B - port re-authorization (full re-enumeration):
echo 0 | sudo tee /sys/bus/usb/devices/1-1.5/authorized
echo 1 | sudo tee /sys/bus/usb/devices/1-1.5/authorized
```

The watcher performs exactly these actions automatically; the manual steps are
only needed if you want to force recovery without waiting for the next full
monitor pass.

---

### Runtime network status

The watcher keeps its derived network state in memory and exposes it via its
loopback/token-protected `GET /network_status` endpoint (`schema_version: 1`).
It carries top-level `ok: true`, `device.state`, `connectivity`, per-adapter
`facts`/`health`/`policy`, the active hotspot, and the effective logging level,
plus `updated_at` (wall-clock, the last publish of any kind). The `monitor`
block says how fresh the facts are: `last_full_pass_at` (wall-clock) is when
the watcher last checked them with NetworkManager, `last_tick` is `full` or
`cheap` (a cheap tick republishes only the Wi-Fi signal), and `phase` is the
monitor cadence (`boot`, `busy`, `settling` or `quiet`). Before the first
monitor snapshot is published, the endpoint returns an explicit stale payload
with `device.state: unknown`.

The `device` object reports the active network path:

* `primary_ifname`: active interface name, or empty when disconnected.
* `primary_kind`: `ethernet`, `usb_wifi`, `builtin_wifi`, or empty.
* `primary_ipv4`: the legacy flattened active IPv4 address, kept for
  compatibility.
* `primary_ipv4_info`: active-path IPv4 details for Ethernet and Wi-Fi:
  `address`, `prefixlen`, dotted `netmask`, and `gateway`. When there is no
  valid primary path, `address`, `netmask`, and `gateway` are empty strings and
  `prefixlen` is `null`.
* `primary_ipv6`: the active global IPv6 address when known.
* `primary_ssid`: the SSID of the profile active on a Wi-Fi primary.
* `configured_ssid`: the SSID of the saved network, joined or not.
* `primary_signal`: the Wi-Fi primary's signal: `dbm` (from
  `/proc/net/wireless`, `null` when the driver gives no reading), `grade`
  (`strong`, `normal` or `weak`), `band` and `read_at`.

The `connectivity` object distinguishes physical Ethernet carrier from a usable
wired path:

* `wired_carrier`: physical Ethernet link/carrier only.
* `wired_ok`: carrier plus a valid non-link-local IPv4 address.
* `client_ok`: healthy Wi-Fi client path.
* `active_path_ok`: usable non-hotspot Wi-Fi or Ethernet path outside setup/AP mode.
* `no_active_path_*`: age, threshold, and remaining time for the guarded
  12-hour no-active-path `NetworkDown` reboot. These fields are `null` while
  setup/AP mode suspends the catch-all timer.

Common adapter `health.state` values: `healthy`, `degraded`, `link_down`,
`dead_phy` (wedged beyond debounce), `resetting`, `quarantined`, `hotspot_active`,
`idle`, `absent`, `unmanaged`.

Each present Wi-Fi adapter has a `policy` object that includes reset/disruption
status:

* `resets_24h`: reset attempts for that adapter identity in the rolling
  24-hour window.
* `reset_budget_24h`: the per-window reset budget.
* `quarantined`: true only while the adapter's quarantine deadline has not
  expired.
* `next_action_after`: the monotonic quarantine or reset-backoff deadline when
  applicable.
* `warning`: empty when clear, or one of `recent_resets`,
  `reset_budget_exhausted`, `quarantined`, or `resetting`.

Adapter identity is stable when NetworkManager or sysfs exposes a MAC address.
If only an interface-name fallback is available, a replacement adapter that
receives the same name can inherit the previous in-memory ledger; this is a
known limitation of interface-name-only identity. Ledgers for unplugged adapters
are retained in memory for pruning and future reconnects, but unplugged adapters
are not published in `/network_status`.

`GET /network_status` is the sole watcher runtime status contract; there is no
`/network_status_v2` endpoint and no `/run/autostream/network-status.json`
snapshot file.

---

### Runtime Wi-Fi watcher log level

The Wi-Fi watcher's log level can be changed at runtime (without a restart) via
its existing loopback/token-protected control surface:

```http
POST /network_control
X-Autostream-Wifi-Control: <per-boot-token>
Content-Type: application/json

{"action": "set_log_level", "level": "debug", "ttl_seconds": 900}
```

* Allowed levels: `warning`, `info`, `debug`.
* `debug` **requires** `ttl_seconds`; `ttl_seconds` is validated and clamped to
  **60-3600** seconds. `warning`/`info` may use a TTL, or omit it to set the
  runtime level until the service restarts.
* Temporary levels revert automatically when their TTL expires.
* Requests are rejected (and logged at `WARNING`) for a non-loopback source, a bad
  token, an invalid level, or an invalid TTL. There are no unauthenticated control
  routes, arbitrary logger names, raw numeric levels, or shell/systemd mutation.
* The startup default level remains controlled by `AUTOSTREAM_WIFI_LOG_LEVEL`.
* At `debug`, the watcher also logs a `Wi-Fi link wlan0: ...` line every pass
  with the signal, bit rates, retry and failure counts, the throughput sent and
  the gateway's round-trip time. Use it when speakers drop out or refuse to
  rejoin: rising retries, a falling bit rate or slow gateway replies point at
  the Wi-Fi link (see [API surfaces and logging](WIFI-WATCHER.md#api-surfaces-and-logging)).

---

### Storage guard and log levels

autostream runs a storage guard once a day to stop the SD card filling up and to retire verbose log levels. Its tiers, clean-up steps and the log level limits are described in [Storage, logs and card care](architecture/platform.md#storage-logs-and-card-care), and changing the log level is in [Log level API](LOG-LEVEL-API.md). Journal limits are in [Operating system settings](architecture/platform.md#operating-system-settings).

```bash
cat /var/lib/autostream/storage-guard.json          # last result and storage state
systemctl status autostream_storage_guard.timer     # next run
sudo systemctl start autostream_storage_guard.service   # run it now
journalctl -u autostream_storage_guard.service -n 100
```

---

### autostream-dial control socket

#### `autostream-dial-control` returns exit code 3

The control socket at `/run/autostream-dial/control.sock` is created only when
the `autostream_dial` service is running.

Check the service status:

```bash
sudo systemctl status autostream_dial
sudo journalctl -u autostream_dial -n 50
```

If the service is stopped, start it:

```bash
sudo systemctl start autostream_dial
```

If the service is running but the socket is missing, look for startup errors
in the journal (socket bind failures are logged as ERROR).

#### Permission denied on the socket

The socket has mode 0660 and is owned by `autostream:autostream`. Run the
CLI with `sudo`:

```bash
sudo autostream-dial-control ping
```

#### `targets` returns an empty list

An empty target list means the dial has seen no autostream appliance. The dial
finds appliances via mDNS (`_autostream._tcp`) whether or not they are playing,
and keeps one connection open to each.

Check:
1. At least one autostream appliance is running.
2. Both the dial and the appliance are on the same network segment.
3. `avahi-browse -t _autostream._tcp` on the dial shows the appliance.

#### Target shows `status_error: protocol`

The appliance and the dial speak different protocol numbers (the `proto` key
in their mDNS records). Update whichever is older (see
[Keeping everything on the same release](SYSTEM-MAINTENANCE.md#keeping-everything-on-the-same-release)).

#### Target shows `status_error: unauthorized`

The dial's UUID is not authorized on that appliance. Authorize it from the
appliance's **Setup > Dials** card.

#### Target shows `status_error: unreachable`

The dial has no working connection to the appliance. It keeps trying, and the
target recovers by itself once the appliance answers. Check:
- Network connectivity from the dial to the appliance.
- The appliance's autostream service is running.

#### Manual verification checklist (deployed dial without encoder)

After installing on a dial without encoder hardware, run:

```bash
sudo systemctl status autostream_dial
sudo autostream-dial-control ping
sudo autostream-dial-control version
sudo autostream-dial-control status
sudo autostream-dial-control targets
```

With an authorized autostream appliance actively playing:

```bash
sudo autostream-dial-control nudge up
sudo autostream-dial-control nudge down
sudo autostream-dial-control nudge --delta 10
```

Verify:
1. The reported target list matches the playing appliance(s).
2. Each reachable target reports the same master volume as shown on the appliance home page.
3. Volume changes by the reported delta.
4. A subsequent `targets` call reports the updated volume.
5. Commands report "queued" work, not guaranteed delivery.
6. `journalctl -u autostream_dial` shows no restarts or tracebacks.
7. Stopping the service (`sudo systemctl stop autostream_dial`) makes the CLI exit with code 3.

Note: physical encoder direction, GPIO pin wiring, LED polarity, and electrical
behavior still require hands-on hardware verification.

---

### What the dial installer changes

Besides its own software, the dial installer, on a fresh install and on every
update, puts these operating-system settings in place. The last column says what
the uninstaller does with each.

| Setting | Effect | Uninstall |
|---|---|---|
| `/etc/rpi/swap.conf.d/99-autostream-swap.conf` | Limits the swap file to 512MiB. Raspberry Pi OS otherwise makes the file as large as the board's RAM, up to 2GiB, on the SD card. Only written when the system has the `rpi-swap` package, which Raspberry Pi OS Trixie does. The limit applies when swap is set up at boot, so it takes effect after a reboot. With the default `rpi-swap` mechanism the file is the target that zram writes back to. The zram swap settings are left as they are. | Removed |
| `/etc/systemd/journald.conf.d/99-autostream-storage.conf` | Keeps the system log in memory, with size and retention limits. | Removed |
| `/etc/systemd/coredump.conf.d/99-autostream-coredump.conf` | Limits core dumps to 256MB in total, so a dump cannot fill the SD card. It only has an effect if `systemd-coredump` is installed, which Raspberry Pi OS does not include and the installer does not add; until then nothing takes core dumps. | Removed |
| `/etc/NetworkManager/conf.d/wifi-powersave.conf` and `/etc/NetworkManager/dispatcher.d/99-wlan-fix` | Turn Wi-Fi power saving off, as on the appliance, so the dial is quick to receive what the appliance sends it. The dispatcher script switches power saving off on each wireless interface as it comes up, and sets the transmit power of the built-in radio. Take effect after a reboot. | Removed |
| `/etc/sysctl.d/90-autostream-swappiness.conf` | Sets `vm.swappiness=20`, so compressed memory (zram) absorbs spikes instead of holding the working set. | Left in place |
| `rpi-zram-writeback.timer` | Masked. The timer writes compressed memory pages out to the SD card, which is wear for no benefit here. | Left masked |
| `modemmanager` and `udisks2` packages | Removed if present. A dial has no modem and no removable-storage workflow. | Not reinstalled |
| `/etc/systemd/logind.conf.d/90-autostream-ignore-power-key.conf` | Sets `HandlePowerKey=ignore`, so a spurious power-key event (USB devices can cause one as they enumerate) cannot shut an unattended dial down. A power button, if one is fitted, no longer powers the dial off. | Removed |

The boot configuration is a separate matter: the installer does not set
`gpu_mem` on a dial, so a display can be switched on later without reinstalling,
and it does not install the hardware watchdog service or the appliance's audio
and Bluetooth settings. On a small dial on a Pi Zero 2 W, Pi 3 or Pi 4 it adds
`dtoverlay=pwm,pin=18,func=2` for backlight dimming (see the
[Build Guide](dial/BUILD-GUIDE.md#backlight-dimming)); the uninstaller removes it. It also
installs the `tzdata` and `wireless-regdb` packages, which the dial's location setting
uses for time zones and Wi-Fi country rules.

Setting the dial's location changes the system time zone, writes
`/etc/autostream-location.json`, and, when the Wi-Fi country changes, the
`cfg80211.ieee80211_regdom=` option in `/boot/firmware/cmdline.txt`, which takes effect at
the next restart. While a country change is waiting to be checked, the Wi-Fi watcher keeps
a note of it in `/etc/autostream-wifi-country.json`.

---

### Trying the HD page from a laptop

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

#### For developers

The routes the page uses, and a tool that previews the page without a dial, are
described in [Dial screens](architecture/dial-screens.md#the-page-server).

---

### Running full OwnTone

Most users don't need this and should stay on the bundled `owntone-mini`.
If you deliberately installed with full OwnTone instead
(`--owntone=full` at install time), troubleshooting its configuration is a
separate, advanced path - see [Running autostream with full OwnTone](FULL-OWNTONE.md) for what the
installer sets up automatically, what you're expected to maintain yourself,
and what doesn't work in that configuration.
