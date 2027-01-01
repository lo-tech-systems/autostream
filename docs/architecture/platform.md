# The appliance platform

The operating-system layer under the application: firmware and system settings, services and their order, nginx as the front door, networking and the Wi-Fi watcher, Bluetooth input, storage and logs, and where everything lives on disk.

## What the platform is

An appliance is a dedicated Raspberry Pi running Raspberry Pi OS Lite (the trixie release). The installer warns on any other release: an attended install goes on only if the user types `TRIXIE`, an unattended one refuses, and an update carries on with a warning. The installer takes the whole board: it owns networking, audio capture, nginx, the watchdog and several system settings, and sharing the board with other software is not supported. Everything on this page sits under the application processes described on [the monitor](monitor.md), [the coordinator](autostream.md) and [streaming engines](engines.md).

The platform has five jobs: start the parts in the right order and keep them running, put one HTTP door on the network, keep the board on the home network (or offer a setup hotspot when it cannot be), bring Bluetooth audio in as an ordinary capture device, and look after the microSD card.

### Firmware and kernel settings

The installer turns on the hardware watchdog, gives an appliance's GPU the least memory it can, turns the on-board Bluetooth radio off on a fresh install, adds the loopback sound card that carries Bluetooth audio, and, only with `--low-power`, limits the board to two cores at 700MHz. Each setting, and what an uninstall does with it, is listed in [Firmware and operating system settings](../reference/OS-SETTINGS.md#firmware-and-kernel-settings).

Where: `installer/lib/hardware.sh`, `system/watchdog/watchdog.conf`, `system/modprobe.d/`, `system/modules-load.d/`.

### Operating system settings

On every install and update the installer also keeps the journal in memory, bounds swap, core dumps and logs, stops zram writeback to the card, ignores the power key, removes unused packages and installs the sudoers rules. Most of this applies to a dial too. The full table is in [Firmware and operating system settings](../reference/OS-SETTINGS.md#operating-system-settings).

Where: `installer/lib/system_tuning.sh`, `installer/lib/swap.sh`, `system/logind/`, `system/coredump/`, `system/rpi-swap/`, `autostream_install.sh` (`configure_phase`).

## Services and their order

Every long-running part is a systemd unit. The service account `autostream` runs the application parts; root runs the parts that change the system. Who runs as whom, and why, is on [Security](security.md#root-and-the-service-account).

| Unit | Runs | As | Starts after | Restarts |
|---|---|---|---|---|
| `autostream_monitor` | The C++ capture daemon ([the monitor](monitor.md)), `Nice=-12`, real-time threads | `autostream` | `sound.target`, and the update retry | on failure, after 5 s |
| `vibra-mini` | The fingerprint daemon ([track identification](track-id.md)), `UMask=077` | `autostream` | `network-online.target` | on failure, after 5 s |
| `autostream` | The coordinator and WebUI, `autostream_webui.py`, `Nice=5` | `autostream` | the monitor and vibra-mini (it also `Wants=` both) | on failure, after 5 s |
| `owntone` | owntone-mini ([owntone-mini](owntone-mini.md)), or full OwnTone | started as root to bind the PTP ports, then switches its effective user and group to its own account, `owntone`, which is in `autostream-audio` to read the FIFO | its unit comes from the streaming engine's own install, not this repository | set by the streaming engine's unit |
| `autostream_bluetooth` | The Bluetooth input daemon; installed disabled, switched on from the Setup page | `autostream` (groups `bluetooth`, `audio`) | BlueZ and BlueALSA | on failure, after 3 s |
| `autostream_wifi_watcher` | The Wi-Fi watcher ([Networking](#networking-and-the-wi-fi-watcher)) | root | NetworkManager and the update retry | always, after 5 s, with no start limit |
| `autostream_dnsmasq` | DNS and DHCP for the setup hotspot only. The system `dnsmasq.service` is disabled. | root | NetworkManager; not enabled, the watcher starts it with the hotspot | on failure |
| `nginx`, `fcgiwrap` | The front door and the offline pages' CGI runner (packages) | `www-data` | package defaults | package defaults |
| `autostream_update_retry` | Oneshot: finishes an update a reset interrupted ([The updater](updates.md#the-boot-time-retry)) | root | runs before the monitor | once per boot |
| `autostream_sdcardhealth_boot` | Oneshot: notes a card probe that hung the board before the last reboot | root | runs before `autostream` and `timers.target` | once per boot |
| `watchdog` | The watchdog daemon, with autostream's settings ([firmware settings](#firmware-and-kernel-settings)) | root | package unit; enabled by the installer | package defaults |
| `avahi-daemon` | mDNS ([mDNS](#mdns-presence-only)) | `avahi` | package unit; enabled by the installer | package defaults |

Four timers run oneshot services as root, off to the side of the start order:

| Timer | When | What it does |
|---|---|---|
| `autostream_updater.timer` | Weekly, Monday 03:00 plus up to 30 minutes; off by default | The automatic update, skipped while playing ([The updater](updates.md#what-starts-an-update)). |
| `autostream_storage_guard.timer` | Daily, 04:00 plus up to 30 minutes | Free-space tiers and cleanup, skipped while playing or updating ([Storage](#storage-logs-and-card-care)). |
| `autostream_log_policy.timer` | Every 30 minutes | The log-level ceiling and expiry only, run whether or not anything plays. |
| `autostream_sdcardhealth.timer` | Daily and 3 minutes after boot; enabled only after a guarded probe of the card has passed | Reads the card's remaining endurance. |

### Start order

<img src="diagrams/platform-1.svg" width="760" alt="Systemd start order on an appliance: the SD health boot check and the update retry run first; the update retry runs before the monitor and the Wi-Fi watcher; autostream starts after the monitor and vibra-mini; the Bluetooth daemon starts after BlueZ; owntone has no ordering edge with autostream; dnsmasq is ordered after NetworkManager, and the watcher starts it only for the hotspot; timers stand apart">

*Figure 1. What systemd starts before what.* A blue arrow from one unit to another means the second starts only after the first (an After= or Before= edge); the amber dashed arrow is the watcher starting dnsmasq itself when the hotspot comes up. There is no systemd edge between owntone and the coordinator in either direction, so each copes with the other starting later: the coordinator's engine backend reconnects. The timers, nginx, the watchdog and avahi have no edge to the application. Line meanings are in the [legend](README.md#legend).

- **An interrupted update is dealt with before any audio part starts.** The update retry runs before the monitor and the watcher, so a half-finished update is resumed before anything holds the capture device or changes the network.
- **The coordinator needs the monitor and vibra-mini, not the streaming engine.** It waits for both and pulls them in. The streaming engine is reached over HTTP and, with owntone-mini, its event socket (full OwnTone has none), and the coordinator retries those until they answer.
- **Bluetooth stands apart.** The Bluetooth daemon has no edge to the monitor or to the coordinator. The monitor's Bluetooth input reads a loopback card that exists from boot, so either may start first.

Where: `system/systemd/`, `system/systemd/bluetooth.service.d/autostream.conf`, `autostream_install.sh` (`services_phase`), `installer/lib/owntone.sh`.

## nginx, the front door

nginx is the only web server for browsers. It listens on port 80 on IPv4 and IPv6, with the default site removed (any other virtual host is lost). owntone-mini's port 3689 also listens on every interface, for receivers' remote commands, and answers its JSON API only to the board itself ([Security](security.md#the-players-control-api)).

nginx does no authentication of its own: the login, the CSRF token and the origin check are all the coordinator's ([Security](security.md#who-may-call-what)). It does check the name a request is for: before any route, a Host that is not an IP address, `localhost`, the device's own name (with or without `.local`) or one of the owner's "Other names" gets a 421 and a short note with the address to use. The maps for this, and the rate limits for the recovery actions, are in `/etc/nginx/conf.d/autostream-common.conf`, shared with the dial.

Two flag files in the root-owned `/run/autostream-flags/` change where nginx sends requests: `apmode`, which the watcher creates while the setup hotspot is up (and which also turns the name check off, for the captive portal), and `autostream-updating`, which the installer, or the boot-time retry, creates while an update runs.

<img src="diagrams/platform-2.svg" width="760" alt="nginx on port 80 sends requests to autostream on loopback port 8080, or to the Wi-Fi watcher on port 9080 in hotspot mode, serves static files and offline pages from disk, and runs the offline CGIs through fcgiwrap, which call the admin helper by sudo; a dial's nginx sends requests to the dial API on port 7842">

*Figure 2. nginx's routes.* Everything that is not a file or an offline page goes to the coordinator on loopback, or to the watcher's setup pages while the hotspot is up. The offline pages and their CGIs are served by nginx itself, so they answer whether or not the coordinator is running; the CGIs reach root only through six exact sudo rules for the admin helper, which sits in the root zone. Before any of this, a request for a name that is not the device's own gets a 421.

### Routes on an appliance

| Route | Served by | Notes |
|---|---|---|
| `/` and everything not listed below: pages, `/api/v1/state`, `/api/v1/intents/<name>`, artwork, `/setup` | Proxy to the coordinator (`127.0.0.1:8080`), or to the watcher (`127.0.0.1:9080`) in hotspot mode | Connect 10 s, send 5 s, read 15 s. Adds `Host`, `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`. Artwork has no route of its own; the coordinator serves it. |
| `/api/v1/events`, `/api/v1/peers/<id>/events` | Proxy, as above | The event streams: read timeout 90 s, no buffering, no gzip, so each event reaches the client at once. |
| `/api/bluetooth/services` | Proxy | Read timeout 45 s, because switching the Bluetooth services on or off is slow. |
| `/static/` | Files in `/opt/autostream/nginx/static/` | The WebUI's scripts and styles, cached for an hour; the shared and home-page folders are `no-cache`. |
| Icons and logos | Files in `/opt/autostream/images/` | Favicons, touch icons and badges, by exact name. |
| `/offline/`, `/offline/retrying`, `rebooting`, `resetting`, `updating` | Static HTML in `/opt/autostream/nginx/offline/` | The "appliance is not answering" page and the holding pages. Never cached. |
| `/offline/nonce`, `reboot`, `factory-reset`, `update-status`, `download-logs` | CGIs in `/opt/autostream/nginx/cgi/`, through `fcgiwrap` | Recovery actions, served whether or not the coordinator answers. Factory reset and log download need the PIN, checked by the admin helper as root; reboot and update status do not. Each is rate-limited. Who may reach them is on [Security](security.md#the-recovery-page). |

Two settings shape what a user sees when something is wrong. While the updating flag exists, every proxied route answers `302 /offline/updating`. And nginx intercepts a 404, 502, 503 or 504 from the backend and sends the browser to `/offline/` (or to `/offline/retrying` when it came from the setup pages), so a browser always lands on a page that explains itself rather than an error. The rule for errors on API routes is in the [API error contract](../API-ERROR-CONTRACT.md).

nginx proxies nothing else: not the streaming engine's port, not the monitor, vibra-mini or Bluetooth sockets, and not the dials' port. The coordinator calls dials directly.

### On a dial

A dial has its own nginx site with the same shape: a proxy over loopback to the dial's management API (the API itself listens on every interface on port 7842, which is where appliances call it: [Security](security.md#on-a-dial)), or to its watcher while the dial's hotspot flag exists; the same offline pages and CGIs, reworded to say "autostream dial"; its own flags, `autostream-dial-apmode` and `autostream-dial-updating` in `/run/autostream-flags/`; and the same name check, without the "Other names", whose 421 note does not mention Setup. The dial has no home page: setup is done from an appliance, so `/` shows a page saying the dial is running. The HD dial's own page on port 7843 is never behind nginx ([Dial screens](dial-screens.md)).

Where: `system/nginx/autostream-nginx.conf`, `system/nginx/autostream-nginxd.conf`, `system/nginx/autostream-common.conf`, `system/nginx/99-autostream-access-log.conf`, `system/nginx/autostream-dial-nginx.conf`, `nginx/cgi/`, `nginx/offline/`.

## Networking and the Wi-Fi watcher

The Wi-Fi watcher, `autostream_wifi_watcher`, owns the board's network and assumes sole control of every wireless interface. It runs as root because it drives NetworkManager (through `nmcli`), the setup hotspot and dnsmasq. One watcher, the same code, runs on appliances and dials; a dial starts it with dial settings (its own hotspot name and flag file). The detail is in [Wi-Fi watcher](../WIFI-WATCHER.md).

- **One path at a time.** The preference is wired Ethernet, then a preferred USB Wi-Fi adapter, then the on-board radio. A usable Ethernet link wins and the idle Wi-Fi client is dropped, so there is one route and one mDNS address (deferred while playing).
- **Health is measured, not assumed.** A Wi-Fi path is healthy when NetworkManager has it connected, it has a private IPv4 address and its own default gateway answers. The gateway check reads `/proc/net/route` and `/proc/net/arp` after one nudge packet, so it starts no process.
- **Slow to condemn, quick to forgive.** A soft failure must last two full passes before the path counts as down; a hard one (no carrier, nothing configured) counts at once.
- **A light loop.** A tick every 15 seconds; once the network is stable, a full pass only once a minute.
- **Recovery is a ladder.** Ethernet, then the preferred USB adapter, then one budgeted USB reset, then the on-board radio as a client, and only then the hotspot. A broken USB dongle must never trap the board in a hotspot on its only working radio.
- **Wi-Fi power saving is off**, by a NetworkManager drop-in (`wifi.powersave = 2`) and a `99-wlan-fix` dispatcher hook run on every interface event. The hook also sets the built-in radio's transmit power to the level chosen on the Setup page: 12 dBm unless changed, and never below that for the setup hotspot. Dials get both files.

### Operating modes

The watcher's mode is worked out each pass by one pure function, `next_mode`, from the watcher's state and the facts it has just read, and published in its status as `device.mode`. The mode is never the side effect of scattered flags.

<img src="diagrams/platform-3.svg" width="760" alt="The Wi-Fi watcher's five modes: boot goes online when a path is usable, to the hotspot when unconfigured or offline within the boot window, and to reconnecting when still offline after 60 seconds; online goes to reconnecting when the path is lost; reconnecting returns online, or goes to the hotspot when the recovery ladder is spent, or to reboot pending after long outages; the hotspot returns online when the saved network is back or the user joins one; a reboot leads back to boot">

*Figure 3. The watcher's modes.* The hotspot wins over everything, then an accepted reboot, then any usable path. A board still offline 60 seconds after boot is Reconnecting; the watcher may also open a recovery hotspot by itself, but only in the boot window, which closes 15 minutes after boot. "Long outage" is one of three guarded reboot reasons: a connected client whose gateway has not answered for 30 minutes, a dead adapter offline for 30 minutes, or no usable path for 12 hours. Every reboot passes one guard that allows at most three in 24 hours across reboots.

- **Reconnecting.** One prompt reconnect on the pass that notices the loss; then attempts once the gateway has been gone for 5 minutes, and at most every 2 minutes after that. If every Wi-Fi device was briefly unavailable (a package upgrade restarting the radio), a fast phase checks every 3 seconds for up to a minute and reconnects as soon as it can.
- **Adapter faults.** A wedged USB adapter is reset (two per 24 hours for the preferred one, five in all before it is quarantined), and the fault ledger is kept on disk so a reboot does not give a bad dongle a fresh budget.
- **First boot.** On the first boot after install the watcher keeps the connected Wi-Fi profile as the one it manages and deletes every other saved client profile, once, so NetworkManager cannot race it onto a stale one.

### The setup hotspot

The hotspot is one mode with a purpose. It is named `autostream_XXXX`. While it is up, the watcher writes a dnsmasq configuration for the hotspot interface into `/run/autostream/` and starts `autostream_dnsmasq`, which answers every DNS name with the appliance, so a phone that joins opens the captive setup page. The watcher creates `/run/autostream-flags/apmode`, and nginx sends every page to the watcher's setup pages on `127.0.0.1:9080` instead of the coordinator.

| Purpose | Entered when | Ends | Ethernet ends it |
|---|---|---|---|
| `first_run` | No network is configured at boot | When the user joins a network; no deadline | yes |
| `boot_recovery` | Configured, but offline in the boot window (up to 15 minutes after boot) | 30 minutes, or as soon as the saved network is seen again | yes |
| `usb_loss_recovery` | Configured, and the client path was lost while running | 30 minutes, or when the saved network is seen | yes |
| `explicit_reconfigure` | The user chose Change Wi-Fi | 30 minutes, or once the saved network is seen after the first 15 minutes; then it goes back to the previous network | no |
| `manual` | The user asked for the hotspot | 30 minutes, or once the saved network is seen after the first 15 minutes | no |

A recovery hotspot keeps scanning for the saved network. If a phone is still joined to the hotspot when the saved network comes back, the watcher does not pull the hotspot from under it: the setup page offers to rejoin or to carry on.

The watcher's web side listens on loopback only. The coordinator calls its control routes to read status and ask for changes; those routes need a token made at each boot. Its guards are on [Security](security.md#on-an-appliance).

### mDNS: presence only

avahi announces an appliance as `_autostream._tcp` on port 80, from a service file the admin helper writes, and a dial as `_autostream-dial._tcp` on port 7842. The records carry presence only; everything else is read over HTTP. The appliance record is set out in [Appliance federation](../APPLIANCE-FEDERATION.md#mdns-advertisement-schema) and the dial record in the [dial protocol](../dial/DIAL_PROTOCOL.md#2-mdns-service-types). The coordinator finds dials and other appliances by browsing for both types, and the streaming engine announces and browses AirPlay through the same avahi daemon. Running other Avahi consumers on the board is untested.

For how this looks to a user, see [System & Updates](../SETUP-SYSTEM.md) and [Troubleshooting](../TROUBLESHOOTING.md).

Where: `platform/wifi_watcher.py`, `platform/wifi_policy.py`, `platform/wifi_loop.py`, `platform/wifi_web.py`, `system/NetworkManager/`, `system/dnsmasq/autostream-setup.conf`, `system/systemd/autostream_dnsmasq.service`, `system/avahi/autostream-dial.service`, `supervisor/autostream_admin`.

## Bluetooth input

A Bluetooth turntable can play into the appliance over Bluetooth (A2DP), and so can other audio sources such as a phone. The platform turns that stream into an ordinary ALSA capture device, so the monitor treats it like any other input, as input 3. Bluetooth is input only: nothing here sends audio to Bluetooth speakers.

<img src="diagrams/platform-4.svg" width="760" alt="Bluetooth input: the turntable sends A2DP to BlueZ and BlueALSA; inside the autostream_bluetooth process, the bt-pump thread copies the audio into the snd-aloop loopback card, a rate servo steers the loopback's rate from the pump's queue level, the GLib loop thread controls BlueZ over D-Bus, and the bt-control thread answers autostream on its socket; the monitor captures the other side of the loopback as input 3">

*Figure 4. The Bluetooth input chain.* The blue zone is one process, autostream_bluetooth: the pump and its rate servo, the GLib loop that does all D-Bus work, and the bt-control thread that answers the socket. The pump holds the loopback's playback side open for the daemon's whole life and writes silence when nothing is streaming, so the monitor's capture side never sees the device come and go.

- **BlueZ with its own file.** BlueZ has no drop-in configuration directory, so a systemd drop-in replaces `bluetoothd`'s command line with one that names `/etc/bluetooth/autostream.conf` (audio class, always discoverable while the pairing window is open, no automatic reconnect attempts).
- **One process, three long-lived threads.** A GLib loop thread does all D-Bus work (pairing, the agent, adapter attach); `bt-pump` owns ALSA; `bt-control` answers the Unix socket. The pairing window lasts up to 300 seconds.
- **Fades, not clicks.** The pump's feed machine (idle, waiting, audio, stalled) fades every change between audio and silence, and when a backlog builds it cuts the surplus once, from the head.
- **The rate servo.** A source's clock never quite matches the board's. Once a second a PI loop reads how much audio is queued and steers the loopback card's rate-shift control, in 10 ppm steps with a slew limit, so the cable runs at the source's clock. The monitor's own rate estimator then absorbs what is left.
- **Control.** The coordinator's WebUI is the one client of `/run/autostream-bluetooth/bluetooth.sock`, one JSON request per connection: open and poll the pairing window, pair, configure, status. The daemon checks every device address it is given.
- **Off until wanted.** The unit is installed disabled. Turning Bluetooth on or off in the Setup page goes through the admin helper, and the monitor's input 3 is enabled exactly when the Bluetooth services are.

For how this looks to a user, see [Inputs](../SETUP-INPUTS.md).

Where: `platform/bluetooth_service.py`, `platform/bluetooth_pump.py`, `platform/bluetooth_feed.py`, `platform/bluetooth_servo.py`, `platform/bluetooth_rate_shift.py`, `platform/bluetooth_window.py`, `platform/bluetooth_socket.py`, `system/bluetooth/autostream.conf`, `system/systemd/bluetooth.service.d/autostream.conf`, `installer/lib/bluetooth.sh`, `core/autostream_bluetooth_client.py`.

## Storage, logs and card care

A worn-out microSD card is a common way for a Pi appliance to fail, so the platform writes as little as it can and watches what it has.

| Part | What it does |
|---|---|
| journald | `Storage=volatile`: the journal is kept in memory, capped at 128MB and 14 days. A gap in it is a reboot, not a power cut; the history that must survive is in `/var/log/autostream/`. A diagnostic log level (`debug` or `spam`) makes the journal persistent while it lasts; an install or update puts it back to volatile. |
| Application logs | Files in `/var/log/autostream/`, rotated daily by logrotate, 14 kept, compressed. |
| Storage guard | Daily, as root, skipped while playing or updating. It sorts free space into four tiers; each adds cleanup and lowers the log level ([tiers](../reference/STORAGE-GUARD.md)). |
| Log policy | Every 30 minutes, the log-level part of the guard alone, so an expiry is on time even while a record plays. |
| SD card health | An optional probe of the card's remaining endurance, through `sdmon`, for cards that support it (`--sdmon=<method>` at install, or the Setup page later; the method is saved and kept by updates). `autostream_sdcardhealth` probes `/dev/mmcblk0` under a marker file with a 90 s timeout and writes the remaining endurance to `/var/lib/autostream/sdcardhealth.json`. The query can hang an unsupported card: if the board reboots mid-probe, the boot check records a hang and switches the timer off, so a card can hang the board at most once. |
| Swap and memory | The swap file is capped, swappiness lowered and the zram writeback timer masked ([Operating system settings](#operating-system-settings)). |
| Core dumps | Bounded, should anyone install `systemd-coredump` to look at a crash. |

**Rule:** no part may write runtime state to the card per event or on a timer. Logs go to rotated files, and the daily housekeeping records are the only timed writes. Runtime state, mute included, lives in memory and is not kept across a crash ([Lasting decisions](decisions.md#resources)).

For how this looks to a user, see [System maintenance](../SYSTEM-MAINTENANCE.md).

Where: `system/journald/99-autostream-storage.conf`, `system/logrotate/`, `supervisor/autostream_storage_guard`, `supervisor/autostream_sdcardhealth`, `system/rpi-swap/`, `system/coredump/`, `installer/lib/system_tuning.sh`.

## Filesystem layout

<img src="diagrams/platform-5.svg" width="760" alt="Where things live on an appliance: code under /opt/autostream and root helpers under /usr/local/libexec, owned by root; settings in /etc/autostream and state in /var/lib/autostream, owned by the service account; the engine's own state in /var/lib/owntone-mini; the update staging area in /var/lib/autostream-update, root only; runtime sockets, the FIFOs and flag files under /run; logs in /var/log/autostream">

*Figure 5. Where things live.* The blue zones are autostream's own files; the green zone is the root domain, here the update staging area that only root can read or write; the grey zones are the streaming engine's own state directory, runtime files (lost at each reboot), logs and the boot partition. The streaming engine's event socket has no fixed path in the coordinator: it reads the path from the streaming engine's /api/config. The boot partition's files are in the last column because they are read by the firmware and by a person with the card in a computer, not by the application.

| Path | Holds |
|---|---|
| `/opt/autostream` | The application. |
| `/etc/autostream/` | Settings. |
| `/var/lib/autostream/` | State. |
| `/var/lib/autostream-update/` | Staged updates, readable by root only ([The updater](updates.md#root-only-staging)). |
| `/usr/local/libexec/autostream/` | The root helpers. |
| `/var/log/autostream/` | Logs. |
| `/run/autostream-monitor/control.sock` | The monitor's control socket. |
| `/run/vibra-mini/vibra-mini.sock` | The vibra-mini socket. |
| `/run/autostream-pipes/autostream.fifo` | The audio FIFO, made at each boot from `/usr/lib/tmpfiles.d/autostream.conf`. |

- **Code is root's.** The installer's last pass makes all of `/opt/autostream` owned by root, so the service account can run the code but not change it.
- **State is the service account's.** `/var/lib/autostream/` belongs to the service account. That is why nothing an update runs or trusts after a reboot is kept there.
- **Runtime files are under `/run`, not `/tmp`.** systemd-tmpfiles creates the FIFO at each boot, mode 0640 with the group `autostream-audio` so that only the streaming engine reads it, and the root-owned `/run/autostream-flags/`. `/run` is not swept by age-based cleanup, and no other local account can create a file there first. The monitor and vibra-mini sockets are in directories systemd makes for each unit, mode 0750. An update from a release that used `/tmp` also writes a copy of the updating flag there ([The updater](updates.md#an-appliance-update)).
- **The streaming engine's settings** live in owntone-mini's own state directory, and the installer's settings directives are applied to that file at every install and update ([The updater](updates.md#settings-between-releases)).

Where: `autostream_install.sh` (path constants and `permissions_pass`), `system/tmpfiles.d/autostream.conf`, `installer/lib/update_state.sh`, `installer/lib/owntone.sh`.

## Sharing the board

Sharing the board with other software is unsupported. These are the conflicts to expect:

| Resource | Conflict |
|---|---|
| ALSA capture | `autostream_monitor` opens USB audio devices exclusively. |
| nginx and port 80 | The installer removes the default site; other virtual hosts are lost. |
| Wireless interfaces | The Wi-Fi watcher assumes sole control; any other network manager will fight it. |
| `dnsmasq` | The system dnsmasq is disabled; autostream's instance uses its own configuration. |
| `watchdog` | `/etc/watchdog.conf` is replaced; its thresholds may cause reboots under other workloads. |
| Reboots | The watchdog and the Wi-Fi watcher can reboot the board without warning. |

## Rules that bind it

| Rule | Why |
|---|---|
| The appliance owns the board. The installer replaces nginx's default site, NetworkManager's behaviour, the watchdog settings and more. | One purpose, one configuration to reason about. |
| Root is reached through named actions only: the admin helper and the updater, by sudo. | See [Security](security.md#root-and-the-service-account). |
| Recovery pages are served by nginx itself, not by the coordinator. | An appliance whose coordinator is down can still be rebooted, or, with the PIN, reset or have its logs taken. |

The rules on background load, card writes and the shared Wi-Fi watcher, with their reasons, are on [Lasting decisions](decisions.md#resources). How a board is built is on [Installing and first boot](install.md).
