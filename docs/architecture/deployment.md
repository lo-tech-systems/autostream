# Boards and deployment

What runs on which board, a typical home, the memory and CPU budget on the smallest appliance, the microSD rules, and the network.

## Board roles

There are three roles. An appliance serves one source and is named after it. A dial is a remote control with its own board; it has either a small SPI screen or an HD touch panel. All three run Raspberry Pi OS Lite (Trixie), 64-bit, and are installed by a script on a fresh card.

| Role | Boards | CPU and RAM | OS | Services | Display | Notes |
|---|---|---|---|---|---|---|
| Appliance | Pi Zero 2 W at least; Pi 3, 4 and 5 too | 512MB and up; the Zero 2 W runs on two cores in low power mode | 64-bit | Monitor, coordinator, owntone-mini, vibra-mini, Bluetooth (when on), Wi-Fi watcher, nginx, avahi, timers | None (headless, `gpu_mem=16`) | Its source is a USB audio interface (two inputs can be mixed), or a Bluetooth turntable (or another source, such as a phone). |
| Small dial | Pi Zero 2 W | 512MB | 64-bit | Dial service, Wi-Fi watcher, nginx, dial updater | An SPI panel, from 128 by 128 to 320 by 240 | A rotary encoder with a button; touch on some panels |
| HD dial | Pi 3, 4 or 5 with the KMS graphics driver | 512MB is enough (a Pi 3 Model A+) | 64-bit | As the small dial, plus the `cog` kiosk | An HDMI or DSI touch panel of about 5 inches or more; the page is designed at 800 by 480 | A Pi Zero 2 W has the memory but is not a target |

An appliance and a dial can use a USB Wi-Fi adapter instead of, or as well as, the built-in radio; the Wi-Fi watcher picks between them ([the network](#the-network)).

For how this looks to a user, see [the README's requirements](../../README.md), [Getting Started](../GETTING-STARTED.md), [the dial build guide](../dial/BUILD-GUIDE.md) and [the HD dial](../dial/HD-DIAL.md).

Where: `README.md`, `autostream_install.sh`, `autostream_dial_install.sh`, `installer/lib/hardware.sh`, `dial/dial_display_profiles.py`, `docs/dial/HD-DIAL.md`.

## A typical home

Every device is on the one home Wi-Fi. The appliances stream to the speakers by AirPlay; the dials and browsers find the appliances by mDNS and use the client protocol; the two appliances see each other and can relay control.

<img src="diagrams/deployment-1.svg" width="760" alt="A typical home by room: the Lounge has the Turntable appliance, a small dial and a stereo pair; the Kitchen has an HD dial and a speaker; the Dining Room has an Apple TV with HomePods; the Study has the CD Player appliance. Both dials reach both appliances with the client protocol; the Turntable streams to the Lounge pair and the Kitchen speaker, the CD Player to the HomePods and the Kitchen speaker; the two appliances are joined by the peer relay; everything is on the one home Wi-Fi">

*Figure 1. A typical home, by room. Blue lines are the client protocol, from both dials to both appliances, and the peer relay between the appliances; green lines are AirPlay, one session per receiver. Every device is on the home Wi-Fi drawn at the bottom. The Kitchen speaker is shared: it plays for one appliance at a time. Line colours are in the [legend](README.md).*

- **One appliance per source.** The Turntable and the CD Player are separate boards, each with its own source. Neither carries the other's audio.
- **Audio over the Wi-Fi.** Each appliance runs one AirPlay session for each receiver it plays to. The Apple TV leads the HomePods and the HomePods carry the audio.
- **Control over the Wi-Fi.** Dials and browsers find the appliances by mDNS and use the client protocol on each appliance's port 80.
- **A dial follows appliances, not speakers.** It browses for every appliance and combines their states; it never talks to a speaker or to owntone-mini.
- **Between appliances.** Each sees the other by mDNS, shows what it plays, and relays control when the other allows it.
- **A shared speaker.** Both appliances can play to the Kitchen speaker, one at a time. Each sees which speakers the other is playing from the other's state, and refuses to take them ([How audio and control move](flows.md#a-speaker-shared-by-two-appliances)).

Where: `core/autostream_mdns.py`, `core/autostream_appliances.py`, `core/autostream_peer_client.py`, `core/autostream_output_intents.py`, `dial/dial_mdns.py`. For how this looks to a user, see [Multi-Appliance](../MULTI-APPLIANCE.md) and [Dials](../SETUP-DIALS.md).

## What runs where

One installer makes an appliance and another makes any kind of dial. The dial's screen type is a display profile, not a different program; the HD dial adds the kiosk.

<img src="diagrams/deployment-2.svg" width="760" alt="Three columns of services: the appliance runs the monitor, autostream, owntone-mini, vibra-mini, the Bluetooth service when on, the Wi-Fi watcher, nginx, fcgiwrap and avahi, the updater and the housekeeping timers; the small dial runs the dial service, the Wi-Fi watcher, nginx, fcgiwrap and avahi, the dial updater and its timers; the HD dial runs the same as the small dial plus the cog kiosk">

*Figure 2. What runs where. The upper boxes are each role's own programs. Of the rows below the gap, the Wi-Fi watcher and the nginx, fcgiwrap and avahi rows (grey) are the same code on every board; the Wi-Fi watcher in particular behaves identically on an appliance and a dial. The updater and housekeeping rows are each role's own: the appliance and the dial have different updaters, and a dial has no log-policy timer.*

- **On an appliance:** which units are enabled at boot, their order and the timers are on [The appliance platform](platform.md#services-and-their-order).
- **Enabled at boot on a dial:** the dial service, its Wi-Fi watcher, nginx, fcgiwrap, the storage-guard timer, the SD-card boot check, and the update recovery step that runs before the dial service. The dial's update timer is also opt-in.

Where: `system/systemd/`, `autostream_install.sh`, `autostream_dial_install.sh`, `installer/lib/bluetooth.sh`, `installer/lib/owntone.sh`. The dial's service: [The dial](dial.md).

## The budget on the smallest appliance

The smallest appliance is a Pi Zero 2 W: 512MB of RAM, four cores of which two are used in low power mode, and a 2.4GHz radio. Every design is judged by whether it fits there.

### Memory

The repeat buffer is the largest single user of memory. The monitor sizes it when replay is turned on: big enough for the chosen length (33 minutes for a record side by default, or 80 minutes for a whole CD as an option), but never so big that less than 96MiB of RAM would be left available. It is locked in memory and never shrinks, so it cannot be squeezed later; a scheduled re-plan may grow it toward its target when memory has become free.

The monitor stores it as PCM or, if that does not fit, as MP2, which is how 33 minutes fits in about 80MB on the bar below. The sizing rules are on [The monitor](monitor.md#the-repeat-buffer).

<img src="diagrams/deployment-3.svg" width="760" alt="A bar for 512MB of memory, split into the kernel, firmware and operating system, autostream, then five narrow numbered segments: owntone-mini, the Wi-Fi watcher, the Bluetooth service, the monitor, and nginx and others; then the repeat buffer, and the 96MiB kept free">

*Figure 3. Memory on a 512MB appliance, typical. The services' shares are readings taken on 512MB appliances, with owntone-mini measured too; the repeat buffer is shown at its default 33-minute length; the kernel, firmware and OS share is the remainder and was not measured on its own. The floor on the right is what the monitor leaves free when it sizes the repeat buffer.*


| Process | Typical on 512MB appliances, not a limit | Notes |
|---|---|---|
| Coordinator (with the WebUI) | 41 to 58MB | One Python process; the WebUI is inside it on purpose, since each extra Python process costs 15 to 25MB. |
| owntone-mini | about 45MB | It links FFmpeg for its encoders. |
| Wi-Fi watcher | 28 to 32MB | Python and Flask. |
| Bluetooth service | 18 to 28MB | Only when Bluetooth is turned on. |
| Monitor | about 15MB, plus the repeat buffer | Locked in memory (`mlockall`); each extra input adds about 1.3MB. |
| nginx | 10 to 30MB | Including its workers. |
| vibra-mini, avahi, watchdog, fcgiwrap | small | Not measured on their own. |

- **The floor protects the buffer and the box.** A full repeat buffer once left too little free and the monitor was killed for lack of memory; the 96MiB floor is the fix. Designs must not shrink it.
- **Swap is capped** at 512MiB for the swap file, and the zram writeback to the card is turned off.
- **If memory ever runs out, the monitor goes early.** Its `OOMScoreAdjust` is 200, so the kernel picks it before processes left at the default, and systemd restarts it. **Limit:** a monitor restart loses the repeat buffer.
- **A dial has its own budget.** Typical, not a limit: on a 512MB Pi 3 Model A+ the HD kiosk (cog and its two helpers) uses about 140MiB, and the dial's Python about 30MB. A small dial's service uses 40 to 60MB.

### CPU and real-time

- **Two cores in low power mode.** The installer's `--low-power` switch sets `maxcpus=2` and a 700MHz clock, for boards such as the Zero 2 W. Every design must fit in two cores. The switch is described in [Advanced Operations](../ADVANCED.md) and the settings it writes are on [The appliance platform](platform.md#firmware-and-kernel-settings).
- **Only the monitor is real-time.** Nothing else is, owntone-mini included. Its threads and priorities are on [The monitor](monitor.md#threads-and-memory).
- **Low background load.** Status is read from `/proc` and `/sys` rather than by starting tools; the coordinator's poll loop reads the monitor every 0.5 seconds and most of the rest is event-driven.

Where: `core/monitor/autostream_repeat_buffer.h`, `core/monitor/autostream_repeat.cpp`, `core/monitor/autostream_monitor_utils.h`, `core/autostream_config.py`, `system/systemd/autostream_monitor.service`, `system/systemd/autostream.service`, `system/rpi-swap/99-autostream-swap.conf`, `system/watchdog/watchdog.conf`, `installer/lib/hardware.sh`, `autostream_install.sh`, [The monitor](monitor.md), `docs/dial/HD-DIAL.md`. The rules and their reasons: [Lasting decisions](decisions.md#resources).

## The microSD card

A worn-out card is a common way for a Raspberry Pi appliance to fail, so the card is written as little as possible: the journal is held in memory, the logs that persist are rotated files, and runtime state is not saved per event. The measures and housekeeping timers are on [The appliance platform](platform.md#storage-logs-and-card-care); for the user's side, see [System Maintenance](../SYSTEM-MAINTENANCE.md).

## The network

- **One appliance per source**, each with its own name. Appliances and dials announce presence only over mDNS, and everything else is read over HTTP ([mDNS](platform.md#mdns-presence-only)).
- **AirPlay to the speakers.** owntone-mini runs one AirPlay session for each receiver it plays to, so the speakers share the appliance's Wi-Fi airtime.
- **Radios.** The Pi Zero 2 W and Pi 3 B radios are 2.4GHz and single-stream, which leaves the least room for several speakers; a Pi 3 B+, 4 or 5 also has 5GHz.
- **Paths and the setup hotspot.** How the Wi-Fi watcher picks between Ethernet and Wi-Fi, keeps power saving off and raises a hotspot when there is no usable network is on [The appliance platform](platform.md#networking-and-the-wi-fi-watcher).

For how this looks to a user, see [Getting Started](../GETTING-STARTED.md) and [the Wi-Fi watcher](../WIFI-WATCHER.md).
