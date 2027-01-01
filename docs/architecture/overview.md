# System overview

Part of autostream from lo-tech. [Back to the autostream product page](https://www.lo-tech.co.uk/autostream/)

The parts of an appliance and a dial, the processes and how they connect, the layers, the trust boundaries in brief, and the few rules that shape everything.

## What the system does

An appliance is a Raspberry Pi dedicated to one audio source. It is named after that source (Turntable, CD Player). It listens all the time and plays to AirPlay speakers when something is playing.

- **Captures its source.** A USB audio input (two can be wired and mixed: a record player, a CD player's optical output, a line input) or a Bluetooth turntable. The monitor reads it, corrects its clock drift, applies the gain and equaliser, and watches the level.
- **Starts and stops by itself.** When the level rises above the input's Sensitivity setting the appliance starts the chosen speakers; after a set time of silence it stops them. Nobody needs to press play.
- **Streams to AirPlay speakers** in several rooms at once, in step, through owntone-mini, an AirPlay sender built for this job.
- **Is controlled from a phone browser or a dial.** Every client uses the same client protocol: a state snapshot, a stream of changes, and named requests called intents.
- **Keeps a recording and names the music.** The monitor records what played so Repeat Play can replay it, and an optional lookup identifies the track and fetches the cover.

For how this looks to a user, see [Getting Started](../GETTING-STARTED.md) and [the home page](../HOME-PAGE.md).

## System context

The appliance sits on the home network. Browsers, dials and other appliances reach it only through nginx on port 80. Audio comes in by USB or Bluetooth and leaves by AirPlay. The coordinator's own requests to the internet are outgoing HTTPS; installs and updates also fetch OS packages.

<img src="diagrams/overview-1.svg" width="760" alt="The Turntable appliance in its context: a phone browser, a small dial and an HD dial reach autostream over HTTP; another appliance uses the peer relay; a record player and a Bluetooth turntable feed the monitor; the monitor feeds owntone-mini through the FIFO and owntone-mini sends AirPlay to the speakers by room; vibra-mini, the artwork fetch and the updater make outgoing requests to the internet">

*Figure 1. The Turntable appliance in its context. Clients on the home network reach the coordinator only through nginx on port 80; the two dials find it by mDNS and then use the same client protocol as the browser. Audio (green) comes in by USB or Bluetooth and leaves by AirPlay, one stream to each speaker. The amber lines to the internet are HTTPS: vibra-mini's fingerprint lookup, the coordinator's cover fetch, and the updater's release download. Line colours are in the [legend](README.md#legend).*

- **Clients.** A browser on any phone or laptop on the home network, a small dial with an SPI screen, and an HD dial with a touch panel. Dials are their own Raspberry Pis and find appliances by mDNS (`_autostream._tcp`).
- **Other appliances.** A CD Player appliance on the same network sees the Turntable by mDNS and can show and drive it through the peer relay, when the Turntable allows control.
- **Sources.** A USB audio interface, or a turntable streaming over Bluetooth, which the appliance turns into an ordinary capture input. Other Bluetooth audio sources, such as a phone, work too.
- **Speakers.** AirPlay 2 and AirPlay 1 receivers, named by room. A stereo pair is one speaker; an Apple TV that leads HomePods is one speaker too.
- **The internet.** GitHub releases for installs and updates, the Shazam service through vibra-mini, and artwork hosts for covers. Installs and updates also fetch OS packages and the streaming engine's source. Nothing on the internet calls in.

Where: `system/nginx/autostream-nginx.conf`, `core/autostream_mdns.py`, `core/autostream_appliances.py`, `core/autostream_peer_client.py`, `core/track_id/`, `core/autostream_artwork.py`, `supervisor/autostream_updater`, `installer/lib/owntone.sh`.

## The parts

Each part runs under its own systemd unit. Most run as the service account `autostream`; what runs as root is listed on [Security](security.md).

| Process | Language | Unit | What it owns | Main interface | Page |
|---|---|---|---|---|---|
| `autostream_monitor` | C++ | `autostream_monitor.service` | Capture, drift correction, gain and equaliser, level and silence, the mixer, the repeat buffer, and the one writer of the FIFO | Unix socket with newline JSON; the FIFO | [The monitor](monitor.md) |
| `autostream` | Python | `autostream.service` | The state module (which holds the appliance's state) and the output authority (the one object that decides and records what each speaker should do), policy, intents, the WebUI and client protocol, peers, the dials registry, track identification | HTTP on `127.0.0.1:8080`, behind nginx | [The coordinator](autostream.md), [Client protocol](../CLIENT-PROTOCOL.md) |
| `owntone` (owntone-mini) | C | `owntone.service`, installed by owntone-mini itself | Speaker discovery, AirPlay sessions, the stream clock, encoders; it reports what the speakers do | JSON API on port 3689, for callers on the board; event channel on a Unix socket | [owntone-mini](owntone-mini.md), [Streaming engines](engines.md) |
| `vibra-mini` | C++ | `vibra-mini.service` | Making a fingerprint from a sample and asking the lookup service | Unix socket: one JSON line, then PCM | [Track identification](track-id.md) |
| `autostream_bluetooth` | Python | `autostream_bluetooth.service`, off until Bluetooth is turned on | The pairing window, the A2DP source, and the pump into a loopback sound card that the monitor captures | Unix socket | [The appliance platform](platform.md) |
| `autostream_wifi_watcher` | Python | `autostream_wifi_watcher.service` | Wi-Fi, the setup hotspot and its captive page | HTTP on `127.0.0.1:9080` | [The appliance platform](platform.md) |
| nginx, fcgiwrap | (packages) | `nginx.service`, `fcgiwrap` | The front door: proxy to the coordinator, static files, the recovery page | Port 80 | [The appliance platform](platform.md) |
| avahi | (package) | `avahi-daemon.service` | mDNS presence for the appliance, and the adverts owntone-mini browses | mDNS | [The appliance platform](platform.md) |
| Timers and root helpers | Python, shell | updater, update retry, storage guard, log policy, SD-card health | Updates, disk space, log levels and card health; `autostream_admin` runs listed actions through sudo | None; started by systemd or sudo | [The updater](updates.md) |
| `autostream_dial` | Python | `autostream_dial.service`, on a dial | The dial core and its views, the knob and buttons, the dial's own management API | Client protocol out; HTTP on port 7842 | [The dial](dial.md) |
| `cog` kiosk | (WPE WebKit) | `autostream_dial_kiosk.service`, on an HD dial | Showing the HD page full screen, with no desktop; it runs with two helper processes | Loads `http://127.0.0.1:7843/` | [Dial screens](dial-screens.md) |

### The streaming engine is chosen at install

The installer's `--owntone` option picks owntone-mini (the default), the packaged full OwnTone, or no engine ([Installing and first boot](install.md)). The coordinator drives either engine through the same backend interface. What differs between them is on [Streaming engines](engines.md).

## Processes and transports

Audio does not pass through the coordinator. The monitor writes it into a FIFO and owntone-mini reads it from there. The coordinator reads the monitor's levels, tells owntone-mini which speakers to use and how loud, and hears back from it on the event channel.

<img src="diagrams/overview-2.svg" width="760" alt="Processes on an appliance and a dial: nginx proxies to autostream; autostream talks to the monitor, vibra-mini and the Bluetooth service over Unix sockets, to owntone-mini over its JSON API, and hears back on the event socket; the monitor writes audio to the FIFO that owntone-mini reads; the dial's service reaches the appliance's nginx with the client protocol">

*Figure 2. Processes and the transports between them. The thick green line is the main audio path: the monitor writes the FIFO and owntone-mini reads it. Blue lines are control: commands down, reports back up the event socket. The Bluetooth service and the kiosk are present only when used. The dial is a client of the appliance's nginx and nothing more.*

| Link | Transport | Direction |
|---|---|---|
| Monitor to owntone-mini | FIFO `/run/autostream-pipes/autostream.fifo`, 1MiB pipe buffer (about 2.7 s at 48kHz, 32-bit stereo) | Audio, one way. The monitor never talks to the streaming engine otherwise. |
| The coordinator and the monitor | Unix socket `/run/autostream-monitor/control.sock`, newline JSON | The coordinator configures inputs and reads status every 0.5 s; also the id snapshot (a JSON reply, then PCM) |
| The coordinator to owntone-mini | JSON API, `http://localhost:3689` | Commands: select, volume, mute, hold, PIN |
| owntone-mini to the coordinator | Event channel: a Unix socket under `/run/owntone-mini/`, whose path the coordinator learns from the streaming engine's `/api/config`; one JSON object a line | Reports: output state, health, receiver commands, speaker volume |
| The coordinator to owntone-mini, now-playing | The metadata side pipe beside the FIFO, `autostream.fifo.metadata` | Title, artist and cover, sent on to the speakers |
| The coordinator and vibra-mini | Unix socket in `/run/vibra-mini/` | One request line and 16kHz mono PCM; one result line back |
| The coordinator and Bluetooth | Unix socket in `/run/autostream-bluetooth/` | Pairing and status requests |
| Bluetooth to the monitor | The `snd-aloop` loopback card | Audio: the monitor captures it as one more input |
| nginx to the coordinator | HTTP proxy to `127.0.0.1:8080`; to the Wi-Fi watcher in hotspot mode | Every browser, dial and peer request |
| Dial to appliance | HTTP to the appliance's port 80: state, event stream, intents | The client protocol; the appliance reaches the dial's own API on port 7842 for management |

There is no systemd ordering between the coordinator and owntone-mini: the coordinator waits for the monitor and vibra-mini only, and reaches the streaming engine when it answers.

Where: `system/systemd/autostream.service`, `system/systemd/autostream_monitor.service`, `system/tmpfiles.d/autostream.conf`, `core/autostream_monitor_client.py`, `core/autostream_owntone_mini.py`, `core/autostream_backend_events.py`, `core/autostream_nowplaying.py`, `core/track_id/vibra_client.py`, `platform/bluetooth_socket.py`, `core/monitor/autostream_fifo_writer.cpp`. The flows over these links are on [How audio and control move](flows.md).

## Layers

The appliance is a stack. Each layer uses the ones under it. The streaming engine sits beside the coordinator rather than under it: the coordinator commands it, but does not carry its audio.

<img src="diagrams/overview-3.svg" width="760" alt="The layers of an appliance from the bottom: hardware and the operating system; platform daemons; the monitor for audio; the coordinator, whose own code has six layers, with owntone-mini or full OwnTone at its side; and the clients on top">

*Figure 3. Layers of an appliance. The streaming engine is at the side of the coordinator: the coordinator decides and the streaming engine carries out. Inside the coordinator a module imports only its own layer or lower, and a test enforces it; that finer split is drawn on [The coordinator](autostream.md).*

Where: `tests/test_layering.py`, `core/`, `core/monitor/`, `platform/`, `system/`.

## Trust boundaries in brief

An appliance has one web server facing the network and a short list of routes up to root. The detail, listener by listener, is on [Security](security.md).

<img src="diagrams/overview-4.svg" width="760" alt="Three zones: the home network, the appliance's service accounts and root. Clients cross into the appliance only through nginx on port 80; autostream checks the caller and reaches the local parts over Unix sockets and the player over loopback; speakers reach the player only for DACP and UPnP; root is reached by three sudo routes: autostream to the admin helper, autostream to the updater, and the recovery page to the admin helper">

*Figure 4. Trust boundaries in brief. Dashed amber lines mark where a request leaves one zone for another. The network reaches the appliance's web side only through nginx, which answers only names of the device itself; the coordinator decides who is asking. Speakers reach owntone-mini only for remote commands and volume events from receivers it already knows. Root is reached only by named sudo rules ([Root](security.md#root-and-the-service-account)).*

Where: `system/nginx/`, `system/sudoers/`, `system/systemd/`, `system/tmpfiles.d/autostream.conf`, `core/webui/server.py`, `core/autostream_auth.py`, `nginx/cgi/`.

## Rules that shape everything

A few rules explain most of the shapes on the other pages: the coordinator is the authority, appliance state lives in one module in one process, every client uses one protocol, only the monitor runs real-time, the appliance has one purpose with no fallback for a missing part, and every appliance and dial runs the same release. Each is in [Lasting decisions](decisions.md) with its reason.
