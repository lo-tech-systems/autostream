# Streaming engines

What the coordinator asks of any engine, owntone-mini and full OwnTone side by side, and full OwnTone as a black box.

## What an engine is for

A streaming engine is the process that takes the monitor's stream and sends it to the speakers. One engine runs on an appliance, as the `owntone` unit, chosen at install with `--owntone=mini|full|skip` ([the engine choice](install.md#the-engine-choice)). By default it is owntone-mini, built for autostream; full OwnTone, a packaged upstream install, can be used instead when a protocol that owntone-mini lacks is needed, such as Chromecast.

| An engine must | The coordinator does not rely on the engine to |
|---|---|
| Read the FIFO and play it, in the format the monitor writes. | Decide which speakers play. |
| Send the audio to the speakers the coordinator selects, at the volume the coordinator sets. | Decide volume, or act on a speaker's own Pause or Play. |
| List its outputs and report each one's state. | Retry a failed speaker beyond a short deadline ([recovery](flows.md#recovery-of-a-speaker)). |

The rule behind this is that the coordinator is the authority and the engine carries out and reports ([Lasting decisions](decisions.md#architecture)).

Where: `core/autostream_players.py`. For how this looks to a user, see [Owntone Setup](../SETUP-OWNTONE.md) and [Running with full OwnTone](../FULL-OWNTONE.md).

## The engine contract

The coordinator holds three connections with whichever engine is installed: audio in, commands down, reports up.

<img src="diagrams/engines-1.svg" width="760" alt="The engine contract: the monitor writes the FIFO that the engine reads; autostream writes now-playing details into the metadata pipe beside it, which either engine reads; autostream sends commands down over the JSON API; owntone-mini pushes reports on its event socket, while full OwnTone, a black box, only notifies that its outputs changed over a websocket and autostream then reads the list">

*Figure 1. The engine contract. Green is audio, blue is control, amber dashed is external or optional, here the full OwnTone path (see the [legend](README.md)). Only one of the two cards is installed at a time. Both read now-playing details from the metadata pipe that the coordinator writes beside the FIFO. owntone-mini pushes typed events; full OwnTone, drawn as a black box, only tells the coordinator that its outputs changed, and the coordinator reads the list itself, falling back to polling when the websocket cannot be used.*

- **Audio in.** The FIFO `/run/autostream-pipes/autostream.fifo`, written by the monitor. With owntone-mini it is 48kHz, 32-bit stereo when the engine's pipe format can be set over its API; full OwnTone's pipe input is fixed at 44.1kHz, 16-bit, so the coordinator starts the monitor with `--compatible`.
- **Metadata in.** The coordinator writes the title, artist, album and artwork into `<fifo>.metadata`, a second pipe beside the FIFO, in the Shairport-style format both engines read. The engine passes them to the receivers, so an Apple TV shows what is playing.
- **Commands down.** HTTP to the engine's JSON API at the configured base URL, by default `http://localhost:3689`. A fresh connection per call, because engine restarts are routine and a kept-alive socket would fail on the next call.
- **Reports up.** owntone-mini's event socket, full OwnTone's websocket notifications, or polling ([How state comes back](#how-state-comes-back)).

Where: `core/autostream_players.py` (`required_monitor_format`), `core/autostream_owntone_mini.py`, `core/autostream_owntone.py`, `core/autostream_player_service.py`, `core/autostream_nowplaying.py` (`OwntoneMetadataPipePublisher`), `system/systemd/autostream_monitor.service` (the format file).

## How autostream drives an engine

The player service asks `GET /api/config` at the base URL. An answer whose product name is `owntone-mini` selects the owntone-mini adapter; otherwise an engine that also answers OwnTone's settings route selects the full OwnTone adapter. Both are `PlayerBackend` implementations ([the coordinator](autostream.md#engine-backends)), and the rest of the coordinator branches only on their capability flags.

| The coordinator needs to | JSON API call | Engines |
|---|---|---|
| List outputs and their state | `GET /api/outputs`, `GET /api/outputs/{id}` | Both |
| Select, deselect, set volume | `PUT /api/outputs/{id}`, `PUT /api/outputs/set` | Both |
| Play, and stop at the end of a session | `PUT /api/player/play`, `PUT /api/player/stop` | Both |
| Send a speaker's PIN | `PUT /api/outputs/{id}` with the PIN | Both; full OwnTone takes the PIN and the select as two requests |
| Mute, hold, offset, mode, include the TV | Fields on `PUT /api/outputs/{id}` | owntone-mini |
| Forget a pairing | `DELETE /api/outputs/{id}/pairing` | owntone-mini |
| Cut the stream for a replay seek | `PUT /api/player/resync` | owntone-mini |
| Now-playing title, artist, artwork | Not a route: the metadata pipe `<fifo>.metadata` | Both |
| Read and change engine settings | `/api/settings/...` | owntone-mini |

owntone-mini's routes are described in its repository's `docs/json-api.md`.

Where: `core/autostream_player_service.py`, `core/autostream_players.py` (`PREFERRED_DETECTION_ORDER`, `OwnToneHttpBackendBase`), `core/autostream_owntone_mini.py`, `core/autostream_owntone.py`.

## How state comes back

One reader, the output authority's worker, learns what the engine is doing. It picks an event source from what the engine describes about itself, and probes again every 60 s while no socket is connected. Whatever the source, it also reads the output list every 60 s as a safety read.

| Engine | Source | How it works |
|---|---|---|
| owntone-mini, when `/api/config` names an event socket | Unix socket, pushed | One JSON object per line after a hello that carries the engine's boot id and capabilities; sequence numbers checked; a ping every 10 s and a 30 s deadline for the answer. Typed events (`output_state`, `output_health`, `receiver_command`, `device_volume`) and `changed`, after which the authority reads the list, at most once a second while sessions are live. |
| Full OwnTone | Websocket, notify only | Subscribes to `outputs` and `volume` on the websocket port `/api/config` reports. Each message only says something changed; the coordinator then reads `GET /api/outputs`. After repeated failures it falls back to polling and leaves the websocket alone for an hour. |
| Anything else, or the fallback | Poll | `GET /api/outputs` every 2 s during a session and every 5 s otherwise. |

- **Failed reads** back off 0.5, 1, 2 and 5 s; three in a row mark the streaming engine disconnected.
- **Timeouts** count as the streaming engine being unresponsive and feed the hang watchdog, which restarts the engine under supervision when the pipe to it is stuck.


Where: `core/autostream_backend_events.py` (`UnixSocketEventSource`, `WebSocketEventSource`, `PollEventSource`), `core/autostream_state/outputs.py` (`SAFETY_READ_S`, `PROBE_INTERVAL_S`, `WS_DEGRADED_HOLD_S`), `core/autostream_selfheal.py`; in owntone-mini `docs/event-channel.md`.

## Capability matrix

What each engine provides to the coordinator, as its adapter declares it. "Absent" means the coordinator does not offer the feature with that engine: full OwnTone lacks a feature rather than breaking, and a feature that depends on it falls back to what the engine has (a Pause mutes instead of holding) or is not shown.

| Feature | owntone-mini | Full OwnTone |
|---|---|---|
| Pipe input from the FIFO | Yes, 48kHz 32-bit when its pipe format is settable | Yes, through its library directory, 44.1kHz 16-bit |
| AirPlay 2 | Yes | Yes, its own |
| AirPlay 1 | Yes | Yes, its own |
| Chromecast and other protocols | No | Yes, its own |
| Mute that keeps the level | Yes | Absent: volume 0, with the level kept in the coordinator's memory |
| Hold a speaker that paused itself | Yes | Absent: policy mutes the speaker instead |
| Pushed output state and recovery reports | Yes, on the event socket | Absent: notify, then a read |
| Output health counters | Yes | Absent |
| Speaker rows with a session (starting, playing, failed) | Yes | Absent: only selected or not |
| Apple TV with HomePods as one speaker | Yes | Absent |
| Buffered audio | Yes, a setting | Absent |
| Output modes and surround | Yes: AirPlay 1, AirPlay 2, buffered, buffered 24-bit, surround stereo and upmix | Absent |
| Per-speaker offsets | Yes | Absent |
| Speaker PIN | Yes, PIN and select in one request | Yes, in two requests |
| Forget a pairing | Yes | Absent |
| Resync for a replay seek | Yes | Absent |
| Now-playing through the metadata pipe | Yes | Yes |
| Engine settings from the WebUI | Yes | Absent: the OwnTone page shows the controls inactive or leaves them out |

Where: `core/autostream_owntone_mini.py` and `core/autostream_owntone.py` (`get_capabilities`), `core/autostream_players.py` (`BackendCapabilities`, the default refusals), `core/autostream_player_service.py` (the output modes).

## Full OwnTone, by its interface

The coordinator treats full OwnTone as a black box. It knows it only by what it can call and what it gets back; how it works inside is upstream's business and is not described here.

- **Its JSON API** at the configured base URL, by default `http://localhost:3689`.
- **The pipe directory in its library.** The installer points the library at `/run/autostream-pipes` and leaves every other setting in `/etc/owntone.conf` to the owner ([what the installer configures](../FULL-OWNTONE.md#what-the-installer-configures)).
- **What the coordinator uses:** the output list, select and deselect, volume, play and stop, the speaker PIN, a library update, and its websocket's change notifications.

### What is absent

- **The settings surface.** The coordinator does not read or change its settings: the adapter declares no settings support, so the WebUI's OwnTone page cannot change them.
- **Mute.** The coordinator shows a muted speaker by setting its volume to 0 and keeping the level it returns to in memory. If the coordinator restarts while a speaker is muted, that speaker reads as unmuted at volume 0. **Limit:** the level is held in memory only.
- **The extensions:** the event socket, output health, session rows, hold, resync, offsets, output modes and the Apple TV grouping. Each is a capability flag that is off.


Where: `core/autostream_owntone.py` (`_MuteEmulation`, `get_capabilities`).

## owntone-mini

owntone-mini is the AirPlay sender built for autostream: one pipe in, AirPlay 1 and AirPlay 2 out, with an event channel that pushes each output's state and health to autostream. It fails fast and reports; autostream decides what happens next. Its objects, protocol layer, session machines, threads and recovery are described on [owntone-mini](owntone-mini.md).

## Rules that bind it

| Rule | Why |
|---|---|
| Full OwnTone is described by its interface only. | Its internals are upstream's and can change under the coordinator without notice. |
| The monitor and the streaming engine meet only at the FIFO. | Either can restart without the other knowing its internals. |

The rules that the engine reports rather than decides, and that full OwnTone lacks a feature rather than breaking, are in [Lasting decisions](decisions.md).
