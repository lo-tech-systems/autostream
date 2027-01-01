# owntone-mini

The AirPlay sender built for autostream: one pipe in, AirPlay out, on one stream clock. How its core is layered, what it reports and how it keeps receivers in time.

## What it is

owntone-mini is a C daemon, one per appliance, that reads the audio stream the monitor writes into a FIFO and sends it to AirPlay 1 and AirPlay 2 receivers, keeping them in step on one shared clock. It is a stripped fork of OwnTone: no library, no database, no local audio, no web interface. The coordinator drives it over a JSON API on the appliance and hears back from it on a local event channel.

It does what it is told and says what happened. It never chooses which speakers play, never acts on a speaker's own Pause, and never retries a failed speaker beyond one short deadline. Those decisions are the coordinator's.

<img src="diagrams/owntone-mini-1.svg" width="760" alt="owntone-mini on the appliance: the monitor writes the FIFO that owntone-mini reads, autostream writes now-playing details into the metadata pipe beside it, sends commands over the JSON API and reads the event channel; owntone-mini sends audio by AirPlay to the speakers on the home network, which send DACP and events back; full OwnTone is the engine installed instead when it is chosen">

*Figure 1. owntone-mini on an appliance. Green lines carry audio, blue lines carry control, amber dashed lines and boxes are outside the appliance (see the [legend](README.md)). The coordinator commands over the JSON API and reads the event channel; the monitor and owntone-mini meet only at the FIFO. Receivers send their own commands and volume changes back by DACP and on AirPlay 2 event connections. Full OwnTone, drawn as a black box, is the other engine an appliance can be installed with; only one runs.*

| Property | Value |
|---|---|
| Process and unit | One process, `owntone`, from `owntone.service`, which owntone-mini's own install provides. `Type=notify` with a 30 s systemd watchdog; restarted on failure after 5 s |
| Account | Started as root to bind the PTP ports; it then switches its effective user and group to its own account, `owntone` (the `uid` setting), which is also in `autostream-audio` to read the pipes |
| Scheduling and memory | `Nice=-12`, no real-time thread. Memory is locked once privileges are dropped (`mlockall`, `MCL_ONFAULT`), so audio threads do not wait on page faults |
| Listeners | HTTP on port 3689 (the JSON API under `/api/`, DACP under `/ctrl-int/`), the UPnP event listener on 3690, the AirPlay and PTP sockets, and the event channel, a Unix socket at `/run/owntone-mini/events.sock` (the appliance's full list is on [Security](security.md#listeners)) |
| Input | The FIFO named by its settings, `/run/autostream-pipes/autostream.fifo` on an appliance, and its metadata pipe `<fifo>.metadata` |
| Settings | A JSON file, `/var/lib/owntone-mini/owntone-settings.json`, written through a temporary file and fsync with a backup kept |

Where, in owntone-mini: `src/main.c`, `owntone.service.in`, `src/owntone_config.c`, `src/settings_file.c`, `src/httpd.c`, `src/evchan.c`.

### The boundary with autostream

The coordinator is the authority; owntone-mini executes and reports. Each fact has one writer, and the split is the same for every feature.

| The coordinator decides | owntone-mini does and reports |
|---|---|
| Which speakers are selected, when and at what volume; whether to hold a speaker or mute it. | Starts, stops, holds and mutes exactly what it is told, and reports each speaker's row (state, reason, selected, held, retry) as it changes. |
| What a speaker's own Pause, Play, Stop or scrub means. | Passes the command up as a `receiver_command` event, with the position that was audible at that speaker, and acts on none of them. |
| Whether and when to bring back a speaker that failed, on [one schedule](flows.md#recovery-of-a-speaker). | Gives a speaker that should be playing and is not one deadline of 7 seconds, using only small fixes. Then it fails the session, once, and reports it. It adds no waits or back-offs of its own after that. |
| When a pairing key should be forgotten after repeated failures. | Keeps the key unless the receiver itself asks for a new PIN, and reports `pairing_failed` when a verify answer is not signed by the receiver it paired with. |
| Where a replay resumes, and when to cut the stream for a seek. | Cuts the stream on request and binds the position it is given to the first sample of the next audio. |

No request, start or stop waits on a speaker. How the two halves of recovery fit together is on [How audio and control move](flows.md#recovery-of-a-speaker).

### What it keeps from OwnTone

owntone-mini began as OwnTone and kept only what one pipe to AirPlay needs: the HTTP server, the pipe input, the encoders and the AirPlay 1 and AirPlay 2 senders with their vendored pairing, PTP and RTSP code. The library, database, smart playlists, web interface, local audio output, websockets and the other integrations are removed. No compatibility with upstream is kept; credits and licences are, and each modified file says so in its header.

The core described below is owntone-mini's own: the speakers and receivers, the stream clock, the session machines, the frame ring, the event channel and the health counters. The player and outputs layer it inherited was replaced in one step, not adapted. The repository's `FORK.md` lists what was removed, added and changed, file by file.

Full OwnTone remains a separate engine. The coordinator knows it only by its interface; it is described on [Streaming engines](engines.md#full-owntone-by-its-interface).

Where, in owntone-mini: `FORK.md`, `configure.ac`.

## The core and its layers

The daemon is a column of layers with one-way includes, and a playback side beside it. Commands go down by id; reports climb through one narrow call per level. A Python check, run by `make check`, fails the build if a file includes a header its layer may not.

<img src="diagrams/owntone-mini-2.svg" width="760" alt="The module map: clients (JSON API, DACP, event channel, UPnP follow) include only the speakers header; the speakers layer holds the speakers module and the health posting; below it the receivers layer holds the receivers module and the runtime and command queue; the seam header outputs_def.h joins the core to the protocol layer (AirPlay 2, AirPlay 1, the session base and the machines' appliers), which uses the transport and vendored code (RTSP, RTP, PTP, pairing); beside the column, the playback core with the pipe input calls the speakers and writes the stream module, which sends audio to the protocol layer; pure rules sit at the side and any layer may include them">

*Figure 2. The module map. Blue arrows are calls and includes, which point down only; the two that point up are the speakers posting events to the event channel, through the one client header the speakers layer may include, and the protocol layer's report, which is always deferred so a sender never re-enters the core from inside its own walk. Green is audio. The stream module reaches the core through a small header the receivers module implements, and never includes a core header itself.*

| Module | What it owns | Where |
|---|---|---|
| Speakers | Every speaker (what the user picks), the grouping of receivers into speakers, the speaker commands (select, volume, mute, hold, mode, offset, authorise, forget pairing), the Apple TV chain, the master volume and volume echo, the read model and the rows, and the `output_state` events. Sections are numbered in the file: grouping, chain, levels, commands, reported levels, receiver commands, UPnP follow, read model, announce, the receivers' events, the zero-output rescan, init. | `src/core/speakers.c`, `speakers.h` |
| Health posting | The one timer that posts receivers' health records to the event channel, and the snapshot after a client's hello. It talks to the speakers module through a small internal header. | `src/core/speakers_health.c`, `speakers_health.h` |
| Receivers | Every receiver (one per box) with its two protocol endpoints: discovery intake, presence and the grace window, the choice of protocol, the endpoint commands, the report path with the phase and recovery rules, the callback register, the retry, PIN and housekeeping timers, levels and holds, the saved keys and learned facts by receiver id, and the health records. | `src/core/receivers.c`, `receivers.h` |
| Runtime and queue | The core's clock, timers that carry ids rather than pointers, and the player thread's command queue with each caller's time limit. A test links a fake runtime whose clock it moves. | `src/core/core_runtime.c`, `src/core/core_exec.c` |
| Stream | The stream clock, the reads of each tick, the audio and metadata fan-out to the senders, the position fact and the resync request. | `src/core/stream.c`, `stream.h`, `stream_core.h` |
| Seam | Everything a sender may call or read: the ops table, a snapshot of a receiver's facts by value, the setters for what a sender learns, the one report call and the health calls. | `src/outputs_def.h` |
| Playback core | The 10 ms tick, the pipe source, the play and stop commands, liveness for the watchdog. | `src/player.c`, `src/input.c`, `src/inputs/pipe.c` |
| Protocol layer | The AirPlay 2 sender, split by concern (discovery, pairing, set-up steps, anchors, RTP, the request sequencer, events, MediaRemote now playing), the AirPlay 1 sender, the session base both embed, and the appliers of the session machines. | `src/outputs/` |

### The one-way rule

Each layer names the local headers it may not include; the check also requires every file under `src/core/` and `src/outputs/` to belong to a layer, so a new file cannot slip past it.

- **Clients** include `speakers.h` and nothing of the core below it: never the receivers, the stream, the command queue or a sender's header.
- **Speakers** include no sender header and not the player's. The event channel's header is the one client header they may include, because they post the events.
- **Receivers** reach the senders only through the seam. They make no synchronous request of the speakers: their one upward call, `receivers_changed`, is a notification.
- **Stream** includes neither the speakers, the receivers nor a sender's header. It walks sessions through `stream_core.h`, which the receivers module implements.
- **The seam** includes only rules and system headers.
- **The protocol layer** includes the seam and never the receivers, the speakers or a client header. The events thread reaches the speakers only through two functions the seam declares.
- **Pure rules** include only system headers and other rules. They have no clock, no I/O and no logger, and each has a table test.

The same run checks one rule about time: no code subtracts or compares two RTP timestamps. Order is by a 64-bit frame index, time is by the line ([The stream clock and the line](#the-stream-clock-and-the-line)), and the 32-bit wire value is only ever computed forward.

Where, in owntone-mini: `tools/reorg/layers.py`, `src/Makefile.am` (`layers-check`).

### Threads

The player thread owns the core. Every speaker, receiver, endpoint and session, the callback register and every core timer live there. Other threads reach it by command, and a pointer to a core object is valid only inside the player-thread function that looked it up by id; deferred work carries ids.

| Thread | Does | Enters the core by |
|---|---|---|
| `player` | The 10 ms tick, the core, every session | It is the owner |
| `httpd` | JSON API and DACP requests | Synchronous commands with a time limit; a command not taken up in time answers 503 `player_unresponsive` and is never run later |
| `evchan` | The event channel's socket and its clients | Never; the core posts to it, and the hello snapshot is a callback the core registers |
| `input`, `pipe` | The input buffer; the FIFO and metadata pipe reads and the autostart watch | The playback core reads the buffer each tick |
| mDNS callbacks | AirPlay adverts and goodbyes | An advert copied by value onto the player thread |
| `airplay events` | AirPlay 2 receivers' event connections | Asynchronous posts by receiver id |
| `upnp` | Following a level a speaker sets on itself over UPnP | A synchronous command, result by value |
| `apenc`, one per encoder | Encoding for a buffered master session | Hands finished frames to the player thread |
| `worker`, `pairing` | Offloaded jobs; pair-setup computations | Results posted by session serial, never by pointer |
| PTP | The in-process PTP grandmaster | Not at all; senders read its peer counters |
| `logwriter` | Writes the log from a bounded queue, so audio threads never wait on the log file | Not at all |

Where, in owntone-mini: `src/player.c`, `src/core/core_exec.c`, `src/httpd.c`, `src/evchan.c`, `src/input.c`, `src/inputs/pipe.c`, `src/outputs/airplay_events.c`, `src/outputs/airplay_encoder.c`, `src/worker.c`, `src/upnp_follow.c`, `src/logger.c`.

## Speakers and receivers

Four objects, each with one owner and one writer per field. Ids are plain integers, so a timer or a deferred report that outlives its object finds nothing rather than reading freed memory.

- **Speaker.** What the user picks and what the coordinator and the JSON API call an output: one receiver, a stereo pair, or an Apple TV with the HomePods that carry its audio. It holds what was asked (selected, volume, muted, the Apple TV option, mode, offset), the Apple TV chain, and the row summary.
- **Receiver.** One physical box, whatever protocols it advertises: its credentials, capabilities, what its speaker asked of it, its recovery record and its health counters. The counters live here so they outlive a session and a protocol switch.
- **Endpoint.** One protocol of one receiver (AirPlay 1 or AirPlay 2): address, presence, phase, the operation in flight, and a pointer to its session.
- **Session.** The protocol layer's connection to one endpoint. The core sees it only as an opaque pointer and through the reports it makes.

<img src="diagrams/owntone-mini-3.svg" width="760" alt="The object model for a stereo pair: the speaker Lounge (Stereo) has two receivers, Lounge L, the row receiver, and Lounge R, a hidden member; each receiver has an AirPlay 2 endpoint and each endpoint a buffered session, and both sessions share one master session with one encoder, one ring and one line; commands go down and reports come up at every level">

*Figure 3. The four objects for a stereo pair. At each level commands go down (left arrow of each pair) and reports come up (right arrow): a sender reports through the seam's deferred callback, the receivers module tells the speakers through its one upward call, and the speakers module refreshes the row and announces it. Both sessions of the pair read one master session, so they get the same frames at the same play times. A receiver with only AirPlay 1, or with both protocols, has a second endpoint of the other kind.*

### Rows and hidden members

A row is what `GET /api/outputs` lists and what an `output_state` event names: one per speaker. Its id is the id of the receiver that carries it, a number derived from the box's advertised device id, so the ids the coordinator stores in its configuration survive restarts and regroups.

- **Hidden members.** The second HomePod of a pair, and the HomePods behind an Apple TV, have no row of their own. They are not listed, but every lookup that identifies a receiver finds them: an event from a hidden member is reported under its row, with the member's own id in `speaker.member_id` for logs.
- **The row's state** is computed from the members on every change: password, then streaming, starting, stopping, failed and stopped, in that order of precedence. A member whose retry is waiting counts as starting, so the row reads `connecting`. An Apple TV whose session is control-only is not counted; the row reads what its HomePods do.
- **Announcing.** A row is announced when its state, reason, selection, PIN state, hold, retry state or missing-member count changes, and on every member's phase change. A level change sends no `output_state`.
- **Limits.** The registry keeps at most 64 receivers; a speaker has at most three members.

### Stereo pairs

A HomePod that advertises a group id and a pair name belongs to a pair, grouped under its advertised `tsid` if it has one, else its `gid`. The leader is the member that advertises itself as leader (`igl`), and the row is named "&lt;pair name&gt; (Stereo)". While neither member advertises a leader, as happens while the members move between group ids after one of owntone-mini's sessions, the pair keeps the member that led it last. A lone member whose partner has gone becomes a single speaker under its own id.

A pair is one speaker with two receivers. Sessions that play the same audio share a *master session*: one encoder, one frame ring and one line. A select starts both members, a volume applies one level to both, and both sessions are attached to one master session, so they read the same frames and anchor on the same start frame ([Anchors and clock lock](#anchors-and-clock-lock)). A pair member cannot be forced to AirPlay 1.

### An Apple TV with HomePods

When an Apple TV's audio output is its HomePods, the Apple TV plays nothing itself. owntone-mini therefore probes the Apple TV first, so that a PIN gates the whole group, lets the HomePods carry the audio, and then starts the Apple TV control-only: its session carries the start time, now playing and volume, and no audio frame is ever sent to it. The speaker's id and name are the Apple TV's. "HomePods only" is the same speaker selected with the Apple TV left out.

<img src="diagrams/owntone-mini-4.svg" width="760" alt="Sequence for an Apple TV with HomePods: autostream selects Office; the speakers module starts the Apple TV as a probe; the probe does /info and pair-verify; the probe is done; the speakers start the HomePods, which set up and receive audio; once a HomePod streams the Apple TV is started control-only and gets the anchor and now playing; the row then reads streaming">

*Figure 4. Starting an Apple TV with its HomePods. "Receivers" stands for the receivers module and the senders below it. The probe (2 to 4) clears pairing first; if it asks for a PIN, the HomePods are not started. If the player is not yet playing, the HomePods wait for playback to begin. If no HomePod streams and their retries are spent, the row reads failed with the HomePods' reason. A HomePod's failure raises nothing in the chain: its retries follow the ordinary rules.*

The chain is a pure state machine on the speaker. Its states are idle, probing, probed and deferred (pairing cleared while the player was not playing), probed and waiting (HomePods started), control-only, excluded (the Apple TV left out), and select-waiting (selected while the Apple TV's own operation or stop was still under way; its end raises the select again). Its only actions are to start the Apple TV, never with audio, to start the HomePods, and to stop the Apple TV. There is no path that starts an Apple TV with audio. A retry of the Apple TV asks the chain which kind of start to make: control-only while a HomePod streams, else a probe.

For how this looks to a user, see [Owntone Setup](../SETUP-OWNTONE.md) and [Speaker sync](../SPEAKER-SYNC.md).

Where, in owntone-mini: `src/core/speaker_grouping.h`, `src/core/speaker_chain.c`, `src/core/speakers.c`, `src/speakers_summary.h`, `src/core/receivers.c`, `src/outputs/airplay_gate.c`.

### Discovery and protocol choice

- **Adverts.** The mDNS callbacks fill a plain advert and hand it to the player thread by value. The receivers module finds or creates the receiver, writes the endpoint's address and facts, and tells the speakers module, which runs the grouping rule over every receiver and reconciles its speakers. A regroup never stops a session.
- **Presence.** An endpoint goes from advertised to a grace window on a goodbye, and is collected only when the grace has passed (180 s by default) and no session uses it. Housekeeping runs every 30 s. A receiver whose retries were spent and that is seen again is announced once more with `seen_again`, a hint that the coordinator may try it now.
- **Protocol choice.** A pure rule picks the endpoint commands go to: a grouped receiver with AirPlay 2 uses it; a mode asks for one protocol; otherwise AirPlay 2 when present, else AirPlay 1. A change while a session lives waits until it ends.
- **No outputs at all.** If every speaker disappears, the speakers module asks for one in-process rediscovery.

Where, in owntone-mini: `src/core/receivers.c` (intake, presence, choice), `src/core/endpoint_presence.h`, `src/core/endpoint_choice.h`, `src/outputs/airplay_discovery.c`, `src/outputs/raop_discovery.c`.

## The API and the event channel

The coordinator holds two interfaces with owntone-mini. Commands go down over the JSON API at `http://localhost:3689`; reports come up on the event channel, a Unix socket. The JSON API answers only the appliance itself ([Security](security.md#the-players-control-api)). The routes are described in the repository's `docs/json-api.md`; how the coordinator uses them is on [Streaming engines](engines.md#how-autostream-drives-an-engine).

| Route | For |
|---|---|
| `GET /api/outputs`, `GET /api/outputs/{id}` | The speaker rows |
| `PUT /api/outputs/{id}`, `PUT /api/outputs/set` | Select, volume, mute, hold, offset, mode, the Apple TV option, a PIN; replace the selected set. They answer within one turn of the player, without waiting for the speaker |
| `DELETE /api/outputs/{id}/pairing` | Forget a speaker's pairing |
| `PUT /api/player/play`, `/stop`, `/resync` | Play, stop, and cut the stream with an optional position |
| `PUT /api/metadata` | Now playing, when not sent on the metadata pipe |
| `GET /api/config` | Product, version, the event channel's protocol and socket path, and the API features `mute`, `async_outputs`, `output_state`, `recovery` |
| `GET`, `PUT /api/settings/{category}/{key}` | The settings the coordinator may read and change |

### Hello and capabilities

The event channel is a Unix socket at `/run/owntone-mini/events.sock`, one JSON object per line. Its own thread serves up to four clients. The daemon checks each connecting process's user id: root, its own account and the users in `event_socket_allowed_users` (by default `autostream`) are accepted, and anyone else is sent `not_allowed` and closed.

- **Hello.** The client sends `hello` with the protocol number, 1, within 5 seconds. The server answers with its version, a `boot` id that is new on every start of the daemon, its uptime, its capabilities and its timing: a ping about every 10 s, and a close after 30 s of silence.
- **Capabilities.** `changed`, `receiver_command`, `device_volume`, `include_tv`, `start_volume`, `mute`, `output_state`, `recovery` and `output_health`. The coordinator gates each feature on its name.
- **Order and loss.** Every server message carries `seq`, counting from 1 on each connection. A gap means messages were lost, and the client reads `GET /api/outputs` again. Nothing is replayed after a reconnect.
- **Never blocking.** With no client connected, events are dropped. A client more than 256KB behind is closed. `changed` is sent at most once every 20 ms per connection, so a burst arrives as one.

### Events

| Message | Sent when | Carries |
|---|---|---|
| `changed` | The output list or anything in it changed | No detail; the client reads the list |
| `output_state` | Every transition of a device, once: each phase change, and each change of selection, PIN state, hold or mute | The row's values at that instant (state, reason, selected, held, holdable, muted, volume, PIN pending, missing members, retry state), the moved member's own state and reason, and `seen_again` when a spent receiver is back |
| `output_health` | A speaker's stream figures changed ([Health reporting](#health-reporting)) | Stall, frame, resync, teardown, control-error, cap and encoder counters, and TCP figures |
| `receiver_command` | A receiver sent a command of its own | The verb, where it came from (AirPlay 2 events, DACP or UPnP), and sometimes a value in milliseconds |
| `device_volume` | A receiver set its own volume | The verb and the raw value; the level is already recorded |

Every event names the row in `speaker.id` and the device that moved in `speaker.member_id`. Events of one device arrive in the order its transitions happened. The full field list is in the repository's `docs/event-channel.md`; how the coordinator reads the channel is on [Streaming engines](engines.md#how-state-comes-back).

### A select, end to end

A select from the coordinator travels down one path and its outcome comes back as events. No step waits for the speaker. The path of a request through both halves is on [How audio and control move](flows.md#a-control-request).

<img src="diagrams/owntone-mini-5.svg" width="760" alt="Sequence of a select: autostream sends PUT outputs to the JSON API, which calls speakers_select on the player thread; the speakers call endpoint_start on the receivers, which call the sender's start op; the sender sets up RTSP with the Kitchen speaker; the JSON API answers 204; the speaker answers; the sender reports through outputs_cb, the receivers tell the speakers it changed, the speakers post output_state to the event channel, and the event channel sends the event line to autostream">

*Figure 5. A select, end to end. Messages 2 to 4 run on the player thread inside one command with the request's time limit; the 204 (6) does not wait for the speaker. The sender's report (8) is always deferred, then the receivers module applies the phase and recovery rules and tells the speakers module once (9). The speakers module recomputes the row and announces each edge (10, 11): typically `connecting`, `connected` and `streaming`, each its own event. A failure can arrive before the 204.*

### A receiver's own commands

A receiver can send commands back: over DACP from any AirPlay receiver (accepted only for the receiver's own row, [Security](security.md#the-players-control-api)), on the events connection of an AirPlay 2 receiver, or as a level a UPnP renderer reports. owntone-mini posts each one as a `receiver_command` event and does not pause, resume or deselect anything because of it. The receiver still gets its normal reply. What the coordinator does with each command is on [How audio and control move](flows.md#a-pause-from-a-speaker).

- **Pause carries the audible position.** A `paus`, `plps` or `stop` carries the position of the item that was audible at that speaker when it arrived, worked out by owntone-mini from the stream's position, the lead and the speaker's offset. A figure the sender supplied is never used.
- **Scrubs set the position, through the coordinator.** `spos` means the receiver's controller moved the playback position; its value is the position it moved to, checked only to be a finite number in range. The coordinator bounds it against the replay it owns and moves the replay. A guard posts at most one `spos` per receiver every 100 ms, the latest winning.
- **Wake.** A turn of a silent speaker's own volume control (muted, or held at 0) is reported once as `wake`; the level is not recorded.
- **Volume.** A level a receiver sets on itself is applied to that speaker and reported as `device_volume`.

Where, in owntone-mini: `src/httpd_jsonapi.c`, `src/evchan.c`, `src/evchan_proto.c`, `src/core/speakers.c` (sections 6 and 9), `src/core/spos_guard.h`, `src/core/stream_position.h`, `src/outputs/airplay_events.c`, `src/outputs/airplay_remote_position.h`, `src/httpd_dacp.c`, `docs/event-channel.md`, `docs/json-api.md`.

## The session lifecycle

Each endpoint has a phase, moved only by a pure rule from a request (select, deselect, authorise, mode switch, PIN expired) or a sender's report. The phase is what `session.state` shows; a row summarises its members' phases.

<img src="diagrams/owntone-mini-6.svg" width="760" alt="The session lifecycle: stopped goes to connecting on a select; connecting to connected when set-up completes, or to password when a PIN is asked, or to failed when the start fails; password goes to stopped once paired; connected goes to streaming; streaming goes to failed with lost after seven seconds unhealthy, or to stopping on a deselect; stopping returns to stopped when the teardown is answered; failed goes back to connecting on a retry">

*Figure 6. The phase of one endpoint, as `session.state` shows it. A buffered AirPlay 2 receiver reads `streaming` once it has accepted its start time. A start that fails and is not retried is deselected; an established session that fails stays selected with reason `lost`. Not drawn: a deselect while connecting (it stops at once and the start is cancelled or torn down), a mode change while playing (stopping, stopped, then a fresh start), and a PIN that expires after 2 minutes.*

- **One applier.** The result of the rule is applied in one function, the only writer of the phase, the operation in flight, the follow-up flags, the PIN state and the deselect.
- **Stale reports move nothing.** Every operation carries a generation; a report from an older one is ignored.
- **Failure reasons.** `unreachable`, `refused`, `timeout`, `no_clock`, `pin_required`, `pin_invalid`, `capacity`, `cancelled`, `lost`, `closed` (the receiver ended the connection cleanly, retried exactly as `lost`) and `pairing_failed`. A session ended at the deadline reads `lost`.
- **Mode on the row.** `session.mode` says whether the speaker's audio settled on `realtime` or `buffered`, or `none`.

### The session machines

Inside the protocol layer, a buffered AirPlay 2 session runs three small machines and one gate. Each is a pure table with one applier, in `airplay_sync.c`. A wire event is turned into machine events in a fixed order, anchor first, then hold, then stall, and the actions are applied only after all three have moved, so no machine sees another half-changed.

| Machine | Knows | States |
|---|---|---|
| Anchor | Whether the receiver has been told where the stream is. Every start-time request and every flush carries a number; an answer that does not match the one outstanding is ignored. | none, pending, in flight, retry wait, confirmed |
| Hold | Does things to the session's timeline: pause, resume, resynchronise. Every flush starts through its one helper. A resync shows the receiver no pause. | running, held, resuming (flush out), resuming (anchor owed) |
| Stall | Judges the link: is audio leaving in time, for how long has it not, which rung of recovery is spent. It starts nothing itself; its attempt is a resync on the hold machine ([The stall machine](#the-stall-machine)). | none, flowing, stalled, resync (flush), resync (anchor), failed |
| Gate | Per frame: may this session be sent this frame? Not while control-only, held, flushing, unanchored or before its start frame. | verdicts none, wait, deliver |

A session has a kind, set at its start: realtime (AirPlay's unbuffered mode, which is not real-time scheduling), buffered or control-only. Only a buffered session runs the stall machine and the ring. A control-only session (an Apple TV leading HomePods) runs the anchor and hold machines but is never sent a frame. A realtime session's hold is a level: it is sent 0 and audio keeps flowing.

### Recovery: one deadline

A speaker that should be playing and is not gets one deadline, 7 seconds, to put itself right. Unhealthy means its audio is late or not leaving, a resync's start time has not been accepted, or a request on a connected session is unanswered. Inside the deadline owntone-mini uses only small fixes: late frames are dropped, one resync is made, and, for a pair, one joint re-anchor. At the deadline the session fails with `lost` and the receiver's retries are marked spent at once. It stays selected, and the coordinator's schedule brings it back.

- **Fast failures** (a refusal, a reset, a clean close) and failed starts get two quick retries, 2 and then 3 seconds after the failed attempt began. A failed start whose retries are spent is deselected.
- **Requests.** Each request of a start waits 2 s (the `start_timeout_ms` setting, 500 to 7000 ms); PIN entry keeps the connection's own longer default, because a person is typing; every request after that waits one deadline.
- **Links with no data socket** (realtime and control-only sessions) are asked every 2 s, so a dead link there is found in 7 to 9 s.
- **The socket stays out of it.** The kernel's user timeout on the data and control connections is 60 s, held above the deadline by a static assertion, so the stall machine and not the kernel ends a dead link.
- **A fresh budget** comes after one deadline of streaming, or at once with a user's select.

The flow across both halves, with the coordinator's schedule, is drawn on [How audio and control move](flows.md#recovery-of-a-speaker).

Where, in owntone-mini: `src/output_phase.c`, `src/output_failure.h` (`OUTPUT_UNHEALTHY_MS`, `OUTPUT_START_LIMIT_DEFAULT_MS`), `src/output_recovery.c`, `src/outputs/airplay_anchor.c`, `src/outputs/airplay_hold.c`, `src/outputs/airplay_stall.c`, `src/outputs/airplay_gate.c`, `src/outputs/airplay_sync.c`, `src/outputs/airplay_limits.h`, `src/outputs/rtsp_session.h`.

## Pairing

AirPlay 2 receivers are paired with HomeKit pairing from the vendored pairing library. Most HomePods take transient pairing, with fresh keys for each session and nothing to enter. A receiver that asks for a PIN, such as an Apple TV, is paired once: it shows a PIN, the coordinator sends it with `PUT /api/outputs/{id}`, and the long-term key that results is kept. Each later session proves the pairing with pair-verify before anything else. AirPlay 1 receivers use their own password and key exchange.

| Part | What the code does |
|---|---|
| Where keys live | In the settings file's `receivers` object, keyed by receiver id, with the learned PTP capability and buffered formats beside them. Written once, by id, through the crash-safe write. Neither the keys nor that object can be read or written over HTTP. |
| The computation | Pair-setup's arithmetic runs on its own pairing thread, so a start does not hold up the player. A job carries the session's serial, never the session, and a PIN pairing goes first. |
| Waiting for a PIN | The row reads `password` with `pin_pending` while the PIN is on the receiver's screen; with no PIN within 2 minutes the wait ends. |
| When a key is cleared | Only when the receiver itself asks for a new PIN: its `/info` answer carries the PIN-required flag, or it refuses pair-verify. A timeout, no route, a reset, an unreadable answer or a failure on the sender's side never clears a key, and a clear is durable. One pure rule decides every case on both senders. |
| A failed pairing | A verify answer not signed by the receiver the key was made with (a receiver that was reset, for example) keeps the key, is retried as a refusal, and reads `pairing_failed`. The coordinator counts these and decides when to forget the pairing. |
| Forget pairing | `DELETE /api/outputs/{id}/pairing` clears every member's key durably, does not stop a live session, and the next start asks for the PIN. |

For how this looks to a user, see [Owntone Setup](../SETUP-OWNTONE.md).

Where, in owntone-mini: `src/outputs/airplay_pair.c`, `src/outputs/pair_key.h`, `src/core/receivers.c` (section 7, pairing keys and learned values), `src/worker.c`, `src/pair_ap/`, `src/outputs/rtsp_auth.c`, `src/owntone_config.c`.

## The audio path

Audio enters as PCM from the FIFO and leaves as encoded frames to each receiver. Up to the encoder, buffers absorb a stall and nothing is dropped; towards the receivers, nothing is held past the time it should play.

<img src="diagrams/owntone-mini-7.svg" width="760" alt="The audio path: the FIFO feeds the pipe reader, the input buffer and the player's 10 ms tick, which writes the stream; the metadata pipe feeds now-playing details to the pipe reader; the stream feeds an encoder thread per buffered master session, which fills a frame ring, from which a pump per receiver sends to buffered receivers over TCP; the stream also feeds the realtime master, which sends RTP over UDP to realtime receivers">

*Figure 7. The audio path inside owntone-mini. The thick line is the buffered path, which HomePods and Apple TVs take; the thin line is the realtime path for AirPlay 1 receivers and AirPlay 2 receivers without buffered audio. The encoder thread hands frames to the player thread, which appends them to the ring; each receiver's pump reads the ring at its own cursor. The monitor side of the FIFO is drawn on [The monitor](monitor.md#one-output-stage-one-writer), and the whole path on [How audio and control move](flows.md#the-audio-path).*

1. **Read.** The pipe thread reads the FIFO (48kHz, 32-bit stereo on an appliance) into a 3-second input buffer. A metadata item (title, artist, artwork, progress) is read from the metadata pipe and bound to the sample being read when it arrives.
2. **Tick.** Every 10 ms the player asks the stream clock how much to read, reads it, and writes it through `stream_write`. If the input runs dry the clock writes silence, and goes idle after one lead of silence.
3. **Fan out.** The stream converts to each quality a session subscribed to, at most five different ones, and hands each write to every sender with the clock's epoch and the content time of its first sample.
4. **Encode.** A buffered master session feeds an encoder thread: ALAC 24-bit at 48kHz, AAC stereo at 48 or 44.1kHz, or AAC 5.1 for surround. A realtime master session encodes ALAC and packs RTP on the player thread.
5. **Send.** Buffered frames go into the ring and leave through each receiver's pump, encrypted per session, over TCP. Realtime packets go over UDP with sync packets pairing their timestamps with play times, and resend requests are answered within limits.

### The stream clock and the line

There is one clock. Its time for input sample *n* is *t0* + *n* / rate on CLOCK_MONOTONIC, counting silence as well as audio. PTP, which the receivers follow, runs on the same timescale ([Anchors and clock lock](#anchors-and-clock-lock)), so a content time becomes a network time by a change of units only. Every format and sample rate is timed against this one clock.

<img src="diagrams/owntone-mini-8.svg" width="760" alt="Time lines: the stream clock counts input samples from the start of an epoch and starts a new epoch after a cut; each master session's line gives the content time of every frame by its 64-bit index, taken from the first frame of the encoder's generation; an anchor tells a receiver that frame k plays at its content time plus the lead plus the speaker's offset, in PTP time">

*Figure 8. One clock, one line per master session. Green arrows are the encoder turning the samples of an epoch into frames; the line is taken from the first frame of each encoder generation, and every later frame's content time follows by frame distance. A start-time request (blue) names a frame just ahead of now and the PTP time at which it plays: its content time plus the lead plus that speaker's offset. Both sessions of a pair name the same start frame. After a cut, or after the input ran dry for a lead, the next audio begins a new epoch, the encoders are reset and every buffered session is flushed and re-anchored on the new line.*

- **Epochs.** An epoch begins with the first audio of a session, audio after the lead was spent in silence, audio after a catch-up cap tripped, or audio after a requested cut. Time is continuous across epochs; only the sample count restarts.
- **The tick is bounded.** One tick reads at most one second of audio and writes at most 500 ms of silence, so the player thread takes up an API command within a tick. After a stall of the player thread, at most the lead less 500 ms (never above 2 s) is caught up; a longer one starts a new epoch, and if more than 2 s of input waited, the input is drained back to live and the amount is logged.
- **No wrap.** Frames are counted by a 64-bit index that never restarts. The 32-bit RTP timestamp is computed from it and only written to the wire.
- **The lead** is the `start_buffer_ms` setting, 300 to 3500 ms, by default 2250.
- **The position fact.** The stream holds one item position and the play time at which it is audible. It feeds the progress sent to receivers, the audible position on a pause, and the position a resync binds to its next audio.

### Anchors and clock lock

owntone-mini is the PTP grandmaster for its receivers. PTP runs in process on its own thread from the vendored library, announcing every 0.25 s so receivers lock promptly, and distributes CLOCK_MONOTONIC. A buffered receiver is told when to play by an anchor (`SETRATEANCHORTIME`) in that time; a receiver that does not use PTP is given a realtime session instead.

- **Clock lock before the first anchor.** Receivers often reject an anchor sent soon after owntone-mini became their clock peer. So a session's first anchor is held until its peer is 1200 ms old. The members of a group are released together once the youngest is old enough, but none waits more than 500 ms for another; a member that finds its partner still being set up waits up to 2500 ms past its own age, so both get the same first frame. A session joining a group already playing waits only for its own age.
- **Retries at start-up.** A rejected first anchor is retried every 500 ms, each built afresh on the line, for up to `anchor_budget_ms` (15 s by default). This budget is the one start-only exception to the deadline.
- **Identity.** Every anchor and every flush carries a number, and an answer is matched by it, so an answer to an old anchor is never credited to a new one.
- **No clock.** If anchors are given up and the receiver has never sent owntone-mini's PTP service a delay request, the failure reads `no_clock`. The receiver's learned PTP stage then steps down, and at the last stage it is started without PTP.
- **Joining late.** A sibling or a late joiner anchors on the start frame already pending if it is still ahead, so members start on the same frame; a slow answer only means the cursor starts there and the deadline skips what became late.

For how this looks to a user, see [Speaker sync](../SPEAKER-SYNC.md).

### The pipe reader

The reader is a small pure state machine: closed, open but not watched, watched for the first bytes, reading, and reading with its watch removed. Its rule for stale audio is simple: the FIFO is drained wherever its content is of unknown age. That is every fresh open (the daemon's start and every reopen), a stop, an API start, a requested resync and a backlog drop. A drain reads and discards until the pipe is empty, at most 2MiB or 50 ms. A writer that opens and closes without writing does not start playback.

A resync (`PUT /api/player/resync`) drains the reader, flushes the input buffer, clears queued metadata and puts the clock in idle. If it carries `position_ms`, that position is bound exactly to the first sample of the next epoch. The coordinator uses it for every seek, skip and return to live.

### Encoders and their cost

Each buffered kind costs an amount against a budget the board's CPU sets when `buffered_encoder_budget` is 0: 4 on a two-core board at 700MHz, 6 at 1GHz. ALAC 24-bit and AAC stereo cost 2, the 5.1 upmix 6. A start that would pass the budget is refused with `capacity`. Sessions that share a master session share its encoder, so a pair costs one.

If the PCM queued in front of an encoder passes 5 seconds, a real overload, the encoder drops to the live point, counts it and resynchronises every session on it. The third overload inside 60 s fails those sessions with `capacity`, which is not retried, and the coordinator switches the speaker off with a notice.

Where, in owntone-mini: `src/inputs/pipe.c`, `src/inputs/pipe_reader.h`, `src/input.c` (`INPUT_BUFFER_CAPACITY_MS`), `src/player.c` (`PLAYER_TICK_INTERVAL`), `src/core/stream.c`, `src/core/stream_clock.h`, `src/core/stream_line.h`, `src/core/stream_delay.h`, `src/core/stream_position.h`, `src/ptpd.c`, `src/libairptp/`, `src/outputs/airplay_internal.h` (the anchor timing constants), `src/outputs/airplay_steps_anchor.c`, `src/outputs/airplay_anchor.c`, `src/outputs/airplay_encoder.c`, `src/outputs/airplay_encoder_rule.h`, `src/outputs/airplay.c` (the encoder costs), `src/outputs/rtsp_session.c`.

## Network resilience

A buffered receiver on a poor wireless link can stop taking audio for seconds at a time. The design answers that with four parts: fixed memory instead of a growing queue, a per-frame deadline instead of a backlog limit, one staged recovery bounded by the deadline, and counters that say what happened.

### The frame ring

Each buffered master session has one ring of encoded frames, fixed in size when it is made, mapped and locked in memory. It holds plaintext frames, each with its sequence number and timestamp, for a little more than the longest effective lead (the lead plus the largest offset, plus 500 ms). Each receiver on the session reads it through a cursor of its own and encrypts as it sends: the key, nonce and header are per session, so one shared ring of wire bytes is not possible.

<img src="diagrams/owntone-mini-9.svg" width="760" alt="The frame ring: frames from the tail to the head; the Lounge pair's cursors are near the head; the Kitchen cursor is behind, and the frames before the deadline are late and are skipped unsent; the encoder appends at the head and the oldest frames are overwritten at the tail">

*Figure 9. The frame ring of one master session. Grey frames are past the deadline for anyone still behind them: the Kitchen cursor skips them unsent (green arrow) and sends the next frame that is still in time, while the Lounge pair's cursors are near the head. A frame whose play time is under 200 ms away is late. Nothing else holds audio: there is no per-session queue, and the kernel is allowed only about a quarter of a second of unsent data.*

- **Late frames are counted, not hidden.** Every skipped frame is counted per receiver. Below an effective lead of 1000 ms nothing is dropped for lateness, because every frame would be late as it is made.
- **Socket timers.** The longest wait between TCP retransmits is cut to 2 s, so a link that comes back is found again quickly. The user timeout is off while a session is held, because a held receiver stops reading.
- **A cap trip** (the send backlog reaching two leads) is a sizing fault: logged, flushed and counted, not a recovery event.

### The stall machine

Every 250 ms each buffered session's pump is checked: did it drop a frame for lateness, and has anything moved with audio waiting? The stall machine reads that check and nothing else of the clock: durations are passed in.

<img src="diagrams/owntone-mini-10.svg" width="760" alt="The stall machine: none goes to flowing when the first anchor is accepted; flowing goes to stalled on a late frame or a second of quiet; stalled returns to flowing after two seconds clean, or fails with lost at seven seconds; refused anchors in flowing or stalled start a resync, first its flush, then its anchor, which on acceptance returns to flowing; a resync fails at seven seconds or when the ladder is spent">

*Figure 10. The stall machine of one buffered session. A stall ends on its own after 2 s of clean checks; the deadline clock stands still on a clean check and grows on every other, so a link late four checks in five still fails. Three refused anchors in a row start the one resync attempt; for a pair, a second chance is one joint re-anchor of the whole master session, which also passes through the resync states. A user's hold ends a stall without counting as unhealthy, and a resync begun for another reason (a cut, a new epoch, an encoder drop) keeps the count.*

| Rung | When | What happens |
|---|---|---|
| 0 | An anchor is refused at start-up | Retried every 500 ms within the start-up budget |
| 1 | Three refusals in a row, or the budget spent | One attempt: flush, then a fresh anchor on the live point |
| 2 | All of: the attempt is spent; a sibling session on the same master session is established; the receiver has used owntone-mini's clock | A joint flush and re-anchor of every session of the master session on one start frame: one short gap on the whole speaker |
| 3 | Still refused | The session fails with `refused`, or `no_clock` if the receiver never sent a delay request |
| Deadline | A stall, an attempt or an unanswered request lasts 7 s | The session fails with `lost`; no quick retry; the coordinator's schedule takes over |

The attempt and the joint re-anchor become available again after one deadline of healthy flow. A clean close of the connection by the receiver fails the session as `closed`; a socket error as `lost`. Every refused flush on an established session ends it with `refused`.

Where, in owntone-mini: `src/outputs/airplay_frame_ring.c`, `src/outputs/airplay_buffered.c`, `src/outputs/airplay_buffered_pump.c`, `src/outputs/airplay_limits.h` (`AIRPLAY_LATE_MARGIN_MS`, `AIRPLAY_TCP_RTO_MAX_MS`, `AIRPLAY_TCP_USER_TIMEOUT_MS`), `src/outputs/airplay_stall.h`, `src/outputs/airplay_stall.c`, `src/outputs/airplay_sync.c`, `src/outputs/airplay_gate.c`.

## Health reporting

Each receiver keeps a health record of how its stream has fared. The record is counted by the senders and posted by the core, so the coordinator can show trouble with a speaker's stream and tell the network from the appliance. owntone-mini only counts; every decision that follows is the coordinator's.

<img src="diagrams/owntone-mini-11.svg" width="760" alt="Health reporting: the senders' stall machine and checks call the core_health functions by endpoint; they change the health record on the receiver; the health posting module's timer posts changed records to the event channel, which sends output_health events to autostream; after a client's hello the event channel asks the posting module for a snapshot">

*Figure 11. Health reporting. A sender never holds the record: each call names the endpoint and the counter to change. A change marks the record dirty, or urgent, and tells the posting module once, which arms its timer. After a client's hello the event channel calls back for a snapshot, so a new client does not wait for a change.*

- **What is counted.** Stalls begun, their total and longest length and whether one is in progress; late and overwritten frames; resyncs; teardowns; control-connection errors; cap trips; encoder drops; and TCP round-trip time and retransmits.
- **When it is sent.** When a session starts, when a figure changes, and with a sample of the network path about once a minute while audio flows. A stall ending, a cap trip, a resync, an encoder drop or a failed session is sent within about a second; any other change at most every 5 s per speaker. With nothing changed, the timer is not armed and nothing runs.
- **Restarts.** The counters start again at 0 when the daemon restarts (a new `boot` in the hello) and when a receiver is removed and later comes back. They follow a device across a regroup, under the speaker it belongs to at that moment.
- **Its own module.** The posting lives in `speakers_health.c`, beside the speakers module and behind a small internal header: it asks the speakers module only for the row a receiver is reported under and its name.

The coordinator keeps the counters per speaker and writes a log line when one rises, as evidence of what a speaker's stream went through; it does not send them to clients ([The coordinator](autostream.md#the-output-authority)).

Where, in owntone-mini: `src/output_health.c`, `src/output_health.h` (`OUTPUT_HEALTH_RATE_MS`), `src/core/speakers_health.c`, `src/core/receivers.c` (health records), `src/outputs/airplay_limits.h` (`AIRPLAY_HEALTH_SAMPLE_MS`), `src/evchan.c`, `docs/event-channel.md`.

## Security

The JSON API answers only the appliance itself, DACP accepts only known receivers and only for their own row, the audio pipes are group-only and the event channel checks the user id of whoever connects. The trusted-network list, admin password, bind address, stored pairing keys and event socket settings can be neither read nor written through the API. The checks, and the accepted limit that comes from trusting advertised group ids, are set out on [Security](security.md#the-players-control-api).

Where, in owntone-mini: `src/owntone_config.c` (the defaults), `src/httpd.c`, `src/misc.c` (the trust check), `src/httpd_dacp.c`, `src/core/speakers.c` (`speakers_info_by_remote_from`), `src/evchan.c`. In the coordinator: `installer/settings-directives.json`, `system/tmpfiles.d/autostream.conf`, `installer/lib/owntone.sh`, `core/autostream_sysutils.py`.

## Build and test

owntone-mini builds with autotools. Three kinds of test run against it, from the smallest to the largest.

| Run | What it is | Where |
|---|---|---|
| `make check` | About fifty unit-test programs, one for each pure rule and machine (grouping, chain, phase, recovery, stall, hold, anchor, gate, clock, line, ring, pump, health, pairing key and more), plus the layer and RTP-timestamp checks. | `src/Makefile.am`, `src/**/tests/` |
| `core_test` | The core run in one process with no sockets, no event loop, no logger and no settings file: scripted fake senders, a clock that moves when told, and a record of what the core says upward. Each row drives the public calls and reads the receivers back as values. | `src/core/tests/` |
| The bed | owntone-mini and software AirPlay receivers (shairport-sync images pinned by digest, audio discarded) on an isolated Docker bridge network, so no house speaker is touched. Faultable receivers have a sidecar that applies network faults; a publisher advertises two of them as a HomePod pair and one as an Apple TV leading it. Scripted scenarios are compared with golden event records. | `tests/bed/` (`run-baseline.sh`, `compose.yml`, `driver/`, `golden/`) |
| Storm | A build with test hooks (`--enable-storm-debug`): counters seeded near their wrap, dropped teardown answers, refused anchors on demand. The bed runs the scenarios that need them, and can also run autostream's storm tool as a separate concurrency job. No hook is in a release build. | `configure.ac`, `tests/bed/run-baseline.sh` (`--storm-build`, `--storm`) |

CI runs a clang static-analysis build that fails on any finding, then `make check`, then the storm build and its tests.

Where, in owntone-mini: `.github/workflows/static-analysis.yml`, `src/Makefile.am`, `src/core/tests/core_test.c`, `tests/bed/`, `tools/reorg/layers.py`.

## Rules that bind it

| Rule | Why |
|---|---|
| Nothing waits on a speaker. | One bad receiver must not hold up the API, the player or the other speakers. |
| One stream clock, one line per master session, no arithmetic on RTP timestamps. | Every format and receiver is timed against the same line, and nothing wraps. |
| Up to the encoder nothing is dropped; towards the receivers nothing is held past its play time. | A stall upstream is absorbed by buffers; a late frame downstream is worthless. |
| Includes point down; reports climb by one narrow call per level. | Each object has one owner and one writer per field. A check in `make check` enforces it. |
| The player thread owns the core; other threads carry ids, never pointers. | No locks inside the core, and a late timer finds nothing instead of freed memory. |
| The Apple TV is never started with audio when it leads HomePods. | It plays nothing itself in that role; its HomePods do. |
| A pairing key is cleared only when the receiver asks for a new PIN. | A reboot, the network or a failure on the sender's side must never cost the user a re-pairing. |
| Test hooks exist only in storm builds. | No test seam reaches a release. |

That owntone-mini reports and does not decide, and that recovery is one rule with one deadline, are in [Lasting decisions](decisions.md#owntone-mini).
