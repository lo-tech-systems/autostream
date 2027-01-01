# The coordinator

The coordinator is the `autostream` Python process: the state module and output authority, intents, policy, the streaming engine backends, and the WebUI in the same process.

## What it is

The coordinator is one Python process, `autostream.service`, running as the service account. It is the appliance's authority: it decides which speakers play, at what volume and when, holds the appliance's state, and serves every client. It does not carry the audio. The monitor writes the stream into the FIFO and the streaming engine reads it; the coordinator drives both of them over their control interfaces.

- **Talks down to** the monitor over its Unix socket, the streaming engine over its JSON API, vibra-mini over its socket, and the Bluetooth service over its socket.
- **Hears back from** the monitor (a status read twice a second) and the streaming engine (its event channel, or reads of its output list).
- **Serves** the WebUI and the client protocol from a web server inside the same process on `127.0.0.1:8080`, behind nginx. See [the client protocol](../CLIENT-PROTOCOL.md) and [the WebUI as a client](#the-webui-as-a-client).

The process starts from `autostream_webui.py` with the settings file `/etc/autostream/autostream.json`. The unit orders it after the monitor and vibra-mini, and restarts it on failure.

### The coordinator loop

The main thread polls the monitor every 0.5 s with `get_status` and hands each cycle's changes to the modules that act on them: the input watchers (`AudioMonitor`, one per input: track identification, now-playing), the session tracker, the self-heal checks, the input arbitration and the published parts. Everything that does not need that cadence runs on its own thread or on the event paths described below.

Where: `core/autostream_core.py` (`run_autostream`), `core/autostream_webui.py`, `system/systemd/autostream.service`.

## Code layers

Every module under `core/` sits in one layer, and may import only its own layer or a lower one. `tests/test_layering.py` checks the import graph from the syntax tree and fails on any violation. Allowed edges are listed by name in the test, each with its reason; nothing else passes.

<img src="diagrams/autostream-1.svg" width="760" alt="Six code layers from L4 entry points at the top through the web layer L3, services L2, intents L1b and state L1a to the leaf helpers L0, with imports pointing downwards only">

*Figure 1. The code layers, with a few modules in each (the `autostream_` prefix is left off in L2 and L0). Arrows show the only direction an import may point; the colours follow the [legend](README.md#legend). Inside L2 only a named list of edges is allowed, and it must stay acyclic.*

| Layer | What lives there | Extra rule |
|---|---|---|
| L0 | Leaf helpers: configuration, the player adapters, the event sources, the monitor, vibra-mini, peer and Bluetooth clients, authentication, mDNS, `track_id` | Imports nothing above L0. |
| L1a | `autostream_state`: the store, the part types and the output authority |  |
| L1b | `autostream_intents`: the intent table, `submit()` and the validators |  |
| L2 | Services and policy: the session, output intents and policy, input watchers, self-heal, live settings, appliance state, repeat | An L2-to-L2 import must be in the test's named edge list. |
| L3 | `webui`: routes, the protocol, the browser pages, the peer relay, dial management | May import only a named set of modules and names, plus the public names of the state and intents packages. May not claim a state part, and may start a subprocess only under `webui/system/`. |
| L4 | `autostream_core` and `autostream_webui`, the process entry | May import anything. |

Where: `tests/test_layering.py` (`LAYERS`, `L2_EDGES`, `ALLOWED_FOR_WEBUI`).

## The state module

All appliance state that a client can see lives in one immutable snapshot, held by the store in `autostream_state`. A snapshot is split into named parts. Readers take the current snapshot with a plain reference read and no lock, and keep it as long as they like: it never changes. Writers publish a new one.

<img src="diagrams/autostream-2.svg" width="760" alt="The state module: intent handlers and engine reports reach the output authority, which publishes the outputs part to the store; the coordinator loop and other writers publish their parts to the store directly; the protocol hub, the state route and the WebUI pages read snapshots from the store; live reads to the monitor and player sit beside the snapshot">

*Figure 2. The state module. Writers sit on the left: the output authority alone writes the `outputs` part, from intents and engine reports; every other part has its own single writer elsewhere in the process. Readers on the right take snapshots. Live reads (the monitor's EQ status, the streaming engine's settings) go to the collaborator on the caller's thread and are not part of the snapshot.*

- **One writer per part.** A module claims its part from the store at import (the output authority, when it is built), and a second claim fails. So there is one place in the code that can change each fact.
- **Two-phase publish.** A writer swaps its part into a new snapshot under the store lock, drops its own lock, then notifies the subscribers. No subscriber is ever called with a lock held. The store lock is a leaf: nothing is acquired or logged under it.
- **Versions.** The snapshot has a version that counts every change, a version per part, and a boot id that changes on every process start. Each part has a digest of the fields a reader would tell apart; a field that moves every cycle but matters to nobody (a level, a position) rides along without bumping the version.
- **Frozen values.** Parts are frozen dataclasses with frozen containers inside, so a snapshot can be handed to any thread.

### Parts and their writers

| Part | Written by |
|---|---|
| `outputs` | The output authority, `core/autostream_state/outputs.py` |
| `session` | The session tracker, `core/autostream_session.py` |
| `monitor`, `settings` | The coordinator loop, `core/autostream_core.py` |
| `inputs` | `core/autostream_input_status.py` |
| `track` | The input watchers, `core/autostream_audio_monitor.py` |
| `repeat` | `core/autostream_repeat.py` |
| `eq` | `core/autostream_monitor_control.py` |
| `playback` | `core/autostream_playback_tracking.py` |
| `health` | `core/autostream_selfheal.py` |
| `devices` | `core/autostream_services.py` |
| `appliance`, `dials`, `warnings` | `core/autostream_appliance_state.py` |
| `peers` | `core/autostream_appliances.py` |

Where: `core/autostream_state/store.py`, `core/autostream_state/parts.py` (`PART_NAMES`), `core/autostream_state/freeze.py`, `core/autostream_state/live.py`.

## The output authority

The output authority is one object that owns what each speaker should be doing (desired) and what the streaming engine says it is doing (reported), publishes both as the `outputs` part, and is the only writer of speaker selection, volume, mute and hold. A stereo pair or an Apple TV with HomePods ([owntone-mini](owntone-mini.md)) is one unit to it, never split.

- **Three threads.** `outputs-authority` is the worker: it takes queued events, reads the streaming engine's output list when something changed (and once a minute regardless, `SAFETY_READ_S`), merges the read and runs the timers. `outputs-apply` is the only thread that writes to the streaming engine. `outputs-events` belongs to the event source and only enqueues.
- **Writes are built late.** A write is queued as a kind and a few parameters, and the call is built from the unit's desired state at the moment it is taken. A streaming engine that stalled for a while is never sent a stale level. One write may take 3 s at most.
- **Mute is desired state.** The streaming engine silences the speaker and keeps its level. Mute lives in the process only, and the end of a session clears it.
- **What a row means** depends on the streaming engine. `player_model.py` answers each question the authority asks of a row (is it starting, playing, failed; does the streaming engine retry by itself), so the authority asks by name instead of testing flags.
- **Bringing a speaker back.** When the streaming engine gives up on a wanted speaker, the authority selects it again on one schedule ([recovery of a speaker](flows.md#recovery-of-a-speaker)).
- **Degraded.** A speaker that is wanted, in a live session, not paused, and being brought back reads `degraded`, which the WebUI shows as an amber chip.
- **Speaker health.** When owntone-mini's event channel says it supports `output_health` ([hello and capabilities](owntone-mini.md#hello-and-capabilities)), the authority keeps each speaker member's latest counters and a short history, and logs a line naming what rose: stalls, late frames, resyncs, teardowns or encoder drops. A counter that falls within one boot, or a new boot, starts a fresh baseline. The counters are evidence in the log; they are not part of the state clients are sent.

For how this looks to a user, see [Home](../HOME-PAGE.md).

Where: `core/autostream_state/outputs.py`, `core/autostream_state/output_writes.py`, `core/autostream_state/player_model.py`, `core/autostream_state/reselect_schedule.py`, `core/autostream_state/output_health.py`, `core/autostream_state/spread.py`, `core/autostream_state/pairing_strikes.py`.

## Intents and reports

Every request to change state is an intent: a name, its arguments, an origin and who asked. The origins are `user`, `system`, `session`, `policy` and `device` for intents, and `backend` and `adopted`, which only reports use. It goes through one function, `submit()`, in the intent table. Facts that arrive from the streaming engine or the monitor are reports, and take a different path.

<img src="diagrams/autostream-3.svg" width="760" alt="The intent path: a request first has its caller identified, then goes to the intent table, which checks the row, origin, role and arguments, then to the bound handler, then a state change that publishes a new version; the intent table builds the reply, which carries that version; reports from the engine and monitor enter at the state change without passing the table">

*Figure 3. The intent path. The protocol layer first works out who is asking (a login session, a named dial or a peer appliance; see [Who is asking](../CLIENT-PROTOCOL.md#who-is-asking)). Then one table, one `submit()`, one log line per intent. `submit()` builds the reply once the handler returns; it carries the store version that shows the change, so a client can wait for an event at that version. Reports from the streaming engine and the monitor change state through their writers without passing the table.*

- **The table is data.** Each row names its arguments and their validators, the origins it accepts, the least role a user request needs, an optional appliance-wide rate limit, and whether it is exposed over HTTP. Handlers live in the modules that implement them and bind themselves at import; a second owner binding the same row is an error.
- **Checks in order.** Unknown name, origin not allowed, role too low, arguments invalid (unknown keys, missing required keys, a value its validator refuses), rate limit. Arguments are frozen before the handler sees them. A handler that raises is answered `internal_error`.
- **Roles apply to people.** Only a request with origin user is checked against a row's role. In-process callers (the session, policy) are never refused on role.
- **Reports are never submitted.** The origins `backend` and `adopted` cannot be used on `submit()`. A report updates the reported side of the authority, or a writer's own part, and policy then decides whether it calls for an intent.
- **Waiting for the streaming engine.** An output handler updates desired state and publishes at once, then waits a bounded time (up to 3 s for the speaker rows) for the streaming engine's verdict. If the wait runs out, the reply is pending and the outcome appears in the `outputs` part when it comes.

Where: `core/autostream_intents/table.py` (`Row`, `submit`), `core/autostream_intents/validate.py`, `core/autostream_output_intents.py`, `core/autostream_state/origin.py`, `core/webui/protocol/intents.py`.

## Policy

Policy is the code that turns facts into intents: a session starting, a speaker pausing itself, a speaker dropping off. It runs in the process that holds the state, never in the streaming engine. The flows it takes part in are on [How audio and control move](flows.md); this table says where each rule lives.

| Policy | What it does | Where |
|---|---|---|
| Session start and end | Turns what the monitor reports into one session and acts on its start, change of source and end ([flows](flows.md#start-and-stop-of-play)). The session tracker derives one source from each poll: an input capturing, or a replay, and a replay wins. | `core/autostream_session.py` |
| Auto-Start set | The default speakers for a session, each with its level ([which speakers start](flows.md#which-speakers-start)). | `core/autostream_selfheal.py`, `core/autostream_output_intents.py` |
| Input arbitration | With several inputs, the loudest non-silent input wins when nothing is capturing; the current one hands over only after 5 s of its own silence. | `core/autostream_core.py` |
| Start after | Per input, how much signal starts a session. The coordinator sets it; [the monitor](monitor.md#level-silence-and-capture) applies it. | `core/autostream_config.py`, `core/monitor/autostream_input_activity.h` |
| Pause, Play, Stop and scrub from a speaker | Holds, mutes or switches off speakers, and moves a replay ([a Pause from a speaker](flows.md#a-pause-from-a-speaker)). | `core/autostream_output_policy.py` |
| Re-select | The streaming engine reports a lost speaker; the coordinator decides when to try again ([recovery](flows.md#recovery-of-a-speaker)). | `core/autostream_state/reselect_schedule.py` |
| Engine hang | A watchdog restarts the streaming engine, supervised, when the pipe to the streaming engine is stuck, then re-applies the selection. | `core/autostream_selfheal.py` |

For how this looks to a user, see [Playback Defaults](../SETUP-PLAYBACK.md) and [Inputs](../SETUP-INPUTS.md).

Where: `core/autostream_session.py` (`SessionTracker`, `dispatch_session_event`), `core/autostream_selfheal.py`, `core/autostream_output_policy.py`, `core/autostream_output_intents.py`.

## Engine backends

The coordinator talks to the streaming engine through one small interface, `PlayerBackend`, in `core/autostream_players.py`. Two adapters implement it. The player service detects which engine answers at the configured base URL (by default `http://localhost:3689`), trying owntone-mini first, and the rest of the code branches only on the adapter's capability flags.

<img src="diagrams/autostream-4.svg" width="760" alt="The output authority and player service call the PlayerBackend interface, which has two adapters: OwnToneMiniBackend talks HTTP to owntone-mini and OwnToneBackend talks HTTP to full OwnTone, drawn as a black box">

*Figure 4. The backend abstraction. Only one adapter is in use on an appliance, chosen by what answers. Full OwnTone is drawn as a black box: the coordinator knows it only by its interface. How state comes back from each engine is on [Streaming engines](engines.md).*

- **Normalised outputs.** Each adapter turns the streaming engine's rows into `OutputInfo`, the one output model the rest of the code reads.
- **Capabilities, not types.** `BackendCapabilities` says what an adapter can do (offsets, PIN, pairing forget, resync, output modes, metadata push, settings) and how its changes arrive (Unix socket, websocket or poll). A missing capability is absent, not an error: a hold the streaming engine cannot do is answered `not_holdable`, and policy mutes instead.
- **Pipe format.** Each adapter says which FIFO format its engine needs; the coordinator starts the monitor with `--compatible` when the streaming engine's pipe input is fixed at 44.1kHz, 16-bit.

The capability matrix and full OwnTone's interface are on [Streaming engines](engines.md); adding a streaming engine is in [Adding an audio backend](../ADDING-AUDIO-BACKEND.md).

Where: `core/autostream_players.py` (`PlayerBackend`, `BackendCapabilities`, `OutputInfo`), `core/autostream_player_service.py`, `core/autostream_owntone_mini.py`, `core/autostream_owntone.py`.

## What is kept, what is not

| Kept on disk | Where | How |
|---|---|---|
| Settings: inputs, speakers' Auto-Start set, track identification, repeat and the rest | `/etc/autostream/autostream.json` | One in-memory settings store shared by the coordinator and the WebUI. A background thread writes changes at most every 5 s; first-boot finish and reboot write at once. |
| The state file: the owner's PIN, the setup-finished marker, known outputs | `/var/lib/autostream/autostream-state.json` | Written when it changes. |

Everything else is runtime state and lives only in the process: the snapshot, mutes, holds, the re-select counts, pairing strike counts, login sessions and track results. It is not kept across a crash or a restart, by design: a crash is a fault to fix, not a state to recover from, and writing it would wear the card. After a restart, the boot id changes, every client resyncs, and the next session starts clean.

Where: `core/autostream_settings.py`, `core/autostream_config.py` (`STATE_PATH`), `core/autostream_auth.py`.

## Threads and locking

| Thread | Does |
|---|---|
| Main | The coordinator loop: the monitor poll every 0.5 s and the session, identification and self-heal steps. |
| Web server | A threading HTTP server: one thread per request, including each open event stream. |
| `outputs-authority`, `outputs-apply`, `outputs-events` | The output authority's worker, its one writer to the streaming engine, and the streaming engine event source. |
| Task pool | Two workers with at most one task in flight per key: identification attempts and supervised restarts. |
| `peers` and one per followed appliance | The peer pool and each peer client's state and event stream. |
| mDNS browsers | One per service type, each reading an `avahi-browse` subprocess. |
| `settings-save`, `appliance-state`, the metadata publisher and a few short-lived workers | Debounced saves, the appliance part, the now-playing pipe to the streaming engine. |

- **Lock order.** A writer's own lock, then the store lock, which is a leaf. Subscribers are told after both are released.
- **Never across a call out.** The authority does not hold its state lock across a player call; the apply thread serialises writes under its own lock. The settings store's lock is never held across disk, the admin helper, the streaming engine or the monitor.
- **Handlers run on the caller's thread.** An intent from a request runs on that request's thread and waits a bounded time; the policy runs on the authority's worker thread and owns no lock of its own.

Where: `core/autostream_runtime.py` (`TaskPool`), `core/autostream_state/outputs.py`, `core/autostream_settings.py`, `core/webui/server.py`, `core/autostream_appliances.py`, `core/autostream_mdns.py`.

## The WebUI as a client

The WebUI is the appliance's own client of [the client protocol](../CLIENT-PROTOCOL.md), served by the same process. Each page is rendered on the server per request from the current snapshot, then kept current in the browser by scripts that follow the event stream and send intents. A page sends no `client` or `protocol` field; it is identified by its session cookie and sends its CSRF token in the `X-CSRF-Token` header.

| Part | What it is | Where |
|---|---|---|
| Pages | Home, Equaliser, Setup and its cards, Service, Logs, Info, the OwnTone page, sign-in, first boot, speaker alignment | `core/webui/browser/` |
| The state follower | `StateStream`: holds the state and keeps it current from the stream, resumes with `?since=`, opens only while the page is visible, reads the state every 2 s while the stream is down, and replaces its copy whole on a new boot | `nginx/static/shared/state_stream.js` |
| Views | Pure functions from the parts to what a page shows, with no DOM and no clock | `nginx/static/shared/state_view.js` |
| Page scripts | The Home page's now-playing, speakers, repeat, Auto-Start and warnings modules, and one script per other page | `nginx/static/page/` |

nginx serves `/static/` from disk and proxies the rest to the coordinator. When the coordinator does not answer, nginx serves the offline recovery pages instead (see [The appliance platform](platform.md)).

<img src="../images/webui/home-page.png" width="260" alt="Home page with the Now Playing card, the Master Volume slider and the speaker cards">

Not every control is an exposed intent. Setup's settings go through the WebUI's own routes, behind the login; the output equaliser (`output.eq.set`) is a playback intent and needs no login. Signing in turns a browser's role from playback into admin, and only a hash of the PIN with a one-time nonce is sent ([Security](security.md)).

For how this looks to a user, see [Home](../HOME-PAGE.md), [Equaliser](../EQUALISER.md) and [Getting Started](../GETTING-STARTED.md).

Where: `core/webui/server.py`, `core/webui/routes.py`, `core/webui/browser/`, `nginx/static/`.

## Rules that bind it

| Rule | Why |
|---|---|
| One writer per part; reports are not intents. | Each fact changes in one place, and every request takes one checked path. |
| An Apple TV with HomePods is one output, as a stereo pair is. | The user picks it as one speaker, and its parts always play together. |

The wider rules (the coordinator decides and the streaming engine carries out, one state module in one process, imports pointing downwards, no runtime state kept across a crash) are in [Lasting decisions](decisions.md).
