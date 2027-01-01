# Client protocol

How a client talks to an autostream appliance: read its state, follow
changes as they happen, and ask it to do things. The web UI, a small SPI dial,
an HD dial and another appliance are all clients of the same three routes, and
there is no route family for one kind of screen. The routes are served by
autostream's own web server on `127.0.0.1:8080`, reached through nginx on port
80, and they read and change the [state module](architecture/autostream.md) in
the same process. How the dial uses them is on [The dial](architecture/dial.md),
and how one appliance shows another is in
[Multi-appliance control](APPLIANCE-FEDERATION.md).

<img src="architecture/diagrams/protocol-1.svg" width="760" alt="Four clients, a browser, a small dial, an HD dial and another appliance, use the same three routes of the client protocol: state, events and intents; the state and event routes read the state module and the intent route submits to the intent table, which changes the state">

*Figure 1. One protocol, many clients.* Every client uses the same three routes; amber dashed boxes are outside the appliance and blue lines are control. A request with the arrow drawn one way still gets its answer back on the same connection. What differs between clients is only how they are identified ([Who is asking](#who-is-asking)).

**This protocol is unstable until 1.0.** Routes, field names, part contents,
refusal names and roles may change in any release before then, and a client
should expect to be updated together with the appliance. The protocol number
(below) moves whenever a client written for an older number would stop
working, and a client must refuse to talk to an appliance that advertises a
different one.

| Route | Does | Answered to |
|---|---|---|
| `GET /api/v1/state` | The whole state, or the parts you name, as one JSON object with the boot id, the version and each part's version. | Any caller, without a PIN, before setup too. |
| `GET /api/v1/events` | A stream of "these parts moved", carrying the new values. | Any caller; a named client also gets an `access` event with its role. |
| `POST /api/v1/intents/<name>` | Asks the appliance to do something, answered with the state version that shows it. | The caller's role must reach the intent's. |

A request from a browser
carries a session cookie; a dial or another appliance names itself instead
(see [Who is asking](#who-is-asking)).

---

## The protocol number

The number is `4`. It lives in `core/autostream_protocol.py`, a module that
imports nothing else from the program so a client can carry a copy. The
appliance advertises it as `proto` in its mDNS
records, and it appears as `protocol` at the top of the state body. A client
sends it as the `protocol` query parameter when it opens the stream and as
`protocol` in the body of an intent.

A request with a different number gets HTTP 200 and no stream or action:

```json
{"ok": false, "error": "protocol_mismatch", "protocol": 4}
```

A request with no `protocol` is taken to come from a page of this appliance
and is served. A dial or another appliance must send it; through the peer
relay, a mismatch is HTTP 409.

This is the "needs updating" rule: a peer client that is refused this way marks
the other appliance as on another protocol and looks again after 60 s, and an
authorised dial on another protocol is counted in the appliance's warnings as
needing an update.

---

## State: `GET /api/v1/state`

```json
{
  "boot": "3f9a0c1d2e4b5a69",
  "version": 4812,
  "protocol": 4,
  "time": 1766000000.5,
  "clients": 3,
  "part_versions": {"outputs": 4810, "warnings": 4377},
  "parts": {"appliance": {...}, "outputs": {...}}
}
```

- `boot` names this run of the appliance's service. A new value means the
  state restarted from scratch.
- `version` counts every change to any part; `part_versions` gives the
  version at which each part last moved.
- `time` is the appliance's wall clock in seconds, so a page never compares
  its own clock with the appliance's.
- `clients` is the number of open event streams.
- `parts` holds each part under its name. The state is split into the parts
  `session`, `repeat`, `track`, `inputs`, `monitor`, `playback`, `health`,
  `settings`, `outputs`, `eq`, `devices`, `appliance`, `dials`, `warnings` and `peers`.

`?parts=outputs,warnings` returns only those parts. `?parts=` (present and
empty) returns the top level and the `appliance` part only, because every
client's first question is who this is and whether it is set up. An unknown
name is refused with HTTP 400 and the error `unknown_part`.

No PIN or CSRF token is needed, and the route works before the appliance is set
up. Without `parts`, the body is built once per version and rebuilt after at
most 1 s, however many clients ask, so fields that move without bumping a
version (levels, last-seen times) stay current. With `parts`, it is built from
the live snapshot on each request.

Most parts are the appliance's own state, serialised field by field with
internal names, and will change when the appliance does. Five are described
here because clients read them.

### `appliance`

| Field | Meaning |
|---|---|
| `id` | The appliance's identifier (20 lowercase hex characters), or `""` when it has none. |
| `hostname` | The name people see, without `.local`. |
| `version` | The installed release. |
| `configured` | `false` while first-boot setup is still required. |
| `pin_set` | Whether a PIN is in force. |

### `track`

The `track` part holds the `track_identification` object.

It describes the input that is feeding the speakers: live capture, or the
input a repeat replay was recorded from. It never carries the provider's raw
reply, audio fingerprints or API keys.

**Fields**

| Field | Type | Description |
|---|---|---|
| `enabled` | bool | Whether track identification is turned on in Setup. When it is `false`, every other field holds its empty value. |
| `state` | string | One of the state values below. |
| `status_text` | string | Default UI text for `state` (see mapping below). This is the raw API value; the web UI may derive its own on-screen wording (e.g. an input-specific "Unknown track" label) from `state` instead of displaying this string verbatim. |
| `input_index` | int or null | 1-based input number (`1`, `2` or `3`) this snapshot belongs to, or `null` when not applicable (e.g. disabled). |
| `provider` | string | Identification provider id, e.g. `"vibra_shazam"`. Empty string when no attempt has completed yet. |
| `title` | string | Identified track title. Empty until a match. |
| `artist` | string | Identified track artist. Empty until a match. |
| `album` | string | Identified album. In practice always empty: the bundled Shazam provider does not populate it. |
| `artwork_url` | string | Artwork URL as supplied by the provider (may be an external URL). Empty when no artwork is available. |
| `confidence` | float or null | Provider-reported match confidence. In practice always `null`: the bundled Shazam provider does not set it. |
| `updated_at` | float (epoch seconds) or null | When this snapshot's content was last produced. `null` before the first attempt. |
| `last_attempt_at` | float (epoch seconds) or null | When the last identification attempt was dispatched/completed. Currently always set together with `updated_at`. `null` before the first attempt. |
| `error` | string | Python exception class name (e.g. `"TrackIDRateLimitedError"`) for a runtime failure while `state` is `error`. Empty string for a non-error state, and also empty for a configuration-error `error` state (see `next_attempt_reason` for that case). |
| `next_attempt_at` | float (epoch seconds) or null | When the next identification attempt is scheduled. `null` when nothing is currently scheduled (service disabled, or an attempt is in flight, e.g. `state == "analysing"`). |
| `next_attempt_reason` | string | Short diagnostic tag for why the next attempt is scheduled the way it is, or why identification last landed where it did (see values below). Empty string alongside a `null` `next_attempt_at`. |

**`state` values and default `status_text`**

| `state` | `status_text` | Meaning |
|---|---|---|
| `disabled` | `""` | Track identification is off in Setup. |
| `waiting_for_audio` | `"Waiting for audio"` | Enabled and armed, but the analysis lead-in/snapshot window has not yet elapsed or no attempt has completed. |
| `analysing` | `"Analysing"` | An identification attempt is currently in flight and no track is identified yet (a new session or a track change). The periodic re-check of an identified track does not use this state: `identified` and its track fields are reported while it runs. |
| `identified` | `"Track identified"` | The most recent attempt matched; `title`/`artist`/`album`/`artwork_url` are populated. A periodic re-check of the identified track that finds nothing or fails leaves this state and the track in place; `last_attempt_at`, `next_attempt_at` and `next_attempt_reason` then describe the failed attempt and the scheduled retry (for example `no_match` or `rate_limit`). `error` stays empty. Only a detected track change, a new session or a replay seek clears it. |
| `not_found` | `"Listening"` | The most recent attempt completed with no match and no track was identified at the time. |
| `error` | `"Identification unavailable"` | The most recent attempt failed (provider/network/configuration error) and no track was identified at the time. |

**`next_attempt_reason` values**

Set each time the coordinator schedules the next attempt:

| Value | When it's set |
|---|---|
| `""` (empty) | Nothing scheduled: disabled, an attempt is currently in flight, or the input isn't actively sourcing. |
| `initial` | First attempt after capture/session start, or after re-arming for a new session source. |
| `track_change` | A track-change edge was detected on the current source. |
| `match` | The last attempt matched; this is the scheduled periodic re-identify. |
| `no_match` | The last attempt found no match, or returned no usable audio; scheduled retry. |
| `error` | The last attempt failed with a generic/configuration error; scheduled retry. |
| `upstream_rejection` | The provider's upstream rejected the request (HTTP 403/406); backing off. |
| `rate_limit` | The provider's upstream rate-limited the request; backing off, honoring a provider-supplied retry delay when given. |
| `provider_unreachable` | The provider's upstream could not be reached (network/DNS/timeout); backing off. |

Once `rate_limit` or `upstream_rejection` is set, a later reschedule can push
the next attempt later but never earlier.

**Example: identified**

```json
{
  "enabled": true,
  "state": "identified",
  "status_text": "Track identified",
  "input_index": 1,
  "provider": "vibra_shazam",
  "title": "Example Title",
  "artist": "Example Artist",
  "album": "",
  "artwork_url": "https://example.invalid/artwork.jpg",
  "confidence": null,
  "updated_at": 1700000000.0,
  "last_attempt_at": 1700000000.0,
  "error": "",
  "next_attempt_at": 1700000300.0,
  "next_attempt_reason": "match"
}
```

**Example: disabled**

```json
{
  "enabled": false,
  "state": "disabled",
  "status_text": "",
  "input_index": null,
  "provider": "",
  "title": "",
  "artist": "",
  "album": "",
  "artwork_url": "",
  "confidence": null,
  "updated_at": null,
  "last_attempt_at": null,
  "error": "",
  "next_attempt_at": null,
  "next_attempt_reason": ""
}
```

Identification itself is described in [Track identification](architecture/track-id.md).

### `dials`

`generation` counts every authorisation or revocation of a dial. It names
no dial; a client that watches it knows to ask again whether it is allowed.

### `warnings`

`entries` is the list of things the appliance wants a person to know, most
severe first, at most 16. Each entry:

| Field | Meaning |
|---|---|
| `id` | A stable name for the item, such as `psu`, `cpu_temp`, `sd_health`, `stylus_in1`, `belt_in2`, `bearing_in1`, `sample_rate_in2`, `dial_update`, `licence` or `no_input`. The same item keeps the same id while it lasts. |
| `incident` | Reserved. Always `""` for now. |
| `severity` | `info`, `warning` or `critical`. `critical` is only for a fault in the appliance itself: the power supply, a CPU that is too hot, or a failing microSD card. |
| `kind` | `psu`, `cpu_temp`, `sd_health`, `stylus`, `belt`, `bearing`, `sample_rate`, `dial_update`, `licence` or `no_input`. Lets a client group the same item on several inputs without parsing the title. |
| `subject` | The input's label for per-input kinds, otherwise `""`. |
| `title` | At most 40 characters. |
| `message` | The short form: what to do, at most 32 characters, so it fits the smallest panel. |
| `detail` | Optional: why, in a sentence or two, at most 120 characters. May be empty. A client shows it only where there is room. |
| `link` | The web UI page that deals with it (`/service`, `/setup#input2`, `/setup#dials`, `/setup`, `/about#system`), or `null`. |

### `outputs`

Each speaker in `units` carries `held`: `true` when the speaker has paused itself
(with its own Pause, or an Apple TV remote's), and the appliance keeps it paused
until Play is pressed on that speaker or `outputs.resume` is sent. It is still
`selected`. Clients show it as paused. Switching the speaker off and on also ends
the hold.

Besides the speakers, `outputs` carries `master_volume` (the mean level of
the selected speakers the appliance can reach, or `null` when there are
none) and `selected_count`, so a client does not work these out for itself.

The Auto-Start set is the speakers that start playing with each session. The
part describes it in three places:

| Field | Meaning |
|---|---|
| `units[].auto_start` | `true` for a speaker in the set, including the card of a member the player does not have at the moment. |
| `default_members` | The set, in order. Each entry has `key` (stable within the set), `id` (the saved speaker id, `""` for a member saved before ids were kept), `name` (the speaker's own name when it is present, else the saved name), `volume` (the saved level), `unit_id` (the card that stands for it), `placeholder` (`true` when the player has no such speaker and `unit_id` is the placeholder card) and `pending` (`true` while the appliance still means to add it in this session). |
| `default_matches` | `true` when the selected speakers are exactly the set, each at its saved level. A muted selection that otherwise matches still counts. A client can use it to show whether the current selection is already the saved one. |

A set with one member, the default, has that speaker as the only `auto_start`
unit.

---

## Events: `GET /api/v1/events`

A Server-Sent Events stream that carries the new value of each part of the
state that moved. A client merges each event's `data` into the state it holds.
It needs no PIN, and it works before the appliance is set up.

Headers: `Content-Type: text/event-stream`, `Cache-Control: no-store`. There is
no `Content-Length`; the response ends when the server closes the connection.
The first bytes of every stream are `retry: 2000` and a blank line, which sets
the browser's reconnect delay. Then each change is one event:

```
id: 3f9a0c1d2e4b5a69-4812
event: change
data: {"boot":"3f9a0c1d2e4b5a69","version":4812,"resync":false,"data":{"outputs":{...},"warnings":{...}}}

```

| Field | Description |
|---|---|
| `id` | `<boot>-<version>`: the 16-hex boot id of the state store and the version the event describes. A browser sends it back as `Last-Event-ID` when it reconnects. |
| `boot`, `version` | The same two values, so a client never parses the id. |
| `resync` | `true` when the appliance cannot say what moved: a new client, a restarted appliance, or an id it does not know. `data` is then empty, and the client fetches `GET /api/v1/state` and takes it whole. |
| `data` | The value of each part that moved since the version the client last had, keyed by part name, as `GET /api/v1/state` shows it. It is never empty unless `resync` is `true`. Values that change continuously (levels, last-seen times) are as they were when the part last moved. |

There is one change event name, `change` (a named client also gets
[`access`](#named-clients-and-the-access-event)). Levels and the replay position
are not announced: a client that shows the level meters or the replay position
reads `GET /api/v1/state?parts=inputs,repeat` while a session or replay is live.

<img src="architecture/diagrams/protocol-2.svg" width="760" alt="Sequence of one event stream: the client opens the stream with its last position, gets the retry hint and a catch-up or resync event, then change events as the store notifies, heartbeats when quiet, the end of the stream after about five minutes, and a reconnect with the last event id that returns only the parts that moved">

*Figure 2. The life of one event stream.* Every event id is `boot-version`. The server keeps no history and no per-client state: the client holds its own position, and a resume returns the current value of each part that moved, not every step in between.

### Stream mechanics

Each open stream runs on its own request thread. It waits on the stream hub, the
store's one subscriber for streams, reads the snapshot when woken, works out
which parts moved since the version it last sent, and writes one short event.
The publishers only touch the hub's condition, and no lock is held while a
socket is written.

- **Coalescing.** Changes within 0.3 s of a wake become one event.
- **Heartbeat and liveness.** When nothing has been written for 10 s the server
  writes a comment line (`: ka`), which is not an event. A quiet stream checks
  every second that its client is still there.
- **Slow readers are dropped.** Each stream writes with a 2 s timeout and a
  32KiB send buffer. A client that stops reading is dropped after two seconds
  of blocked writes, and nothing else waits for it.
- **Lifetime.** A stream is ended after about five minutes (each between 0.9 and
  1.1 times that, so streams do not end together) and the client resumes it with
  its last id. A named client's role is therefore re-read at least that often.
- **Origin check.** A request whose `Origin` header names another host than the
  `Host` header is refused with 403 (`cross_origin`).

### Resume after a drop

A client resumes by sending its last event id as the `Last-Event-ID` header, or
as `?since=<id>` when it opens a new stream. What it gets depends only on that
position:

| Client position | Server sends |
|---|---|
| None, another boot, a version ahead of the store, or an id that does not parse | One change event with `resync: true` and no data. The client fetches `GET /api/v1/state`. |
| This boot, the current version | Nothing until the next change. |
| This boot, an older version | One change event with the current value of every part whose version is above the client's. |

No event history is kept, so a client that was away for an hour gets the same
exact answer as one that was away for a second. The boot id changes on every
process start, so a restart of autostream always makes every client resync.

The browser pages use the stream when it is available. While it is down (the
stream refused, the service restarting) they read the state route every 2 s, and
try the stream again after about 30 seconds.

### Limits

At most 64 streams are served at once and at most 8 to one client address.
Over either limit the reply is HTTP 200 with the JSON body
`{"ok": false, "error": "too_many_clients", "error_status": 503, "retryable": true}`,
or `too_many_from_address` for the per-address limit. An event source treats any
reply that is not a stream as a failed connection, which is what a page needs to
fall back to polling.

### Named clients and the `access` event

A dial or another appliance opens the stream as `?client=dial:<id>` or
`?client=peer:<id>`, where `<id>` is 20 lowercase hex characters. A
malformed name is refused with HTTP 400 and `invalid_client`. Such a stream
also gets an `access` event, straight after `retry:` and again whenever the
answer changes:

```
event: access
data: {"client":"dial:0123456789abcdef0123","role":"playback","reason":null}
```

| `role` | `reason` | Meaning |
|---|---|---|
| `playback` | `null` | The client may send the playback intents. |
| `none` | `unconfigured` | The appliance is not set up yet. |
| `none` | `dial_not_authorized` | A dial that has not been authorised in Setup. |
| `none` | `auth_unavailable` | The list of authorised dials could not be read. Asked again shortly. |
| `none` | `control_disabled` | Another appliance, and this one is not set to be controlled by others. |

A stream that is refused is not closed. It still carries the state, which is
how an unauthorised dial can say so on its screen.

---

## Intents: `POST /api/v1/intents/<name>`

```json
{"args": {"level": 40}, "client": "dial:0123456789abcdef0123", "protocol": 4}
```

The body is a JSON object sent as `application/json`, at most 64KiB.
`args` is an object (it may be left out for an intent with no arguments).
`client` and `protocol` are for a dial or another appliance. A page of the
web UI sends neither and sends its CSRF token in the `X-CSRF-Token` header.

Only the intents listed below can be reached here: the rows that the intent
table marks as exposed. The path inside the process is on
[the coordinator](architecture/autostream.md), and the control flow from end to
end on [How audio and control move](architecture/flows.md).

The reply is HTTP 200 with:

```json
{"ok": true, "error": null, "version": 4813, "boot": "3f9a0c1d2e4b5a69", "result": {}}
```

`version` is the state version after the change, so a client can wait for an
event at that version to see the effect. When `error` is `rate_limited`,
`retry_after_s` is also copied to the top level.

An intent may be answered before the player has finished. The speaker rows
wait up to three seconds for the player's verdict; a refusal that comes
later, such as a speaker asking for a PIN, appears in the `outputs` part
(its `availability` and `start_failure` fields) rather than in the reply.

### The intents

| Intent | Role needed | Arguments | Example `args` |
|---|---|---|---|
| `outputs.set` | playback | `id`, `selected`; optional `name`, `volume` | `{"id": "123456", "selected": true}` |
| `output.pin.submit` | playback | `id`, `pin` (4 to 8 digits); optional `selected`, `name`, `volume` | `{"id": "123456", "pin": "1234", "selected": true}` |
| `outputs.want_default` | playback | `wanted`; optional `id` | `{"wanted": true}` |
| `outputs.save_default` | playback | none | `{}` |
| `outputs.resume` | playback | `id` | `{"id": "123456"}` |
| `volume.step` | playback | `delta`, -100 to 100 | `{"delta": -5}` |
| `volume.set` | playback | `level`, 0 to 100 | `{"level": 40}` |
| `mute.set` | playback | `action`: `mute` or `restore` | `{"action": "mute"}` |
| `output.eq.set` | playback | `fields`: a list of `[name, value]` pairs | `{"fields": [["peq1_db", 3], ["peq2_db", -2]]}` |
| `output.eq.reset` | playback | none | `{}` |
| `repeat.arm` | playback | `armed` | `{"armed": true}` |
| `repeat.transport` | playback | `action`: `stop` | `{"action": "stop"}` |
| `repeat.seek` | playback | `position`, in seconds | `{"position": 90}` |
| `dials.authorize` | admin | `uuid`, `name` | `{"uuid": "0123456789abcdef0123", "name": "Kitchen"}` |
| `dials.revoke` | admin | `uuid` | `{"uuid": "0123456789abcdef0123"}` |
| `output.pairing.forget` | admin | `id` | `{"id": "123456"}` |

In `output.eq.set`, a single pair may name `gain_db`, `peq1_db` to `peq6_db`, or
`auto_trim_enabled`. Several pairs in one call may name only the six bands. Gains
are in dB and are clamped to -12 to 12.

Any other name is answered `unknown_intent`. The list is also in
`core/autostream_protocol.py` as `EXPOSED_INTENTS`. The speaker rows fill in
what a client may not choose: a client that sends `offset_ms` or `mode` with
a speaker intent, or `default_level` with a volume intent, is answered
`invalid_args`.

`repeat.seek` is limited to one a second across the appliance, whoever asks,
because scrubbing on a speaker
also sends seeks, and they share the limit.

`volume.set` takes `level` from 0 to 100 and scales the selected speakers in
proportion; a level outside that range is `invalid_level`.

`outputs.save_default` takes no arguments. It makes the speakers that are
playing now the Auto-Start set, in the order of the `outputs` part, each at
its unmuted level, or at the start volume if that level is 0. A
speaker waiting for a PIN is not saved. The reply's `result` is
`{"ok": true, "members": [{"id": "...", "name": "...", "volume": 30}]}`. It is
refused `nothing_selected` when no speaker is playing, and
`settings_unavailable` when the appliance cannot store the change. Once saved,
`default_matches` is `true` until the selection changes.

`outputs.want_default` takes `wanted` and, optionally, `id`, the card of a
member the player does not have at the moment (`placeholder` in
`default_members`). It asks for that member to be started when it appears, or
not. Without `id` it applies to the first such card.

`outputs.resume` takes `id`, a speaker that is `held`. The appliance ends the
hold and the speaker plays again from the live position; the speakers its
Pause muted are unmuted, as for its own Play. A speaker that is not held is
left as it is and the reply is ok. It is refused `unknown_output` for an
unknown speaker and `not_selected` for one that is off.

`output.pairing.forget` takes `id`, a speaker the appliance lists. It clears
the pairing the player holds for that speaker, so the next start asks for a
PIN again. It is refused `unknown_output` for a speaker the appliance does not
list or that is offline, and `config_error` when the appliance cannot read its
own settings.

### Who is asking

| Caller | Identified by | Role |
|---|---|---|
| A browser | Its session cookie. | `admin` when signed in or when no PIN is set, otherwise `playback`. |
| A dial | `client: "dial:<id>"` | `playback` when authorised in Setup. |
| Another appliance | `client: "peer:<id>"` | `playback` when this appliance allows control by others. |

A request that names a client must not also carry a session cookie, and a
browser that names a `client` is refused `invalid_client`. A caller without the
role an intent needs is refused `admin_required`. The full model, with the login
and CSRF checks, is on [Security](architecture/security.md).

### Refusal names

The reply's `error` is one of the names an intent itself returns (for
example `nothing_selected` and `settings_unavailable` from
`outputs.save_default`), or one of these from the protocol layer: `not_allowed`, `admin_required`,
`unconfigured`, `dial_not_authorized`, `auth_unavailable`, `control_disabled`,
`protocol_mismatch`, `unknown_intent`, `invalid_args`, `invalid_level`,
`rate_limited`.

Some failures are not a 200 reply, because the request never became an
intent: `400 invalid_json`, `400 invalid_client`, `400 unknown_part`,
`403 cross_origin`, `403 csrf_stale` and `413 body_too_large`. Errors that are not a 200 reply are
reported as described in the [API error contract](API-ERROR-CONTRACT.md).

While the appliance is not set up, every intent is answered `unconfigured`.

---

## Rules that bind it

| Rule | Why |
|---|---|
| One protocol for every client; no routes for one kind of screen. | Client logic is written once, and a dial is one engine with several views. See [Lasting decisions](architecture/decisions.md). |
| State is pushed by events; a client never polls for changes while its stream is up. | Low background load on the appliance and on battery-powered phones. |
| Every change is an intent through one table. | One checked path, one log line, one reply with the version. |
| mDNS announces presence only. | One source for each fact; records never go stale. |
| No mixed versions before 1.0. | The protocol stays free to change; a mismatch is shown, not bridged. |

---

## Where the code is

| File | Role |
|---|---|
| `core/autostream_protocol.py` | `PROTOCOL`, `EXPOSED_INTENTS` |
| `core/webui/protocol/state.py`, `stream.py`, `intents.py`, `hub.py` | The state route, the change stream, the intent route and the stream hub (`parse_since`, `changed_parts`, `HEARTBEAT_S`, `COALESCE_S`, `MAX_AGE_S`, `MAX_STREAMS`, `Access`) |
| `core/webui/protocol/caller.py` | `identify`: who is asking |
| `core/autostream_intents/table.py` | The intent table |
| `core/webui/routes.py` | Routing |
| `core/webui/peer/relay.py` | The same three routes for [another appliance](APPLIANCE-FEDERATION.md#the-relay-routes) |
| `core/autostream_peer_client.py`, `core/autostream_warnings.py` | The peer client and the "needs updating" warning |
| `core/track_id/models.py` | `TrackIdentificationSnapshot`, state constants, `state_status_text()` |
| `core/autostream_audio_monitor.py` | `AudioMonitor` attempt scheduling (`_schedule_track_id_attempt()`, `maybe_trigger_track_identification()`, `_ti_worker()`), `get_active_track_identification_snapshot()` |
| [ADDING-TRACK-ID-PROVIDER.md](ADDING-TRACK-ID-PROVIDER.md) | How to add a provider |
