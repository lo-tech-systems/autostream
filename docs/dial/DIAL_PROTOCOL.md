# autostream dial protocol

This document describes how autostream dial devices relate to autostream appliances.
Every appliance and dial must be on the
[same release](../SYSTEM-MAINTENANCE.md#keeping-everything-on-the-same-release).

## 1. The dial as a protocol client

A dial is a client of the appliance's client protocol, on the same footing as the
browser. For each appliance it sees, it opens one connection to that appliance's
`/api/v1/state` and `/api/v1/events`, keeps the state it receives, and sends its commands
as intents on `/api/v1/intents/<name>`. The client protocol, its parts, its change events,
its errors and its access rules are defined by the
[client protocol](../CLIENT-PROTOCOL.md), not here.

- **Identity.** A dial identifies itself as `dial:<id>` (`<id>` is its 20-character lowercase
  hex identity, the `id` of [section 2](#2-mdns-service-types)), with the `playback` role. The
  appliance decides whether that identity may control it (the Setup page's authorise and
  revoke), and reports the result to the dial in the `access` event on its stream.
- **Protocol number.** The dial advertises the protocol number it speaks as `proto`; an
  appliance advertises its own the same way. A dial whose number is lower than the
  appliance's, or that advertises none, is flagged for updating on the Setup page and in
  the appliance warnings. The appliance also refuses requests that carry any
  [different number](../CLIENT-PROTOCOL.md#the-protocol-number). Neither side reads any
  other protocol key.
- **No other appliance routes.** A dial sends nothing to an appliance except through the
  client protocol, and learns of every change from its open event stream. The appliance calls
  the dial only through the [management proxy](#3-main-appliance-dial-management-proxy), on
  behalf of a person in Setup, whose dial card uses the
  [dial's own HTTP API](#4-dial-http-api-port-7842).

The dial's own loopback-only services (the poll of its local Wi-Fi watcher at
`127.0.0.1:9080/network_status`, the offline-recovery CGI `POST 127.0.0.1/offline/reboot`
used by the Restart action, and the HD page's API on its loopback address) are dial-local
and are described in [Dial screens](../architecture/dial-screens.md) and
[The dial](../architecture/dial.md). The only HD setting that appears
here is `hd_dev_access` ([section 4](#4-dial-http-api-port-7842)).

---

## 2. mDNS service types

### `_autostream._tcp`: autostream appliance

Announced by an appliance continuously, port 80. Its TXT fields are `id`, `version`,
`control` and `proto`. A dial finds appliances by browsing this one type.

### `_autostream-dial._tcp`: dial device, always on

Announced continuously by a dial device, port **7842** (dial HTTP server).

| TXT field | Value | Meaning |
|---|---|---|
| `id` | 20-char hex | Stable dial identity (used for authorization). A factory reset gives the dial a new one |
| `name` | string | Human-readable display name |
| `version` | e.g. `1.0.0` | Installed dial firmware version |
| `pin_recovery` | `1` | PIN recovery window active (10-minute window only) |
| `dial_sdmon` | `v1` | The dial exposes `GET`/`POST /sdcard-health` ([section 4](#4-dial-http-api-port-7842)) and can run the guarded SD card health probe |
| `proto` | integer | The client protocol number the dial speaks |

**Name constraints:** dial names are restricted to printable ASCII (0x20-0x7e) excluding `;`
(avahi field separator) and `|` (config delimiter). Names containing these characters are
rejected by `autostream_admin update-dial-service`.

---

## 3. Main-appliance dial management proxy

The main autostream appliance exposes dial management routes under `/api/dial/`
(`authorize`, `revoke`, `configure`, `update/*`, `screen/*`, `location*`, `sdcard-health*`,
`pin_recovery/*` and `recovery/*`) that are proxied to the individual dial's HTTP API
(port 7842). They serve the browser's Setup page; the dial itself does not call them.
A dial's own settings (name, screen, PIN, updates, location, PIN recovery) live on the
dial's HTTP API, and the owner reaches them through these routes, behind the appliance
login. The request goes to the address the dial announced by mDNS.

Forwarding is narrow. Each route forwards only the fields it needs, with a short timeout
(4 s; 20 s to start an update and 25 s to change the location), refuses redirects and caps
the size of the answer (64KiB, or 2MiB for the screen image). Authorising or revoking a
dial is not forwarded: it goes through the `dials.authorize` and `dials.revoke` intents,
written by the appliance's state module.
`POST /api/dial/screen/level` is sent several times a second while a slider moves;
the appliance logs its access lines at debug level.

### Errors

The proxy returns the dial's own HTTP status, except that nginx on the appliance intercepts
`404`, `502`, `503` and `504`, so those arrive as HTTP `200` with `ok: false`, `error` and
`error_status`; a client must read the body, not only the status. The shape and the proxy's
error identifiers are in the
[API error contract](../API-ERROR-CONTRACT.md#7-dial-proxy-error-identifiers).

### Recovery arm/disarm endpoints

`POST /api/dial/recovery/arm` and `POST /api/dial/recovery/disarm` proxy to the dial's
`POST /recovery/arm` and `POST /recovery/disarm` respectively (see [section 4](#4-dial-http-api-port-7842)). These are
browser dial-management routes: the main appliance
requires its own authenticated session before proxying the request: the same
`require_authenticated_if_pin_enabled` gate applied to `/api/dial/configure` and the other
dial-management routes. The dial itself does not check a PIN on either endpoint; session
authentication on the appliance side is what stands in for it. See **`POST /recovery/arm`**
under [section 4](#4-dial-http-api-port-7842) for why.

### Firmware update endpoint

`POST /api/dial/update/<uuid>` proxies to the dial's `POST /update`. The browser sends the
dial's PIN as `current_pin` when the dial has one, and the proxy forwards that field and
nothing else; the dial's `403 wrong_pin`, `429` and `409` refusals pass through natively.

### Location endpoint

`POST /api/dial/location` proxies to the dial's `POST /location` and waits up to 25 s
(the dial's helper run is bounded at 20 s). The proxy forwards `place`, `force_wifi`
and `current_pin` only. `POST /api/dial/location-ack` is not proxied: the appliance
keeps, per authorised dial, the pair of locations a person chose to leave different,
so the Dials page does not ask again until either changes.

---

## 4. Dial HTTP API (port 7842)

### `POST /configure`

All fields optional. PIN required to change `name`, `step_percent`, `new_pin`,
`auto_update`, `update_channel`, or `hd_dev_access` if a PIN is set.

`hd_dev_access` is a strict JSON boolean (anything else is `400 invalid_hd_dev_access`).
It switches on the development listener of the HD page, which authenticates with the PIN,
so it cannot be enabled while no PIN is set: that request is `400 pin_required`. Posting
`new_pin` with an empty string, which clears the PIN, also switches it off.

`new_pin` is exactly 4 digits (`"1234"`), or an empty string to clear the PIN. Anything
else is `400 invalid_new_pin`. A stored PIN longer than 4 digits still works as
`current_pin` until it is changed; the dial's own keypad cannot type one, so it asks for the
PIN to be changed in the web UI.

`current_pin` is the dial's PIN, or its factory PIN during the first 30 minutes after the
dial boots (see **Factory PIN** below). Either way the same attempt counting and back-off
apply.

PIN recovery completion: include `"pin_recovery": true` with `"new_pin"` to complete recovery
without knowing the current PIN (window must be active and volume confirmed). The `new_pin`
follows the same 4-digit rule; a missing or malformed one is `400
new_pin_required_for_recovery`.

```json
{"pin_recovery": true, "new_pin": "4821"}
```

### Factory PIN

The dial installer can write a factory PIN to the boot partition (`/boot/firmware/pin.txt`,
or `/boot/pin.txt`), as the appliance installer does: it asks for one at install time
(exactly 4 digits, Enter skips), or takes `PIN=1234` on the command line. An update leaves
the file as it is unless `PIN=` is given. No file means no factory PIN.

The file is read at every check. Its PIN is accepted in place of the dial's PIN, as
`current_pin` here and on the dial's own keypad, only while the dial has been up for less
than 30 minutes, and never when the uptime cannot be read. A forgotten PIN can therefore be
replaced by restarting the dial and using the factory PIN within that time. An accepted
factory PIN is logged with the uptime, never the PIN.

### `GET /configure`

Returns current dial settings.

**Response:**
```json
{"step_percent": 2, "pin_set": true, "name": "My Dial", "version": "1.0.0", "auto_update": false, "update_channel": "stable", "can_confirm_presence": true, "hd_dev_access": false}
```

| Field | Type | Notes |
|---|---|---|
| `update_channel` | string | `"stable"` or `"dev"`. `stable` considers only full GitHub releases; `dev` considers the most recent release including pre-releases. PIN-gated when set via `POST /configure` (same protection as `name`, `step_percent`, `auto_update`). |
| `can_confirm_presence` | bool | Runtime truth, not config: `true` only if this dial actually constructed at least one input capable of confirming presence for PIN recovery: a working rotary encoder, a working button, or a running touch stack. `false` covers every other case, including a configured touch panel whose driver failed to construct at startup. Set once at startup after input construction finishes; a dial polled before that finishes reports `false`. |
| `hd_dev_access` | bool | Whether the HD page is also served on a LAN development listener. Off by default. PIN-gated when set via `POST /configure`, and refused while no PIN is set. |

### `GET /recovery_status`

Returns 404 if no PIN recovery window is active; the body still carries
`can_confirm_presence` so a client can distinguish "no window is open" from
"this dial could never confirm presence even if a window were open":
```json
{"active": false, "can_confirm_presence": true}
```

While a window is active, `200` is returned with the full state:
```json
{"active": true, "volume_confirmed": false, "recovery_remaining_ms": 583201, "can_confirm_presence": true}
```

| Field | Type | Notes |
|---|---|---|
| `volume_confirmed` | bool | Historical field name: it means presence confirmed. Set `true` by any deliberate physical input on the dial: a touch anywhere on the panel, a physical button press, or the rotary encoder turned in either direction. Once set, stays `true` for the rest of the window. |
| `recovery_remaining_ms` | int | Milliseconds left in the 10-minute recovery window, clamped at 0. `0` whenever no window is active. Lets a client show a countdown and detect expiry without polling `active` alone. |
| `can_confirm_presence` | bool | Same runtime-truth field documented under `GET /configure` above. |

### `POST /recovery/arm`

Writes a PIN-recovery request marker to persistent storage. Writing the marker does not by
itself open a recovery window: it only records that recovery has been requested. See
**Recovery arming** below for how a request is turned into an active window.

**No PIN required.** The PIN is what the caller has lost, so requiring it to reach the
endpoint that recovers it would be circular. Authority instead comes from the caller being
authenticated to the main appliance: the appliance only proxies this request (via `POST
/api/dial/recovery/arm`, see [section 3](#3-main-appliance-dial-management-proxy)) after checking its own session, and completing
recovery still requires physical presence at the dial afterwards (see **Recovery arming**).

**Request body:** none required; any body is ignored.

**Response (200):**
```json
{"ok": true}
```

Always `200 {"ok": true}`, including when the marker could not be written (for example,
read-only storage). That failure is logged on the dial, not surfaced to the caller as an
error: arming is best-effort and idempotently re-triable.

### `POST /recovery/disarm`

Deletes the PIN-recovery request marker written by `POST /recovery/arm` above, withdrawing
a request that has not yet been consumed. Called by the main appliance's proxy at `POST
/api/dial/recovery/disarm` under the same session-authentication rule as `POST
/recovery/arm`. **No PIN required**, for the same reason as `POST /recovery/arm`.

If a recovery window is already active (the request was already consumed at a prior
startup), disarming does not close that window: the window runs its own independent
10-minute course once opened; see **Recovery arming** below.

**Request body:** none required; any body is ignored.

**Response (200):**
```json
{"ok": true}
```

Same best-effort semantics as `POST /recovery/arm`: a failure to remove the marker is
logged, not surfaced as an error.

### Recovery arming

A PIN-recovery request written by `POST /recovery/arm` does not open a recovery window by
itself. The window opens only the next time the dial process starts, and only when **both**
of the following are true at that startup:

1. **An explicit request is pending**: the request marker written by `POST /recovery/arm`
   is present and has not since been disarmed.
2. **The device was genuinely power-cycled**, not merely restarted. The dial writes a
   marker file when it starts and deletes it as part of a clean shutdown; the marker
   surviving to the next startup means the previous stop did not go through the clean-
   shutdown path, most likely a power loss, or the process being killed outright. An
   ordinary `systemctl restart`, a `reboot` command, or the self-restart the dial fires
   after a firmware update or a `touch_type` change (see `POST /screen/settings`) all go
   through clean shutdown, so **none of these arm recovery** even with a request pending.

Neither condition alone is enough: a survived marker with no pending request is just an
ordinary power cycle nobody asked for, and a pending request with a clean-shutdown marker
means a restart happened before the device was ever power-cycled, so the request must stay
armed for a real power cycle later, not fire on that restart. The request marker is
consumed (deleted) only in the startup where both conditions were checked together; an
unrelated clean restart between arming and power-cycling leaves the request intact for the
power cycle that eventually follows.

**Request expiry.** A pending request older than 30 minutes (measured from when `POST
/recovery/arm` wrote the marker) is not honoured. This hardware has no RTC, so the age
comparison only runs once the system clock reports itself synchronised; if synchronisation
never completes, the request is honoured anyway and the skipped age check is logged: a
dial with broken time sync and a lost PIN would otherwise be permanently unrecoverable.

This 30-minute request-expiry window is separate from, and precedes, the 10-minute
**recovery window** described under `GET /recovery_status` above: the
30-minute window bounds the time between requesting recovery and actually power-cycling the
device; the 10-minute window starts only once the device has restarted with recovery armed,
and bounds the time available to confirm presence and set a new PIN.

A request found on a dial with no PIN configured is still consumed (deleted) at startup,
but never arms anything: there is nothing to recover.

### `POST /update`

Triggers a firmware update. When the dial has a PIN set, the body must carry it:
```json
{"current_pin": "1234"}
```

With no PIN set the route is open and any body (or none) is accepted. Returns once the
updater run is scheduled:
```json
{"ok": true}
```

**Refusals:**

| Status | Body | Meaning |
|---|---|---|
| `403` | `{"ok": false, "error": "wrong_pin"}` | A PIN is set and `current_pin` is missing or wrong |
| `429` | `{"ok": false, "error": "too_many_attempts"}` | Too many wrong PINs from this address; `Retry-After` gives the wait. The same per-address back-off as `POST /configure` and `POST /screen/settings` |
| `409` | `{"ok": false, "error": "in_progress"}` | The dial's update result record says an update is running |
| `409` | `{"ok": false, "error": "cooldown"}` | An update was started within the last 2 minutes |
| `200` | `{"ok": false, "error": "scheduler_failed"}` | The admin command that schedules the updater run could not be started; the update itself has not been attempted, and a retry is not held back by the cooldown |

The dial's own screens start an update through the same gate, so a start from any of them
counts toward the cooldown.

### `GET /update/status`

```json
{
  "state": "running",
  "version": "0.6.0",
  "percent": 45,
  "message": "Installing Python packages...",
  "phase": "python",
  "tag": "0.7.0",
  "previous_tag": "0.6.0",
  "attempt": 1,
  "max_attempts": 4,
  "rolled_back": false,
  "last_run_at": "2025-01-15T14:30:00+00:00"
}
```

`state` is one of `"idle"`, `"running"`, `"complete"`, `"failed"`. `version` is the version
of the software that is running now, so during an update it stays at the old version until the
dial has restarted into the new one. The other fields describe the most recent update run
and come from the dial's update result record:

| Field | Type | Notes |
|---|---|---|
| `percent` | int | Progress, 0 to 100. Moves forward as the update passes through its phases |
| `message` | string | A human-readable status line, for example `Downloading 0.7.0...` or `Update to 0.7.0 failed: restored 0.6.0` |
| `phase` | string | Where the update is up to; see the phase names below. Empty when no update has run |
| `tag` | string | The release being installed (or that was installed) |
| `previous_tag` | string | The release that was installed before the update started |
| `attempt` | int | The attempt number, 1 for a first run. It goes up each time an interrupted update is retried at boot |
| `max_attempts` | int | The most attempts an update gets, currently 4 (the first run and three retries) |
| `rolled_back` | bool | `true` only when a new version was installed, failed its check after the restart, and the previous version was put back |
| `last_run_at` | string | When the most recent update run started or last changed state, as an ISO 8601 UTC timestamp; empty when no update has run |
| `backlight` | string | Optional. How the small dial's backlight is driven (the same value as `runtime.backlight` in `GET /screen/settings`); the update's health check reads it. Absent when the display reports none |
| `backlight_reason` | string | Optional. Why, as `runtime.backlight_reason`. An update whose new software reports `unavailable` with `open_failed`, `export_failed` or `export_timeout` fails its health check and is rolled back |

Fields a record does not hold take neutral values (empty string, `0`, `false`), so an
update that has never run still gives a well-formed reply.

Phase names, in the order a normal update passes through them:

| `phase` | Meaning |
|---|---|
| `download` | Fetching the release (also shown while an interrupted update is being retried) |
| `prepare` | Checking the system and getting ready |
| `packages` | Upgrading operating-system packages and installing the packages the dial needs |
| `python` | Building the Python environment for the new version |
| `files` | Copying the new software into a holding area beside the live copy |
| `configure` | Updating services and configuration files, after saving copies of the old ones |
| `staged` | Everything is ready to be switched in at the next start |
| `reboot` | The dial is about to restart |
| `verify` | The dial has restarted into the new version and is checking that it works |
| `done` | The new version passed its check |
| `failed` | The update stopped and the previous version is still installed |
| `rolled_back` | The new version failed its check and the previous version was restored |

While the dial restarts (around the `reboot` and `verify` phases) requests to this route can
fail; a client should keep polling. Through the appliance's
proxy the reply is passed on unchanged, and a restarting dial appears as offline. See
[System Maintenance](SYSTEM-MAINTENANCE.md#firmware-updates) for what each phase does.

### `GET /update/check` and `POST /update/check`

Reports whether a newer release is published on the dial's configured `update_channel`,
without staging or applying anything. The two methods are the same route. A GET carries no
body, so it serves a dial with no PIN set; when a PIN is set, use the POST with the PIN in
the body:
```json
{"current_pin": "1234"}
```

A missing or wrong PIN is `403 {"ok": false, "error": "wrong_pin"}`, and repeated wrong PINs
are `429 too_many_attempts` with `Retry-After`, the same back-off as `POST /update`. With no
PIN set both methods are open.

The reply is the dial's held result, never a fresh look-up on the request: the dial runs
`autostream_dial_updater check` (a GitHub look-up) in the background, one at a time, only
when the held result is older than 5 minutes (1 minute after a failed check), and answers
at once. A client that is told `checking` asks again a few seconds later.

**Response (a result is held):**
```json
{
  "ok": true,
  "state": "available",
  "installed": "1.0.0",
  "candidate": "1.1.0",
  "update_available": true,
  "channel": "stable"
}
```

| Field | Type | Notes |
|---|---|---|
| `state` | string | `"available"` or `"up_to_date"` |
| `installed` | string | Currently installed version, or `"unknown"` if it could not be determined |
| `candidate` | string | Latest release tag on the configured channel, or `"unknown"` if none was found |
| `update_available` | bool | `true` if `candidate` is newer than `installed` |
| `channel` | string | The channel the check was performed against (`"stable"` or `"dev"`) |

Release notes are not part of the reply.

**No result yet (200 body):**
```json
{"ok": false, "state": "checking", "error": "checking"}
```

**Failure response (200 body):**
```json
{"ok": false, "state": "failed", "error": "check_failed"}
```

Returned when the last check could not reach GitHub, the updater command failed to run, or
its output could not be read.

---

### `GET /screen/settings`

Returns the dial-owned effective screen settings, the catalogue of display profiles this
dial firmware supports, and current runtime status. Screen settings are owned and
persisted by the dial; the main appliance never stores a copy and always reads current
values from this endpoint. It never returns secrets or provider artwork URLs.

```json
{
  "ok": true,
  "screen": {
    "fitted": false,
    "rotate": false,
    "screen_type": "st7735s_160x128",
    "screen_layout": "tiny",
    "spi_speed": "standard",
    "bgr": false,
    "touch_type": "none",
    "always_show_controls": false,
    "volume_scope": "current",
    "mute_scope": "current",
    "poll_interval_s": 6,
    "sleep_after_s": 300,
    "brightness": 80,
    "panel_power_off": false,
    "list_scroll_rows": 1,
    "list_background_dim": 50,
    "list_card_transparency": 69,
    "when_idle": "sleep",
    "sleep_hours": false,
    "sleep_start": "22:00",
    "sleep_end": "06:00",
    "brightness_evening": 30,
    "brightness_night": 0,
    "surface": "spi"
  },
  "supported": [
    {"key": "st7735s_160x128", "text": "ST7735S (128x160)", "layouts": [{"key": "tiny", "text": "Tiny"}], "default_layout": "tiny",
     "spi_speeds": [{"key": "standard", "text": "Standard"}]},
    {"key": "st7735s_128x128", "text": "ST7735S (128x128)", "layouts": [{"key": "tiny", "text": "Tiny"}], "default_layout": "tiny",
     "spi_speeds": [{"key": "standard", "text": "Standard"}]},
    {"key": "st7789_240x240", "text": "ST7789 (240x240)", "layouts": [{"key": "tiny", "text": "Tiny"}], "default_layout": "tiny",
     "spi_speeds": [{"key": "standard", "text": "Standard"}]},
    {"key": "st7789_320x240", "text": "ST7789 (240x320)",
     "layouts": [{"key": "tiny", "text": "Tiny"}, {"key": "small", "text": "Small"}, {"key": "medium", "text": "Medium"}, {"key": "large", "text": "Large"}],
     "default_layout": "medium",
     "spi_speeds": [{"key": "standard", "text": "Standard"}]},
    {"key": "ili9341_320x240", "text": "ILI9341 (320x240)",
     "layouts": [{"key": "tiny", "text": "Tiny"}, {"key": "small", "text": "Small"}, {"key": "medium", "text": "Medium"}, {"key": "large", "text": "Large"}],
     "default_layout": "medium",
     "spi_speeds": [{"key": "standard", "text": "Standard"}, {"key": "fast", "text": "Fast (50 MHz)"}, {"key": "faster", "text": "Faster (66.7 MHz)"}]},
    {"key": "hd_kiosk", "text": "HD touchscreen (HDMI or DSI, kiosk browser)", "layouts": [], "default_layout": null, "spi_speeds": []}
  ],
  "supported_touch": [
    {"key": "none", "text": "None"},
    {"key": "xpt2046", "text": "Resistive (XPT2046/HR2046)"},
    {"key": "ft6206", "text": "Capacitive (FT6206/FT6236)"}
  ],
  "runtime": {
    "fitted": false,
    "rotate": false,
    "screen_type": "st7735s_160x128",
    "bgr": false,
    "touch_type": "none",
    "always_show_controls": false,
    "active": false,
    "backend": "noop",
    "backend_loaded": false,
    "showing": "noop",
    "last_error": "",
    "last_error_at": null,
    "display_sleeping": false,
    "display_idle_seconds": 0,
    "backlight": "none",
    "backlight_reason": "",
    "screen": "awake",
    "period": "day",
    "active_level": "day"
  },
  "scope": {
    "volume": "all",
    "mute": "all"
  },
  "location": {
    "zone": "Europe/London",
    "user_set": true,
    "name": "Reading",
    "region": "England",
    "country": "GB",
    "label": "Reading, England, GB",
    "wifi_country": null
  }
}
```

#### Screen settings

These are the fields of the `screen` object. "Default" is the value on a dial that has never
had the field set. "If omitted" says what a `POST /screen/settings` that leaves the field out
does: **keeps** the stored value, or **resets** it to the default.

| Field | Type and allowed values | Default | If omitted | Applies | Gate |
|---|---|---|---|---|---|
| `fitted` | boolean | `false` | required | live | none |
| `rotate` | boolean; `true` turns the display 180 degrees | `false` | resets | live | none |
| `screen_type` | a profile key from `supported` | the dial's default profile | resets | live | `supported` |
| `bgr` | boolean, swaps the colour order | `false` | resets | live | `supported` |
| `touch_type` | a key from `supported_touch` | `"none"` (touch off) | resets | after a restart | `supported_touch` |
| `always_show_controls` | boolean; keeps the now-playing and volume overlay visible, not only on a touch | `false` | resets | live | none |
| `screen_layout` | a key from the type's `layouts`, or `null` | the type's `default_layout` | resets | live | key present |
| `spi_speed` | a key from the type's `spi_speeds`, or `null` | `"standard"` | resets | live | key present |
| `volume_scope` | `"current"` (the bound appliance) or `"all"` (every playing appliance), for a volume twist | `"current"` | resets | live | both scope keys present |
| `mute_scope` | the same, for a mute push | `"current"` | resets | live | both scope keys present |
| `poll_interval_s` | whole number `2` to `6` | `6` | keeps | stored and reported; the dial does not use it, because it follows event streams | none |
| `sleep_after_s` | `0` (never), `60`, `300` or `900` idle seconds before the screen goes idle | `300` | keeps | live, on every surface | none |
| `brightness` | `5` to `100`, the Day level (perceived percentage) | `80` | keeps | live, on every surface | none |
| `when_idle` | `"sleep"` (dark) or `"clock"` (24-hour clock; dark until network time has synced) | `"sleep"` | keeps | live | `when_idle` present |
| `sleep_hours` | boolean | `false` | keeps | live | `when_idle` present |
| `sleep_start`, `sleep_end` | local 24-hour `"HH:MM"`, may wrap midnight; equal times mean no sleep hours | `"22:00"`, `"06:00"` | keeps | live | `when_idle` present |
| `brightness_evening` | `5` to `100`, used from sunset to sunrise, and while awake in sleep hours | `30` | keeps | live | `when_idle` present |
| `brightness_night` | `0` to `100`, the clock's level in sleep hours; `0` turns the screen off then | `0` | keeps | live | `when_idle` present |
| `panel_power_off` | boolean, see below | `false` | keeps | live, also while asleep | none |
| `list_scroll_rows` | `1` to `4` rows per up or down tap, on a screen with round buttons (the 2.8 inch panel); other screens move a page | `1` | keeps | from the next tap | none |
| `list_background_dim` | `0` to `90` percent darkening of the artwork behind a list, a speaker's page and the bass and treble page (round-button screens) | `50` | keeps | live | none |
| `list_card_transparency` | `0` (solid) to `100` percent of that artwork showing through a list's card | `69` | keeps | live | none |
| `surface` | `"spi"` (a panel the dial drives) or `"kiosk"` (an HD screen showing a page the dial serves, profile `hd_kiosk`) | from the profile | report only | | none |

- `screen_layout` and `spi_speed`: on a `screen_type` that offers choices, the reply holds the
  one in force, never `null`. A type that offers none (the HD kiosk draws its own page and has
  no SPI clock) reports `null` and accepts only `null`.
- `panel_power_off`: whether an HD screen's HDMI panel is also powered down over its control
  channel while asleep. With `false` a sleeping panel is dimmed to its minimum and left
  powered. It is off by default because some panels are left with image retention after being
  powered down. Only a dial whose `screen.surface` is `"kiosk"` acts on it, and an appliance
  sends it only to such a dial.
- `surface`: a `screen` object posted back with `surface` in it is accepted and the value is
  ignored. A kiosk dial has no frame, so `GET /screen/image` answers `404` and
  `runtime.backend` is `noop`.
- Sleep hours are the Night period.

#### Other reply fields

| Field | Type | Notes |
|---|---|---|
| `location` | object | The dial's location, read from its time zone and its chosen place.  Readable without a PIN: it names the town (no coordinates) |
| `location.zone` | string | The time zone in force, for example `"Europe/London"` |
| `location.user_set` | bool | `true` when a place was chosen; `false` when the values come from the time zone alone |
| `location.name`, `location.region`, `location.country` | string | The chosen place (`country` a two-letter code); without a chosen place, `name` is the zone's main city and `region` and `country` are `""` |
| `location.label` | string | For display: `"Reading, England, GB"`, or `"London (from time zone)"` without a chosen place |
| `location.wifi_country` | object\|null | The dial's last read of its Wi-Fi watcher's `regulatory` block, or `null`. It is the watcher's own text, passed through unchanged (it can include the last request's id and reason); a client shows any of it as text only, never as markup |
| `scope.volume`, `scope.mute` | string | The EFFECTIVE values: the stored `screen.volume_scope`/`screen.mute_scope` while `screen.fitted` is true, otherwise always `"all"`: a dial with no screen (or one too small to select an appliance) cannot choose which appliance to address. Informational only; a client never sends either back |
| `supported` | array | Catalogue of display profiles this dial firmware supports, as `[{"key", "text", "layouts", "default_layout"}, ...]`; see **Supported profiles** below |
| `supported_touch` | array | Catalogue of touch controllers this dial firmware supports, as `[{"key", "text"}, ...]`. **This is a separate capability from `supported`**; see **Capability gates** below |
| `runtime.fitted` | bool | Effective fitted flag currently applied by the display manager |
| `runtime.rotate` | bool | Effective rotation flag currently applied by the display manager |
| `runtime.screen_type` | string | The **active** display profile key; see **Configured vs. active** below |
| `runtime.bgr` | bool | The **active** colour-order swap setting; see **Configured vs. active** below |
| `runtime.always_show_controls` | bool | The **active** "always show controls" setting; applies live, so this always matches `screen.always_show_controls` |
| `runtime.touch_type` | string | What the touch stack **actually did at startup**, set once after touch construction finishes. One of: the constructed controller key (e.g. `"xpt2046"`) when touch was built and started; `"none"` when touch was deliberately not built (disabled by config, or no screen fitted); `"failed"` when construction was attempted and raised. Polled before startup construction finishes, it reads `""`, the same early-poll caveat as `can_confirm_presence` under `GET /configure`. This is distinct from `screen.touch_type` (the persisted configuration), which changes the instant a `POST /screen/settings` saves it even though the running process has not restarted to pick it up yet |
| `runtime.active` | bool | `true` when a non-no-op display path is open |
| `runtime.backend` | string | Name of the currently active driver (e.g. `noop`, `adafruit_st7735s`) |
| `runtime.backend_loaded` | bool | `true` once backend imports and hardware open succeeded |
| `runtime.showing` | string | One of `logo`, `artwork`, `noop`, `clock` (the idle clock is up), `sleeping` (dark) or `waking` (between idle and the next frame) |
| `runtime.last_error` | string | Last non-fatal display/fetch/render error identifier, or `""` |
| `runtime.last_error_at` | number\|null | Unix timestamp for `last_error`, or `null` |
| `runtime.display_sleeping` | bool | `true` while the panel is idle: showing the clock or dark |
| `runtime.display_idle_seconds` | int | Seconds since idling began, capped at `screen.sleep_after_s` (uncapped when it is 0); resets to `0` while showing content |
| `runtime.screen` | string | What the panel is doing: `awake`, `clock` (the idle clock) or `off` (dark) |
| `runtime.period` | string | `night` (inside sleep hours), `evening` (the sun is below the horizon at the dial's place) or `day` |
| `runtime.active_level` | string | The brightness level the panel uses now: `day`, `evening` or `night`; when off, the level waking would use |
| `runtime.backlight` | string | How the backlight is driven: `pwm` (dimmable), `onoff`, `unavailable` (nothing claimed; see `backlight_reason`), or `none` while no panel is open |
| `runtime.backlight_reason` | string | Why, for `onoff` (`board`: no PWM on this board's backlight pin; `no_overlay`: PWM-capable, takes effect after the next restart; `other_pin`: a PWM overlay is active on another pin; `no_verdict`) and `unavailable` (lit at full with no control: `no_gpio_group`, `not_in_group`, `setup_failed`; nothing claimed: `no_verdict`, `bad_verdict`, `verdict_unreadable`; dark: `export_failed`, `export_timeout`, `open_failed`); `""` otherwise |

**Brightness schedule.** Every surface runs its screen at one of three levels chosen by
the time of day: Night (sleep hours), Evening (sunset to sunrise, worked out on the dial
from its location) and Day (the rest). An awake screen uses Evening during sleep hours.
Levels are perceived brightness; the dial maps them to its backlight. A dial with no
location coordinates has no Evening period.

**Supported profiles.** `supported` is the catalogue of display profiles this dial
firmware knows how to drive. `key` is the opaque value a client sends back in
`screen.screen_type` to select that profile; `text` is a display label for presenting the
choice to a user. `layouts` is the menu of layouts the profile offers, in menu order, as
`[{"key", "text"}, ...]`: a client fills its Layout control from the entry of the profile
currently selected, and refills it when the selection changes. `default_layout` is the key
in force until another is chosen, and is `null` when `layouts` is empty (the HD kiosk).
`spi_speeds` is the menu of display clock speeds the profile offers, in menu order, as
`[{"key", "text"}, ...]`, with `"standard"` first; it is empty where there is no SPI clock to
set (the HD kiosk). Only the ILI9341 offers more than `"standard"`.
**`key` and `text` are opaque to clients**: clients must not parse either string for
meaning (e.g. extracting dimensions from the label), and must render only what the dial
itself published in `supported`. Sorting the list by `text` for presentation is fine;
inferring structure from `key`/`text` themselves is not.

**Configured vs. active.** `screen.screen_type`/`screen.bgr` are the persisted
configuration; `runtime.screen_type`/`runtime.bgr` are what the display manager currently
has open. These normally match. They can diverge when a live profile swap fails to open
the new panel; see **Apply-then-persist** under `POST /screen/settings` below, in which
case `runtime` keeps reporting the last-known-working (degraded or previous) state while
`screen` reflects what is actually persisted on disk. Clients can compare
`screen.screen_type` with `runtime.screen_type` to detect this drift. `runtime.backend`
names the driver currently active for `runtime.screen_type` (e.g. `adafruit_st7735s`,
`noop` if no panel is open).

**Capability gates.** The "Gate" column above names what a dial must advertise in this reply
before a client may send a field. Each gate is checked on its own; a client must not infer one
from another.

| Gate | Fields | Rule |
|---|---|---|
| `supported` is a non-empty array | `screen_type`, `bgr` | One joint capability |
| `supported_touch` is a non-empty array | `touch_type` | Separate from `supported` |
| Key present in `screen`, even as `null` | `screen_layout`, `spi_speed` (each its own) | `null` means the current type offers none. When changing `screen_type`, refill the choices from the new type's entry in `supported` and send `null` |
| Both `volume_scope` and `mute_scope` present in `screen` | those two | One joint capability |
| `when_idle` present in `screen` | the schedule fields and `POST /screen/level` | |

**Broadcast scope.** A dial with no screen fitted (or one too small to display an appliance
selector) cannot choose which appliance a twist or a push addresses, so it addresses every
playing appliance instead of the one it would otherwise be bound to. The rule is: the
effective scope is the stored `screen.volume_scope`/`screen.mute_scope` while `screen.fitted`
is `true`, and always `"all"` otherwise (see `scope.volume`/`scope.mute` above). Under
`volume_scope` "all", the dial sends the same volume step intent to every playing
appliance; each applies it to its own master volume and its own muted-volume rule. Under
`mute_scope` "all", the dial decides one fleet-wide action from the `muted` state it holds for
every playing appliance at the moment of the push: `"mute"` when any of them is not muted (or
its state is unknown), `"restore"` only when every one of them is muted. This decision is
made once per push, not once per appliance, so the whole fleet ends up in the same state even
if it started mixed.

### `GET /screen/image`

Returns the frame currently on the panel, as a person standing at the dial would see it
(rotation and colour-order settings already applied), at the panel's own pixel size.

**Response (`200`):** `image/png` body, `Cache-Control: no-store`.

**Response (`404`)**, when nothing is currently shown (never enabled, cleared, or asleep):
```json
{"ok": false, "error": "no_frame"}
```

No PIN or token required: a read of what is already visible in the room, the same
convention as `GET /screen/settings` and the other read-only endpoints above.

### `POST /screen/settings`

Accepts the **complete** normalized screen settings object. This endpoint does not apply
partial patches. PIN behavior follows existing `POST /configure` semantics: if a dial PIN
is set, the request must include the current PIN in `current_pin`.

```json
{
  "current_pin": "1234",
  "screen": {
    "fitted": true,
    "rotate": false,
    "screen_type": "st7735s_160x128",
    "bgr": false,
    "touch_type": "xpt2046"
  }
}
```

Successful response, where the request changed `touch_type` from `"none"` to `"xpt2046"`, and a
restart was actually fired for it:

```json
{
  "ok": true,
  "screen": {
    "fitted": true,
    "rotate": false,
    "screen_type": "st7735s_160x128",
    "screen_layout": "tiny",
    "spi_speed": "standard",
    "bgr": false,
    "touch_type": "xpt2046",
    "always_show_controls": false,
    "volume_scope": "current",
    "mute_scope": "current",
    "poll_interval_s": 6,
    "sleep_after_s": 300,
    "brightness": 80,
    "panel_power_off": false,
    "list_scroll_rows": 1,
    "list_background_dim": 50,
    "list_card_transparency": 69,
    "when_idle": "sleep",
    "sleep_hours": false,
    "sleep_start": "22:00",
    "sleep_end": "06:00",
    "brightness_evening": 30,
    "brightness_night": 0,
    "surface": "spi"
  },
  "scope": {
    "volume": "all",
    "mute": "all"
  },
  "runtime": {
    "fitted": true,
    "rotate": false,
    "screen_type": "st7735s_160x128",
    "bgr": false,
    "touch_type": "none",
    "always_show_controls": false,
    "active": false,
    "backend": "noop",
    "backend_loaded": false,
    "showing": "noop",
    "last_error": "",
    "last_error_at": null,
    "display_sleeping": false,
    "display_idle_seconds": 0,
    "backlight": "none",
    "backlight_reason": "",
    "screen": "awake",
    "period": "day",
    "active_level": "day"
  },
  "restart_required": true,
  "restarting": true
}
```

(`scope` follows the same shape as on `GET /screen/settings` above; it is included here as
it always is on every `POST /screen/settings` response, success or `screen_apply_failed`.
`supported`/`supported_touch` are not: a client re-fetches `GET /screen/settings` for
those.)

(`runtime.touch_type` in this example still reads `"none"`, the previously-running
state, because the touch controller change does not apply live; see **`restart_required`**
below. The `restarting: true` field means the dial has already begun restarting its own
service by the time this response arrives; poll `GET /screen/settings` afterwards to see
`runtime.touch_type` reflect `"xpt2046"`.)

`restart_required` reports whether **this specific POST** requires a dial service restart
before it is fully applied. `fitted`, `rotate`, `screen_type`, `bgr`, `screen_layout`, and `spi_speed`
all apply live: the dial starts, stops, or swaps the current display provider internally,
or redraws in the new layout, and re-maps the touch stack to match, with no restart needed
for any of them. A layout change returns the screen to the main page and shows the logo
until the next poll, closing any secondary screen (a PIN keypad closes as cancelled). A
speed change reopens the display at the new clock and likewise returns to the main page with
the logo; there is no trial or countdown, so a garbled picture is put right by posting
`"standard"` (or any lower speed) from the web page. `touch_type`
is the one exception: the touch stack (driver, filter,
state machine) is built once at dial process startup from the persisted controller choice,
so a `touch_type` change is saved immediately but has no live effect until the dial process
restarts. `restart_required` is `true` exactly when the request changed `touch_type` from
its previously-persisted value, and `false` otherwise. It reports what this POST requires,
not whether a restart has been triggered.

**Self-restart on `touch_type` change.** The dial does not wait for an operator to restart
it: whenever `restart_required` is `true`, it fires its own service restart immediately
after this response has been sent, so the new `touch_type` takes effect without further
action. Measured restart time on real hardware is 8-11 seconds; the dial's HTTP API and
volume path are unavailable for that window.

To let a client show this without polling blind, a second field, `restarting`, is present
**only when a restart is actually being fired for this request**:

- `restarting: true`: present when `restart_required` is `true` and the restart was
  triggered.
- `restarting` is **absent** (not sent as `false`) whenever no restart fires for this
  request: either because `touch_type` did not change (`restart_required: false`), or
  because it did change but a self-restart already fired within the last 60 seconds and
  this one was refused. The dial allows at most one self-triggered restart per 60 seconds
  and logs a refusal at `WARNING`; the floor exists because `POST /screen/settings` is
  unauthenticated whenever no PIN is configured, and an unauthenticated, unthrottled restart
  trigger would otherwise be a denial-of-service vector. A refused restart still returns
  `restart_required: true` and `ok: true` (the setting is saved either way) but without
  `restarting`, so a client should not assume the dial is about to become unreachable.

`restarting` never appears when `restart_required` is `false` or absent (the
`screen_apply_failed` path below never sets it).

A client must respect the **capability gates** under `GET /screen/settings` above. A request
may leave out any field marked "resets" or "keeps".

Both response shapes below also carry `scope` for the configuration they echo: the success
path reflects the newly saved `screen`, and the `screen_apply_failed` path reflects the
still-persisted `screen` it echoes instead.

**Validation.** Each field must match the type and values in the
[screen settings table](#screen-settings); nothing is coerced, so `0`, `1`, `"true"` and
`"false"` are not booleans, and a boolean, float or string is not a whole number. What the
table does not say:

- An unknown `screen_type` or `touch_type` is rejected, never replaced by the default.
- `screen_layout` and `spi_speed` must belong to the posted `screen_type`, or be `null`
  (the type's default layout, or `"standard"` speed). A request that changes `screen_type`
  and carries the previous type's layout or speed is refused. `"standard"` is accepted on
  every type that offers any speed. The HD page's settings route, which posts the whole
  screen object back with one field changed, stays valid because the object reports what is in
  force.
- A missing or non-object `screen`, a missing `fitted`, or any unknown field inside `screen`
  (including a gated field sent to firmware that lacks it) returns HTTP `400`:

```json
{"ok": false, "error": "invalid_screen_settings"}
```

- A wrong or missing `current_pin` when a PIN is set follows the `POST /configure` PIN
  failure behaviour (HTTP `403`/`429`).
- Persistence failures return HTTP `500`.
- A saved config whose runtime application fails for a reason unrelated to a `screen_type`
  change may still return `ok: true` with `runtime.last_error` populated, if the display
  manager degraded to no-op.

**Apply-then-persist (screen_type).** Unlike the rest of `POST /configure`/`POST
/screen/settings`, a `screen_type` change is applied to the live display **before** being
written to disk, and is persisted only if the apply succeeded:

- `fitted`, `rotate`, and `bgr` can never fail to apply on their own, so a request that
  changes only these (with `screen_type` unchanged) is always persisted regardless of
  runtime outcome.
- A request that bundles a `screen_type` change with other changes is all-or-nothing: if the
  new panel fails to open, nothing in the posted `screen` object is saved.
- If a `screen_type` change is requested while `fitted` is true and the new panel driver
  fails to open, the response is:

```json
{
  "ok": false,
  "error": "screen_apply_failed",
  "screen": {
    "fitted": true, "rotate": false, "screen_type": "st7735s_160x128", "screen_layout": "tiny", "spi_speed": "standard",
    "bgr": false, "touch_type": "none", "always_show_controls": false,
    "volume_scope": "current", "mute_scope": "current",
    "poll_interval_s": 6, "sleep_after_s": 300, "brightness": 80, "panel_power_off": false,
    "list_scroll_rows": 1, "list_background_dim": 50, "list_card_transparency": 69,
    "when_idle": "sleep", "sleep_hours": false, "sleep_start": "22:00", "sleep_end": "06:00",
    "brightness_evening": 30, "brightness_night": 0,
    "surface": "spi"
  },
  "scope": { "volume": "all", "mute": "all" },
  "runtime": { "...": "..." }
}
```

  with HTTP `200`. The `screen` object in this response echoes the **still-effective**
  (previous, on-disk) settings, not the rejected request. The on-disk configuration is
  left unchanged, so a reboot returns to the last working profile rather than booting into
  a broken panel every time.
- `restart_required` is omitted from the `screen_apply_failed` response body (it is only
  present on the `ok: true` path). `screen_type` changes themselves are always applied
  live, without a process restart, whether they succeed or fail: apply-then-persist
  gating is specific to `screen_type` and does not apply to `touch_type` (a `touch_type`
  change can never fail to "apply" in this sense, since it does nothing live at all; it is
  always persisted, and its effect is deferred to the next restart; see `restart_required`
  above).

### `POST /screen/level`

Sets one brightness level while a slider moves, so the screen follows the slider
when that level is in use. PIN behaviour follows `POST /screen/settings`.

```json
{"level": "evening", "percent": 35, "final": false, "current_pin": "1234"}
```

```json
{"ok": true, "level": "evening", "percent": 35, "in_use": true}
```

- `level` is `"day"`, `"evening"` or `"night"` (the fields `brightness`,
  `brightness_evening` and `brightness_night`); `percent` must satisfy that field's
  rule; `final` is an optional JSON boolean, default `false`. Any other key, or a
  value outside these rules, returns HTTP `400` with `{"ok": false, "error":
  "invalid_level"}`.
- The value applies at once (no fade) when that level is in use; `in_use` says
  whether it is. A value sent with `final: false` is held by the running dial only;
  the dial writes its settings file when `final` is `true` (a client sends the final
  value when the drag ends) or at the next save of any dial setting (any save writes
  the whole settings block). A restart before either drops it.
- After a failed final send (HTTP `500`, `save_failed`) the running dial may still
  hold the value; read `GET /screen/settings` to see what it holds.
- Supported when `screen.when_idle` is present in `GET /screen/settings`.

### `POST /location`

Sets the dial's location: its time zone, its coordinates and place name, and the
Wi-Fi country that goes with them. PIN behaviour follows `POST /screen/settings`.

```json
{"place": {"name": "Paris", "region": "Île-de-France", "country": "FR",
           "lat": 48.8566, "lon": 2.3522, "zone": "Europe/Paris"},
 "force_wifi": false, "current_pin": "1234"}
```

```json
{"ok": true,
 "location": {"zone": "Europe/Paris", "user_set": true, "name": "Paris",
              "region": "Île-de-France", "country": "FR",
              "label": "Paris, Île-de-France, FR", "wifi_country": null},
 "wifi": {"result": "committed", "country": "FR", "previous": "GB",
          "takes_effect": "next_restart", "reason": ""}}
```

`place` has exactly the six fields shown (a `label` is accepted and ignored).
`force_wifi` is an optional JSON boolean, default `false`; `true` repeats a change
whose Wi-Fi country the watcher refused for a channel in use. `location` is the
same object as the `location` of `GET /screen/settings`.

| Status | Body |
|---|---|
| 200 | `{"ok": true, "location": ..., "wifi": ...}` |
| 400 | `invalid_request` (an unknown key), `invalid_force_wifi`, `invalid_place` (with `reason`: `invalid_zone`, `invalid_country`, `invalid_coordinates` or `invalid_name`), `invalid_json`, `body_must_be_object` |
| 403 | `wrong_pin` |
| 409 | `busy` (another change is running) |
| 429 | `too_many_attempts` with `Retry-After` (PIN back-off), or `rate_limited` with `retry_after_s` (one change per 10 s) |
| 500 | `location_failed`, with `reason` from the helper (`zone_not_set`, `record_not_written`, `failed`) or `""`. With `record_not_written` the time zone did change |
| 503 | `unavailable` (a dial built without a location service) |

The dial validates the place, then runs its admin helper's `set-location` verb, which
validates it again, sets the time zone, writes the location record and asks the Wi-Fi
watcher to stage the matching country for the next restart. The dial's processes pick
up the new zone at once. A refused or failed Wi-Fi request does not fail the call: the
zone and coordinates applied, and `wifi.result` says what happened (`committed`,
`unchanged`, `cancelled`, `refused_channel`, `busy`, `no_watcher`, `timeout` or
`failed`).

Like `POST /screen/settings`, this route needs the PIN only when one is set. On a dial
without a PIN any host on the network can change the dial's time zone and stage a
Wi-Fi country through it. Values are validated by the dial and by the helper, the
Wi-Fi watcher's channel check and boot-time guard apply, and the dial accepts one
change every 10 seconds (`429 rate_limited` with `retry_after_s`), except one repeat
with `force_wifi` of a place whose Wi-Fi country was just refused. Set a PIN to close
it. The management API serves one request at a time, so other requests wait while the
helper runs (normally a few seconds).

### `GET /sdcard-health`

Reports the dial's own SD card health state, the same shape the appliance's
`autostream_sysutils.sdcard_health_state()` produces, plus whether the user has
asked for monitoring and whether a probe is currently running:

```json
{
  "ok": true,
  "state": {
    "tool_present": true, "timer_enabled": true, "method": "auto",
    "check": "passed", "serial": "...", "at": "...", "reason": "",
    "card": { "manfid": 3, "oemid": "...", "name": "...", "serial": "...", "likely_supported": true },
    "health_percent": 87, "last_sampled_at": "2026-01-01T00:00:00Z"
  },
  "requested": true,
  "probe": { "running": false, "outcome": "passed", "reason": "", "finished_at": "2026-01-01T00:00:00Z" }
}
```

`requested` reflects the dial's persisted intent (`dial-settings.json`'s
`sd_health_monitoring`); it can differ from `state.timer_enabled` when a probe
is in flight or a previous enable failed. `probe` is the same shape `POST
/sdcard-health` returns, kept for the appliance to poll after starting a
change.

### `POST /sdcard-health`

Starts (or asks the dial to stop) the guarded SD card health probe. The probe
runs on its own thread; this returns at once and the appliance polls `GET
/sdcard-health` for the outcome.

Request body:

```json
{ "enabled": true, "method": "auto", "current_pin": "1234" }
```

- `enabled` (required, boolean): true to enable monitoring, false to disable it.
- `method` (optional, default `"auto"`): one of the dial's supported probe methods.
- `current_pin` (required only when the dial has a PIN set): matches the
  PIN check on `POST /screen/settings`.

Responses:

- `200 {"ok": true, "probe": {...}}`: the change was accepted and started (or,
  for a disable, applied).
- `400 {"ok": false, "error": "invalid_json" | "body_must_be_object" | "invalid_enabled" | "invalid_method"}`
- `403 {"ok": false, "error": "wrong_pin"}` / `429` rate limit, as on `POST /screen/settings`.
- `200 {"ok": false, "error": "tool_missing"}`: the SD card health tool is not
  installed on the dial (enable only).
- `200 {"ok": false, "error": "probe_running"}`: a probe is already in flight.

---

## 5. Changing the protocol

The client protocol's number is raised on a change that removes or renames a field, a part
or an intent argument that clients rely on. Adding optional fields or new intents does not
need a new number. Update this document before merging a change to the dial's own HTTP API
([section 4](#4-dial-http-api-port-7842)) or to the
management proxy ([section 3](#3-main-appliance-dial-management-proxy)).
