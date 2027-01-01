# Log-Level API

This page covers the log-level route, read with `GET` and written with `PUT`, and the [playing-status route](#get-apiplaying-status) that the Wi-Fi watcher and the storage guard use.

One log level drives the logging of autostream, the monitor, owntone-mini (or full OwnTone), the Wi-Fi watcher and the Bluetooth service, the nginx access log and journald persistence.

---

## Endpoints

### `GET /api/log-level`

Returns the current log-level state. No PIN or login is needed. A browser request made before first-boot setup is finished is redirected to the setup pages.

**Response (200)**

```json
{
  "ok": true,
  "level": "info",
  "changed_by": "user",
  "changed_at": "2026-06-01T14:32:00Z"
}
```

| Field | Type | Description |
|---|---|---|
| `ok` | bool | `true` on success |
| `level` | string | Active level: `fatal`, `log`, `warning`, `info`, `debug`, `spam` |
| `changed_by` | string | `"user"` or `"system"` |
| `changed_at` | string or null | UTC ISO-8601 timestamp with `Z` suffix, or `null` if never set |

---

### `PUT /api/log-level`

Sets the active log level. Accepted from two classes of caller with different rules; see [Authentication](#authentication).

**Request body**, sent as `application/json`:

```json
{ "level": "debug" }
```

Valid levels (case-insensitive): `fatal`, `log`, `warning`, `info`, `debug`, `spam`.

Only the `level` field is accepted; a browser sends its CSRF token in the header. Any other field causes a 400 error.

**Response (200)**

```json
{
  "ok": true,
  "level": "debug",
  "changed_by": "user",
  "changed_at": "2026-06-01T14:32:00Z",
  "changed": true,
  "applied": {
    "autostream": true,
    "monitor": true,
    "owntone": true,
    "nginx": true,
    "wifi_watcher": true,
    "bluetooth": null,
    "journald": true
  }
}
```

| Field | Description |
|---|---|
| `changed` | `true` if the level or `changed_by` changed, `false` if both were already as requested |
| `applied.*` | `true` if that target took the level, `false` if it failed, `null` when the target is not present; see [Partial application](#partial-application) |

**Error responses**

| Status | Meaning |
|---|---|
| 400 | Missing body, invalid JSON, invalid or missing `level`, or unknown fields |
| 401 | Browser request without a login while a PIN is set |
| 403 | Browser request with a missing or wrong CSRF token |
| 415 | `Content-Type` is not `application/json` |
| 500 | The setting could not be saved |

---

## Authentication

### Browser requests

Requests that arrive through nginx (from a browser) need, for `PUT`:

- a valid `X-CSRF-Token` header, and
- a login session, when a PIN is set.

`GET` needs neither. `changed_by` is set to `"user"`; a caller cannot supply it.

### Direct-local requests (internal services)

A request is treated as *direct-local*, needing no login or CSRF token, only when **all** of these are true:

1. The TCP peer is a loopback address (`127.x.x.x` or `::1`)
2. No `X-Forwarded-For` header is present
3. No `X-Real-IP` header is present

Conditions 2 and 3 keep a request proxied by nginx (which sets both) from being taken as direct-local, although nginx itself connects over loopback. `changed_by` is set to `"system"`.

### Example: curl from the appliance itself

```bash
curl -s -X PUT http://127.0.0.1:8080/api/log-level \
  -H 'Content-Type: application/json' \
  -d '{"level": "debug"}'
```

This is a direct-local request. It is meant for internal services such as the storage guard.

---

## Partial application

The level is saved first, then applied to each target in turn. A failure in one target does not undo the others.

| `applied` key | Target | Notes |
|---|---|---|
| `autostream` | The Python logger | In-process. |
| `monitor` | The monitor daemon, over its Unix control socket | `false` if the monitor cannot be reached, for example while restarting. |
| `owntone` | owntone-mini or full OwnTone, over its HTTP API | `null` if no address is configured for it or it does not support the setting. |
| `nginx` | Access logging, through `autostream_admin set-nginx-access-log` | Verbose at `debug` and `spam`, otherwise successful requests are not logged. |
| `wifi_watcher` | The Wi-Fi watcher's control API | The watcher knows `warning`, `info` and `debug`. `debug` and `spam` are sent as `debug` and last at most 1 hour there; `info` is sent as `info`; `warning`, `log` and `fatal` as `warning`. |
| `bluetooth` | The Bluetooth service | `null` if Bluetooth input is not installed. |
| `journald` | Journal storage | Persistent at `debug` and `spam`, in memory otherwise. |

The saved level is applied again when autostream starts. When the storage guard changes the level and `monitor`, `owntone` or `journald` reports `false`, it tries again on later runs, at most five times.

---

## Automatic log-level expiry

The storage guard (`autostream_storage_guard`) applies two expiry rules. It runs them every 30 minutes (`autostream_log_policy.timer`), whether or not anything is playing, and again in its daily run.

| Level | Age | Becomes |
|---|---|---|
| `spam` or `debug` | 48 h or more | `info` |
| `info` | 168 h (7 days) or more | `warning` |

Expiry applies whoever set the level, so that diagnostic levels left running for days on a small board with an SD card are retired. The guard also lowers the level when storage or card health is poor; see [The appliance platform](architecture/platform.md#storage-logs-and-card-care).

---

## `GET /api/playing-status`

Returns whether the appliance is currently capturing audio.

A direct-local request (as defined above) needs no PIN, CSRF token or other credential, and a plain `GET` without a `Content-Type` header is accepted. A browser request needs the login when a PIN is set.

**Known state (200)**

```json
{ "ok": true, "playing": false }
```

`playing` is always a JSON boolean when `ok` is `true`.

**Uncertain state (200)**, when the appliance cannot determine the playback state (for example the audio monitor has not started):

```json
{ "ok": false, "error": "playing status unavailable" }
```

**Consumers must not read an uncertain response as stopped.** Accept a playback state only when `ok` is `true` and `playing` is a JSON boolean. The Wi-Fi watcher defers an optional USB adapter handover on an uncertain response. The storage guard's daily run is skipped only when the answer is a definite `playing: true`.

---

## Related files

| File | Purpose |
|---|---|
| `core/autostream_log_policy.py` | `get_log_level_state()`, `set_log_level()` |
| `core/webui/server.py` | `_is_direct_local()` |
| `core/webui/routes.py` | The routes |
| `core/webui/browser/api_settings.py` | Log-level handlers |
| `core/webui/browser/home_api.py` | Playing-status handler |
| `supervisor/autostream_storage_guard` | Expiry and ceiling logic |
