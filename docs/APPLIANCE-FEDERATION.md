# Multi-Appliance Control

One appliance can show and control another through a relay. This page covers
the mDNS records, the appliance id and the relay routes, which are part of the
[client protocol](CLIENT-PROTOCOL.md). How it looks to a user is in
[Multi-Appliance](MULTI-APPLIANCE.md).


---

## Architecture Overview

Multi-appliance control uses a **bound-appliance relay** pattern. The browser and
the Home Screen web app on iPhone or iPad are permanently bound to the appliance from which they
were launched. Every appliance follows the others it sees on the network: it reads
each one's state, keeps it current from the other's change stream, and sends the
other's controls as intents. When the user selects another appliance, the browser
reads and controls it through the bound appliance's relay routes, with the same
page code and the same message shapes it uses for the bound appliance itself.

Key boundaries:

| Layer | Responsibility |
|---|---|
| Shared mDNS transport (`autostream_mdns.py`) | Raw Avahi event parsing; no policy |
| Peer registry (`autostream_peer_registry.py`) | `_autostream._tcp` event handling; in-memory registry of sightings |
| Peer client (`autostream_peer_client.py`) | One live copy of another appliance: state, change stream, intents |
| Appliance follower (`autostream_appliances.py`) | One client per sighting; the `peers` state part; occupancy; resolving an appliance id |
| Relay (`webui/peer/relay.py`) | The browser-facing routes for another appliance |

The browser never navigates to another appliance and never receives its cookies,
CSRF tokens, IP address, or direct URL.

---

## mDNS Advertisement Schema

mDNS announces presence only. An appliance announces `_autostream._tcp` on port
80, and a dial announces `_autostream-dial._tcp`
([dial records](dial/DIAL_PROTOCOL.md#2-mdns-service-types)). The records say
only that a device is there: its id, version, protocol number and, for an
appliance, whether it offers control to others. Everything else is read from the
state route, so records stay small and cannot go stale, and each fact has one
source.

Appliances browse for each other and for dials with `avahi-browse`, one
subprocess per service type, retried with growing delays if it exits. An
appliance's own record is written by `autostream_admin write-appliance-service`
whenever the appliance has an identity. **Allow control of this from other
appliances** in **Setup > Personalisation** sets the record's `control` value.

### Service record

| Field | Value |
|---|---|
| Service type | `_autostream._tcp` |
| Port | 80 (HTTP) |
| Host | The appliance's mDNS hostname (e.g. `living-room.local`) |

### TXT records

| Key | Example value | Description |
|---|---|---|
| `id` | `a1b2c3d4e5f6a7b8c9d0` | Appliance identity (see below) |
| `version` | `0.8.0` | Installed release, shown in the appliance selector; it does not affect compatibility |
| `control` | `on` | Follows **Allow control of this from other appliances** |
| `proto` | `4` | The [protocol number](CLIENT-PROTOCOL.md#the-protocol-number) the appliance speaks |

A missing or malformed `id` TXT record causes the sighting to be ignored. An
appliance with a different protocol number is listed but not followed until the
numbers match.

### Registry refresh and expiry

Each appliance keeps an in-memory registry of the appliances it has seen. Each resolved
address record is tracked with a `last_seen` timestamp. autostream keeps the
long-lived Avahi event stream for low-latency adds and explicit removals, and also
runs a periodic one-shot `avahi-browse --no-fail -r -t -p _autostream._tcp` dump
to re-confirm records when an event was missed.

A record is considered stale when it was not seen in the most recent refresh
cycle. Stale records remain in the registry until the configured mDNS grace period
expires, but selection prefers a non-stale address for the same appliance identity.
This means an appliance that moves from one interface or IP address to another is
usually dialed at the live address after one refresh cycle; the grace period only
controls when the old address is finally removed.

The same applies when an appliance changes its active Wi-Fi interface, for
example by taking up a USB adapter or falling back to the built-in radio. Avahi
publishes over the new interface, and only the source address of the
announcement changes. Requests to the peer use the new address after the next
discovery poll. For one to a few seconds between the remove and add events, the
peer may be shown as offline.

The **mDNS Grace Period** setting lives in Setup -> System and is owned by
autostream's general configuration. Core startup injects the configured value
into the appliance discovery browser and also forwards the same value to
owntone-mini or full OwnTone for its own device-removal setting.

---

## Appliance Identity

Each autostream derives a stable, non-secret 20-character lowercase hexadecimal
identity string.

**Derivation:**

1. Read the Raspberry Pi CPU serial from `/proc/cpuinfo`.
2. Normalize the serial (strip whitespace, lowercase, left-pad to 16 chars with zeros).
3. Compute `HMAC-SHA256(key=b"autostream-appliance-id-v1", msg=serial.encode())`.
4. Take the first 10 bytes (80 bits) of the digest and hex-encode them.

**Persistent fallback:**

When the CPU serial is unavailable (non-Pi hardware, `/proc/cpuinfo` absent), the
installer creates a random fallback at `/var/lib/autostream/appliance-id`. The
fallback is created once during install, preserved across software updates and factory
resets, and removed only by a full uninstall. The runtime reads the file but never
creates or repairs it.

**Properties:**

* Always exactly 20 lowercase hex characters.
* The raw CPU serial is never stored, logged, or transmitted.
* The identity is process-lifetime cached after the first read.
* The same identity and same hostname may appear on multiple IP addresses during
  normal multi-homing or adapter failover.
* The same identity with multiple hostnames is treated as a genuine conflict; the
  peer is suppressed and a warning is logged.

---

## The Relay Routes

<img src="architecture/diagrams/protocol-3.svg" width="760" alt="A browser asks the Turntable appliance's relay route for the CD Player; the Turntable's peer client follows the CD Player's state and events and sends intents to it as a peer; the two appliances find each other by mDNS">

*Figure 1. The relay.* The browser talks only to the appliance it opened; that appliance talks to the other one as itself. The stream is the peer's own, passed on as it comes, so the browser resumes against the peer's versions. mDNS (amber dashed) only says that the other appliance is there.

Two checks are made, one on each side. The appliance the browser is on checks the
browser's request as its own first (origin, CSRF), then sends it on as itself.
The other appliance applies its own rule for other appliances: playback only,
and only when its **Allow control of this from other appliances** setting is on.

The relay serves another appliance in the shapes the appliance's own routes use,
so a page that draws this appliance draws another one with the same code. `<id>` is
the other appliance's 20-character identity.

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/peers/<id>/state` | The other appliance's state, whole or by part (`?parts=`) |
| `GET` | `/api/v1/peers/<id>/events` | Its change stream, passed on as it comes, with its own event ids |
| `POST` | `/api/v1/peers/<id>/intents/<name>` | One of its controls, sent as an intent |

The state and the stream carry the other appliance's versions, so a browser that
reconnects resumes against them. The pages `/a/<id>/` and `/a/<id>/equaliser`
show the Home and Equaliser pages for that appliance.

The `peers` part of this appliance's own state lists the appliances it follows
(identity, hostname, version, whether it can be reached, whether it may be
controlled) and is what the appliance selector shows.

### Refusals

| Status | Code | Meaning |
|---|---|---|
| 404 | `unknown_appliance` | Unknown appliance id, or one that is not followed |
| 404 | `bound_appliance` | The id is this appliance's own; use its own routes |
| 403 | `control_disabled` | **Allow control of other appliances** is off on this appliance. The same code is used when the other appliance has **Allow control of this from other appliances** off. |
| 409 | `appliance_conflict` | The id is announced under several hostnames |
| 409 | `appliance_unconfigured` | The other appliance is reachable but not set up yet |
| 409 | `protocol_mismatch` | The other appliance has another protocol number |
| 503 | `peer_unreachable` | The other appliance cannot be reached; may be retried |

A status that the web server would intercept (404, 503) is sent as the
[API error contract](API-ERROR-CONTRACT.md) describes.

A transport failure while following an appliance is retried with a growing delay
(1, 2, 4, 8, 15, then 30 seconds) for as long as it lasts, and the appliance is
shown as unreachable meanwhile.

---

## Plain HTTP

autostream uses plain HTTP and is designed for a trusted home network. See [Security](architecture/security.md#limits-of-the-model).

---

## Cross-Appliance Output Usage

When several appliances share the same AirPlay speakers, each one marks the
speakers a neighbour is playing, so that a speaker is not taken over by mistake.
The Home page shows "In Use by &lt;hostname&gt;" on the card. How the appliance
works this out, and what it refuses, is in
[A speaker shared by two appliances](architecture/flows.md).

Speaker names are **not** placed in mDNS TXT records; they are read from the
other appliance's state over HTTP. The occupancy is held in memory and read from
there on every browser-facing request, so no remote HTTP is performed during a
toggle or page load. If Wi-Fi is lost or the other appliance crashes, it is
shown as unreachable after its stream falls silent and its speakers are
released.

When **Allow control of other appliances** is on (**Setup > Personalisation**), a
card that shows "In Use by &lt;hostname&gt;" becomes tappable. Tapping anywhere
on it (except the toggle switch or volume slider) goes to that appliance's Home
page, as selecting it from the appliance selector does. The card stays greyed
out; only the status pill gains a green outline to show the remote ownership.

`dnsmasq` is used only during the setup hotspot (captive portal DHCP/DNS). It is not involved in normal mDNS service announcements.
