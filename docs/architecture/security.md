# Security

The trust boundaries of an appliance and a dial, every listener and what it answers, who may call what, and what runs as root.

## The model in brief

An appliance lives on a home network. Its threat model is short:

- **Anyone on the home network may play.** A browser on the network, a dial the owner has authorised, or another appliance with control turned on may choose speakers, set volume and EQ, and use replay. This is the same reach a guest has with the speakers' own apps.
- **Only the owner may administer.** Settings, pairings, dials, logs, updates, and a factory reset from the WebUI or the recovery page need the PIN.
- **Only the appliance itself may drive its parts.** owntone-mini's control API, the monitor, vibra-mini and the Bluetooth service answer only callers on the same board.
- **A device answers only to its own names.** nginx refuses a request that names another host, so a web page elsewhere cannot borrow a browser on the network to reach it under a name of its own.
- **Root is reached through a short list of named actions**, each written out exactly in the sudoers rules and checked again inside the helper, never through a shell or a free command.
- **The internet is not a caller.** Nothing listens for it. The appliance makes a few outgoing HTTPS requests (updates, track lookup, artwork), and cannot be reached from outside unless a router forwards a port to it.

Statements here come from the code and the tracked configuration of this release. Nothing was penetration-tested. The accepted limits are listed together in [Limits of the model](#limits-of-the-model).

## Trust boundaries

<img src="diagrams/security-1.svg" width="760" alt="Trust boundaries of an appliance: clients on the home network reach only nginx; autostream listens on loopback and reaches the player and the local parts on the board; root actions go through exact sudo rules to the admin helper and the updater; speakers reach only the player's DACP and UPnP paths; outgoing HTTPS reaches artwork hosts, Shazam through vibra-mini, and GitHub from the updater">

*Figure 1. Trust boundaries of an appliance.* Amber dashed zones are outside the appliance; the blue zone runs as the service account (owntone-mini and nginx have accounts of their own); the green zone runs as root. Clients reach only nginx on port 80. Speakers reach only owntone-mini's DACP and UPnP paths, and receive the audio (green). Outgoing requests (amber) are HTTPS only. Line meanings are in the [legend](README.md#legend).

- **One door from the network.** nginx on port 80 is the only web server for browsers, dials and other appliances. It answers only requests that name the device itself, passes them to the coordinator on loopback with the original request line, and serves static files and the recovery page from disk.
- **The coordinator decides who is asking.** The login, the CSRF token, the origin check and the role of each intent are all enforced in the coordinator's Python, so there is one place to read them ([Who may call what](#who-may-call-what)).
- **The parts talk on the board only.** The coordinator reaches owntone-mini's JSON API at `http://localhost:3689`, and the monitor, vibra-mini, the Bluetooth service and owntone-mini's event channel over Unix sockets in `/run`. The first three sit in directories only their own accounts can enter; the event channel checks the user id of each process that connects.
- **Root is three exact routes.** The service account may run the admin helper with listed verbs and the updater with `check` or `apply`; the recovery page's account may run six recovery commands ([Root](#root-and-the-service-account)).
- **Speakers are callers too, in a narrow way.** AirPlay receivers send remote commands (DACP) and UPnP renderers send volume events back to owntone-mini. Each path accepts only the receivers owntone-mini already knows ([owntone-mini's control API](#the-players-control-api)). owntone-mini's port 3689 is therefore open on every interface, and its JSON API is closed to other hosts by trust, not by binding.

Where: `system/nginx/autostream-nginx.conf`, `system/nginx/autostream-common.conf`, `core/webui/server.py`, `core/webui/routes.py`, `system/systemd/`, `system/sudoers/`.

## Listeners

Every socket that accepts a connection, where it is bound, what it answers, and what guards it.

### On an appliance

| Listener | Bound to | Answers | Guarded by |
|---|---|---|---|
| nginx | Port 80, all interfaces, IPv4 and IPv6 | The WebUI and `/api/` (proxied to the coordinator), static files, the recovery page under `/offline/`, and the setup pages in hotspot mode ([routes](platform.md#routes-on-an-appliance)) | Answers only when the Host header is an IP address, `localhost`, the device's own name with or without `.local`, or a name the owner has added in Setup ("Other names for this appliance"); any other name gets 421 and a short note with the address to use. The check is off in hotspot mode, where the captive portal must answer every name. The original request URI is forwarded unchanged. During an update, every proxied route answers with the "updating" page. |
| Coordinator WebUI and client protocol | `127.0.0.1:8080` | Pages, settings APIs, `/api/v1/state`, `/api/v1/events`, `/api/v1/intents/<name>`, the peer relay | The login, CSRF token, origin check and roles ([Who may call what](#who-may-call-what)). Bodies are capped at 64KiB. |
| Recovery page | Through nginx, by the FastCGI socket | Reboot, factory reset, log download and update status, whether or not the coordinator is running | Factory reset and log download need the PIN, checked by the admin helper as root ([The recovery page](#the-recovery-page)). Reboot needs no PIN. Every action is a same-origin POST with the `X-Requested-With` header, and nginx rate-limits them. |
| Wi-Fi watcher | `127.0.0.1:9080` | The setup and network pages of the hotspot, and the captive-portal probes | nginx sends clients to it only in hotspot mode. Its control routes need a loopback caller and a token made at each boot, readable only by root and the service group; changing the Wi-Fi country needs a second, root-only token. |
| dnsmasq (hotspot only) | The hotspot interface only, never loopback | DHCP and DNS for phones joining the setup hotspot; every name answers with the appliance, so the phone opens the setup page | Runs only while the hotspot is up. |
| owntone-mini JSON API | Port 3689, all interfaces (shared with DACP) | `/api/`: outputs, player, metadata, settings | Trusted networks set to `localhost`: only a caller on the board itself is answered; any other address gets 403 ([owntone-mini's control API](#the-players-control-api)). |
| owntone-mini DACP | Port 3689 | `/ctrl-int/`: remote commands and volume from receivers | The caller's address must be a receiver in owntone-mini's list. Every command that changes something needs a valid `Active-Remote`, and is accepted only when the caller is on the same output row as the speaker it names. |
| owntone-mini UPnP events | Port 3690, IPv4 | `NOTIFY` callbacks from UPnP renderers owntone-mini follows | Only from the address of a renderer with a live subscription, to that renderer's path, with its subscription id. Eight connections and 16KiB bodies at most. |
| owntone-mini event channel | Unix socket under `/run/owntone-mini/`; the coordinator learns the path from owntone-mini's `/api/config` | Output and health reports, as JSON lines, to the coordinator | The peer's credentials are checked at connect: root, owntone-mini's own account, or a listed user (by default the service account). |
| AirPlay sessions | Outgoing from owntone-mini; their control and timing ports are chosen by the system | The receivers' own replies | Pairing with the receiver, where the receiver asks for it. |
| Monitor control socket | `/run/autostream-monitor/control.sock` | Levels, settings and snapshots for the coordinator (newline JSON) | The directory is the service account's, mode 0750. |
| vibra-mini | Unix socket in `/run/vibra-mini/` | A request line, then audio for one fingerprint | The directory is the service account's, mode 0750. |
| Bluetooth service | Unix socket in `/run/autostream-bluetooth/` | Commands and status for Bluetooth input | Socket mode 0660 in a 0750 directory. |
| Audio FIFOs | `/run/autostream-pipes/autostream.fifo`, and beside it `autostream.fifo.metadata` | The audio stream from the monitor to owntone-mini, and the now-playing details for it | Mode 0640, owned by the service account, group `autostream-audio`. The group's members are owntone-mini's account and the service account, so owntone-mini can read and only the service account can write. A metadata FIFO left at 0644 by an earlier release stays so until it is made again. |
| Flag files | `/run/autostream-flags/` (`apmode`, `autostream-updating`) | Hotspot mode and "updating", read by nginx | A root-owned directory, mode 0755, made at boot, so only root can raise or clear a flag. An update from a release that used `/tmp` also writes a copy of the updating flag there ([The updater](updates.md#an-appliance-update)). |
| mDNS (avahi) | The network | `_autostream._tcp` on port 80 | Presence only, with no state and no secrets ([record](../APPLIANCE-FEDERATION.md#mdns-advertisement-schema)). |

Where: `system/nginx/autostream-nginx.conf`, `system/nginx/autostream-common.conf`, `nginx/cgi/`, `core/webui/server.py`, `platform/wifi_watcher.py`, `platform/wifi_web.py`, `system/dnsmasq/autostream-setup.conf`, `system/systemd/`, `system/tmpfiles.d/autostream.conf`, `platform/bluetooth_socket.py`, `core/autostream_owntone_mini.py`, `supervisor/autostream_admin` (the mDNS record); in owntone-mini `src/httpd.c`, `src/httpd_dacp.c`, `src/upnp_http.c`, `src/upnp_follow.c`, `src/evchan.c`, `src/misc.c`.

### On a dial

| Listener | Bound to | Answers | Guarded by |
|---|---|---|---|
| nginx | Port 80, all interfaces | The dial's troubleshooting page and its recovery actions under `/offline/`; the dial's API proxied from `127.0.0.1:7842`; the setup pages in hotspot mode | Answers only to the dial's IP address, `localhost` and its own name, with or without `.local`; off in hotspot mode. The recovery actions follow the appliance's rule ([The recovery page](#the-recovery-page)). The proxied API routes carry the API's own rule, below. |
| Dial HTTP API | Port 7842, all interfaces, no Host check | Configure, screen settings, PIN, update, location, and the PIN recovery window; and reads: the configuration view, the panel's current frame, SD-card health and update status | Open to the network until a dial PIN is set; then routes that change things need it. Reads stay open (limits below). |
| HD page server | `127.0.0.1:7843` only | The page the kiosk browser shows, its state, events and actions | Host must be loopback with the right port, any Origin must match it, every POST needs `X-Requested-With`, and no cross-origin headers are sent. |
| HD page, development view | Port 7844, all interfaces, off by default | The same page, from another computer | Only when the owner turns on `hd_dev_access` and a dial PIN is set; then a login with a 12-hour session. |
| Dial control socket | Unix socket in `/run/autostream-dial/` | Local control of the dial service | Socket mode 0660 in a 0750 directory. |
| Flag files | `/run/autostream-flags/` (`autostream-dial-apmode`, `autostream-dial-updating`) | Hotspot mode and "updating", read by nginx | Made and written only by root (the Wi-Fi watcher and the dial updater), so no other account can switch the web server's behaviour. |
| mDNS (avahi) | The network | `_autostream-dial._tcp` on port 7842 | Presence only ([record](../dial/DIAL_PROTOCOL.md#2-mdns-service-types)). |

On the dial API, five wrong PINs start a back-off from 5 seconds up to 5 minutes, and the install PIN on the boot partition is also accepted for 30 minutes after boot. The panel's frame is withheld while the PIN keypad is on screen, and so is the last frame left from it. The server answers one connection at a time, so each read times out after 10 seconds, and the request line with its headers, and then the body, must each arrive within 20 seconds in all. Arming PIN recovery takes no PIN, because it is the way back from a forgotten one; recovery itself still needs a person at the dial.

Where: `dial/dial_http_server.py`, `dial/dial_pin_guard.py`, `dial/dial_pin_service.py`, `dial/dial_display.py`, `dial/dial_hd_server.py`, `dial/dial_hd_session.py`, `dial/dial_control.py`, `dial/cgi/`, `system/nginx/autostream-dial-nginx.conf`, `system/avahi/autostream-dial.service`. More on the dial: [The dial](dial.md) and [Dial screens](dial-screens.md).

## Who may call what

<img src="diagrams/security-2.svg" width="760" alt="Four kinds of caller and the role each gets: a browser with a login gets admin; a browser without one gets playback; a dial gets playback if authorised and none if not; another appliance gets playback if control is on and none if it is off; the intent table then compares the role with each intent's role">

*Figure 2. Every request is given a role before any intent runs.* A browser is admin only with the login (or when no PIN is in force at all); a dial or another appliance is never admin. A dial that is not authorised, an appliance whose control is off, and any named client before setup is finished get none, and the refusal names the reason.

### The login and the PIN

- **The PIN is the login.** The installer asks for a PIN (4 to 20 letters, digits or hyphens) and writes it to `pin.txt` on the boot partition, where the owner can read it with the card in a computer; an unattended install takes it as `PIN=`. This is the install PIN (the code calls it the factory PIN). The owner may set their own PIN in the WebUI, which then takes its place. Pressing Enter at the prompt skips it, with a warning that the WebUI will then be open; an update leaves the file as it is.
- **The PIN itself is not sent.** The login page fetches a one-time nonce (valid 60 seconds) and sends back a SHA-256 of the nonce and the PIN, which the coordinator compares in constant time. This keeps the PIN out of logs and browser history; what it does not do is in [Limits of the model](#limits-of-the-model).
- **Wrong guesses slow down.** After five failures from one address, each further try waits, doubling from 5 seconds up to about 5 minutes. The count is held in memory.
- **The install PIN is the way back.** For the first 30 minutes after a boot the install PIN is accepted even when the owner has set their own, so a forgotten PIN costs a reboot, not a reinstall.
- **The session.** A random cookie, `autostream_session`, with `HttpOnly` and `SameSite=Lax`, valid for 24 hours, kept in memory only, so a restart signs everyone out. The appliance serves plain HTTP on the home network, so the cookie has no `Secure` flag.
- **What needs it.** Every settings page and API, the Logs page, a change of log level from a browser, the maintenance settings and counter resets, pairing and dial management, reboot and factory reset from the WebUI, and updates. The home, equaliser, service and Info pages, the state snapshot and the event stream are open to every caller on the network. A change of log level from the board itself, by the storage guard, needs none ([Log level API](../LOG-LEVEL-API.md#authentication)).
- **First boot.** Until setup is finished, pages lead to the first-boot screens and other writes are refused as unconfigured. While no PIN exists at all, setting one needs only a CSRF token; once a PIN exists, changing it needs the login.

Where: `core/autostream_auth.py`, `core/webui/routes.py`, `core/webui/server.py`, `core/webui/browser/api_settings.py`, `core/webui/browser/api_service.py`, `autostream_install.sh` (the install-time PIN). For the user's side, see [Getting started](../GETTING-STARTED.md).

### The recovery page

The recovery page under `/offline/` is served by nginx and small CGI scripts, so it works when the coordinator (or, on a dial, the dial service) is not running.

- **Factory reset and log download need the PIN.** The page asks for a nonce bound to the one action, valid 60 seconds and used once, and sends a SHA-256 of the nonce and the PIN. The admin helper, as root, checks it against the user PIN and, within 30 minutes of boot, the install PIN. For a factory reset the check and the reset are one root process, so the page's account cannot reach a reset without the PIN.
- **Reboot needs no PIN.** Anyone at the device can switch it off and on anyway.
- **Guessing is slow.** Four wrong PINs pass without a wait; the fifth starts a back-off from 5 seconds, doubling up to 5 minutes, counted for the device as a whole. A request made during the wait is not looked at. nginx also allows one request a second from an address and three a second in all. The count is kept in `/run/autostream/recovery-pin/`, a root-only directory in memory, so a reboot clears it.
- **Outcomes are journalled.** Each accepted or refused PIN, and the first request refused in each wait, is written to the system journal as `autostream-recovery`, with the action and the uptime only. No PIN, proof or nonce is logged.
- **A device with no PIN.** An appliance with no PIN at all is open here, as its WebUI is. A dial with neither its own PIN nor an install PIN allows these actions only within 30 minutes of being switched on.
- **Refused when unsure.** If the stored PIN cannot be read or trusted, the check refuses rather than opens.

Where: `nginx/cgi/` (`recovery-lib.sh`, `nonce.cgi`, `factory-reset.cgi`, `download-logs.cgi`, `reboot.cgi`), `dial/cgi/`, `supervisor/autostream_admin` (`recovery-nonce`, `verify-recovery-pin`, `factory-reset --recovery`), `nginx/offline/index.html`. For the user's side, see [Troubleshooting](../TROUBLESHOOTING.md).

### Intents: same origin and CSRF

All control from every client goes through `POST /api/v1/intents/<name>`. Before an intent runs:

- **Shape.** The body is a JSON object, sent as `application/json`, at most 64KiB.
- **Origin.** If the request names an Origin, its host must equal the Host header, or the request is refused as `cross_origin`. The same check guards the event stream and the peer relay. nginx has already refused any Host that is not the device's own.
- **CSRF.** A browser's write must carry the session's CSRF token, in the `X-CSRF-Token` header or the body; a stale one is refused and a fresh token is returned with the refusal. Together with the `SameSite` cookie and the JSON body, this stops another web site from acting through a visitor's browser.
- **Who is asking.** A body with no `client` field is a browser. A body with `client` set to `dial:<id>` or `peer:<id>` is a named client: it must not also send a session cookie, and it must send the current protocol number.
- **Role.** The caller's role is compared with the intent's row ([Roles](#roles)). Only rows marked as exposed can be reached over HTTP at all; the settings intents, for example, are reached only through the WebUI's own settings routes, behind the login.
- **Arguments.** Each argument is checked by the row's validator: volumes are integers from 0 to 100, ids have a maximum length, and fields a client may not set (offsets, modes) are refused.

Event streams are limited to 64 in all and 8 per client address, and each stream is closed after about five minutes so that the client reconnects with a fresh snapshot. A replay seek is limited to one a second across the appliance.

Where: `core/webui/protocol/intents.py`, `core/webui/protocol/caller.py`, `core/webui/protocol/stream.py`, `core/webui/protocol/hub.py`, `core/autostream_intents/table.py`. The protocol in full: [Client protocol](../CLIENT-PROTOCOL.md).

### Roles

| Role | Who has it | Intents |
|---|---|---|
| admin | A browser with the login, or any browser while no PIN is in force | Everything below, plus `output.pairing.forget`, `dials.authorize`, `dials.revoke`, `dials.location_ack`; and the WebUI routes listed under [The login and the PIN](#the-login-and-the-pin) |
| playback | A browser without the login; an authorised dial; another appliance, when this one offers control | `outputs.set`, `outputs.want_default`, `outputs.save_default`, `outputs.resume`, `output.pin.submit`, `volume.step`, `volume.set`, `mute.set`, `output.eq.set`, `output.eq.reset`, `repeat.arm`, `repeat.transport`, `repeat.seek` |
| none | A dial not yet authorised, an appliance whose control is off, any named client before setup is finished | None; the refusal names the reason (`dial_not_authorized`, `control_disabled`, `unconfigured`) |

### Dials

- **A dial is authorised once, by the owner.** A new dial shows up on the appliance's Dials card; an admin authorises it (`dials.authorize`), and from then on requests naming that dial get the playback role. Revoking it takes the role away at once. The dial's id is not a secret: it is announced by mDNS, and the role it unlocks is the one any browser on the network has.
- **A dial is a client of the protocol, nothing more.** It never calls owntone-mini and never gets admin.
- **Managing a dial goes through the appliance.** The WebUI's dial pages, behind the appliance login, proxy to the dial's API on port 7842 at the address the dial announced by mDNS. The proxy forwards only the fields each route needs, including the dial PIN the owner typed, caps the size of each answer and refuses redirects.

Where: `core/autostream_dials.py`, `core/webui/dial/management.py`, `core/webui/protocol/hub.py`. For the user's side, see [Dials](../SETUP-DIALS.md).

### Other appliances

An appliance answers another appliance's intents only when its "control" setting is on, and then with the playback role only. A browser on one appliance drives another through a relay that checks the browser's request as its own first (origin and CSRF) and then sends it on as itself. The relay is open to the home network in the same way as the appliance's own state route. See [Appliance federation](../APPLIANCE-FEDERATION.md#the-relay-routes) and, for the user's side, [Multi-appliance](../MULTI-APPLIANCE.md).

Where: `core/webui/peer/relay.py`, `core/autostream_peer_client.py`, `core/autostream_peer_registry.py`.

<a id="the-players-control-api"></a>

## owntone-mini's control API

owntone-mini's HTTP server on port 3689 carries two things: the JSON API under `/api/`, which the coordinator uses to drive owntone-mini, and DACP under `/ctrl-int/`, which AirPlay receivers use to send remote commands back. Any other path is a 404. The listener is on every interface because receivers must reach DACP, so the JSON API is closed by trust rather than by binding.

- **The JSON API answers only the appliance itself.** owntone-mini's `trusted_networks` is `localhost`: its built-in default, and a value the installer writes over any other on every install and update. A request from `127.0.0.1` or `::1` is trusted; any other caller would need the admin password, which is never set on an appliance, so it gets 403. The coordinator reaches the API at `http://localhost:3689`; nginx does not proxy to it and no dial calls it.
- **The settings that decide access are not reachable through it.** `trusted_networks`, the admin password, the bind address and the stored pairings can be neither read nor written over HTTP, so no caller can widen its own access or read keys.
- **No cross-site requests.** Every change is a PUT or DELETE with a JSON body, which a browser sends to another site only after a preflight, and owntone-mini answers no preflight.
- **DACP answers only known receivers, for their own row.** DACP does not use `trusted_networks`. The caller's address must be that of a receiver in owntone-mini's list, hidden group members included. Every command that changes something (volume up and down, play, pause, mute, and the two volume properties) needs a valid `Active-Remote`, and is accepted only when a receiver at the caller's address is on the same output row as the speaker that `Active-Remote` names. A row is a speaker and its hidden members, so a stereo-pair member or a HomePod behind an Apple TV can act for its row. A volume command reaches the named speaker only. Transport commands are passed to the coordinator as reports; owntone-mini does not act on them itself. Anything else under `/ctrl-int/` gets an empty 204.
- **UPnP events answer only subscribed renderers**, as in the listener table. The worst a caller holding a renderer's address could do is report a volume for that renderer.
- **The event channel is local.** Reports go to the coordinator over a Unix socket whose peer credentials are checked.

**Limit:** row membership comes from the group id each receiver advertises over mDNS, and anyone on the network can read it. A fake receiver that copies a real speaker's group id joins that speaker's row as a hidden member, and from the address it advertises it can then set that speaker's volume and send it transport reports. Each forged advert reaches the one row whose group id it copies; a host with several addresses can advertise several. It never reaches the JSON API, the queue, the settings or pairing. This is an accepted limit; a test pins the behaviour.

**Why not bind to loopback:** the bind address is shared by owntone-mini's HTTP server, its AirPlay sockets and its mDNS records. Binding to loopback would cut receivers off from DACP and break AirPlay. Trust by caller address closes the JSON API without that cost.

Where, in owntone-mini: `src/httpd.c` (`httpd_request_is_authorized`), `src/httpd_jsonapi.c`, `src/httpd_dacp.c`, `src/misc.c` (the trust check), `src/owntone_config.c` (the default), `src/upnp_follow.c`, `src/evchan.c`. In the coordinator: `installer/settings-directives.json`, `core/autostream_players.py`. More: [owntone-mini](owntone-mini.md).

## Root and the service account

| Runs as | What |
|---|---|
| The service account, `autostream` | The coordinator (with the WebUI), the monitor, vibra-mini, the Bluetooth service; on a dial, the dial service |
| Its own account | owntone-mini, `owntone`: started as root to bind the PTP ports, it then switches its effective user and group to that account. On an HD dial, the kiosk browser (`autostream-kiosk`). |
| `www-data` | nginx and the recovery page |
| root | The updater and its boot-time retry, the storage guard, log policy and SD-card health timers, the Wi-Fi watcher, and the admin helper when called through sudo. dnsmasq for the hotspot is started as root. |

- **The admin helper is the main way up.** The sudoers rules let the service account run `autostream_admin` with a fixed list of verbs (reboot with a listed reason, restart a service, factory reset, set the host name, set the other names the appliance answers to, update status, turn the update timer on or off, and so on), and nothing else. The arguments are checked inside the helper; the wildcards in the rules only carry them.
- **The recovery page's account has its own short list.** www-data may run exactly: reboot with one fixed reason, update status, a recovery nonce for factory reset or for log download, the PIN check for log download, and a factory reset that checks the PIN itself. Every line is written out in full, with no wildcard.
- **The updater has its own rule.** The service account may run it with exactly `check` or `apply`, nothing else. The WebUI calls it that way, behind the login; the weekly timer runs it as root directly.
- **The updater stages as root**, from GitHub over HTTPS into a directory only root can use, and runs the release's installer as root in a separate systemd unit ([The updater](updates.md#root-only-staging)).
- **The Wi-Fi watcher** runs as root because it drives NetworkManager and the hotspot. Its web side listens on loopback only, and its control routes need the per-boot token described above.

Where: `system/systemd/`, `system/sudoers/autostream_admin`, `system/sudoers/autostream_updater`, `system/sudoers/autostream_dial`, `supervisor/autostream_admin`, `supervisor/autostream_updater`, `supervisor/autostream_update_support.py`, `core/webui/system/updates.py`.

## What leaves the appliance

| To | What is sent | Rules |
|---|---|---|
| AirPlay speakers | The audio stream and now-playing details | Only to speakers the owner selects, on the home network. |
| GitHub (updates) | Release lookups and downloads | HTTPS to GitHub's own API and download hosts only. Nothing about the home is sent. |
| Package sources (installs and updates) | Requests for OS packages, the owntone-mini source from GitHub, or, with full OwnTone, its own package repository | Through the OS package manager and HTTPS, on every install and update. |
| Shazam, through vibra-mini | A fingerprint made from a short sample, when track identification is on | Only the fingerprint leaves the appliance, not the audio. Identification is off until the owner turns it on. |
| Artwork hosts | A request for a cover image | HTTPS only, to a DNS name on the default port; no address literals and no names ending in `.local`; at most two redirects, each checked again; a size cap. |
| The speaker alignment page | Nothing from the appliance itself | The phone's browser opens the page with the speaker list in the part of the address after `#`, which browsers do not send to the server. |

Where: `supervisor/autostream_update_support.py`, `autostream_install.sh`, `installer/lib/owntone.sh`, `installer/lib/vibra.sh`, `core/track_id/vibra_client.py`, `core/autostream_artwork.py`, `core/autostream_align.py`. More: [Track identification](track-id.md); for the user's side, [Track Identification](../SETUP-TRACK-ID.md).

## Limits of the model

These are known and accepted. Each follows from the home-network model in [The model in brief](#the-model-in-brief).

autostream uses plain HTTP on purpose: publicly trusted certificates are not available for `.local` names, and giving every phone a private certificate authority would conflict with a set-up that needs no configuration. It is designed for a trusted home network. It is not suitable for use over untrusted networks, over the internet, or on a network shared with other tenants. The nonce login is appropriate for that setting and is not a substitute for HTTPS.

- **Limit:** a person on the home network can play. By design, anyone who can reach port 80 can choose speakers and change volume, as with the speakers' own apps. The PIN protects administration, not playback.
- **Limit:** no encryption on the home network. The WebUI, the client protocol, the recovery page, the dial API and the traffic between appliances are plain HTTP, so anyone who can watch the network can read requests and responses.
- **Limit:** a session cookie can be replayed. Someone who captures it can use it to reach the settings without knowing the PIN.
- **Limit:** an active attacker is not defended against. One who can intercept and modify traffic (man in the middle) defeats the nonce login.
- **Limit:** a recorded login reveals a short PIN. The login and the recovery page send a hash of a one-time nonce and the PIN, never the PIN itself. Someone who records that traffic can still try every short PIN against the hash offline in moments. A longer PIN costs them more.
- **Limit:** the install PIN can be read by any account on the board. `pin.txt` sits on the boot partition, which is FAT and readable by every local account whatever its file mode. This is accepted because the board runs only the appliance's own accounts.
- **Limit:** a device with no PIN is open. The installer asks for a PIN and warns if none is given. If the owner skips it and sets none later, every browser is admin on that appliance. A dial is open on its port 7842 until a dial PIN is set.
- **Limit:** updates are not signed. A release is trusted because it came over HTTPS from the project's GitHub releases; it carries no signature or checksum of its own.
- **Limit:** the recovery back-off starts again at boot. The count of wrong recovery PINs is kept in memory, so a reboot (which needs no PIN) clears it. Each boot allows about eight or nine guesses before another reboot pays off, so a 4-digit PIN can be found by a script in a day or two of reboots, and the install PIN is a second target for 30 minutes after each boot. The device would be seen rebooting over and over. A PIN longer than four digits is the defence, and the Setup help says so.
- **Limit:** a speaker's row can be joined by a forged advert. The DACP row check trusts the group ids receivers advertise, so a fake receiver can act for one real speaker's volume and transport reports ([owntone-mini's control API](#the-players-control-api)).
- **Limit:** root on the board is everything. A person with a shell as root, or with the microSD card in their hand, has everything. Nothing here tries to defend against them.
