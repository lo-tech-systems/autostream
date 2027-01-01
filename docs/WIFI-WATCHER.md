# Wi-Fi Watcher

For what the watcher is and how it fits, see
[The appliance platform](architecture/platform.md#networking-and-the-wi-fi-watcher).
This page is the detail.

- It runs on the **system** Python, not the app venv, so setup and recovery
  survive a broken venv.
- Autoconnect is disabled on every managed non-AP Wi-Fi profile, so the watcher
  is the only thing that brings a client up.
- It always serves the setup page. nginx routes browser traffic to the watcher
  or to the main web UI by the presence of `/run/autostream-flags/apmode`.

## Persistent network state

Credentials remain in NetworkManager profiles. The watcher persists only the
committed connection identity:

- `/etc/autostream-network.json`: authoritative schema v1 state with
  `connection_name` and optional `connection_uuid`.
- `/opt/autostream/ssid`: legacy compatibility mirror containing the connection
  name only, despite the historical filename.
- `/etc/autostream-wifi-country.json` (root, mode 0644, written only by the
  watcher): the pending Wi-Fi country change, with `version` 1, `from`, `to`,
  `state` (`staging` or `pending`) and `at`. A record that is not a regular
  file owned by root, or fails any field check, is ignored with one warning.
  The country itself lives in `cmdline.txt` as `cfg80211.ieee80211_regdom=`.

Invalid or empty JSON falls back to the legacy mirror. The watcher lazily
resolves and persists a UUID when a legacy name-only profile is used.

## Connectivity preference and the health model

The preference is **wired Ethernet > preferred USB Wi-Fi > built-in Wi-Fi**.
Usable Ethernet wins whatever its subnet, and the idle Wi-Fi client is
disconnected (deferred while playback is active or uncertain).

| Path | Healthy when |
|---|---|
| Wi-Fi client | NetworkManager reports the interface connected to a non-AP profile, it has a non-link-local RFC1918 IPv4 address, and its own default gateway is reachable |
| Wired | It has carrier and any usable non-link-local unicast IPv4 address. A carrier-only cable is reported but is not a usable path |

- A **soft** Wi-Fi failure (carrier up but gateway or IPv4 not yet ready, or a USB
  adapter that is present but NetworkManager shows as disconnected) must last
  **2 full passes** before the path is declared down.
- A **hard** failure (nothing configured, NO-CARRIER, or no client and no USB
  adapter present) counts at once.
- Every pass-counted debounce counts full passes only (see
  [Monitor cadence](#monitor-cadence)).

The gateway check reads the interface's own default route from
`/proc/net/route` and the gateway's neighbour row from `/proc/net/arp`, so it
spawns nothing. Before reading, it nudges the neighbour: one empty UDP datagram
to the gateway's discard port, bound to the interface, which makes the kernel
resolve or revalidate the entry exactly as a priming `ping` would. The row is
read at once, after 20 ms and then every 100 ms for up to one second, so a
fresh association is judged in the same check and a dead gateway costs one
second. Within one full pass the verdict is kept per interface, so only the
first check waits. If the datagram cannot be sent (mid-transition, interface
gone) the table is read as it stands and the failure is logged once at debug.

Each `/network_status` adapter record also publishes `last_activation_failure`
(`{reason, rc, age_seconds}`, or `null` when the adapter's last activation
attempt succeeded or none has run), `policy.empty_scan_streak`
(`{count, threshold}`, the consecutive-empty-scan progress toward the shared
unusable-USB remediation), and `policy.quarantine_reason` (the failure mode
that triggered the current quarantine, empty when not quarantined). The web
UI's network card derives each adapter's status line from these `health.*`
and `policy.*` fields rather than from IP presence alone, so an adapter with
no IP address shows why (association failure, recovery in progress,
quarantined, held back, backing off, connecting) instead of a bare
"Disconnected".

**Freshness and signal fields.** `monitor`
(`last_full_pass_at`, wall-clock; `last_tick`, `full` or `cheap`; `phase`)
says when the facts were last checked with NetworkManager; `updated_at` is the
last publish of any kind. `device.primary_signal` (`dbm`, `grade`, `band`,
`read_at`) is the primary Wi-Fi interface's signal from `/proc/net/wireless`,
graded `strong` at -61 dBm or more, `normal` at -79 dBm or more, else `weak`
(NetworkManager's own conversion of the 65 and 35 percent thresholds, shared
with the dial); `dbm` is `null` when the driver gives no reading. `band`
(`2.4 GHz`, `5 GHz`, `6 GHz` or empty) comes from one `iw dev <ifname> link`
per full pass. The Setup page's Network card shows the reading as, for
example, `Signal: Strong (-56 dBm, 2.4 GHz)`, and hides the line for Ethernet
or when there is no reading. Each adapter
record carries `facts.signal_dbm`. Full passes publish them; a cheap tick
republishes only these readings, and only when one moved by a grade or 5 dB,
as a new snapshot object (a published snapshot is never modified).
`device.primary_ssid` is the SSID of the profile active on the primary and
`device.configured_ssid` that of the saved network, both read through the
profile cache.

## Startup sequence

On startup the watcher clears stale hotspot state, runs first-boot import if its
marker is absent, enforces `connection.autoconnect no` on managed non-AP Wi-Fi
profiles, loads persisted adapter fault state, applies the Wi-Fi country start decision
for a pending change, generates the per-boot control token and then the
root-only token, starts the activation worker, and starts the monitor loop.

## First-boot profile import

autostream owns the whole machine, so on the first boot after adoption the
watcher normalises saved Wi-Fi state (once, guarded by
`/var/lib/autostream/first-boot-import.done`): it imports the currently connected
Wi-Fi profile as the single managed profile, disables its autoconnect, and
**deletes every other saved non-AP Wi-Fi profile** so NetworkManager cannot race
the watcher onto a stale OS/user/installer profile. With more than one active
Wi-Fi connection it keeps the one carrying the default route; with none it
deletes nothing and lets the first-run hotspot own setup. AP/hotspot profiles are
never deleted, per-profile delete failures are tolerated, and every retained or
deleted profile is logged at INFO. The marker is removed by a factory reset
(uninstaller), so a re-adopted device imports afresh. On an already-managed
device the step is a no-op (zero or one saved profile, nothing to delete).

## Operating modes

`device.mode` in the status snapshot is one of `BOOT`, `ONLINE`,
`OFFLINE_RECONNECTING`, `HOTSPOT` or `REBOOT_PENDING`. How the mode is worked
out is in [Operating modes](architecture/platform.md#operating-modes).

## Activation worker

Effectful joins run through one shared activation worker instead of request
threads or inline loop code. The queue is single-slot and guarded by
`STATE.transitioning`, so the watcher has at most one activation in flight.

The worker performs slow, bounded effects: dropping the AP for a single-radio
attempt, running `nmcli`, validating IPv4/health, and rebuilding the AP on
failure. The monitor loop applies the success/failure tail at the next pass:
set active client, clear timers/ledgers, leave setup mode, disconnect a previous
client when needed, and trigger Avahi verification.

Reconnect-to-saved and explicit-reconfigure rollback use a reconnect episode:
one target adapter is tried per monitor tick, and the episode advances only after
the worker result is applied. A posted worker result wakes the loop, and the
tick applies the result before the episode step, so the next target is
submitted within a second of the previous one finishing.

## Monitor cadence

The loop ticks every 15 s. Every tick reads a cheap **fingerprint** of the
network from kernel files, without spawning anything: for each wireless or
wired-named interface (and any adapter NetworkManager listed at the last full
pass) its ifindex, MAC, operstate, carrier, primary IPv4 address, default
gateway and the gateway's neighbour state, plus the modification time of
`/etc/autostream-network.json`. It also nudges each gateway neighbour, so a
dead router shows as a failed neighbour within a tick or two. The fingerprint
never says "healthy"; it only says "different from last tick".
NetworkManager stays the authority for every decision: the fingerprint only
decides when to ask it.

A tick runs the **full pass** (the NetworkManager-backed facts and every
policy step) or stays **cheap**, according to the cadence phase:

| Phase | Meaning | Ticks |
|---|---|---|
| BOOT | No full pass has been healthy yet this boot | every tick full |
| BUSY | A transition is in progress (activation, reconnect episode, hotspot, credential apply, device wait, a connectivity episode or debounce, adapter recovery, a recent active-adapter change, a pending reboot) or the last full pass was unhealthy | every tick full |
| SETTLING | Healthy after a change | every tick full, until 3 healthy fingerprint-stable passes |
| QUIET | Steady state | full only on a trigger, otherwise cheap |

In QUIET a tick runs the full pass when the fingerprint changed or could not
be read, a control action is queued, the loop was woken, a time-gated job is
due (a BSSID survey whose preconditions held at the last full pass, or the
re-scan of a USB adoption candidate that has been scanned before), the log
level is `debug`, or 60 s have passed since the last full pass (the
heartbeat). Three full passes after any change are enough for every
pass-counted debounce to complete. A cheap tick never changes the phase; it
only republishes the Wi-Fi signal when it moved (see below). Playback is not
in the fingerprint, so the playback gates (Ethernet wins, adoption, roam) are
re-evaluated on full passes, at least every 60 s.

**Fail safe.** A fingerprint that cannot be read runs the full pass (three
failures in a row log one warning). A full pass is forced if more than 120 s
have passed without one. If the change detector cannot be created at all,
every tick is a full pass.

**Wake sources.** The sleep between ticks ends early when any control action
is queued (disruptive or not) or the activation worker posts a result. The
woken tick consumes the action (or applies the result) and, for a
non-disruptive action, runs a full pass that publishes the change, so the
web UI can confirm it within a second or two. A disruptive action (`start_setup`,
`reconnect_saved`, `manual_ap`) owns its tick and needs no extra wait; one left
queued while a transition is in flight does not wake the loop again, and is
consumed on the first tick after the transition.

**Read caches.** Inside a full pass each repeated read is answered once:
`nmcli device status`, the `ip -j addr` table, the route table and each
interface's gateway verdict. The loop's local-IPv4 check is derived from the
pass's device row and kernel addresses. The cache serves only the loop thread,
and any NetworkManager write or USB sysfs reset (from any thread) disables it
for the rest of the pass, so a validator polling after a write sees each
change. Across passes, each adapter's permanent MAC, product and vendor are
kept by interface name and kernel ifindex (only a complete answer, for at
most an hour), and each saved profile's mode and SSID for 10 minutes (dropped
on every profile write the watcher makes). A healthy steady-state full pass
costs about three spawns.

**mDNS address set.** The mDNS re-announce compares the per-interface primary
IPv4 addresses from the fingerprint, on every tick kind, so the set cannot
alternate between tick kinds. It covers the fingerprint's interfaces and their
primary addresses only: a secondary address appearing or vanishing does not
trigger a re-announce.

**Logging.** At `info` the cadence logs only entering BUSY or BOOT (with the
reason) and returning to QUIET, each at most once a minute, plus one line at
startup and one line (at most hourly) if the device stays healthy for
10 minutes without reaching QUIET, naming the last fingerprint change. At
`debug` each tick logs one line (`tick: cheap (...)` or `tick: full (...)`,
with the changed fields), and each full pass its read counts.

## Reconnect timing

When connectivity is lost the watcher makes one prompt reconnect on the pass that
notices it. If that does not bring the link back, the next attempts are made once
the gateway has been unreachable for 5 minutes, then at most every 2 minutes.

One case is handled sooner. If NetworkManager reports every Wi-Fi device as
`unavailable` around that prompt attempt (the radio or its authentication service
is restarting, for example during a package upgrade, so the attempt could not
have succeeded), the watcher checks the device state every 3 seconds, in between
its ordinary 15-second passes, and reconnects as soon as a device is available
again. This fast phase lasts at most 60 seconds and runs at most once per offline
episode. It applies only to a device that has been online since boot, never while
a hotspot is up, and it only adds that one reconnect: the passes, their debounce
counters, the 5-minute and 2-minute schedule and every reboot and recovery
threshold are unaffected. A failure with the device available, such as a wrong
password or an access point out of range, follows the schedule above.

## Hotspot purpose table

The hotspot is one state with a purpose, `HOTSPOT(purpose)`. There is no limit
on how often it starts in one boot; the 30-minute session lifetime is the only
rate limit. Automatic purposes are suppressed when a usable wired path is
present (a carrier-only cable does not count).

| Purpose | Entry condition | Deadline | Suppressed by Ethernet | Probe for saved SSID |
|---|---|---|---|---|
| `first_run` | Unconfigured at boot | none (indefinite) | yes | no (nothing saved) |
| `boot_recovery` | Configured, offline at boot | 30 min | yes | every pass (grace 0) |
| `usb_loss_recovery` | Configured, lost client path at runtime | 30 min | yes | every pass (grace 0) |
| `explicit_reconfigure` | User "Change Wi-Fi" | 30 min | no | after 15-min grace; rolls back to previous network at deadline |
| `manual` | User-requested AP | 30 min | no | after 15-min grace |

A recovery hotspot probes cheaply for the saved SSID (a scan works in AP mode
without dropping the AP). When the only client radio is the AP-hosting radio,
rejoining tears the AP down: this is how the single-radio case leaves the hotspot.

**Rejoin prompt (client-count aware).** Before dropping the AP to rejoin, the
watcher counts the stations associated to it (`iw dev <ifname> station dump`,
reported as `hotspot.clients`).

- With **no** station (nobody on the portal), it rejoins automatically.
- With a station, or when the count is unknown (`iw` missing), it keeps the AP
  up and sets `saved_ssid_visible` on `/status`. The setup page then offers
  "Rejoin" (POST `/reconnect_saved`) or "Continue setup" (POST
  `/dismiss_rejoin`, which stops the probe and prompt for the rest of the
  session).
- For user-started sessions, the 15-minute probe grace applies before any probe
  or prompt.

**Setup fields in `/network_status`.** While a hotspot is up, the snapshot
names it so a client with a screen can tell the user what to connect to:
`hotspot.ssid` is the advertised name (empty outside setup, and until the
hotspot has actually come up), alongside `hotspot.reason` (the purpose in the
table above). `device.wifi_configured` is true when a Wi-Fi network is saved;
it is taken from the same pass's facts and distinguishes a first-run device
from one that has a network to return to. Both fields are additive.

## Recovery decision tree

**Recovery ladder.** One pure classifier chooses the action, in the same way at
boot entry, on a USB failure and from inside a recovery hotspot. It takes the
first rung available:

1. Ethernet.
2. The preferred USB adapter.
3. One budgeted USB reset of that adapter.
4. The built-in radio as a client.
5. The hotspot, as a last resort.

Disabled, quarantined, no-IP-suppressed or failure-bound built-in adapters are
not offered as client rungs.

- **Activation never requires carrier.** For Wi-Fi, carrier means associated, and
  association is what activation does. A preferred USB adapter that is merely idle
  reads link-down until the watcher activates it, so it gets a normal activation,
  never a reset.
- **The reset rung** applies only when the preferred USB adapter is condemned by
  the wedged verdict (not merely no-IP), can be reset, has reset budget left, is
  not hosting the hotspot and has not been reset in this offline episode.
  NetworkManager re-activation is tried first. After a successful reset the client
  resumes on the same MAC, lease and IP address, which avoids a visible failover
  and the wait for the mDNS TTL.
- **A wedge that cannot take a reset** goes straight to the built-in radio.
  Quarantine applies at the usual thresholds once resets are used up.
- **Associated but no IP** is ambiguous (it could be the router or DHCP). It has
  its own path: an in-job retry and the no-IP ledger.

**When the ladder holds** (takes no action):

- The active USB adapter reads link-down but has not yet reached the wedged
  verdict (`usb_link_down_debouncing`). Transient drops are left to reconnect;
  only a sustained failure, the `dead_phy` verdict the status snapshot reports,
  condemns it.
- The preferred USB adapter is active, has carrier and is unhealthy, but is not
  yet condemned (`usb_active_no_ip`). The held decision is logged.

Other hold reasons still fall back to the built-in radio.

The rule behind the ladder: a broken USB dongle must never trap the device in a
hotspot on the only working radio. The built-in radio is tried as a client before
a recovery hotspot is hosted, and is returned to from inside one.

**Dead-PHY reset ladder.** For an adapter that is present but wedged (NO-CARRIER
or DOWN, after a 2-pass debounce):

1. USB reset, alternating method A (rebind) and method B (re-enumerate).
2. Fall back to the built-in radio.
3. Quarantine and back off.
4. Guarded reboot, only when offline.

- A target that cannot be reset, has no budget left or is disabled goes straight
  to the built-in radio rather than staying offline. Between reset windows the
  ladder also falls through, without waiting for the next window.
- The reset budget is **2 per 24 h** for the preferred client. **5 in total**
  causes quarantine until the adapter is stable or replaced. Reset history decays
  after 24 h of sustained health.
- Resets run synchronously, gated on `transitioning`, so they never overlap a
  worker activation.

**Runtime USB adoption**: a newly stable USB spare that can see the committed SSID
is validated *before* the healthy built-in is dropped (transactional handover),
gated by playback and by a saved-SSID scan.

**Idle-spare wedge recovery.** The adoption scan for the saved SSID can fail,
return no rows, or work without seeing the SSID. No rows at all from a present
candidate means its radio is wedged, because a working scan always sees some
network.

- **2** empty scans in a row (about 10 minutes at the adoption scan interval) send
  the adapter through `remediate_unusable_usb`, as every other unusable-USB
  detector does.
- With budget left, it is reset and re-scanned on the next pass. A recovered radio
  fails back through the normal adoption path.
- With the budget used up, it is quarantined: no scan and no reset until the
  shared 24 h quarantine expires and it is probed again on a stable pass.

**USB BSSID ownership and roam.** Each interface keeps its own BSSID table, so
a built-in scan can never drive a USB roam.

- An active USB client scans every 60 s: a full rescan while playback is exactly
  `False`, otherwise a cheap read that keeps the table fresh without moving the
  roam-candidate streak. An idle built-in radio is also scanned when convenient,
  for diagnostics only.
- A roam candidate must be fresh and not quarantined, beat the signal margin and
  clear an absolute signal floor (`BSSID_ROAM_MIN_SIGNAL`).
- It must be preferred on 3 eligible scans in a row, then confirmed by a fresh
  scan that still names it. The 15-minute roam and activation holdoff applies.
- Failures and successes on a pin count only against that interface's table.
- At `debug`, every scan logs one line: interface, rescan flag, purpose and the
  strongest BSSID and signal rows for the saved SSID.

**Roaming management preference.** BSSID pinning, the survey and roam loop and
per-BSSID quarantine are on only when the user opts in (the default is off, which
leaves roaming to NetworkManager and the firmware). Turning it off clears any pin
and resets the roam state. The adapter fault ladder (dead-PHY detection,
empty-scan remediation, no-IP backoff, budgeted resets, 24 h quarantine) runs in
both cases, because it works from link state and scan results, not pins. Only the
retry that blames a failed activation on a stale pin depends on the preference.

**Transmit power preference.** The built-in radio's transmit power is chosen on
the Setup page's System panel (Network card): low (6 dBm), medium (12 dBm, the
default) or high (20 dBm). USB adapters are never touched.

- The level is kept in `/etc/autostream-network.json` beside the roaming
  preference. Both are kept whether or not a network is configured.
- The `99-wlan-fix` NetworkManager dispatcher applies it each time a wireless
  interface comes up, and treats any other value as medium. The watcher applies a
  change at once, and applies the level at startup.
- While the setup hotspot runs, low is raised to medium, so the hotspot stays easy
  to reach.
- The status snapshot's `radio` block reports the level, whether there is a
  built-in radio and the power the radio reports (`iw dev <ifname> info`, at most
  every 30 s), since the driver may clamp the request.

**Persistent fault state**: the per-adapter no-IP and reset/quarantine ledgers are
persisted to `/var/lib/autostream/adapter-fault-state.json` (wall-clock
timestamps, translated back to the monotonic clock and pruned by the rolling
windows on load), so a restart, including the 12-hour catch-all reboot, does not
hand a chronically bad dongle a fresh budget.

**No-IP hold-back reset.** An idle USB spare that keeps associating without
getting an IP address is held back by the no-IP ledger. The dead-PHY ladder only
targets the active client, so when a spare reaches the final hold-back the watcher
spends **one** budgeted USB reset on it and clears the hold for a fresh adoption
attempt. If that fails too, the hold-back proceeds. There is one reset per
hold-back episode.

**After a handover.** The ladder tries a plain re-activation before a hardware
reset or a move to the built-in radio. The activation step scans first, so a
vanished access point recovers without a reset, while a wedged radio fails the
re-activation and gets its budgeted reset on the next pass. A wedged radio is
therefore reset one activation attempt later, at most the activation timeout.

- The gate is the debounced connectivity verdict (a condemned connectivity
  episode on the client), not the raw flag, so a newly activated client still
  waiting for its DHCP lease is not condemned. The fact is
  `usb_active_reactivate` for an active preferred USB, and the same step sits
  ahead of `RESET_USB` for a wedged one.
- The `ClientFailed` overlay only carries out the ladder's verdict
  (`ACTIVATE_USB`, `RESET_USB` or `ACTIVATE_ONBOARD`).
- For **45 s** after the active client changes (boot detection, adoption handover
  or recovery activation), a hard connectivity verdict gets the normal
  `CONNECTIVITY_DOWN_DEBOUNCE` debounce instead of condemning on one sample.
  A hard verdict is an active client with its link down, or no active client and
  no recorded USB adapter to reconnect to. This protects a new handover from
  one-sample races (NetworkManager settling, ARP `INCOMPLETE`, an avahi restart),
  and a dead handover is still condemned within the debounce window.

**Manual adapter control** (loopback+token, via `/network_control`):
`disable_adapter` (a disabled adapter is never offered as a client, adopted, or
reset until re-enabled; this is kept across restarts), `enable_adapter`, and
`clear_adapter` (clear an adapter's fault ledgers after replacement).

**Control actions wake the loop**: any queued action wakes the sleep and is
consumed by the next tick (see Monitor cadence). A non-disruptive action
(`set_log_level`, the manual adapter actions, `set_roaming_management`,
`set_wifi_txpower`) is applied and the status snapshot republished by that
tick's full pass. The Setup page shows "Applying..." for a transmit power
change until the status reports the new level, and reports a failure if that
has not happened within 15 seconds.

**Wi-Fi country** (`set_wifi_country`): the country the radios use is the kernel
command line parameter `cfg80211.ieee80211_regdom=XX` in `cmdline.txt`, which
only takes effect at the next boot. The watcher never changes the regulatory
domain at run time. The action needs the per-boot control token and a second,
root-only token (`/run/autostream/wifi-control-root.token`, mode 0600 owned by
root, sent as the `X-Autostream-Wifi-Root` header); only the privileged admin
helper reads it. The body is exactly `action`, `country` (two capital letters),
`request_id` (16 to 32 lower-case hex characters) and `force` (a JSON boolean).
A request that passes validation is queued and handled on the monitor thread
within about a second.

The handler pre-checks the request offline against `/lib/firmware/regulatory.db`
(from `wireless-regdb`): it refuses only when the channel the active client is
associated on lies outside the target country's rules, and `force` overrides
the refusal. A request records first (`/etc/autostream-wifi-country.json`,
state `staging`), then rewrites `cmdline.txt`, then marks the record `pending`.
The result is kept as `regulatory.last_request` and the status snapshot is
republished at once. The results are:

| Result | Meaning |
|---|---|
| `committed` | Record and token written; takes effect at the next restart. |
| `unchanged` | `cmdline.txt` already names this country. |
| `cancelled` | A pending change was undone (the request named the pending change's old country). |
| `refused_channel` | The current channel is outside the target country; nothing written. |
| `busy` | A country check is running after a restart. |
| `failed` | `unknown_country`, `cmdline_write_failed` or `record_write_failed`. |

`regulatory.country` is the token the running kernel was started with, not
necessarily the domain the radio uses after association: on the built-in radio
the global domain follows the router's country information a few seconds after
it joins, so a wrong country there essentially cannot lock the device out. The
token matters before association and for the setup hotspot, and it matters most
for a USB adapter, where the configured country and the router's are
intersected.

**Boot guard.** On the first boot that uses a new token the watcher holds the
boot-window setup hotspot and its two reboot steps (gateway-down and the
12-hour catch-all) while it checks that Wi-Fi works. The check runs in the late
phase of every full pass, before Ethernet may own the pass:

| Observation | Result |
|---|---|
| The Wi-Fi client is healthy | `applied`; the record is removed. |
| Ethernet is usable, there is no saved network, or the Wi-Fi radio is switched off | `applied_unverified`; the record is removed. |
| A hotspot the user opened (manual or Change Wi-Fi) is up | Wait; the unhealthy count restarts. An automatic hotspot does not pause the check. |
| Less than 240 s since watcher start | Wait. |
| After 240 s, unhealthy on two consecutive full passes | The old token is written back, the record removed, and one guarded reboot (domain `wifi_country`) is requested: `reverted`. If the old token cannot be written: `revert_failed`, no reboot. |

When the guarded reboot is refused by the shared limits the old token is still
back in `cmdline.txt` and `last_boot_check.restart_needed` is true; the next
restart from any cause completes the restore. A pending record that no longer
matches either country (someone edited the token by hand) is dropped without a
revert and reported as `superseded`.

Limits to know about:

- After a country change, a configured device whose saved network is unreachable
  offers no boot-window setup hotspot until the check ends (about 270 s from
  watcher start) and, on a revert, one reboot, after which the hotspot comes up
  under the old country. Two automatic hotspot entries are not held (the USB
  loss recovery and the re-entry after a failed credential apply); they do not
  pause the check either.
- `applied` with `"via": "onboard"` means Wi-Fi works on the built-in radio
  while a USB adapter is present but was not confirmed under the new country (a
  USB adapter can be locked out where the built-in radio, which follows the
  router, is not).
- A token the watcher cannot read as two capital letters (for example `00` or
  `gb`) counts as no token, so cancelling or reverting a change made from it
  removes the token.
- A power cut that takes the router down too can put a correct country back:
  if the router is still starting when the check window ends, Wi-Fi is not
  confirmed and the old country is restored. In that case one guarded reboot is
  spent; on the built-in radio the effect is small.

The `regulatory` block of `/network_status` (schema version stays 1; `null`
when the watcher was built without it):

```json
"regulatory": {
  "country": "GB",
  "configured": "IE",
  "pending": {"from": "GB", "to": "IE", "state": "pending"},
  "last_request": {"id": "9f3a61c2d04b7e15", "country": "IE",
                   "result": "committed", "reason": "", "at": 1765200000.0},
  "last_boot_check": null
}
```

`country` is the boot token (empty when none), `configured` the token in
`cmdline.txt`, `pending` is `null` or has `state` `pending` or `verifying`,
`last_request` is `null` until a request in this watcher's life, and
`last_boot_check` is `null` or carries `result` (`applied`,
`applied_unverified`, `reverted`, `revert_failed` or `superseded`), `from`, `to`,
`at`, `restart_needed` and `via`.

**Guarded reboot domains.** Every request passes one shared guard (a persistent
cross-boot cap of **3 reboots per 24 h** plus an in-process throttle):

- **Gateway-down**: connected client but gateway unreachable for **30 min**.
- **Dead-PHY**: only client path dead and offline for **30 min**.
- **12-hour catch-all**: no usable non-hotspot path seen for **12 h** (suspended
  while in setup/AP mode; reset on leaving it).
- **Wi-Fi country check**: the new country did not bring Wi-Fi up within 240 s of
  watcher start and two more full passes (the old country is put back first).

## Key timers

| Timer | Value |
|---|---|
| Monitor loop tick | 15 s |
| Full pass while quiet (heartbeat) | 60 s |
| Stable full passes before going quiet | 3 |
| Boot AP grace (offline → boot-window AP entry) | 60 s |
| Boot automatic-AP-entry cutoff | 15 min |
| Hotspot session lifetime | 30 min |
| User-hotspot probe grace | 15 min |
| Connectivity/USB soft-fail debounce | 2 passes |
| Gateway-down → start reconnect | 5 min |
| Reconnect attempt interval | 2 min |
| Reconnect after the Wi-Fi device was not available: device-state check | every 3 s, for at most 60 s |
| Recovery-hotspot saved-SSID scan | 30 s |
| Runtime USB-adoption scan | 5 min |
| BSSID survey (full rescan when idle, cheap read during playback) | 60 s |
| BSSID roam/activation holdoff | 15 min |
| Gateway-down / dead-PHY → reboot | 30 min |
| No usable path → catch-all reboot | 12 h |
| USB reset budget window | 24 h (2 preferred / 5 total) |
| Cross-boot reboot cap | 3 per 24 h |
| Wi-Fi country check window | 240 s from watcher start, then 2 full passes |

## Implementation map

The installed recovery component is a star topology centered on
`platform/wifi_watcher.py`. The watcher owns global `STATE`, `RECOVERY_STATE`,
locks, constants, startup, and the monitor-loop driver. Split modules are
deployed beside it, each receiving a narrow context object built once at
startup:

| Module | Responsibility |
|---|---|
| `platform/wifi_watcher.py` | Startup, constants, shared state, fact gathering, setup/AP primitives, reboot guard, loop wiring, context composition. |
| `platform/wifi_state.py` | Data-only state module: `NetworkMonitorState`, `state_lock`, and the per-concern state fragments (apply/control/log-level, mDNS, status snapshot, adoption). |
| `platform/wifi_policy.py` | Pure decision core: `Mode`, `HotspotPurpose`, `PURPOSE_TABLE`, `next_mode`, recovery ladder, BSSID roam selection. |
| `platform/wifi_loop.py` | Ordered monitor-loop phases and `step_*` handlers. |
| `platform/wifi_linkstats.py` | The debug-level link-statistics line: `iw` station figures and the gateway round-trip time. |
| `platform/wifi_txpower.py` | The built-in radio's transmit power: applies the chosen level and reads back what the radio reports. |
| `platform/wifi_activation.py` | Single-slot activation worker, activation jobs/results, loop-thread success/failure tails. |
| `platform/wifi_adoption.py` | USB failure fallback, runtime USB adoption, recovery-hotspot rejoin, reconnect-saved episodes, BSSID survey/roam orchestration. |
| `platform/wifi_recovery.py` | Dead-PHY detection, reset/quarantine/no-IP ledgers, guarded reboot persistence, per-adapter recovery facts. |
| `platform/wifi_status.py` | In-memory `/network_status` schema v1 snapshot and adapter health presentation. |
| `platform/wifi_web.py` | Flask setup page, captive-portal endpoints, loopback+token control API. |
| `platform/wifi_config.py` | First-boot profile import, autoconnect migration, steady-state reconnect helper. |
| `platform/wifi_mdns.py` | Avahi hostname repair and mDNS host-record re-announce debounce. |
| `platform/wifi_nm.py` | The bounded `nmcli` client. |
| `platform/wifi_hotspot.py` | AP start/stop/rebuild/clear-stale controller; start/stop own the `/run/autostream-flags/apmode` flag sequencing around AP bring-up/teardown. |
| `platform/wifi_fingerprint.py` | The kernel fingerprint of the network (no subprocess) and the gateway neighbour nudge. |
| `platform/wifi_cadence.py` | Pure cadence: whether a tick runs the full pass or stays cheap, and the BOOT / BUSY / SETTLING / QUIET phase. |
| `platform/wifi_country.py` | The Wi-Fi country: regulatory database pre-check, the `cmdline.txt` token, the pending record in `/etc` and the boot guard. |
| `core/autostream_wifi_network.py` | Shared facts and command-construction primitives: network state, adapter discovery, `nmcli`/`ip` parsing, the kernel route and ARP tables, the per-pass and long-lived read caches, scans, dnsmasq config rendering. |
| `core/autostream_wifi_signal.py` | Wi-Fi signal from `/proc/net/wireless`, the shared Weak / Normal / Strong grading (also used by the dial), and band helpers. |

## API surfaces and logging

**Captive / setup (AP clients, no token):** `GET /`, `GET|POST /setup`,
`GET /networks`, `POST /reconnect_saved`, `POST /dismiss_rejoin`, `GET /status`,
plus the OS captive-portal probe endpoints (`/generate_204`, `/ncsi.txt`,
`/.well-known/captive-portal`, …).

**Privileged loopback control (loopback source AND per-boot token):**
`GET /version`, `GET /network_status`, `POST /network_control`
(actions: `start_setup`, `reconnect_saved`, `set_log_level`, `disable_adapter`,
`enable_adapter`, `clear_adapter`, `set_roaming_management`,
`set_wifi_txpower`, and `set_wifi_country`, which also needs the root token),
`POST /request_ap_mode`.
`POST /request_ap_mode` queues the compatibility `manual_ap` action internally.

**Log levels:** `fatal`, `log`, `warning`, `info` (default), `debug`, `spam`.
Only `warning` / `info` / `debug` are settable at runtime via `set_log_level`;
`debug` must carry a TTL of 60-3600 s and reverts automatically.

The watcher's runtime level follows the web UI's log level: autostream forwards
each change, and the saved level at its own startup, as `set_log_level`. The
mapping and the 1-hour limit on `debug` are in
[Log-Level API](LOG-LEVEL-API.md#partial-application). A restart of the watcher
alone drops the forwarded level and falls back to `AUTOSTREAM_WIFI_LOG_LEVEL`
until the level is next forwarded.

The runtime level also gates werkzeug (the watcher's HTTP server): HTTP
access logging for `/network_status` and other polling requests is only
emitted at `debug`; at `warning`/`info` those lines are suppressed. Werkzeug's
own warnings and errors always surface regardless of the runtime level.

**Link statistics at `debug`:** while the level is `debug` and a Wi-Fi client
is connected, each monitor pass logs one line about the link, about every 15 s
(never more often than every 10 s), for example:

```
Wi-Fi link wlan0: signal -61 [-61] dBm, signal avg -63 dBm, tx bitrate 72.2 MBit/s MCS 7 short GI, rx bitrate 65.0 MBit/s, tx failed +0, sent 1450 kbit/s, gateway 192.168.1.1 3.4 ms
```

The figures come from `iw dev <ifname> station dump`, and the round-trip time
from one `ping` to the IPv4 default gateway; each command is bounded at 3 s.
Counters are differences since the previous line (`reset` if the driver
restarted them), `sent` is the throughput actually transmitted, and a field the
driver does not report is left out. The line shows whether a link that is up is
also good enough to carry several speakers: a weak signal, a low bit rate,
climbing retries or a gateway that answers late all point at the radio rather
than the speakers. Nothing runs at `info` or `warning`.
