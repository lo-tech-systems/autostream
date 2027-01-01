# The dial

The dial as a device and as a client of the appliances: discovery, the core and its views, the threads and their locks, its own HTTP API, and how it is kept running. For what the dial does as a product, see [Using the screen](../dial/USING-THE-SCREEN.md); for what it says to appliances, see [the dial protocol](../dial/DIAL_PROTOCOL.md).

## What a dial is

A dial is a remote control on its own Raspberry Pi: a rotary encoder with a push button, and usually a screen. It runs one Python service, `autostream_dial` (`dial_main.py`), as the service account. To the appliances it is just another client of the one [client protocol](../CLIENT-PROTOCOL.md): it reads their state, follows their event streams and sends intents, as the WebUI does. It never talks to an engine and never holds admin rights on an appliance.

Inside, the dial is one core with several views. The **core** (`DialCore`, `dial/dial_core.py`) knows about appliances; a **view** draws. The SPI view draws a small panel itself. On an HD dial, a web page served by the dial's HD server is a second view. How each screen is driven is on [Dial screens](dial-screens.md).

### Kinds of dial

| Kind | Board | Display | What differs |
|---|---|---|---|
| SPI dial | A Pi Zero 2 W class board | A small SPI panel, optionally with touch: 160 by 128 (the default), 128 by 128, 240 by 240, or 320 by 240 | The display profile is a setting, chosen from the appliance; the same service drives every panel. |
| HD dial | A Pi 3, 4 or 5 with KMS | An HDMI or DSI touch panel, 5 inches or more | Installed with `--hd`: adds a kiosk browser (`cog`) and the `hd_kiosk` profile. |
| Knob only | Any of the above | None | If the display stack will not load, a headless stand-in takes its place and the knob still works ([Headless mode](#headless-mode)). An HD dial always runs the stand-in in place of the SPI view. |

Which boards are supported is set out in [Deployment](deployment.md).

Where: `dial/dial_main.py`, `dial/dial_core.py`, `dial/dial_display_profiles.py`, `system/systemd/autostream_dial.service`.

## Finding appliances

- **Browse.** The dial browses mDNS for `_autostream._tcp` (`dial_mdns.py`, through `avahi-browse`). The record says only that an appliance is there: its id, version, protocol number and whether it offers control. Everything else comes over HTTP. The record is described in [Multi-appliance control](../APPLIANCE-FEDERATION.md#mdns-advertisement-schema).
- **One peer client per appliance.** For each appliance sighted, the peer pool holds one `PeerClient` (`core/autostream_peer_client.py`, the same library an appliance uses for its peers). It reads `GET /api/v1/state`, then keeps `GET /api/v1/events` open and holds an immutable snapshot of that appliance. A dropped stream is reopened after 1, 2, 4, 8, 15 and then 30 seconds; a stream silent for 25 seconds counts as dropped. The library uses only Python's standard library and the protocol modules, so a dial can carry it.
- **Announce.** The dial announces itself as [`_autostream-dial._tcp`](../dial/DIAL_PROTOCOL.md#2-mdns-service-types) on port 7842, so an appliance's Dials card can list it.
- **Identity and authorisation.** Every intent names the dial as `dial:<id>`. An appliance gives a dial the playback role only after the owner has authorised it on that appliance; until then the dial is told it is not authorised, and shows that ([Security](security.md)).
- **Versions.** A dial and an appliance on different protocol numbers show a warning on the dial naming which one needs updating: an older appliance is to be updated from its web UI, and a newer one means the dial asks to be updated. Every appliance and dial must be on the same release ([Keeping everything on the same release](../SYSTEM-MAINTENANCE.md#keeping-everything-on-the-same-release)).

Where: `dial/dial_mdns.py`, `core/autostream_peer_client.py`, `core/autostream_peer_http.py`, `core/autostream_peer_registry.py`, `system/avahi/autostream-dial.service`.

## One core, several views

<img src="diagrams/dial-1.svg" width="760" alt="The dial's core and views: one peer client per appliance follows each appliance's events and sends its intents; the clients signal the core, which folds them into one snapshot; the core's request lane sends intents out through the peer clients; the HD server reads snapshots and sends actions, and serves the page in cog its state and events over loopback HTTP, taking actions back; the SPI view reads snapshots and takes effects; the encoder and touch send actions into the core">

*Figure 1. The dial's core and views.* A peer client that moves only signals the core; the core thread reads every moved client and publishes one immutable snapshot. Both views read snapshots; only the SPI view takes effects. Everything that changes an appliance is a core action, whoever calls it, and leaves through the request lane and the peer clients. The page in cog talks to the HD server over loopback HTTP. Line meanings are in the [legend](README.md).

- **The core holds the appliances.** It reads them through one peer client each and folds them into one model: the roster, the focused appliance, now playing, artwork, outputs, EQ, repeat state, warnings, the Wi-Fi link, SD health and update progress, published as immutable snapshots. The speakers list, EQ, warnings and the repeat record are always held, so nothing is fetched when a screen opens. The replay position is the one value read on its own: every 5 seconds while an appliance replays, and once after a seek or stop is accepted.
- **The core imports nothing that draws.** A view holds no appliance state of its own (the HD page only a short-lived value for a control being dragged).
- **The SPI view** (`dial/dial_display.py`) owns the panel. It subscribes to the core, folds each snapshot into the screen that is up, composes frames and pushes them to the display. The HD dial's view is a [web page](dial-screens.md#the-hd-dial).
- **Pure decisions beside the core.** State rules are in `dial_core_state.py`, the focus rule in `dial_core_focus.py` and request checks in `dial_core_requests.py`: functions with no I/O and no clock, so they can be tested exhaustively.

### Which appliance it follows

`choose_focus` decides, from the appliances' own state, which one the dial shows and the knob drives: the one the person picked, else the one the screen was already bound to, else the playing appliance whose track is identified, else the one that started playing first. A replay started from the picker holds focus on its appliance for up to 3 seconds while that appliance has not yet shown the session.

### The request lane and the settle rule

Screens' requests (choose speakers, start a replay, set EQ) go through `RequestLane`, one thread that sends them one at a time, with the replay position reads. The knob's volume and mute have their own worker, so turning the knob never waits behind a slow request, and nor do the HD page's intents or artwork. A reply is folded into a request record the screens read. The **settle rule** says when an accepted request has been overtaken by the appliance's own state, so the value the dial showed while waiting can give way to the appliance's. A refusal comes back as a reason, and a rate-limited reply may ask the dial to wait.

### The interface between core and view

- **Snapshots.** `core.snapshot()` returns the newest `CoreSnapshot` with a plain reference read; no lock is taken. Every change goes through one `_publish` step that changes state under the core lock, builds the next snapshot with a higher sequence number, and wakes waiters and subscribers. A snapshot that ends a fold carries a new `ticks` count and a `TickContext` saying what the fold started from. That is how a view tells a finished tick from the writes made in the middle of one, and it reacts to the finished tick only.
- **Actions.** Everything that changes appliance state on the dial's behalf is a core method: setting focus, setting an output, setting EQ, starting and stopping replay, arming repeat, toggling mute, requesting a fold and so on. Actions return an `ActionResult` and never touch the screen.
- **Notifications.** `core.subscribe(callback)` registers a zero-argument callback, and `core.wait_for_change(seen_seq, timeout)` blocks until something newer than `seen_seq` exists. Several publishes before a consumer runs collapse into one wake, and the consumer reads the newest snapshot, so a consumer that tracks the last `seq` it saw never misses the latest state, though it may skip intermediate ones.
- **Appliance changes.** A peer client that moves only signals the core thread, which reads every moved client's snapshot, maps it with `dial_peer_view` and publishes once, however many moved.

### The effects queue

Some things the core learns are not state but events the screen should react to once: a warning source began or cleared an incident, the update reached its restart phase, a repeat result arrived, a Wi-Fi setup request came to an outcome, or an update start was refused. These are queued as `SourceEffects`, `RepeatEffect` and the other effect types, and read with `take_effects()`.

A thread that is neither the core's nor the view's (the update start's worker, the network helper's callback) reports through `post_effect()` and never writes a screen request itself. So the only writers of the view's requests are the touch thread and the repaint thread, which applies the effects and the timer rows and leaves a pending request for another screen alone.

The screen schedule and the idle clock add three timer rows, `screen_schedule` (the period's re-evaluation and the wait for network time), `clock` (each step of the colon's fade and each minute, while the clock is up) and `backlight_fade` (the steps of a fade). They add no thread: all three run on the repaint loop's timeout wake.

The queue is a channel for one view, not a notification mechanism. Taking is atomic, so two takers would split the effects between them. A second consumer should use `subscribe` or `wait_for_change` and read the snapshot. With no view attached, only the newest `EFFECTS_BACKLOG_MAX` entries are kept.

### The idle hold

When a fold finds nothing playing, the core normally clears what it reports as now playing and the idle state that follows from it. The view registers a predicate with `core.set_idle_hold` that can tell the core to leave things as they are for that tick. It returns true when the panel is asleep or about to sleep on this tick's idle clock, or when a screen is up that the view will not redraw under (an open list, for example) and that its own timeout will close.

It exists because the view and the core each see only half of the question. Only the core knows nothing is playing; only the view knows a list is open or that sleep is due. Without the hold, the core would change what is reported under a screen the user is looking at, and the view would then repaint or wake for a change it had meant to ignore. The predicate is the same decision the view acts on at the end of the tick, with a cleared manual focus treated as already closed, so the two sides cannot disagree.

### Headless mode

If the display stack will not load (an incomplete Pillow install, for example), `dial_main.py` puts a headless stand-in in its place. There is no screen, but the core is still built, started and stopped in the same way, so the appliances are still held, the knob's volume and mute still follow the focused appliance, and the warning and update watches still run. Volume control never depends on the display. An HD dial always runs the stand-in, since its screen is the page, not an SPI view.

Where: `dial/dial_core.py`, `dial/dial_core_model.py`, `dial/dial_core_state.py`, `dial/dial_core_focus.py`, `dial/dial_core_requests.py`, `dial/dial_core_effects.py`, `dial/dial_peer_view.py`, `dial/dial_volume.py`, `dial/dial_display.py`.

## Talking to an appliance

<img src="diagrams/dial-2.svg" width="760" alt="A dial and an appliance: the dial browses mDNS and sees the appliance; it reads the state snapshot and opens the event stream; a knob turn becomes a volume intent; the appliance replies with the new state version and pushes the change as an event to the dial and to every other client">

*Figure 2. A dial meets an appliance and turns its volume.* The dial uses the same three routes as every other client: the snapshot, the event stream and intents. The reply carries the state version the change produced, and the event that follows reaches every connected client, so a browser open on the same appliance moves too. The detailed control path is on [How audio and control move](flows.md).

- **Requests carry who is asking.** Every intent body names the client (`dial:<id>`) and the protocol number, and sends no session cookie. The appliance gives it the playback role, or refuses with the reason.
- **Short timeouts.** A state read waits 2 seconds and an intent 5 seconds, so a slow appliance shows as slow rather than freezing the dial.
- **Several appliances at once.** The dial holds every appliance it can see. The knob drives the focused one; a screen can pick another.

### Configuring a dial

A dial has no setup pages of its own. The owner configures it from an appliance's WebUI, behind that appliance's login, and the appliance [proxies each request](../dial/DIAL_PROTOCOL.md#3-main-appliance-dial-management-proxy) to the dial's API.

<img src="diagrams/dial-3.svg" width="760" alt="Configuring a dial: the browser reaches the appliance's nginx, autostream's dial management proxy checks the appliance login and forwards the request to the dial's API on port 7842, which checks the dial PIN when one is set">

*Figure 3. The configure path.* Two checks are passed in turn: the appliance's login, then the dial's own PIN when one is set.

For how this looks to a user, see [Dials](../SETUP-DIALS.md).

Where: `core/webui/dial/management.py`, `dial/dial_http_server.py`, `dial/dial_pin_service.py`.

## Modules

The modules in `dial/` fall into these groups. Each one's job is listed in [Dial modules](../dial/MODULES.md).

- **Core and model.** `dial_core.py` holds the model and the public actions; `dial_core_state.py` and `dial_core_focus.py` make the pure decisions.
- **Warnings.** `dial_warnings.py` decides which warnings are active; `dial_warning_text.py` holds their words.
- **The SPI view.** `dial_display.py` owns the panel and the repaint thread; `dial_display_compositor.py` builds frames; `dial_screen_machine.py` decides awake, clock or off.
- **Touch.** `dial_touch.py` is the touch state machine; `dial_touch_source.py` reads the controller.
- **HD page.** `dial_hd_server.py` serves the page; `dial_hd_state.py` builds its state; `dial_hd_panel.py` drives the panel.
- **Servers and process.** `dial_main.py` starts everything; `dial_http_server.py` is the management API.
- **Workers and platform.** `dial_volume.py` sends volume and mute; `dial_mdns.py` lists sighted appliances.

## Threads and locks

| Thread | Owner | What it does | Locks |
|---|---|---|---|
| `dial-core` | core | Folds the peer clients' snapshots into one publish when a client signals a change (a fold asked for within 0.4 s of the last one's end waits for that gap) and at the fold interval. Once a second it also does housekeeping: the update watch, warning expiry and the replay position read while an appliance replays. | The core lock, for in-memory work only. |
| `dial-display-repaint` | SPI view | Waits for a core snapshot or an overlay signal, folds the newest snapshot into the screen and paints. The only thread that composes and pushes frames; runs the screen schedule, clock and backlight fade timers on its timeout wake. | The view's locks; reads the snapshot with none. |
| `touch-event-source` | touch | Reads the touch controller and turns touches into taps. Taps call core actions and the view's own screen changes. | Never calls the core while holding a view lock. |
| one per appliance (`peer-<id>`) | peer clients | Holds one appliance's state from its change stream and signals the core when it moves. | Their own. |
| `requests`, `volume-worker`, `network-worker` | workers | Send the screens' requests and the knob's volume and mute through the peer clients, and read the Wi-Fi link. Replies are folded by the core, which queues what they mean for the screen. | None of the core's or view's. |
| `dial-artwork` | core | Short-lived: downloads the focused appliance's artwork when its URL changes. | |
| `dial-info` | SPI view | Short-lived: gathers the info page's rows when the page opens. | |
| `dial-update-start` | SPI view | Short-lived: starts the dial's own update, which can take a few seconds. A refusal is posted to the effects queue, not written to the screen. | Reports through `post_effect()`. |
| `dial-update-check` | core | Short-lived: checks for a newer release. | Reports through `post_effect()`. |
| mDNS browser | peer registry | Keeps the list of sighted appliances that the peer pool holds a client for. | |
| `dial-http` (one thread, one request at a time) | management API | Serves the dial's own API. Calls core actions, not the view's internals. | |
| `dial-control` | control socket | Serves the local control socket. | |
| `dial-gpio` | encoder and button | Reads them and calls core actions. | |
| `dial-reboot`, `dial-shutdown` | network worker | Short-lived: carry out a power request. | |
| `dial-sdmon-probe` | management server | Short-lived: the SD health probe. | |
| `dial-hd`, plus one thread per connection | HD server | Accepts connections on the loopback address and serves each on a thread of its own. Every socket has a short timeout, so a stalled client holds only its own thread. | Never holds a core or view lock while reading or writing a socket. |
| `dial-hd-intent` | HD server | Short-lived: each page intent runs on a thread of its own, which the handler waits on for a bounded time. | |
| `dial-hd-dev`, plus one thread per connection | HD server | The development listener, present only while it is switched on. | |
| `hd-events` | change hub | Turns core change signals into sequence numbers. Each event stream client also has its handler thread. | |
| `hd-panel` | HD panel | Runs the idle clock, the screen machine's events and schedule checks (period deadline, clock jumps, zone changes, the time-sync probe), and writes the backlight, including the fade steps between ticks. | |
| `hd-ddc` | HD panel | Present only with a DDC backlight. Applies the newest wanted level to the panel; the slow bus work happens here, never on a caller. | |

### Locking rules

1. The core lock is held only for in-memory work. It is never held across network or file I/O, a frame push or a subscriber callback.
2. The core lock and the view's locks are never nested, in either order. The view calls core actions outside its own lock, and the repaint thread reads `core.snapshot()` without a lock.
3. Subscriber callbacks run inline on the publishing thread and must only signal (`Event.set`, `queue.put_nowait`, `Condition.notify`). A callback that blocks delays that one publisher and nothing else.
4. Callbacks that the core makes into the view while folding (the EQ veto and the [idle hold](#the-idle-hold)) are plain lock-free reads, because they run on the core thread.

The HD server and panel follow the same rules; see [Dial screens](dial-screens.md#locking).

## The dial's own API

The dial serves a small management API on port 7842 (`dial_http_server.py`). It is not a setup UI for a browser; the appliance's management proxy is its intended caller. Routes that change something need the dial PIN when one is set, with a back-off after wrong guesses, except the two recovery routes, which need an armed window and a person at the dial instead. Its limits and timeouts are on [Security](security.md#on-a-dial).

The dial has two other listeners: the HD page on port 7843 (loopback) and the HD remote view on port 7844, off by default ([Dial screens](dial-screens.md#the-page-server)). The guards in full are on [Security](security.md). The exact requests and replies are in [the dial protocol](../dial/DIAL_PROTOCOL.md#4-dial-http-api-port-7842).

| Route | What it is for |
|---|---|
| `GET`, `POST /configure` | Name, PIN, knob step size, automatic updates and channel, HD remote view. |
| `GET`, `POST /screen/settings`, `POST /screen/level`, `GET /screen/image` | Display profile, layout, brightness and sleep settings; a live brightness level; the last frame drawn, as a PNG, which the appliance shows as a preview. No frame is returned while the PIN keypad is up, nor the frame it leaves behind, because the keypad shows the digits as they are typed. |
| `GET /update/status`, `GET`, `POST /update/check`, `POST /update` | The dial's own [update](updates.md). |
| `POST /recovery/arm`, `POST /recovery/disarm`, `GET /recovery_status` | The forgotten-PIN recovery window, which still needs a person at the dial to finish. |
| `POST /location` | The place, for the clock's sunrise and sunset. |
| `GET`, `POST /sdcard-health` | The card health check. |

A local control socket, `/run/autostream-dial/control.sock`, serves the operator tool `autostream_dial_control.py` on the board itself.

Where: `dial/dial_http_server.py`, `dial/dial_pin_service.py`, `dial/dial_pin_guard.py`, `dial/dial_recovery.py`, `dial/dial_control.py`, `dial/dial_control_protocol.py`.

## Updates, network and card care

- **Updates.** A dial stages a new release, swaps it in at the next boot, checks it and rolls back if the check fails ([The updater](updates.md)). The core watches the update's progress and the screens show it.
- **Network.** The same Wi-Fi watcher as an appliance, started with dial settings, with its own setup hotspot and the same modes ([The appliance platform](platform.md)). The dial reads the watcher's status on loopback for its Wi-Fi icon and setup screens.
- **Card care.** The same storage guard and SD health check as an appliance, without the log-level policy, which only an appliance has.
- **Recovery pages.** The dial's nginx serves the same offline pages and CGIs, and answers only to the dial's own names and IP addresses. Factory reset and log download need a PIN and reboot does not; the dial's Restart uses the reboot CGI ([Security](security.md#the-recovery-page)).

## Startup and shutdown

1. **Before the service.** At boot, the update recovery unit finishes or reverts any update swap. Then systemd starts `autostream_dial` after avahi; two pre-start steps run as root through the admin helper: reconcile the dial's identity, and prepare the backlight.
2. **Build the core first.** `dial_main.py` builds the core, which does no I/O and starts no thread.
3. **Then the rest.** The display (or the headless stand-in), the workers, the encoder and button (`core/autostream_dial_gpio.py`), touch, and the HTTP and HD servers are handed the core.
4. **Start the core.** The core thread starts once the boot splash is on the panel.
5. **Stop.** On exit the core is stopped in a `finally` block. An HD dial leaves its panel lit at the awake level.

The unit restarts the service on failure after 10 seconds.

Where: `dial/dial_main.py`, `system/systemd/autostream_dial.service`, `system/systemd/autostream_dial_update_recover.service`.

## Rules that bind it

| Rule | Why |
|---|---|
| A dial is a client of the one protocol, nothing more. It never calls an engine and never gets admin. | No client logic written twice and no per-surface routes ([Lasting decisions](decisions.md)). |
| One core, several views: appliance state lives in the core, drawing in the views. | The SPI and HD dials cannot disagree about what is playing. |
| Decisions are pure functions beside their kind. | They can be tested without a board or a clock. |
| The core lock is never held across I/O, and core and view locks never nest. | A slow network or panel stalls only its own thread. |
| Volume control never depends on the display. | The knob is the dial's main job. |
| Dials poll slowly unless the screen that needs the data is showing. | Low background load on a small board. |

## Where to add things

New appliance-derived state goes in the core and its snapshot, with the decision logic as a pure function beside its kind: focus in `dial_core_focus.py`, request checks in `dial_core_requests.py`, everything else in `dial_core_state.py`. New screen behaviour goes in the view and reads the snapshot. A screen is one row of the screen policy table in `dial_display.py`; a list screen's row also names the method that builds its rows for painting (`list_state`) and the one that handles a tap on a row (`row_tap`), so nothing else in the view names list screens.

A screen change is asked for with one frozen `ScreenRequest(screen, payload)`, written as a single reference by the touch thread (or by an effect or a timer row on the repaint thread) and opened by the repaint thread, which passes the payload to the screen's opener. The screen's state record says where Back goes (`back_to`, set by the opener from where the screen was opened), falling back to the policy row's.

A new list screen therefore touches five places:

- its policy row and state attribute (`dial_display.py`);
- its state record (`dial_display_state.py`);
- its opener (`dial_display_screens.py`);
- its builder and row tap, in the module that owns the screen;
- its touch surface constant with its geometry row (`dial_touch_surfaces.py`, `dial_touch.py`).

If a view needs to react to a one-off event rather than a state change, add an effect rather than a second snapshot field the view has to diff.
