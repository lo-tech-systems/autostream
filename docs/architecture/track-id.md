# Track identification

How a playing record gets a title and artwork, and the vibra-mini daemon that makes the fingerprint.

## What it is

Track identification takes a short mono sample of what is playing, has it fingerprinted and looked up, and publishes the title, artist and artwork. Three parts share the work:

- **The monitor** keeps a rolling 16kHz mono copy of each input, taken before gain and EQ ([the monitor](monitor.md#the-identification-snapshot)).
- **The coordinator** decides when to ask, gets the sample, calls the provider, and publishes the result as the `track` part and on the streaming engine's metadata pipe.
- **vibra-mini**, a small daemon, turns the sample into a fingerprint, asks Shazam, and returns the track as JSON. It is the only provider today.

Identification is off until the owner turns it on in Setup.

For how this looks to a user, see [Track Identification](../SETUP-TRACK-ID.md).

Where: `core/autostream_audio_monitor.py`, `core/track_id/`, `core/autostream_config.py` (`track_identification`, off by default).

## When identification runs

Each input's watcher in the coordinator runs its own cycle. A cycle is armed when the input starts capturing, when a session starts or changes source, when a replay starts or seeks, and when the monitor's gap detector hears the silence between two tracks. Arming bumps a generation number, so a result from an older cycle is thrown away when it arrives.

| Step or outcome | Next attempt | Default |
|---|---|---|
| Armed | After the lead-in plus the sample length, so the sample is all new audio | 10 s + 15 s |
| Matched | A refresh, with a random jitter, to catch a change the gap detector missed | 300 s, plus or minus 20 s |
| No match | The retry interval | 5 s |
| Provider or configuration error | A fixed error retry | 30 s |
| Rate limited by the lookup service | A back-off that a re-arm cannot pull earlier | 120 s |
| Rejected by the lookup service | A longer back-off, also protected | 300 s |

- **Only while there is sound.** An attempt runs only while the input is capturing and not silent, or while it is the origin of a running replay.
- **One at a time.** A single process-wide gate admits one identification at once, and the work runs on the coordinator's task pool, never on the poll loop.
- **A known track is kept.** While a re-check runs, and after one that fails, the identified track stays on show.
- **Teardown.** When capture stops or a replay ends, the cycle is cancelled and the input goes back to waiting.

The timings are fields under `track_identification` in `/etc/autostream/autostream.json`, each held within fixed bounds.

| Field | Default | Range | Effect | Setup page |
|---|---|---|---|---|
| `analysis_lead_in_seconds` | 10 | 0 to 30 | Seconds of playback to skip before the first analysis window | Lead-in |
| `refresh_seconds` | 300 | 60 to 900 | Base interval for the periodic refresh after a match | Re-identify every (1 to 15 min) |
| `track_change_silence_seconds` | 1.25 | 0.5 to 5.0 | Minimum gap that counts as a track change | Silence gap (1.0 to 3.0 s) |
| `snapshot_seconds` | 15 | 5 to 20 | Length of audio sent to Shazam | Not shown |
| `retry_seconds` | 5 | 5 to 60 | Delay between retries after no match | Not shown |

A change made on the Setup page applies at once. A change made by editing the file needs `autostream.service` restarted.

Where: `core/autostream_audio_monitor.py` (`_on_capture_started`, `_arm_track_identification_for_session`, `maybe_trigger_track_identification`), `core/autostream_config.py` (`TRACK_ID_DEFAULT_ANALYSIS_LEAD_IN_SECONDS` and the others), `core/monitor/autostream_track_gap_detector.h`.

## One identification

<img src="diagrams/track-id-1.svg" width="760" alt="Sequence of one identification: autostream publishes analysing, asks the monitor for a snapshot and gets mono PCM back, sends it to vibra-mini, which sends a fingerprint signature to Shazam and gets track JSON back, then returns a match or no match; autostream publishes the track part to clients on the event stream and writes the metadata pipe to the engine; a no match is retried after its interval">

*Figure 1. One identification. Green lines carry audio samples, blue lines control and results, amber dashed lines leave the appliance (see the [legend](README.md)). Only the fingerprint signature leaves; the audio stops at vibra-mini. One pass is drawn: after no match or an error the next attempt waits for its interval, and after a match a re-check follows at the refresh time (the table in [When identification runs](#when-identification-runs)). A summary is on [How audio and control move](flows.md).*

1. The input watcher publishes `analysing` in the input's entry of the `track` part.
2. It asks the monitor for `get_id_snapshot` with the input and the sample length (15 s by default).
3. The monitor answers with one JSON line (frames, rate) and then the raw signed 16-bit mono samples. A sample under 5 s is not used.
4. The worker sends vibra-mini one JSON line, `{"type":"recognize","frames":N,"rate":16000,"channels":1,"bits":16}`, then the samples.
5. vibra-mini makes the fingerprint and posts it to Shazam over HTTPS.
6. Shazam answers with the track, or none.
7. vibra-mini answers with one JSON line: matched with title, artist and an artwork URL, not matched, or an error name (rate limited, rejected, network).
8. If the cycle's generation is still current, the input's entry becomes `identified` (or `not_found`, or `error`), and every client gets it on the event stream.
9. On a change of title or artist, the now-playing publisher writes a metadata bundle, with the artwork bytes, to `<fifo>.metadata` beside the FIFO, which the streaming engine passes to the receivers.

Where: `core/autostream_audio_monitor.py`, `core/autostream_monitor_client.py` (`get_id_snapshot`), `core/track_id/service.py`, `core/track_id/vibra_shazam.py`, `core/track_id/vibra_client.py`, `core/autostream_nowplaying.py`.

## The provider interface

The code is provider-neutral but not a plug-in system. A provider is a class that meets the `TrackIdentifier` protocol: an id, and `identify()`, which takes raw 16-bit mono samples and a rate and returns a normalised `TrackIdentificationResult`. Provider-specific objects and errors never leave the provider; the rest of the coordinator sees only normalised results and snapshots.

| Module | Does |
|---|---|
| `track_id/provider.py` | The `TrackIdentifier` protocol. |
| `track_id/models.py` | The result and the public states: disabled, waiting for audio, analysing, identified, not found, error. |
| `track_id/service.py` | `TrackIdentificationService`: calls the provider, logs, and keeps a result cache (6 hours for a match, 10 minutes otherwise) for providers that expose a fingerprint. |
| `track_id/registry.py` | An explicit factory for the built-in providers; an unknown id logs a warning and builds nothing. |
| `track_id/vibra_shazam.py`, `track_id/vibra_client.py` | The Shazam provider and its socket client for vibra-mini. |
| `autostream_identification.py` | Builds the service from the settings, and rebuilds it and hands it to every input watcher when they change. |

**Note:** the service's result cache is keyed by a fingerprint the provider computes. vibra-mini makes its fingerprint internally, so the Shazam provider returns none and the cache is not used with it: every attempt is a fresh lookup.

### Adding a provider

A second provider is a new module under `core/track_id/` meeting the protocol, a line in the registry, its id in `TRACK_ID_KNOWN_PROVIDERS` (settings for any other id are dropped when the configuration is read), any daemon, package or permission it needs in the installer, and tests. The settings already carry a provider id and per-provider settings; the Setup page has the on/off switch and the timing sliders but no provider choice, so that would be a new control there. The steps are in [Adding a track-identification provider](../ADDING-TRACK-ID-PROVIDER.md).

Where: `core/track_id/`, `core/autostream_config.py` (`TRACK_ID_KNOWN_PROVIDERS`).

## vibra-mini

vibra-mini is a narrow fork of the vibra fingerprinting library, kept in its own repository and built at a pinned tag; the installer checks that the checkout is at that tag. It runs as `vibra-mini.service` under the service account with `UMask=077`, and listens on a Unix socket in `/run/vibra-mini/`, a directory the service account owns at mode 0750, so only that account can reach it. The public library interfaces, language bindings and command line of upstream vibra were removed.

<img src="diagrams/track-id-2.svg" width="760" alt="Inside vibra-mini: the socket server takes one client at a time, the request parser reads the JSON line and the samples, the fingerprint generator makes the signature, and the Shazam client posts it; the answer goes back to autostream as one JSON line">

*Figure 2. Inside vibra-mini. It is deliberately small: one socket, one request at a time, one outgoing lookup per request. The file names are in the vibra-mini repository.*

- **The protocol.** Newline-delimited JSON: `ping` (answered with the daemon's version, which the installer uses to skip a rebuild) and `recognize`, one JSON line followed by exactly `frames x 2` bytes. The sample must be 5 to 20 seconds at 16kHz; a request outside that, or a line that is too long, is refused.
- **The client side.** `VibraClient` holds one connection with a lock, so concurrent calls never interleave; a 15 s command timeout covers the lookup; a failed call reconnects and tries once more.
- **Logs** go to `/var/log/autostream/vibra-mini.log`.

Where: `system/systemd/vibra-mini.service`, `installer/lib/vibra.sh`, `core/track_id/vibra_client.py`; in the vibra-mini repository `README.md`, `docs/vibra-fork-api-specification.md`, `daemon/socket_server.cpp`, `daemon/shazam_client.cpp`.

## What leaves the appliance

- **To Shazam:** the fingerprint signature made from the sample, in an HTTPS request from vibra-mini. The request also carries a time zone, a location and a user agent, each chosen at random per request rather than taken from the appliance (vibra-mini's `daemon/shazam_client.cpp`, at the pinned tag). The audio itself does not leave the appliance.
- **To an artwork host:** one HTTPS request for the cover image the result names ([Artwork](#artwork)).
- **Nothing** while identification is off, which is the default.

Where: in the vibra-mini repository `daemon/shazam_client.cpp` (`BuildRequestBody`); `core/autostream_artwork.py`. The full list of outgoing traffic is on [Security](security.md#what-leaves-the-appliance).

## Artwork

A match carries an artwork URL from the provider. Because that URL comes from a third party, fetching it is a security boundary, and the rules live in one place, `core/autostream_artwork.py`, shared by the appliance and the dial.

- **Eligible URLs only:** HTTPS, a DNS host name (no address literal, no `.local` name), no port other than the default.
- **Redirects** are followed by hand, at most two, each checked against the same rules.
- **Bounded:** a 5 s timeout, at most 2MiB, JPEG, PNG or WebP only. The image is normalised (re-encoded when needed) to fit the size an Apple TV will accept.
- **Cached in memory only.** Each input keeps the current and previous image in a two-entry cache; nothing is written to disk. When a new cover is not fetched yet, the previous one, or the bundled placeholder, is shown.

Where: `core/autostream_artwork.py` (`artwork_url_eligible`, `fetch_artwork`, `ArtworkMemoryCache`), `core/autostream_nowplaying.py`, `dial/dial_artwork.py`.

## How a result reaches clients

| Who | How |
|---|---|
| Browsers and dials | The input's entry in the `track` part, pushed on the event stream like any other part. A dial fetches the cover itself from the result's artwork URL, under the same rules. The WebUI's Now Playing card shows the title and artist with the input's icon. |
| AirPlay receivers | The metadata pipe `<fifo>.metadata`: title, artist and the artwork bytes, written by the now-playing publisher when they change (enabled by `AUTOSTREAM_ENABLE_PIPE_METADATA=1` in the unit). In the middle of a session it never starts a second item, so a receiver keeps one now-playing entry. |

Where: `core/autostream_audio_monitor.py` (`_set_ti_snapshot`), `core/autostream_nowplaying.py` (`OwntoneMetadataPipePublisher`), `system/systemd/autostream.service`, `nginx/static/page/home/home_now_playing.js`.

## Rules that bind it

| Rule | Why |
|---|---|
| Only a fingerprint leaves the appliance, and only when the owner turns identification on. | The listener's audio stays in the home. |
| The sample is taken before gain and EQ. | The listener's settings would skew the fingerprint. |
| One identification at a time, off the poll loop. | Low background load; the coordinator loop never waits on the internet. |
| Artwork rules live in one module, shared by appliance and dial. | Two copies of a security boundary drift apart. |
