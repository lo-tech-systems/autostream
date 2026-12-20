# autostream_monitor socket API

This document is the canonical external reference for the `autostream_monitor`
daemon's socket protocol, request/response shapes, and per-command behavior.

For what the daemon is, how it runs, its command-line options, and its
processing order, see [AUTOSTREAM-MONITOR.md](AUTOSTREAM-MONITOR.md).
Implementation-local invariants, concurrency notes, and code-structure details
remain documented alongside the relevant C++ code.

## Transport

The daemon listens on a Unix domain socket and speaks newline-delimited JSON.

- Default socket path: `/tmp/autostream_monitor.sock`
- Each request must be one complete JSON object followed by `\n`. Requests
  are parsed as strict JSON (RFC 8259): no `NaN` or `Infinity`, no trailing
  commas, at most eight levels of nesting. Fields are read from the top-level
  object only; a field of the wrong type (for example `null` where a string
  is expected) counts as absent, and an integer field must be a whole number
- Each request receives exactly one response
- Most responses are a single JSON line
- `get_id_snapshot` and `get_dvr_segment_snapshot` are the only commands that
  may send binary data after the JSON response line
- engineering dump commands (`start_output_dump`, `stop_output_dump`) can be
  driven from the Linux command line using `socat` or `nc -U`:

  ```sh
  printf '{"type":"start_output_dump","path":"/tmp/test.wav"}\n' \
    | socat - /tmp/autostream_monitor.sock

  printf '{"type":"stop_output_dump"}\n' \
    | socat - /tmp/autostream_monitor.sock
  ```

## General Response Shape

Most commands return an ack object:

```json
{"type":"ack","command":"...","ok":true}
```

Or an error:

```json
{"type":"ack","command":"...","ok":false,"error":"reason"}
```

Unknown commands return:

```json
{"type":"ack","command":"unknown","ok":false,"error":"unknown command: ..."}
```

A line that is not a JSON object returns:

```json
{"type":"ack","command":"unknown","ok":false,"error":"invalid JSON"}
```

If the daemon cannot start its socket (another monitor is already listening
on the path, or the path cannot be bound) it exits with status `1`, so
systemd's `Restart=on-failure` tries again. A socket file nothing is
listening on is replaced.

## Data Types

### EQ band

Used by both `set_eq` and `set_output_eq`.

```json
{
  "type": "peak",
  "freq_hz": 1000.0,
  "gain_db": 2.0,
  "q": 0.707
}
```

Supported `type` values:

- `peak`
- `low_shelf`
- `high_shelf`
- `low_pass`
- `high_pass`

Validation rules:

- maximum 16 bands
- `freq_hz` must be `> 0` and `< 22050`
- `q` must be `> 0`
- `gain_db` must be in `[-12.0, +12.0]`

Notes:

- `gain_db` is ignored for `low_pass` and `high_pass`
- an empty band list clears the EQ

### Input index

Commands that target an input use 1-based indexing:

- `1`
- `2`

Any other value is rejected.

## Complete Socket API

### `list_devices`

Enumerates currently visible ALSA capture devices.

Request:

```json
{"type":"list_devices"}
```

Success response:

```json
{
  "type":"ack",
  "command":"list_devices",
  "ok":true,
  "devices":[
    {"hw":"hw:1,0","card":"USB Audio","name":"USB Audio"}
  ]
}
```

Response fields:

- `hw`
  - ALSA hardware address
- `card`
  - human-readable card name
- `name`
  - human-readable device/subdevice name

### `configure_input`

Stores configuration for one input.

Request:

```json
{
  "type":"configure_input",
  "input":1,
  "device":"hw:1,0",
  "silence_threshold_dbfs":-66.0,
  "silence_seconds":30,
  "track_change_silence_seconds":1.25,
  "minimum_playback_seconds":30,
  "input_type":"turntable",
  "dynamic_rate_matching":false,
  "start_after_ms":60
}
```

Request fields:

- `input`
  - input index, `1` to `3`
- `device`
  - ALSA device name in `hw:*` format
- `silence_threshold_dbfs`
  - silence threshold in dBFS
  - valid range: `[-120.0, 0.0]`
  - default if omitted: `-66.0`
- `silence_seconds`
  - time below threshold before the input is considered silent
  - valid range: `[1, 3600]`
  - default if omitted: `30`
- `track_change_silence_seconds`
  - minimum below-threshold gap duration that is treated as a possible track
    boundary; the same per-input amplitude threshold is reused, only the
    duration is independent
  - valid range: `[0.5, 5.0]` seconds
  - default if omitted: `1.25`
  - a runtime configuration change to this value clears any in-progress gap
    candidate but does not reset the `track_change_seq` counter
- `minimum_playback_seconds`
  - minimum playback hold: once this input starts a capture session, that
    session owns playback for this many seconds
  - valid range: `[0, 300]`
  - default if omitted: `30`
  - `0` disables the hold entirely
  - see "Minimum playback hold" below for the exact suppression semantics
- `input_type`
  - one of `turntable`, `cd`, `line`; optional
  - chooses the replay-interrupt probation window (1.25 s for `turntable`,
    0.25 s otherwise)
  - matched exactly; send it in lower case
  - an unknown value (including `Turntable` or a padded value) is accepted
    and treated as not a turntable
  - if absent, the input behaves as `line`
- `dynamic_rate_matching`
  - follow the rate the device actually delivers (see `rate_lock` in
    `get_status`); when `false` the input is treated as delivering the rate it
    negotiated, and a different delivered rate is only reported
  - JSON `true` or `false`, optional; default if omitted: `false`; any other
    form reads as `false`
  - send it on every `configure_input`, because the call replaces the whole
    stored configuration
- `start_after_ms`
  - how much signal, within one second, an input needs before it becomes
    active (see "Activity gate" below)
  - valid range: `[30, 250]`
  - default if omitted: `60`
  - used by every input
  - send it on every `configure_input`, because the call replaces the whole
    stored configuration

Important behavior:

- if the input is stopped, all fields are applied
- if the input is already running, every field except `device` is
  runtime-tunable, including `minimum_playback_seconds`,
  `dynamic_rate_matching` and `start_after_ms`
- changing `device` while running is rejected; the caller must stop the input
  first

Success response:

```json
{"type":"ack","command":"configure_input","input":1,"ok":true}
```

Typical errors:

- `input index must be 1 to 3`
- `device is empty`
- `device must be in ALSA hw:* format (e.g. hw:1,0)`
- `silence_threshold_dbfs must be in the range [-120.0, 0.0]`
- `silence_seconds must be in the range [1, 3600]`
- `track_change_silence_seconds must be in the range [0.5, 5.0]`
- `minimum_playback_seconds must be in the range [0, 300]`
- `start_after_ms must be in the range [30, 250]`
- `stop the input before changing device`

#### Minimum playback hold

Once a live input's capture session starts, it owns playback for
`minimum_playback_seconds` (default 30 s, 0 disables). This exists so a
short `silence_seconds` timeout (tuned for e.g. an automatic turntable's
music-to-music gaps) does not also trip on the session's own start-up
transient: a turntable's start-button thump followed by 15-20 s of
sub-threshold spin-up rumble before the groove is reached would otherwise end
the session (and, with repeat armed, immediately replay a two-second
recording of the thump) well before real music arrives.

- **Live input session-end.** While a capture session is within its hold
  window, an elapsed-silence session-end is suppressed even though the
  debounced above-threshold state has already gone false: the session (and,
  if the repeat feature is recording, its recording) stays open through the
  quiet spell. The hold never overrides an explicit stop (`set_allow_capture`
  going false, `stop_input`, a config/device change) -- only the
  silence-timeout reason is held back.
- **Interrupt probation.** A live edge arriving while a replay is actively
  playing does not interrupt it on its own. It arms a probation gate whose
  sustain window comes from the interrupting input's `input_type`: 1.25 s
  for `turntable`, 0.25 s for any other type or none. Either way the window
  is bounded by a 5 s wall clock.
  The capture-start edge that arms the probation is the activity gate's own
  firing, so the probation begins after the gate's
  `start_after_ms` and the two sustain tests do not overlap. The probation
  needs an unbroken run of signal, counted in the audio the same way as the
  activity gate's: a quiet stretch longer than 10 ms breaks the run, and a
  block that follows a delivery stall adds only the signal it carries.
  If the audio does not sustain within that window, the probation expires
  silently -- replay never stopped, nothing was freed, no status field
  changed -- and the only operator-visible trace is a WARN-level log line.
  It re-arms on the next capture-start edge. The gate exists so that a
  brief transient (a needle bump, a stray click) cannot tear down an active
  replay. Once probation confirms, the crossfade begins: the replay ramps
  down and the interrupting input ramps up together over 1.5 s in the same
  output stream, heard the moment it starts.

  One exception: if the replay is *already* fading out for some other reason
  (a disarm, say), a live edge upgrades that fade in place and takes over
  directly, without probation. The concern probation exists for does not
  apply once a fade is in flight.

What the hold does **not** affect:

- `is_silent` status and VU/level reporting always reflect the true
  above-threshold state, unaffected by the hold.
- Counters (wear/total hours) gate on the instantaneous `is_silent` flag, so
  a held-but-silent session does not inflate accrued time.
- Track-change detection (`track_change_silence_seconds`) runs its own,
  independent, much shorter silence window on both the live and replay
  paths and is never suppressed by the hold.
- `minimum_playback_seconds=0` reproduces pre-hold behaviour exactly.

#### Activity gate

Every input, whatever its `input_type`, becomes active (its `silent` flag
goes false and a capture session can start) only once it has carried
`start_after_ms` (default 60 ms) of signal within one second. Signal is
counted frame by frame on the DC-blocked level: a frame at or above the
silence threshold on either channel, and the 10 ms after it, so the zero
crossings of a tone count while a spike counts its own length plus 10 ms.
The count does not depend on how the audio is split into blocks; the start
is noticed at the end of the block in which the total is reached (blocks
are about 21 ms long on a USB input, up to about 46 ms on Bluetooth). The
signal need not be continuous, and a quiet stretch does not reset the
total. Once active, any single block at the threshold refreshes the
activity as before. The track-gap detector and the recorder's onset gate
keep using the raw per-block flag. The running total is discarded when the
threshold or `start_after_ms` changes and when the input stops.

At debug log level the monitor says why an input became active, and when a
window closed without a start (levels in dB against full scale; "for N ms"
is the signal counted; mean power is the counted blocks' average power, so a
full-scale sine reads -3 dB):

```
[input1] Became active: -32.0 dB peak, -41.3 dB mean power, above -30.0 dB for 64 ms in 3 blocks within 430 ms (start after 60 ms)
[input1] No start: -53.6 dB peak, -56.8 dB mean power, above -60.0 dB for 22 ms in 2 blocks within 48 ms (start after 60 ms)
[input1] Became active: -40.1 dB peak, -52.3 dB mean power, on its first block above -60.0 dB (capture rate unknown)
```

The last form appears only if the capture rate is unknown, when blocks have
no length to count. "Became active" means the input counts as playing; the
capture session itself is logged at INFO level when it starts.

### Silence-timeout tail trim

When a repeat-feature recording session ends because the input's own
`silence_seconds` timeout elapsed (as opposed to a manual stop, a config
change, or shutdown), the trailing silence captured while the timeout was
counting down is silence by definition and is dropped from the RAM buffer at
session close, before replay of that recording can begin. `recording.seconds`
/ `recording.bytes` and replay `duration_seconds` in status responses
reflect the trimmed length. The trim is chunk-based (whole buffer chunks
removed from the tail, with the final partial chunk truncated to its exact
byte boundary) so it is byte-exact, not merely chunk-granular.

Two different cuts can produce this trim, depending on whether the tail
offset gate (below) has a valid marker for the session:

- **Marker-based cut (the normal case, once onset has confirmed).** The
  buffer is cut back to the tail offset gate's last-sustained-run-end
  position plus a 1.0 s pad. This is what excludes lead-out crackle and a
  tonearm clunk from the recording -- see "Onset-gated recording and the
  tail offset gate" below.
- **Silence-timeout fallback cut (no valid marker).** Removes whatever
  amount of trailing below-threshold audio was actually measured for that
  session (not a fixed `silence_seconds`-sized cut), minus the same 1.0 s
  pad. In practice this only applies when onset never confirmed, in which
  case the buffer is empty anyway (nothing was ever committed) and the trim
  is a no-op either way.

Both cuts use the same 1.0 s pad so the trim never bites into the last
audible moment, whichever cut applies.

### Onset-gated recording and the tail offset gate

Further refinements on top of the tail trim above, separating the
repeat-feature SESSION (still starts on the first above-threshold transient,
pre-warming the streaming pipeline during spin-up) from what the RECORDER
actually commits to the RAM buffer, at both ends of the recording:

- **Onset gate (head).** The recorder does not commit any audio to the
  buffer until onset is confirmed: 2.5 s of continuous above-threshold
  signal, measured against the same per-input silence threshold used
  elsewhere. A mechanical start thump cannot sustain 2.5 s, so it is never
  committed; spin-up rumble that sits below the threshold does not advance
  the count either. A single below-threshold block anywhere in an otherwise-
  sustained run resets the count to zero -- the window must be unbroken. A
  CD player (or any source with no start transient) confirms onset the same
  way, roughly 2.5 s after its first note.
- **Pre-roll ring.** While onset is unconfirmed, raw audio is held in a
  rolling ~5 s ring instead of being discarded outright. Once onset confirms,
  the ring's contents are spliced into the buffer (in original order) ahead
  of ongoing live audio, so the confirmed onset's own lead-in is not lost.
  Because the ring holds at least as long as the sustain window, a recording
  whose first block is already above threshold (the CD-player case) still
  has its first notes preserved once onset confirms a couple of seconds in.
  A session that ends before onset ever confirms (a thump with no following
  music) commits nothing at all: the buffer stays empty and there is nothing
  to replay.
- **Pre-roll during an interrupt.** The pre-roll ring is fed from the moment
  a live edge is admitted as a candidate -- probation arming while a replay
  is playing, or a session start from idle -- and keeps being fed straight
  through probation and the crossfade that follows. A session that
  interrupts a replay is heard late (the listener misses probation and the
  crossfade), but its recording is not: once onset confirms, the ring's
  contents -- which include that missed lead-in -- are spliced in ahead of
  live audio exactly as for any other session, so the recording begins at
  the real start of the audio.
- **Tail offset gate (tail).** The onset gate protects the head only; left
  alone, the silence-timeout tail trim keeps everything up to and including
  any lead-out transient (run-out crackle, a tonearm clunk) since each one
  is itself above-threshold and resets the trim's own trailing-silence
  count. The tail offset gate tracks, as audio is committed to the buffer,
  the position at the end of the most recent sustained (>= 2.5 s
  continuous above-threshold, the same window and reset rule as the onset
  gate) run. At session close this position -- plus the same 1.0 s pad used
  by the tail trim -- replaces the measured-trailing-silence cut (see
  "Silence-timeout tail trim" above), so a run-out pop or clunk that cannot
  itself sustain 2.5 s is excluded from the recording, whatever the input's
  own moment-to-moment silence test made of it. The mark only exists once a
  sustained run has actually been committed, which in practice means onset
  has confirmed; a session that never reaches onset falls back to the
  silence-timeout cut, which trims nothing from the (already empty) buffer
  either way.
- **Inter-loop gap.** Since a repeat recording no longer contains its own
  start transient (onset gate) or its own trailing run-out (tail offset
  gate), consecutive replay loops would otherwise wrap directly from the
  last note back into the first with no separation. Each loop wrap inserts a
  fixed 1.5 s silence gap before resuming from the start. The gap is not
  recorded content: `replay.position_seconds` holds steady at the
  just-finished loop's `duration_seconds` for the length of the gap, then
  resets to (approximately) zero once real audio resumes; `duration_seconds`
  itself (computed once, from the recording's own size) is unaffected by the
  gap either way.

None of this affects the minimum playback hold, track-change detection, or
the memory-guard/head-truncation machinery, which all continue to operate
exactly as described above -- a session held open by the minimum-playback
hold with no onset ever reached simply commits nothing, the same as any
other pre-onset session end.

### `set_fifo`

Sets the named pipe path used for output.

Request:

```json
{"type":"set_fifo","path":"/run/autostream-pipes/autostream.fifo"}
```

Validation:

- path must not be empty
- path must be absolute
- path must not contain `..`
- the path must already exist
- the path must be a FIFO

Success response:

```json
{"type":"ack","command":"set_fifo","ok":true}
```

The output thread swaps the path in between blocks, so the reply comes once
it has (within a block, or the wake from idle). If it has not taken the
change within a second the change is withdrawn and the reply is
`{"type":"ack","command":"set_fifo","ok":false,"error":"output thread busy; try again"}`.

The daemon requests a 1 MiB pipe buffer on this path every time it opens
it (including every reopen); a refusal falls back to the default pipe size
with a one-time warning rather than failing `set_fifo` itself. Beyond the
pipe itself, the writer keeps any bytes a stalled reader will not yet accept
in a backlog (capped at 1 s of audio at the output rate) and delivers them
ahead of the next block once the reader resumes, so only a stall longer than
that combined headroom loses audio.

Typical errors:

- `path is empty`
- `path must be absolute (start with /)`
- `path must not contain ..`
- path-existence or not-a-FIFO validation errors

### `start_input`

Starts capture and processing threads for an input.

Request:

```json
{"type":"start_input","input":1}
```

Success response:

```json
{"type":"ack","command":"start_input","input":1,"ok":true}
```

Typical errors:

- `input index must be 1 to 3`
- `input is already running`
- `input stopped unexpectedly; call stop_input first`
- start-up failures from ALSA or libsamplerate setup

### `stop_input`

Stops an input and joins its worker threads.

Request:

```json
{"type":"stop_input","input":1}
```

Success response:

```json
{"type":"ack","command":"stop_input","input":1,"ok":true}
```

Typical errors:

- `input index must be 1 to 3`

### `set_allow_capture`

Controls which input is allowed to write to the shared FIFO.

Request:

```json
{"type":"set_allow_capture","input":1,"allow":true}
```

Behavior:

- only one input may capture to the FIFO at a time
- enabling capture on one input disables capture on the other input(s)
- disabling capture on an input does not stop monitoring; it only suppresses
  FIFO writes
- on a handoff from another input, the output thread resets the output
  auto-trim between blocks before the new input is enabled; the reply waits
  for that (at most a block, bounded at a second)

Success response:

```json
{"type":"ack","command":"set_allow_capture","input":1,"allow":true,"ok":true}
```

Typical errors:

- `input index must be 1 to 3`

### `set_eq`

Sets per-input EQ for one input.

Request:

```json
{
  "type":"set_eq",
  "input":1,
  "bands":[
    {"type":"peak","freq_hz":100.0,"gain_db":3.0,"q":0.707}
  ]
}
```

Behavior:

- applied after sample-rate conversion
- applied at the fixed output rate of 48 kHz
- affects only the selected input

Success response:

```json
{"type":"ack","command":"set_eq","input":1,"bands_applied":1,"ok":true}
```

Typical errors:

- `input index must be 1 to 3`
- `unknown EQ band type`
- any EQ-band validation error

### `set_gain`

Sets per-input preamp gain.

Request:

```json
{"type":"set_gain","input":1,"gain_db":3.0}
```

Validation:

- `gain_db` must be in `[-24.0, +24.0]`

Behavior:

- applied in the float domain after sample-rate conversion
- applied before per-input EQ

Success response:

```json
{"type":"ack","command":"set_gain","input":1,"gain_db":3.0,"ok":true}
```

Typical errors:

- `input index must be 1 to 3`
- `gain_db must be in the range [-24.0, +24.0]`

### `set_hiss_reduction`

Switches hiss reduction on or off for one input and sets its Strength.

Request:

```json
{"type":"set_hiss_reduction","input":1,"enabled":true,"strength":60}
```

Validation:

- `input` must be `1` to `3`
- `strength` is required and must be an integer in `[0, 100]`; `enabled` is
  `false` when absent

Behavior:

- applied in the float domain after sample-rate conversion, after per-input
  gain and before per-input EQ, so the side-chain sees the level the listener
  hears and a treble boost cannot lift the hiss ahead of the filter
- a softening of the treble that follows the programme: it opens fully when the
  music has treble of its own and closes, down to 1 kHz at Strength 100, when
  it has not; at Strength 0 it closes no lower than 4 kHz
- the filter is off for every input until this command turns it on, and the
  setting is not remembered across a monitor restart (the coordinator pushes it
  again)
- turning it on or off fades over 20 ms; moving Strength glides over 30 ms
- an active replay follows a change within about a second; the replay applies
  the origin input's setting
- identification and the repeat recording are fed before this stage, so they
  never see it

Success response:

```json
{"type":"ack","command":"set_hiss_reduction","input":1,"enabled":true,"strength":60,"ok":true}
```

Typical errors:

- `input index must be 1 to 3`
- `strength must be an integer in the range [0, 100]`

### `set_test_noise` (developer only)

Adds synthetic tape hiss to one input, so hiss reduction can be heard on music
that has none of its own. It is not a setting: nothing is saved, the settings
API and the state do not know of it, and it ends when the monitor restarts.
`tools/dev/monitor_test_noise.py` sends it.

Request:

```json
{"type":"set_test_noise","input":1,"level_dbfs":-50.0}
{"type":"set_test_noise","input":1,"off":true}
```

Validation:

- `input` must be `1` to `3`
- unless `off` is `true`, `level_dbfs` is required and must be in `[-80.0, -30.0]`

Behavior:

- independent noise per channel, tilted up by 6 dB above about 4 kHz like tape
  hiss, with a broadband RMS of `level_dbfs`
- mixed in after per-input gain and before hiss reduction, in the live path and
  in a replay of that input (which follows a change within about a second)
- on and off fade over 20 ms
- identification and the repeat recording are fed before this stage and never
  see it

Success responses:

```json
{"type":"ack","command":"set_test_noise","input":1,"level_dbfs":-50.0,"ok":true}
{"type":"ack","command":"set_test_noise","input":1,"off":true,"ok":true}
```

Typical errors:

- `input index must be 1 to 3`
- `level_dbfs must be in the range [-80.0, -30.0]`

### `set_output_eq`

Sets the shared output EQ.

Request:

```json
{
  "type":"set_output_eq",
  "bands":[
    {"type":"peak","freq_hz":1000.0,"gain_db":2.0,"q":0.707}
  ]
}
```

Behavior:

- applied after per-input gain and per-input EQ
- applied before float-to-`int16` conversion and FIFO write
- shared across all inputs
- if the band list is empty, output EQ is cleared
- if all bands are identity peak/shelf bands with `0 dB` gain, the monitor
  uses a quick path that skips filter arithmetic

Success response:

```json
{"type":"ack","command":"set_output_eq","bands_applied":1,"ok":true}
```

Typical errors:

- `unknown EQ band type`
- any EQ-band validation error

### `set_output_gain`

Sets the manual output gain applied after the output EQ.

Request:

```json
{"type":"set_output_gain","gain_db":-2.5}
```

Validation:

- `gain_db` must be in `[-10.0, +10.0]`

Behavior:

- applied after output EQ, before float-to-`int16` conversion
- shared across all inputs
- combined with any active auto-trim: `effective_output_gain_db = output_gain_db + output_auto_trim_db`
- a value of `0.0` is unity gain (default)

Success response:

```json
{
  "type":"ack",
  "command":"set_output_gain",
  "ok":true,
  "output_gain_db":-2.5,
  "output_auto_trim_db":-1.2,
  "effective_output_gain_db":-3.7
}
```

Typical errors:

- `gain_db must be in the range [-10.0, +10.0]`

### `set_output_auto_trim`

Enables or disables automatic output trimming.

Request:

```json
{"type":"set_output_auto_trim","enabled":true}
```

Behavior:

- when enabled, `apply()` monitors post-EQ/gain clipping; if a processed block
  clips (peak > 0 dBFS), the auto-trim attenuation is increased by the overshoot
  in dB so the next block avoids the same clip
- the trim is cut-only: it only accumulates downward, never boosts back
- the trim is session-scoped: it resets to `0.0 dB` on `stop_input` or on
  `set_allow_capture(true)` (input handoff)
- enabling always resets the current trim to `0.0 dB`
- disabling also resets the trim to `0.0 dB`, so the level comes back at once
  (ramped over one output block, about 20 ms, rather than stepped); to keep an
  auto-derived cut, move it into `set_output_gain` first (see
  `effective_output_gain_db` below)
- the minimum allowed auto-trim is `-10.0 dB`

Success response:

```json
{
  "type":"ack",
  "command":"set_output_auto_trim",
  "ok":true,
  "output_auto_trim_enabled":true,
  "output_auto_trim_db":0.0,
  "effective_output_gain_db":0.0
}
```

Recommended workflow for deriving a stable manual gain baseline without losing
ongoing clip protection:

1. Set `output_gain_db` to `0.0` and enable auto-trim.
2. Let audio play through a loud representative track until the trim stabilises.
3. Read `effective_output_gain_db` from the next `get_status` response.
4. Set `output_gain_db` to that value as the new manual baseline.
5. Reset the current trim by either stopping and restarting playback, or by
   toggling auto-trim off and on again.
6. Leave auto-trim enabled so any future peaks can still be cut automatically.

### `start_output_dump`

Begins recording the final processed audio stream to a WAV file.

This is an engineering-only command intended for EQ and SRC validation directly
from the Linux command line while the service is running.  Normal clients (Python
controller, OwnTone) are unaffected.

Request:

```json
{"type":"start_output_dump","path":"/tmp/autostream-dump.wav"}
```

Or, to overwrite an existing file:

```json
{"type":"start_output_dump","path":"/tmp/autostream-dump.wav","overwrite":true}
```

Request fields:

- `path`
  - absolute path to the output WAV file
  - must not be empty, relative, or contain `..`
  - must not already exist unless `overwrite` is `true`
  - if it exists, it must be a regular file (not a directory, FIFO, etc.)
  - the parent directory must be writable
- `overwrite`
  - if `true`, an existing regular file at `path` is truncated and replaced
  - defaults to `false`

Behavior:

- the WAV file is opened immediately and a 44-byte placeholder header is written
- audio frames are tapped after all processing (SRC, per-input gain/EQ,
  mixing, output EQ, output gain, auto-trim) and after float-to-`int32`
  conversion - the same 32-bit internal representation the output stage also
  feeds to the FIFO in native mode
- **the dump always records this 32-bit representation, in BOTH `--compatible`
  and native mode** - it documents the internal DSP output, not the wire. In
  `--compatible` mode the FIFO itself is narrowed to 16-bit, but the dump tap
  sits upstream of that narrowing, so the WAV file stays a 32-bit container
  and the sample RATE follows the active output descriptor: `48000` Hz / 2ch /
  32-bit in native mode, `44100` Hz / 2ch / 32-bit in `--compatible` mode (the
  internal DSP chain, including the resampler and EQ, runs at that same
  descriptor rate in both modes)
- the tap sits on the single mixed output stream the output stage writes to
  the FIFO, so it captures whichever source is actually contributing -- a
  live input, the replay, or both together during a crossfade; an input
  that is not currently feeding the output contributes nothing
- pre-fill frames (the 0.5 s buffer the output stage accumulates whenever the
  stream starts writing from idle) are captured; the WAV starts from audio
  time zero
- recording continues across silence gaps and FIFO stalls - it stops only when
  `stop_output_dump` is called or the daemon shuts down
- a bounded in-memory ring (≈ 2.97 s) decouples the audio thread from disk I/O;
  if the ring fills (e.g. a sustained disk stall), frames are dropped and counted
  in `dropped_frames` rather than blocking audio delivery

Output format: PCM WAV, always a 32-bit integer container / 2 channels; sample
rate matches the active output descriptor (`44100` Hz with `--compatible`,
`48000` Hz otherwise) -- see the always-32-bit note above.

Success response:

```json
{"type":"ack","command":"start_output_dump","ok":true,"path":"/tmp/autostream-dump.wav"}
```

Typical errors:

- `dump already active; call stop_output_dump first`
- `path is empty`
- `path must be absolute (start with /)`
- `path must not contain ..`
- `file already exists; use "overwrite":true to replace`
- `path exists but is not a regular file`
- `parent directory is not writable: ...`
- `failed to open output file: ...`

### `set_repeat_enabled`

Global enable + codec policy for the "repeat" feature (record the streamed
audio into an in-RAM buffer, and loop it back once armed -- see
`set_repeat_armed` below). A live setter, not a debounced reload.

Request:

```json
{"type":"set_repeat_enabled","enabled":true,"codec":"auto","target_minutes":33}
```

Request fields:

- `enabled`
  - `true` to record every capture session; `false` to disable
- `codec`
  - one of `auto` (target-duration selection picks a tier from free RAM
    once, when the recording arena is planned at enable time -- see below),
    `mp2_160`, `mp2_192`, `mp2_224`, `mp2_256`, `mp2_320`, `mp2_384`, or
    `pcm` (pinned; the arena is still capped at usable RAM, so a pinned
    codec degrades DURATION rather than quality when the target does not
    fit)
  - defaults to `auto` if omitted or empty
- `target_minutes` (optional, integer, 10..600)
  - the recording duration the arena is planned to hold. The plan is
    derived once, at enable time, from currently-usable RAM (MemAvailable,
    minus a 96 MiB free-RAM floor). Selection: PCM s16 if PCM's footprint
    for `target_minutes` fits usable RAM; else the highest legal MP2
    stereo bitrate (160/192/224/256/320/384 kbps) whose footprint fits, never below
    160 kbps; below the 160 kbps floor the arena is capped at usable RAM
    and DURATION degrades instead -- the achieved capacity is what
    `max_recording_seconds` then reports (requested vs delivered; see
    `requested_minutes` in the status block). If omitted entirely, the
    currently-configured value is left unchanged (defaults to 33 minutes
    the first time the daemon is started, never reset back to 33 by a later
    call that simply doesn't mention it). Out-of-range values are clamped
    to [10, 600]. The arena is a fixed reservation, not a per-session gate:
    a recording longer than the arena's capacity keeps running and wraps,
    holding the most recent audio (`recording.truncated_head`). Changing
    `target_minutes` (or the codec) while enabled frees the arena and
    re-plans it, discarding any recording in progress.
  - The web UI's Settings page offers a "Vinyl (33 minutes)" / "CD (80
    minutes)" choice (set via the persisted `repeat.target_minutes` setting;
    see `core/autostream_config.py`'s `RepeatConfig`). Direct config-file
    edits still accept any value in [10, 600].

Behavior:

- turning `enabled` **on** takes effect at the next capture session; a
  session already in progress when this arrives is not retroactively recorded
- turning `enabled` **off** stops any in-progress recording and frees the
  buffer (a finished-but-unreplayed recording is freed too). The ack comes
  at once; if a replay is playing, its memory is returned a few tens of
  milliseconds later, once the replay has stopped reading it
- changing `codec` or `target_minutes` while `enabled` stays `true` does not
  affect a recording already in progress; both are read fresh at the next
  session start. This is the raw socket-command contract: a single
  `set_repeat_enabled` call with `enabled` unchanged never itself tears down
  a session. The web UI's buffer-target dropdown gets an immediate effect on
  top of this contract by issuing two calls -- `enabled:false` then
  `enabled:true` with the new `target_minutes` -- so the `enabled:false` edge
  frees any held buffer (including hard-aborting an active replay, per the
  `enabled` **off** behavior above) and the `enabled:true` edge re-arms at
  the new target. Direct config-file edits to `target_minutes` are not
  live-applied at all; they take effect only at the next daemon start or
  reconnect resync.

Success response:

```json
{"type":"ack","command":"set_repeat_enabled","ok":true}
```

Typical errors:

- `codec must be one of auto|mp2_160|mp2_192|mp2_224|mp2_256|mp2_320|mp2_384|pcm`

- turning `enabled` **off** while replay is active hard-aborts it (no fade)
  and frees the buffer, since the feature itself is going away

### `set_repeat_armed`

Session arm/disarm for the "repeat" feature's replay path. Not persisted;
process-global (visible to all connected browsers) and reset by a daemon
restart.

Request:

```json
{"type":"set_repeat_armed","armed":true}
```

Behavior:

- `armed:true` while a finished recording is sitting idle (no capture session
  in progress) starts replay **immediately**
- `armed:true` while a capture session is still recording takes effect at
  that session's capture-stop: replay begins right away, in the same status
  update that reports the session as stopped (no snapshot ever shows
  `is_capturing:false` with `repeat.armed:true` and non-zero recorded bytes
  but `repeat.replay.active:false`)
- `armed:false` while replay is active starts a 1.5 s fade-out; once complete,
  replay stops and the recording is retained (re-armable) rather than freed
- `armed:false` at any other time is just a flag clear (nothing to interrupt)

Success response (always `"ok":true` -- there is no rejectable input beyond
the boolean itself). `state`, `armed` and `position_seconds` reflect the
engine immediately after the call; an older Python client that only reads
`ok` keeps working unchanged:

```json
{"type":"ack","command":"set_repeat_armed","ok":true,
 "state":"replaying","armed":true,"position_seconds":0.0}
```

### `repeat_stop`

Stops an active replay. Idempotent -- acks `"ok":true` in every daemon
state, including when nothing is playing.

Request:

```json
{"type":"repeat_stop"}
```

Behavior:

- Clears the session-arm flag unconditionally, in every state (a stop also
  disarms)
- While replay is active, starts the same 1.5 s fade-out `set_repeat_armed`'s
  disarm does; once complete, replay stops and the recording is retained
  (re-armable), not freed
- While a fade-out is already running (a disarm, or a live-interrupt fade),
  a stop request has nothing further to do -- the fade already ends in the
  held state
- In every other state (nothing playing, or a live source is recording),
  a no-op beyond clearing the arm flag

Response:

```json
{"type":"ack","command":"repeat_stop","ok":true,
 "state":"fading_out","armed":false,"position_seconds":12.4}
```

`state` is the lowercase daemon state (`idle`, `recording`, `hold`,
`replaying`, `fading_out`, `pending`) after the call. `position_seconds` is
the replay engine's current position; 0 when nothing is or was replaying.

### `repeat_seek`

Moves the replay position, or starts a replay from a given position in a
retained (held) recording.

Request:

```json
{"type":"repeat_seek","position_seconds":0}
```

`position_seconds` is optional; a missing field means `0`, which restarts
the recording from its head.

Behavior:

- While a finished recording is sitting idle (held, nothing playing): arms
  the session and starts replay at `min(max(position_seconds, 0),
  duration)`, exactly as `set_repeat_armed` with `armed:true` would, plus
  the requested start position
- While replay is active: seeks the running session to the same clamped
  position; applied by the replay thread at its next decode batch, so this
  never blocks the caller
- Seeking to exactly the recording's duration lands at end-of-buffer: the
  next read is empty, so the normal loop-wrap runs (the 1.5 s inter-loop
  gap, then a restart from the head) -- "seek to the end" behaves as
  "restart after the gap"
- Rejected (`"ok":false`, engine state unchanged) when: the position is not
  finite or negative (`invalid_position`); the feature is disabled
  (`repeat_unavailable`); a live source is currently recording
  (`source_active`); a fade-out is in progress (`fading_out`); or there is
  no recording to seek into, idle or an empty held buffer (`no_recording`)

Success response:

```json
{"type":"ack","command":"repeat_seek","ok":true,
 "state":"replaying","armed":true,"position_seconds":0.0}
```

Rejection response (`state`/`armed`/`position_seconds` still reflect the
engine, unchanged by the rejected call):

```json
{"type":"ack","command":"repeat_seek","ok":false,"error":"source_active",
 "state":"recording","armed":false,"position_seconds":0.0}
```

### Digital Vinyl Recorder (Buffered Playback Controls)

Fork-only extension; a mainline daemon rejects these commands as unknown.
While disabled (the default) behaviour is identical to mainline. Enabling
turns repeat recording always-on; pause/seek behind live renders from the
recording while capture keeps appending, and catching up to the live edge
hands back to the live source. Capture stopping under live listening
acts on the loop mode at once: `repeat_all` starts rendering the first
track, `once` marks the transport `ended` (Play then restarts from the
first track). Explicit behind playback is preserved and new input
appends muted; live-waiting playback jumps live on new input. Positions are
seconds on the recording's absolute timeline: deleting or evicting
earlier tracks never renumbers later ones.

#### `set_dvr_enabled`

```json
{"type":"set_dvr_enabled","enabled":true,
 "max_recorded_silence_seconds":3,"auto_clear_seconds":7200}
```

- `enabled`: turns the buffered controls on or off. Turning it off stops
  any DVR rendering and, if DVR was what turned repeat recording on,
  turns that back off; a recording the repeat feature had already
  enabled is left alone.
- `max_recorded_silence_seconds` (optional, `[0, 30]`, default `3`): the
  most of a consecutive below-threshold run the recorder encodes, so a
  long inter-track gap is capped in the recorded timeline. Omitted keeps
  the current value.
- `auto_clear_seconds` (optional): how long the buffer may sit with
  neither input nor playback before it resets, and within which a new
  side appends to the held recording instead of replacing it. One of
  `120`, `180`, `300`, `600`, `900`, `1800`, `3600`, `5400`, `7200`
  (the default), or `null` for never. Omitted keeps the current value.

Both knobs are validated before either is applied, and may be updated
with `enabled` unchanged. The ack is the plain ack shape; a rejected
knob answers `ok:false` with
`max_recorded_silence_seconds must be in [0, 30]` or
`auto_clear_seconds must be a step in [120, 7200] or null`.

#### `dvr_transport` and `dvr_loop`

```json
{"type":"dvr_transport","command":"pause"}
{"type":"dvr_transport","command":"seek","position_seconds":42.5}
{"type":"dvr_loop","mode":"cycle"}
```

`dvr_transport` commands: `pause`, `play`, `toggle`, `next`, `previous`
(segment boundaries), `seek`, `go_live`, `stop`, plus the buffer edits
below. `position_seconds` carries the target for `seek` and the edits;
`from_position_seconds` is used only by `boundary`.

- `clear`: with no `position_seconds` (or a negative one, or one
  at/past the live edge), empties the buffer and starts a new epoch;
  recording in progress keeps capturing into the fresh buffer. With a
  position before the edge, drops everything before it.
- `delete`: removes the one closed track starting at `position_seconds`;
  its range stays as a hole playback skips, and later tracks keep their
  times. The still-recording track cannot be deleted
  (`not_deletable`); deleting the only kept track clears the buffer.
- `merge`: joins the track starting at `position_seconds` to the
  previous one (`merge_rejected` when there is no such boundary, or a
  deleted range lies between them).
- `boundary`: splits a track at `position_seconds`, as recognition
  confirms a predicted end. With `from_position_seconds`, moves that
  existing boundary to `position_seconds` instead. Guarded splits and
  moves answer `boundary_rejected`.

`dvr_loop` modes: `once`, `repeat_all`, `repeat_track`, and `cycle`
(advance to the next of the three). Only the canonical names are
accepted on the socket: the pre-rename `repeat_side` answers
`invalid_loop_mode` here (a persisted config carrying it is
canonicalised by the coordinator before it reaches the daemon), and
status and acks always emit the canonical name.

Both commands ack with `ok`, `state`
(`live`|`playing`|`paused`|`ended`), `loop_mode`, `paused`, `live_mode`
(`live`|`live_waiting`|`behind`: following the input, awaiting input
while keeping/resuming playback position, or explicit behind-live
playback). With no input, `go_live` enters `live_waiting` at the
current position, resuming Repeat playback if paused; paused `once`
alone jumps to the recorded end and waits silently,
`position_seconds`, `live_edge_seconds`, `transport_command` (the
command as sent; empty for `dvr_loop`), `segment_count`, and `epoch`.
The ack position is where the command put playback, not where the
rendering snapshot still is. Rejections carry `error`:
`dvr_unavailable` (DVR off), `replay_active` (a plain repeat replay is
running), `invalid_position`, `invalid_loop_mode`, `unknown_command`,
`not_available`, `not_deletable`, `merge_rejected`, or
`boundary_rejected`.

#### `get_status`: the `dvr` block

`get_status` gains an additive top-level `dvr` block, beside `repeat`,
inert while DVR is off:

- `enabled`, `rendering`, `paused`, `state`, `live_mode`, `loop_mode`:
  as in the transport ack above.
- `position_seconds`, `live_edge_seconds`, `behind_live_seconds`: the
  playback position, the recorded edge, and their difference.
- `segment_index`: the segment at the playback position, or `-1` in a
  gap or before the first segment.
- `epoch`: bumped whenever the buffer resets, so clients can tell a
  fresh timeline from the held one.
- `evicted_tracks`: whole oldest tracks dropped to fit the buffer.
- `side_breaks[]`: `{at_seconds, gap_seconds}` where one side ended and
  the next was appended.
- `deleted_ranges[]`: `{start_seconds, end_seconds}` holes left by
  `delete`.
- `segments[]`: `{start_seconds, end_seconds, closed}` per track; the
  still-recording track is last with `closed:false` and its end at the
  live edge.

Segment naming is coordinator-side: when a segment closes, or has
recorded enough programme, the coordinator recognises it via the
track_id service and caches title/artist/album/artwork on the segment
in the published state block (`name_state`
pending|identified|not_found|error, plus the name fields). Those fields
are not in the monitor's own `dvr` block above. Behind live in a named
segment, Now Playing shows that segment's track; at the live edge the
live identification owns it, unchanged.

#### `get_dvr_segment_snapshot`

```json
{"type":"get_dvr_segment_snapshot","start_seconds":42.5,"max_seconds":20}
```

Decodes that slice of the recording to 16 kHz mono s16le, with the same
binary-payload ack shape as `get_id_snapshot` (`format`, `rate`,
`channels`, `frames`, then `frames * 2` bytes). `max_seconds` defaults
to `20` and is clamped to `1..32`. It rejects with
`no segment audio available` while DVR is off, before anything is
recorded, or when the offset is at or past the live edge.

#### `dvr_debug` (developer only)

Saves and restores named DVR debug captures (buffer, segments, names)
under `AUTOSTREAM_DVR_DEBUG_DIR`, or `/var/lib/autostream/dvr-debug`
when that is unset. Actions: `list`, `save`, `restore`, `delete`
(each but `list` takes a `name` of letters, digits, `.`, `_`, `-`, at
most 64 characters; `save` also takes the coordinator's `names_json`),
and `save_state` / `restore_state` for the transport position alone.
The ack carries `ok`, `names`, `names_json`, `paused`, `audio_bytes`,
`position_seconds`, and `live_edge_seconds`, plus `error`
(`invalid_name`, `invalid_action`, `not_found`, or the filesystem
error) on rejection.

### `debug_fail_input` (test-only)

**Test-only. Rejected unless the daemon was launched with `--test-hooks`
(never true in production).** Arms a one-shot flag that makes the target
input's capture thread take the exact same exit path as a genuine
unrecoverable ALSA read error on its next loop iteration -- i.e. it self-stops
(`is_started:true`, `is_running:false`), exactly the state the watchdog
auto-restart loop in `AudioMonitor::run()` polls for. Everything downstream
of that point (the watchdog's teardown-then-restart sequence, the repeat
controller's `notify_input_stopped()` handling) runs completely unmodified;
only the trigger is synthetic. This lets `tools/dev/repeat_test_driver.py`
exercise the watchdog path deterministically -- unloading the ALSA loopback
kernel module does not work because the daemon's own open PCM handle pins
the module (`rmmod` fails with "module in use").

Request:

```json
{"type":"debug_fail_input","input":1}
```

Success response:

```json
{"type":"ack","command":"debug_fail_input","input":1,"ok":true}
```

Typical errors:

- `test hooks not enabled` (daemon was not launched with `--test-hooks`)
- `input index must be 1 to 3`

### `stop_output_dump`

Stops the current recording, flushes buffered data, patches the WAV header with
the final data sizes, and closes the file.  No-op if no recording is active.

Request:

```json
{"type":"stop_output_dump"}
```

Success response:

```json
{
  "type":"ack",
  "command":"stop_output_dump",
  "ok":true,
  "was_active":true,
  "frames_written":441000,
  "dropped_frames":0
}
```

Response fields:

- `was_active`
  - `true` if a recording was in progress before this call
  - `false` if no recording was active (the call was a no-op)
- `frames_written`
  - total stereo frames written to disk for the recording that just stopped
- `dropped_frames`
  - total stereo frames dropped because the ring buffer was full
  - non-zero values indicate the recording has gaps (typically caused by a disk
    or filesystem stall on the target device)

Notes:

- if the daemon crashes mid-recording, the WAV header will have zero sizes but
  the raw `s16le` audio data begins at byte offset 44 and can be recovered
- the response always has `"ok":true`; there is no failure path for `stop_output_dump`


### `set_log_level`

Changes the daemon log level at runtime.

Request:

```json
{"type":"set_log_level","level":"warning"}
```

Accepted request values:

- `fatal`
- `log`
- `warn`
- `warning`
- `info`
- `debug`
- `spam`

Success response:

```json
{"type":"ack","command":"set_log_level","ok":true,"level":"warning"}
```

Normalized response levels are:

- `warning`
- `info`
- `debug`
- `spam`

Typical errors:

- `unsupported log level`

### `get_status`

Returns a full snapshot of the monitor state. The coordinator mirrors the
`fifo`, `underruns`, `ring_drops` and `output_thread` blocks into the
`output_health` field of the `monitor` state part.

Request:

```json
{"type":"get_status"}
```

Optional request fields:

- `reset_peaks` (default `false`): after reading them, restart the windows
  behind `output_clip_dbfs` and each input's `poll_peak_dbfs`. The
  coordinator's own status poll sends `true`; it is the one reader of those
  windowed peaks. Any other reader leaves them alone, so a plain `get_status`
  changes nothing. The coordinator and the monitor must be upgraded together:
  an older coordinator never resets the peaks, and the Setup level meter
  would then hold its maximum
- `vu_history` (default `true`): `false` sends each input's `vu_history`
  with an empty `bins` array, for callers that want a field or two

Success response:

```json
{
  "type":"status",
  "monitor_build":"0.2.0",
  "log_level":"warning",
  "output_rate":48000,
  "output_bits":32,
  "output_channels":2,
  "output_format":"native",
  "src_quality":"medium",
  "src_source":"auto",
  "output_clip_dbfs":0.0,
  "output_gain_db":0.0,
  "output_auto_trim_enabled":true,
  "output_auto_trim_db":-3.4,
  "effective_output_gain_db":-3.4,
  "output_dump":{
    "active":false,
    "path":"",
    "frames_written":0,
    "dropped_frames":0
  },
  "fifo":{
    "stalled_seconds":0.0,
    "no_reader_bytes":0,
    "overflow_bytes":0,
    "overflow_events":0,
    "error_bytes":0,
    "write_errors":0,
    "stranded_bytes":0,
    "opens":1,
    "stall_events":0,
    "stall_max_seconds":0.0,
    "pipe_bytes":1048576,
    "backlog_bytes":0,
    "backlog_peak_bytes":0,
    "backlog_capacity_bytes":384000
  },
  "underruns":{
    "live1":0,
    "live2":0,
    "live3":0,
    "replay":0
  },
  "ring_drops":{
    "live1":0,
    "live2":0,
    "live3":0,
    "replay":0
  },
  "repaid":{
    "live1":0,
    "live2":0,
    "live3":0,
    "replay":0
  },
  "forgiven":{
    "live1":0,
    "live2":0,
    "live3":0,
    "replay":0
  },
  "output_thread":{
    "sched_late_max_us":0,
    "live_wait_timeouts":0,
    "live_late_takes":0,
    "live_cushion_takes":0,
    "live_wake_late_max_us":0,
    "prefill_dropped_bytes":0
  },
  "realtime":{
    "threads":6,
    "threads_failed":0,
    "memory_locked":true
  },
  "repeat":{
    "enabled":true,
    "armed":true,
    "codec":"auto",
    "target_minutes":80,
    "requested_minutes":80,
    "max_recording_seconds":20340,
    "effective_codec":"mp2_256",
    "recording":{
      "active":false,
      "seconds":812.4,
      "bytes":19496448,
      "truncated_head":false,
      "origin_input":1,
      "dropped_frames":0,
      "full":false,
      "full_dropped_bytes":0,
      "unavailable_reason":null
    },
    "replay":{
      "active":true,
      "fading_out":false,
      "position_seconds":34.2,
      "duration_seconds":812.4,
      "loop_count":0,
      "failures":0,
      "given_up":false
    },
    "queue":{
      "edges_dropped":0,
      "edge_latency_max_us":1830
    }
  },
  "dvr":{
    "enabled":false,
    "rendering":false,
    "paused":false,
    "live_mode":"live",
    "state":"live",
    "loop_mode":"once",
    "position_seconds":0.0,
    "live_edge_seconds":0.0,
    "behind_live_seconds":0.0,
    "segment_index":-1,
    "epoch":0,
    "evicted_tracks":0,
    "side_breaks":[],
    "deleted_ranges":[],
    "segments":[]
  },
  "inputs":[
    {
      "index":1,
      "level_dbfs":-42.1,
      "poll_peak_dbfs":-38.2,
      "silent":false,
      "capturing":true,
      "detected_hz":44097.3,
      "negotiated_hz":48000,
      "rate_lock":"locked",
      "relock_count":0,
      "rate_mismatch_hz":0,
      "dynamic_rate_matching":false,
      "raw_peak_dbfs":-12.3,
      "effective_peak_dbfs":-9.1,
      "started":true,
      "running":true,
      "lifecycle":"running",
      "wanted":true,
      "delivery":"flowing",
      "capture_overruns":0,
      "capture_ring_drops":0,
      "read_gap_max_us":23400,
      "late_reads":0,
      "push_gap_max_us":23700,
      "late_pushes":0,
      "hiss_reduction":false,
      "hiss_strength":60,
      "hiss_corner_hz":0.0,
      "test_noise_dbfs":null,
      "vu_history":{
        "bin_ms":100,
        "latest_seq":42,
        "bins":[
          {"seq":41,"l":-18.3,"r":-19.1},
          {"seq":42,"l":-17.2,"r":-17.8}
        ]
      }
    }
  ]
}
```

Top-level fields:

- `monitor_build`
  - build string compiled into the running `autostream_monitor` binary
  - intended to help detect a stale monitor binary after an update if the
    rebuild or redeploy failed
- `log_level`
  - current runtime log level
- `output_rate` / `output_bits` / `output_channels`
  - the wire format of the PCM stream written to the FIFO. Selected once at
    daemon startup (`--compatible`, see Command-Line Options in
    [AUTOSTREAM-MONITOR.md](AUTOSTREAM-MONITOR.md)) and
    reported here at runtime rather than assumed by the Python layer
  - the same format for every source, since the output stage mixes them all
    to one runtime descriptor (`g_output_format`, set once in `main()`
    before any thread starts) before the single FIFO write
  - default (native, `--compatible` absent): `48000` / `32` / `2`; samples
    are a 32-bit left-justified container -- an s16 source occupies the top
    16 bits
  - with `--compatible`: `44100` / `16` / `2` -- the output stage actually
    narrows the wire to match these numbers, not just reports them
- `output_format`
  - `"native"` or `"compatible"` -- a readable label for the same choice the
    three numeric fields above encode
- `src_quality`
  - `"fast"`, `"medium"`, or `"best"` -- the sample-rate-converter tier the
    main FIFO-output converter was created with (see `--src` under
    Command-Line Options in [AUTOSTREAM-MONITOR.md](AUTOSTREAM-MONITOR.md)).
    Fixed for the process's lifetime; a
    changed tier only takes effect on the next monitor restart
- `src_source`
  - `"flag"` if `--src` selected the tier, `"auto"` if it came from the
    CPU-part auto-detect fallback
- `output_clip_dbfs`
  - maximum post-EQ, post-gain overshoot above 0 dBFS since the last
    `get_status` with `reset_peaks: true`
  - `0.0` means no clipping
- `output_gain_db`
  - currently configured manual output gain
  - range `[-10.0, +10.0]`; default `0.0`
- `output_auto_trim_enabled`
  - whether auto-trim is currently active
- `output_auto_trim_db`
  - current auto-trim cut in dB; always `<= 0.0`
  - `0.0` means no trim has been applied this session
  - reported even when auto-trim is disabled
- `effective_output_gain_db`
  - `output_gain_db + output_auto_trim_db`
  - use this value as the `gain_db` argument to `set_output_gain` to make the
    auto-derived attenuation permanent
- `output_dump`
  - snapshot of the engineering output dump state
  - `active`: `true` while a `start_output_dump` recording is in progress
  - `path`: path passed to the most recent `start_output_dump` call (empty if
    never started)
  - `frames_written`: stereo frames written to disk so far (or in the last
    completed recording)
  - `dropped_frames`: stereo frames dropped because the ring buffer was full
- `fifo`
  - `stalled_seconds`: seconds since the single FIFO writer, shared by every
    source through the output stage, last moved a byte into the pipe while
    it had audio to send -- no reader attached (`ENXIO`), reader not
    draining at all (`EAGAIN` with nothing written), or a broken pipe
    (`EPIPE`/`EBADF`). A reader that takes some bytes, even fewer than
    offered, is not stalled. The same figure applies whichever source -- a
    live input, the replay, or both mid-crossfade -- is currently active
  - `0.0` whenever the last write moved bytes, and from about a second into any
    idle period (no input capturing and no active replay): once the output
    has written nothing for more than a second the stream has ended, and an
    open failure streak is closed -- this is a
    "is the downstream reader (e.g. OwnTone) actually keeping up" signal, not
    a general daemon-health signal
  - intended as an owntone-hang watchdog input for the Python side: a large,
    growing value with an active capture/replay session means bytes are not
    reaching the reader even though the monitor itself is alive and
    responding to `get_status`
  - the other fields are loss and health counters. Every count is since daemon
    start, except `pipe_bytes`, `backlog_bytes` and the stall figures noted
    below
  - `no_reader_bytes`: bytes discarded because the pipe was not open and
    could not be opened (no reader attached)
  - `overflow_bytes`, `overflow_events`: bytes discarded, and how many times,
    because the backlog of blocks the pipe would not take reached its cap
  - `error_bytes`, `write_errors`: bytes discarded, and how many times, on a
    hard write error (the pipe was closed and the backlog dropped with it)
  - `stranded_bytes`: bytes still queued when a stream ended, and so dropped
  - `opens`: successful opens of the pipe; reopens are `opens - 1`
  - `stall_events`: no-progress streaks started (a write that moved no bytes
    with no streak running); `stall_max_seconds` is the longest streak that
    has ended
  - `pipe_bytes`: size of the kernel pipe at the last open; `-1` while it is
    not open
  - `backlog_bytes`: bytes queued after the last write; `backlog_peak_bytes`
    is the most queued at any point; `backlog_capacity_bytes` is the most the
    backlog can hold (one second of output audio), allocated at start-up
- `underruns`
  - cumulative count, since daemon start, of output frames that had to be
    padded with silence because a mixer source came up short at mix time, one
    field per source: `live1`, `live2`, `live3`, `replay`
  - a source underruns when its ring is empty when the output stage assembles
    the next block, so the missing frames are filled with silence rather than
    real audio; the value is frame counts, not events
  - use it to tell playback-time starvation (a rising `replay` or `liveN`
    here) apart from audio lost earlier at capture (the per-input
    `capture_overruns`/`capture_ring_drops` below); a clean session leaves all
    of them flat
- `ring_drops`
  - cumulative count, since daemon start, of frames a source could not hand
    to the output stage because its ring was full, one field per source:
    `live1`, `live2`, `live3`, `replay`; frame counts, not events
- `repaid`, `forgiven`
  - cumulative frame counts, since daemon start, one field per source, of
    the pads of the source that clocked the output (the first active live
    input) being settled: `repaid` is late audio skipped once its pad had
    already stood in for it, so the stream stays at real time; `forgiven`
    is padding whose audio never came (it stays in the stream). Only a
    live source can have either
- `output_thread`
  - the output stage's own timing and loss counters, since daemon start.
    The thread takes no lock a control thread holds, so the former
    `lock_contended`, `lock_wait_mean_us`, `lock_wait_max_us` and
    `lock_waits_over_1ms` are gone
  - `sched_late_max_us`: the latest a timer-paced wake has been past its
    deadline, in microseconds
  - `live_wait_timeouts`: times a live-clocked wait gave up and the block went
    out padded
  - `live_late_takes`: live-clocked blocks taken whole, but only after the
    wait's deadline (a late push or a late wake of the output thread);
    `live_cushion_takes`: blocks taken from the cushion (at least a block
    but less than a block plus the two-block cushion was waiting), with no
    padding; `live_wake_late_max_us`: the latest a live-clocked wait looked
    past its deadline, in microseconds
  - `prefill_dropped_bytes`: bytes of a partial cold-start prefill discarded
    when the output went idle before it filled
- `realtime`
  - whether the real-time setup took. `threads`: audio threads given
    real-time (SCHED_FIFO) scheduling since the daemon started (each input
    start counts its two threads again); `threads_failed`: threads refused
    it (they run at normal priority); `memory_locked`: whether the daemon's
    memory is locked against paging. The coordinator logs a warning once per
    connection when `threads_failed` is above 0 or `memory_locked` is false,
    and passes the block on in the monitor part's `output_health`
- `repeat`
  - snapshot of the "repeat" feature's state (record + replay + the
    live-interrupt crossfade trigger)
  - `enabled`: current `set_repeat_enabled` policy
  - `armed`: current session-arm flag (`set_repeat_armed`); process-global,
    not persisted, reset by a daemon restart
  - `codec`: current codec policy (`auto`|`mp2_160`|`mp2_192`|`mp2_224`|
    `mp2_256`|`mp2_320`|`mp2_384`|`pcm`)
  - `target_minutes`: current target-duration goal (default 33; see
    `set_repeat_enabled` above) -- what the arena plan aims to hold, not a
    per-session cap
  - `requested_minutes`: the same target, echoed as the requested half of
    the requested-vs-delivered pair (`0` while `enabled` is `false`); the
    delivered half is `max_recording_seconds`. The setup page states both
    when the arena fell short ("80 minutes requested; 52 minutes at the
    selected quality fit in memory")
  - `max_recording_seconds`: the arena's capacity in seconds -- the fixed
    reservation made at enable time (usable RAM at that moment: MemAvailable
    minus a 96 MiB free-RAM floor, capped at the target's footprint)
    divided by the resolved codec tier's byte rate.
    Stable between polls: it changes only when the arena is re-planned
    (enable, or a target/codec change), never with moment-to-moment free
    RAM. `0` when `enabled` is `false`, or while the arena has not been
    built yet (the boot-settle window and the incremental build itself),
    or when the build was refused for memory
  - `effective_codec`: the arena's codec -- fixed for the arena's lifetime,
    used by every session recorded into it (e.g. `mp2_256`, `pcm`). Empty
    string while no arena exists. The setup page renders capacity and codec
    together ("Buffer: 84 mins (256Kbps MP2)").
  - `recording.active`: `true` while a recording is in progress (`false`
    while `replay.active` is `true` -- recording and replay are never both
    active at once; recording while replaying is out of scope)
  - `recording.seconds`: approximate recorded duration (`bytes / byte_rate`
    for the resolved codec)
  - `recording.bytes`: bytes currently held in the recording buffer
  - `recording.truncated_head`: `true` once the recording has wrapped the
    arena -- the session ran longer than the arena's capacity, the oldest
    chunk was recycled in place, and what is held (and replayed) is the most
    recent audio. The defined keeps-last-N behaviour of a fixed arena, not a
    memory-pressure symptom
  - `recording.origin_input`: input index (`1` to `3`) that produced the
    recording; `0` if none
  - `recording.dropped_frames`: frames dropped by the recorder's encode ring
    since the current/most recent recording began (ring overrun, e.g. under
    CPU starvation, or, for a block or two, while the recording's origin
    input changes); the live FIFO path is never affected by this
  - `recording.full`: `true` once a recording has filled an arena of a
    single chunk, which cannot wrap: what it holds is kept and the rest of
    the recording is not (logged once). `recording.full_dropped_bytes` counts
    the encoded bytes not kept since then. Both reset at the next recording
  - `recording.unavailable_reason`: `null` normally; `"arena_not_ready"`
    when a capture session started with `enabled:true` before the arena
    finished building (the boot-settle window or mid-build -- the session
    is started automatically the moment the build completes if the input is
    still capturing); `"insufficient_memory"` when the arena build itself
    was refused because not even one 16 MiB chunk fit above the 96 MiB
    free-RAM floor (retried on a bounded cadence);
    `"encoder_init_failed"` on the (defensive, should not occur) case where
    codec encoder construction itself fails
  - session-start readiness is evaluated BEFORE any previously held recording
    is discarded. If a live interrupt confirms and the new session is then
    refused (arena not ready, or encoder construction failed), the controller
    reverts to holding the old recording, which stays replayable, rather than
    ending up with neither
  - `replay.active`: `true` while the recording is looping back into the FIFO
    (including the disarm fade-out window -- see `set_repeat_armed`)
  - `replay.position_seconds` / `replay.duration_seconds`: playback position
    within the current loop and the recording's total duration --
    `position_seconds` is the replay's own decode position, which runs up to
    0.5 s ahead of what is actually heard, since decoded audio sits briefly
    in its ring before the output stage mixes and writes it
  - `replay.loop_count`: number of times playback has looped back to the
    start since replay began (`0` during the first pass)
  - `replay.failures`: replay sessions in a row that failed (the decoder
    would not start, a decode error, or the output source was lost). While
    armed, a failure is retried after 1, 2 and 4 s; the next failure disarms
    (`armed` goes `false`) and sets `replay.given_up`. A session that plays
    any audio, a new recording, or arming again clears both
  - `queue.edges_dropped`: capture-start, capture-stop and probation edges
    the recorder's queue refused because it was full (the recorder worker
    stalled for seconds); `0` in normal running
  - `queue.edge_latency_max_us`: the longest wait, in microseconds, between
    an input posting a capture edge and the recorder worker applying it,
    since the daemon started
  - while `replay.active` is `true`, the origin input's `track_change_seq` in
    the `inputs[]` array below (and its `get_id_snapshot` response) are
    served from the replay path's own tap, not the (now-silent) InputChannel
- `dvr`
  - the Digital Vinyl Recorder block, beside `repeat`; see
    "Digital Vinyl Recorder (Buffered Playback Controls)" above for its
    fields. Present (and inert) whether or not DVR is enabled

Per-input fields:

- `index`
  - input number
- `level_dbfs`
  - current raw input level
- `poll_peak_dbfs`
  - maximum raw peak seen since the last `get_status` with
    `reset_peaks: true`
- `silent`
  - whether silence timeout conditions currently consider the input silent
- `capturing`
  - whether this input is presently allowed and active for capture-to-FIFO
- `detected_hz`
  - the input sample rate the resampler is currently using, corrected for
    clock drift; `0` when the input is not started
  - while `rate_mismatch_hz` is non-zero it is still close to `negotiated_hz`,
    not to the rate the device delivers, because `dynamic_rate_matching` is off
- `negotiated_hz`
  - the rate ALSA accepted when the input was opened; constant for the life of
    a start
  - `0` when the input is not started
- `rate_lock`
  - one of `"acquiring"`, `"locked"`, `"mismatch"`
  - `"locked"`: the last plausible measurement window agreed with the rate in
    use and no mismatch is reported
  - `"acquiring"`: no window has been measured yet since start, or the windows
    disagree without a conclusion; always reported while the input is not
    started
  - `"mismatch"`: `dynamic_rate_matching` is off and three consecutive windows
    agreed on a standard rate other than the negotiated one; it stays
    `"mismatch"` until three consecutive windows agree with the negotiated
    rate again
  - always comes with a non-zero `rate_mismatch_hz`
  - turning `dynamic_rate_matching` on withdraws a reported mismatch at once
    (`"acquiring"` until the detector has gathered evidence); turning it off
    after the detector had moved the rate in use shows `"acquiring"` until
    three windows agree again
  - `"locked"` under `--test-pin-src-ratio`
- `relock_count`
  - number of times the detector has moved the rate in use to a different
    standard rate since the input started; `0` on restart and while not started
  - not changed by a discarded window, by a mismatch, or by
    `dynamic_rate_matching` being turned off; with the setting off from the
    start it stays `0`
- `rate_mismatch_hz`
  - the standard rate the device is delivering while `dynamic_rate_matching` is
    off, or `0`
  - cleared when the device has delivered the negotiated rate for three
    consecutive windows, when `dynamic_rate_matching` is turned on, and on
    restart
- `dynamic_rate_matching`
  - the value `configure_input` last stored for this input; `false` when the
    input is not started
  - the detector may take up to one measurement window to act on a change
  - the five rate fields above (`negotiated_hz`, `rate_lock`, `relock_count`,
    `rate_mismatch_hz`, `dynamic_rate_matching`) are absent on older monitor
    builds; Python defaults a missing field
- `raw_peak_dbfs`
  - session raw peak since input start
- `effective_peak_dbfs`
  - session peak after per-input gain/EQ, but before output EQ
- `started`
  - whether `start_input` has been called and the input has not yet been fully
    stopped/cleaned up
- `running`
  - whether the worker threads are actively running
- `lifecycle`
  - the input's lifecycle state: `stopped`, `starting`, `running`, `failed`
    (its capture thread gave up after an unrecoverable ALSA error) or
    `stopping`; `starting` and `stopping` are seen only while a start or stop
    is in progress
  - a `failed` input that is `wanted` is restarted by the monitor every
    5 s until it starts again or is stopped
- `wanted`
  - whether the control plane last asked for the input to run (`start_input`
    without a later `stop_input`); a `stop_input` always wins over the
    monitor's own restart
- `delivery`
  - `offline` when a running hardware input's device has delivered no audio
    data for 10 s (some S/PDIF adapters follow the source's clock and send
    nothing while the source is off); `flowing` otherwise
  - not a fault: the device stays open and the first data clears it; the
    Bluetooth input's loopback never reports offline
- `track_change_seq`
  - monotonic per-input counter incremented each time a possible track boundary
    is detected; a qualifying short gap followed by resumed audio constitutes one
    event
  - resets to `0` when the input channel starts or restarts; Python baselines
    the value on capture start so a reset is not mistaken for a new boundary
  - may wrap naturally from `2^32 − 1` back to `0`; Python detects inequality
    rather than monotonic increase, so a wrap during one uninterrupted session
    still produces exactly one boundary event
  - this is a heuristic signal, not a guaranteed track-boundary count; gapless
    or noisy recordings may produce no events, while quiet passages may produce
    false ones
  - distinct from `silent` and `capturing`: those fields debounce silence for
    the configured playback stop timeout (typically 30 s); `track_change_seq`
    fires on much shorter gaps while playback remains active
  - field is absent on older monitor builds; Python defaults a missing field to `0`
- `capture_overruns`
  - cumulative count, since daemon start, of capture periods lost to a
    recovered ALSA overrun on this input: the capture thread was not scheduled
    in time to read a period, so the device overran and those input samples are
    gone. Unrecoverable, upstream of everything else
- `capture_ring_drops`
  - cumulative count, since daemon start, of capture periods this input dropped
    because its process thread fell behind and the capture-to-process ring was
    full; the period is discarded rather than allowed to force an ALSA overrun
  - together these two are the capture-side loss counters: non-zero here means
    audio was lost as it was recorded, which (unlike the output-side
    `underruns`) no downstream buffer can recover
  - fields are absent on older monitor builds; Python defaults a missing field to `0`
- `read_gap_max_us`, `late_reads`, `push_gap_max_us`, `late_pushes`
  - timing of this input's path, since daemon start: the longest gap
    between successful capture reads, and between blocks delivered to the
    output while capturing, in microseconds, and how many of each were
    longer than 1.5 capture periods. A long read gap means the capture
    thread was woken late; a long push gap with no long read gap means the
    process thread was held off. The 30 s `[stats]` debug line carries the
    same figures for its window
  - an xrun or a session edge starts a new run, so its gap is not counted
- `hiss_reduction`
  - whether hiss reduction is switched on for this input (the last
    `set_hiss_reduction`); `false` until one arrives
- `hiss_strength`
  - the Strength last set, `0` to `100`; `60` until one arrives
- `hiss_corner_hz`
  - the low-pass corner the filter chose at the end of the last processed
    block, in Hz: about 1000 to 4000 when closed (set by Strength), rising to
    the 20 kHz region when the music has treble of its own; `0` while hiss
    reduction is off
- `test_noise_dbfs`
  - the level of the developer test noise on this input (`set_test_noise`), or
    `null` while it is off
- `vu_history`
  - rolling stereo peak history for driving a delayed VU meter display
  - `bin_ms`: bin duration in milliseconds (always `100`)
  - `latest_seq`: sequence number of the most recent bin (resets on channel
    restart; `0` if no bins have been produced yet)
  - `bins`: array of up to 40 bins ordered oldest-first, each containing:
    - `seq`: bin sequence number
    - `l`: peak left-channel level in dBFS for that 100 ms window
    - `r`: peak right-channel level in dBFS for that 100 ms window

### `get_id_snapshot`

Returns recent mono PCM audio for fingerprinting or identification.

Request:

```json
{"type":"get_id_snapshot","input":1}
```

Or:

```json
{"type":"get_id_snapshot","input":1,"max_seconds":10}
```

Behavior:

- `max_seconds` defaults to `20`
- values lower than `1` are clamped to `1`
- values higher than `20` are clamped to `20`
- audio format is mono `s16le` at `16000 Hz`
- the snapshot is taken from a rolling ID buffer populated via a dedicated
  `libsamplerate` (SRC_LINEAR) conversion from 48000 Hz to 16000 Hz, before
  gain and EQ

Success response:

```json
{"type":"ack","command":"get_id_snapshot","input":1,"ok":true,"format":"s16le","rate":16000,"channels":1,"frames":12345}
```

On success, the JSON line is followed immediately by raw binary PCM:

- sample format: signed 16-bit little-endian
- channels: `1`
- sample rate: `16000`
- payload bytes: `frames * 2`

The client must read exactly `frames * 2` bytes after the newline.

Typical errors:

- `input index must be 1 to 3`
- `no snapshot data available`
