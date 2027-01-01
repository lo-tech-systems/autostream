# The monitor

The real-time C++ daemon that captures the inputs, processes the audio, holds the repeat buffer and writes the one stream the streaming engine plays.

## What it is

`autostream_monitor` is a long-running C++ daemon, one per appliance. It opens the ALSA capture devices, detects signal and silence, corrects the drift of each source's clock, applies gain and equalisation, mixes the live input with a replay when there is one, and writes a single 48kHz stream into a named pipe (the FIFO) that the streaming engine reads. It also records what plays into an in-memory repeat buffer and keeps a short mono copy of each input for track identification.

It is driven entirely by the coordinator over a local control socket. It never talks to the streaming engine: the FIFO is the only link between them, and the streaming engine only reads it.

| Property | Value |
|---|---|
| Process and unit | `autostream_monitor`, `autostream_monitor.service`, started after `sound.target`, restarted on failure after 5 s |
| Runs as | The service account `autostream`, `Nice=-12` |
| Real-time | `LimitRTPRIO=80` grants SCHED_FIFO to four audio threads; `LimitMEMLOCK=infinity` lets it lock its memory |
| Control socket | A Unix socket, `/run/autostream-monitor/control.sock`, newline-delimited JSON |
| Output | The FIFO `/run/autostream-pipes/autostream.fifo`: 48kHz, 32-bit, stereo by default; 44.1kHz, 16-bit with `--compatible` for a streaming engine whose pipe input is fixed at that format |
| Under memory pressure | `OOMScoreAdjust=200`: the kernel kills it before other processes, and systemd restarts it |

### What it owns

- **Capture.** Up to three inputs: inputs 1 and 2 are wired USB audio devices, input 3 is the loopback the Bluetooth service feeds. Each has its own ALSA device, threads, resampler, gain and equaliser.
- **The audio chain.** Rate correction, input gain, hiss reduction, input EQ, the mix, output EQ and output gain, in a fixed order.
- **The FIFO.** One thread is the only writer, for every source.
- **The repeat buffer.** A fixed, locked arena in RAM holding the recent session.
- **Signal facts.** Levels, silence, whether an input is capturing, track gaps, and the counters of the audio path.

What it does not own: which speakers play, at what volume, when a session counts as started for the user, and whether identification runs. Those are the coordinator's ([the coordinator](autostream.md)).

Where: `core/monitor/autostream_monitor.cpp`, `core/monitor/autostream_monitor.h`, `system/systemd/autostream_monitor.service`, `core/autostream_config.py` (the inputs).

## Inside the monitor

Each input runs its own chain on its own threads and pushes finished blocks into its own ring in the mixer. The mixer, run by the one output-stage thread, sums the active sources, applies the shared output processing and writes the FIFO.

<img src="diagrams/monitor-1.svg" width="760" alt="Inside the monitor: input 1 runs ALSA capture, a capture ring, the resampler and gain and EQ into the mixer, with taps for level and silence, the identification ring and the repeat recorder; inputs 2 and 3 run the same chain; the repeat buffer replays into the mixer; the mixer feeds output EQ, the wire-format conversion, the FIFO writer and the FIFO; the control socket configures the inputs, the mixer, the output side and the repeat buffer">

*Figure 1. Inside the monitor. Green lines carry audio and blue lines carry control (the [legend](README.md#legend)). Only input 1 is drawn in full; inputs 2 and 3 run the same chain on their own threads. The level detector, the identification ring and the recorder tap all take the audio before gain and EQ. Everything right of the input rows runs on the one output-stage thread, which is the only writer of the FIFO. The path from the FIFO to the speakers is on [How audio and control move](flows.md).*

### Processing order

1. **ALSA capture.** The capture thread reads one hardware period at a time into the input's capture ring, a lock-free single-producer, single-consumer ring.
2. **Level and silence.** The process thread drains the ring and measures the block's peak. For detection only, a first-order high-pass removes any constant offset first, so a source that idles at a fixed offset reads as silence. The audio itself is not filtered.
3. **Rate correction.** While the input is capturing, the block is converted to float and resampled by libsamplerate to 48kHz, at the ratio the rate estimator publishes ([Rate estimate and relock](#rate-estimate-and-relock)).
4. **Taps.** The resampled audio, before any gain or EQ, feeds the identification ring and, for the session's origin input, the repeat recorder.
5. **Input processing.** Input gain (ramped across a block when it changes), hiss reduction, then the input's parametric EQ.
6. **Mix.** The finished block is pushed into the input's ring in the mixer. The output stage sums whichever sources are active, each with its own gain ramp.
7. **Output processing.** The shared output EQ, then manual output gain plus automatic output trim, with a clip scan that drives the trim.
8. **Wire format and FIFO.** Conversion to 32-bit (or 16-bit in compatible mode), the engineering dump tap when it is on, then the FIFO writer.

**Why the taps sit before gain and EQ.** Gain and EQ are the listener's taste. A fingerprint taken after them would be skewed, and a recording that baked them in could not follow a change made during replay. Replay applies the origin input's current gain and EQ as it plays.

For how this looks to a user, see [Equaliser](../EQUALISER.md) and [Inputs](../SETUP-INPUTS.md).

Where: `core/monitor/autostream_monitor_io.cpp` (`process_thread_func`, `resample_block`, `tap_for_id_and_repeat`, `apply_output_chain`), `core/monitor/autostream_dc_blocker.h`, `core/monitor/autostream_hiss_reducer.h`, `core/monitor/autostream_monitor_dsp.cpp`, `core/monitor/autostream_spsc_ring.h`.

### Rate estimate and relock

A USB audio device's clock is never exactly its nominal rate, and over a long side of a record the difference adds up. `RateEstimator` measures the real capture rate against the monotonic clock and publishes a resampling ratio (at most every 10 s) that keeps the output locked to 48kHz. It also classifies the measured rate: when a device delivers at a different standard rate than it negotiated, the estimator re-locks to that rate in one step rather than drifting towards it.

- **Converter quality.** `--src` chooses libsamplerate's fastest, medium or best converter. Without it the daemon reads the CPU part ids in `/proc/cpuinfo`: Cortex-A72 or A76 (Pi 4, Pi 5) gets best, and anything else, unknown or unreadable included, gets medium. The automatic choice is never fastest. The tier is fixed when the converter is created, so in practice a change takes a monitor restart. Start-up logs the tier and where it came from, and `get_status` reports both as `src_quality` and `src_source`.
- **The identification resampler** is separate and always the fastest converter, from 48kHz to 16kHz mono.

Where: `core/monitor/autostream_monitor_dsp.cpp` (`RateEstimator`), `core/monitor/autostream_id_tap.h`.

### One output stage, one writer

`OutputStage` is one thread that owns the FIFO. `OutputMixer`, the pure core it drives, holds one ring per source: Live1, Live2, Live3 and Replay. An inactive source is neither read nor summed. At most two are active together, during a crossfade between a replay and the live input taking over from it.

- **Why one writer.** Every change of source is a gain ramp inside one continuous stream, so the streaming engine never sees the pipe close, reopen or jump. A live input taking over from a replay is a 1.5 s crossfade; a live session starting from idle fades in over 1 s; an input-to-input switch happens only after the old input has gone silent, with no overlap.
- **Pacing.** The stage writes fixed 20 ms blocks. It is clocked by the active live input's own rate; with no live input active (a replay alone) it falls back to the monotonic clock. A replay never runs ahead of the output, so latency is the same however a session began.
- **Stall cover, never a silent drop.** The FIFO is opened non-blocking and asks for a 1MiB pipe (`F_SETPIPE_SZ`) on every open, about 2.7 s at the native format; the granted size is logged, and if the kernel refuses, one warning is logged and the default size is used. Beyond that, the writer keeps up to 1 s of audio in a backlog allocated and touched at start-up (384,000 bytes native, 176,400 with `--compatible`), delivered ahead of the next block when the reader resumes. Only a reader stall longer than both loses audio, and the loss is counted and logged.
- **Cold start.** After more than 1 s with no write, the stage buffers 0.5 s and writes it as one block. The same gap ends the previous stream: the writer drops any backlog still held and closes any open stall streak, leaving the pipe open. A crossfade or an input switch never triggers this, because the stream is already flowing.

Where: `core/monitor/autostream_output_stage.h`, `core/monitor/autostream_output_stage.cpp`, `core/monitor/autostream_fifo_writer.cpp`, `core/monitor/autostream_monitor_utils.h` (`kFifoPipeBytes`).

### Level, silence and capture

Each input decides for itself whether it is capturing, which means feeding its mixer source. The coordinator reads that decision and builds the session from it ([the coordinator's policy](autostream.md)).

| Rule | What the code does |
|---|---|
| Start after | An idle input starts only when it has gathered the input's "Start after" amount of signal above the threshold within one second (default 60 ms, 30 to 250 ms). One loud click does not start a session. |
| Silence | An input keeps capturing until `silence_seconds` (default 30) have passed since its last block over the threshold. |
| Minimum playback hold | Once started, an input keeps capturing for at least the hold time (default 30 s), so a quiet intro does not end it. |
| One input at a time | Only one input captures to the FIFO. The coordinator sends `set_allow_capture`, and allowing one input disallows the others. |
| Track gaps | A gap detector raises a sequence number when it hears a short silence between tracks (default 1.25 s), which the coordinator uses to identify the next track. |

Where: `core/monitor/autostream_input_activity.h`, `core/monitor/autostream_monitor_utils.h`, `core/monitor/autostream_monitor_io.cpp` (`handle_session_edges`), `core/monitor/autostream_track_gap_detector.h`, `core/autostream_config.py`.

## Threads and memory

Only the monitor runs real-time on the appliance, and only four kinds of thread: each input's capture and process threads, replay decode and the output stage. Each calls `set_thread_realtime()` once at its start; if the call fails (no `CAP_SYS_NICE`, which `LimitRTPRIO=80` grants, or a run outside the unit) the thread logs a warning and carries on at normal scheduling.

| Thread | SCHED_FIFO priority |
|---|---|
| Input capture | 60 |
| Input processing | 58 |
| Replay decode | 56 |
| Output stage | 54 |

A higher number preempts a lower one. The kernel's real-time throttle is left at the host's default. Real-time priority and locked memory are separate safeguards: one stops an audio thread being descheduled under load, the other stops its memory being paged out.

<img src="diagrams/monitor-2.svg" width="760" alt="The monitor's threads: ALSA capture, process, replay decode and the output stage run under SCHED_FIFO at priorities 60, 58, 56 and 54; the repeat recorder, control socket, logger and main watchdog threads run at ordinary priority">

*Figure 2. The monitor's threads. Green marks the audio threads, which are also the real-time ones. Capture is highest because a missed ALSA period is gone for good; the output stage is lowest of the four because a late write still has the pipe and the backlog to absorb it. The FIFO write itself never blocks: the descriptor is non-blocking. The engineering dump writer, when it is on, is one more ordinary thread.*

- **Locks on the real-time paths** are priority-inheritance mutexes, so a real-time thread waiting on a lock lifts the holder rather than waiting behind ordinary work. Rings and wake-ups between the audio threads are lock-free; a wake is a futex word.
- **Memory is locked.** At start the daemon calls `mlockall(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)`, so every page stays resident once touched. The FIFO backlog and the processing buffers are sized before any audio thread starts, so the audio threads do not allocate. The unit needs `LimitMEMLOCK=infinity` because the daemon is unprivileged; if locking fails it logs a warning and continues unlocked.
- **Atomics.** The hot paths use `std::atomic<double>` for the rate estimate and the FIFO stall tracker. The monitor ships only on 64-bit, where it is lock-free on aarch64 and the binary needs no `libatomic`. A 32-bit monitor would need integer atomics for these fields instead.
- **The watchdog.** The main thread restarts an input whose threads failed while it is still wanted, after a back-off, so an input that dies at once is not reopened several times a second. An input that dies within a few seconds of the watchdog's own restart waits out the back-off, with one log line; a later, unrelated death is retried straight away, and an input started through the control socket still gets its immediate first retry.

Where: `core/monitor/autostream_monitor_utils.h` (`kRtPrioCapture` and the others), `core/monitor/autostream_monitor_utils.cpp` (`set_thread_realtime`), `core/monitor/autostream_pi_mutex.h`, `core/monitor/autostream_wake.h`, `core/monitor/autostream_input_lifecycle.h`, `core/monitor/autostream_monitor.cpp`.

## The repeat buffer

While a session is capturing, the monitor records the origin input into RAM, so a listener can replay it (Repeat Play) without the source. The recording is taken after the resampler and before gain and EQ.

<img src="diagrams/monitor-3.svg" width="760" alt="The repeat buffer as a bar of 16MiB chunks: the write head adds audio at the right, the replay position reads from an earlier point, and when the arena is full the oldest chunk is recycled for new audio">

*Figure 3. The repeat buffer. The arena is sized when the feature is turned on. It never shrinks, but a scheduled re-plan may grow it toward the target when memory has become free. When a session is longer than the arena, the oldest chunk is recycled in place, so the buffer always holds the most recent audio.*

- **Sized by time, then by quality.** The coordinator asks for a target length (33 minutes by default; the Setup page offers 33 or 80, a whole CD). The monitor takes the RAM available less a 96MiB free-RAM floor, and picks the best format that fits: PCM if it fits, else the highest MP2 bit rate that fits (384, 320, 256, 224, 192 or 160 kbit/s). Below the 160 kbit/s floor it keeps the quality and gives less time, and reports what it could deliver against what was asked.
- **Committed memory.** The arena is made of 16MiB chunks, committed one at a time on the recorder thread after a settling delay at boot, re-checking the floor between chunks. Because the daemon's memory is locked, the arena is resident and locked, not just reserved.
- **Re-planned, never shrunk.** At set points in the monitor's uptime the recorder asks what memory freed since the build would buy. An arena short of its target is extended in place toward it, a chunk at a time at its own format, stopping at the floor. With nothing recorded or held, it is rebuilt instead if a higher bit rate now holds the whole target. It never moves to a lower bit rate or a smaller arena.
- **Across sessions.** The arena persists from session to session; a new session resets the cursors inside it. A monitor restart discards it, because it lives only in the process.
- **Encoding and replay.** The recorder is a low-priority worker fed by a lock-free ring, and stores MP2 (libtwolame) or 16-bit PCM. The replay thread decodes (libmpg123 for MP2), is paced by the reading of the FIFO and loops until stopped. Turning the feature off, or changing the target length or a pinned codec, frees the arena and plans it again.
- **States.** Idle, Recording, Pending, Hold, Replaying and FadingOut. A live input interrupting a replay must sustain signal for 0.25 s (1.25 s for an input set as a turntable, within a 5 s limit) before the crossfade starts, so a transient cannot end a replay. A probation that is not met expires silently and the replay is untouched.

For how this looks to a user, see [Home](../HOME-PAGE.md) and [Playback Defaults](../SETUP-PLAYBACK.md).

Where: `core/monitor/autostream_repeat_buffer.h` (`kFreeRamFloorMib`, `kDefaultChunkBytes`, `kDefaultRepeatTargetMinutes`), `core/monitor/autostream_repeat.cpp`, `core/monitor/autostream_monitor.h` (`RepeatState`), `core/autostream_live_config.py` (the choice of 33 or 80).

## The identification snapshot

Each input keeps a rolling mono copy of its audio at 16kHz, 16-bit, about 32 seconds long. It is taken after the resampler and before gain and EQ, so the fingerprint hears the record and not the listener's settings. The replay keeps its own tap of the same kind, fed from the decoded recording.

The coordinator asks for it with `get_id_snapshot`, naming the input and a length (up to 20 seconds are used). The answer is one JSON line with the frame count and rate, then the raw samples on the same socket. It is the only command that sends binary data. What happens next is on [Track identification](track-id.md).

Where: `core/monitor/autostream_id_tap.h`, `core/monitor/autostream_id_ring.h`, `core/monitor/autostream_monitor.cpp`, `core/autostream_monitor_client.py`.

## The control socket

The daemon listens on a Unix socket and answers newline-delimited JSON, one response per request. A request is strict JSON, at most eight levels deep. The socket sits in `/run/autostream-monitor/`, a directory the service account owns at mode 0750, so only that account can reach it; the coordinator is its one client.

| Group | Commands |
|---|---|
| Devices and inputs | `list_devices`, `configure_input`, `start_input`, `stop_input`, `set_allow_capture`, `set_fifo` |
| Input processing | `set_gain`, `set_eq`, `set_hiss_reduction` |
| Output processing | `set_output_eq`, `set_output_gain`, `set_output_auto_trim` |
| Repeat | `set_repeat_enabled`, `set_repeat_armed`, `repeat_stop`, `repeat_seek` |
| Reading | `get_status`, `get_id_snapshot` |
| Engineering | `start_output_dump`, `stop_output_dump`, `set_log_level`; `set_test_noise` (a developer aid that adds hiss to one input; release builds accept it, only the service account can reach the socket, and nothing is saved) and `debug_fail_input` (only with `--test-hooks`) |

The full command reference is in [the monitor socket API](../AUTOSTREAM-MONITOR-API.md).

- **Changes take effect between blocks.** The audio threads apply a new EQ setting lazily, from the next block they process.
- **The auto-trim restarts from zero.** `set_allow_capture` allowing an input, and `stop_input`, reset the output auto-trim to 0.0 dB, so attenuation from one session is not carried into the next.

### What it reports

The coordinator calls `get_status` twice a second. Besides levels, the capturing flags and the repeat block, the reply carries the counters of the audio path (FIFO stalls and losses, per-source underruns and ring drops, output-thread scheduling slip, and how many threads got real-time scheduling), which the coordinator copies into the `monitor` state part as its output health. The fields are defined in [the socket API](../AUTOSTREAM-MONITOR-API.md).

A stream that ends is summarised in one log line, and lines that would repeat are rate limited ([Monitor logging](../reference/MONITOR-LOGGING.md)).

Where: `core/monitor/autostream_monitor.cpp` (`ControlServer`, `get_status`), `core/monitor/autostream_control_validation.h`, `core/autostream_monitor_client.py`, `core/autostream_core.py`.

## Command line and test hooks

```text
autostream_monitor [--socket PATH] [--log-level LEVEL] [--test-hooks] [--compatible] [--src LEVEL]
```

| Option | Meaning |
|---|---|
| `--socket PATH` | Override the Unix socket path. |
| `--log-level LEVEL` | `warn`, `warning`, `log`, `fatal`, `info`, `debug` or `spam`. |
| `--compatible` | Write the FIFO as 44.1kHz, 16-bit stereo instead of 48kHz, 32-bit, for full OwnTone, or any sender whose named-pipe input is fixed at that format. The output stage converts the mixed block just before the write, for live input and replay alike. |
| `--src LEVEL` | Converter quality for the main output path: `fast`, `medium` or `best` (libsamplerate's `SRC_SINC_FASTEST`, `SRC_SINC_MEDIUM_QUALITY`, `SRC_SINC_BEST_QUALITY`). See [Rate estimate and relock](#rate-estimate-and-relock). |
| `--test-hooks` | Test only; the systemd unit never passes it. See below. |
| `--test-pin-src-ratio` | Test only; rejected at start-up without `--test-hooks`. |

An unrecognised option prints a message and exits. An invalid `--src` value does not: it logs a warning and falls back to auto-detection, so a bad environment file cannot keep the appliance down.

The test-only options are for test runs and are never passed by the systemd unit; what they do is in [Monitor test hooks](../reference/MONITOR-TEST-HOOKS.md).

## Rules that bind it

| Rule | Why |
|---|---|
| It never talks to the streaming engine. The FIFO is the only link. | The streaming engine reads a pipe and nothing else, so either side can restart without the other knowing its internals. |
| The repeat arena never shrinks, and never grows so far that less than 96MiB of RAM is left free. | Freed heap is hard to get back on a 512MB board; the floor keeps the rest of the appliance alive. |

Why the FIFO has one writer and never drops silently, why only the monitor runs real-time, and why it is never restarted needlessly, is in [Lasting decisions](decisions.md).
