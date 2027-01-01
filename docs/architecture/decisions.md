# Lasting decisions

The rules that shape the system, each with its reason.

## How to read this page

These are the rules the design keeps to. Each has a reason, so that an edge case can be judged rather than guessed.

The other pages show where each rule lands: the authority on [the coordinator](autostream.md), the one protocol on [Client protocol](../CLIENT-PROTOCOL.md), the budget on [Boards and deployment](deployment.md), and the audio rules on [the monitor](monitor.md) and [owntone-mini](owntone-mini.md).

## Architecture

| Rule | Why |
|---|---|
| **The coordinator is the authority.** It decides which outputs play and at what volume, and holds the policy. owntone-mini carries out what the coordinator asks and reports what happens at the devices. | One place decides, so two parts never disagree about what should be playing. A device event is just another input to the coordinator's policy. |
| **No fallbacks for a missing part.** The monitor, the coordinator and owntone-mini are all running, or the appliance is broken. | The appliance has one purpose. Designing for one part running without the others adds paths that are never right. |
| **One state module, in one process.** Appliance state lives in the state module, which includes the output authority. The WebUI runs in the same process as the coordinator. | Central state in the right classes, not module globals or singletons. Boundaries are kept by packages and import rules, not extra processes: each Python process costs 15 to 25MB. |
| **One client protocol.** The browser, the small dial, the HD dial and other appliances use the same state snapshot, event stream and intents. | No route families for one kind of screen and no client logic written twice. A dial is one core with several views. |
| **Runtime state is not kept across a crash.** Mute and similar state live in the process only. | A crash is a fault to fix, not a state to recover from. Saving runtime state would cost card wear for a case that should not happen. |
| **mDNS announces presence only.** Details come from the HTTP endpoint. | The records carry nothing that can go out of date, and each fact has one source. |
| **A stereo pair is one output** and is never split into its members. | The user picks a pair as one speaker, and the two halves must always play together. |
| **Full OwnTone degrades gracefully.** A feature that needs an owntone-mini extension is absent on full OwnTone, not broken. | The full engine stays usable as a choice at install, without pretending to features it lacks. |
| **No mixed versions before 1.0.** Every appliance and dial runs the same release; a mismatch is shown as "needs updating" ([Keeping everything on the same release](../SYSTEM-MAINTENANCE.md#keeping-everything-on-the-same-release)). | Supporting old and new side by side would freeze the protocol too early. `/api/v1` may change until 1.0. |

Where: `core/autostream_state/`, `core/autostream_players.py`, `core/autostream_protocol.py`, `supervisor/autostream_admin` (the mDNS record).

## Code structure

| Rule | Why |
|---|---|
| **Explicit, lightweight state machines.** Wherever there is state there is a named machine, with a table of states, events and transitions, and one owner in the code. | Long if/else chains and state spread across flags in several places are where faults hide. |
| **No hacks.** Fix the cause. No timing fudges, unexplained constants, special cases for one device or one test, or retry loops that hide a fault. | A workaround moves the fault somewhere harder to find. |
| **Modules split along natural seams only:** a closed collaborator, a pure function or a distinct layer. | Splitting a cohesive class to meet a line count makes it harder to read, not easier. |
| **Line limits are tripwires, not targets.** About 1,000 lines is comfortable; a well-sectioned 2,000-line module is acceptable. | Code is written in its natural readable form and never compressed to fit. Crossing a limit by a lot is a prompt to look for a real seam. |
| **Pure logic is extracted and unit-tested.** Gates, wrap arithmetic, diagnoses and grading live in functions with no clock and no I/O. | They can then be tested exhaustively. |
| **Test hooks are contained.** Test-only behaviour is built or enabled only in test builds, and never reachable in a release. A test seam in a release build is allowed only after a security assessment. | Anything replaceable in a release is a possible target if memory is corrupted, so each one is weighed on its own. |
| **Clean import graphs.** The coordinator's code sits in [layers](autostream.md); a module imports only its own layer or a lower one, and `tests/test_layering.py` enforces it. | The layers stay real only if a test keeps them. Every allowed exception is a named row in that test, with its reason. |
| **One place per fact.** Thresholds, constants and word tables each have one home, and no computation is duplicated across files. | Two copies drift apart. |

Where: `tests/test_layering.py`.

## Resources

The smallest appliance is a Pi Zero 2 W class board: 512MB of RAM and four cores, of which two are used when the installer's low-power switch is given.

| Rule | Why |
|---|---|
| **Every fix fits in two cores.** With `--low-power` the installer limits the board to two cores at 700MHz (`maxcpus=2`), on purpose. | The power budget of the smallest boards. A change that needs more than two cores does not fit them. |
| **The repeat buffer is protected.** It holds 33 minutes (one record side) by default and about 80 minutes (a whole CD) when chosen on the Setup page, with a 96MiB free-RAM floor kept beside it. | Replay must reach back over a whole side or disc. The floor keeps enough memory free that the buffer is never squeezed; designs must not shrink it. |
| **Only the monitor runs real-time** ([which threads](monitor.md)). Nothing else does, owntone-mini included. | Capture must never miss a deadline. More real-time threads on two cores would compete with it. |
| **Low background load.** Read `/proc` and `/sys` rather than spawn tools, run checks when something changes, and call costly tools only then. Dials poll slowly unless the relevant screen is showing. | Background work takes time from the audio path on a small board. Changes are measured before and after. |
| **No new threads or processes** where an existing loop can carry the work. Event-driven over polling. | Each thread and process costs memory and scheduling on a small board. |
| **Protect the microSD card.** No per-event or periodic disk writes. The journal is held in memory; logs that must persist are rotated files. | A worn-out card is a common way for a Pi appliance to fail. Test and soak logging goes off the card. |
| **Fixed memory over heap churn** for long-lived buffers: mapped and locked regions, rings. | On the low-RAM boards freed heap is hard to get back. |
| **Same watcher everywhere.** The Wi-Fi watcher behaves the same on appliances and dials. | One behaviour to reason about. A change of cadence or load applies to every device type. |

Where: `autostream_install.sh` (`--low-power`), `core/monitor/autostream_repeat_buffer.h`, `core/monitor/autostream_monitor_utils.h` (thread priorities), `system/journald/`, `system/logrotate/`, `platform/wifi_watcher.py`.

## Audio path

| Rule | Why |
|---|---|
| **Up to the encoder, buffers absorb stalls and never drop data.** Capture, FIFO, input buffer and encoder queue are lossless within their bounds. Going past a bound is a clean, logged failure, not a silent drop. | A short stall upstream should cost nothing audible. A silent drop is a fault no one can find. |
| **Towards the speakers, nothing is held past its play time.** Audio that is already late is skipped, not queued, and a stalled speaker is put back in step rather than fed stale audio. | Late audio played late puts speakers out of step with each other. |
| **Latency against stall cover is a deliberate balance:** a 1MiB FIFO (about 2.7 s at 48kHz, 32-bit stereo), an input buffer in owntone-mini that holds up to 3000 ms (its capacity), and a lead given to the receivers, `start_buffer_ms`, of 2250 ms by default (300 to 3500 ms allowed). | Every millisecond of cover is a millisecond of delay. A change says which side it moves and why. |

Where: `core/monitor/` (the FIFO size is set by the monitor); in owntone-mini `src/input.c` (the input buffer) and `src/core/stream_line.h` (the lead).

## owntone-mini

owntone-mini is the AirPlay sender built for autostream. Four of its rules matter from outside it. The full account is on [owntone-mini](owntone-mini.md).

| Rule | Why |
|---|---|
| **owntone-mini reports; it does not decide.** It carries out the coordinator's commands and reports facts, counters and states. | The same authority rule seen from owntone-mini's side. Policy written in two places would disagree. |
| **One stream clock**, shared by every format and sample rate. | Every speaker and every encoding is timed against the same line, so they can be kept in step. |
| **Recovery is one rule with one deadline.** owntone-mini fails fast; the coordinator owns the schedule that brings a speaker back ([Recovery of a speaker](flows.md#recovery-of-a-speaker)). | Two parts with their own waits and back-offs fight each other. |
| **No compatibility with upstream OwnTone is kept.** | owntone-mini is shaped for one job. Its credits and licences are kept, and what derives from upstream is stated. |

Where, in owntone-mini: `src/output_failure.h` (`OUTPUT_UNHEALTHY_MS`, the 7 s deadline), `src/outputs/airplay_stall.c`, `src/output_recovery.h`, `FORK.md`.

## Hardware safety

| Rule | Why |
|---|---|
| **Never switch the HD dial's panel or backlight off** in tests or new code, beyond the existing sleep behaviour and the user's own power-off switch. | Switching the panel off damages it. |
| **The monitor is never restarted needlessly.** A change to another part restarts that part only. | A monitor restart discards the repeat buffer. |
