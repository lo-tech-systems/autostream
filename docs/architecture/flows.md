# How audio and control move

The paths that cross several parts, each told once: audio from capture to the speakers, the start and stop of play, a control request, events back to every client, recovery of a speaker, track identification in brief, and a speaker shared by two appliances.

## Reading the flows

Each flow has a diagram, then the same steps as a numbered list, then a `Where:` line with the source files. The parts themselves are described on their own pages; this page shows only what passes between them.

- **Two kinds of traffic.** Audio goes from the monitor to owntone-mini through a FIFO and never passes through the coordinator. Control goes from clients to the coordinator, and from the coordinator to the monitor and owntone-mini.
- **One decider.** The coordinator decides which speakers play, how loud, and when to try a speaker again. The monitor reports levels and owntone-mini reports what the speakers do; neither decides for the coordinator.
- **Numbers live on the part's own page.** Where a flow depends on a time or a size, this page links to where it is set out rather than restating it.

## The audio path

Audio is captured, cleaned up and mixed in the monitor, written into a FIFO, and then read, timed, encoded and sent by owntone-mini. Two rules split the path in two: up to the encoder, buffers absorb a stall and never drop audio; towards the speakers, nothing is held past the time it should play.

<img src="diagrams/flows-1.svg" width="760" alt="The audio path: a USB audio interface feeds the monitor's capture thread, capture ring, processing thread, mixer and output stage, which writes the FIFO; owntone-mini reads the FIFO into its input buffer, times it on the stream clock, encodes it and sends it in one session per speaker; the repeat buffer records from the processing thread and replays into the mixer">

*Figure 1. The audio path, capture to speakers. Green lines carry audio; the thick line is the main path (the [legend](README.md#legend)). "RT" and a number mark a real-time thread and its SCHED_FIFO priority: there are four kinds, capture highest because a missed ALSA period cannot be recovered, then processing, then replay decode, and the output stage lowest of the four because the FIFO writer has its own backlog. The repeat buffer records from the processing thread and replays into the mixer as its fourth source.*

1. **Capture.** One capture thread per input reads ALSA and puts each period into a lock-free capture ring. A Bluetooth turntable arrives the same way, through a loopback sound card.
2. **Process.** One processing thread per input estimates the input's real rate and corrects drift with libsamplerate. The resampled audio feeds the identification tap and the repeat recorder, and then has the input's gain, hiss reduction and equaliser applied, in that order. The level and silence detector reads its own copy with the DC offset removed; the DC blocker feeds only that detector, not the audio.
3. **Mix.** Each input is a source of the one mixer, with its own gain ramp; there are three live sources and one replay source.
4. **Write the FIFO.** One output stage thread is the only writer of the FIFO. It applies the output equaliser once per block, converts to the wire format (48kHz, 32-bit, stereo; 44.1kHz, 16-bit with `--compatible`), keeps time from a live source or, when none is playing, from the monotonic clock, and the FIFO writer holds its own backlog when the pipe is full.
5. **Read and buffer.** owntone-mini's pipe input reads the FIFO into an input buffer of 3 seconds. Neither side drops audio inside these bounds; going past one is a logged failure.
6. **Time and encode.** The player thread ticks every 10 ms and places each chunk on one stream clock, shared by every format and rate. Each encoder (ALAC, or AAC for buffered AirPlay 2) works from that line.
7. **Send.** One session per speaker sends the frames. A frame already late is skipped, and a stalled speaker is put back in step rather than fed old audio.

Where: `core/monitor/autostream_monitor_io.cpp`, `core/monitor/autostream_monitor_dsp.cpp`, `core/monitor/autostream_output_stage.h`, `core/monitor/autostream_fifo_writer.cpp`, `core/monitor/autostream_monitor_utils.h`, `core/monitor/autostream_repeat.cpp`; in owntone-mini `src/inputs/pipe.c`, `src/input.c`, `src/core/stream.c`, `src/player.c`, `src/outputs/airplay_encoder.c`. More: [The monitor](monitor.md) and [owntone-mini](owntone-mini.md).

## Start and stop of play

Nobody presses play. Two small state machines decide when a session starts and ends. In the monitor, each input decides whether it is capturing. In the coordinator, the poll loop reads that every 0.5 seconds and keeps one session for the whole appliance.

<img src="diagrams/flows-2.svg" width="760" alt="Two state machines. In the monitor, each input goes from Idle to Capturing when it has carried signal for the Start after time within one second, and back to Idle after the silence time once the minimum playback hold is over. In autostream, the session goes from No session to Session active when a source appears, stays active when the source changes, and ends when no source is left">

*Figure 2. Start and stop of play. The monitor decides per input when it is capturing; the coordinator turns that into one session and acts on its edges. A replay is a source too, so a replay started from silence starts a session in the same way. Starting the default speakers is not a state of its own: it is a retry that runs inside Session active ([Which speakers start](#which-speakers-start)). The times are set out on [The monitor](monitor.md#level-silence-and-capture).*

1. **Signal seen.** An idle input must carry signal at or above its threshold for its "Start after" time within one second. A single click does not start it. The times are on [The monitor](monitor.md#level-silence-and-capture).
2. **Which input.** With one input it is always allowed. With several, the coordinator lets the loudest input that is not silent capture when nothing is, and hands over when the current one has been silent for a few seconds but has not yet timed out.
3. **Capturing.** Every block at or above the threshold refreshes the input. The monitor fades the input into the mixer and tells the repeat recorder.
4. **Session starts.** On the next poll the coordinator sees a source and reports `session_started`. It clears the stale title and cover, deselects every speaker through the `outputs.deselect_all` intent, marks the default speakers as wanted, starts them ([Which speakers start](#which-speakers-start)), and arms identification.
5. **Source changes.** A live input interrupting a replay, a replay following the end of capture, or one input handing to another reports `source_changed`. Only the now-playing details change; the speakers and their volume are left alone.
6. **Silence.** After the silence time without a block above the threshold, and once the minimum playback hold is over, the input stops capturing. When no source is left the coordinator reports `session_ended`: the `outputs.deselect_all` intent switches every speaker off and stops owntone-mini, now playing ends, and every hold and retry of the session is cleared.

The session itself has no Paused state. A Pause is per speaker ([A Pause from a speaker](#a-pause-from-a-speaker)). If the coordinator loses the monitor and reconnects, its tracker starts from no session, and the next poll reports a fresh `session_started` if the input is still playing.

### Which speakers start

- **The default set.** At the start of a session every member of the default speaker set is marked pending. While the session is starting, the coordinator tries the pending members at most every 10 seconds, each through the `outputs.select_default` intent.
- **Refusals.** A member that is not on the network yet is waited for, with one notice. A member another appliance is using is refused as `in_use`. A member that needs a PIN is not started again this session until the PIN is given.
- **An Apple TV with HomePods** may be held back while its group forms; that wait starts at 10 seconds and doubles to 60. It is not failure recovery. How the group is built and started is in [owntone-mini](owntone-mini.md).
- **Start volume.** A speaker switched on by a person starts at the authority's start volume; if the selection is muted, the new speaker starts muted too.

### A Pause from a speaker

A Pause, Play or Stop pressed on a speaker reaches the coordinator as a report from owntone-mini, not as a command owntone-mini acts on. The policy turns it into intents:

- **A Pause holds that speaker:** owntone-mini sends it no audio until the hold ends. A speaker that cannot be held is muted instead. The device pause setting says whether the other playing speakers pause as well.
- **A Pause in the first 5 seconds** of a speaker's start pauses only that speaker, because an Apple TV whose TV is off pauses itself as soon as it starts.
- **Play on a paused speaker** ends every hold that Pause made and unmutes what it muted. Play from a speaker that is not paused is ignored.
- **The pause timeout:** if no Play comes, the held and muted speakers are switched off. owntone-mini is never stopped, and the session goes on.
- **A Stop from a speaker** switches that speaker off, as its switch in the WebUI does; a member of a pair switches the pair off. The other speakers go on playing.
- **A Pause during a replay keeps its place.** owntone-mini sends each Pause with the position that was audible at that speaker when it arrived, worked out from its own stream position, the lead and the speaker's offset. During a replay the policy records it. The replay runs on while the speaker is paused; when the Pause ends and no other speaker was listening, the replay is moved back to that position with one cut before the speakers are released. If another speaker was still playing, the resumed speaker rejoins it instead.
- **A scrub moves the replay.** When a speaker's controller drags the playback position, owntone-mini reports the new position, at most one report per speaker every 100 ms, the latest winning. During a replay the coordinator keeps only the latest position and sends it as a `repeat.seek`, at most once a second, so the replay's own bounds apply; with no replay playing the scrub is ignored.

Where: `core/monitor/autostream_input_activity.h`, `core/monitor/autostream_monitor_io.cpp`, `core/monitor/autostream_monitor_utils.h`, `core/autostream_core.py`, `core/autostream_session.py`, `core/autostream_selfheal.py`, `core/autostream_output_intents.py`, `core/autostream_output_policy.py`, `core/autostream_receiver_repeat.py`, `core/autostream_state/outputs.py`. For how this looks to a user, see [Playback Defaults](../SETUP-PLAYBACK.md) and [Inputs](../SETUP-INPUTS.md).

## A control request

Every change a client makes is one intent, sent as `POST /api/v1/intents/<name>`. The browser, both kinds of dial and other appliances use the same route. Here a dial switches on the Kitchen speaker with `outputs.set`.

<img src="diagrams/flows-3.svg" width="760" alt="Sequence of a control request: the client posts an intent to nginx, which proxies to autostream's web server; the server works out who is asking and submits the intent to the table; the handler asks the output authority, which publishes the new desired state and queues a write; the apply thread sends it to owntone-mini, which starts the speaker's session and answers; the outcome returns to the handler, which replies to the client">

*Figure 3. A control request. The authority publishes the new desired state (step 6) before owntone-mini is asked, so every client sees the speaker switching on at once. owntone-mini accepts the start without waiting for the speaker (step 10); how the start ends arrives later as an event ([Figure 4](#events-back)).*

1. **The client posts** a JSON body with the intent's arguments. A dial or another appliance also names itself (`dial:<id>`, `peer:<id>`) and sends the protocol number.
2. **nginx proxies** the request to the coordinator's web server on `127.0.0.1:8080`.
3. **Who is asking.** The web server checks the body's shape and size, the Origin against the Host, the protocol number and that the appliance is set up, then gives the caller a role: a browser by its session and CSRF token, a named client by the dials registry or the peer setting.
4. **Submit.** The intent table finds the row (only rows marked exposed can be reached over HTTP), compares the caller's role with the row's, checks and freezes the arguments, applies the row's rate limit, and runs the handler on the request thread.
5. **The handler** asks the output authority to select the speaker, with the start volume when the client gave none. A speaker that another appliance is using is refused here with its reason.
6. **Publish.** The authority updates the desired state, publishes the new `outputs` part with a new version, and tells its subscribers at once.
7. **Queue a write.** The write goes on the queue of the one apply thread, which builds the call to owntone-mini from the desired state at the moment it runs.
8. **The call:** `PUT /api/outputs/<id>` on owntone-mini's JSON API, bounded by a 3-second write timeout.
9. **owntone-mini starts the session** with the speaker over AirPlay.
10. **Accepted.** owntone-mini answers within one turn of its player thread, without waiting for the speaker. A refusal (an unknown speaker, for example) comes back here.
11. **The outcome** completes the handler's bounded wait.
12. **The reply** carries `ok`, the store's `version` and `boot`, and the result. If the apply thread has not reached the write within the wait, the reply says "pending" and the authority records the outcome when it comes.

The speaker then reads connecting, and streaming or failed, as owntone-mini reports each step on its event channel. Those reports reach every client, the one that asked included, by the path in [Events back](#events-back).

Where: `core/webui/routes.py`, `core/webui/protocol/intents.py`, `core/webui/protocol/caller.py`, `core/webui/protocol/hub.py`, `core/autostream_intents/table.py`, `core/autostream_output_intents.py`, `core/autostream_state/outputs.py`, `core/autostream_state/output_writes.py`, `core/autostream_owntone_mini.py`. The checks are on [Security](security.md#intents-same-origin-and-csrf); the protocol in full is in [the client protocol](../CLIENT-PROTOCOL.md).

## Events back

Change flows the other way too. owntone-mini reports what a speaker does on its event channel; the output authority, the one reader of owntone-mini, folds it into the state; and every open event stream carries it to its client. Here the Kitchen speaker stops answering mid-song.

<img src="diagrams/flows-4.svg" width="760" alt="Sequence of events back: the Kitchen speaker stops answering; owntone-mini's session tries to put it right for up to seven seconds, then the row reads failed and the event channel sends an output_state line; autostream's backend events hand it to the output authority, which arms a re-select, publishes the outputs part and the event stream sends a change event to the clients; after the first gap the authority selects the speaker again">

*Figure 4. Events back. owntone-mini does the quick fixes inside one deadline and then reports once; the coordinator decides what happens next and every client hears about it through its event stream. Step 9 goes through the apply thread and the JSON API as in [Figure 3](#a-control-request); the schedule it follows is in [Recovery of a speaker](#recovery-of-a-speaker).*

1. **The speaker stops answering**, or its audio stops leaving in time.
2. **The session tries to recover** inside the 7-second deadline: late frames are dropped, there may be one resync, and a pair may be re-anchored together.
3. **The row reads failed** with the reason `lost`, and owntone-mini's own retry state says it has given up.
4. **The event channel** sends one JSON line, an `output_state` event, with the row's state, reason and retry state at that instant. A burst of other changes arrives as a bare `changed`, after which the coordinator reads `GET /api/outputs`, no more than once a second.
5. **The coordinator's backend events** client parses the line and hands it to the output authority's worker, the one reader of owntone-mini.
6. **The authority decides.** The Kitchen speaker is still wanted, so it is marked as being brought back and its next select is armed on the re-select schedule.
7. **Publish.** The new `outputs` part goes into the store with a new version, and the stream hub wakes every stream.
8. **The change event.** Each `GET /api/v1/events` stream gathers the changes of the next 0.3 seconds and writes one `change` event carrying every part whose version moved. The dial and the browser redraw the speaker as being brought back.
9. **Select again.** When the gap runs out the authority selects the speaker again, as in a control request.

A quiet stream carries a heartbeat and is closed after a while so the client reconnects. A client that reconnects with its last position gets the current value of every part that moved since; one that is too far behind, or from before a restart, is told to fetch the state again. There is no replay of each intermediate change. The stream's timings and reconnect rules are in [the client protocol](../CLIENT-PROTOCOL.md#events-get-apiv1events).

Where: in owntone-mini `src/outputs/airplay_sync.c`, `src/core/speakers.c`, `src/evchan.c`; in the coordinator `core/autostream_backend_events.py`, `core/autostream_state/outputs.py`, `core/autostream_state/store.py`, `core/webui/protocol/hub.py`, `core/webui/protocol/stream.py`. The event channel's messages are in owntone-mini's `docs/event-channel.md`; the stream's are in [the client protocol](../CLIENT-PROTOCOL.md).

## Recovery of a speaker

Recovery is one rule with one deadline. owntone-mini fails fast: it gets a speaker that should be playing 7 seconds to put itself right with small fixes, and then reports it failed, once. Everything after that is the coordinator's: one re-select schedule, one decision about when to stop trying. Neither side has its own waits that could fight the other's.

<img src="diagrams/flows-5.svg" width="760" alt="Two lanes. owntone-mini: a streaming speaker that turns unhealthy gets small fixes, and if it is not right within seven seconds it fails as lost and is reported once. autostream: it decides whether to keep the speaker; a kept speaker waits on the schedule of 2, 5, 10, 20 and 30 seconds and then every 30, is selected again when the gap is due or at once when it is seen again, and plays again">

*Figure 5. Recovery of a speaker. owntone-mini's lane has one deadline and one report; the coordinator's lane has one schedule (the waits are 2, 5, 10, 20 and 30 seconds, then every 30 seconds while the input plays). owntone-mini fails fast; the coordinator decides.*

1. **Unhealthy.** An established session whose audio is late or not leaving, whose resync anchor is not accepted, or whose requests go unanswered, is unhealthy. The session machines try the small fixes: frames already late are dropped, one resync (a flush and a fresh anchor), and a joint re-anchor of every session of a pair.
2. **The deadline.** A session still unhealthy after 7 seconds is ended with the reason `lost`. owntone-mini does not retry it. A start that fails, rather than a session that goes bad, gets two quick tries (2 and 3 seconds apart) before it is reported.
3. **One report.** owntone-mini sends the row's new state on the event channel, with its retry state showing it has given up.
4. **Decide.** The coordinator looks at the reason. An overload (`capacity`) switches the speaker off with a notice, whoever it is. A speaker that is not a default, and whose fault is not a link fault, is switched off and reported once. A default speaker, or any speaker that lost its link (`lost`, `timeout`, `unreachable`, `closed`), is kept. A start the appliance made that fails because the speaker is not following the clock is tried twice more, then switched off with a notice.
5. **Wait.** A kept speaker waits for its next gap on the one schedule. While it waits, the browser and the dial show it as being brought back.
6. **Early.** If owntone-mini says it has seen the speaker again, or the appliance's own network link comes back (read once a second while any speaker waits), the count starts afresh and the next select is due now. It is a hint only; the schedule keeps running if that select fails.
7. **Select again.** The authority selects the speaker as for a control request. If it streams, it is playing again; after 14 seconds of streaming (twice the deadline) its count starts afresh, so a later fault begins again at 2 seconds.
8. **How long.** A kept speaker is tried for as long as the input plays. The session's end clears every schedule.

**Limit:** the installer does not yet build the owntone-mini described above. The version it pins retries a lost speaker itself (2 and 3 seconds after the loss, or, when several speakers fail within 2 seconds of each other, on a growing gap of 2, 5, 10 and 30 seconds, up to six times) and says that it is still retrying. The coordinator shows the speaker as connecting meanwhile, and its own schedule starts when owntone-mini gives up.

- **A Pause is not a failure.** A speaker held by a Pause is never counted as short or degraded, and is not selected again.
- **A person's switch-on** starts a fresh count.
- **Other timers are not recovery waits.** The 30-second bound on a start owntone-mini accepted but never reports, the 3-second write timeout, and the 60-second safety read of owntone-mini's output list bound other things.

Where: in owntone-mini `src/output_failure.h`, `src/output_recovery.c`, `src/outputs/airplay_stall.c`, `src/outputs/airplay_sync.c`; in the coordinator `core/autostream_state/reselect_schedule.py`, `core/autostream_state/outputs.py`. The rule and its reason: [Lasting decisions](decisions.md). owntone-mini's session machines: [owntone-mini](owntone-mini.md).

## Identification

A session start, a change of source, a replay seek or a gap between tracks arms identification. The coordinator takes a short sample from the monitor, vibra-mini turns it into a fingerprint and asks the Shazam service, and the result goes into the `track` part of the state, which every client receives, and out to the speakers as now-playing details. Only the fingerprint leaves the appliance. The full sequence, with its retries and messages, is in [Track identification](track-id.md).

## A speaker shared by two appliances

Two appliances on one network can both offer the Kitchen speaker, but an AirPlay speaker plays one sender at a time. Neither appliance takes a speaker the other is playing. Each follows the other's event stream, works out which speakers the other is playing, and refuses to switch those on. Here the CD Player is playing to the Kitchen speaker and someone on the Turntable's WebUI tries to switch it on too.

<img src="diagrams/flows-6.svg" width="760" alt="Sequence of a shared speaker: the CD Player's event stream shows its session active with the Kitchen speaker on; the Turntable's peers worker works out the occupancy and gives it to the output authority, which publishes the Kitchen speaker as in use and the browser hears of it; the browser's request to switch the Kitchen speaker on is refused and names the CD Player; when the CD Player's session ends the usage is cleared and published">

*Figure 6. A speaker shared by two appliances. The Turntable never asks the CD Player for the speaker and never takes it: it learns what the CD Player is playing from that appliance's own event stream, and its output authority marks the speaker in use. Step 7 goes back through the web server as the intent's reply. The same peer client carries the peer relay, which lets one appliance's WebUI drive another ([Multi-appliance control](../APPLIANCE-FEDERATION.md)).*

1. **Following the peer.** The Turntable's peer client for the CD Player reads that appliance's whole state once, then follows its event stream. Each change becomes a new snapshot, and the peers worker is woken. Speaker names are not in the mDNS records; they come from the peer's state over HTTP.
2. **Occupancy.** The worker works out which speakers the other appliances are playing. An appliance counts while it is reachable and its session is active; each speaker it has switched on, that its player reports, and that is not waiting for a PIN, is in use. Speakers are matched by name. If two appliances report one name, the first by hostname wins.
3. **To the authority.** When the set changes, the worker hands it to the output authority, which records who is using each speaker.
4. **Publish.** The `outputs` part shows the Kitchen speaker in use and names the CD Player. A speaker this appliance has switched on itself is never marked in use.
5. **Every client sees it** in the next `change` event, so the WebUI and the dials can show the speaker as playing elsewhere.
6. **A person tries anyway.** The browser sends the `outputs.set` intent for the Kitchen speaker.
7. **Refused.** The handler refuses with `output_in_use`, naming the appliance that is using the speaker, and nothing is sent to owntone-mini. The default-speaker start at a session start refuses the same way, as `in_use` ([Which speakers start](#which-speakers-start)): it waits rather than steals.
8. **The peer stops.** The CD Player's session ends, and its event stream says so.
9. **Usage cleared.** On its next pass the worker finds the speaker free and the authority publishes it as free; it can now be switched on here.

The occupancy follows the other appliance's change stream, so it is as current as that stream. If the other appliance crashes or the network is lost, it reads unreachable once its stream falls silent, and its speakers are released. The occupancy is held in memory, so no request from a browser waits on another appliance. The Home page labels such a speaker "In Use by" with the other appliance's name. The relay, the mDNS records and appliance identity are in [Multi-appliance control](../APPLIANCE-FEDERATION.md).

Where: `core/autostream_peer_client.py`, `core/autostream_appliances.py`, `core/autostream_state/outputs.py`, `core/autostream_output_intents.py`, `core/webui/peer/relay.py`. For how this looks to a user, see [Multiple appliances](../MULTI-APPLIANCE.md).
