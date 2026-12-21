// =============================================================================
// autostream_repeat.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Impure implementation of the "repeat" feature: RepeatEncoder
// implementations (Mp2Encoder via libtwolame, PcmS16Encoder), RepeatRecorder
// (SPSC ring + low-priority encode worker), RepeatController (the
// IDLE/RECORDING/HOLD/ARMED/REPLAYING/FADING_OUT state machine), ReplayEngine,
// and the /proc/meminfo file-I/O wrapper around autostream_repeat_buffer.h's
// pure parser.
// =============================================================================

#include "autostream_monitor.h"
#include "autostream_mp2_decoder.h"

#include <twolame.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>

#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>


// =============================================================================
// /proc/meminfo file I/O wrapper ("read_meminfo()")
//
// The pure parser (parse_meminfo_text) lives in autostream_repeat_buffer.h and
// is unit-tested on canned text (unit test U8). This wrapper does the actual
// file read and is intentionally not unit-testable in isolation.
// =============================================================================

static MemInfo read_meminfo()
{
#ifdef AUTOSTREAM_REPEAT_TEST_HOOKS
    // Test-only: if /tmp/.autostream_repeat_test_force_meminfo_mib exists, its
    // content (a decimal MiB value) overrides the real /proc/meminfo read.
    // This lets arena-build floor-check behaviour (partial/achieved-capacity
    // builds, arena_not_ready) be exercised deterministically and safely,
    // without physically ballooning a test
    // device's RAM down near actual exhaustion (which risks OOM-killing
    // unrelated processes on a shared, page-cache-heavy system where
    // MemAvailable's reclaimable-cache estimate makes genuine exhaustion
    // impractical to induce from a test harness). A file (rather than an
    // environment variable fixed at process start) lets a test toggle
    // simulated pressure on and off mid-recording without restarting the
    // daemon. Only compiled into AUTOSTREAM_REPEAT_TEST_HOOKS builds --
    // never present in the production binary.
    {
        std::ifstream override_f("/tmp/.autostream_repeat_test_force_meminfo_mib");
        if (override_f)
        {
            std::string line;
            std::getline(override_f, line);
            if (!line.empty())
            {
                MemInfo mi;
                mi.available_mib = std::strtol(line.c_str(), nullptr, 10);
                return mi;
            }
        }
    }
#endif
    std::ifstream f("/proc/meminfo");
    if (!f)
        return MemInfo{};

    std::ostringstream ss;
    ss << f.rdbuf();
    return parse_meminfo_text(ss.str());
}


// =============================================================================
// Codec <-> config-string mapping
// =============================================================================

static bool is_valid_codec_config_string(const std::string& s)
{
    return s == "auto" || s == "mp2_160" || s == "mp2_192" || s == "mp2_224"
        || s == "mp2_256" || s == "mp2_320" || s == "mp2_384" || s == "pcm";
}


static int bitrate_kbps_for(CodecChoice c)
{
    switch (c)
    {
        case CodecChoice::Mp2_160: return 160;
        case CodecChoice::Mp2_192: return 192;
        case CodecChoice::Mp2_224: return 224;
        case CodecChoice::Mp2_256: return 256;
        case CodecChoice::Mp2_320: return 320;
        case CodecChoice::Mp2_384: return 384;
        default:                   return 0;
    }
}


// =============================================================================
// Mp2Encoder — libtwolame float-input MP2 encoder
// =============================================================================

namespace
{

class Mp2Encoder : public RepeatEncoder
{
public:
    Mp2Encoder(int sample_rate_hz, int bitrate_kbps)
    {
        _gfp = twolame_init();
        if (_gfp)
        {
            twolame_set_num_channels(_gfp, 2);
            twolame_set_in_samplerate(_gfp, sample_rate_hz);
            twolame_set_out_samplerate(_gfp, sample_rate_hz);
            twolame_set_bitrate(_gfp, bitrate_kbps);
            twolame_set_mode(_gfp, TWOLAME_STEREO);
            if (twolame_init_params(_gfp) != 0)
            {
                LOG_WARN("[repeat] twolame_init_params failed; MP2 encoding disabled for this session");
                twolame_close(&_gfp);
                _gfp = nullptr;
            }
        }
    }

    ~Mp2Encoder() override
    {
        if (_gfp)
            twolame_close(&_gfp);
    }

    size_t encode(const float* interleaved, int frames, std::vector<uint8_t>& out) override
    {
        if (!_gfp || frames <= 0)
        {
            out.clear();
            return 0;
        }

        // twolame's documented worst case is 1.25 * num_samples + 7200 bytes.
        size_t cap = static_cast<size_t>(frames) * 5u / 4u + 7200u;
        if (out.size() < cap)
            out.resize(cap);

        int n = twolame_encode_buffer_float32_interleaved(
            _gfp, interleaved, frames, out.data(), static_cast<int>(out.size()));

        if (n <= 0)
        {
            out.clear();
            return 0;
        }
        out.resize(static_cast<size_t>(n));
        return static_cast<size_t>(n);
    }

    size_t flush(std::vector<uint8_t>& out) override
    {
        if (!_gfp)
        {
            out.clear();
            return 0;
        }

        size_t cap = 16384;
        out.resize(cap);
        int n = twolame_encode_flush(_gfp, out.data(), static_cast<int>(out.size()));
        if (n <= 0)
        {
            out.clear();
            return 0;
        }
        out.resize(static_cast<size_t>(n));
        return static_cast<size_t>(n);
    }

    // Each encode()/flush() call already returns a whole number of
    // self-contained MP2 frames (twolame buffers any residual PCM
    // internally), so RepeatController's per-append-call granularity is
    // already frame-aligned; no additional rounding is required here.
    int frame_bytes() const override { return 1; }

private:
    twolame_options* _gfp = nullptr;
};


// =============================================================================
// PcmS16Encoder — s16 quantisation identical to the FIFO edge (PCM tier
// stores s16 regardless of pipe bit depth)
// =============================================================================

class PcmS16Encoder : public RepeatEncoder
{
public:
    size_t encode(const float* interleaved, int frames, std::vector<uint8_t>& out) override
    {
        if (frames <= 0)
        {
            out.clear();
            return 0;
        }

        size_t n_samples = static_cast<size_t>(frames) * 2u;
        out.resize(n_samples * sizeof(int16_t));

        // Identical quantisation to the FIFO edge (autostream_monitor_io.cpp's
        // src_float_to_short_array() call, immediately after this tap point).
        src_float_to_short_array(interleaved,
                                  reinterpret_cast<short*>(out.data()),
                                  static_cast<long>(n_samples));
        return out.size();
    }

    size_t flush(std::vector<uint8_t>& out) override
    {
        // Nothing is buffered internally between encode() calls.
        out.clear();
        return 0;
    }

    int frame_bytes() const override { return 4; }   // stereo s16 = 2 ch * 2 bytes
};

}   // namespace

std::unique_ptr<RepeatEncoder> make_repeat_encoder(CodecChoice codec, int sample_rate_hz)
{
    switch (codec)
    {
        case CodecChoice::Mp2_160:
        case CodecChoice::Mp2_192:
        case CodecChoice::Mp2_224:
        case CodecChoice::Mp2_256:
        case CodecChoice::Mp2_320:
        case CodecChoice::Mp2_384:
            return std::make_unique<Mp2Encoder>(sample_rate_hz, bitrate_kbps_for(codec));
        case CodecChoice::PcmS16:
            return std::make_unique<PcmS16Encoder>();
        case CodecChoice::Unavailable:
        default:
            return nullptr;
    }
}


// ReplayEngine stays s16 internally right up to process_slice()'s DSP
// chain: the decoder output, the replay-side ID tap, and
// the track-gap level all operate in the int16 domain, matching the
// recording's own on-disk format. process_slice() converts to float only at
// the DSP stage (src_short_to_float_array()) and pushes float frames to the
// output mixer; the wire's own int16/int32 width is chosen once, downstream,
// by OutputStage -- this class never branches on output_format_mode() at all.


// =============================================================================
// RepeatRecorder
// =============================================================================

RepeatRecorder::RepeatRecorder(RepeatController& owner)
    : _owner(owner)
{
}

RepeatRecorder::~RepeatRecorder()
{
    stop();
}

void RepeatRecorder::start()
{
    if (_running.exchange(true))
        return;
    _stop_requested.store(false, std::memory_order_relaxed);
    _worker_thread = std::thread(&RepeatRecorder::worker_thread_func, this);
}

void RepeatRecorder::stop()
{
    if (!_running.exchange(false))
        return;

    _stop_requested.store(true, std::memory_order_release);
    _cv.notify_all();
    if (_worker_thread.joinable())
        _worker_thread.join();
}

void RepeatRecorder::submit_block(int input_index, const float* interleaved, int frames,
                                  bool above_threshold)
{
    if (frames <= 0)
        return;

    if (!_queue.push_block(input_index, interleaved, frames, above_threshold))
    {
        _dropped_frames.fetch_add(static_cast<uint64_t>(frames), std::memory_order_relaxed);
        return;
    }

    _cv.notify_one();
}

bool RepeatRecorder::post_edge(int input_index, RecorderItem item)
{
    if (item.posted == 0.0)
        item.posted = get_monotonic_time();
    if (!_queue.push_edge(input_index, item))
    {
        _edges_dropped.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    _cv.notify_one();
    return true;
}

void RepeatRecorder::worker_thread_func()
{
    // Per-thread niceness: yields to the audio path, OwnTone, and
    // Vibra. setpriority() with PRIO_PROCESS + the Linux TID (not the process
    // PID) applies to this thread only.
    setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), 10);

    while (true)
    {
        {
            std::unique_lock<std::mutex> lk(_cv_mutex);
            _cv.wait_for(lk, std::chrono::milliseconds(50),
                [this]()
                {
                    return !_queue.empty()
                        || _stop_requested.load(std::memory_order_relaxed)
                        || _pending_start_requested.load(std::memory_order_acquire);
                });
        }

        // Drive the incremental arena-build loop every iteration (~50 ms
        // cadence via the wait_for timeout above, regardless of ring
        // activity); a no-op once an arena is ready, and gated by the
        // boot-settle rule (kArenaSettleSeconds) before a build ever starts
        // -- see maybe_build_arena()'s own comment.
        _owner.release_retired_arena();
        _owner.maybe_build_arena();
        // Scheduled arena re-plan and in-flight extension step: same thread,
        // strictly after the build step; a no-op unless a pass is due or an
        // extension is committing chunks. See maybe_replan_arena().
        _owner.maybe_replan_arena();
        _owner.maybe_retry_replay();
        _owner.dvr_tick();

        // Handle a deferred session start BEFORE draining the ring
        // below -- any blocks the audio thread buffered while _state was
        // Pending (recording_wanted() admits Pending like Recording) need
        // the encoder to already exist by the time this same iteration's
        // drain loop hands them to RepeatController::process_recorder_
        // samples(), or they are silently dropped (that function requires
        // _state == Recording). perform_pending_start() itself flips the
        // state to Recording (or back to Idle on refusal) before returning.
        if (_pending_start_requested.exchange(false, std::memory_order_acq_rel))
            _owner.perform_pending_start();

        drain_queue();

        if (_stop_requested.load(std::memory_order_relaxed))
        {
            if (_queue.empty())
                break;
        }
    }
}

void RepeatRecorder::drain_queue()
{
    // Everything queued, in stamp order. Each input's edges are ordered
    // exactly against its own blocks, so a stop is applied after every
    // block that input produced before it.
    RecorderItem item;
    while (_queue.pop(item, _scratch))
    {
        if (item.kind != RecorderItem::Kind::Block)
        {
            double waited = get_monotonic_time() - item.posted;
            uint64_t us = waited > 0.0 ? static_cast<uint64_t>(waited * 1e6) : 0;
            if (us > _edge_latency_max_us.load(std::memory_order_relaxed))
                _edge_latency_max_us.store(us, std::memory_order_relaxed);
        }

        switch (item.kind)
        {
            case RecorderItem::Kind::Block:
                _owner.process_recorder_samples(item.input, _scratch.data(),
                                                 static_cast<int>(item.frames),
                                                 item.above_threshold);
                break;
            case RecorderItem::Kind::CaptureStarted:
                _owner.handle_capture_started(item.input, item.immediate_interrupt,
                                              item.epoch);
                break;
            case RecorderItem::Kind::CaptureStopped:
                _owner.handle_capture_stopped(item.input);
                break;
            case RecorderItem::Kind::ProbationBlock:
            {
                SignalTime signal;
                signal.seconds          = item.signal_seconds;
                signal.trailing_seconds = item.signal_trailing;
                signal.gap              = item.signal_gap;
                _owner.handle_probation_block(item.input, signal, item.posted);
                break;
            }
        }

        // A start just applied may have asked for a session start; do it
        // now, so the blocks queued behind the edge find the encoder.
        if (item.kind != RecorderItem::Kind::Block
            && _pending_start_requested.exchange(false, std::memory_order_acq_rel))
            _owner.perform_pending_start();
    }
}


// =============================================================================
// RepeatController
// =============================================================================

RepeatController::RepeatController(int sample_rate_hz, OutputMixer& mixer)
    : _sample_rate_hz(sample_rate_hz)
    , _mixer(mixer)
    , _recorder(*this)
    , _replay(*this)
{
    // Boot-settle reference point (kArenaSettleSeconds) --
    // captured once, here, so maybe_build_arena() can measure process uptime
    // without depending on when the daemon happened to construct this
    // object relative to process start (in practice, very early -- but
    // measuring from here rather than assuming that is exact by
    // construction, not by convention).
    _construct_time = get_monotonic_time();

    // Pre-roll ring capacity: set once, for the controller's whole life --
    // see perform_pending_start()'s comment for why this does not happen
    // per-session any more. The ring is otherwise only ever cleared, at the
    // points handle_event_locked()/discard_recording_locked()/notify_
    // capture_stopped() document.
    _preroll_ring.set_capacity_frames(
        static_cast<size_t>(kPreRollSeconds * static_cast<double>(_sample_rate_hz)));
}

RepeatController::~RepeatController()
{
    stop();
}

void RepeatController::start()
{
    _recorder.start();
    _replay.start_thread();
}

void RepeatController::stop()
{
    // Stop the replay thread first (a session in progress ends as aborted,
    // no fade -- the daemon is shutting down), then join, then free the
    // buffer. On daemon restart the buffer is gone by construction --
    // nothing here needs to survive shutdown.
    _replay.stop_thread();
    _recorder.stop();

    // Declared BEFORE the lock_guard so they destruct (freeing the
    // actual chunk storage, live and spare) AFTER the lock_guard unlocks --
    // see RepeatBuffer::steal_chunks()'s comment for the declaration-order
    // pattern every teardown_arena_locked() call site uses.
    std::deque<RepeatBuffer::ChunkStorage> freed_spare;
    std::deque<RepeatBuffer::Chunk> freed_chunks;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        discard_recording_locked();
        freed_chunks = teardown_arena_locked(freed_spare);
        release_replay_output_locked();
    }
}

void RepeatController::discard_recording_locked()
{
    // Session-start-without-teardown: reset_cursors()
    // returns every chunk to the spare pool -- as if it had never been
    // drawn out of it -- rather than freeing anything, so the arena's
    // committed footprint is exactly unchanged by a discard. Outside
    // fixed-capacity mode (should not happen once the feature has ever
    // built an arena, but harmless if reached before the first build)
    // reset_cursors() falls back to its own documented behaviour, which is
    // still "no allocation, no free".
    dvr_on_discard_locked();
    _encoder.reset();
    _buffer.reset_cursors();
    _trim.reset();
    _onset.reset();
    _tail_marker.reset();
    _preroll_ring.clear();
    transition_locked(RepeatState::Idle);
    set_origin_locked(0);
    // _active_codec is deliberately NOT reset here (unlike the pre-arena
    // free_recording_locked() this replaces): from arena-build completion
    // onward it tracks the ARENA's codec, not any one session's, so
    // get_status()'s Hold/Idle recording.seconds stays honest across a
    // discard that leaves the arena intact. Only
    // teardown_arena_locked() resets it, alongside tearing the arena itself
    // down.
    _unavailable_reason.clear();
}

std::deque<RepeatBuffer::Chunk> RepeatController::teardown_arena_locked(
    std::deque<RepeatBuffer::ChunkStorage>& out_spare)
{
    // Feature-disable teardown: unlike discard_
    // recording_locked(), this actually frees the arena's committed
    // storage -- both the live chunks (the return value) and the spare pool
    // (out_spare) -- for the caller to destroy after releasing
    // _repeat_mutex, same discipline as every other steal_chunks() call
    // site. Called only from set_enabled(false) (after EnabledOff has
    // already discarded any in-flight recording), stop(), and the
    // config-change re-plan in set_enabled().
    std::deque<RepeatBuffer::Chunk> stolen = _buffer.steal_chunks(&out_spare);
    _arena_plan               = ArenaPlan{CodecChoice::Unavailable, 0, 0};
    _arena_build_in_progress  = false;
    _arena_extend_goal_chunks = 0;   // an extension of a torn-down arena has nothing left to extend
    _rebuild_planned_capacity_seconds = 0;
    _active_codec              = CodecChoice::Unavailable;
    _unavailable_reason.clear();
    return stolen;
}

// =============================================================================
// Single mutation choke points. Every direct write to the _state/_state_fast
// pair or the _origin_input/_origin_input_fast pair in this file goes
// through exactly one of these two functions --
// `grep -n "_state_fast\.\|_origin_input_fast\." core/monitor/autostream_repeat.cpp`
// shows exactly one store site for each atomic, both here.
// =============================================================================

void RepeatController::transition_locked(RepeatState next)
{
    // Precondition: caller holds _repeat_mutex (documented, not asserted --
    // see the declaration comment in autostream_monitor.h).
    if (next != _state)
        LOG_DEBUG("[repeat] state %d -> %d", static_cast<int>(_state), static_cast<int>(next));
    _state = next;
    _state_fast.store(static_cast<int>(next), std::memory_order_relaxed);
}

void RepeatController::set_origin_locked(int input_index)
{
    _origin_input = input_index;
    _origin_input_fast.store(input_index, std::memory_order_relaxed);
}

void RepeatController::set_enabled_locked(bool enabled)
{
    _enabled_cfg = enabled;
    _enabled_fast.store(enabled, std::memory_order_relaxed);
}


// decide_repeat_transition() -- the pure decision core -- and the
// RepeatState x RepeatEvent matrix comment it implements live in
// autostream_monitor.h (as an `inline` free function), not here. That keeps
// it link-independent of libtwolame/libmpg123 (both real deps of the rest of
// this TU), so core/monitor/tests/test_repeat_transitions.cpp can drive it
// with a bare `g++ -I core/monitor test_repeat_transitions.cpp`, matching
// the zero-dependency pattern autostream_repeat_buffer.h/autostream_spsc_
// ring.h already use. See the header for the matrix comment + implementation.

void RepeatController::handle_event_locked(RepeatEvent event, const RepeatEventCtx& ctx)
{
    // void return: discard_recording_locked() (below) frees nothing -- the
    // arena persists across a discard -- so unlike the pre-arena free_
    // recording_locked() this replaces, there is no deque of freed chunks
    // for a caller to keep alive past the lock release.

    // Captured BEFORE any mutation below, so the log_tag switch at the
    // bottom prints the same values the original code's LOG_* calls read
    // (which always ran before -- or independent of -- the mutation).
    RepeatState state_before                  = _state;
    int         origin_before                 = _origin_input;
    int         pending_interrupt_input_before = _pending_interrupt_input;

    RepeatDecision d = decide_repeat_transition(_state, _armed, _enabled_cfg, _pending_action,
                                                 _pending_interrupt_restorable, event, ctx);

    if (d.kind == RepeatDecision::Kind::Impossible)
    {
        LOG_WARN("[repeat] handle_event_locked: impossible cell (state=%d, event=%d)",
                  static_cast<int>(state_before), static_cast<int>(event));
        return;
    }
    if (d.kind == RepeatDecision::Kind::NoOp)
        return;

    // Kind::Ignored cells never set any of the flags below (decide_repeat_
    // transition() returns early for them), so this block is a true no-op
    // for Ignored and only actually mutates anything for Kind::Apply.

    // Snapshot the origin to revert to if this LiveInterrupt promotion's
    // admission ends up refused (PendingStartFailed's has_hold_bytes
    // branch) -- see _pending_interrupt_revert_origin's declaration
    // comment. Must be captured here, from origin_before, because
    // set_origin below (when this cell also requests a new Pending session)
    // overwrites _origin_input with the interrupting input before this
    // function returns.
    if (d.log_tag == RepeatLogTag::ReplaySessionEndedLiveInterruptPending)
        _pending_interrupt_revert_origin = origin_before;

    if (d.set_pending_interrupt_input)
    {
        _pending_interrupt_input = d.pending_interrupt_input;
        // Single store site for recording_wanted()'s fast mirror too (grep
        // "_pending_interrupt_input_fast\." in this file to confirm) -- same
        // discipline as _state_fast/_origin_input_fast's choke points above.
        _pending_interrupt_input_fast.store(d.pending_interrupt_input, std::memory_order_relaxed);
    }
    if (d.set_pending_action)
    {
        _pending_action = d.pending_action;
        // Single mutation choke point for the probation fast mirrors and
        // recording_wanted()'s _pending_action_fast mirror alike: every
        // write to _pending_action funnels through this one spot, so this
        // is the only place any of the mirrors can ever go stale relative to
        // it. Ordered AFTER the set_pending_interrupt_input block above so
        // that when a single decision sets both (CaptureStarted's
        // probation-arm cell always does), _pending_interrupt_input(_fast)
        // already holds this call's value, not the previous probation/
        // interrupt's.
        _pending_action_fast.store(static_cast<int>(d.pending_action), std::memory_order_relaxed);
        bool armed_now = (d.pending_action == PendingAction::InterruptProbation);
        // Publish the input BEFORE the armed flag so a concurrent
        // notify_probation_block() that observes armed_now==true can never
        // read a stale (or the -1 sentinel) input value behind it.
        _probation_input_fast.store(armed_now ? _pending_interrupt_input : -1,
                                     std::memory_order_relaxed);
        _probation_armed_fast.store(armed_now, std::memory_order_relaxed);
        if (armed_now)
        {
            // Fresh arm: any accumulation left over from a previous,
            // already-resolved probation attempt must not leak into this
            // one -- see _interrupt_probation's declaration comment. The
            // window itself depends on the input type the coordinator sent:
            // a non-turntable input confirms almost at once
            // (kImmediateInterruptSustainSeconds), a turntable needs the
            // longer kInterruptSustainSeconds window.
            _interrupt_probation.reset(_pending_interrupt_immediate
                ? kImmediateInterruptSustainSeconds : kInterruptSustainSeconds);
            _probation_armed_time = get_monotonic_time();
        }
    }
    if (d.set_pending_restorable)
        _pending_interrupt_restorable = d.pending_restorable;

    if (event == RepeatEvent::CaptureStarted && d.kind == RepeatDecision::Kind::Apply)
    {
        // A new candidate session is being chosen: probation just armed on
        // this input (Replaying), an already-running disarm fade is being
        // upgraded to a live interrupt (FadingOut), or a plain admission is
        // moving Idle/Hold to Pending. Reset the onset gate and the lead-in
        // ring here, at candidate-choice time, rather than at perform_
        // pending_start()'s later admission -- see that function's own
        // comment -- so probation/fade audio for THIS candidate starts
        // accumulating from a clean ring instead of carrying over whatever a
        // previous, unrelated candidate or session left behind.
        _onset.reset();
        _preroll_ring.clear();
    }

    if (d.do_free_recording)
        discard_recording_locked();

    if (d.change_state)
        transition_locked(d.next_state);
    if (d.set_origin)
        set_origin_locked(d.origin_input);

    if (d.do_request_abort)
        _replay.request_abort(_replay_seq);
    if (d.do_request_fade_out)
    {
        _replay.request_fade_out(_replay_seq);
        // The fade itself is a gain ramp the output mixer runs on the
        // Replay source; request_fade_out() only flags ReplayEngine's own
        // session loop to notice once the ramp reaches zero. A plain disarm
        // ramps replay alone.
        _mixer.set_gain(OutputSource::Replay, 0.0f, kTakeoverCrossfadeSeconds);
    }
    // A live takeover ramps the interrupting input up over the same span,
    // whether this decision started the replay fade or joined a disarm fade
    // already in flight, so the two cross in the same blocks either way.
    if (d.set_pending_action && d.pending_action == PendingAction::LiveInterrupt)
        _mixer.set_gain(live_source(_pending_interrupt_input), 1.0f, kTakeoverCrossfadeSeconds);
    if (d.do_request_seek)
        _replay.request_seek(_replay_seq, ctx.seek_position_seconds);
    if (d.do_begin_replay)
        begin_replay_locked(ctx.seek_position_seconds);
    if (d.do_schedule_replay_retry)
    {
        _replay_retry_at = get_monotonic_time() + replay_retry_delay_seconds(ctx.replay_failures);
        _replay_retry_pending.store(true, std::memory_order_relaxed);
    }
    if (d.do_disarm)
    {
        _armed = false;
        _replay_given_up = true;
        _replay_retry_at = 0.0;
        _replay_retry_pending.store(false, std::memory_order_relaxed);
    }
    if (d.do_request_pending_start)
        _recorder.request_pending_start();

    switch (d.log_tag)
    {
        case RepeatLogTag::None:
            break;
        case RepeatLogTag::DisabledMidState:
            LOG_INFO("[repeat] Disabled mid-%s; recording discarded",
                     state_before == RepeatState::Recording ? "recording"
                         : (state_before == RepeatState::Hold ? "hold" : "replay"));
            break;
        case RepeatLogTag::ReenabledRestoringLiveInterrupt:
            LOG_INFO("[repeat] Re-enabled while a pending discard was overwriting a "
                     "live-interrupt fade (input %d): restoring live-interrupt semantics",
                     pending_interrupt_input_before);
            break;
        case RepeatLogTag::CaptureStartIgnoredFadeInProgress:
            LOG_DEBUG("[repeat] Ignoring capture-start on input %d; a live-interrupt "
                      "fade is already in progress (input %d)",
                      ctx.input_index, pending_interrupt_input_before);
            break;
        case RepeatLogTag::CaptureStartIgnoredDiscardPending:
            LOG_DEBUG("[repeat] Ignoring capture-start on input %d; a discard is already "
                      "pending for this fade", ctx.input_index);
            break;
        case RepeatLogTag::CaptureStartIgnoredProbationInProgress:
            // Same duplicate-suppression rationale as the two Ignored cells
            // above: relies on logger_log()'s built-in duplicate-suppression
            // (autostream_monitor_utils.cpp, DUPLICATE_LOG_LIMIT) to collapse
            // the ~once/second re-notify stream (see compute_should_
            // renotify_capture_started(), autostream_monitor_utils.h) into a
            // handful of lines plus a "(suppressed N duplicate entries)"
            // summary, rather than one line per second for the length of the
            // probation window.
            LOG_DEBUG("[repeat] Ignoring capture-start on input %d; a live-interrupt "
                      "probation is already in progress (input %d)",
                      ctx.input_index, pending_interrupt_input_before);
            break;
        case RepeatLogTag::CaptureStartArmsProbation:
            // _interrupt_probation.sustain_seconds() reflects the window
            // this same call just armed it with (see the set_pending_action
            // block above), so this always prints the window actually in
            // effect -- kImmediateInterruptSustainSeconds for a line-level
            // input, kInterruptSustainSeconds for a turntable-level one.
            LOG_INFO("[repeat] Capture start on input %d during replay (input %d): "
                     "arming live-interrupt probation (%.2f s to confirm)",
                     ctx.input_index, origin_before, _interrupt_probation.sustain_seconds());
            break;
        case RepeatLogTag::LiveInterruptFadingOutReplay:
            LOG_INFO("[repeat] Live interrupt on input %d: fading out replay (input %d)",
                     ctx.input_index, origin_before);
            break;
        case RepeatLogTag::LiveInterruptUpgradingDisarmFade:
            LOG_INFO("[repeat] Live interrupt on input %d during an in-progress disarm "
                     "fade-out (input %d): upgrading to live-interrupt semantics",
                     ctx.input_index, origin_before);
            break;
        case RepeatLogTag::ProbationTimedOutReplayContinues:
            LOG_WARN("[repeat] live-interrupt probation expired unconfirmed (input %d); "
                     "replay continues (input %d)",
                     pending_interrupt_input_before, origin_before);
            break;
        case RepeatLogTag::CaptureStoppedPendingCancelled:
            LOG_INFO("[repeat] Capture stopped (input %d) before the pending session start "
                     "completed; cancelled", ctx.input_index);
            break;
        case RepeatLogTag::DisarmDuringReplayFadingOut:
            LOG_INFO("[repeat] Disarm during replay (input %d): fading out", origin_before);
            break;
        case RepeatLogTag::ReplaySessionEndedDiscarded:
            LOG_INFO("[repeat] Replay session ended (input %d); buffer discarded (disable/stop_input)",
                     origin_before);
            break;
        case RepeatLogTag::ReplaySessionEndedLiveInterruptPending:
            // No longer "freed" here -- see the admit-before-free comment on
            // this cell (decide_repeat_transition()) and on
            // perform_pending_start(). The old recording (input %d) is
            // retained until the new session's admission is actually
            // decided; perform_pending_start()'s own INFO/WARN lines cover
            // what happens to it next.
            LOG_INFO("[repeat] Live-interrupt fade complete (input %d); starting new session "
                     "(input %d), old recording retained pending admission",
                     origin_before, ctx.interrupting_input);
            break;
        case RepeatLogTag::ReplaySessionEndedLiveInterruptDisabledFreed:
            LOG_INFO("[repeat] Live-interrupt fade complete (input %d) but repeat was "
                     "disabled before it finished; old recording freed, no new session",
                     origin_before);
            break;
        case RepeatLogTag::ReplaySessionEndedRetainedHold:
            LOG_INFO("[repeat] Replay session ended (input %d); buffer retained as HOLD",
                     origin_before);
            break;
        case RepeatLogTag::ReplayRetryScheduled:
            LOG_WARN("[repeat] Replay failed (input %d, failure %d of %d); retrying in %.0f s",
                     origin_before, ctx.replay_failures, kReplayRetries + 1,
                     replay_retry_delay_seconds(ctx.replay_failures));
            break;
        case RepeatLogTag::ReplayGivenUp:
            LOG_WARN("[repeat] Replay failed %d times in a row (input %d); giving up and disarming",
                     ctx.replay_failures, origin_before);
            break;
        case RepeatLogTag::PendingStartFailedRevertedToHold:
            LOG_INFO("[repeat] New session admission refused; reverted to HOLD (input %d), "
                     "recording survives",
                     ctx.revert_origin_input);
            break;
        case RepeatLogTag::StopDuringReplayFadingOut:
            LOG_INFO("[repeat] Stop requested; replay fading out");
            break;
        case RepeatLogTag::SeekDuringReplay:
            LOG_INFO("[repeat] Seek requested during replay: %.1f s", ctx.seek_position_seconds);
            break;
        case RepeatLogTag::SeekInHoldBeginReplay:
            LOG_INFO("[repeat] Seek in hold; replay starting at %.1f s", ctx.seek_position_seconds);
            break;
    }
}

void RepeatController::release_replay_output_locked()
{
    _mixer.deactivate(OutputSource::Replay);

    // A live input can be sitting muted for either of two reasons once a
    // replay is gone: it lost a takeover crossfade (ramped to zero as the
    // OTHER source took over -- see handle_event_locked()'s do_request_
    // fade_out handling) and the disarm case ramps replay alone with no live
    // counterpart, or it was muted through probation (notify_capture_
    // started()) by a replay whose fade never actually admitted it (e.g.
    // set_enabled(false) raced the fade to Discard first). Either way, a
    // live input must not be left silenced once nothing is left to take
    // over from it.
    for (size_t i = 0; i < kLiveSourceCount; ++i)
    {
        OutputSource src = static_cast<OutputSource>(i);
        if (dvr_keeps_live_muted_locked(src))
            continue;
        if (_mixer.is_muted(src))
            _mixer.set_gain(src, 1.0f, 1.0);
    }
}

OutputSource RepeatController::live_source(int input_index)
{
    return live_source_for_input(input_index);
}

std::string RepeatController::set_enabled(bool enabled, const std::string& codec_text,
                                           int target_minutes)
{
    if (!enabled)
        dvr_on_repeat_disabled();
    std::string codec = codec_text.empty() ? "auto" : codec_text;
    if (!is_valid_codec_config_string(codec))
        return "codec must be one of auto|mp2_160|mp2_192|mp2_224|mp2_256|mp2_320|mp2_384|pcm";

    // Declared BEFORE the lock_guard below so they destruct (freeing any
    // actual chunk storage, live and spare) AFTER the lock unlocks -- see
    // teardown_arena_locked()'s own comment.
    std::deque<RepeatBuffer::ChunkStorage> freed_spare;
    std::deque<RepeatBuffer::Chunk> freed_chunks;
    std::lock_guard<std::mutex> lock(_repeat_mutex);

    bool was_enabled = _enabled_cfg;
    std::string old_codec_cfg      = _codec_cfg;
    int         old_target_minutes = _target_minutes_cfg;
    _codec_cfg = codec;

    // target_minutes < 0 is the "field omitted" sentinel (see the socket
    // handler's json_get_int(..., -1) default) -- leave whatever is already
    // stored (kDefaultRepeatTargetMinutes at first construction) unchanged
    // rather than resetting it back to the default on every call that
    // happens not to mention it. A provided value is clamped to
    // [kMinRepeatTargetMinutes, kMaxRepeatTargetMinutes].
    if (target_minutes >= 0)
    {
        int clamped = target_minutes;
        if (clamped < kMinRepeatTargetMinutes) clamped = kMinRepeatTargetMinutes;
        if (clamped > kMaxRepeatTargetMinutes) clamped = kMaxRepeatTargetMinutes;
        _target_minutes_cfg = clamped;
    }

    set_enabled_locked(enabled);   // single mutation choke point

    // Config-change re-plan: staying enabled but
    // actually changing target_minutes or the pinned codec is treated as an
    // internal disable+enable -- there is no separate re-plan event, and no
    // in-place arena resize. The Python target-minutes path already sends a
    // genuine off/on toggle (harmless double with this); the pinned-codec
    // path is switched to the same off/on shape on the Python side (see
    // core/autostream_live_config.py's _live_repeat_codec()) specifically so a
    // codec pin arriving here as a single set_enabled(true, new_codec) call
    // still re-plans via this branch.
    bool config_changed = was_enabled && enabled &&
        (_codec_cfg != old_codec_cfg || _target_minutes_cfg != old_target_minutes);

    // Global enable turned OFF mid-stream (or a config change re-plans):
    // recording stops, discarded immediately; the arena itself is torn down
    // AFTER the event dispatch, unconditionally -- an arena can exist even
    // at Idle (built but never recorded into, or discarded back to Idle by
    // an earlier session), so teardown must not be gated on _state the way
    // the discard dispatch below is. Turning enable ON is handled implicitly
    // by handle_event_locked()/notify_capture_started(): a session only
    // begins at a should_capture edge, so setting the flag mid-session
    // cannot retroactively start recording the session already in progress.
    //
    // The state-decision logic for the discard half (what happens for each
    // _state -- Idle no-op, Recording/Hold/Pending discard, Replaying/
    // FadingOut hard-abort-with-Discard-pending, and the restorable
    // re-enable) lives in decide_repeat_transition() as the EnabledOff/
    // EnabledOn cells -- see the matrix comment above handle_event_locked().
    if ((was_enabled && !enabled) || config_changed)
    {
        if (_state != RepeatState::Idle)
        {
            handle_event_locked(RepeatEvent::EnabledOff);
            _armed = false;
        }
        // EnabledOff has asked a live replay session to abort; it still
        // reads the arena until it reports its end, so the teardown waits
        // for that.
        if (_replay_live)
            _teardown_deferred = true;
        else
            freed_chunks = teardown_arena_locked(freed_spare);
    }
    if ((!was_enabled && enabled) || config_changed)
    {
        // Nothing to do here beyond the event dispatch itself: the arena
        // build (maybe_build_arena(), RepeatRecorder's worker thread) picks
        // up the fact that _enabled_fast is true and no arena exists on its
        // very next ~50 ms tick, with no timestamp to reset -- unlike the
        // pre-arena idle-meminfo cache this replaces, there is no separate
        // cache staleness to force-refresh.
        handle_event_locked(RepeatEvent::EnabledOn);
    }

    return "";
}

bool RepeatController::recording_wanted(int input_index) const
{
    if (!_enabled_fast.load(std::memory_order_relaxed))
        return false;

    // A capture start from this input is queued and not yet applied: admit
    // its blocks, which are queued behind it, so the head of the recording
    // is kept. Read on the posting thread itself, so it is always current.
    if (input_index >= 1 && input_index <= RecorderQueue::kInputs
        && _start_edges_pending[input_index - 1].load(std::memory_order_relaxed) > 0)
        return true;

    // Pending is admitted alongside Recording -- audio arriving while
    // the recorder worker is still doing the deferred meminfo read/encoder
    // construction (RepeatController::perform_pending_start()) is buffered
    // into RepeatRecorder's SPSC ring rather than dropped; the worker itself
    // will not actually hand blocks to the encoder
    // (process_recorder_samples()) until it has flipped the state to
    // Recording, so nothing is encoded before the encoder exists -- it is
    // only buffered a little earlier than before.
    int state = _state_fast.load(std::memory_order_relaxed);
    if (state == static_cast<int>(RepeatState::Recording) ||
        state == static_cast<int>(RepeatState::Pending))
        return _origin_input_fast.load(std::memory_order_relaxed) == input_index;

    // Pre-roll during probation/the takeover crossfade: a should_capture
    // edge on this input has armed the interrupt-probation gate, or already
    // confirmed one, while a replay (or its fade-out) is still in flight.
    // Admit its blocks too, so process_recorder_samples() can feed them into
    // the onset gate/pre-roll ring for the session probation may yet
    // promote -- see that function's own comment for why nothing is
    // committed to the arena on this path.
    if (state == static_cast<int>(RepeatState::Replaying) ||
        state == static_cast<int>(RepeatState::FadingOut))
    {
        int pending = _pending_action_fast.load(std::memory_order_relaxed);
        if (pending != static_cast<int>(PendingAction::InterruptProbation) &&
            pending != static_cast<int>(PendingAction::LiveInterrupt))
            return false;
        return _pending_interrupt_input_fast.load(std::memory_order_relaxed) == input_index;
    }

    return false;
}

void RepeatController::notify_capture_started(int input_index, bool immediate_interrupt)
{
    // The audio process thread: queue the edge, never take the lock.
    if (input_index < 1 || input_index > RecorderQueue::kInputs)
        return;
    std::atomic<int>& pending = _start_edges_pending[input_index - 1];
    pending.fetch_add(1, std::memory_order_relaxed);

    RecorderItem item;
    item.kind                = RecorderItem::Kind::CaptureStarted;
    item.immediate_interrupt = immediate_interrupt;
    item.epoch               = _input_epoch[input_index - 1].load(std::memory_order_relaxed);
    if (!_recorder.post_edge(input_index, item))
        pending.fetch_sub(1, std::memory_order_relaxed);
}

void RepeatController::notify_capture_stopped(int input_index)
{
    // The audio process thread: queue the edge, never take the lock.
    RecorderItem item;
    item.kind = RecorderItem::Kind::CaptureStopped;
    _recorder.post_edge(input_index, item);
}

void RepeatController::handle_capture_started(int input_index, bool immediate_interrupt,
                                              uint32_t epoch)
{
    // The recorder worker (niced +10), applying a queued edge; see
    // notify_capture_started(). The heavy lifting is still deferred to
    // perform_pending_start(), which the worker runs straight after this.
    //
    // Live-interrupt trigger. A should_capture edge on ANY input while
    // REPLAYING/FADING_OUT -- the origin input resuming, or the other input
    // going live -- is the interrupt SIGNAL ("a permitted input detects
    // audio (first above-threshold block)"), but while state == Replaying
    // (an ACTIVE replay) it is no longer trusted immediately on its own:
    // this call only ARMS the interrupt-probation gate (decide_repeat_
    // transition()'s CaptureStarted cell), which requires continued
    // above-threshold audio -- kImmediateInterruptSustainSeconds for a
    // line-level input, kInterruptSustainSeconds for a turntable-level one
    // (immediate_interrupt below picks which) -- fed separately, by
    // notify_probation_block() below, every block regardless of this edge
    // call's cadence, before the fade/free/new-session sequence actually
    // happens. FadingOut's own edge still applies immediately, unprobated --
    // see decide_repeat_transition()'s CaptureStarted cell for why.
    //
    // "New capture session with existing finished recording: old buffer
    // freed, new recording starts"; "should not happen (single origin
    // input)" defensive guard while Recording/Pending; both the
    // ignored-retrigger cases (an interrupt fade, a discard, or a probation
    // already pending) -- all of this state-decision logic lives in
    // decide_repeat_transition()'s CaptureStarted cells; see the matrix
    // comment above handle_event_locked(). This wrapper is purely lock +
    // dispatch, matching the "thin wrapper" shape the whole class uses.
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (input_index >= 1 && input_index <= RecorderQueue::kInputs
            && epoch == _input_epoch[input_index - 1].load(std::memory_order_relaxed))
            apply_capture_started_locked(input_index, immediate_interrupt);
    }
    // Only now: the state already admits this input's blocks if the edge
    // started a session, so admission never lapses in between.
    if (input_index >= 1 && input_index <= RecorderQueue::kInputs)
        _start_edges_pending[input_index - 1].fetch_sub(1, std::memory_order_relaxed);
}

void RepeatController::apply_capture_started_locked(int input_index, bool immediate_interrupt)
{

    // Arena-ready kick bookkeeping: updated unconditionally,
    // regardless of _state/_enabled_cfg -- cheap (two plain field writes
    // under a lock this call already takes) and needed even while the
    // arena isn't ready yet, since maybe_build_arena() consults this the
    // instant a build completes, which may be the very next worker tick
    // after this call. See _capture_active's declaration comment
    // (autostream_monitor.h) for the gap this closes.
    _capture_active       = true;
    _capture_active_input = input_index;

    // Snapshot for the probation-arm cell below (decide_repeat_transition()'s
    // CaptureStarted x Replaying cell, applied in handle_event_locked()):
    // which sustain window a confirmed interrupt on THIS input should use.
    // Stored unconditionally, like ctx.input_index, even though it is only
    // consulted the instant this same call actually arms a fresh probation.
    _pending_interrupt_immediate = immediate_interrupt;

    RepeatEventCtx ctx;
    ctx.input_index = input_index;

    // Mute the interrupting input through probation, BEFORE the decision
    // below: this input activated its own OutputSource a moment earlier on
    // this same thread with a 1 s fade-in (InputChannel::handle_session_
    // edges()), which this overrides. Ordered first (before the decision,
    // rather than after) so the source is already silent by the time
    // handle_event_locked() runs, whichever cell it takes below -- arming
    // probation (Replaying), or upgrading an already-running fade in place
    // (FadingOut) without requesting a new one of its own. The confirmed-
    // interrupt case that DOES request a fresh takeover ramp
    // (ProbationConfirmed, Replaying -> FadingOut) always fires later, from
    // a separate notify_probation_block() call, by which time this mute has
    // long since taken effect -- so this call never itself needs to arrange
    // the live side of a crossfade, only make sure nothing audible leaks
    // out before one might start.
    if (_state == RepeatState::Replaying || _state == RepeatState::FadingOut)
        _mixer.set_gain(live_source(input_index), 0.0f, 0.0);

    dvr_on_capture_started_locked(input_index, ctx);

    handle_event_locked(RepeatEvent::CaptureStarted, ctx);
}

void RepeatController::notify_probation_block(int input_index, const SignalTime& signal, double now)
{
    // This runs on the audio process thread, once per processed block, for
    // EVERY input, unconditionally -- see the declaration comment
    // (autostream_monitor.h) for the data-path choice this depends on
    // (is_above_threshold from InputChannel::update_silence_state(), which
    // runs regardless of capturing/recording_wanted() state, unlike the
    // recorder's own OnsetGate feed). It therefore MUST cost nothing in the
    // overwhelming common case (no probation in flight): two relaxed atomic
    // loads, same discipline as recording_wanted()'s fast mirror.
    if (!_probation_armed_fast.load(std::memory_order_relaxed))
        return;
    if (_probation_input_fast.load(std::memory_order_relaxed) != input_index)
        return;

    RecorderItem item;
    item.kind            = RecorderItem::Kind::ProbationBlock;
    item.posted          = now;
    item.signal_seconds  = static_cast<float>(signal.seconds);
    item.signal_trailing = static_cast<float>(signal.trailing_seconds);
    item.signal_gap      = signal.gap;
    _recorder.post_edge(input_index, item);
}

void RepeatController::handle_probation_block(int input_index, const SignalTime& signal,
                                              double now)
{
    // The recorder worker, applying a queued probation block.
    std::lock_guard<std::mutex> lock(_repeat_mutex);

    // Re-validate under the lock: the fast-path check above can be stale by
    // the time this thread acquires the lock (another thread may have
    // confirmed/timed-out/superseded the same probation in between, or --
    // in the two-input case -- this call itself simply lost a race against
    // the OTHER input's own notify_probation_block() call for the same
    // block-processing tick).
    if (_pending_action != PendingAction::InterruptProbation ||
        _pending_interrupt_input != input_index)
        return;

    RepeatEventCtx ctx;
    ctx.input_index = input_index;

    // Wall-clock timeout bound, independent of the run below (which only
    // grows with signal): armed longer than kPreRollSeconds without
    // confirming and this probation is done, regardless of what today's
    // audio has been doing -- see kInterruptSustainSeconds' declaration
    // comment (autostream_repeat_buffer.h) for why kPreRollSeconds is the
    // natural bound here.
    if (now - _probation_armed_time >= kPreRollSeconds)
    {
        handle_event_locked(RepeatEvent::ProbationTimedOut, ctx);
        return;
    }

    // The run is measured in the audio itself, so a block that follows a
    // delivery stall or a scheduling gap adds only the signal it carries.
    bool confirmed = _interrupt_probation.on_block(signal);
    if (confirmed)
        handle_event_locked(RepeatEvent::ProbationConfirmed, ctx);
}

void RepeatController::perform_pending_start()
{
    // Called by RepeatRecorder's worker thread (niced +10), never the audio
    // thread. Collapsed: the arena is built ONCE at
    // enable time (maybe_build_arena()), not re-sized per session, so this
    // function no longer does a meminfo read, credited-MiB admission
    // arithmetic, or a per-session codec re-pick -- it only checks whether
    // the arena is ready and, if so, resets into it.
    //
    // Still two-phase (snapshot under the lock, heavy work unlocked,
    // re-validate on reacquire) even though the meminfo read is gone:
    // _input_params_query calls into InputChannel accessors that take that
    // channel's own _config_mutex, and encoder construction allocates codec
    // state -- neither may run while _repeat_mutex is held (the former would
    // establish a _repeat_mutex -> _config_mutex ordering nothing else in
    // the codebase promises to respect; the latter is the same
    // no-allocation-under-the-lock hygiene every other path here observes).
    //
    // The arena-readiness snapshot cannot go stale in the not-ready ->
    // ready direction between the two phases: the build loop
    // (maybe_build_arena()) runs on this SAME worker thread, strictly
    // before/after this function in the loop body, never concurrently. It
    // can go stale ready -> torn-down (set_enabled() on another thread),
    // but every teardown path also moves _state out of Pending first, so
    // the _state re-validation on reacquire already covers it.
    int  input_index;
    bool arena_ready;
    CodecChoice codec;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (_state != RepeatState::Pending)
            return;   // superseded already (e.g. notify_capture_stopped() raced in first)
        input_index = _origin_input;
        arena_ready = arena_ready_locked();
        codec       = _arena_plan.codec;
    }

    // ── Everything below runs WITHOUT _repeat_mutex ──────────────────────────
    std::unique_ptr<RepeatEncoder> encoder;
    if (arena_ready)
        encoder = make_repeat_encoder(codec, _sample_rate_hz);

    InputParams params;
    bool have_params = false;
    if (arena_ready && encoder && _input_params_query)
    {
        params = _input_params_query(input_index);
        have_params = true;
    }

    // ── Re-acquire the lock and commit (re-validate after reacquire) ──────
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    if (_state != RepeatState::Pending || _origin_input != input_index)
        return;   // superseded while we were computing above; drop this attempt

    if (!arena_ready || !encoder)
    {
        // arena_not_ready while a build is still pending/possible (no
        // finalized plan yet -- see _arena_build_in_progress's own comment);
        // insufficient_memory once maybe_build_arena() has finalized at
        // Unavailable (zero chunks achievable); encoder_init_failed when the
        // arena was fine but codec-state construction itself failed. All
        // three are refused via the same PendingStartFailed path -- see
        // decide_repeat_transition()'s cell for that event.
        // Only a build that has run and failed means no memory: it leaves
        // its reason in place until a build succeeds or the arena is torn
        // down. Before the first build (the settle period after start) and
        // during one, the arena is simply not ready yet.
        const bool build_failed = !_arena_build_in_progress
                                  && _unavailable_reason == "insufficient_memory";
        _unavailable_reason = (arena_ready && !encoder)
            ? "encoder_init_failed"
            : (build_failed ? "insufficient_memory" : "arena_not_ready");
        // Not ready yet is expected for the first seconds after a start (the
        // session begins on its own once the build completes); the other
        // two are faults.
        if (_unavailable_reason == "arena_not_ready")
            LOG_INFO("[repeat] begin_session deferred (input %d): arena_not_ready",
                     input_index);
        else
            LOG_WARN("[repeat] begin_session refused (input %d): %s",
                      input_index, _unavailable_reason.c_str());
        RepeatEventCtx ctx;
        ctx.has_hold_bytes      = _buffer.total_bytes() > 0;
        ctx.revert_origin_input = _pending_interrupt_revert_origin;
        ctx.preserve_recording  = dvr_preserve_recording_locked();
        handle_event_locked(RepeatEvent::PendingStartFailed, ctx);
        return;   // back to Hold (old recording survives) or Idle
    }

    if (have_params)
    {
        _origin_silence_threshold_sample     = params.silence_threshold_sample;
        _origin_track_change_silence_seconds = params.track_change_silence_seconds;
        _origin_silence_seconds              = params.silence_seconds;
        dvr_note_track_change_silence_locked(params.track_change_silence_seconds);
    }

    _unavailable_reason.clear();
    _active_codec = codec;
    _max_recording_seconds = _arena_plan.capacity_seconds;
    // reset_cursors() (NOT steal_chunks()): the arena persists across
    // sessions -- this discards whatever the buffer was holding (an empty
    // buffer for a plain Idle/Hold start, or an old held recording for a
    // LiveInterrupt promotion that deliberately left it in place -- see
    // decide_repeat_transition()'s ReplaySessionEnded x LiveInterrupt cell)
    // by returning every chunk to the spare pool, never freeing anything.
    const bool dvr_append = dvr_append_pending_locked();
    if (!dvr_append)
        _buffer.reset_cursors();
    _trim.reset();
    // Onset gate and lead-in ring: deliberately NOT reset here. Both were
    // already primed for THIS candidate at the moment it was chosen --
    // handle_event_locked()'s CaptureStarted-Apply reset, at probation-arm
    // or Idle/Hold->Pending time -- and have been accumulating through
    // probation/the takeover fade ever since (recording_wanted()/process_
    // recorder_samples() admit exactly those blocks into this onset gate and
    // ring). Resetting them here would discard the very lead-in this admits.
    // Tail marker pad: the quiet left in place between the last music and
    // the loop point. The byte-rate figure only sizes the pad's TARGET --
    // the recorded cut itself always lands on a committed block boundary
    // (see TailMarker::on_block_committed()), so encoded-frame alignment
    // never depends on this estimate being exact.
    {
        long tail_byte_rate = byte_rate_for(codec, _sample_rate_hz);
        size_t tail_pad_bytes = (tail_byte_rate > 0)
            ? static_cast<size_t>(static_cast<double>(tail_byte_rate) * kSilenceTrimPadSeconds)
            : 0;
        _tail_marker.reset(tail_pad_bytes);
    }
    _encoder = std::move(encoder);
    _dropped_frames_baseline = _recorder.dropped_frames();
    _arena_full         = false;
    _full_dropped_bytes = 0;
    dvr_on_pending_start_locked(dvr_append);
    _replay_failures    = 0;   // a new recording gets its own retries
    _replay_given_up    = false;

    // Pending -> Recording decision (PendingStartSucceeded cell).
    // _origin_input_fast is already correct (set at Pending-entry) and
    // unchanged by this transition.
    handle_event_locked(RepeatEvent::PendingStartSucceeded);

    LOG_INFO("[repeat] Recording started (input %d, codec=%s, max=%lds)",
             input_index, codec_choice_to_string(_active_codec), _max_recording_seconds);
}

void RepeatController::maybe_build_arena()
{
    // Called every ~50 ms by RepeatRecorder's worker thread loop (never the
    // audio thread), the same call site maybe_refresh_idle_meminfo_cache()
    // used to occupy -- so this function must stay cheap when there is
    // nothing to do, and must NEVER do file I/O or allocation while
    // _repeat_mutex is held.
    if (!_enabled_fast.load(std::memory_order_relaxed))
        return;

    bool need_build;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        double now = get_monotonic_time();
        // An IN-PROGRESS build always continues, unconditionally and first:
        // fixed_capacity() latches on the very first committed chunk, so any
        // "is the arena ready?" test is already true one tick into a
        // multi-tick build -- gating continuation on NOT-ready (as this once
        // did) froze every build at its first tick's chunks, with status
        // reporting the full planned capacity for an arena that mostly
        // did not exist. arena_ready_locked() encodes the corrected
        // definition (finalized, not merely started).
        //
        // _next_build_attempt_time throttles retry after a FAILED build
        // (insufficient memory): without it, a memory-starved appliance
        // would re-read /proc/meminfo and re-derive the plan on every ~50 ms
        // tick, forever. A failed build instead schedules its next attempt
        // kArenaSettleSeconds out -- the retry itself is deliberate (RAM
        // freed later means the arena eventually builds, self-healing), only
        // its cadence is bounded.
        need_build = _arena_build_in_progress
            || (!arena_ready_locked()
                && (now - _construct_time) >= kArenaSettleSeconds
                && now >= _next_build_attempt_time);
    }
    if (!need_build)
        return;

    bool first_tick = false;
    // The plan's inputs, copied under the lock: set_enabled() writes them
    // under it from a control thread.
    std::string codec_cfg;
    int         target_minutes = 0;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        // Re-validate under the lock: a disable/teardown may have raced in
        // since the check above. A deferred teardown must happen before any
        // new build (it tears the arena down whole).
        if (!_enabled_cfg || _teardown_deferred)
            return;
        if (arena_ready_locked())
            return;   // a racing build (should not happen -- one worker thread
                       // drives this -- but defensive) already FINALIZED;
                       // an in-progress build falls through and continues
        first_tick = !_arena_build_in_progress;
        if (first_tick)
            _arena_build_in_progress = true;
        codec_cfg      = _codec_cfg;
        target_minutes = _target_minutes_cfg;
    }

    // ── Outside _repeat_mutex: derive the plan (first tick only) ──────────
    // The plan itself does not change once derived -- only how much of it
    // has been COMMITTED changes, tick by tick, below -- so this read only
    // needs to happen once per build, not once per tick.
    if (first_tick)
    {
        MemInfo mem = read_meminfo();
        long effective_mib = mem.ok() ? mem.effective_available_mib() : 0;
        CodecChoice pinned = pinned_codec_from_config(codec_cfg);
        ArenaPlan plan = plan_arena(effective_mib, target_minutes, _sample_rate_hz, pinned,
                                     _buffer.chunk_bytes());

        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (!_enabled_cfg)
            return;   // disabled while the meminfo read was in flight
        _arena_plan = plan;
        if (plan.codec == CodecChoice::Unavailable)
        {
            // Not even one whole chunk fits: nothing to commit, finalize
            // immediately as refused. Retry throttled -- see
            // _next_build_attempt_time at the top of this function.
            _arena_build_in_progress = false;
            _unavailable_reason      = "insufficient_memory";
            _next_build_attempt_time = get_monotonic_time() + kArenaSettleSeconds;
            LOG_WARN("[repeat] arena build: insufficient memory (available=%ld MiB, "
                      "target=%d min)", effective_mib, _target_minutes_cfg);
            return;
        }
    }

    // ── Incremental commit: up to 2 chunks this tick ───────────────────────
    size_t target_chunks;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (!_enabled_cfg || !_arena_build_in_progress)
            return;   // disabled, or a racing tick already finalized this build
        target_chunks = (_buffer.chunk_bytes() > 0) ? (_arena_plan.arena_bytes / _buffer.chunk_bytes()) : 0;
    }

    bool stopped_early = false;
    int committed_this_tick = 0;
    for (; committed_this_tick < 2; ++committed_this_tick)
    {
        size_t committed_chunks;
        {
            std::lock_guard<std::mutex> lock(_repeat_mutex);
            committed_chunks = _buffer.chunk_count() + _buffer.spare_chunk_count();
        }
        if (committed_chunks >= target_chunks)
            break;   // target reached

        // ── Outside _repeat_mutex: the per-chunk floor check ────────────────
        MemInfo mem = read_meminfo();
        long effective_mib = mem.ok() ? mem.effective_available_mib() : 0;
        long chunk_mib = static_cast<long>(_buffer.chunk_bytes() / (1024 * 1024));
        if (!mem.ok() || (effective_mib - chunk_mib) < kFreeRamFloorMib)
        {
            stopped_early = true;
            break;
        }

        // Populate without the lock (faulting a chunk in takes milliseconds
        // to tens of milliseconds on the smaller boards), applying queued
        // edges between slices; then adopt it under the lock, re-validated.
        // Storage a superseding disable leaves unadopted is freed on return,
        // after the lock is released.
        RepeatBuffer::ChunkStorage storage = RepeatBuffer::make_populated_chunk(
            _buffer.chunk_bytes(), [this] { _recorder.drain_queue(); });
        const bool ok = static_cast<bool>(storage);
        {
            std::lock_guard<std::mutex> lock(_repeat_mutex);
            if (!_enabled_cfg || !_arena_build_in_progress)
                return;
            if (ok)
                _buffer.adopt_spare_chunk(std::move(storage));
        }
        if (!ok)
        {
            stopped_early = true;
            break;
        }
    }

    size_t committed_chunks_now;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        committed_chunks_now = _buffer.chunk_count() + _buffer.spare_chunk_count();
    }
    bool finished = stopped_early || committed_chunks_now >= target_chunks;
    if (!finished)
        return;   // still short of target, no early stop -- continue next tick

    // ── Finalize: recompute capacity_seconds from the ACHIEVED arena_bytes ──
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (!_enabled_cfg || !_arena_build_in_progress)
            return;   // disabled/torn-down while finalizing

        size_t achieved_bytes = _buffer.arena_bytes();
        long   rate            = byte_rate_for(_arena_plan.codec, _sample_rate_hz);
        if (achieved_bytes == 0 || rate <= 0)
        {
            // Zero chunks achievable (the very first chunk's floor check
            // failed immediately): the arena cannot exist at all. Retry
            // throttled -- see _next_build_attempt_time at the top of this
            // function.
            _arena_plan          = ArenaPlan{CodecChoice::Unavailable, 0, 0};
            _unavailable_reason  = "insufficient_memory";
            _active_codec        = CodecChoice::Unavailable;
            _next_build_attempt_time = get_monotonic_time() + kArenaSettleSeconds;
            if (_rebuild_planned_capacity_seconds > 0)
                LOG_WARN("[repeat] arena rebuild after a re-plan achieved nothing "
                         "(%lds planned): memory moved between the re-plan and the build; "
                         "the build will retry",
                         _rebuild_planned_capacity_seconds);
            _rebuild_planned_capacity_seconds = 0;
        }
        else
        {
            _arena_plan.arena_bytes      = achieved_bytes;
            _arena_plan.capacity_seconds = static_cast<long>(achieved_bytes / static_cast<size_t>(rate));
            _unavailable_reason.clear();
            // Set from build completion onward, not
            // just during a Recording session: a HELD recording's
            // recording.seconds (get_status()) must derive from the codec
            // that actually encoded it, which -- once an arena has ever been
            // built -- is always this arena's codec (fixed per arena, never
            // re-picked per session).
            _active_codec = _arena_plan.codec;
            LOG_INFO("[repeat] arena built: codec=%s, arena=%zu MiB, capacity=%lds "
                     "(requested %d min)",
                     codec_choice_to_string(_arena_plan.codec), achieved_bytes / (1024 * 1024),
                     _arena_plan.capacity_seconds, _target_minutes_cfg);
            if (_rebuild_planned_capacity_seconds > 0
                && _arena_plan.capacity_seconds < _rebuild_planned_capacity_seconds)
                LOG_WARN("[repeat] arena rebuilt smaller than the re-plan projected "
                         "(%lds planned, %lds built): memory moved between the re-plan and the build",
                         _rebuild_planned_capacity_seconds, _arena_plan.capacity_seconds);
            _rebuild_planned_capacity_seconds = 0;
        }
        _arena_build_in_progress = false;

        // Arena-ready kick (required): a permitted input
        // may already be capturing (audio playing through the settle
        // window, or simply arriving while a large arena's build spans
        // several ticks) with no NEW should_capture edge coming to admit
        // it -- notify_capture_started() only fires once per edge, and a
        // refused Pending never retries on its own. Dispatching a synthetic
        // CaptureStarted here, for the input _capture_active already names,
        // closes that gap: without it, audio already playing when the
        // build finishes would go entirely unrecorded for the rest of the
        // session (see _capture_active's declaration comment for the full
        // rationale). Dispatched inside this same critical section (handle_
        // event_locked() is a *_locked helper, and the guards just tested --
        // _capture_active, _state == Idle -- must not be re-checked under a
        // later, separate lock acquisition where a real edge could have
        // raced in between).
        if (_arena_plan.codec != CodecChoice::Unavailable && _capture_active && _state == RepeatState::Idle)
        {
            RepeatEventCtx ctx;
            ctx.input_index = _capture_active_input;
            handle_event_locked(RepeatEvent::CaptureStarted, ctx);
        }
    }
}

void RepeatController::maybe_replan_arena()
{
    // Called once per RepeatRecorder worker-thread tick, right after
    // maybe_build_arena() (same thread, so the build loop and this never run
    // concurrently). Two halves, both cheap when idle:
    //
    //   1. The scheduled pass: at each kArenaReplanOffsetsSeconds of process
    //      uptime, ask what memory that was not there at build time buys:
    //      an in-place extension toward the configured target at the
    //      arena's own codec if it is short, or -- with nothing recorded or
    //      held -- a rebuild at a higher bitrate that still holds the full
    //      target. Never a lower bitrate, never a smaller arena.
    //   2. The extension step: while an extension is in flight, commit up to
    //      two chunks per tick toward its goal, stopping at the goal or at
    //      the free-RAM floor -- the same per-chunk discipline as the build
    //      loop, and the same "never allocate or read a file under the lock"
    //      rule.
    //
    // A rebuild is just a teardown here; maybe_build_arena() sees no arena
    // on its next tick and builds afresh from a real /proc/meminfo read. An
    // extension never touches arena_ready_locked(): the arena stays usable,
    // and a session already recording into it simply gains headroom before
    // the wrap-around would have started recycling its oldest chunk.
    if (!_enabled_fast.load(std::memory_order_relaxed))
        return;

    bool run_pass = false;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        double uptime = get_monotonic_time() - _construct_time;
        if (_replan_next_index < kArenaReplanCount
            && uptime >= kArenaReplanOffsetsSeconds[_replan_next_index]
            && arena_ready_locked()
            && _arena_extend_goal_chunks == 0)
        {
            run_pass = true;
            while (_replan_next_index < kArenaReplanCount
                   && uptime >= kArenaReplanOffsetsSeconds[_replan_next_index])
                ++_replan_next_index;
        }
    }
    if (run_pass)
        replan_arena_pass();

    extend_arena_step();
}

void RepeatController::replan_arena_pass()
{
    // One scheduled decision. The only question is whether memory that was
    // not there when the arena was built is there now, and what it buys:
    //
    //   1. If the arena is short of the configured target at its own codec,
    //      extend it in place toward the target (any state -- an extension
    //      keeps the codec, so a recording in memory is unaffected).
    //   2. Otherwise, with nothing recorded or held, if a fresh plan against
    //      today's memory (the arena's own pages credited back, since a
    //      rebuild releases them first) would pick a HIGHER bitrate that
    //      still holds the full target, tear the arena down so the build
    //      loop rebuilds it at that tier.
    //
    // A re-plan never lowers the bitrate and never shrinks the arena: a
    // fresh plan that comes out smaller or lower is simply ignored.

    // ── Snapshot under the lock ──────────────────────────────────────────
    CodecChoice cur_codec;
    size_t      cur_bytes;
    long        cur_capacity;
    int         target_minutes;
    std::string codec_cfg;
    size_t      chunk_bytes;
    bool        recording_held;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (!_enabled_cfg || !arena_ready_locked())
            return;
        cur_codec      = _arena_plan.codec;
        cur_bytes      = _arena_plan.arena_bytes;
        cur_capacity   = _arena_plan.capacity_seconds;
        target_minutes = _target_minutes_cfg;
        codec_cfg      = _codec_cfg;
        chunk_bytes    = _buffer.chunk_bytes();
        // Anything but an empty, idle arena counts as a recording in memory:
        // Recording/Hold/Replaying/FadingOut hold data, and Pending is a
        // session about to start into this arena's codec.
        recording_held = (_state != RepeatState::Idle) || _buffer.total_bytes() > 0;
    }

    size_t goal_chunks = arena_chunks_for_target(cur_codec, target_minutes,
                                                 _sample_rate_hz, chunk_bytes);
    size_t cur_chunks  = (chunk_bytes > 0) ? (cur_bytes / chunk_bytes) : 0;
    bool   short_of_target = goal_chunks > 0 && cur_chunks < goal_chunks;

    CodecChoice pinned = pinned_codec_from_config(codec_cfg);
    bool upgrade_possible = !recording_held && pinned == CodecChoice::Unavailable;
    if (!short_of_target && !upgrade_possible)
    {
        LOG_INFO("[repeat] arena re-plan: capacity %lds meets the %d min target, nothing to do",
                  cur_capacity, target_minutes);
        return;
    }

    // ── Outside the lock: what would a fresh plan look like now? ─────────
    MemInfo mem = read_meminfo();
    if (!mem.ok())
    {
        LOG_WARN("[repeat] arena re-plan: /proc/meminfo unreadable, skipping this pass");
        return;
    }
    long credited_mib = mem.effective_available_mib()
                        + static_cast<long>(cur_bytes / (1024 * 1024));

    bool upgrade = false;
    ArenaPlan fresh{CodecChoice::Unavailable, 0, 0};
    if (upgrade_possible)
    {
        int clamped_target_minutes = target_minutes;
        if (clamped_target_minutes < kMinRepeatTargetMinutes)
            clamped_target_minutes = kMinRepeatTargetMinutes;
        if (clamped_target_minutes > kMaxRepeatTargetMinutes)
            clamped_target_minutes = kMaxRepeatTargetMinutes;
        long target_seconds = static_cast<long>(clamped_target_minutes) * 60;

        fresh = plan_arena(credited_mib, target_minutes, _sample_rate_hz, pinned, chunk_bytes);
        // The rebuild re-reads memory after the teardown, so the projection
        // must hold with a whole chunk of slack above the floor; without it a
        // small drift in the meantime could rebuild smaller than what was
        // just released, which a re-plan must never do.
        long fresh_arena_mib = static_cast<long>(fresh.arena_bytes / (1024 * 1024));
        long chunk_mib       = static_cast<long>(chunk_bytes / (1024 * 1024));
        upgrade = fresh.codec != CodecChoice::Unavailable
            && byte_rate_for(fresh.codec, _sample_rate_hz) > byte_rate_for(cur_codec, _sample_rate_hz)
            && fresh.capacity_seconds >= target_seconds
            && (credited_mib - fresh_arena_mib - kFreeRamFloorMib) >= chunk_mib;
    }

    // ── Re-acquire and commit the decision ───────────────────────────────
    // Declared before the lock_guard so the storage a rebuild frees is
    // destroyed after the lock is released -- see teardown_arena_locked().
    std::deque<RepeatBuffer::ChunkStorage> freed_spare;
    std::deque<RepeatBuffer::Chunk> freed_chunks;
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    if (!_enabled_cfg || !arena_ready_locked()
        || _arena_plan.codec != cur_codec || _arena_plan.arena_bytes != cur_bytes)
        return;   // torn down or re-planned while the meminfo read was in flight

    if (upgrade)
    {
        if (_state != RepeatState::Idle || _buffer.total_bytes() > 0)
            return;   // a session started meanwhile: keep the arena it is using
        LOG_INFO("[repeat] arena re-plan: rebuilding at a higher bitrate, %s -> %s, "
                 "capacity %lds -> %lds planned (requested %d min, available %ld MiB "
                 "with the arena released)",
                 codec_choice_to_string(cur_codec), codec_choice_to_string(fresh.codec),
                 cur_capacity, fresh.capacity_seconds, target_minutes, credited_mib);
        freed_chunks = teardown_arena_locked(freed_spare);
        _rebuild_planned_capacity_seconds = fresh.capacity_seconds;
        _next_build_attempt_time = 0.0;
        return;
    }

    if (short_of_target)
    {
        _arena_extend_goal_chunks  = goal_chunks;
        _arena_extend_start_chunks = cur_chunks;
        LOG_INFO("[repeat] arena re-plan: extending %zu -> %zu chunks at %s "
                 "(capacity %lds, requested %d min, available %ld MiB)",
                 cur_chunks, goal_chunks, codec_choice_to_string(cur_codec),
                 cur_capacity, target_minutes, mem.effective_available_mib());
        return;
    }

    LOG_INFO("[repeat] arena re-plan: no change, capacity %lds meets the %d min target and "
             "no higher bitrate fits (available %ld MiB with the arena released)",
              cur_capacity, target_minutes, credited_mib);
}

void RepeatController::extend_arena_step()
{
    size_t goal;
    size_t chunk_bytes;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        goal = _arena_extend_goal_chunks;
        if (goal == 0)
            return;
        if (!_enabled_cfg || !arena_ready_locked())
        {
            _arena_extend_goal_chunks = 0;   // torn down under us; nothing to extend
            return;
        }
        chunk_bytes = _buffer.chunk_bytes();
    }
    long chunk_mib = static_cast<long>(chunk_bytes / (1024 * 1024));

    bool finished = false;
    long last_available_mib = -1;
    for (int committed_this_tick = 0; committed_this_tick < 2; ++committed_this_tick)
    {
        size_t committed;
        {
            std::lock_guard<std::mutex> lock(_repeat_mutex);
            committed = _buffer.chunk_count() + _buffer.spare_chunk_count();
        }
        if (committed >= goal)
        {
            finished = true;
            break;
        }

        // Outside the lock: the same per-chunk floor check as the build loop.
        MemInfo mem = read_meminfo();
        last_available_mib = mem.ok() ? mem.effective_available_mib() : -1;
        if (!mem.ok() || (last_available_mib - chunk_mib) < kFreeRamFloorMib)
        {
            finished = true;   // no headroom now; a later pass may try again
            break;
        }

        // As in the build loop: populate unlocked, adopt under the lock.
        RepeatBuffer::ChunkStorage storage = RepeatBuffer::make_populated_chunk(
            chunk_bytes, [this] { _recorder.drain_queue(); });

        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (!_enabled_cfg || !arena_ready_locked() || _arena_extend_goal_chunks == 0)
        {
            _arena_extend_goal_chunks = 0;
            return;
        }
        if (!storage)
        {
            finished = true;
            break;
        }
        _buffer.adopt_spare_chunk(std::move(storage));
        // Publish the new capacity at once: get_status() reads these, and a
        // session already recording reports its frozen limit from
        // _max_recording_seconds, which must grow with the arena it is in.
        long rate = byte_rate_for(_arena_plan.codec, _sample_rate_hz);
        _arena_plan.arena_bytes = _buffer.arena_bytes();
        if (rate > 0)
            _arena_plan.capacity_seconds =
                static_cast<long>(_arena_plan.arena_bytes / static_cast<size_t>(rate));
        if (_state == RepeatState::Recording)
            _max_recording_seconds = _arena_plan.capacity_seconds;
    }
    if (!finished)
        return;   // more chunks next tick

    std::lock_guard<std::mutex> lock(_repeat_mutex);
    if (_arena_extend_goal_chunks == 0)
        return;
    size_t now_chunks = _buffer.chunk_count() + _buffer.spare_chunk_count();
    if (now_chunks > _arena_extend_start_chunks)
        LOG_INFO("[repeat] arena extended: +%zu chunks, arena=%zu MiB, capacity=%lds (requested %d min)",
                 now_chunks - _arena_extend_start_chunks,
                 _arena_plan.arena_bytes / (1024 * 1024),
                 _arena_plan.capacity_seconds, _target_minutes_cfg);
    else
        LOG_INFO("[repeat] arena re-plan: no headroom to extend (available=%ld MiB, arena=%zu MiB, "
                 "capacity=%lds, requested %d min)",
                 last_available_mib, _arena_plan.arena_bytes / (1024 * 1024),
                 _arena_plan.capacity_seconds, _target_minutes_cfg);
    _arena_extend_goal_chunks = 0;
}


void RepeatController::handle_capture_stopped(int input_index)
{
    // The recorder worker, applying a queued edge. Every block this input
    // queued before the stop has already been handled (same ring, earlier
    // stamp), so the recording is complete: finalise at once.
    std::lock_guard<std::mutex> lock(_repeat_mutex);

    // Arena-ready kick bookkeeping: cleared unconditionally
    // for THIS input, before the origin-input early-return below -- capture
    // stopping on a non-origin input (e.g. the other, not-currently-recorded
    // input) must still clear the flag if it was the one being tracked, or a
    // stale should-capture edge from a device that is no longer capturing
    // could trigger a spurious synthetic session start later. See
    // notify_capture_started()'s matching set for the full comment.
    if (_capture_active && _capture_active_input == input_index)
        _capture_active = false;

    if (_origin_input != input_index)
        return;

    if (_state == RepeatState::Pending)
    {
        // should_capture flipped back off again before the recorder
        // worker even reached perform_pending_start() (a very short blip).
        // Nothing was ever recorded -- return to Idle directly. If
        // perform_pending_start() is concurrently mid-flight right now (it
        // does its heavy work WITHOUT the lock), its own re-validation after
        // reacquiring the lock (_state != Pending / _origin_input mismatch)
        // will see this change and cleanly back out without starting a
        // session nobody wants anymore.
        RepeatEventCtx ctx;
        ctx.input_index = input_index;
        ctx.has_hold_bytes = dvr_append_pending_locked();
        ctx.revert_origin_input = _pending_interrupt_revert_origin;
        handle_event_locked(RepeatEvent::CaptureStopped, ctx);
        return;
    }

    if (_state != RepeatState::Recording)
        return;

    // Flush any residual buffered output (MP2's internal frame accumulator).
    if (_encoder)
    {
        std::vector<uint8_t> tail;
        size_t n = _encoder->flush(tail);
        if (n > 0)
        {
            append_encoded_locked(tail.data(), n);
            // The flush tail is trailing data, never "loud" by definition --
            // account it the same way as a silent block for trim purposes.
            _trim.on_block_appended(false, n);
        }
    }

    // Tail cut.
    size_t trim_bytes;
    if (_tail_marker.has_mark())
    {
        // Normal case: onset confirmed and at least one sustained run was
        // committed. Cut everything past the marker's recorded cut position
        // (the first committed block boundary at least the pad past the last
        // sustained run's end -- see TailMarker) -- this is what excludes
        // lead-out crackle and a tonearm clunk (each a transient that reset
        // the tail's own SustainTracker without ever re-sustaining)
        // regardless of whether the input's own silence test ever actually
        // saw them as "quiet" moment to moment. Because the cut is a
        // committed block boundary, the kept tail always ends on a whole
        // encoded frame; the encoder flush tail appended above lies past
        // the cut and is removed with the rest of the run-out. When no cut
        // was recorded, the session ended within the pad of the last
        // sustained run -- the recording already ends close enough to the
        // music that nothing needs cutting.
        trim_bytes = (_tail_marker.has_cut()
                      && _buffer.total_bytes() >= _tail_marker.cut_bytes())
            ? (_buffer.total_bytes() - _tail_marker.cut_bytes())
            : 0;
    }
    else
    {
        // Fallback: no valid marker, which in practice means onset never
        // confirmed this session -- _buffer is empty (nothing was ever
        // committed) so this trims nothing either way. Kept as the
        // fallback path (rather than skipping the cut outright) so any
        // future edge case that leaves _tail_marker without a mark still
        // gets the pre-existing measured-trailing-silence behaviour instead
        // of silently keeping an untrimmed tail.
        long byte_rate = byte_rate_for(_active_codec, _sample_rate_hz);
        size_t pad_bytes = (byte_rate > 0)
            ? static_cast<size_t>(static_cast<double>(byte_rate) * kSilenceTrimPadSeconds)
            : 0;
        int frame_bytes = _encoder ? _encoder->frame_bytes() : 1;
        trim_bytes = SilenceTrimAccountant::compute_trim_bytes(
            _trim.bytes_since_last_loud(), pad_bytes, static_cast<size_t>(frame_bytes),
            _buffer.total_bytes());
    }
    _buffer.truncate_tail(trim_bytes);

    _encoder.reset();
    // Onset gate / tail marker: the session is over either way -- if onset
    // never confirmed, _buffer is empty by construction (nothing was ever
    // spliced in) and any thump/spin-up audio still sitting in the ring is
    // discarded here rather than lingering in memory into HOLD; if onset did
    // confirm, the ring was already fully drained during the recording (see
    // process_recorder_samples()) and is empty already. The next CANDIDATE
    // session gets a fresh onset gate and ring of its own when it is
    // actually chosen (handle_event_locked()'s CaptureStarted-Apply reset) --
    // clearing them here promptly, rather than leaving this session's
    // leftovers to sit in HOLD, is what matters.
    _onset.reset();
    _tail_marker.reset();
    _preroll_ring.clear();
    // Recording -> Hold decision (CaptureStopped cell); _origin_input
    // / _origin_input_fast are left as-is by that cell (not one of the
    // fields it writes) -- the HOLD recording's origin_input is still
    // meaningful for status reporting. The fast mirror no longer
    // matters once _state_fast != Recording, since recording_wanted()
    // short-circuits on the state check first.
    handle_event_locked(RepeatEvent::CaptureStopped);

    LOG_INFO("[repeat] Recording stopped (input %d): %zu bytes held, trimmed %zu bytes",
             input_index, _buffer.total_bytes(), trim_bytes);

    // Capture-stop -> replay-start transition: if session
    // arm is set, replay begins immediately, inside this SAME _repeat_mutex
    // critical section that just updated _state to Hold -- so a concurrent
    // get_status() can never observe is_capturing=false (already true by the
    // time this runs) with armed=true and bytes>0 but replay.active=false.
    dvr_on_capture_stopped_locked();
    if (_armed && !dvr_playback_holds_replay_locked())
        begin_replay_locked();
}

void RepeatController::begin_replay_locked(double start_position_seconds)
{
    if (_state != RepeatState::Hold || _buffer.total_bytes() == 0)
        return;   // nothing to replay (e.g. armed with an empty/never-started recording)

    long rate = byte_rate_for(_active_codec, _sample_rate_hz);
    double duration = (rate > 0)
        ? static_cast<double>(_buffer.total_bytes()) / static_cast<double>(rate) : 0.0;

    transition_locked(RepeatState::Replaying);
    ++_replay_seq;
    _replay_live = true;

    // Activated at full gain, no ramp: a replay only ever starts from
    // silence, once the live session that preceded it (if any) has fully
    // ended, so there is nothing here for it to cross-fade against.
    // Activated BEFORE the engine's thread is told to start, so
    // push_paced()'s very first call already finds the source active.
    _mixer.activate(OutputSource::Replay, 1.0f, 0.0);

    _replay.request_start(_replay_seq, _active_codec, _sample_rate_hz, &_buffer, _origin_input,
                           _origin_silence_threshold_sample,
                           _origin_track_change_silence_seconds,
                           start_position_seconds);

    LOG_INFO("[repeat] Replay starting (input %d, %.1f s, codec=%s, start=%.1f s)",
             _origin_input, duration,
             _active_codec == CodecChoice::PcmS16 ? "pcm" : "mp2",
             start_position_seconds);
}

RepeatController::TransportAck RepeatController::set_armed(bool armed)
{
    std::lock_guard<std::mutex> lock(_repeat_mutex);

    bool was_armed = _armed;
    _armed = armed;
    if (armed && !was_armed)
    {
        _replay_failures = 0;   // arming again after giving up starts afresh
        _replay_given_up = false;
    }

    // The state-decision logic (arm-while-Hold -> begin_replay_locked();
    // disarm-while-Replaying -> FadingOut + fade-out; every other (state,
    // Armed/Disarmed) cell a deliberate no-op) lives in
    // decide_repeat_transition()'s Armed/Disarmed cells -- see the matrix
    // comment above handle_event_locked().
    if (armed && !was_armed)
        handle_event_locked(RepeatEvent::Armed);
    else if (!armed && was_armed)
        handle_event_locked(RepeatEvent::Disarmed);

    return ack_locked(true, "");
}

RepeatController::TransportAck RepeatController::request_stop()
{
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    _armed = false;                                  // a stop also disarms, in every state
    handle_event_locked(RepeatEvent::StopRequested);
    return ack_locked(true, "");
}

RepeatController::TransportAck RepeatController::request_seek(double position_seconds)
{
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    if (!std::isfinite(position_seconds) || position_seconds < 0.0)
        return ack_locked(false, "invalid_position");
    if (!_enabled_cfg)
        return ack_locked(false, "repeat_unavailable");
    switch (_state)
    {
        case RepeatState::Recording:
        case RepeatState::Pending:   return ack_locked(false, "source_active");
        case RepeatState::FadingOut: return ack_locked(false, "fading_out");
        case RepeatState::Idle:      return ack_locked(false, "no_recording");
        case RepeatState::Hold:
        case RepeatState::Replaying: break;
    }
    if (_buffer.total_bytes() == 0)
        return ack_locked(false, "no_recording");

    long rate = byte_rate_for(_active_codec, _sample_rate_hz);
    double duration = rate > 0 ? double(_buffer.total_bytes()) / double(rate) : 0.0;
    double clamped = std::min(std::max(position_seconds, 0.0), duration);

    RepeatEventCtx ctx;
    ctx.seek_position_seconds = clamped;
    if (_state == RepeatState::Hold)
        _armed = true;                               // seek-in-Hold arms, like a web-UI arm
    handle_event_locked(RepeatEvent::SeekRequested, ctx);

    TransportAck a = ack_locked(true, "");
    a.position_seconds = clamped;
    return a;
}

RepeatController::TransportAck RepeatController::ack_locked(bool ok, const char* error) const
{
    TransportAck a;
    a.ok               = ok;
    a.error             = ok ? std::string() : std::string(error);
    a.state             = _state;
    a.armed             = _armed;
    a.position_seconds  = _replay.get_snapshot().position_seconds;
    return a;
}

void RepeatController::notify_input_stopped(int input_index)
{
    // No pre-lock chunk-storage local any more: InputStopped's cells all
    // discard (arena persists), never teardown -- see discard_recording_
    // locked()'s own comment for why that no longer frees anything.
    std::lock_guard<std::mutex> lock(_repeat_mutex);

    // A capture start this input queued before now is stale: the worker
    // ignores it rather than begin a session on an input being stopped.
    if (input_index >= 1 && input_index <= RecorderQueue::kInputs)
        _input_epoch[input_index - 1].fetch_add(1, std::memory_order_relaxed);

    if (_origin_input != input_index)
        return;
    dvr_on_input_stopped_locked();

    // Origin-input reload teardown (driver scenario d12): stop_input on the
    // origin input discards the buffer and cancels any active replay
    // unconditionally, regardless of state (Recording/Hold/Replaying/
    // FadingOut) -- belt and braces alongside Python's own pre-stop_input
    // disarm+discard.
    // As in set_enabled(false) above, the free is deferred when a replay
    // session is active (see PendingAction's declaration comment). This is
    // NEVER restorable by a later re-enable (unlike set_enabled(false)'s
    // Discard) -- the origin input itself is being torn down, so there
    // is no "new recording for the interrupting input" to honour even if
    // repeat stays enabled; _pending_interrupt_restorable is deliberately
    // left false here.
    // The state-decision logic below (Replaying/FadingOut -> abort + pending
    // Discard; Recording/Idle/Hold/Pending -> discard_recording_locked())
    // lives in decide_repeat_transition()'s InputStopped cells -- see the matrix
    // comment above handle_event_locked(). The recording is discarded
    // either way, so blocks still queued for it do not matter: no drain
    // wait (the worker drops them, the state no longer taking them).
    handle_event_locked(RepeatEvent::InputStopped);
    _armed = false;
}

bool RepeatController::is_replay_sourcing_input(int input_index) const
{
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    return ((_state == RepeatState::Replaying || _state == RepeatState::FadingOut)
            || dvr_rendering_locked())
        && _origin_input == input_index;
}

void RepeatController::on_replay_session_ended(uint32_t session, ReplayEnd end, bool played)
{
    // Called by ReplayEngine's OWN thread once it has stopped pushing, for
    // any reason. Takes _repeat_mutex itself, unlike the *_locked() helpers
    // above which assume the caller already holds it.
    std::lock_guard<std::mutex> lock(_repeat_mutex);

    if (session != _replay_seq)
    {
        LOG_DEBUG("[repeat] Replay session %u ended after session %u began; ignored",
                  session, _replay_seq);
        return;
    }
    _replay_live = false;
    if (dvr_on_replay_session_ended_locked(end))
        return;
    finish_deferred_teardown_locked();

    // The three-way PendingAction dispatch (Discard -> free; Live
    // Interrupt -> free + start a new Pending session for the interrupting
    // input if still enabled; None -> Hold, with the re-arm-during-fade
    // restart) lives in decide_repeat_
    // transition()'s ReplaySessionEnded cells -- see the matrix comment
    // above handle_event_locked(). This wrapper still does the one-time
    // replay-output release (unrelated to the RepeatState machine) and
    // builds the event's ctx from data (interrupting_input, has_hold_bytes)
    // the pure decision core cannot read off a real RepeatController itself.
    if (_state != RepeatState::Replaying && _state != RepeatState::FadingOut)
        return;   // already handled by a racing notify_input_stopped()/set_enabled(false)

    release_replay_output_locked();

    // Consecutive failures: a session that played anything starts the count
    // again, so a long replay that finally hits an error gets its retries.
    const bool failed = replay_end_is_failure(end);
    if (played)
        _replay_failures = 0;
    if (failed)
        ++_replay_failures;

    RepeatEventCtx ctx;
    ctx.interrupting_input = _pending_interrupt_input;
    ctx.has_hold_bytes     = (_buffer.total_bytes() > 0);
    ctx.replay_failed      = failed;
    ctx.replay_failures    = _replay_failures;
    handle_event_locked(RepeatEvent::ReplaySessionEnded, ctx);
}

void RepeatController::maybe_retry_replay()
{
    if (!_replay_retry_pending.load(std::memory_order_relaxed))
        return;
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    if (_replay_retry_at <= 0.0 || get_monotonic_time() < _replay_retry_at)
        return;
    _replay_retry_at = 0.0;
    _replay_retry_pending.store(false, std::memory_order_relaxed);

    RepeatEventCtx ctx;
    ctx.has_hold_bytes = (_buffer.total_bytes() > 0);
    handle_event_locked(RepeatEvent::ReplayRetryDue, ctx);
}

void RepeatController::finish_deferred_teardown_locked()
{
    // The teardown a disable deferred while the session read the arena. This
    // runs on the replay thread: the storage goes to the recorder worker to
    // free (release_retired_arena()), not munmap()ed here.
    if (_teardown_deferred)
    {
        _teardown_deferred = false;
        std::deque<RepeatBuffer::ChunkStorage> spare;
        std::deque<RepeatBuffer::Chunk> chunks = teardown_arena_locked(spare);
        for (auto& c : chunks)
            _retired_chunks.push_back(std::move(c));
        for (auto& c : spare)
            _retired_spare.push_back(std::move(c));
        _retired_pending.store(true, std::memory_order_release);
    }
}

void RepeatController::release_retired_arena()
{
    if (!_retired_pending.load(std::memory_order_acquire))
        return;
    // Declared before the lock so they are freed after it is released.
    std::deque<RepeatBuffer::ChunkStorage> spare;
    std::deque<RepeatBuffer::Chunk> chunks;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        chunks.swap(_retired_chunks);
        spare.swap(_retired_spare);
        _retired_pending.store(false, std::memory_order_relaxed);
    }
}

bool RepeatController::append_encoded_locked(const uint8_t* data, size_t n)
{
    if (dvr_buffer_full_locked(n))
        return false;
    switch (_buffer.try_append(data, n))
    {
        case RepeatBuffer::AppendResult::Ok:
            return true;

        case RepeatBuffer::AppendResult::Full:
            // A one-chunk arena cannot wrap: keep what it holds, count the
            // rest, and say so once.
            if (!_arena_full)
            {
                _arena_full = true;
                LOG_WARN("[repeat] recording arena is full (a single chunk); the rest of this "
                         "recording is not kept");
            }
            _full_dropped_bytes += n;
            return false;

        case RepeatBuffer::AppendResult::AllocFailed:
            break;
    }
    // Hard allocation failure: effectively unreachable once an arena is
    // built (allocate_chunk() then only draws from the spare pool or
    // recycles, never calling new), but kept as a belt-and-braces fallback
    // for the legacy (non-arena) path -- shed one more chunk and retry once
    // (RepeatBuffer never frees the last remaining chunk, so this always
    // terminates).
    _buffer.drop_oldest_chunk();
    return _buffer.append(data, n);
}

void RepeatController::encode_and_append_locked(const float* interleaved, int frames,
                                                  bool above_threshold)
{
    // Never unlocks: append() in fixed-arena mode
    // draws from the spare pool or recycles the front chunk (allocate_chunk()
    // in autostream_repeat_buffer.h) -- a pointer move, not a new/malloc call
    // -- and there is no more in-session meminfo tick (the arena is sized
    // once, at build time, not re-checked per block), so nothing on this
    // path needs to happen outside _repeat_mutex any more. encode() itself
    // is fast, purely CPU-bound work against the one encoder object this
    // worker thread owns exclusively while Recording.
    const int record_frames = dvr_record_frames_locked(above_threshold, frames);
    if (record_frames <= 0)
        return;
    size_t n = _encoder->encode(interleaved, record_frames, _encode_scratch);
    if (n == 0)
        return;

    // Pre-encode block duration, same domain OnsetGate/SustainTracker use
    // elsewhere (frames / sample_rate_hz) -- computed once here since both
    // append paths below feed it to _tail_marker after their own append.
    double block_seconds = static_cast<double>(record_frames) / static_cast<double>(_sample_rate_hz);

    dvr_evict_if_enabled_locked();
    if (!append_encoded_locked(_encode_scratch.data(), n))
        return;
    _trim.on_block_appended(above_threshold, n);
    _tail_marker.on_block_committed(above_threshold, block_seconds, _buffer.total_bytes());
}

int RepeatController::block_input_locked() const
{
    if (!_enabled_cfg)
        return 0;
    if (_state == RepeatState::Recording || _state == RepeatState::Pending)
        return _origin_input;
    if ((_state == RepeatState::Replaying || _state == RepeatState::FadingOut)
        && (_pending_action == PendingAction::InterruptProbation
            || _pending_action == PendingAction::LiveInterrupt))
        return _pending_interrupt_input;
    return 0;
}

void RepeatController::process_recorder_samples(int input_index, const float* interleaved,
                                                int frames, bool above_threshold)
{
    // lock_guard (not unique_lock): encode_and_append_locked() never unlocks
    // any more -- see its own comment.
    std::lock_guard<std::mutex> lock(_repeat_mutex);

    // Admitted while a start edge was queued, or while the origin changed,
    // but not this state's input.
    if (input_index != block_input_locked())
        return;

    // Pre-roll during probation, the takeover crossfade, or a still-pending
    // admission: recording_wanted() already admits these blocks for the
    // CANDIDATE origin/interrupting input (see its own comment) so nothing
    // is lost while the session's fate is still undecided, but nothing is
    // committed to the arena either -- only the onset gate and the lead-in
    // ring see it, exactly like Recording's own pre-onset branch below.
    // Pending additionally covers the brief window before the recorder
    // worker's own deferred perform_pending_start() has flipped this to
    // Recording: any blocks the audio thread buffered into the SPSC ring
    // while still Pending are drained through here too, so they feed the
    // lead-in ring rather than being silently dropped.
    if (_state == RepeatState::Replaying || _state == RepeatState::FadingOut ||
        _state == RepeatState::Pending)
    {
        _preroll_ring.push(interleaved, frames, above_threshold);
        _onset.on_block(above_threshold,
                         static_cast<double>(frames) / static_cast<double>(_sample_rate_hz));
        return;
    }

    if (_state != RepeatState::Recording || !_encoder)
        return;

    // ── Onset gate ─────────────────────────────────────────────────────────
    // The SESSION already started (this function only runs while Recording);
    // the RECORDER additionally waits for sustained above-threshold audio
    // before committing anything. While onset is not yet confirmed, this
    // block goes ONLY into the pre-roll ring -- never into the encoder/
    // buffer -- so a session that ends before onset confirms leaves the
    // buffer untouched (empty), and has_hold_bytes-gated replay naturally
    // has nothing to play.
    //
    // block_in_ring tracks whether THIS call's own block was pushed into the
    // ring below, so the tail of this function knows whether the block still
    // needs writing directly (steady state: onset confirmed AND the ring
    // fully drained) or has already been folded into the ring-drain loop's
    // backlog (onset pending, just confirmed on this very call, or confirmed
    // earlier with backlog still queued -- in every ring case this call's
    // block is the ring's newest entry, and the drain loop below walks the
    // ring oldest-first, so it is written in its correct chronological
    // position, not duplicated). Committed buffer order therefore always
    // equals arrival order: a block is only ever written directly when no
    // older block is still queued ahead of it.
    bool block_in_ring = false;

    if (!_onset.is_confirmed())
    {
        _preroll_ring.push(interleaved, frames, above_threshold);
        block_in_ring = true;

        bool just_confirmed = _onset.on_block(
            above_threshold, static_cast<double>(frames) / static_cast<double>(_sample_rate_hz));
        if (!just_confirmed)
            return;   // still filling the ring; nothing committed yet

        // Onset just confirmed: fall through to drain the ring (amortized
        // below), which now includes this call's own block as its newest
        // entry.
    }
    else if (!_preroll_ring.empty())
    {
        // Onset confirmed on an earlier call but the amortized drain below
        // has not yet emptied the backlog: this block must queue BEHIND the
        // ring's older entries, not bypass them -- writing it directly here
        // would commit it ahead of audio that precedes it chronologically.
        _preroll_ring.push(interleaved, frames, above_threshold);
        block_in_ring = true;
    }

    // ── Amortized pre-roll splice ────────────────────────────────────────
    // Once onset has confirmed (this call or a previous one), drain up to
    // kOnsetRingDrainBlocksPerCall ring blocks (oldest first, i.e.
    // chronological order) through the normal encode/append/trim path
    // before this call's own live block -- see kOnsetRingDrainBlocksPerCall's
    // declaration for why this is amortized rather than one single burst
    // call. A session whose first live block already confirmed onset (ring
    // holds everything back to session start, since kPreRollSeconds >=
    // kOnsetSustainSeconds) drains its entire backlog this way over the next
    // few calls; a session that never buffered a ring beyond a block or two
    // drains trivially, within this same call.
    for (int i = 0; i < kOnsetRingDrainBlocksPerCall && !_preroll_ring.empty(); ++i)
    {
        PreRollRing::Block blk;
        if (!_preroll_ring.pop_front(blk))
            break;
        encode_and_append_locked(blk.samples.data(),
                                  static_cast<int>(blk.samples.size() / 2u), blk.above_threshold);
    }

    if (block_in_ring)
        return;   // this call's block was handled via the ring above (now,
                   // or -- if the drain cap was hit first -- in a future
                   // call's drain, since it is still safely queued)

    // Steady state: onset was already confirmed before this call started,
    // and the ring played no part in this call at all -- write the live
    // block directly, exactly as process_recorder_samples() always did
    // before onset gating existed.
    encode_and_append_locked(interleaved, frames, above_threshold);
}

#ifdef AUTOSTREAM_REPEAT_TEST_HOOKS
std::string RepeatController::debug_dump_buffer(const std::string& path) const
{
    std::lock_guard<std::mutex> lock(_repeat_mutex);

    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f)
        return "failed to open " + path + " for writing";

    RepeatBuffer::Reader reader(_buffer);
    std::vector<uint8_t> chunk(65536);
    size_t total = 0;
    for (;;)
    {
        size_t n = reader.next(chunk.data(), chunk.size());
        if (n == 0)
            break;
        f.write(reinterpret_cast<const char*>(chunk.data()), static_cast<std::streamsize>(n));
        total += n;
    }
    if (!f)
        return "write error while dumping repeat buffer";

    LOG_INFO("[repeat] debug_dump_buffer: wrote %zu bytes to '%s'", total, path.c_str());
    return "";
}
#endif

void RepeatController::arena_stats(size_t& chunks, size_t& spare, size_t& target, size_t& chunk_bytes) const
{
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    chunks      = _buffer.chunk_count();
    spare       = _buffer.spare_chunk_count();
    chunk_bytes = _buffer.chunk_bytes();
    target      = (chunk_bytes > 0) ? (_arena_plan.arena_bytes / chunk_bytes) : 0;
    if (_arena_extend_goal_chunks > target)
        target = _arena_extend_goal_chunks;   // an in-flight extension is still committing toward this
}

RepeatStatus RepeatController::get_status() const
{
    std::lock_guard<std::mutex> lock(_repeat_mutex);

    RepeatStatus s;
    s.enabled = _enabled_cfg;
    s.armed   = _armed;
    s.codec   = _codec_cfg;
    s.target_minutes = _target_minutes_cfg;
    // requested_minutes: the honesty-surface companion to
    // max_recording_seconds below -- what was asked for, not
    // what the arena delivers. Only meaningful while the feature is
    // enabled; 0 disabled, matching max_recording_seconds's own
    // enabled-only convention.
    s.requested_minutes = _enabled_cfg ? _target_minutes_cfg : 0;

    if (_state == RepeatState::Recording)
    {
        // Frozen at the value computed when this session started
        // (perform_pending_start(), from the arena's own capacity_seconds
        // at that instant) -- unchanged pre-existing behaviour.
        s.max_recording_seconds = _max_recording_seconds;
        s.effective_codec       = codec_choice_to_string(_active_codec);
    }
    else
    {
        // Idle/Hold/Replaying/FadingOut/Pending: report the ARENA's actual
        // figures -- no hypothetical re-derivation, no
        // poll-to-poll drift, and this call never itself touches
        // /proc/meminfo (it can be called under long-held locks elsewhere /
        // on a hot poll path; the arena's figures are already sitting in
        // _arena_plan, maintained by maybe_build_arena() on the recorder
        // worker thread). Arena ready == _arena_plan.codec != Unavailable
        // && _buffer.fixed_capacity() (same test perform_pending_start()
        // uses); 0 is the "no number yet" value the setup page treats as
        // such, covering both "disabled" and "enabled but the build hasn't
        // finished/started yet" (e.g. the settle window, or a still-running
        // multi-tick build for a large arena).
        if (arena_ready_locked())
        {
            s.max_recording_seconds = _arena_plan.capacity_seconds;
            s.effective_codec       = codec_choice_to_string(_arena_plan.codec);
        }
        else
        {
            s.max_recording_seconds = 0;
        }
    }

    s.recording.active         = (_state == RepeatState::Recording);
    s.recording.bytes          = _buffer.total_bytes();
    s.recording.truncated_head = _buffer.truncated_head();
    s.recording.origin_input   = _origin_input;
    s.recording.unavailable_reason = _unavailable_reason;
    s.recording.full               = _arena_full;
    s.recording.full_dropped_bytes = _full_dropped_bytes;

    uint64_t dropped_total = _recorder.dropped_frames();
    s.recording.dropped_frames = (dropped_total >= _dropped_frames_baseline)
        ? (dropped_total - _dropped_frames_baseline) : 0;

    long rate = (_active_codec != CodecChoice::Unavailable)
        ? byte_rate_for(_active_codec, _sample_rate_hz) : 0;
    s.recording.seconds = (rate > 0)
        ? static_cast<double>(s.recording.bytes) / static_cast<double>(rate) : 0.0;

    // Replay block reflects reality (ReplayEngine's own snapshot) rather than
    // being derived purely from _state, so that a single poll of get_status()
    // never observes a torn, half-transitioned snapshot -- even in the
    // single-poll window right after begin_replay_locked() sets
    // _state = Replaying but before the replay thread has actually opened its
    // fd: get_status() reports replay.active=true from the moment the state
    // transition happens (this function itself holds _repeat_mutex, so it can
    // never observe the pre-transition Hold state once notify_capture_stopped()
    // has returned) -- ReplayEngine::get_snapshot() below is consulted only
    // for position/duration/loop_count, not for the active flag itself.
    ReplayEngine::Snapshot rsnap = _replay.get_snapshot();
    s.replay.active           = (_state == RepeatState::Replaying || _state == RepeatState::FadingOut);
    s.replay.fading_out       = (_state == RepeatState::FadingOut);
    s.replay.position_seconds = rsnap.position_seconds;
    s.replay.duration_seconds = rsnap.duration_seconds;
    s.replay.loop_count       = rsnap.loop_count;
    s.replay.failures         = _replay_failures;
    s.replay.given_up         = _replay_given_up;
    dvr_fill_status_locked(s.dvr);

    s.queue.edges_dropped       = _recorder.edges_dropped();
    s.queue.edge_latency_max_us = _recorder.edge_latency_max_us();

    return s;
}

// =============================================================================
// ReplayEngine
// =============================================================================

ReplayEngine::ReplayEngine(RepeatController& owner)
    : _owner(owner)
{
}

ReplayEngine::~ReplayEngine()
{
    stop_thread();
}

void ReplayEngine::start_thread()
{
    if (_running.exchange(true))
        return;
    _stop_requested.store(false, std::memory_order_relaxed);
    _thread = std::thread(&ReplayEngine::thread_func, this);
}

void ReplayEngine::stop_thread()
{
    if (!_running.exchange(false))
        return;

    {
        std::lock_guard<std::mutex> lk(_cmd_mutex);
        _stop_requested.store(true, std::memory_order_release);
    }
    _cmd_cv.notify_all();
    if (_thread.joinable())
        _thread.join();
}

void ReplayEngine::request_start(uint32_t session, CodecChoice codec, int sample_rate_hz,
                                  const RepeatBuffer* buffer,
                                  int origin_input,
                                  int origin_silence_threshold_sample,
                                  float origin_track_change_silence_seconds,
                                  double start_position_seconds)
{
    begin_session(session, codec, sample_rate_hz, buffer, origin_input,
                  origin_silence_threshold_sample,
                  origin_track_change_silence_seconds,
                  start_position_seconds, false, 0.0);
}

void ReplayEngine::request_start_dvr(uint32_t session, CodecChoice codec, int sample_rate_hz,
                                     const RepeatBuffer* buffer,
                                     int origin_input,
                                     int origin_silence_threshold_sample,
                                     float origin_track_change_silence_seconds,
                                     double start_position_seconds,
                                     dvr::LoopMode loop_mode, bool paused,
                                     double origin_seconds)
{
    _dvr_paused.store(paused, std::memory_order_relaxed);
    _dvr_finished.store(false, std::memory_order_relaxed);
    _dvr_loop.store(static_cast<int>(loop_mode), std::memory_order_relaxed);
    begin_session(session, codec, sample_rate_hz, buffer, origin_input,
                  origin_silence_threshold_sample,
                  origin_track_change_silence_seconds,
                  start_position_seconds, true, origin_seconds);
}

void ReplayEngine::begin_session(uint32_t session, CodecChoice codec, int sample_rate_hz,
                                 const RepeatBuffer* buffer,
                                 int origin_input,
                                 int origin_silence_threshold_sample,
                                 float origin_track_change_silence_seconds,
                                 double start_position_seconds, bool dvr,
                                 double origin_seconds)
{
    // Written while no session is live (the controller starts one only
    // from Hold, after the previous one reported its end), and
    // published to the thread by the release store of _start_seq below.
    _session_codec                        = codec;
    _session_rate_hz                      = sample_rate_hz;
    _session_buffer                       = buffer;
    _session_origin_input                 = origin_input;
    _session_silence_threshold_sample     = origin_silence_threshold_sample;
    _session_track_change_silence_seconds = origin_track_change_silence_seconds;
    _session_start_position_seconds       = start_position_seconds;
    _session_dvr                          = dvr;
    _session_origin_seconds               = origin_seconds;
    _position_seconds.store(start_position_seconds,
                            std::memory_order_relaxed);

    {
        std::lock_guard<std::mutex> lk(_cmd_mutex);
        _start_seq.store(session, std::memory_order_release);
    }
    _cmd_cv.notify_all();
}
void ReplayEngine::request_dvr_pause(bool paused)
{
    _dvr_paused.store(paused, std::memory_order_release);
}

void ReplayEngine::request_dvr_finished(bool finished)
{
    _dvr_finished.store(finished, std::memory_order_release);
}

void ReplayEngine::request_dvr_loop(dvr::LoopMode loop_mode)
{
    _dvr_loop.store(static_cast<int>(loop_mode), std::memory_order_release);
}

void ReplayEngine::request_dvr_tracks(std::vector<dvr::Track> tracks)
{
    std::lock_guard<std::mutex> lk(_dvr_tracks_mutex);
    _dvr_tracks_snapshot = std::move(tracks);
}

void ReplayEngine::request_seek(uint32_t session, double position_seconds)
{
    // A seek deliberately does not advance _track_change_seq. The
    // coordinator re-arms track identification itself when it accepts the
    // seek ack, immediately and for every caller; bumping the counter here
    // would only be read on its next poll and would re-arm a second time
    // for the same seek.
    double ms = std::round(position_seconds * 1000.0);
    if (!(ms >= 0.0))
        ms = 0.0;
    if (ms > 4294967295.0)
        ms = 4294967295.0;
    _seek.store((static_cast<uint64_t>(session) << 32) | static_cast<uint64_t>(ms),
                std::memory_order_release);
    // The snapshot reports the commanded position from here on; the
    // decode thread's next slice stores overwrite it as it renders
    // from the target. Without this, status reads between the seek
    // command and its application report the pre-seek position.
    _position_seconds.store(ms / 1000.0, std::memory_order_relaxed);
}

void ReplayEngine::request_fade_out(uint32_t session)
{
    // The ramp itself is the output mixer's own gain ramp on OutputSource::
    // Replay, started by the controller (RepeatController::handle_event_
    // locked()) in the same call that decided a fade-out belongs here; this
    // only tells the session's steps to watch for that ramp reaching zero.
    _fade_seq.store(session, std::memory_order_release);
}

void ReplayEngine::request_abort(uint32_t session)
{
    uint32_t current = _abort_seq.load(std::memory_order_relaxed);
    while (current < session
           && !_abort_seq.compare_exchange_weak(current, session, std::memory_order_acq_rel))
    {
    }
}

bool ReplayEngine::aborted() const
{
    return _abort_seq.load(std::memory_order_acquire) >= _session
        || _stop_requested.load(std::memory_order_acquire);
}

bool ReplayEngine::take_seek(double& position_seconds)
{
    uint64_t v = _seek.load(std::memory_order_acquire);
    if (v == 0 || static_cast<uint32_t>(v >> 32) != _session)
        return false;
    if (!_seek.compare_exchange_strong(v, 0, std::memory_order_acq_rel))
        return false;   // a newer seek arrived; the next step takes it
    position_seconds = static_cast<double>(v & 0xffffffffull) / 1000.0;
    return true;
}

ReplayEngine::Snapshot ReplayEngine::get_snapshot() const
{
    Snapshot s;
    s.active           = _active.load(std::memory_order_relaxed);
    s.position_seconds  = _position_seconds.load(std::memory_order_relaxed);
    s.duration_seconds  = _duration_seconds.load(std::memory_order_relaxed);
    s.loop_count        = _loop_count.load(std::memory_order_relaxed);
    return s;
}

unsigned ReplayEngine::get_id_snapshot(int16_t* out, unsigned max_frames) const
{
    return _id_ring.snapshot(out, max_frames);
}


void ReplayEngine::thread_func()
{
    set_thread_realtime("replay-decode", kRtPrioReplay);
    set_thread_flush_denormals();

    for (;;)
    {
        uint32_t session;
        {
            std::unique_lock<std::mutex> lk(_cmd_mutex);
            _cmd_cv.wait(lk, [this]()
            {
                return _start_seq.load(std::memory_order_acquire) != _done_seq
                    || _stop_requested.load(std::memory_order_acquire);
            });
            session = _start_seq.load(std::memory_order_acquire);
        }
        if (session == _done_seq)
            break;   // woken only to stop

        // Every session asked to start reports its end, however it ends --
        // one aborted before this thread woke is reported as Aborted.
        _session = session;
        const ReplayEnd end = run_one_session();
        _done_seq = session;
        _owner.on_replay_session_ended(session, end, _session_played);

        if (_stop_requested.load(std::memory_order_acquire))
            break;
    }
}

// =============================================================================
// ReplayEngine::ReplaySessionCtx
//
// RAII home for every per-session resource: decoder, Reader, ID tap, and the
// DSP-chain scratch buffers. Constructed once per session (a local variable
// in run_one_session()) and destroyed when that function returns via any
// path -- early or otherwise -- so a future exit added to the middle of the
// session loop cannot leak the mpg123 decoder the way a hand-written early
// `return` could.
// =============================================================================

struct ReplayEngine::ReplaySessionCtx
{
    std::unique_ptr<Mp2Decoder>          decoder;   // null for the PCM tier
    std::optional<RepeatBuffer::Reader>  reader;    // no default ctor; emplaced by init_session()
    std::optional<IdTapResampler>        id_tap;    // no default ctor; emplaced by init_session()
    TrackGapDetector                     gap_detector;
    DcBlockedPeak                        gap_peak;  // the level gap_detector is fed, DC removed

    // ── Replay-owned DSP chain state -- see init_session()'s comment for
    // the loop-seam reset rule ──────────────────────────────────────────────
    EqRunner                  replay_eq;        // the origin input's EQ program, own filter state
    float                     gain_applied = std::nanf("");   // ramped as the live path's; NaN: none yet
    HissReducer               hiss;             // configured by init_session(), reset with the filters
    TestNoise                 test_noise;       // developer noise, configured by init_session()
    RepeatController::LiveDspParams live_dsp;   // current pulled gain/EQ, refreshed once per
                                                 // staging refill -- see decode_next_slice()

    double frames_played = 0.0;
    dvr::RepeatTrack repeat_track;   // Repeat Track anchor for this session

    // Scratch, sized once per session (never per-slice) to avoid heap churn.
    std::vector<uint8_t>  raw_buf = std::vector<uint8_t>(65536);
    std::vector<int16_t>  pcm_staging;
    std::vector<float>    id_stereo_float;   // int16 slice -> normalised float, ID-tap input
    std::vector<float>    dsp_float_buf;     // post gain/EQ float stage, pushed to the mixer
};

// Decoder construction, Reader/ID-tap setup, and the ID-buffer/track-change-
// seq reset -- everything that must happen exactly once before the per-slice
// loop starts.
bool ReplayEngine::init_session(ReplaySessionCtx& ctx, CodecChoice codec, int rate_hz,
                                 const RepeatBuffer& buffer)
{
    if (codec != CodecChoice::PcmS16)
    {
        ctx.decoder = std::make_unique<Mp2Decoder>(rate_hz);
        if (!ctx.decoder->ok())
        {
            LOG_WARN("[repeat] ReplayEngine: mpg123 init failed; aborting replay");
            return false;
        }
    }

    ctx.reader.emplace(buffer);
    ctx.gap_peak.reset(rate_hz);
    ctx.hiss.configure(rate_hz);
    ctx.test_noise.configure(rate_hz);

    // ctx.replay_eq holds this session's own filter delay-line state,
    // entirely separate from any InputChannel's -- fresh here (session
    // start) and reset again at each loop wrap in decode_next_slice(): filter state
    // must not carry across the loop seam, since the sample immediately
    // after the wrap is not continuous with the sample immediately before
    // it, so carrying delay-line state across that seam would smear a
    // discontinuity into a filter-tail artefact at every loop boundary.

    _id_ring.allocate(/*zero=*/true);
    _track_change_seq.store(0, std::memory_order_relaxed);

    // ID-tap resampler (shared, filtered SRC_SINC_FASTEST helper -- see
    // autostream_id_tap.h), constructed fresh per session, matching the
    // per-session src_new()/src_delete() lifetime this replaced. kSliceFrames
    // (4096) is the largest block a single iteration below ever hands it.
    ctx.id_tap.emplace(rate_hz, static_cast<int>(ID_BUF_RATE), static_cast<int>(kSliceFrames));

    return true;
}

// One reader.next() batch: abort check, buffer-end loop-wrap handling, live
// gain/EQ pull, and codec decode/copy into ctx.pcm_staging.
ReplayEngine::SliceBatchOutcome
ReplayEngine::decode_next_slice(ReplaySessionCtx& ctx, CodecChoice codec)
{
    if (aborted())
        return SliceBatchOutcome::Aborted;

    size_t want = ctx.raw_buf.size();
    if (_session_dvr)
    {
        // Live edge for the status snapshot: the recording may still grow.
        long rate = byte_rate_for(codec, _session_rate_hz);
        if (rate > 0 && _session_buffer)
            _duration_seconds.store(
                _session_origin_seconds +
                static_cast<double>(_session_buffer->total_bytes()) /
                    static_cast<double>(rate),
                std::memory_order_relaxed);
        const dvr::LoopMode loop = static_cast<dvr::LoopMode>(
            _dvr_loop.load(std::memory_order_acquire));
        if (loop == dvr::LoopMode::RepeatTrack)
        {
            std::vector<dvr::Track> tracks;
            {
                std::lock_guard<std::mutex> lk(_dvr_tracks_mutex);
                tracks = _dvr_tracks_snapshot;
            }
            const double position =
                ctx.frames_played / _session_rate_hz;
            ctx.repeat_track = dvr::refresh_repeat_track(
                tracks, ctx.repeat_track.start_s, position);
        }
        else
        {
            ctx.repeat_track = {};
        }
        if (_dvr_paused.load(std::memory_order_acquire))
        {
            // Held: push nothing (the mixer pads silence; live is muted).
            // The session loop still services seek/abort between retries.
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            return SliceBatchOutcome::Retry;
        }
        if (ctx.repeat_track.boundary_s >= 0.0)
        {
            const double position =
                ctx.frames_played / _session_rate_hz;
            const double remaining_s =
                ctx.repeat_track.boundary_s - position;
            if (remaining_s <= dvr::TrackSegmenter::kEpsilonS)
            {
                _loop_count.fetch_add(1, std::memory_order_relaxed);
                if (!seek_session(ctx, codec, _session_rate_hz,
                                  ctx.repeat_track.start_s))
                    return SliceBatchOutcome::DecodeError;
                return SliceBatchOutcome::Retry;
            }
            if (rate > 0)
            {
                const size_t boundary_bytes = static_cast<size_t>(
                    remaining_s * static_cast<double>(rate));
                want = std::min(want, std::max<size_t>(boundary_bytes, 1));
            }
        }
    }

    size_t n = ctx.reader->next(ctx.raw_buf.data(), want);
    if (n == 0 && _session_dvr)
    {
        double first = -1.0, last = -1.0;
        {
            std::lock_guard<std::mutex> lk(_dvr_tracks_mutex);
            if (!_dvr_tracks_snapshot.empty())
            {
                first = _dvr_tracks_snapshot.front().start_s;
                last  = _dvr_tracks_snapshot.back().start_s;
            }
        }
        dvr::BufferEndDecision d = dvr::decide_buffer_end(
            _dvr_finished.load(std::memory_order_acquire),
            static_cast<dvr::LoopMode>(_dvr_loop.load(std::memory_order_acquire)),
            first, last, _duration_seconds.load(std::memory_order_relaxed));
        if (d.action == dvr::BufferEnd::LoopTo
            && ctx.repeat_track.start_s >= 0.0)
            d.target_s = ctx.repeat_track.start_s;
        switch (d.action)
        {
            case dvr::BufferEnd::WaitForLive:
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                return SliceBatchOutcome::Retry;
            case dvr::BufferEnd::EndSession:
                return SliceBatchOutcome::Ended;
            case dvr::BufferEnd::LoopTo:
                _loop_count.fetch_add(1, std::memory_order_relaxed);
                if (!seek_session(ctx, codec, _session_rate_hz, d.target_s))
                    return SliceBatchOutcome::DecodeError;
                return SliceBatchOutcome::Retry;
        }
    }
    if (n == 0)
    {
        // End of buffer: loop (loop_count++, reader.rewind()). Never happens
        // mid-fade in practice (a takeover crossfade completes in
        // kTakeoverCrossfadeSeconds, far short of any recording), but if it
        // did, looping mid-fade is harmless -- the mixer's gain ramp on
        // OutputSource::Replay runs independently of anything this session
        // loop does, so it keeps ramping down against the freshly-rewound
        // stream exactly as it would against the un-rewound one.
        _loop_count.fetch_add(1, std::memory_order_relaxed);
        ctx.reader->rewind();
        ctx.frames_played = 0.0;
        // _position_seconds is deliberately left untouched here:
        // it stays frozen at the just-finished loop's duration for the
        // whole inter-loop gap (write_loop_gap(), called by the caller in
        // response to the Wrapped outcome below), then resets to 0 as an
        // ordinary side effect of the first real post-gap slice's own
        // position update in run_one_session()'s write loop.

        // Reset the replay-owned EQ filter state at the loop seam
        // so no delay-line history carries from the end of the
        // recording into its own beginning.
        ctx.replay_eq.reset();
        ctx.hiss.reset();
        ctx.gap_peak.reprime();

        // The decoder's buffered bitstream state must not carry across the
        // seam either: the recording's final bytes may end mid-frame, and a
        // decoder still holding them would prepend them to the head's first
        // frame after the rewind, desyncing the decode at the very start of
        // every loop. PCM has no decoder (ctx.decoder is null on that tier).
        if (ctx.decoder && !ctx.decoder->reset())
        {
            LOG_WARN("[repeat] ReplayEngine: decoder reset failed at loop wrap; aborting replay");
            return SliceBatchOutcome::DecodeError;
        }
        return SliceBatchOutcome::Wrapped;
    }

    // Pull the origin input's current gain/EQ once per staging refill
    // (this call processes one reader.next() batch, typically a few
    // hundred ms to ~1 s of audio depending on codec/bitrate -- ~1 s
    // granularity is fine, and polling somewhat more often than that costs
    // only a cheap function call). The EQ is not part of this pull: the
    // origin input's program is read by ctx.replay_eq on every slice, as the
    // input's own process thread reads it. _session_origin_input is read directly (not passed
    // in) because it is fixed for the whole session -- see its own doc
    // comment: only written by request_start(), only read by this thread
    // once a session is active.
    ctx.live_dsp = _owner.query_live_dsp_params(_session_origin_input);
    ctx.test_noise.set_target(ctx.live_dsp.test_noise_on, ctx.live_dsp.test_noise_dbfs);
    ctx.hiss.set_strength(static_cast<float>(ctx.live_dsp.hiss_strength));
    ctx.hiss.set_target(ctx.live_dsp.hiss_enabled);

    ctx.pcm_staging.clear();
    if (codec == CodecChoice::PcmS16)
    {
        size_t n_samples = n / sizeof(int16_t);
        ctx.pcm_staging.resize(n_samples);
        std::memcpy(ctx.pcm_staging.data(), ctx.raw_buf.data(), n_samples * sizeof(int16_t));
    }
    else
    {
        if (!ctx.decoder->feed_and_decode(ctx.raw_buf.data(), n, ctx.pcm_staging))
        {
            LOG_WARN("[repeat] ReplayEngine: mpg123 decode error; aborting replay");
            return SliceBatchOutcome::DecodeError;
        }
    }

    if (ctx.pcm_staging.empty())
        return SliceBatchOutcome::Retry;   // decoder still accumulating a partial frame

    return SliceBatchOutcome::Ready;
}

// Seeks ctx.reader to `seconds` and resets decoder/filter state at the new
// landing point -- the loop-wrap recipe decode_next_slice() runs at
// buffer-end (above), minus the loop-count increment, minus the inter-loop
// gap, plus the position write. Used both by a mid-session seek
// (decode_next_slice()) and by a replay starting partway through the
// buffer (run_one_session(), a seek-in-Hold). MP2 relies on mpg123's resync
// (Mp2Decoder's constructor/reset() both raise MPG123_RESYNC_LIMIT) rather
// than aligning down to a frame boundary: the buffer tracks bytes, not MP2
// frames (16 MiB chunks make chunk boundaries useless as seek points
// anyway), and a nominal frame size is not exact at 44.1 kHz either (MP2
// frame length alternates with padding); a mid-frame landing costs at most
// one discarded frame, at a point where no seam handling beyond pointer-
// shift semantics was ever promised. PCM has no decoder to resync, so it
// aligns down to the 4-byte stereo s16 frame instead -- mandatory there:
// an odd byte offset would swap channels. Returns false only if the
// decoder reset itself fails (mirrors decode_next_slice()'s own loop-wrap
// handling of the same failure).
bool ReplayEngine::seek_session(ReplaySessionCtx& ctx, CodecChoice codec,
                                 int rate_hz, double seconds)
{
    long byte_rate = byte_rate_for(codec, rate_hz);
    if (byte_rate <= 0)
        return false;

    size_t align = (codec == CodecChoice::PcmS16) ? 4 : 1;
    size_t want = static_cast<size_t>(std::max(0.0, seconds - _session_origin_seconds) * static_cast<double>(byte_rate));
    want -= want % align;

    size_t got = ctx.reader->seek_bytes(want);
    ctx.frames_played = (_session_origin_seconds + static_cast<double>(got) / static_cast<double>(byte_rate))
                         * static_cast<double>(rate_hz);

    // Same loop-seam reset init_session()/decode_next_slice()'s wrap path
    // apply: filter delay-line state and the decoder's buffered bitstream
    // state must not carry across a discontinuous jump.
    ctx.replay_eq.reset();
    ctx.hiss.reset();
    ctx.gap_peak.reprime();
    if (ctx.decoder && !ctx.decoder->reset())
    {
        LOG_WARN("[repeat] ReplayEngine: decoder reset failed at seek; aborting replay");
        return false;
    }

    _position_seconds.store(ctx.frames_played / rate_hz, std::memory_order_relaxed);
    return true;
}

// One kSliceFrames-sized slice: track-gap detect -> ID tap -> gain -> EQ,
// then push_paced() into the output mixer's Replay ring. Returns
// push_paced()'s outcome.
ReplayEngine::PushResult ReplayEngine::process_slice(ReplaySessionCtx& ctx, const int16_t* slice, size_t slice_samples,
                                  int silence_threshold, double track_gap_seconds)
{
    size_t slice_frames = slice_samples / 2;

    // ── Replay-side TrackGapDetector + 16 kHz mono ID tap ─────────────────
    // Fed from the DECODED, PRE-DSP `slice` -- i.e. exactly the stage the
    // recording itself is made at (POST-SRC/PRE-GAIN, see the recorder
    // tap's comment in autostream_monitor_io.cpp), which matches
    // InputChannel's own live ID tap stage ("post-main-SRC, pre-gain/pre-EQ",
    // InputChannel::_id_buf's class comment) -- so track-ID behaves
    // identically whether the audio is coming from live capture or replay.
    // This must run BEFORE the gain/EQ/OutputProcessor chain below: fade is
    // applied at the very end, after quantisation, so this tap sees the
    // untouched decoded sample regardless of fade state, matching live
    // behaviour where the ID tap is likewise upstream of gain.
    // DC removed as on the live path (autostream_dc_blocker.h), in the
    // int16 scale silence_threshold is held in.
    float level = ctx.gap_peak.block_peak(slice, static_cast<int>(slice_frames), /*channels=*/2,
                                          32768.0);
    bool raw_above = (level * 32768.0f >= static_cast<float>(silence_threshold));
    if (ctx.gap_detector.update(/*capturing=*/true, raw_above,
                                 get_monotonic_time(), track_gap_seconds))
    {
        _track_change_seq.fetch_add(1, std::memory_order_relaxed);
    }

    if (ctx.id_tap->valid())
    {
        // Normalise the decoded int16 slice to float; id_tap does
        // the downmix, resample, and clamp (autostream_id_tap.h).
        ctx.id_stereo_float.resize(slice_samples);
        for (size_t s = 0; s < slice_samples; ++s)
            ctx.id_stereo_float[s] = slice[s] / 32768.0f;

        int id_count = 0;
        const int16_t* id_out = ctx.id_tap->process(
            ctx.id_stereo_float.data(), static_cast<int>(slice_frames), &id_count);
        if (id_out && id_count > 0)
            _id_ring.write(id_out, static_cast<unsigned>(id_count));
    }

    // ── Live DSP chain -- gain, hiss reduction, then EQ (identical order to InputChannel::
    // apply_output_chain()'s live path) -- the shared OutputProcessor and
    // any fade/crossfade envelope are applied once, downstream, by
    // OutputStage and the mixer's own gain ramp respectively, not here; only
    // the settled current gain applies during replay, never a fade-in (see
    // InputChannel::gain_linear()'s doc comment).
    ctx.dsp_float_buf.resize(slice_samples);
    src_short_to_float_array(slice, ctx.dsp_float_buf.data(),
                              static_cast<int>(slice_samples));

    apply_gain_ramped(ctx.dsp_float_buf.data(), static_cast<int>(slice_frames),
                      ctx.gain_applied, ctx.live_dsp.gain_linear);

    ctx.test_noise.process(ctx.dsp_float_buf.data(), slice_frames);
    ctx.hiss.process(ctx.dsp_float_buf.data(), slice_frames);

    if (ctx.live_dsp.eq_chain)
        ctx.replay_eq.process(*ctx.live_dsp.eq_chain, ctx.dsp_float_buf.data(),
                              static_cast<int>(slice_frames));

    return push_paced(ctx.dsp_float_buf.data(), slice_frames);
}

ReplayEnd ReplayEngine::run_one_session()
{
    // ReplaySessionCtx owns the decoder, Reader, ID tap, and DSP scratch for
    // this session; its destructor tears everything down when this function
    // returns, via any path below.
    ReplaySessionCtx ctx;
    ReplayPhase phase = ReplayPhase::Idle;
    ReplayLast  last  = ReplayLast::None;

    for (;;)
    {
        ReplayInputs in;
        in.start_pending  = phase == ReplayPhase::Idle;
        in.aborted        = aborted();
        in.fade_requested = _fade_seq.load(std::memory_order_acquire) == _session;
        const uint64_t seek = _seek.load(std::memory_order_acquire);
        in.seek_pending   = seek != 0 && static_cast<uint32_t>(seek >> 32) == _session;
        in.gain_zero      = _owner._mixer.gain_is_zero(OutputSource::Replay);
        in.source_active  = _owner._mixer.is_active(OutputSource::Replay);
        in.last           = last;

        const ReplayStep step = decide_replay_step(phase, in);
        phase = step.next;

        switch (step.action)
        {
            case ReplayDo::Init:
                last = start_session(ctx) ? ReplayLast::InitOk : ReplayLast::InitFailed;
                break;

            case ReplayDo::PlaySlice:
                last = play_batch(ctx);
                break;

            case ReplayDo::Seek:
            {
                double position = 0.0;
                last = ReplayLast::SliceOk;
                ctx.repeat_track = {};
                if (take_seek(position)
                    && !seek_session(ctx, _session_codec, _session_rate_hz, position))
                    last = ReplayLast::SliceError;
                break;
            }

            case ReplayDo::ReportEnded:
                _active.store(false, std::memory_order_relaxed);
                _session_played = ctx.frames_played > 0.0;
                LOG_INFO("[repeat] Replay session ended (input %d) [%s]", _session_origin_input,
                         step.end == ReplayEnd::FadeComplete ? "fade complete"
                         : step.end == ReplayEnd::Aborted    ? "aborted"
                         : step.end == ReplayEnd::InitFailed ? "decoder failed to start"
                         : step.end == ReplayEnd::SourceLost ? "output source lost"
                         : step.end == ReplayEnd::Completed  ? "completed"
                                                             : "decode error");
                return step.end;

            case ReplayDo::Wait:
                // Not reached: a session never returns to Idle except
                // through ReportEnded.
                _active.store(false, std::memory_order_relaxed);
                _session_played = ctx.frames_played > 0.0;
                return ReplayEnd::Aborted;
        }
    }
}

bool ReplayEngine::start_session(ReplaySessionCtx& ctx)
{
    const CodecChoice codec   = _session_codec;
    const int         rate_hz = _session_rate_hz;
    const RepeatBuffer* buffer = _session_buffer;

    if (!init_session(ctx, codec, rate_hz, *buffer))
        return false;

    long byte_rate = byte_rate_for(codec, rate_hz);
    double duration = _session_origin_seconds + ((byte_rate > 0)
        ? static_cast<double>(buffer->total_bytes()) / static_cast<double>(byte_rate) : 0.0);

    _duration_seconds.store(duration, std::memory_order_relaxed);
    _position_seconds.store(_session_start_position_seconds,
                            std::memory_order_relaxed);
    _loop_count.store(0, std::memory_order_relaxed);
    _active.store(true, std::memory_order_relaxed);

    // A seek-in-Hold start (RepeatController::request_seek()'s Hold branch,
    // via begin_replay_locked(start_position_seconds)): land the reader at
    // the requested position before the first slice is read, rather than
    // always starting at the head.
    if (_session_start_position_seconds > _session_origin_seconds &&
        !seek_session(ctx, codec, rate_hz, _session_start_position_seconds))
    {
        _active.store(false, std::memory_order_relaxed);
        return false;
    }
    return true;
}

ReplayLast ReplayEngine::play_batch(ReplaySessionCtx& ctx)
{
    const int    rate_hz           = _session_rate_hz;
    const int    silence_threshold = _session_silence_threshold_sample;
    const double track_gap_seconds = static_cast<double>(_session_track_change_silence_seconds);

    auto from_push = [](PushResult r) {
        return r == PushResult::Blocked ? ReplayLast::PushBlocked : ReplayLast::SliceOk;
    };

    switch (decode_next_slice(ctx, _session_codec))
    {
        case SliceBatchOutcome::Aborted:     return ReplayLast::SliceOk;   // the next step sees the abort
        case SliceBatchOutcome::DecodeError: return ReplayLast::SliceError;
        case SliceBatchOutcome::Retry:       return ReplayLast::SliceOk;
        case SliceBatchOutcome::Wrapped:     return from_push(write_loop_gap(rate_hz));
        case SliceBatchOutcome::Ended:       return ReplayLast::Completed;
        case SliceBatchOutcome::Ready:       break;
    }

    size_t total_samples = ctx.pcm_staging.size() - (ctx.pcm_staging.size() % 2);   // stereo-align
    if (_session_dvr && ctx.repeat_track.boundary_s >= 0.0)
    {
        const double remaining_s = ctx.repeat_track.boundary_s
            - ctx.frames_played / rate_hz;
        const size_t boundary_samples = remaining_s > 0.0
            ? static_cast<size_t>(remaining_s * rate_hz) * 2 : 0;
        total_samples = std::min(total_samples, boundary_samples);
    }
    size_t offset = 0;

    while (offset < total_samples)
    {
        size_t slice_samples = std::min(kSliceFrames * 2, total_samples - offset);
        slice_samples -= (slice_samples % 2);
        if (slice_samples == 0)
            break;

        const int16_t* slice = ctx.pcm_staging.data() + offset;
        const PushResult pushed = process_slice(ctx, slice, slice_samples, silence_threshold,
                                                track_gap_seconds);
        if (pushed != PushResult::Pushed)
            return from_push(pushed);

        size_t slice_frames = slice_samples / 2;
        offset            += slice_samples;
        ctx.frames_played += static_cast<double>(slice_frames);
        _position_seconds.store(ctx.frames_played / rate_hz, std::memory_order_relaxed);
    }
    return ReplayLast::SliceOk;
}

ReplayEngine::PushResult ReplayEngine::push_paced(const float* interleaved, size_t frames)
{
    const float* ptr  = interleaved;
    size_t       left = frames;

    while (left > 0)
    {
        size_t n = _owner._mixer.push(OutputSource::Replay, ptr, left);
        if (n > 0)
        {
            ptr  += n * 2;   // stereo
            left -= n;
            continue;
        }

        if (aborted())
            return PushResult::Aborted;

        // push() also returns 0 once the mixer has auto-deactivated the
        // Replay source, which is exactly what happens the instant a
        // requested fade's gain ramp reaches zero (OutputMixer::mix_block()'s
        // doc comment) -- report that as the clean fade completion it is,
        // not a stall.
        if (_fade_seq.load(std::memory_order_acquire) == _session &&
            _owner._mixer.gain_is_zero(OutputSource::Replay))
            return PushResult::Pushed;

        // Gone without that fade: waiting would wait for ever.
        if (!_owner._mixer.is_active(OutputSource::Replay))
            return PushResult::Blocked;

        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return PushResult::Pushed;
}

ReplayEngine::PushResult ReplayEngine::write_loop_gap(int rate_hz)
{
    // Silence, generated directly (no decode, no DSP chain, no ID tap, no
    // TrackGapDetector update -- see this method's declaration comment),
    // pushed through the same push_paced() so an abort/shutdown observed
    // mid-gap behaves identically to one observed mid-content.
    size_t gap_frames = static_cast<size_t>(kLoopGapSeconds * rate_hz);
    std::vector<float> silence(std::min(kSliceFrames, gap_frames) * 2, 0.0f);

    size_t written_frames = 0;
    while (written_frames < gap_frames)
    {
        size_t chunk_frames = std::min(kSliceFrames, gap_frames - written_frames);
        const PushResult pushed = push_paced(silence.data(), chunk_frames);
        if (pushed != PushResult::Pushed)
            return pushed;
        written_frames += chunk_frames;
    }
    return PushResult::Pushed;
}
