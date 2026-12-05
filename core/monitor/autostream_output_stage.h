// =============================================================================
// autostream_output_stage.h
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// One continuous output stream, mixed from up to four sources (three live
// inputs and the recorded replay) and written to the FIFO by a single
// thread.
//
// OutputMixer is the pure core: one ring per source and a gain-ramp state
// machine, with no thread of its own and no dependency beyond the standard
// library and the SPSC ring, so it builds and is unit-tested without linking
// ALSA or libsamplerate.
//
// OutputStage wraps the mixer with the thread that drives it: paced either
// by a live source's own rate or, when no live source is active, by the
// monotonic clock; applying the shared output processor once per block;
// converting to the wire format; feeding the engineering dump tap; and
// writing the FIFO, including the cold-start prefill. Its implementation
// lives in autostream_output_stage.cpp, which does link the audio libraries.
// =============================================================================

#pragma once

#include "autostream_spsc_ring.h"
#include "autostream_pi_mutex.h"
#include "autostream_command_slot.h"
#include "autostream_wake.h"

#include <string>
#include "autostream_test_hooks.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <thread>
#include <vector>

// A "frame" throughout this file is one interleaved stereo sample pair; a
// block is block_frames() frames, i.e. block_frames()*2 floats.

// The output stream is treated as freshly started -- re-primed with a
// cold-start prefill, and the previous stream ended -- once it has gone this
// long without a write. Below this, a transition (a crossfade, an input
// switch) just keeps writing block by block; the pipe and OwnTone's own
// buffer are still warm.
constexpr double kOutputColdStartSeconds = 1.0;

inline bool output_gap_is_cold(double last_write_time, double now)
{
    return last_write_time <= 0.0 || now - last_write_time > kOutputColdStartSeconds;
}

// One live source per monitor input, in input order, then Replay. Replay is
// always last so the live sources are exactly [0, kLiveSourceCount).
enum class OutputSource
{
    Live1  = 0,
    Live2  = 1,
    Live3  = 2,
    Replay = 3,
    Count  = 4,
};

constexpr size_t kLiveSourceCount = static_cast<size_t>(OutputSource::Replay);
static_assert(static_cast<size_t>(OutputSource::Replay) + 1 == static_cast<size_t>(OutputSource::Count),
              "Replay must be the last source so the live sources are the ones before it");

// The live source for a 1-based input index. An index outside the live
// range maps to Live1, as an unknown input always has.
inline OutputSource live_source_for_input(int input_index)
{
    if (input_index < 1 || static_cast<size_t>(input_index) > kLiveSourceCount)
        return OutputSource::Live1;
    return static_cast<OutputSource>(input_index - 1);
}

// The name a source goes by in log lines and the status JSON.
inline const char* source_name(OutputSource s)
{
    switch (s)
    {
    case OutputSource::Live1:  return "live1";
    case OutputSource::Live2:  return "live2";
    case OutputSource::Live3:  return "live3";
    case OutputSource::Replay: return "replay";
    case OutputSource::Count:  break;
    }
    return "unknown";
}

// =============================================================================
// The live-clocked wait
//
// While a live source clocks the stage, each block waits for that source's
// ring to hold a block plus a cushion (kLiveCushionBlocks), for up to two
// block periods. The cushion absorbs a late push or a late wake of the
// output thread: a push about 100 ms late, or an output wake late by any
// amount the ring can hold, costs no padding. How the wait ended decides
// both whether the block is short and what happens to the clock source's
// pad debt (OutputMixer::mix_block()):
//
//   Wait         below the threshold and the deadline not passed: poll on
//   Ready        reached the threshold in time: pay any debt back
//   LateTake     reached the threshold, but only after the deadline (a late
//                push or a late output wake): pay any debt back
//   CushionTake  deadline passed with at least a block but less than the
//                threshold: take the block from the cushion; no burst came,
//                so any debt is forgiven
//   Timeout      deadline passed with less than a block: pad, and add the
//                shortfall to the debt
// =============================================================================

constexpr size_t kLiveCushionBlocks = 2;

// The live-clocked wait sleeps on the producer's wake (OutputMixer::
// arm_live_wake()), never longer than this at a time, so a wake lost in a
// race delays a block by at most this much (well inside the cushion).
constexpr std::chrono::milliseconds kLiveWakePoll{10};

enum class LiveWait
{
    Wait,
    Ready,
    LateTake,
    CushionTake,
    Timeout,
};

inline LiveWait live_wait_outcome(size_t available, size_t block_frames, size_t threshold,
                                  bool deadline_passed)
{
    if (available >= threshold)
        return deadline_passed ? LiveWait::LateTake : LiveWait::Ready;
    if (!deadline_passed)
        return LiveWait::Wait;
    return available >= block_frames ? LiveWait::CushionTake : LiveWait::Timeout;
}

// What mix_block() needs to settle the clock source's pad debt: which source
// clocked the block, how its wait ended, and how much of its ring to keep
// when paying back (the threshold the wait used).
struct LiveTake
{
    size_t   clock;
    LiveWait outcome;
    size_t   keep_frames;
};

// =============================================================================
// OutputMixer
//
// One SPSC ring per source, each fed by its own producer thread and
// drained only by mix_block() on the output thread. Gain state per source is
// a linear ramp: a current gain, a target, and a per-frame step, advanced
// only inside mix_block().
//
// A source that is not active is neither read nor summed and costs nothing.
// An active source whose gain and target are both exactly zero is still
// read every block, so its ring never drifts ahead of the stream, but needs
// no special case to keep it out of the sum: multiplying by a gain of
// exactly zero already contributes nothing.
//
// Thread model: push() is called by a source's own producer thread and only
// ever touches that source's ring and a per-source atomic -- no lock, and it
// never blocks. activate()/set_gain()/deactivate() and the read-only control
// queries take a single mutex, which mix_block() also takes -- once at the
// start of a block to copy the control state it needs, and once at the end
// to write the advanced state back -- but never while touching a ring or a
// sample, so the mixing loop itself is always lock-free.
//
// activate()/deactivate() reset the source's ring, which (like SpscRing's
// own reset()) is only safe when mix_block() is not concurrently reading
// that same ring. The intended caller sequences a source's session-boundary
// calls so this holds -- a source is never deactivated while its block is
// still being mixed.
// =============================================================================

class OutputMixer
{
public:
    OutputMixer(int rate_hz, size_t block_frames);

    int    rate_hz()      const { return _rate_hz; }
    size_t block_frames() const { return _block_frames; }

    // Producer side: one producer thread per source. Copies up to `frames`
    // interleaved stereo frames into that source's ring and returns how
    // many were actually accepted; the remainder are dropped and counted.
    // Returns 0 without touching the ring when the source is not active.
    // Never blocks, never takes a lock.
    size_t push(OutputSource s, const float* interleaved, size_t frames);

    // ---- Control: safe to call from any thread ----------------------------

    // Marks the source active, discards anything left in its ring, and sets
    // its gain to initial_gain, ramping linearly to a target of 1.0 over
    // ramp_to_one_seconds (0 = jump to 1.0 immediately).
    void activate(OutputSource s, float initial_gain, double ramp_to_one_seconds);

    // Re-targets an already-active source, ramping linearly from its
    // CURRENT gain to target over ramp_seconds (0 = jump immediately).
    // No-op if the source is not active.
    void set_gain(OutputSource s, float target, double ramp_seconds);

    // Marks the source inactive. The ring is reset by the next activate().
    void deactivate(OutputSource s);

    bool is_active(OutputSource s) const;

    // True once the source's gain and target have both reached exactly
    // zero -- either because it is deliberately sitting there (see the
    // class note above) or because a set_gain() ramp to zero has completed,
    // in which case mix_block() has already made it inactive. In the
    // latter case this keeps reporting true until the source is
    // deactivate()'d or activate()'d again, so a producer polling this
    // after starting a fade-out cannot miss the block where it completed.
    bool gain_is_zero(OutputSource s) const;

    // True while the source is active and its gain is being held at exactly
    // zero with no ramp toward anything else (target == 0 too) -- i.e. it is
    // deliberately silent right now, as opposed to gain_is_zero()'s broader
    // "reached zero, possibly via a completed fade-out" sense. Used to ask
    // "is this source currently muted" without caring how it got there.
    bool is_muted(OutputSource s) const;

    // ---- Consumer side: the output thread only -----------------------------

    bool any_active() const;

    // The index of the lowest-numbered active live source (Live1 before
    // Live2 before Live3); -1 if no live source is active. Replay never
    // clocks the stage. Relies on a live source being active only while its
    // input's process thread runs to feed it: that thread deactivates its
    // source on the way out (InputChannel::process_thread_func), so a dead
    // or stopped input can never hold the clock.
    int live_clock_source() const;

    // Frames currently sitting in a source's ring.
    size_t available(OutputSource s) const;

    // Blocks until any_active() becomes true or the timeout elapses. Woken
    // by activate().
    void wait_for_activity(std::chrono::milliseconds timeout);

    // Ends a wait_for_activity() early, with no source active: the output
    // thread has a command to apply (OutputStage::post()). Any thread.
    void wake_waiter();

    // The live-clocked wait (the output thread): arm a wake for when source
    // `s` holds `threshold_frames`, read the sequence, check the ring, and
    // only then wait for the sequence to move (or the deadline). push() on
    // that source notifies once the ring reaches the threshold, so the wait
    // ends as the audio arrives instead of polling for it. A wake missed in
    // a race costs at most the deadline the caller chose.
    void     arm_live_wake(OutputSource s, size_t threshold_frames);
    void     disarm_live_wake() { _wake_threshold.store(0, std::memory_order_relaxed); }
    uint32_t live_wake_seq() const { return _live_wake.seq(); }
    void     wait_live(uint32_t seen, std::chrono::steady_clock::time_point deadline)
    {
        _live_wake.wait_until(seen, deadline);
    }

    // Fills exactly block_frames() frames (interleaved stereo) at
    // out_interleaved: reads one block from every active source's ring
    // (padding and counting an underrun when a source is short, except in
    // its first two blocks after activate()), advances each source's gain
    // linearly across the block, and sums gain * samples into the output.
    // A source whose ramp to a target of zero completes during this call is
    // left inactive, so gain_is_zero() keeps reporting it once this call
    // returns.
    //
    // With `take`, the block is a live-clocked one and the clock source's
    // pad debt is settled by how its wait ended (see LiveWait): the frames
    // it was padded with are skipped from the head of its ring when the late
    // audio arrives (Ready, LateTake), forgiven when it never does
    // (CushionTake), and added to on a Timeout. Only the clock source keeps a
    // debt: a pad on any other source does not lengthen the stream.
    void mix_block(float* out_interleaved, const LiveTake* take = nullptr);

    static constexpr size_t kNumSources = static_cast<size_t>(OutputSource::Count);

    struct Counters
    {
        uint64_t underrun_frames[kNumSources]{};
        uint64_t dropped_frames[kNumSources]{};
        uint64_t repaid_frames[kNumSources]{};     // late audio skipped after its pad
        uint64_t forgiven_frames[kNumSources]{};   // pads whose audio never came
    };
    Counters counters() const;

private:
    struct SourceControl
    {
        bool  active                = false;
        float gain                  = 0.0f;
        float target                = 0.0f;
        float step_per_frame        = 0.0f;

        // Frames left until gain must land exactly on target, decremented
        // once per frame in mix_block(). 0 means no ramp is in flight (gain
        // already equals target). Kept alongside step_per_frame so the ramp
        // is guaranteed to reach target bit-exactly at the frame it was
        // asked to, regardless of float accumulation error in the running
        // gain over a long ramp -- gain_is_zero()'s equality test relies on
        // this.
        int   ramp_frames_remaining = 0;

        bool  faded_out             = false;
        int   blocks_since_activate = 0;

        // Frames padded into the stream for this source while it clocked
        // the stage, not yet paid back or forgiven.
        size_t pad_debt             = 0;

        // Bumped by every command that changes the gain (activate,
        // set_gain, deactivate) and by every change of the source's life
        // (activate, deactivate). mix_block() writes its results back only
        // over what no command changed since its snapshot: see
        // decide_write_back(). Kept across deactivate().
        uint32_t gain_gen           = 0;
        uint32_t life_gen           = 0;

        // Set by activate(): the ring's write position then. The output
        // thread, the ring's consumer, discards everything before it at its
        // next block; nothing else touches the read position.
        size_t flush_to             = 0;
        bool   flush_pending        = false;
    };

    static size_t index_of(OutputSource s) { return static_cast<size_t>(s); }
    static size_t round_up_pow2(size_t v);

    int    _rate_hz;
    size_t _block_frames;
    size_t _ring_capacity_samples;

    // Priority inheritance: the output thread (SCHED_FIFO) takes this every
    // block, and control and process threads take it for a few field writes.
    mutable PiMutex             _mutex;
    std::condition_variable_any _cv;
    bool                        _wake_waiter = false;   // under _mutex: see wake_waiter()

    // The live-clocked wait's wake (arm_live_wake()). Threshold 0: nobody
    // is waiting, and push() does nothing more than load it.
    WakeWord            _live_wake;
    std::atomic<size_t> _wake_threshold{0};
    std::atomic<int>    _wake_source{-1};

    SourceControl _control[kNumSources];

    // Mirrors _control[i].active under _mutex, but is also read by push()
    // without taking it -- push() is the one call on this class that must
    // never lock, and all it needs from this is "may I touch the ring".
    std::atomic<bool> _push_active[kNumSources]{};

    std::atomic<uint64_t> _underrun_frames[kNumSources]{};
    std::atomic<uint64_t> _dropped_frames[kNumSources]{};
    std::atomic<uint64_t> _repaid_frames[kNumSources]{};
    std::atomic<uint64_t> _forgiven_frames[kNumSources]{};

    SpscRing<float> _rings[kNumSources];

    // Per-source scratch for mix_block()'s ring read, sized once so the hot
    // path never allocates.
    std::vector<float> _scratch[kNumSources];
};

inline size_t OutputMixer::round_up_pow2(size_t v)
{
    size_t p = 1;
    while (p < v)
        p <<= 1;
    return p;
}

inline OutputMixer::OutputMixer(int rate_hz, size_t block_frames)
    : _rate_hz(rate_hz)
    , _block_frames(block_frames)
    , _ring_capacity_samples(round_up_pow2(static_cast<size_t>(static_cast<double>(rate_hz) * 2.0 * 0.5)))
{
    // SpscRing::reset(capacity) zero-fills its backing store and therefore
    // touches every page of each ring; nothing further is needed here for
    // that.
    for (size_t i = 0; i < kNumSources; ++i)
    {
        _rings[i].reset(_ring_capacity_samples);
        _scratch[i].assign(_block_frames * 2, 0.0f);
    }
}

inline size_t OutputMixer::push(OutputSource s, const float* interleaved, size_t frames)
{
    size_t i = index_of(s);
    if (!_push_active[i].load(std::memory_order_acquire))
        return 0;

    SpscRing<float>& ring = _rings[i];
    size_t avail_frames = ring.write_available() / 2;
    size_t accepted      = std::min(frames, avail_frames);

    if (accepted > 0)
        ring.write(interleaved, accepted * 2);

    // The output thread is waiting for this source to reach a threshold:
    // wake it once it has.
    const size_t threshold = _wake_threshold.load(std::memory_order_seq_cst);
    if (threshold != 0 && _wake_source.load(std::memory_order_relaxed) == static_cast<int>(i)
        && ring.read_available() / 2 >= threshold)
        _live_wake.notify();

    size_t dropped = frames - accepted;
    if (dropped > 0)
        _dropped_frames[i].fetch_add(dropped, std::memory_order_relaxed);

    return accepted;
}

inline void OutputMixer::activate(OutputSource s, float initial_gain, double ramp_to_one_seconds)
{
    size_t i = index_of(s);
    std::lock_guard<PiMutex> lock(_mutex);

    SourceControl& c = _control[i];
    // Audio pushed before this point is stale; the consumer drops it (see
    // SourceControl::flush_to). A producer may already be pushing.
    c.flush_to              = _rings[i].write_position();
    c.flush_pending         = true;
    ++c.gain_gen;
    ++c.life_gen;
    c.active                = true;
    c.gain                  = initial_gain;
    c.target                = 1.0f;
    c.faded_out             = false;
    c.blocks_since_activate = 0;
    c.pad_debt              = 0;

    if (ramp_to_one_seconds <= 0.0)
    {
        c.gain                  = c.target;
        c.step_per_frame        = 0.0f;
        c.ramp_frames_remaining = 0;
    }
    else
    {
        long long total_frames = std::llround(ramp_to_one_seconds * static_cast<double>(_rate_hz));
        if (total_frames <= 0)
            total_frames = 1;
        c.step_per_frame = static_cast<float>(
            (static_cast<double>(c.target) - static_cast<double>(initial_gain)) / static_cast<double>(total_frames));
        c.ramp_frames_remaining = static_cast<int>(total_frames);
    }

    _push_active[i].store(true, std::memory_order_release);
    _cv.notify_all();
}

inline void OutputMixer::set_gain(OutputSource s, float target, double ramp_seconds)
{
    size_t i = index_of(s);
    std::lock_guard<PiMutex> lock(_mutex);

    SourceControl& c = _control[i];
    if (!c.active)
        return;

    ++c.gain_gen;
    c.target = target;

    if (ramp_seconds <= 0.0)
    {
        c.gain                  = target;
        c.step_per_frame        = 0.0f;
        c.ramp_frames_remaining = 0;
    }
    else
    {
        long long total_frames = std::llround(ramp_seconds * static_cast<double>(_rate_hz));
        if (total_frames <= 0)
            total_frames = 1;
        c.step_per_frame = static_cast<float>(
            (static_cast<double>(target) - static_cast<double>(c.gain)) / static_cast<double>(total_frames));
        c.ramp_frames_remaining = static_cast<int>(total_frames);
    }
}

inline void OutputMixer::deactivate(OutputSource s)
{
    size_t i = index_of(s);
    std::lock_guard<PiMutex> lock(_mutex);

    const SourceControl old = _control[i];
    _control[i] = SourceControl{};
    _control[i].gain_gen = old.gain_gen + 1;
    _control[i].life_gen = old.life_gen + 1;
    _push_active[i].store(false, std::memory_order_release);
    // The ring is left alone: a producer may be inside push() on its own
    // thread. The consumer stops reading an inactive source, and the next
    // activate() marks what it holds as stale for the consumer to drop.
}

inline bool OutputMixer::is_active(OutputSource s) const
{
    std::lock_guard<PiMutex> lock(_mutex);
    return _control[index_of(s)].active;
}

inline bool OutputMixer::gain_is_zero(OutputSource s) const
{
    std::lock_guard<PiMutex> lock(_mutex);
    const SourceControl& c = _control[index_of(s)];
    return c.faded_out || (c.active && c.gain == 0.0f && c.target == 0.0f);
}

inline bool OutputMixer::is_muted(OutputSource s) const
{
    std::lock_guard<PiMutex> lock(_mutex);
    const SourceControl& c = _control[index_of(s)];
    return c.active && c.gain == 0.0f && c.target == 0.0f;
}

inline bool OutputMixer::any_active() const
{
    std::lock_guard<PiMutex> lock(_mutex);
    for (size_t i = 0; i < kNumSources; ++i)
        if (_control[i].active)
            return true;
    return false;
}

inline int OutputMixer::live_clock_source() const
{
    std::lock_guard<PiMutex> lock(_mutex);
    for (size_t i = 0; i < kLiveSourceCount; ++i)
        if (_control[i].active)
            return static_cast<int>(i);
    return -1;
}

inline size_t OutputMixer::available(OutputSource s) const
{
    // The ring's own atomics make this safe without _mutex.
    return _rings[index_of(s)].read_available() / 2;
}

inline void OutputMixer::wait_for_activity(std::chrono::milliseconds timeout)
{
    std::unique_lock<PiMutex> lock(_mutex);
    _cv.wait_for(lock, timeout, [this]()
    {
        if (_wake_waiter)
            return true;
        for (size_t i = 0; i < kNumSources; ++i)
            if (_control[i].active)
                return true;
        return false;
    });
    _wake_waiter = false;
}

inline void OutputMixer::arm_live_wake(OutputSource s, size_t threshold_frames)
{
    _wake_source.store(static_cast<int>(index_of(s)), std::memory_order_relaxed);
    _wake_threshold.store(threshold_frames, std::memory_order_seq_cst);
}

inline void OutputMixer::wake_waiter()
{
    {
        std::lock_guard<PiMutex> lock(_mutex);
        _wake_waiter = true;
    }
    _cv.notify_all();
}

inline OutputMixer::Counters OutputMixer::counters() const
{
    Counters c;
    for (size_t i = 0; i < kNumSources; ++i)
    {
        c.underrun_frames[i] = _underrun_frames[i].load(std::memory_order_relaxed);
        c.dropped_frames[i]  = _dropped_frames[i].load(std::memory_order_relaxed);
        c.repaid_frames[i]   = _repaid_frames[i].load(std::memory_order_relaxed);
        c.forgiven_frames[i] = _forgiven_frames[i].load(std::memory_order_relaxed);
    }
    return c;
}

// What mix_block() may write back for a source, given whether a command
// changed its gain (activate, set_gain, deactivate) or its life (activate,
// deactivate) while the block was mixed without the lock:
//
//   gain same, life same   everything: gain and ramp, block count and pad
//                          debt, and the source going inactive at a fade's end
//   gain new,  life same   the block count and pad debt only: the command's
//                          new target and ramp stand (starting one block
//                          behind where the mix got to: a 1.3% step on the
//                          1.5 s takeover), and a fade that ended in this
//                          block does not deactivate a source just told to
//                          do something else
//   life new               nothing: activate() or deactivate() reset it all
//   (gain same, life new cannot happen: a life change bumps the gain too)
struct WriteBack
{
    bool gain;
    bool meta;
    bool fade_end;
};

inline WriteBack decide_write_back(bool gain_unchanged, bool life_unchanged)
{
    if (!life_unchanged)
        return {false, false, false};
    if (!gain_unchanged)
        return {false, true, false};
    return {true, true, true};
}

inline void OutputMixer::mix_block(float* out, const LiveTake* take)
{
    struct Snapshot
    {
        bool   active;
        float  gain;
        float  target;
        float  step;
        int      ramp_frames_remaining;
        int      blocks;
        size_t   pad_debt;
        uint32_t gain_gen;
        uint32_t life_gen;
        bool     flush;
        size_t   flush_to;
    };
    Snapshot snap[kNumSources];

    {
        std::lock_guard<PiMutex> lock(_mutex);
        for (size_t i = 0; i < kNumSources; ++i)
        {
            SourceControl& c = _control[i];
            snap[i] = { c.active, c.gain, c.target, c.step_per_frame,
                        c.ramp_frames_remaining, c.blocks_since_activate, c.pad_debt,
                        c.gain_gen, c.life_gen, c.flush_pending && c.active, c.flush_to };
            if (snap[i].flush)
                c.flush_pending = false;
        }
    }

    test_pause(TestPoint::MixAfterSnapshot);

    // The clock source is the first active live source in this snapshot. The
    // take's outcome applies only if it names that same source: a switch
    // between the caller's wait and this snapshot settles nothing.
    size_t clock = kNumSources;
    for (size_t i = 0; i < kLiveSourceCount && clock == kNumSources; ++i)
        if (snap[i].active)
            clock = i;
    const bool settle = take != nullptr && take->clock == clock;

    std::fill(out, out + _block_frames * 2, 0.0f);

    bool   now_inactive[kNumSources]  = {};
    bool   now_faded_out[kNumSources] = {};
    float  final_gain[kNumSources];
    float  final_step[kNumSources];
    int    final_ramp_remaining[kNumSources];
    int    final_blocks[kNumSources];
    size_t final_debt[kNumSources]    = {};

    for (size_t i = 0; i < kNumSources; ++i)
    {
        final_gain[i]           = snap[i].gain;
        final_step[i]           = snap[i].step;
        final_ramp_remaining[i] = snap[i].ramp_frames_remaining;
        final_blocks[i]         = snap[i].blocks;

        if (!snap[i].active)
            continue;

        // The consumer side of activate(): drop what was pushed before it.
        if (snap[i].flush)
            _rings[i].skip_to(snap[i].flush_to);

        const bool is_clock = settle && i == clock;
        if (is_clock && snap[i].pad_debt > 0)
        {
            if (take->outcome == LiveWait::Ready || take->outcome == LiveWait::LateTake)
            {
                // The late audio arrived: skip what its pad already stood in
                // for, once, keeping the cushion. Whatever cannot be skipped
                // is left in the stream.
                size_t avail = _rings[i].read_available() / 2;
                size_t skip  = avail > take->keep_frames
                    ? std::min(snap[i].pad_debt, avail - take->keep_frames) : 0;
                if (skip > 0)
                {
                    _rings[i].skip(skip * 2);
                    _repaid_frames[i].fetch_add(skip, std::memory_order_relaxed);
                }
                if (snap[i].pad_debt > skip)
                    _forgiven_frames[i].fetch_add(snap[i].pad_debt - skip, std::memory_order_relaxed);
            }
            else if (take->outcome == LiveWait::CushionTake)
            {
                // No burst came: the pad stood in for audio that is not
                // coming.
                _forgiven_frames[i].fetch_add(snap[i].pad_debt, std::memory_order_relaxed);
            }
            else
            {
                final_debt[i] = snap[i].pad_debt;
            }
        }

        float* scratch = _scratch[i].data();
        size_t avail_frames = _rings[i].read_available() / 2;
        size_t to_read       = std::min(_block_frames, avail_frames);

        if (to_read > 0)
            _rings[i].read(scratch, to_read * 2);

        if (to_read < _block_frames)
        {
            size_t shortfall = _block_frames - to_read;
            std::fill(scratch + to_read * 2, scratch + _block_frames * 2, 0.0f);
            // The first two blocks after activate() are exempt: a short
            // ring right after a session starts is normal, not a stall.
            if (snap[i].blocks >= 2)
            {
                _underrun_frames[i].fetch_add(shortfall, std::memory_order_relaxed);
                if (is_clock)
                    final_debt[i] += shortfall;
            }
        }

        if (snap[i].blocks < 2)
            final_blocks[i] = snap[i].blocks + 1;

        float       g           = snap[i].gain;
        float       step        = snap[i].step;
        const float target      = snap[i].target;
        int         frames_left = snap[i].ramp_frames_remaining;
        const bool  was_ramping = (frames_left > 0);

        for (size_t f = 0; f < _block_frames; ++f)
        {
            out[f * 2]     += scratch[f * 2]     * g;
            out[f * 2 + 1] += scratch[f * 2 + 1] * g;

            if (frames_left > 0)
            {
                --frames_left;
                if (frames_left == 0)
                {
                    // Land exactly on target on the ramp's last frame,
                    // regardless of any float drift accumulated in g.
                    g    = target;
                    step = 0.0f;
                }
                else
                {
                    g += step;
                }
            }
        }

        final_gain[i]           = g;
        final_step[i]           = step;
        final_ramp_remaining[i] = frames_left;

        if (was_ramping && frames_left == 0 && target == 0.0f)
        {
            now_inactive[i]  = true;
            now_faded_out[i] = true;
        }
    }

    {
        std::lock_guard<PiMutex> lock(_mutex);
        for (size_t i = 0; i < kNumSources; ++i)
        {
            if (!snap[i].active)
                continue;

            SourceControl& c = _control[i];
            const WriteBack wb = decide_write_back(c.gain_gen == snap[i].gain_gen,
                                                   c.life_gen == snap[i].life_gen);
            if (wb.gain)
            {
                c.gain                  = final_gain[i];
                c.step_per_frame        = final_step[i];
                c.ramp_frames_remaining = final_ramp_remaining[i];
            }
            if (wb.meta)
            {
                c.blocks_since_activate = final_blocks[i];
                c.pad_debt              = final_debt[i];
            }
            if (wb.fade_end && now_inactive[i])
            {
                c.active = false;
                _push_active[i].store(false, std::memory_order_release);
            }
            if (wb.fade_end && now_faded_out[i])
                c.faded_out = true;
        }
    }
}


// =============================================================================
// OutputThreadStats
//
// Cumulative timing and loss counters for the output thread, kept apart
// from OutputStage so they build and test without the stage's ALSA and
// libsamplerate link. Every record_*() call is made by the output thread
// only; counters() is read from the control thread with relaxed loads and
// no lock. The maxima are load, compare, store, which is safe with a
// single writer.
// =============================================================================

class OutputThreadStats
{
public:
    struct Counters
    {
        uint64_t sched_late_max_us     = 0;   // timer-paced only: the latest wake past its deadline
        uint64_t live_wait_timeouts    = 0;   // live-clocked polls that gave up and padded the block
        uint64_t live_late_takes       = 0;   // live blocks taken whole, but only after the deadline
        uint64_t live_cushion_takes    = 0;   // live blocks taken from the cushion: no pad
        uint64_t live_wake_late_max_us = 0;   // live-clocked: the latest wake past the poll deadline
        uint64_t prefill_dropped_bytes = 0;   // partial cold-start prefill discarded at idle
    };

    void record_late(double seconds)
    {
        long long n  = std::llround(seconds * 1e6);
        uint64_t  us = n > 0 ? static_cast<uint64_t>(n) : 0;
        if (us > _sched_late_max_us.load(std::memory_order_relaxed))
            _sched_late_max_us.store(us, std::memory_order_relaxed);
    }

    void record_live_wait_timeout()
    {
        _live_wait_timeouts.fetch_add(1, std::memory_order_relaxed);
    }

    // A live-clocked wait that ended after its deadline: how it ended (a late
    // take or a cushion take; a timeout is record_live_wait_timeout()) and how
    // far past the deadline the output thread looked.
    void record_live_late(LiveWait outcome, std::chrono::steady_clock::duration past)
    {
        if (outcome == LiveWait::LateTake)
            _live_late_takes.fetch_add(1, std::memory_order_relaxed);
        else if (outcome == LiveWait::CushionTake)
            _live_cushion_takes.fetch_add(1, std::memory_order_relaxed);
        auto     n  = std::chrono::duration_cast<std::chrono::microseconds>(past).count();
        uint64_t us = n > 0 ? static_cast<uint64_t>(n) : 0;
        if (us > _live_wake_late_max_us.load(std::memory_order_relaxed))
            _live_wake_late_max_us.store(us, std::memory_order_relaxed);
    }

    void record_prefill_dropped(size_t bytes)
    {
        _prefill_dropped_bytes.fetch_add(static_cast<uint64_t>(bytes), std::memory_order_relaxed);
    }

    Counters counters() const
    {
        Counters c;
        c.sched_late_max_us     = _sched_late_max_us.load(std::memory_order_relaxed);
        c.live_wait_timeouts    = _live_wait_timeouts.load(std::memory_order_relaxed);
        c.live_late_takes       = _live_late_takes.load(std::memory_order_relaxed);
        c.live_cushion_takes    = _live_cushion_takes.load(std::memory_order_relaxed);
        c.live_wake_late_max_us = _live_wake_late_max_us.load(std::memory_order_relaxed);
        c.prefill_dropped_bytes = _prefill_dropped_bytes.load(std::memory_order_relaxed);
        return c;
    }

private:
    std::atomic<uint64_t> _sched_late_max_us{0};
    std::atomic<uint64_t> _live_wait_timeouts{0};
    std::atomic<uint64_t> _live_late_takes{0};
    std::atomic<uint64_t> _live_cushion_takes{0};
    std::atomic<uint64_t> _live_wake_late_max_us{0};
    std::atomic<uint64_t> _prefill_dropped_bytes{0};
};


// =============================================================================
// OutputStage
//
// Runs OutputMixer on one thread: paces each block, applies the shared
// output processor, converts to the wire format, feeds the engineering
// dump tap, and writes the FIFO -- including the cold-start prefill that
// only ever applies after the stream has been genuinely idle.
//
// Implemented in autostream_output_stage.cpp, which links ALSA and
// libsamplerate; this declaration only needs to know the referenced types
// exist, so this header stays free of both.
// =============================================================================

class FifoWriter;
class OutputProcessor;
class OutputDumpWriter;

// A change to state the output thread owns (the FIFO writer, the output
// processor's auto-trim), applied by that thread between blocks; see
// OutputStage::post().
struct OutputCommand
{
    enum class Kind : uint8_t { SetFifoPath, TakeAutoTrim };
    Kind        kind = Kind::SetFifoPath;
    std::string path;                     // SetFifoPath: the new path in, the old one back
    float       previous_trim_db = 0.0f;  // TakeAutoTrim: the trim it took
    std::atomic<bool> done{false};
};

class OutputStage
{
public:
    OutputStage(OutputMixer& mixer, FifoWriter& writer,
                OutputProcessor& processor, OutputDumpWriter& dump);
    ~OutputStage();

    OutputStage(const OutputStage&)            = delete;
    OutputStage& operator=(const OutputStage&) = delete;

    // Spawns the thread. A second call before stop() is a no-op.
    void start();

    // Sets the stop flag and joins the thread. Idempotent: safe to call
    // more than once, or when the thread was never started.
    void stop();

    // The output thread's own timing and loss counters. Relaxed loads only;
    // safe from any thread.
    OutputThreadStats::Counters counters() const { return _stats.counters(); }

    // Control threads: has the output thread apply `cmd` between blocks and
    // waits for it (at most one block, or the wake from idle; bounded at
    // 1 s). Before start() or after stop() there is no output thread, so it
    // is applied here. True once applied. The output thread owns the FIFO
    // writer and the output processor's trim; nothing else changes them
    // while it runs, so it takes no lock a control thread holds.
    bool post(OutputCommand& cmd);

private:
    void thread_func();
    void apply_command(OutputCommand& cmd);
    void run_pending_command();

    OutputMixer&      _mixer;
    FifoWriter&       _writer;
    OutputProcessor&  _processor;
    OutputDumpWriter& _dump;
    CommandSlot<OutputCommand> _commands;

    std::thread       _thread;
    std::atomic<bool> _running{false};
    std::atomic<bool> _stop_requested{false};

    OutputThreadStats _stats;
};
