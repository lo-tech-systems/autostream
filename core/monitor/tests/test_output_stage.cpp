// =============================================================================
// test_output_stage.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Header-only unit tests for OutputMixer (autostream_output_stage.h). Does
// not touch OutputStage itself, which links ALSA and libsamplerate -- these
// tests build and run against the mixer alone, with no such dependency.
//
// Build (on Linux, from repo root):
//   g++ -std=c++17 -O2 -Wall -Wextra -I core/monitor
//       core/monitor/tests/test_output_stage.cpp
//       -o /tmp/test_output_stage && /tmp/test_output_stage
// =============================================================================

// The mid-mix tests pause the mixer at a named point, whichever build runs
// them.
#ifndef AUTOSTREAM_TEST_HOOKS
#define AUTOSTREAM_TEST_HOOKS
#endif

#include "autostream_output_stage.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

// ---------------------------------------------------------------------------
// Minimal assertion harness (same shape as test_monitor_memory.cpp)
// ---------------------------------------------------------------------------

static int g_tests  = 0;
static int g_failed = 0;

#define CHECK(cond, msg) do { \
    ++g_tests; \
    if (!(cond)) { \
        ++g_failed; \
        std::fprintf(stderr, "FAIL [%s:%d] %s — %s\n", \
                     __FILE__, __LINE__, #cond, (msg)); \
    } \
} while (0)

namespace
{
    constexpr int    kRate        = 48000;
    constexpr size_t kBlockFrames = 960;   // 20 ms at 48 kHz
}

// ---------------------------------------------------------------------------
// (1) One active source at gain 1: pass-through is byte-exact.
// ---------------------------------------------------------------------------

static void test_pass_through_gain_one()
{
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Live1, 1.0f, 0.0);   // ramp 0 -> gain jumps to 1 immediately

    std::vector<float> in(kBlockFrames * 2);
    for (size_t i = 0; i < in.size(); ++i)
        in[i] = static_cast<float>(i % 200) / 400.0f - 0.25f;   // an arbitrary, non-trivial pattern

    size_t accepted = mixer.push(OutputSource::Live1, in.data(), kBlockFrames);
    CHECK(accepted == kBlockFrames, "push() accepts a full block into an empty ring");

    std::vector<float> out(kBlockFrames * 2, -1.0f);
    mixer.mix_block(out.data());

    CHECK(std::memcmp(out.data(), in.data(), in.size() * sizeof(float)) == 0,
          "a single active source at gain 1 passes samples through byte-exact");
}

// ---------------------------------------------------------------------------
// (2) An inactive source: push() is rejected, and it contributes nothing.
// ---------------------------------------------------------------------------

static void test_inactive_source_push_rejected()
{
    OutputMixer mixer(kRate, kBlockFrames);

    std::vector<float> in(kBlockFrames * 2, 0.7f);
    size_t accepted = mixer.push(OutputSource::Live2, in.data(), kBlockFrames);
    CHECK(accepted == 0, "push() returns 0 for a source that has never been activated");
    CHECK(mixer.available(OutputSource::Live2) == 0,
          "a rejected push leaves the inactive source's ring empty");

    // Activate a different source so mix_block() has something to do, and
    // confirm the still-inactive one adds nothing.
    mixer.activate(OutputSource::Live1, 1.0f, 0.0);
    std::vector<float> live1_in(kBlockFrames * 2, 0.3f);
    mixer.push(OutputSource::Live1, live1_in.data(), kBlockFrames);

    std::vector<float> out(kBlockFrames * 2, -1.0f);
    mixer.mix_block(out.data());

    bool all_from_live1 = std::all_of(out.begin(), out.end(),
                                       [](float v) { return v == 0.3f; });
    CHECK(all_from_live1, "an inactive source contributes nothing even if a push into it was attempted");
}

// ---------------------------------------------------------------------------
// (3) A 1.5 s crossfade between two sources.
// ---------------------------------------------------------------------------

static constexpr double kCrossfadeSeconds = 1.5;
static const size_t     kCrossfadeFrames  = static_cast<size_t>(kCrossfadeSeconds * kRate);   // 72000
static const size_t     kCrossfadeBlocks  = kCrossfadeFrames / kBlockFrames;                   // 75
static const size_t     kMiddleBlock      = kCrossfadeBlocks / 2;                              // 37

// A ramping down from full gain to silence, and B ramping up from silence
// to full gain, fed with equal constant input: the sum must stay constant
// on every single frame of every block.
static void test_crossfade_sum_stays_constant_and_final_state()
{
    OutputMixer mixer(kRate, kBlockFrames);

    mixer.activate(OutputSource::Live1, 1.0f, 0.0);                  // A: full gain immediately
    mixer.activate(OutputSource::Live2, 0.0f, kCrossfadeSeconds);    // B: starts at 0, superseded below
    mixer.set_gain(OutputSource::Live2, 1.0f, kCrossfadeSeconds);    // B ramps 0 -> 1
    mixer.set_gain(OutputSource::Live1, 0.0f, kCrossfadeSeconds);    // A ramps 1 -> 0, same window

    std::vector<float> block_in(kBlockFrames * 2, 0.5f);
    std::vector<float> out(kBlockFrames * 2);

    for (size_t b = 0; b < kCrossfadeBlocks; ++b)
    {
        mixer.push(OutputSource::Live1, block_in.data(), kBlockFrames);
        mixer.push(OutputSource::Live2, block_in.data(), kBlockFrames);
        mixer.mix_block(out.data());

        for (float v : out)
            CHECK(std::fabs(v - 0.5f) < 1e-4f, "the crossfade sum stays 0.5 on every frame");
    }

    CHECK(!mixer.is_active(OutputSource::Live1), "A is inactive once its 1.5 s fade-out completes");
    CHECK(mixer.gain_is_zero(OutputSource::Live1), "A reports gain_is_zero once its fade-out completes");
    CHECK(mixer.is_active(OutputSource::Live2), "B is still active at the end of the crossfade");
}

// DVR live mute: ramp 0 must keep the source active (it clocks the
// output stage while muted); a ramped fade to zero deactivates it.
static void test_instant_mute_keeps_source_active()
{
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Live1, 1.0f, 0.0);
    mixer.set_gain(OutputSource::Live1, 0.0f, 0.0);
    std::vector<float> block_in(kBlockFrames * 2, 0.5f);
    std::vector<float> out(kBlockFrames * 2);
    for (int b = 0; b < 5; ++b)
    {
        mixer.push(OutputSource::Live1, block_in.data(), kBlockFrames);
        mixer.mix_block(out.data());
    }
    CHECK(mixer.is_active(OutputSource::Live1), "instant mute keeps live source active");
    CHECK(mixer.is_muted(OutputSource::Live1), "instant mute reports muted");
    CHECK(mixer.live_clock_source() == 0, "muted live source still clocks");
}

// Isolate A's own ramp (feeding it alone) to check it is linear and that it
// ends inactive with gain_is_zero() true.
static void test_crossfade_gain_a_is_linear()
{
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Live1, 1.0f, 0.0);
    mixer.set_gain(OutputSource::Live1, 0.0f, kCrossfadeSeconds);

    std::vector<float> in(kBlockFrames * 2, 1.0f);
    std::vector<float> out(kBlockFrames * 2);

    for (size_t b = 0; b < kCrossfadeBlocks; ++b)
    {
        mixer.push(OutputSource::Live1, in.data(), kBlockFrames);
        mixer.mix_block(out.data());

        if (b == kMiddleBlock)
        {
            float expected = 1.0f - static_cast<float>(b * kBlockFrames) / static_cast<float>(kCrossfadeFrames);
            CHECK(std::fabs(out[0] - expected) < 1e-3f, "A's gain is linear at the middle of the crossfade");
        }
    }

    CHECK(!mixer.is_active(OutputSource::Live1), "A is inactive after its fade-out completes");
    CHECK(mixer.gain_is_zero(OutputSource::Live1), "A reports gain_is_zero after its fade-out completes");
}

// Isolate B's own ramp the same way, and confirm it lands exactly on 1.0.
static void test_crossfade_gain_b_is_linear_and_reaches_one()
{
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Live2, 0.0f, kCrossfadeSeconds);

    std::vector<float> in(kBlockFrames * 2, 1.0f);
    std::vector<float> out(kBlockFrames * 2);

    for (size_t b = 0; b < kCrossfadeBlocks; ++b)
    {
        mixer.push(OutputSource::Live2, in.data(), kBlockFrames);
        mixer.mix_block(out.data());

        if (b == kMiddleBlock)
        {
            float expected = static_cast<float>(b * kBlockFrames) / static_cast<float>(kCrossfadeFrames);
            CHECK(std::fabs(out[0] - expected) < 1e-3f, "B's gain is linear at the middle of the ramp");
        }
    }

    CHECK(mixer.is_active(OutputSource::Live2), "B is still active once it reaches its target gain");

    // The ramp's very last sample is still multiplied by the gain value
    // just short of target (multiply-then-advance, per block); the
    // persisted state only becomes exactly target once that last advance
    // is written back at the end of the block. One further block, now with
    // no ramp in flight, proves the persisted gain landed exactly on 1.0.
    mixer.push(OutputSource::Live2, in.data(), kBlockFrames);
    mixer.mix_block(out.data());
    bool steady_at_one = std::all_of(out.begin(), out.end(), [](float v) { return v == 1.0f; });
    CHECK(steady_at_one, "B's persisted gain reaches exactly 1.0 once the ramp completes");
}

// ---------------------------------------------------------------------------
// (4) Underrun padding and counters, with the two-block grace period.
// ---------------------------------------------------------------------------

static void test_underrun_padding_and_grace_period()
{
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Live1, 1.0f, 0.0);

    const size_t half = kBlockFrames / 2;
    std::vector<float> half_block(half * 2, 0.4f);
    std::vector<float> out(kBlockFrames * 2);

    // Blocks 0 and 1 are within the grace period: a short ring must not be
    // counted as an underrun, even though it is still padded with silence.
    for (int b = 0; b < 2; ++b)
    {
        mixer.push(OutputSource::Live1, half_block.data(), half);
        mixer.mix_block(out.data());

        bool delivered_half_ok = true;
        for (size_t f = 0; f < half; ++f)
            if (out[f * 2] != 0.4f || out[f * 2 + 1] != 0.4f) delivered_half_ok = false;
        CHECK(delivered_half_ok, "the delivered half of a short block passes through unchanged");

        bool padded_half_ok = true;
        for (size_t f = half; f < kBlockFrames; ++f)
            if (out[f * 2] != 0.0f || out[f * 2 + 1] != 0.0f) padded_half_ok = false;
        CHECK(padded_half_ok, "the missing half of a short block is padded with silence");

        OutputMixer::Counters c = mixer.counters();
        CHECK(c.underrun_frames[static_cast<size_t>(OutputSource::Live1)] == 0,
              "a short ring within the first two blocks after activate() is not counted as an underrun");
    }

    // Block 2 is past the grace period: the same shortfall now counts.
    mixer.push(OutputSource::Live1, half_block.data(), half);
    mixer.mix_block(out.data());

    OutputMixer::Counters c = mixer.counters();
    CHECK(c.underrun_frames[static_cast<size_t>(OutputSource::Live1)] == half,
          "a short ring past the grace period counts the shortfall as an underrun");
}

// ---------------------------------------------------------------------------
// (5) live_clock_source() ordering.
// ---------------------------------------------------------------------------

static void test_live_clock_source_ordering()
{
    OutputMixer mixer(kRate, kBlockFrames);

    mixer.activate(OutputSource::Live2, 1.0f, 0.0);
    CHECK(mixer.live_clock_source() == 1, "Live2 alone clocks the stage as source 1");

    mixer.activate(OutputSource::Live1, 1.0f, 0.0);
    CHECK(mixer.live_clock_source() == 0, "Live1 takes precedence over Live2 when both are active");

    mixer.activate(OutputSource::Live3, 1.0f, 0.0);
    CHECK(mixer.live_clock_source() == 0, "Live1 takes precedence over Live3 too");

    mixer.deactivate(OutputSource::Live1);
    CHECK(mixer.live_clock_source() == 1, "Live2 takes precedence over Live3");

    mixer.deactivate(OutputSource::Live2);
    CHECK(mixer.live_clock_source() == 2, "Live3 alone clocks the stage as source 2");

    mixer.deactivate(OutputSource::Live3);
    mixer.activate(OutputSource::Replay, 1.0f, 0.0);
    CHECK(mixer.live_clock_source() == -1, "Replay alone never clocks the stage");
}

// ---------------------------------------------------------------------------
// (5b) Source naming, the input-to-source map and per-source counters.
// ---------------------------------------------------------------------------

static void test_sources_names_and_counters()
{
    CHECK(kLiveSourceCount == 3, "three live sources, one per input");
    CHECK(std::strcmp(source_name(OutputSource::Live1), "live1") == 0, "Live1 is named live1");
    CHECK(std::strcmp(source_name(OutputSource::Live2), "live2") == 0, "Live2 is named live2");
    CHECK(std::strcmp(source_name(OutputSource::Live3), "live3") == 0, "Live3 is named live3");
    CHECK(std::strcmp(source_name(OutputSource::Replay), "replay") == 0, "Replay is named replay");

    CHECK(live_source_for_input(1) == OutputSource::Live1, "input 1 feeds Live1");
    CHECK(live_source_for_input(2) == OutputSource::Live2, "input 2 feeds Live2");
    CHECK(live_source_for_input(3) == OutputSource::Live3, "input 3 feeds Live3");
    CHECK(live_source_for_input(0) == OutputSource::Live1, "an unknown input maps to Live1");
    CHECK(live_source_for_input(4) == OutputSource::Live1, "an input past the last maps to Live1");

    // Live3 has its own ring and counters, distinct from the others.
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Live3, 1.0f, 0.0);
    std::vector<float> in(kBlockFrames * 2, 0.5f);
    size_t accepted = mixer.push(OutputSource::Live3, in.data(), kBlockFrames);
    CHECK(accepted == kBlockFrames, "Live3 accepts a full block once active");
    CHECK(mixer.available(OutputSource::Live3) == kBlockFrames, "Live3's ring holds the block");
    CHECK(mixer.available(OutputSource::Live2) == 0, "Live2's ring is untouched");

    std::vector<float> out(kBlockFrames * 2, 0.0f);
    mixer.mix_block(out.data());
    CHECK(std::fabs(out[0] - 0.5f) < 1e-6f, "Live3 alone passes through at gain 1");

    // Two blocks of grace after activate(), then a short block counts.
    mixer.mix_block(out.data());
    mixer.mix_block(out.data());
    OutputMixer::Counters c = mixer.counters();
    CHECK(c.underrun_frames[static_cast<size_t>(OutputSource::Live3)] == kBlockFrames,
          "an empty Live3 ring after the grace blocks counts a whole block of underrun");
    CHECK(c.underrun_frames[static_cast<size_t>(OutputSource::Live1)] == 0,
          "Live1 counts nothing for Live3's underrun");
}

// ---------------------------------------------------------------------------
// (6) A source at gain 0 / target 0 is drained but not summed.
// ---------------------------------------------------------------------------

static void test_zero_gain_source_drained_not_summed()
{
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Live1, 0.0f, 0.0);   // jumps straight to gain 1 (ramp 0 = immediate)
    mixer.set_gain(OutputSource::Live1, 0.0f, 0.0);   // then straight back to gain 0, target 0

    CHECK(mixer.is_active(OutputSource::Live1), "a source held at gain 0 / target 0 stays active");
    CHECK(mixer.gain_is_zero(OutputSource::Live1), "gain_is_zero() is true while gain and target are both 0");

    std::vector<float> in(kBlockFrames * 2, 0.9f);
    std::vector<float> out(kBlockFrames * 2);

    for (int b = 0; b < 3; ++b)
    {
        size_t accepted = mixer.push(OutputSource::Live1, in.data(), kBlockFrames);
        CHECK(accepted == kBlockFrames, "an active source at gain 0 still accepts pushes");

        std::fill(out.begin(), out.end(), -1.0f);
        mixer.mix_block(out.data());

        bool silent = std::all_of(out.begin(), out.end(), [](float v) { return v == 0.0f; });
        CHECK(silent, "a source at gain 0 / target 0 contributes nothing to the mix");
        CHECK(mixer.available(OutputSource::Live1) == 0,
              "the source's ring is drained every block rather than left to fill up");
    }

    CHECK(mixer.is_active(OutputSource::Live1), "the source is still active after several silent blocks");
}

// ---------------------------------------------------------------------------
// (7) Pushing beyond ring capacity drops the excess and counts it.
// ---------------------------------------------------------------------------

static void test_push_beyond_capacity_drops_and_counts()
{
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Live1, 1.0f, 0.0);

    // The ring holds 0.5 s of frames rounded up to a power of two -- well
    // under 40000 frames at 48 kHz. Push more than that in one call,
    // without draining, to force a drop.
    const size_t huge_frames = 40000;
    std::vector<float> in(huge_frames * 2, 0.1f);

    size_t accepted = mixer.push(OutputSource::Live1, in.data(), huge_frames);
    CHECK(accepted > 0 && accepted < huge_frames, "an oversized push accepts only what the ring can hold");

    OutputMixer::Counters c = mixer.counters();
    size_t idx = static_cast<size_t>(OutputSource::Live1);
    CHECK(c.dropped_frames[idx] == huge_frames - accepted,
          "frames a push could not fit into the ring are counted as dropped");
}

// ---------------------------------------------------------------------------
// (10) The cold-start predicate: nothing written yet is cold, a gap up to
//      and including the cold-start interval is not, anything longer is.
// ---------------------------------------------------------------------------

static void test_output_gap_is_cold()
{
    CHECK(output_gap_is_cold(0.0, 100.0), "nothing written yet is a cold start");
    CHECK(!output_gap_is_cold(100.0, 100.5), "a half-second gap is warm");
    CHECK(!output_gap_is_cold(100.0, 100.0 + kOutputColdStartSeconds), "a gap of exactly the interval is warm");
    CHECK(output_gap_is_cold(100.0, 101.001), "a gap just over the interval is cold");
}

// ---------------------------------------------------------------------------
// OutputThreadStats: zero on construction, then the arithmetic.
// ---------------------------------------------------------------------------

static void test_output_thread_stats_zero_on_construction()
{
    OutputThreadStats stats;
    OutputThreadStats::Counters c = stats.counters();
    CHECK(c.sched_late_max_us == 0
          && c.live_wait_timeouts == 0 && c.prefill_dropped_bytes == 0,
          "a fresh OutputThreadStats reports every counter as zero");
}

// wake_waiter() ends an idle wait early with no source active (the output
// thread has a command to apply), and only that one wait.
static void test_mixer_wake_waiter_ends_an_idle_wait()
{
    OutputMixer mixer(48000, 960);
    std::thread waker([&]
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        mixer.wake_waiter();
    });
    const auto t0 = std::chrono::steady_clock::now();
    mixer.wait_for_activity(std::chrono::milliseconds(2000));
    const auto woke = std::chrono::steady_clock::now() - t0;
    waker.join();
    CHECK(woke < std::chrono::milliseconds(1000), "wake: the idle wait ends early");

    const auto t1 = std::chrono::steady_clock::now();
    mixer.wait_for_activity(std::chrono::milliseconds(50));
    CHECK(std::chrono::steady_clock::now() - t1 >= std::chrono::milliseconds(50),
          "wake: it is consumed; the next wait runs its course");
}

static void test_output_thread_stats_late_keeps_maximum()
{
    OutputThreadStats stats;
    stats.record_late(0.002);
    stats.record_late(0.010);
    stats.record_late(0.004);
    CHECK(stats.counters().sched_late_max_us == 10000, "record_late keeps the largest lateness");
    stats.record_late(-0.001);
    CHECK(stats.counters().sched_late_max_us == 10000, "a negative lateness is ignored");
}

static void test_output_thread_stats_accumulates_timeouts_and_prefill()
{
    OutputThreadStats stats;
    stats.record_live_wait_timeout();
    stats.record_live_wait_timeout();
    stats.record_prefill_dropped(3840);
    stats.record_prefill_dropped(1920);
    OutputThreadStats::Counters c = stats.counters();
    CHECK(c.live_wait_timeouts == 2, "live-wait timeouts accumulate");
    CHECK(c.prefill_dropped_bytes == 5760, "discarded prefill bytes accumulate");
}

// ---------------------------------------------------------------------------
// (16) The live-clocked wait's outcome, from the ring level and the deadline.
// ---------------------------------------------------------------------------

static void test_live_wait_outcome()
{
    const size_t threshold = kBlockFrames * (1 + kLiveCushionBlocks);
    CHECK(threshold == 2880, "the cushion is two blocks");
    CHECK(live_wait_outcome(3000, kBlockFrames, threshold, false) == LiveWait::Ready, "full in time");
    CHECK(live_wait_outcome(2880, kBlockFrames, threshold, false) == LiveWait::Ready, "exactly full in time");
    CHECK(live_wait_outcome(3000, kBlockFrames, threshold, true) == LiveWait::LateTake, "full, but late");
    CHECK(live_wait_outcome(2000, kBlockFrames, threshold, false) == LiveWait::Wait, "short and in time: wait");
    CHECK(live_wait_outcome(1950, kBlockFrames, threshold, true) == LiveWait::CushionTake,
          "a late push with a block in the ring takes from the cushion");
    CHECK(live_wait_outcome(960, kBlockFrames, threshold, true) == LiveWait::CushionTake, "exactly one block");
    CHECK(live_wait_outcome(959, kBlockFrames, threshold, true) == LiveWait::Timeout, "less than a block");
    CHECK(live_wait_outcome(0, kBlockFrames, threshold, true) == LiveWait::Timeout, "empty");
}

// ---------------------------------------------------------------------------
// (17) Pad debt: only the clock source's counted pads, settled once by how
//      the next wait ends.
// ---------------------------------------------------------------------------

namespace
{
    constexpr size_t kKeep = kBlockFrames * (1 + kLiveCushionBlocks);

    // Pushes n frames whose samples carry their running index from `next`,
    // so a block's first sample says which pushed frame it started at.
    void push_counted(OutputMixer& m, OutputSource s, size_t n, size_t& next)
    {
        std::vector<float> in(n * 2);
        for (size_t f = 0; f < n; ++f)
            in[f * 2] = in[f * 2 + 1] = static_cast<float>(next + f) / 1.0e6f;
        m.push(s, in.data(), n);
        next += n;
    }

    float mix(OutputMixer& m, OutputSource clock, LiveWait outcome)
    {
        std::vector<float> out(kBlockFrames * 2);
        LiveTake take{ static_cast<size_t>(clock), outcome, kKeep };
        m.mix_block(out.data(), &take);
        return out[0];
    }

    // A source past its two exempt blocks, its ring empty.
    void warmed(OutputMixer& m, OutputSource s, size_t& next)
    {
        m.activate(s, 1.0f, 0.0);
        for (int i = 0; i < 2; ++i)
        {
            push_counted(m, s, kBlockFrames, next);
            mix(m, s, LiveWait::Ready);
        }
    }
}

static void test_pad_debt_is_paid_back_when_the_late_audio_arrives()
{
    OutputMixer m(kRate, kBlockFrames);
    size_t next = 0;
    warmed(m, OutputSource::Live3, next);

    push_counted(m, OutputSource::Live3, 500, next);
    mix(m, OutputSource::Live3, LiveWait::Timeout);   // pads 460
    OutputMixer::Counters c = m.counters();
    CHECK(c.underrun_frames[2] == 460, "the timeout pads the shortfall");

    // The late audio arrives in a burst: the 460 frames the pad stood in
    // for are skipped, once, and the block starts after them.
    size_t burst_start = next;
    push_counted(m, OutputSource::Live3, 4000, next);
    float first = mix(m, OutputSource::Live3, LiveWait::Ready);
    c = m.counters();
    CHECK(c.repaid_frames[2] == 460, "the padded amount is skipped");
    CHECK(c.forgiven_frames[2] == 0, "nothing is forgiven when the burst covers the debt");
    CHECK(std::fabs(first - static_cast<float>(burst_start + 460) / 1.0e6f) < 1e-9f,
          "the block starts right after the skipped audio");
    CHECK(m.available(OutputSource::Live3) == 4000 - 460 - kBlockFrames, "the cushion stays");

    // Settled: the next Ready take skips nothing.
    push_counted(m, OutputSource::Live3, kBlockFrames, next);
    mix(m, OutputSource::Live3, LiveWait::Ready);
    CHECK(m.counters().repaid_frames[2] == 460, "the debt was cleared");
}

static void test_pad_debt_never_cuts_into_the_cushion()
{
    OutputMixer m(kRate, kBlockFrames);
    size_t next = 0;
    warmed(m, OutputSource::Live3, next);

    push_counted(m, OutputSource::Live3, 500, next);
    mix(m, OutputSource::Live3, LiveWait::Timeout);   // debt 460
    push_counted(m, OutputSource::Live3, kKeep + 100, next);
    mix(m, OutputSource::Live3, LiveWait::LateTake);
    OutputMixer::Counters c = m.counters();
    CHECK(c.repaid_frames[2] == 100, "only what is above the cushion is skipped");
    CHECK(c.forgiven_frames[2] == 360, "the rest is forgiven, not skipped later");
    CHECK(m.available(OutputSource::Live3) == kKeep - kBlockFrames, "the take leaves the cushion");
}

static void test_pad_debt_is_forgiven_when_no_burst_comes()
{
    OutputMixer m(kRate, kBlockFrames);
    size_t next = 0;
    warmed(m, OutputSource::Live3, next);

    push_counted(m, OutputSource::Live3, 500, next);
    mix(m, OutputSource::Live3, LiveWait::Timeout);   // debt 460
    push_counted(m, OutputSource::Live3, 1500, next);
    mix(m, OutputSource::Live3, LiveWait::CushionTake);
    OutputMixer::Counters c = m.counters();
    CHECK(c.repaid_frames[2] == 0, "nothing is skipped when the audio did not come late");
    CHECK(c.forgiven_frames[2] == 460, "the debt is forgiven");

    push_counted(m, OutputSource::Live3, 4000, next);
    mix(m, OutputSource::Live3, LiveWait::Ready);
    CHECK(m.counters().repaid_frames[2] == 0, "a forgiven debt is never paid back later");
}

static void test_pad_debt_grows_across_timeouts()
{
    OutputMixer m(kRate, kBlockFrames);
    size_t next = 0;
    warmed(m, OutputSource::Live3, next);

    mix(m, OutputSource::Live3, LiveWait::Timeout);   // 960 padded
    mix(m, OutputSource::Live3, LiveWait::Timeout);   // 960 more
    push_counted(m, OutputSource::Live3, kKeep + 3000, next);
    mix(m, OutputSource::Live3, LiveWait::Ready);
    CHECK(m.counters().repaid_frames[2] == 1920, "two timeouts' pads are paid back together");
}

static void test_only_the_clock_source_keeps_a_debt()
{
    OutputMixer m(kRate, kBlockFrames);
    size_t next1 = 0, next3 = 0;
    warmed(m, OutputSource::Live1, next1);
    m.activate(OutputSource::Live3, 1.0f, 0.0);
    for (int i = 0; i < 2; ++i)
    {
        push_counted(m, OutputSource::Live1, kBlockFrames, next1);
        mix(m, OutputSource::Live1, LiveWait::Ready);   // Live3 short: exempt blocks
    }

    // Live1 clocks the stage; Live3 is short and padded, which is counted
    // but does not lengthen the stream.
    push_counted(m, OutputSource::Live1, kBlockFrames, next1);
    mix(m, OutputSource::Live1, LiveWait::Ready);
    CHECK(m.counters().underrun_frames[2] == kBlockFrames, "the non-clock source's pad is counted");

    // Live1 goes; Live3 becomes the clock with a full ring: nothing is skipped.
    m.deactivate(OutputSource::Live1);
    push_counted(m, OutputSource::Live3, kKeep + 500, next3);
    mix(m, OutputSource::Live3, LiveWait::Ready);
    CHECK(m.counters().repaid_frames[2] == 0, "a pad while not the clock is never paid back");
}

static void test_a_take_for_another_source_settles_nothing()
{
    OutputMixer m(kRate, kBlockFrames);
    size_t next = 0;
    warmed(m, OutputSource::Live3, next);

    push_counted(m, OutputSource::Live3, 500, next);
    mix(m, OutputSource::Live3, LiveWait::Timeout);   // debt 460
    push_counted(m, OutputSource::Live3, 4000, next);
    mix(m, OutputSource::Live1, LiveWait::Ready);    // names a source that is not the clock
    OutputMixer::Counters c = m.counters();
    CHECK(c.repaid_frames[2] == 0 && c.forgiven_frames[2] == 0,
          "an outcome for another source neither skips nor forgives");
}

static void test_output_thread_stats_live_late()
{
    OutputThreadStats stats;
    stats.record_live_late(LiveWait::LateTake, std::chrono::milliseconds(3));
    stats.record_live_late(LiveWait::CushionTake, std::chrono::milliseconds(12));
    stats.record_live_late(LiveWait::Timeout, std::chrono::milliseconds(7));
    OutputThreadStats::Counters c = stats.counters();
    CHECK(c.live_late_takes == 1, "a late take is counted");
    CHECK(c.live_cushion_takes == 1, "a cushion take is counted");
    CHECK(c.live_wake_late_max_us == 12000, "the latest wake past the deadline is kept");
}


// ---------------------------------------------------------------------------
// Commands that land while a block is being mixed (between mix_block()'s
// snapshot and its write-back). The pause hook runs the command on the
// mixing thread at exactly that point, so each case is one exact
// interleaving.
// ---------------------------------------------------------------------------

namespace
{
    std::function<void()> g_mid_mix;

    void run_mid_mix_once(TestPoint point)
    {
        if (point != TestPoint::MixAfterSnapshot || !g_mid_mix)
            return;
        std::function<void()> once = std::move(g_mid_mix);
        g_mid_mix = nullptr;
        once();
    }

    void push_level(OutputMixer& m, OutputSource s, float level, size_t blocks)
    {
        std::vector<float> in(kBlockFrames * 2, level);
        for (size_t b = 0; b < blocks; ++b)
            m.push(s, in.data(), kBlockFrames);
    }
}

static void test_write_back_rule()
{
    WriteBack wb = decide_write_back(true, true);
    CHECK(wb.gain && wb.meta && wb.fade_end, "nothing changed: everything written back");
    wb = decide_write_back(false, true);
    CHECK(!wb.gain && wb.meta && !wb.fade_end, "a new gain command stands; block and debt still written");
    wb = decide_write_back(false, false);
    CHECK(!wb.gain && !wb.meta && !wb.fade_end, "a new life: nothing written back");
    wb = decide_write_back(true, false);
    CHECK(!wb.gain && !wb.meta && !wb.fade_end, "the impossible cell writes nothing");
}

// The wedge: a fade to zero ordered mid-mix used to be overwritten, leaving
// the target at 0 with no ramp, so the source never reached zero gain.
static void test_a_fade_ordered_mid_mix_completes()
{
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Replay, 1.0f, 0.0);
    push_level(mixer, OutputSource::Replay, 0.5f, 20);

    std::vector<float> out(kBlockFrames * 2);
    set_test_hook(run_mid_mix_once);
    g_mid_mix = [&] { mixer.set_gain(OutputSource::Replay, 0.0f, 0.1); };   // 5 blocks
    mixer.mix_block(out.data());
    set_test_hook(nullptr);

    for (int b = 0; b < 6; ++b)
        mixer.mix_block(out.data());
    CHECK(mixer.gain_is_zero(OutputSource::Replay), "the fade reached zero on schedule");
    CHECK(!mixer.is_active(OutputSource::Replay), "and the faded source went inactive");
}

// A takeover's gain-up lands in the block where a fade-out would have ended:
// the source must stay active.
static void test_a_gain_up_mid_mix_keeps_a_fading_source()
{
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Live1, 1.0f, 0.0);
    push_level(mixer, OutputSource::Live1, 0.5f, 20);
    mixer.set_gain(OutputSource::Live1, 0.0f, 0.02);   // ends within the next block

    std::vector<float> out(kBlockFrames * 2);
    set_test_hook(run_mid_mix_once);
    g_mid_mix = [&] { mixer.set_gain(OutputSource::Live1, 1.0f, 0.5); };
    mixer.mix_block(out.data());
    set_test_hook(nullptr);

    CHECK(mixer.is_active(OutputSource::Live1), "the new command keeps the source active");
    CHECK(!mixer.gain_is_zero(OutputSource::Live1), "and it is heading back up");
}

// Deactivate then activate inside one mix: the next block plays only what was
// pushed after the activate, and the fresh session's counters stand.
static void test_a_restart_mid_mix_plays_only_the_new_audio()
{
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Live1, 1.0f, 0.0);
    push_level(mixer, OutputSource::Live1, 0.25f, 4);   // stale by the restart

    std::vector<float> out(kBlockFrames * 2);
    set_test_hook(run_mid_mix_once);
    g_mid_mix = [&] {
        mixer.deactivate(OutputSource::Live1);
        mixer.activate(OutputSource::Live1, 1.0f, 0.0);
        push_level(mixer, OutputSource::Live1, 0.75f, 1);
    };
    mixer.mix_block(out.data());
    set_test_hook(nullptr);

    mixer.mix_block(out.data());
    bool all_new = true;
    for (float v : out)
        all_new = all_new && v == 0.75f;
    CHECK(all_new, "the block after the restart is the audio pushed after it");

    // The fresh session is still inside its two-block grace: no underrun yet.
    mixer.mix_block(out.data());
    CHECK(mixer.counters().underrun_frames[0] == 0, "the restart's counters were not overwritten");
}

// Free-running: commands from two threads, a pusher and the mixer, under
// --tsan. Only invariants are checked.
static void test_commands_and_mixing_race_freely()
{
    OutputMixer mixer(kRate, kBlockFrames);
    mixer.activate(OutputSource::Live1, 1.0f, 0.0);
    std::atomic<bool> stop{false};

    std::thread pusher([&] {
        std::vector<float> in(kBlockFrames * 2, 0.5f);
        while (!stop.load())
        {
            mixer.push(OutputSource::Live1, in.data(), kBlockFrames);
            mixer.push(OutputSource::Replay, in.data(), kBlockFrames);
            std::this_thread::yield();
        }
    });
    std::thread gains([&] {
        for (int n = 0; !stop.load(); ++n)
        {
            mixer.set_gain(OutputSource::Live1, (n % 2) ? 1.0f : 0.0f, 0.01);
            mixer.set_gain(OutputSource::Replay, (n % 3) ? 1.0f : 0.0f, 0.0);
            std::this_thread::yield();
        }
    });
    std::thread lives([&] {
        for (int n = 0; !stop.load(); ++n)
        {
            if (n % 2)
                mixer.activate(OutputSource::Replay, 0.0f, 0.01);
            else
                mixer.deactivate(OutputSource::Replay);
            std::this_thread::yield();
        }
    });

    std::vector<float> out(kBlockFrames * 2);
    bool bounded = true;
    const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
    while (std::chrono::steady_clock::now() < until)
    {
        mixer.mix_block(out.data());
        for (float v : out)
            bounded = bounded && std::isfinite(v) && std::fabs(v) <= 1.0f + 1e-4f;
    }
    stop = true;
    pusher.join();
    gains.join();
    lives.join();
    CHECK(bounded, "two sources at 0.5 never mix beyond full scale");

    mixer.set_gain(OutputSource::Live1, 0.0f, 0.02);
    for (int b = 0; b < 3; ++b)
        mixer.mix_block(out.data());
    CHECK(mixer.gain_is_zero(OutputSource::Live1), "a final fade still lands");
}

static void test_the_mixer_lock_inherits_priority()
{
    PiMutex m;
    CHECK(m.inherits_priority(), "the platform accepted priority inheritance");
    CHECK(m.try_lock(), "an unheld lock is taken");
    CHECK(!m.try_lock(), "and not taken twice");
    m.unlock();

    // The mixer's wait for activity (a condition_variable_any on it) wakes on
    // an activate() from another thread.
    OutputMixer mixer(kRate, kBlockFrames);
    std::thread activator([&] { mixer.activate(OutputSource::Live2, 1.0f, 0.0); });
    mixer.wait_for_activity(std::chrono::milliseconds(2000));
    activator.join();
    CHECK(mixer.any_active(), "woken by the activate");
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

int main()
{
    test_pass_through_gain_one();
    test_inactive_source_push_rejected();

    test_crossfade_sum_stays_constant_and_final_state();
    test_instant_mute_keeps_source_active();
    test_crossfade_gain_a_is_linear();
    test_crossfade_gain_b_is_linear_and_reaches_one();

    test_underrun_padding_and_grace_period();
    test_live_clock_source_ordering();
    test_sources_names_and_counters();
    test_zero_gain_source_drained_not_summed();
    test_push_beyond_capacity_drops_and_counts();
    test_output_gap_is_cold();

    test_output_thread_stats_zero_on_construction();
    test_mixer_wake_waiter_ends_an_idle_wait();
    test_output_thread_stats_late_keeps_maximum();
    test_output_thread_stats_accumulates_timeouts_and_prefill();

    test_live_wait_outcome();
    test_pad_debt_is_paid_back_when_the_late_audio_arrives();
    test_pad_debt_never_cuts_into_the_cushion();
    test_pad_debt_is_forgiven_when_no_burst_comes();
    test_pad_debt_grows_across_timeouts();
    test_only_the_clock_source_keeps_a_debt();
    test_a_take_for_another_source_settles_nothing();
    test_output_thread_stats_live_late();

    test_write_back_rule();
    test_a_fade_ordered_mid_mix_completes();
    test_a_gain_up_mid_mix_keeps_a_fading_source();
    test_a_restart_mid_mix_plays_only_the_new_audio();
    test_commands_and_mixing_race_freely();
    test_the_mixer_lock_inherits_priority();

    if (g_failed == 0) {
        std::printf("OK  %d/%d tests passed\n", g_tests, g_tests);
        return 0;
    }
    std::fprintf(stderr, "FAIL %d/%d tests failed\n", g_failed, g_tests);
    return 1;
}
