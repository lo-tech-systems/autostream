// =============================================================================
// test_monitor_utils.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Unit tests for autostream_monitor_utils: log level parsing, get_monotonic_time
// resolution, and protocol_log_level_name round-trip.
//
// Build (on Linux, from repo root):
//   g++ -std=c++17 -O2 -I core/monitor \
//       core/monitor/tests/test_monitor_utils.cpp \
//       core/monitor/autostream_monitor_utils.cpp \
//       -lpthread -o /tmp/test_monitor_utils && /tmp/test_monitor_utils
// =============================================================================

#include "autostream_monitor_utils.h"
#include "test_log_capture.h"

#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cmath>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <new>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

// ---------------------------------------------------------------------------
// Minimal assertion harness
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

// ---------------------------------------------------------------------------
// parse_monitor_log_level
// ---------------------------------------------------------------------------

static void test_parse_log_level()
{
    MonitorLogLevel level;

    CHECK(parse_monitor_log_level("warning", &level), "parse 'warning'");
    CHECK(level == MonitorLogLevel::Warn, "warning maps to Warn");

    CHECK(parse_monitor_log_level("info", &level), "parse 'info'");
    CHECK(level == MonitorLogLevel::Info, "info maps to Info");

    CHECK(parse_monitor_log_level("debug", &level), "parse 'debug'");
    CHECK(level == MonitorLogLevel::Debug, "debug maps to Debug");

    CHECK(parse_monitor_log_level("spam", &level), "parse 'spam'");
    CHECK(level == MonitorLogLevel::Spam, "spam maps to Spam");

    CHECK(parse_monitor_log_level(" INFO ", &level), "parse uppercase info with whitespace");
    CHECK(level == MonitorLogLevel::Info, "uppercase INFO maps to Info");

    CHECK(parse_monitor_log_level("FATAL", &level), "parse uppercase fatal alias");
    CHECK(level == MonitorLogLevel::Warn, "fatal alias maps to Warn");

    CHECK(parse_monitor_log_level("log", &level), "parse log alias");
    CHECK(level == MonitorLogLevel::Warn, "log alias maps to Warn");

    CHECK(parse_monitor_log_level("warn", &level), "parse warn alias");
    CHECK(level == MonitorLogLevel::Warn, "warn alias maps to Warn");

    CHECK(!parse_monitor_log_level("unknown", &level), "unknown returns false");
    CHECK(!parse_monitor_log_level("", &level),         "empty returns false");
}

// ---------------------------------------------------------------------------
// protocol_log_level_name: round-trip via parse_monitor_log_level
// ---------------------------------------------------------------------------

static void test_protocol_log_level_name()
{
    // Each level must have a non-empty protocol name that can be parsed back.
    MonitorLogLevel levels[] = {
        MonitorLogLevel::Warn,
        MonitorLogLevel::Info,
        MonitorLogLevel::Debug,
        MonitorLogLevel::Spam,
    };

    for (auto lvl : levels) {
        const char* name = protocol_log_level_name(lvl);
        CHECK(name != nullptr && name[0] != '\0', "protocol name is non-empty");

        MonitorLogLevel parsed;
        bool ok = parse_monitor_log_level(name, &parsed);
        CHECK(ok, "protocol name round-trips through parse_monitor_log_level");
        CHECK(parsed == lvl, "round-tripped level matches original");
    }
}

// ---------------------------------------------------------------------------
// get_monotonic_time: basic sanity checks
// ---------------------------------------------------------------------------

static void test_get_monotonic_time()
{
    double t0 = get_monotonic_time();
    CHECK(t0 > 0.0, "monotonic time is positive");

    double t1 = get_monotonic_time();
    CHECK(t1 >= t0, "second sample is not earlier than first");

    // A nanosecond-resolution clock on any modern system should yield
    // values that differ by at least ~1 µs per call.  We only check for
    // gross anomalies here (values that differ by more than 10 seconds
    // suggest a clock source problem rather than a resolution issue).
    CHECK((t1 - t0) < 10.0, "two consecutive calls within 10 s");
}

// ---------------------------------------------------------------------------
// logger_set_level / logger_get_level
// ---------------------------------------------------------------------------

static void test_logger_set_get_level()
{
    logger_init(MonitorLogLevel::Warn);
    CHECK(logger_get_level() == MonitorLogLevel::Warn, "init sets level");

    logger_set_level(MonitorLogLevel::Debug);
    CHECK(logger_get_level() == MonitorLogLevel::Debug, "set to debug");

    logger_set_level(MonitorLogLevel::Info);
    CHECK(logger_get_level() == MonitorLogLevel::Info, "set to info");
}

// ---------------------------------------------------------------------------
// build_wav_header replaces OutputDumpWriter's old
// hardcoded 44.1 kHz/16-bit WAV_PLACEHOLDER_HEADER byte array with a header
// derived from the monitor's actual output format descriptor.
// ---------------------------------------------------------------------------

static std::uint32_t read_u32(const std::array<std::uint8_t, 44>& h, std::size_t off)
{
    return static_cast<std::uint32_t>(h[off])
         | (static_cast<std::uint32_t>(h[off + 1]) << 8)
         | (static_cast<std::uint32_t>(h[off + 2]) << 16)
         | (static_cast<std::uint32_t>(h[off + 3]) << 24);
}

static std::uint16_t read_u16(const std::array<std::uint8_t, 44>& h, std::size_t off)
{
    return static_cast<std::uint16_t>(h[off] | (h[off + 1] << 8));
}

static void test_build_wav_header_fields_at_48k_32bit_stereo()
{
    // The monitor's current compile-time output format (AudioMonitor::
    // OUTPUT_RATE/OUTPUT_BITS/OUTPUT_CHANNELS).
    auto h = build_wav_header(48000, 32, 2, /*data_bytes=*/0);

    CHECK(h.size() == 44, "header is exactly 44 bytes (canonical PCM WAV)");
    CHECK(std::memcmp(&h[0], "RIFF", 4) == 0, "RIFF magic");
    CHECK(std::memcmp(&h[8], "WAVE", 4) == 0, "WAVE magic");
    CHECK(std::memcmp(&h[12], "fmt ", 4) == 0, "fmt chunk id");
    CHECK(read_u32(h, 16) == 16, "fmt sub-chunk size is 16 (canonical PCM)");
    CHECK(read_u16(h, 20) == 1, "audio_format is 1 (WAVE_FORMAT_PCM)");
    CHECK(read_u16(h, 22) == 2, "channels is 2");
    CHECK(read_u32(h, 24) == 48000, "sample_rate is 48000");
    CHECK(read_u32(h, 28) == 48000u * 2u * 4u, "byte_rate is rate*channels*(bits/8) = 384000");
    CHECK(read_u16(h, 32) == 2 * 4, "block_align is channels*(bits/8) = 8");
    CHECK(read_u16(h, 34) == 32, "bits_per_sample is 32");
    CHECK(std::memcmp(&h[36], "data", 4) == 0, "data chunk id");
    CHECK(read_u32(h, 4) == 36, "placeholder RIFF chunk size is 36 + 0 data bytes");
    CHECK(read_u32(h, 40) == 0, "placeholder data chunk size is 0");
}

static void test_build_wav_header_size_fields_reflect_data_bytes()
{
    auto h = build_wav_header(48000, 32, 2, /*data_bytes=*/1000);
    CHECK(read_u32(h, 4) == 1036, "RIFF chunk size is 36 + data_bytes");
    CHECK(read_u32(h, 40) == 1000, "data chunk size is data_bytes");
}

static void test_build_wav_header_legacy_44100_16bit_stereo_unchanged()
{
    // Sanity: the generalised builder reproduces the exact byte values the
    // old hardcoded WAV_PLACEHOLDER_HEADER array used for the legacy
    // 44100 Hz / 16-bit / stereo format, so the header math itself is
    // trustworthy independent of which format the monitor currently ships.
    auto h = build_wav_header(44100, 16, 2, /*data_bytes=*/0);
    CHECK(read_u32(h, 24) == 44100u, "legacy sample_rate 44100");
    CHECK(read_u32(h, 28) == 176400u, "legacy byte_rate 176400 (44100*2*2)");
    CHECK(read_u16(h, 32) == 4, "legacy block_align 4");
    CHECK(read_u16(h, 34) == 16, "legacy bits_per_sample 16");
}

// ---------------------------------------------------------------------------
// dbfs_to_linear_threshold / linear_to_dbfs: float-domain dBFS<->linear
// round-trip.
// ---------------------------------------------------------------------------

static void test_dbfs_linear_round_trip_across_range()
{
    // 0 dBFS and above clamp to full scale (1.0).
    CHECK(dbfs_to_linear_threshold(0.0f) == 1.0f, "0 dBFS clamps to 1.0 linear");
    CHECK(dbfs_to_linear_threshold(6.0f) == 1.0f, "positive dBFS clamps to 1.0 linear");

    // Round-trip at a handful of representative points across the range.
    float dbfs_points[] = { -1.0f, -6.0f, -20.0f, -40.0f, -60.0f, -80.0f };
    for (float dbfs : dbfs_points)
    {
        float linear = dbfs_to_linear_threshold(dbfs);
        CHECK(linear > 0.0f && linear <= 1.0f, "linear threshold stays in (0, 1]");

        float round_tripped = linear_to_dbfs(linear);
        CHECK(std::fabs(round_tripped - dbfs) < 0.05f,
              "linear_to_dbfs(dbfs_to_linear_threshold(x)) recovers x within 0.05 dB");
    }

    // Floor behaviour: very negative dBFS never collapses to exactly 0.0
    // linear (would make silence and the loudest possible sample compare
    // equal), and floors at 1/32768.
    float floor_linear = dbfs_to_linear_threshold(-200.0f);
    CHECK(floor_linear == 1.0f / 32768.0f, "extremely negative dBFS floors at 1/32768");

    // Silence and non-finite/negative peaks floor at -90 dBFS.
    CHECK(linear_to_dbfs(0.0f) == -90.0f, "zero peak maps to -90 dBFS floor");
    CHECK(linear_to_dbfs(-1.0f) == -90.0f, "negative peak maps to -90 dBFS floor");
}

// ---------------------------------------------------------------------------
// widen_s16_to_s32: the S16 -> S32 left-shift widening convention used by
// AlsaCapture::read()'s S16 fallback path.
// ---------------------------------------------------------------------------

static void test_widen_s16_to_s32_left_justifies()
{
    // Expected values shift through the unsigned type for the same reason the
    // function under test does: left-shifting a negative signed value is
    // undefined before C++20, so computing the expectation the naive way would
    // itself be undefined behaviour.
    auto widened = [](std::int32_t v) {
        return static_cast<std::int32_t>(static_cast<std::uint32_t>(v) << 16);
    };

    CHECK(widen_s16_to_s32(0) == 0, "zero widens to zero");
    CHECK(widen_s16_to_s32(1) == widened(1), "smallest positive step lands at bit 16");
    CHECK(widen_s16_to_s32(-1) == widened(-1), "smallest negative step lands at bit 16");
    CHECK(widen_s16_to_s32(32767) == widened(32767), "int16 max widens by <<16");
    CHECK(widen_s16_to_s32(-32768) == widened(-32768),
          "int16 min widens by <<16");
}

// ---------------------------------------------------------------------------
// compute_should_capture_with_hold: minimum playback hold
// (suppression point (a) -- live-input silence-timeout session-end
// suppression). Pure decision function factored out of InputChannel::
// update_silence_state() so it is testable here without a running capture
// channel.
// ---------------------------------------------------------------------------

static void test_hold_disabled_matches_pre_hold_behaviour()
{
    // minimum_playback_seconds == 0 must reproduce exactly
    // (is_above_threshold && allow_capture) regardless of timestamps --
    // this is the "hold=0 => today's behaviour, byte for byte" contract.
    CHECK(compute_should_capture_with_hold(true, true, true, 0.0, 100.0, 0) == true,
          "hold disabled, above threshold, capturing -> true");
    CHECK(compute_should_capture_with_hold(false, true, true, 100.0, 100.5, 0) == false,
          "hold disabled, below threshold just after session start -> false (no hold)");
    CHECK(compute_should_capture_with_hold(false, true, true, 100.0, 129.999, 0) == false,
          "hold disabled, below threshold well within what would be a 30s hold -> still false");
    CHECK(compute_should_capture_with_hold(true, false, true, 100.0, 100.5, 0) == false,
          "hold disabled, allow_capture false always wins");
}

static void test_hold_suppresses_session_end_within_window()
{
    // Session started at t=100, 30 s hold, now t=115 (15 s in): elapsed
    // silence alone (is_above_threshold=false) must NOT end the session.
    CHECK(compute_should_capture_with_hold(
              /*is_above_threshold=*/false, /*allow_capture=*/true,
              /*capturing=*/true, /*capture_start_time=*/100.0,
              /*now=*/115.0, /*minimum_playback_seconds=*/30) == true,
          "silence within hold window is suppressed (should_capture stays true)");

    // Exactly at the boundary (elapsed == minimum_playback_seconds): hold
    // has just expired (strict less-than), so silence now ends the session.
    CHECK(compute_should_capture_with_hold(
              false, true, true, 100.0, 130.0, 30) == false,
          "hold boundary (elapsed == minimum_playback_seconds) is expired");

    // Comfortably after the hold: normal silence-timeout behaviour resumes.
    CHECK(compute_should_capture_with_hold(
              false, true, true, 100.0, 200.0, 30) == false,
          "silence well after hold expiry ends the session normally");

    // Signal present during the hold: unaffected either way (true or-ed
    // with true is still true).
    CHECK(compute_should_capture_with_hold(
              true, true, true, 100.0, 115.0, 30) == true,
          "signal present during hold -> still capturing");
}

static void test_hold_never_overrides_explicit_stop()
{
    // allow_capture=false must always win, hold active or not -- the hold
    // only suppresses the SILENCE-TIMEOUT reason for ending a session, never
    // an explicit stop (set_allow_capture(false), stop_input, a device/
    // config change).
    CHECK(compute_should_capture_with_hold(
              true, /*allow_capture=*/false, true, 100.0, 105.0, 30) == false,
          "explicit stop wins even with signal present and hold active");
    CHECK(compute_should_capture_with_hold(
              false, /*allow_capture=*/false, true, 100.0, 105.0, 30) == false,
          "explicit stop wins with silence and hold active");
}

static void test_hold_requires_an_active_session()
{
    // Not currently capturing (capturing=false): the hold cannot apply --
    // there is nothing to hold open. Guards against a stale non-zero
    // capture_start_time surviving into the next (unrelated) evaluation.
    CHECK(compute_should_capture_with_hold(
              false, true, /*capturing=*/false, /*capture_start_time=*/100.0,
              105.0, 30) == false,
          "not capturing -> hold never applies, even with a stale start time");

    // capture_start_time == 0.0 (no session ever recorded) also never holds,
    // even if capturing were somehow true.
    CHECK(compute_should_capture_with_hold(
              false, true, true, /*capture_start_time=*/0.0, 105.0, 30) == false,
          "capture_start_time == 0.0 -> hold never applies");
}

// ---------------------------------------------------------------------------
// compute_should_renotify_capture_started: minimum playback hold
// (suppression point (b) delivery mechanism) -- decides whether InputChannel
// should re-invoke notify_capture_started() this iteration to recover a
// session the repeat controller Ignored (or otherwise dropped) while this
// input kept capturing. Factored out the same way as
// compute_should_capture_with_hold() above.
// ---------------------------------------------------------------------------

static void test_renotify_never_fires_when_not_capturing()
{
    CHECK(compute_should_renotify_capture_started(
              /*capturing=*/false, /*repeat_enabled=*/true, /*recording_wanted=*/false,
              /*now=*/100.0, /*last_notify_time=*/0.0, /*interval_seconds=*/1.0) == false,
          "not capturing -> never re-notifies, regardless of cadence");
}

static void test_renotify_never_fires_when_repeat_disabled()
{
    CHECK(compute_should_renotify_capture_started(
              true, /*repeat_enabled=*/false, false,
              100.0, 0.0, 1.0) == false,
          "repeat feature disabled -> never re-notifies");
    // Distinguishes "disabled" from "enabled but not recording me" -- both
    // collapse to recording_wanted()==false on their own, but only the
    // disabled case must suppress the re-notify unconditionally.
    CHECK(compute_should_renotify_capture_started(
              true, /*repeat_enabled=*/false, /*recording_wanted=*/false,
              100.0, 90.0, 1.0) == false,
          "disabled wins even when the interval has long since elapsed");
}

static void test_renotify_never_fires_once_already_recording() {
    CHECK(compute_should_renotify_capture_started(
              true, true, /*recording_wanted=*/true,
              100.0, 0.0, 1.0) == false,
          "already recording this input -> re-notify is pure overhead, never fires");
    CHECK(compute_should_renotify_capture_started(
              true, true, /*recording_wanted=*/true,
              1000.0, 1.0, 1.0) == false,
          "recording_wanted=true wins even with a very stale last_notify_time");
}

static void test_renotify_respects_cadence_bound()
{
    // Never fired yet this session (last_notify_time <= 0.0): fires
    // immediately -- but in production this state is transient, since the
    // start-edge call always sets last_notify_time before the next
    // iteration's check runs.
    CHECK(compute_should_renotify_capture_started(
              true, true, false, 100.0, 0.0, 1.0) == true,
          "no prior notify this session -> fires immediately");

    // Just notified: must not fire again before the interval elapses.
    CHECK(compute_should_renotify_capture_started(
              true, true, false, /*now=*/100.4, /*last_notify_time=*/100.0,
              /*interval_seconds=*/1.0) == false,
          "within the interval -> does not re-fire");

    // Exactly at the boundary: fires (>=, not strictly >).
    CHECK(compute_should_renotify_capture_started(
              true, true, false, 101.0, 100.0, 1.0) == true,
          "exactly at the interval boundary -> fires");

    // Comfortably past the interval: fires.
    CHECK(compute_should_renotify_capture_started(
              true, true, false, 105.0, 100.0, 1.0) == true,
          "well past the interval -> fires");
}

// ---------------------------------------------------------------------------
// SRC quality tier: --src flag parsing
// ---------------------------------------------------------------------------

static void test_parse_src_quality_tier_valid_values()
{
    SrcQualityTier tier;

    CHECK(parse_src_quality_tier("fast", &tier), "parse 'fast'");
    CHECK(tier == SrcQualityTier::Fast, "'fast' maps to Fast");

    CHECK(parse_src_quality_tier("medium", &tier), "parse 'medium'");
    CHECK(tier == SrcQualityTier::Medium, "'medium' maps to Medium");

    CHECK(parse_src_quality_tier("best", &tier), "parse 'best'");
    CHECK(tier == SrcQualityTier::Best, "'best' maps to Best");
}

static void test_parse_src_quality_tier_invalid_and_absent()
{
    SrcQualityTier tier;

    CHECK(!parse_src_quality_tier("", &tier), "empty string is invalid");
    CHECK(!parse_src_quality_tier("Fast", &tier), "wrong case is invalid (case-sensitive)");
    CHECK(!parse_src_quality_tier("medium ", &tier), "trailing whitespace is invalid (no trimming)");
    CHECK(!parse_src_quality_tier("ultra", &tier), "unrecognised level is invalid");
    CHECK(!parse_src_quality_tier("fastest", &tier), "near-miss level is invalid");
}

static void test_src_quality_tier_name_round_trips()
{
    SrcQualityTier tiers[] = {
        SrcQualityTier::Fast, SrcQualityTier::Medium, SrcQualityTier::Best,
    };
    for (auto t : tiers)
    {
        const char* name = src_quality_tier_name(t);
        CHECK(name != nullptr && name[0] != '\0', "tier name is non-empty");
        SrcQualityTier parsed;
        CHECK(parse_src_quality_tier(name, &parsed), "tier name round-trips through parse_src_quality_tier");
        CHECK(parsed == t, "round-tripped tier matches original");
    }

    CHECK(std::string(src_quality_source_name(SrcQualitySource::Auto)) == "auto",
          "Auto source name is 'auto'");
    CHECK(std::string(src_quality_source_name(SrcQualitySource::Flag)) == "flag",
          "Flag source name is 'flag'");
}

// ---------------------------------------------------------------------------
// SRC quality tier: CPU-part auto-detect classifier
// (classify_src_tier_from_cpuinfo -- pure function over cpuinfo *content*,
// so this table is exercised without a real /proc filesystem)
// ---------------------------------------------------------------------------

static void test_classify_cortex_a76_is_best()
{
    // Real /proc/cpuinfo uses a tab before the colon; the format string's
    // literal spaces match any run of whitespace, so this is representative.
    std::string cpuinfo =
        "processor\t: 0\n"
        "model name\t: ARMv8 Processor rev 1 (v8l)\n"
        "CPU implementer\t: 0x41\n"
        "CPU part\t: 0xd0b\n";
    auto result = classify_src_tier_from_cpuinfo(cpuinfo);
    CHECK(result.tier == SrcQualityTier::Best, "Cortex-A76 (0xd0b) classifies as Best");
}

static void test_classify_cortex_a72_is_best()
{
    std::string cpuinfo =
        "processor\t: 0\n"
        "CPU part\t: 0xd08\n";
    auto result = classify_src_tier_from_cpuinfo(cpuinfo);
    CHECK(result.tier == SrcQualityTier::Best, "Cortex-A72 (0xd08) classifies as Best");
}

static void test_classify_cortex_a53_is_medium()
{
    std::string cpuinfo =
        "processor\t: 0\n"
        "CPU part\t: 0xd03\n";
    auto result = classify_src_tier_from_cpuinfo(cpuinfo);
    CHECK(result.tier == SrcQualityTier::Medium, "Cortex-A53 (0xd03) classifies as Medium");
}

static void test_classify_unknown_part_is_medium()
{
    // A recognised line format but a part id this classifier does not
    // special-case (e.g. Cortex-A55, 0xd05) -- Medium, per the "everything
    // else is Medium" contract; there is no path to Fast from auto-detect.
    std::string cpuinfo = "CPU part\t: 0xd05\n";
    auto result = classify_src_tier_from_cpuinfo(cpuinfo);
    CHECK(result.tier == SrcQualityTier::Medium, "unrecognised CPU part classifies as Medium");
}

static void test_classify_garbage_content_is_medium()
{
    // No "CPU part" line at all -- malformed/unexpected /proc/cpuinfo
    // content (e.g. a non-ARM host, or a stripped-down container).
    std::string cpuinfo = "this is not cpuinfo at all\nrandom text\n12345\n";
    auto result = classify_src_tier_from_cpuinfo(cpuinfo);
    CHECK(result.tier == SrcQualityTier::Medium, "garbage content classifies as Medium (fail-open)");
    CHECK(result.label == "unknown", "garbage content labels as 'unknown'");
}

static void test_classify_empty_content_is_medium()
{
    auto result = classify_src_tier_from_cpuinfo("");
    CHECK(result.tier == SrcQualityTier::Medium, "empty content classifies as Medium (fail-open)");
    CHECK(result.label == "unknown", "empty content labels as 'unknown'");
}

static void test_classify_big_little_one_big_core_is_enough()
{
    // Mirrors aac_coder_select()'s "on big.LITTLE one big core is enough"
    // note (src/transcode.c) -- a mix of small and big cores should still
    // classify as Best as soon as one high-performance part id is seen.
    std::string cpuinfo =
        "processor\t: 0\n"
        "CPU part\t: 0xd03\n"        // Cortex-A53 (LITTLE)
        "processor\t: 1\n"
        "CPU part\t: 0xd0b\n";       // Cortex-A76 (big)
    auto result = classify_src_tier_from_cpuinfo(cpuinfo);
    CHECK(result.tier == SrcQualityTier::Best, "one big core among small cores still classifies as Best");
}

static void test_detect_src_tier_from_proc_cpuinfo_does_not_crash()
{
    // Whatever the actual host CPU is (the CI/dev box, not a Pi), this must
    // return *some* valid classification without throwing or crashing --
    // the real integration point for the fail-open contract when the file
    // is readable but the classifier is asked to reason about it.
    auto result = detect_src_tier_from_proc_cpuinfo();
    CHECK(result.tier == SrcQualityTier::Medium || result.tier == SrcQualityTier::Best,
          "detect_src_tier_from_proc_cpuinfo() returns a valid tier");
    CHECK(!result.label.empty(), "detect_src_tier_from_proc_cpuinfo() returns a non-empty label");
}

// ---------------------------------------------------------------------------
// SRC quality tier: mapping to libsamplerate converter type constants
// ---------------------------------------------------------------------------

static void test_src_converter_type_for_tier_mapping()
{
    CHECK(src_converter_type_for_tier(SrcQualityTier::Fast) == SRC_SINC_FASTEST,
          "Fast maps to SRC_SINC_FASTEST");
    CHECK(src_converter_type_for_tier(SrcQualityTier::Medium) == SRC_SINC_MEDIUM_QUALITY,
          "Medium maps to SRC_SINC_MEDIUM_QUALITY");
    CHECK(src_converter_type_for_tier(SrcQualityTier::Best) == SRC_SINC_BEST_QUALITY,
          "Best maps to SRC_SINC_BEST_QUALITY");
}

// ---------------------------------------------------------------------------
// SRC quality tier: process-wide g_src_quality default
//
// A test binary never calls main(), so it never publishes a real --src /
// auto-detect result -- it must still see the documented fail-open default
// (Medium, Auto) rather than an arbitrary or zero-initialised value. Same
// contract as g_output_format defaulting to native (48000/32/2).
// ---------------------------------------------------------------------------

static void test_g_src_quality_default_is_medium_auto()
{
    CHECK(g_src_quality.tier == SrcQualityTier::Medium,
          "g_src_quality.tier defaults to Medium when main() never ran");
    CHECK(g_src_quality.source == SrcQualitySource::Auto,
          "g_src_quality.source defaults to Auto when main() never ran");
}

// ---------------------------------------------------------------------------
// CLI --help text: docs/CLI sync check
//
// No existing test asserted the in-binary --help text and docs/
// AUTOSTREAM-MONITOR.md's usage block stay in sync (checked: no such test
// exists anywhere under core/monitor/tests or tests/). This is a cheap
// substitute -- it cannot exercise main()'s actual --help branch without
// linking ALSA/libsamplerate/AudioMonitor, but monitor_help_text() is the
// exact string main() prints (factored out for this reason), so asserting
// its content here is equivalent to asserting the real --help output.
// ---------------------------------------------------------------------------

static void test_help_text_mentions_every_flag()
{
    std::string help = monitor_help_text("/tmp/autostream_monitor.sock");

    CHECK(help.find("--socket PATH") != std::string::npos, "--help mentions --socket");
    CHECK(help.find("--log-level") != std::string::npos, "--help mentions --log-level");
    CHECK(help.find("--test-hooks") != std::string::npos, "--help mentions --test-hooks");
    CHECK(help.find("--compatible") != std::string::npos, "--help mentions --compatible");
    CHECK(help.find("--src LEVEL") != std::string::npos, "--help mentions --src LEVEL");
    CHECK(help.find("fast|medium|best") != std::string::npos,
          "--help enumerates the --src vocabulary");
    CHECK(help.find("/tmp/autostream_monitor.sock") != std::string::npos,
          "--help interpolates the given default socket path");
}

// ---------------------------------------------------------------------------
// Logger queue: ordering + byte format preserved
// ---------------------------------------------------------------------------

static void test_logger_ordering_and_format()
{
    logger_init(MonitorLogLevel::Spam);

    char tmp_path[] = "/tmp/test_monitor_utils_ordering_XXXXXX";
    int tmp_fd = ::mkstemp(tmp_path);
    CHECK(tmp_fd >= 0, "mkstemp for ordering capture file succeeded");
    if (tmp_fd < 0)
        return;

    {
        StderrRedirect redirect(tmp_fd);
        LOG_WARN("[test] ordering message A");
        LOG_INFO("[test] ordering message B");
        LOG_DEBUG("[test] ordering message C");
        CHECK(logger_test_wait_drained(1000), "queue drained within 1s (ordering test)");
    }
    ::close(tmp_fd);

    std::vector<std::string> lines = read_captured_lines(tmp_path);
    ::unlink(tmp_path);

    CHECK(lines.size() == 3, "exactly 3 lines captured");
    if (lines.size() == 3)
    {
        // Byte format: "<DD-Mon-YY HH:MM:SS>: [LEVEL] message" -- unchanged
        // from the pre-queue logger.  Check the "[LEVEL] message" suffix and
        // the ": " timestamp separator rather than the timestamp digits
        // themselves (those are inherently non-deterministic).
        CHECK(lines[0].find(": [WARN] [test] ordering message A") != std::string::npos,
              "line 0 is message A with WARN tag");
        CHECK(lines[1].find(": [INFO] [test] ordering message B") != std::string::npos,
              "line 1 is message B with INFO tag");
        CHECK(lines[2].find(": [DEBUG] [test] ordering message C") != std::string::npos,
              "line 2 is message C with DEBUG tag");
    }

    logger_init(MonitorLogLevel::Warn);  // restore quiet default for later tests
}

// ---------------------------------------------------------------------------
// Logger queue: drop counting under sustained pressure
// ---------------------------------------------------------------------------

static void test_logger_drop_counting()
{
    logger_init(MonitorLogLevel::Spam);

    // A pipe whose write end we redirect stderr to, but whose read end we
    // never drain during the flood: once its kernel buffer fills, further
    // writes from the logging thread block, so the queue backs up and
    // logger_log() has to start dropping messages once LOGGER_QUEUE_CAPACITY
    // is exceeded.
    int fds[2];
    CHECK(::pipe(fds) == 0, "pipe() for drop-counting test succeeded");

    // Shrink the pipe buffer so the flood below reliably exceeds the
    // combined pipe + 256-entry queue capacity without needing an
    // unreasonably large loop.
#ifdef F_SETPIPE_SZ
    ::fcntl(fds[1], F_SETPIPE_SZ, 4096);
#endif

    uint64_t dropped_during_flood = 0;

    {
        StderrRedirect redirect(fds[1]);

        // Distinct messages (varying the counter in the text) so duplicate
        // suppression does not collapse them into a single emitted line --
        // we want raw enqueue volume, not post-suppression volume.
        for (int i = 0; i < 2000; ++i)
            LOG_WARN("[test] drop-flood message %d", i);

        dropped_during_flood = logger_test_dropped_count();

        // Start draining the read end (in the background, non-blocking poll
        // loop -- see PipeDrain comment above) so the logging thread can
        // unblock and finish writing whatever made it into the queue, then
        // wait for the drain to complete.
        std::atomic<bool> stop_drain{false};
        std::thread drain_thread(pipe_drain_loop, fds[0], &stop_drain);
        CHECK(logger_test_wait_drained(2000), "queue drained after unblocking sink");
        stop_drain.store(true, std::memory_order_relaxed);
        drain_thread.join();
    }
    ::close(fds[0]);
    ::close(fds[1]);

    CHECK(dropped_during_flood > 0,
          "flood exceeding queue capacity behind a stalled sink actually dropped messages");

    // The flood was 2000 distinct messages into a 256-entry queue behind a
    // stalled sink -- some must have been dropped and counted.  The drop
    // counter resets to 0 once the logging thread emits the "[logger]
    // dropped N messages" summary as part of draining, so by the time
    // logger_test_wait_drained() returned true, logger_test_dropped_count()
    // is back at 0; the observable effect is captured via the assertion
    // above (drain completing implies the summary path ran without
    // deadlocking) -- explicitly re-check it reads 0 post-drain here.
    CHECK(logger_test_dropped_count() == 0,
          "drop counter reset to 0 after summary emitted on drain");

    logger_init(MonitorLogLevel::Warn);
}

// ---------------------------------------------------------------------------
// Logger queue: producer stays responsive while the sink is stalled
// (stall-simulation -- proves no caller-held mutex is ever held across the
// actual sink write, so a stalled sink cannot wedge another thread)
// ---------------------------------------------------------------------------

static void test_logger_stall_does_not_block_producer()
{
    logger_init(MonitorLogLevel::Spam);

    int fds[2];
    CHECK(::pipe(fds) == 0, "pipe() for stall-simulation test succeeded");

    // Shrink the pipe's kernel buffer to the minimum (one page) so it fills
    // -- and the logging thread's fwrite() blocks -- after only a handful of
    // short log lines, rather than needing tens of thousands of messages.
#ifdef F_SETPIPE_SZ
    ::fcntl(fds[1], F_SETPIPE_SZ, 4096);
#endif

    double wall_ms = -1.0;
    uint64_t dropped_before = 0;
    uint64_t dropped_after  = 0;

    {
        StderrRedirect redirect(fds[1]);

        // Fill the pipe (and, once that's full, the 256-entry queue) without
        // ever reading from fds[0] -- this is a stalled sink: a write() that
        // blocks for a long time. If something held a mutex across that
        // write, any other thread wanting the same mutex would wedge behind
        // it. Here, nothing holds a mutex across it -- that's what we're
        // proving.
        for (int i = 0; i < 4000; ++i)
            LOG_WARN("[test] stall-flood message %d", i);

        dropped_before = logger_test_dropped_count();

        // This is the crux of the test: simulate a concurrent thread doing
        // something latency-sensitive (in production, e.g. get_status() /
        // a RepeatController call under _repeat_mutex) by timing further
        // logger_log() calls while the sink is still fully stalled behind
        // the flood above. If a mutex were held across fwrite/fflush, this
        // would block for as long as the stalled write() -- i.e.
        // indefinitely, since nothing is draining fds[0]. Instead it must
        // return almost immediately every time, because logger_log() never
        // touches the sink itself.
        auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < 50; ++i)
            LOG_WARN("[test] responsiveness-probe %d", i);
        auto t1 = std::chrono::steady_clock::now();
        wall_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        dropped_after = logger_test_dropped_count();

        // Now unblock the stalled sink (background drain, see PipeDrain
        // comment above) and let the logging thread finish draining.
        std::atomic<bool> stop_drain{false};
        std::thread drain_thread(pipe_drain_loop, fds[0], &stop_drain);
        CHECK(logger_test_wait_drained(2000), "queue drained after unblocking stalled sink");
        stop_drain.store(true, std::memory_order_relaxed);
        drain_thread.join();
    }
    ::close(fds[0]);
    ::close(fds[1]);

    // The key evidence: 50 logger_log() calls made *while the sink was
    // still fully stalled* completed in well under a second combined --
    // proving the caller (the analogue of get_status()/_repeat_mutex
    // holders in production) was never blocked behind the wedged write().
    CHECK(wall_ms >= 0.0 && wall_ms < 500.0,
          "50 logger_log() calls during a stalled sink returned promptly (producer not blocked)");
    CHECK(dropped_after >= dropped_before,
          "drop counter is monotonic (queue-full path exercised, not a crash)");

    logger_init(MonitorLogLevel::Warn);
}

// ---------------------------------------------------------------------------
// logger_shutdown: bounded flush-on-shutdown
// ---------------------------------------------------------------------------

static void test_logger_shutdown_flushes_and_stops()
{
    logger_init(MonitorLogLevel::Spam);

    char tmp_path[] = "/tmp/test_monitor_utils_shutdown_XXXXXX";
    int tmp_fd = ::mkstemp(tmp_path);
    CHECK(tmp_fd >= 0, "mkstemp for shutdown capture file succeeded");
    if (tmp_fd < 0)
        return;

    {
        StderrRedirect redirect(tmp_fd);
        LOG_WARN("[test] shutdown message 1");
        LOG_WARN("[test] shutdown message 2");
        LOG_WARN("[test] shutdown message 2");  // duplicate: exercises repeat-summary flush too
        logger_shutdown();  // must drain the queue (and any repeat summary) before returning
    }
    ::close(tmp_fd);

    std::ifstream in(tmp_path);
    std::ostringstream contents;
    contents << in.rdbuf();
    in.close();
    ::unlink(tmp_path);

    CHECK(contents.str().find("shutdown message 1") != std::string::npos,
          "shutdown message 1 was flushed by logger_shutdown()");
    CHECK(contents.str().find("shutdown message 2") != std::string::npos,
          "shutdown message 2 was flushed by logger_shutdown()");
    CHECK(logger_test_queue_depth() == 0, "queue is empty after logger_shutdown()");

    // Restart logging for any subsequent tests / harness use in this process.
    logger_init(MonitorLogLevel::Warn);
}

// ---------------------------------------------------------------------------
// resize_fifo_pipe
// ---------------------------------------------------------------------------

static void test_resize_fifo_pipe_grows_a_real_fifo()
{
    char dir_template[] = "/tmp/test_monitor_utils_fifo_XXXXXX";
    char* dir = ::mkdtemp(dir_template);
    CHECK(dir != nullptr, "mkdtemp for FIFO test dir succeeded");
    if (dir == nullptr)
        return;

    std::string fifo_path = std::string(dir) + "/pipe";
    CHECK(::mkfifo(fifo_path.c_str(), 0600) == 0, "mkfifo succeeded");

    // Open the reader end first (O_NONBLOCK) so the writer's open() below
    // does not block waiting for a reader -- same ordering FifoWriter relies
    // on OwnTone to provide in production.
    int reader_fd = ::open(fifo_path.c_str(), O_RDONLY | O_NONBLOCK);
    CHECK(reader_fd >= 0, "reader open succeeded");

    int writer_fd = ::open(fifo_path.c_str(), O_WRONLY | O_NONBLOCK);
    CHECK(writer_fd >= 0, "writer open succeeded");

    if (writer_fd >= 0)
    {
        int granted = resize_fifo_pipe(writer_fd);
        CHECK(granted >= 262144, "resize_fifo_pipe grants at least 256 KiB");

        int read_back = ::fcntl(writer_fd, F_GETPIPE_SZ);
        CHECK(read_back == granted, "F_GETPIPE_SZ matches resize_fifo_pipe's return value");

        ::close(writer_fd);
    }

    if (reader_fd >= 0)
        ::close(reader_fd);
    ::unlink(fifo_path.c_str());
    ::rmdir(dir);
}
// ---------------------------------------------------------------------------
// Keyed rate limit
//
// Every test drives the limiter with a fake clock, captures the sink through
// a file, and re-initialises the logger before and after so no slot state
// leaks between tests.
// ---------------------------------------------------------------------------

static std::atomic<std::int64_t> g_fake_ns{0};

static std::int64_t fake_clock_ns()
{
    return g_fake_ns.load(std::memory_order_relaxed);
}

static void set_fake_seconds(double seconds)
{
    g_fake_ns.store(static_cast<std::int64_t>(seconds * 1.0e9), std::memory_order_relaxed);
}

static void rate_test_begin(MonitorLogLevel level = MonitorLogLevel::Warn)
{
    logger_init(level);
    set_fake_seconds(1.0);
    logger_test_set_clock(fake_clock_ns);
}

static void rate_test_end()
{
    logger_test_set_clock(nullptr);
    logger_init(MonitorLogLevel::Warn);
}

static bool contains(const std::string& text, const char* needle)
{
    return text.find(needle) != std::string::npos;
}

static void test_rate_second_call_in_window_is_suppressed()
{
    rate_test_begin();
    LogFileCapture capture;
    const LogSlot slot = log_key(LogKey::CaptureRingFull, 1);

    bool first = LOG_WARN_EVERY(slot, 5.0, "[test] rated %d", 1);
    set_fake_seconds(2.0);
    bool second = LOG_WARN_EVERY(slot, 5.0, "[test] rated %d", 2);

    std::vector<std::string> lines = capture.finish();
    CHECK(first, "T1 first call in a window is admitted");
    CHECK(!second, "T1 second call inside the window is suppressed");
    CHECK(lines.size() == 1, "T1 exactly one line written");
    rate_test_end();
}

static void test_rate_arguments_not_evaluated_when_suppressed()
{
    rate_test_begin();
    LogFileCapture capture;
    const LogSlot slot = log_key(LogKey::CaptureRingFull, 1);
    int evaluated = 0;

    LOG_WARN_EVERY(slot, 5.0, "[test] eval %d", ++evaluated);
    LOG_WARN_EVERY(slot, 5.0, "[test] eval %d", ++evaluated);
    LOG_WARN_EVERY(slot, 5.0, "[test] eval %d", ++evaluated);

    capture.finish();
    CHECK(evaluated == 1, "T2 arguments are evaluated only for the admitted call");
    rate_test_end();
}

static void test_rate_count_rides_on_the_next_line()
{
    rate_test_begin();
    LogFileCapture capture;
    const LogSlot slot = log_key(LogKey::CaptureRingFull, 1);

    LOG_WARN_EVERY(slot, 5.0, "[test] rated");
    set_fake_seconds(2.0);
    LOG_WARN_EVERY(slot, 5.0, "[test] rated");
    set_fake_seconds(3.0);
    LOG_WARN_EVERY(slot, 5.0, "[test] rated");
    set_fake_seconds(6.0);
    LOG_WARN_EVERY(slot, 5.0, "[test] rated");

    std::vector<std::string> lines = capture.finish();
    CHECK(lines.size() == 2, "T3 two lines written over two windows");
    if (lines.size() == 2)
    {
        CHECK(!contains(lines[0], "suppressed"), "T3 first line carries no count");
        CHECK(contains(lines[1], "[test] rated (2 more suppressed since the last, 5 s ago)"),
              "T3 second line carries the count and the time since the last line");
    }
    rate_test_end();
}

static void test_rate_keys_and_instances_are_independent()
{
    rate_test_begin();
    LogFileCapture capture;

    bool a = LOG_WARN_EVERY(log_key(LogKey::CaptureRingFull, 1), 5.0, "[test] a");
    bool b = LOG_WARN_EVERY(log_key(LogKey::CaptureRingFull, 2), 5.0, "[test] b");
    bool e = LOG_WARN_EVERY(log_key(LogKey::CaptureRingFull, 3), 5.0, "[test] e");
    bool c = LOG_WARN_EVERY(log_key(LogKey::SrcError, 1), 5.0, "[test] c");
    CHECK(a && b && c, "T4 different instances and keys have their own windows");
    CHECK(e, "T4 input 3 has a window of its own");
    CHECK(log_key(LogKey::CaptureRingFull, 3).index != log_key(LogKey::CaptureRingFull, 0).index,
          "T4 input 3 is its own slot, not the no-instance one");
    CHECK(log_key(LogKey::SrcError, 4).index == log_key(LogKey::SrcError, 0).index,
          "T4 instance 4, one past the last input, maps to the no-instance slot");

    CHECK(log_key(LogKey::SrcError, 9).index == log_key(LogKey::SrcError, 0).index,
          "T4 an instance past the end maps to the no-instance slot");
    CHECK(log_key(LogKey::SrcError, -1).index == log_key(LogKey::SrcError, 0).index,
          "T4 a negative instance maps to the no-instance slot");
    bool d = LOG_WARN_EVERY(log_key(LogKey::FifoOpened, 99), 5.0, "[test] d");
    CHECK(d, "T4 an out-of-range instance still logs");

    capture.finish();
    rate_test_end();
}

static void test_rate_disabled_level_does_not_touch_the_slot()
{
    rate_test_begin(MonitorLogLevel::Warn);
    LogFileCapture capture;
    const LogSlot slot = log_key(LogKey::RateWindowDiscarded, 1);

    bool first = LOG_DEBUG_EVERY(slot, 5.0, "[test] debug line");
    bool second = LOG_DEBUG_EVERY(slot, 5.0, "[test] debug line");
    CHECK(!first && !second, "T5 a disabled level writes nothing");

    logger_set_level(MonitorLogLevel::Debug);
    bool third = LOG_DEBUG_EVERY(slot, 5.0, "[test] debug line");
    CHECK(third, "T5 the first call after enabling the level is admitted at once");

    std::vector<std::string> lines = capture.finish();
    CHECK(lines.size() == 1 && !contains(lines[0], "suppressed"),
          "T5 the disabled calls were not counted");
    rate_test_end();
}

static void test_rate_sweep_reports_the_count_once()
{
    rate_test_begin();
    LogFileCapture capture;
    const LogSlot slot = log_key(LogKey::CaptureRingFull, 1);

    LOG_WARN_EVERY(slot, 5.0, "[test] rated");
    set_fake_seconds(2.0);
    LOG_WARN_EVERY(slot, 5.0, "[test] rated");
    LOG_WARN_EVERY(slot, 5.0, "[test] rated");

    set_fake_seconds(3.0);
    logger_test_rate_sweep();
    logger_test_wait_drained(1000);

    set_fake_seconds(7.0);
    logger_test_rate_sweep();
    logger_test_wait_drained(1000);
    logger_test_rate_sweep();
    logger_test_wait_drained(1000);

    set_fake_seconds(8.0);
    LOG_WARN_EVERY(slot, 5.0, "[test] rated");

    std::vector<std::string> lines = capture.finish();
    CHECK(lines.size() == 3, "T6 the line, one summary, and the next line");
    if (lines.size() == 3)
    {
        CHECK(contains(lines[1], "[WARN] [log] capture ring full, input 1: 2 more suppressed in 6 s"),
              "T6 the sweep writes one summary once the window has ended");
        CHECK(!contains(lines[2], "suppressed"),
              "T6 the next line does not repeat the reported count");
    }
    rate_test_end();
}

static void test_rate_lines_skip_the_identical_text_rule()
{
    rate_test_begin();
    LogFileCapture capture;
    const LogSlot slot = log_key(LogKey::CaptureRingFull, 1);

    for (int window = 0; window < 10; ++window)
    {
        set_fake_seconds(1.0 + 6.0 * window);
        LOG_WARN_EVERY(slot, 5.0, "[test] same text every window");
    }

    std::vector<std::string> lines = capture.finish();
    CHECK(lines.size() == 10, "T7 ten windows of identical text give ten lines");
    for (const std::string& line : lines)
        CHECK(!contains(line, "suppressing further duplicates"),
              "T7 no identical-text marker on a rated line");
    rate_test_end();
}

static void test_rate_concurrent_callers_elect_one_emitter()
{
    rate_test_begin();
    LogFileCapture capture;
    const LogSlot slot = log_key(LogKey::CaptureRingFull, 1);
    constexpr int kThreads = 4;
    constexpr int kCalls = 10000;
    std::atomic<int> admitted{0};

    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
        threads.emplace_back([&]
        {
            for (int i = 0; i < kCalls; ++i)
                if (LOG_WARN_EVERY(slot, 5.0, "[test] contended"))
                    admitted.fetch_add(1);
        });
    for (std::thread& t : threads)
        t.join();

    logger_flush_repeats();
    std::vector<std::string> lines = capture.finish();
    CHECK(admitted.load() == 1, "T8 exactly one thread wins the window");
    CHECK(lines.size() == 2, "T8 one line and one flushed summary");
    if (lines.size() == 2)
    {
        const char* at = std::strstr(lines[1].c_str(), "input 1: ");
        long long flushed = at ? std::atoll(at + std::strlen("input 1: ")) : -1;
        // Calls the losers counted between the winner's admission and its
        // write are reported on the winner's own line instead ("(N more
        // suppressed since the last ...)"), so under contention the count is
        // split between the two lines.
        const char* own = std::strstr(lines[0].c_str(), " (");
        long long on_line = own ? std::atoll(own + 2) : 0;
        CHECK(admitted.load() + on_line + flushed == kThreads * kCalls,
              "T8 emitted plus reported counts equal the number of calls");
    }
    rate_test_end();
}

static void test_rate_admit_preserves_errno()
{
    rate_test_begin();
    const LogSlot slot = log_key(LogKey::CaptureRingFull, 1);

    errno = ENOENT;
    logger_rate_admit(MonitorLogLevel::Warn, slot, 5.0);
    CHECK(errno == ENOENT, "T9 errno survives an admitted call");
    errno = EPIPE;
    logger_rate_admit(MonitorLogLevel::Warn, slot, 5.0);
    CHECK(errno == EPIPE, "T9 errno survives a suppressed call");
    rate_test_end();
}

static void test_rate_rearm_admits_inside_the_window()
{
    rate_test_begin();
    LogFileCapture capture;
    const LogSlot slot = log_key(LogKey::RateStep, 1);

    LOG_WARN_EVERY(slot, 60.0, "[test] rated");
    set_fake_seconds(2.0);
    bool suppressed = LOG_WARN_EVERY(slot, 60.0, "[test] rated");
    logger_rate_rearm(slot);
    bool rearmed = LOG_WARN_EVERY(slot, 60.0, "[test] rated");

    capture.finish();
    CHECK(!suppressed, "T10 the second call is inside the window");
    CHECK(rearmed, "T10 a re-armed slot admits the next call at once");
    rate_test_end();
}

static void test_rate_flush_and_init_handle_pending_counts()
{
    rate_test_begin();
    LogFileCapture capture;
    const LogSlot slot = log_key(LogKey::CaptureRingFull, 2);

    LOG_WARN_EVERY(slot, 5.0, "[test] rated");
    LOG_WARN_EVERY(slot, 5.0, "[test] rated");
    LOG_WARN_EVERY(slot, 5.0, "[test] rated");
    logger_flush_repeats();
    logger_test_wait_drained(1000);

    LOG_WARN_EVERY(slot, 5.0, "[test] rated");
    LOG_WARN_EVERY(slot, 5.0, "[test] rated");
    logger_init(MonitorLogLevel::Warn);
    logger_flush_repeats();
    bool after_init = LOG_WARN_EVERY(slot, 5.0, "[test] rated");

    std::vector<std::string> lines = capture.finish();
    CHECK(lines.size() == 3, "T11 first line, flushed summary, and the line after init");
    if (lines.size() == 3)
    {
        CHECK(contains(lines[1], "capture ring full, input 2: 2 more suppressed"),
              "T11 a flush reports the pending count inside the window");
    }
    CHECK(after_init, "T11 init cleared the window and the pending count");
    rate_test_end();
}

// Counts heap allocations made by the thread that has armed the counter.
static thread_local bool t_count_allocations = false;
static thread_local int t_allocations = 0;

__attribute__((noinline)) void* operator new(std::size_t size)
{
    if (t_count_allocations)
        ++t_allocations;
    if (void* p = std::malloc(size))
        return p;
    throw std::bad_alloc();
}

__attribute__((noinline)) void operator delete(void* p) noexcept { std::free(p); }
__attribute__((noinline)) void operator delete(void* p, std::size_t) noexcept { std::free(p); }

static void test_rate_suppressed_path_does_not_allocate()
{
    rate_test_begin();
    LogFileCapture capture;
    const LogSlot slot = log_key(LogKey::CaptureRingFull, 1);
    LOG_WARN_EVERY(slot, 5.0, "[test] rated");
    capture.finish();

    t_allocations = 0;
    t_count_allocations = true;
    int admitted = 0;
    for (int i = 0; i < 1000; ++i)
        if (LOG_WARN_EVERY(slot, 5.0, "[test] rated"))
            ++admitted;
    t_count_allocations = false;

    CHECK(admitted == 0, "T12 every call in the window is suppressed");
    CHECK(t_allocations == 0, "T12 the suppressed path does not allocate");
    rate_test_end();
}


// ---------------------------------------------------------------------------
// watchdog_restart_not_before
// ---------------------------------------------------------------------------

static void test_watchdog_restart_not_before()
{
    const double quick = 5.0;
    const double backoff = 5.0;

    CHECK(watchdog_restart_not_before(100.0, 0.0, quick, backoff) == 100.0,
          "T18 no recent restart: now");
    CHECK(watchdog_restart_not_before(100.0, 95.0, quick, backoff) == 100.0,
          "T18 exactly quick_death_s after a restart: now");
    CHECK(watchdog_restart_not_before(100.0, 90.0, quick, backoff) == 100.0,
          "T18 past quick_death_s: now");
    CHECK(watchdog_restart_not_before(100.0, 98.0, quick, backoff) == 103.0,
          "T18 inside quick_death_s: restarted_at + backoff_s, not now + backoff_s");
    CHECK(watchdog_restart_not_before(100.0, 99.9, quick, 2.0) == 101.9,
          "T18 the deadline is measured from the restart");
    CHECK(watchdog_restart_not_before(100.0, 96.0, quick, 2.0) == 100.0,
          "T18 inside quick_death_s but past restarted_at + backoff_s: now");
}


// ---------------------------------------------------------------------------
// Real-time thread helpers
// ---------------------------------------------------------------------------

// FPCR.FZ makes a subnormal product read as zero on aarch64. The operands are
// volatile so the compiler cannot fold the product at build time. Elsewhere
// the call is a no-op and only has to be harmless. It runs on its own thread
// because the mode is per thread.
static void test_flush_denormals()
{
    float product = 1.0f;
    std::thread t([&product]() {
        set_thread_flush_denormals();
        volatile float tiny = 1e-39f;
        volatile float half = 0.5f;
        product = tiny * half;
    });
    t.join();
#if defined(__aarch64__)
    CHECK(product == 0.0f, "T19 aarch64: subnormal product flushed to zero");
#else
    CHECK(std::isfinite(product), "T19 non-aarch64: call is harmless");
#endif
}

// The thread carries its label as a kernel name, cut to 15 characters.
static void test_thread_names()
{
    char got[32] = {0};
    char got_long[32] = {0};
    const RealtimeStatus before = realtime_status();
    int took = 0;
    std::thread t([&]() {
        took += set_thread_realtime("in2-process", 1) ? 1 : 0;
        pthread_getname_np(pthread_self(), got, sizeof(got));
        took += set_thread_realtime("a-label-longer-than-fifteen", 1) ? 1 : 0;
        pthread_getname_np(pthread_self(), got_long, sizeof(got_long));
    });
    t.join();
    CHECK(std::strcmp(got, "in2-process") == 0, "T20 thread named by its label");
    CHECK(std::strcmp(got_long, "a-label-longer-") == 0, "T20 long label cut to 15 characters");

    // Each call is counted as taken or refused (unprivileged, both refused).
    const RealtimeStatus after = realtime_status();
    CHECK(after.threads - before.threads == static_cast<uint64_t>(took),
          "T20 a granted call is counted");
    CHECK(after.threads_failed - before.threads_failed == static_cast<uint64_t>(2 - took),
          "T20 a refused call is counted");

    record_memory_locked(true);
    CHECK(realtime_status().memory_locked, "T20 memory locked recorded");
    record_memory_locked(false);
    CHECK(!realtime_status().memory_locked, "T20 and cleared");
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

int main()
{
    logger_init(MonitorLogLevel::Warn);   // silence log output during tests

    test_parse_log_level();
    test_protocol_log_level_name();
    test_get_monotonic_time();
    test_logger_set_get_level();

    // build_wav_header
    test_build_wav_header_fields_at_48k_32bit_stereo();
    test_build_wav_header_size_fields_reflect_data_bytes();
    test_build_wav_header_legacy_44100_16bit_stereo_unchanged();

    // dbfs_to_linear_threshold / linear_to_dbfs
    test_dbfs_linear_round_trip_across_range();

    // widen_s16_to_s32
    test_widen_s16_to_s32_left_justifies();

    // compute_should_capture_with_hold
    test_hold_disabled_matches_pre_hold_behaviour();
    test_hold_suppresses_session_end_within_window();
    test_hold_never_overrides_explicit_stop();
    test_hold_requires_an_active_session();

    // compute_should_renotify_capture_started
    test_renotify_never_fires_when_not_capturing();
    test_renotify_never_fires_when_repeat_disabled();
    test_renotify_never_fires_once_already_recording();
    test_renotify_respects_cadence_bound();

    // --src flag parsing
    test_parse_src_quality_tier_valid_values();
    test_parse_src_quality_tier_invalid_and_absent();
    test_src_quality_tier_name_round_trips();

    // CPU-part auto-detect classifier
    test_classify_cortex_a76_is_best();
    test_classify_cortex_a72_is_best();
    test_classify_cortex_a53_is_medium();
    test_classify_unknown_part_is_medium();
    test_classify_garbage_content_is_medium();
    test_classify_empty_content_is_medium();
    test_classify_big_little_one_big_core_is_enough();
    test_detect_src_tier_from_proc_cpuinfo_does_not_crash();

    // Tier -> libsamplerate converter type mapping
    test_src_converter_type_for_tier_mapping();

    // g_src_quality default (no main() ever ran)
    test_g_src_quality_default_is_medium_auto();

    // --help text / docs sync
    test_help_text_mentions_every_flag();

    test_resize_fifo_pipe_grows_a_real_fifo();

    test_logger_ordering_and_format();
    test_logger_drop_counting();
    test_logger_stall_does_not_block_producer();
    test_logger_shutdown_flushes_and_stops();

    // Keyed rate limit
    test_rate_second_call_in_window_is_suppressed();
    test_rate_arguments_not_evaluated_when_suppressed();
    test_rate_count_rides_on_the_next_line();
    test_rate_keys_and_instances_are_independent();
    test_rate_disabled_level_does_not_touch_the_slot();
    test_rate_sweep_reports_the_count_once();
    test_rate_lines_skip_the_identical_text_rule();
    test_rate_concurrent_callers_elect_one_emitter();
    test_rate_admit_preserves_errno();
    test_rate_rearm_admits_inside_the_window();
    test_rate_flush_and_init_handle_pending_counts();
    test_rate_suppressed_path_does_not_allocate();

    test_watchdog_restart_not_before();

    test_flush_denormals();
    test_thread_names();

    // The logging thread is a background std::thread owned by process-wide
    // state (g_logger); it must be stopped (joined) before main() returns,
    // or the std::thread destructor at static-destruction time will find it
    // still joinable and call std::terminate(). Mirrors the real daemon's
    // main() teardown call in autostream_monitor.cpp.
    logger_shutdown();

    if (g_failed == 0) {
        std::printf("OK  %d/%d tests passed\n", g_tests, g_tests);
        return 0;
    }
    std::fprintf(stderr, "FAIL %d/%d tests failed\n", g_failed, g_tests);
    return 1;
}
