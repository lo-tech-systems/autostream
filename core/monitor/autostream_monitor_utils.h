// =============================================================================
// autostream_monitor_utils.h
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Shared timing, logging, and string utilities used by all
// autostream_monitor translation units.
// =============================================================================

#pragma once

#include <samplerate.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>


// =============================================================================
// Audio format math
//
// Pure, header/format-agnostic helpers extracted so they can be exercised by
// tests that link only autostream_monitor_utils.cpp (no ALSA/libsamplerate,
// no AudioMonitor instance). Kept behaviourally identical to the code they
// were extracted from -- see the .cpp for provenance notes.
// =============================================================================

// Convert a dBFS threshold to the equivalent linear amplitude threshold, in
// [0.0, 1.0]. 0 dBFS and above clamp to 1.0; the result is floored at
// 1/32768 (the smallest representable step for a 16-bit source) so a very
// negative dBFS threshold never collapses to a threshold of exactly 0.0.
float dbfs_to_linear_threshold(float dbfs);

// Convert a linear float peak amplitude (expected range [0.0, 1.0], but not
// clamped on input) to dBFS. Silence (<= 0.0) maps to -90.0 dBFS, which is
// also the floor applied to any quieter-than-that positive result.
float linear_to_dbfs(float peak_linear);

// Build a standard 44-byte canonical PCM WAV header (RIFF/WAVE, one "fmt "
// sub-chunk of 16 bytes, audio_format = 1 i.e. WAVE_FORMAT_PCM) for the
// given format. data_bytes is the size of the eventual "data" sub-chunk;
// pass 0 for a placeholder header whose size fields get patched later (the
// RIFF and data chunk-size fields are the only ones that depend on
// data_bytes -- every other field is a pure function of rate/bits/channels).
//
// byte_rate and block_align are derived from bits/channels, never hardcoded,
// so the header can never drift from the actual wire format it describes.
std::array<std::uint8_t, 44> build_wav_header(int rate,
                                               int bits,
                                               int channels,
                                               std::uint32_t data_bytes = 0);

// The monitor's S16 -> S32 widening convention: left-justify the 16-bit
// sample into the top of a 32-bit word by shifting
// left 16 bits. This places an S16_LE fallback capture's samples at the
// same full-scale dynamic range a native S32_LE capture already occupies,
// so downstream DSP (which only ever sees the widened int32 stream) cannot
// tell the two capture paths apart. Used by AlsaCapture::read()'s S16
// fallback loop (autostream_monitor_io.cpp); extracted here as a pure,
// header-inline function purely so the convention itself is unit-testable
// without an ALSA device.
inline constexpr std::int32_t widen_s16_to_s32(std::int16_t sample)
{
    // Shift through the unsigned type: left-shifting a negative signed value
    // is undefined before C++20, and this is built as C++17. The round trip
    // is value-preserving on any two's-complement target and compiles to the
    // same instruction.
    return static_cast<std::int32_t>(
        static_cast<std::uint32_t>(static_cast<std::int32_t>(sample)) << 16);
}


// =============================================================================
// Output format descriptor
//
// Replaces the compile-time AudioMonitor::OUTPUT_RATE/OUTPUT_BITS/
// OUTPUT_CHANNELS constexprs with a process-wide runtime descriptor, so a
// single binary can serve either wire format:
//
//   - "native"     48000 Hz / 32-bit / 2ch -- the default.
//   - "compatible" 44100 Hz / 16-bit / 2ch -- for stock (upstream) OwnTone and
//                  pre-48k owntone-mini builds, whose named-pipe input is
//                  fixed at 44.1k/16 and cannot be reconfigured.
//
// The wire-edge narrowing happens at both producer edges: deliver_output()
// (autostream_monitor_io.cpp) branches once per block between float -> int32
// (native) and float -> int16 (compatible, src_float_to_short_array), and
// the replay path's convert_to_pipe_format() (autostream_repeat_buffer.h,
// called from autostream_repeat.cpp) branches the same way between <<16
// widening (native) and s16 passthrough (compatible). Both modes are fully
// functional -- --compatible starts and produces a byte-correct
// 44.1kHz/16-bit wire.
// =============================================================================

enum class OutputFormatMode
{
    Native,      // 48000 Hz / 32-bit / 2ch (default)
    Compatible,  // 44100 Hz / 16-bit / 2ch (--compatible)
};

// Human-readable mode name used both in the "output_format" status JSON
// field and in log lines ("native" / "compatible").
const char* output_format_mode_name(OutputFormatMode mode);

struct OutputFormatDescriptor
{
    int rate     = 48000;
    int bits     = 32;
    int channels = 2;
    OutputFormatMode mode = OutputFormatMode::Native;

    // Bytes per interleaved output frame (all channels). Derived, never
    // hand-rolled, so a future format never drifts from this single source
    // of truth (mirrors the historical AudioMonitor::output_bytes_per_frame()
    // rationale).
    int bytes_per_frame() const { return channels * (bits / 8); }
};

// Process-wide output format descriptor. Default-constructed to native
// (48000/32/2), matching the native compile-time constants exactly so every
// consumer that never calls main() (i.e. every test binary) sees the
// defaults unchanged.
//
// Publication argument (same as g_test_pin_src_ratio in
// autostream_monitor_dsp.cpp): main() writes this exactly once, from
// command-line parsing, strictly before AudioMonitor is constructed and
// therefore strictly before any capture/process/control/repeat thread is
// started. From that point on it is read-only for the remainder of the
// process. A plain global with no atomics/locking is therefore sufficient --
// there is no concurrent writer, and every reader thread's first read
// happens-after main()'s write via the thread-creation calls that precede it
// (the same happens-before argument the C++ standard gives std::thread
// construction). Defined in autostream_monitor_utils.cpp.
extern OutputFormatDescriptor g_output_format;


// =============================================================================
// SRC (sample-rate converter) quality tier
//
// Selects the libsamplerate converter used for the main stereo FIFO-output
// conversion (InputChannel::start(), autostream_monitor_io.cpp -- the
// _src_state created at src_new()). Three tiers, trading CPU for passband:
// fast (SRC_SINC_FASTEST, today's fixed behaviour), medium
// (SRC_SINC_MEDIUM_QUALITY), best (SRC_SINC_BEST_QUALITY). The mono
// ID-tap/fingerprint resampler (autostream_id_tap.h) is a separate
// converter instance and stays SRC_SINC_FASTEST unconditionally regardless
// of this tier -- it is not in scope.
//
// No runtime switching: the tier is read once, at src_new() time, when an
// input starts. libsamplerate has no notion of changing a converter's type
// after construction, so a tier change only takes effect the next time an
// input is (re)started -- in practice, a monitor restart. See the
// src_converter_type_for_tier() call site in autostream_monitor_io.cpp.
// =============================================================================

enum class SrcQualityTier
{
    Fast,
    Medium,
    Best,
};

// Where the active tier came from -- an explicit --src flag, or the
// CPU-part auto-detect fallback. Reported in status JSON's "src_source"
// field and the startup log line so field logs show provenance without
// guessing.
enum class SrcQualitySource
{
    Auto,
    Flag,
};

// "fast" / "medium" / "best" -- used in --src parsing, the startup log
// line, and the status JSON "src_quality" field.
const char* src_quality_tier_name(SrcQualityTier tier);

// "auto" / "flag" -- status JSON "src_source" field.
const char* src_quality_source_name(SrcQualitySource source);

// Parse a --src LEVEL token ("fast"/"medium"/"best", case-sensitive --
// matches the vocabulary the backend composes into monitor_args.env
// verbatim, no alias table needed). Returns true and sets *out_tier on
// success; returns false (leaving *out_tier untouched) if text is anything
// else. Callers fail OPEN on false: WARN and fall back to auto-detect
// rather than exiting, so a corrupted env file never keeps the appliance
// down (see main()'s --src handling in autostream_monitor.cpp). Unrelated
// to parse_monitor_log_level()'s alias handling above -- there is no
// legacy --src vocabulary to stay compatible with.
bool parse_src_quality_tier(const std::string& text, SrcQualityTier* out_tier);

// Auto-detect result: the chosen tier plus a short provenance label for the
// startup log line and (informally) for debugging -- e.g. "cortex-a72",
// "cortex-a53", "unknown".
struct SrcAutoDetectResult
{
    SrcQualityTier tier;
    std::string    label;
};

// Pure classifier: given the *contents* of /proc/cpuinfo (or any text using
// the same "CPU part\t: 0x.." line format), decide the auto-detect SRC
// tier. Factored out from file I/O specifically so the CPU-part table is
// unit-testable against fixed strings without a real /proc filesystem.
//
// Cortex-A72 (0xd08) / Cortex-A76 (0xd0b) -> Best. Every other recognised
// part id (including Cortex-A53 0xd03 and the small in-order cores
// enumerated by owntone-mini's aac_coder_select(), src/transcode.c), any
// content with no "CPU part" line at all (unknown/garbage), and empty
// content all classify as Medium -- there is no path to Fast here; Fast is
// reachable only via an explicit --src override (see the header comment on
// the SRC quality tier section above). This mirrors the general shape of
// aac_coder_select()'s /proc/cpuinfo scan (same line format, same
// first-match-wins-the-question idiom) but answers a different question
// (big out-of-order cores -> higher SRC quality here, vs. small in-order
// cores -> the fast AAC coder there) and is independent of the autostream
// Python hardware classifier (is_high_performance_pi(), core/
// autostream_system_stats.py), which keys on the device-tree model string instead of
// CPU part ids. The two classifiers must agree in spirit (both should call
// a Pi 4/5 "high tier") but are deliberately separate mechanisms with no
// shared code -- this one has no device-tree dependency, that one has no
// cpuinfo dependency.
SrcAutoDetectResult classify_src_tier_from_cpuinfo(const std::string& cpuinfo_content);

// Reads /proc/cpuinfo and applies classify_src_tier_from_cpuinfo() to its
// contents. An unreadable file (permissions, non-Linux host, container
// without /proc) is treated exactly like empty content -- Medium tier,
// "unknown" label -- fail-open, never a hard failure or exception.
SrcAutoDetectResult detect_src_tier_from_proc_cpuinfo();

// Maps a tier to the libsamplerate converter type constant (SRC_SINC_
// FASTEST/MEDIUM_QUALITY/BEST_QUALITY) passed to src_new() for the main
// stereo FIFO-output converter. Kept as a pure mapping (no I/O, no
// src_new() call) so it is unit-testable without linking libsamplerate's
// library -- only its header, for the SRC_SINC_* constants.
int src_converter_type_for_tier(SrcQualityTier tier);

// Process-wide SRC quality state. Same publication argument as
// g_output_format above and g_test_pin_src_ratio in
// autostream_monitor_dsp.cpp: main() writes this exactly once, from
// command-line parsing / auto-detect, strictly before AudioMonitor (and
// therefore InputChannel::start()'s src_new() call) is reachable. From that
// point on it is read-only. Default-constructed to {Medium, Auto} -- the
// same fail-open default a fresh process would auto-detect to on
// unreadable /proc/cpuinfo -- so a test binary that never calls main() (and
// therefore never publishes a real value) still sees a sane, documented
// default rather than an arbitrary one.
struct SrcQualityState
{
    SrcQualityTier   tier   = SrcQualityTier::Medium;
    SrcQualitySource source = SrcQualitySource::Auto;
};
extern SrcQualityState g_src_quality;


// =============================================================================
// FIFO pipe sizing
//
// Used by the output stage's FifoWriter (autostream_fifo_writer.cpp), the
// only writer on the audio FIFO.
// =============================================================================

// Requested pipe capacity, via F_SETPIPE_SZ. At the native 48000 Hz/32-bit/
// 2ch output format (384,000 B/s) this gives the writer about 2.7 s of
// headroom to ride out a reader stall before FifoWriter's own backlog (see
// its class comment) has to start queuing instead, well ahead of the
// kernel's much smaller default. An unprivileged process cannot request
// more than /proc/sys/fs/pipe-max-size regardless of this value -- 1 MiB on
// the appliances this daemon ships on, i.e. this exact figure -- so
// resize_fifo_pipe() below is a best-effort call: F_GETPIPE_SZ reports
// whatever the kernel actually granted, and a failed F_SETPIPE_SZ just
// leaves the fd at its (smaller) default pipe size rather than failing the
// open. The kernel frees a pipe's buffer the moment both ends are closed, so
// the size is never sticky across a close -- it has to be (and is)
// requested again on every open/reopen.
inline constexpr int kFifoPipeBytes = 1024 * 1024;

// Best-effort F_SETPIPE_SZ(fd, kFifoPipeBytes), then F_GETPIPE_SZ to read
// back what the kernel actually granted (it may round up to a page multiple,
// or grant less than requested if fs.pipe-max-size is lower). Returns the
// granted size in bytes, or -1 if either fcntl() call failed -- fd is left
// at whatever capacity it already had, and errno is left as that failing
// call set it, for the caller to log.
int resize_fifo_pipe(int fd);


// =============================================================================
// Thread scheduling
//
// Real-time (SCHED_FIFO) priorities for the audio-critical threads, so a
// transient CFS descheduling can no longer lose source samples or force
// silence-padding. Capture is highest since a missed ALSA period is
// unrecoverable; output is lowest of the four since a late FIFO write still
// has the writer's own backlog to absorb it (see kFifoPipeBytes above).
// =============================================================================

constexpr int kRtPrioCapture = 60;
constexpr int kRtPrioProcess = 58;
constexpr int kRtPrioReplay  = 56;
constexpr int kRtPrioOutput  = 54;

// Best-effort SCHED_FIFO promotion for the calling thread. Requires
// CAP_SYS_NICE (granted via the systemd unit's LimitRTPRIO); on any other
// host this simply fails and the thread carries on at normal priority.
// thread_label is used only in the log line, to identify which thread
// called in. Never fatal. Returns whether it took, and counts it either way
// (realtime_status()).
bool set_thread_realtime(const char* thread_label, int priority);

// What get_status reports as "realtime": threads that asked for real-time
// scheduling and got it, those that were refused (both since the daemon
// started), and whether mlockall() succeeded.
struct RealtimeStatus
{
    uint64_t threads        = 0;
    uint64_t threads_failed = 0;
    bool     memory_locked  = false;
};
RealtimeStatus realtime_status();
void           record_memory_locked(bool locked);

// Flush subnormal floats to zero on the calling thread (FPCR.FZ on aarch64,
// a no-op elsewhere). Each real-time audio thread calls it after
// set_thread_realtime(), so filters decaying in digital silence never reach
// the slow subnormal path. set_thread_realtime() also names the thread with
// its label, cut to the kernel's 15 characters.
void set_thread_flush_denormals();


// =============================================================================
// Timing
// =============================================================================

// Returns the current monotonic clock time in seconds.
// Monotonic time is used throughout so that NTP adjustments or system clock
// changes do not affect silence detection timing.
double get_monotonic_time();

// Minimum playback hold: live-input session-end suppression
// (suppression point (a)). Pure decision function factored out of
// InputChannel::update_silence_state() so it is unit-testable without a
// running capture channel.
//
// Once a source starts playback it owns playback for minimum_playback_seconds;
// during that window an elapsed-silence session-end is suppressed even
// though is_above_threshold has already gone false. This affects ONLY the
// should_capture value used for the session start/stop decision -- callers
// must keep reporting the raw is_above_threshold (unaffected) for is_silent
// status/VU purposes, and must keep feeding TrackGapDetector the raw
// per-block peak independently of this function's result, so the hold never
// touches track-change detection.
//
// is_above_threshold: raw debounced "signal present" state, already
//   accounting for silence_seconds (see update_silence_state()).
// allow_capture: explicit capture gate (set_allow_capture()); the hold never
//   overrides an explicit stop -- if this is false the result is always false.
// capturing: whether a capture session is currently active (pre-edge state).
// capture_start_time: monotonic timestamp the current session started, or
//   0.0 if there is no active session.
// now: current monotonic time.
// minimum_playback_seconds: configured hold duration; 0 disables the hold
//   entirely, in which case this function returns exactly
//   (is_above_threshold && allow_capture), matching pre-hold behaviour.
inline bool compute_should_capture_with_hold(bool is_above_threshold,
                                              bool allow_capture,
                                              bool capturing,
                                              double capture_start_time,
                                              double now,
                                              int minimum_playback_seconds)
{
    bool hold_active = capturing
                     && minimum_playback_seconds > 0
                     && capture_start_time > 0.0
                     && (now - capture_start_time) < static_cast<double>(minimum_playback_seconds);
    return (is_above_threshold || hold_active) && allow_capture;
}

// Earliest time the watchdog may restart an input found stopped at `now`.
// Inside quick_death_s of the watchdog's last restart of the input:
// restarted_at + backoff_s (never earlier than now).  Otherwise: now.
inline double watchdog_restart_not_before(double now, double restarted_at,
                                          double quick_death_s, double backoff_s)
{
    if (restarted_at > 0.0 && now - restarted_at < quick_death_s)
        return std::max(now, restarted_at + backoff_s);
    return now;
}

// Replay-takeover re-notify. RepeatController::notify_capture_started()
// is an EDGE notification -- InputChannel calls it exactly once, on the
// should_capture false->true transition. If that single call lands while a
// live-interrupt fade, a discard, or an already-armed probation is in
// flight, decide_repeat_transition() Ignores it with no pending state
// latched, by design -- but that means nothing re-raises CaptureStarted
// once the blocking condition clears, or if the replay ends by some other
// route (disable/re-enable, discard) while this input is still capturing:
// the swallowed session would otherwise never start.
//
// This pure function decides whether InputChannel's capture loop -- the
// same thread that already calls handle_session_edges() once per processed
// audio block -- should call notify_capture_started() AGAIN this iteration,
// while capturing continues, at a bounded cadence, so the controller keeps
// getting a chance to admit the session as soon as it is able to.
//
// capturing: this input's current _capturing state.
// repeat_enabled: RepeatController::enabled() fast mirror. Checked
//   separately from recording_wanted (which folds "disabled" into its own
//   false) so a disabled controller never re-notifies.
// recording_wanted: RepeatController::recording_wanted(this input) fast
//   mirror -- true once the controller is actually Recording/Pending for
//   this input, at which point re-notifying would be pure overhead (every
//   matrix cell it could hit is a defensive/idempotent NoOp -- see the
//   CaptureStarted state x event table comment above decide_repeat_
//   transition() in autostream_monitor.h).
// now: current monotonic time.
// last_notify_time: monotonic timestamp of the most recent
//   notify_capture_started() call for this input's current session (the
//   original edge call, or a previous re-notify), 0.0 if none this session.
// interval_seconds: minimum spacing between re-notify attempts.
//
// Returns true when a re-notify should fire now.
inline bool compute_should_renotify_capture_started(bool capturing,
                                                      bool repeat_enabled,
                                                      bool recording_wanted,
                                                      double now,
                                                      double last_notify_time,
                                                      double interval_seconds)
{
    if (!capturing || !repeat_enabled || recording_wanted)
        return false;
    return (last_notify_time <= 0.0) || ((now - last_notify_time) >= interval_seconds);
}


// =============================================================================
// Logging
// =============================================================================

enum class MonitorLogLevel
{
    Warn = 0,
    Info = 1,
    Debug = 2,
    Spam = 3,
};

// Parse a case-insensitive log level string into the enum.  The platform
// aliases "fatal", "log", "warning", and "warn" all map to MonitorLogLevel::Warn.
// Returns true on success; false if the text is unrecognised.
bool parse_monitor_log_level(const std::string& text, MonitorLogLevel* out_level);

// Initialise the logger to the given level and (idempotently) start the
// dedicated logging thread if it is not already running.  Called once from
// main(), but safe to call again (e.g. from tests) -- it only resets the
// duplicate-suppression bookkeeping and leaves an already-running logging
// thread in place.
void logger_init(MonitorLogLevel level);

// Read the current log level (atomic; no lock taken).
MonitorLogLevel logger_get_level();

// Set the current log level, flushing any pending repeat summary first.
void logger_set_level(MonitorLogLevel level);

// Flush any pending "suppressed N duplicates" summary, and the rate
// limiter's pending counts, into the logging queue.  This only enqueues the
// summary lines -- it does not itself wait
// for the message to reach the sink.  Called internally by logger_shutdown()
// and logger_set_level(); exposed for tests that want to force the summary
// to be queued without stopping the logging thread.
void logger_flush_repeats();

// Emit one log message at the given level.  Implements duplicate suppression
// and log-level filtering.  Formats the message and hands it to a bounded
// queue (LOGGER_QUEUE_CAPACITY entries) drained by a dedicated logging
// thread; never blocks on file I/O itself.  If the queue is full the message
// is dropped and counted (see logger_test_dropped_count()) rather than
// applying backpressure to the caller.  Safe to call from any thread
// concurrently, including while holding an unrelated lock (e.g.
// RepeatController's _repeat_mutex) -- that was the point of this design:
// no caller-held mutex is ever held across the actual fwrite()/fflush().
void logger_log(MonitorLogLevel level, const char* fmt, ...);

// Convert a MonitorLogLevel to the name used in JSON protocol responses.
const char* protocol_log_level_name(MonitorLogLevel level);

// Number of pending formatted log lines the bounded queue holds before
// logger_log() starts dropping (and counting) messages instead of blocking
// the caller.  Sized to absorb a multi-second sink stall at normal logging
// rates without unbounded memory growth.
inline constexpr std::size_t LOGGER_QUEUE_CAPACITY = 256;

// Stop the dedicated logging thread, flushing the queue (including any
// pending duplicate-suppression summary, via an internal logger_flush_repeats()
// call) within a bounded wait (~1s).  Call once from main() during teardown,
// after the daemon's last logger_log() call.  If the sink is still stalled
// when the wait expires, the logging thread is detached rather than joined
// -- any not-yet-written queued lines are lost and the thread is leaked for
// the remainder of process exit.  That is an accepted best-effort outcome
// for a crash/teardown path; it is not expected in steady-state operation,
// where the thread drains promptly.  Safe to call even if logger_init() was
// never called (the thread is simply not running).  logger_init() can be
// called again afterwards to restart logging (used by tests).
void logger_shutdown();

// ---------------------------------------------------------------------------
// Test-only introspection.
//
// These exist so the logging thread's queueing/dropping/draining behaviour
// can be exercised deterministically in unit tests, without a running
// daemon and without scraping stderr for side effects.
// ---------------------------------------------------------------------------

// Number of messages dropped because the queue was full, since the last
// time the "[logger] dropped N messages" summary was emitted (that summary
// resets the count to 0 as it is written).
std::uint64_t logger_test_dropped_count();

// Number of messages currently queued and not yet handed to the sink.
std::size_t logger_test_queue_depth();

// Block until the queue has fully drained (all queued lines handed to the
// sink) or timeout_ms elapses.  Returns true if the queue drained before the
// timeout.  Note: "handed to the sink" means fwrite() was called; if the
// sink itself is stalled, the drain can still be mid-flight on the one
// in-flight line when this returns false.
bool logger_test_wait_drained(int timeout_ms = 1000);

// Replace the clock the rate limiter reads, in nanoseconds (nullptr restores
// CLOCK_MONOTONIC).  Set it before any thread logs through a rated site.
void logger_test_set_clock(std::int64_t (*clock_ns)());

// Run the rate limiter's window-end scan on the calling thread.  Summaries
// are queued rather than written, so the logging thread stays the sink's
// only writer; follow with logger_test_wait_drained().
void logger_test_rate_sweep();

#define LOG_WARN(...)  logger_log(MonitorLogLevel::Warn,  __VA_ARGS__)
#define LOG_INFO(...)  logger_log(MonitorLogLevel::Info,  __VA_ARGS__)
#define LOG_DEBUG(...) logger_log(MonitorLogLevel::Debug, __VA_ARGS__)
#define LOG_SPAM(...)  logger_log(MonitorLogLevel::Spam,  __VA_ARGS__)

// ---------------------------------------------------------------------------
// Keyed rate limit.
//
// A rated site names a key (and, for per-input sites, the 1-based input
// number) and a window in seconds.  The first call in a window is written;
// calls inside the window are only counted.  The count rides on the next
// line written for the key and, if nothing else is written, on a summary
// line when the window ends.  A rated line skips the identical-text rule
// above, since it is already limited.
//
// The decision (logger_rate_admit) is lock-free, allocates nothing and reads
// the same CLOCK_MONOTONIC as get_monotonic_time(), so it is safe on the
// real-time threads.  The macro arguments after the window are evaluated
// only when the call is admitted.  The macros evaluate level and slot twice:
// they must be free of side effects.
// ---------------------------------------------------------------------------

enum class LogKey : std::uint8_t
{
    CaptureRingFull,
    FifoReaderStalled,
    OutputLiveWaitTimeout,
    OutputSchedulingGap,
    RateStep,
    RateMismatch,
    SrcError,
    FifoOpenFailed,
    FifoNotPipe,
    FifoOpened,
    FifoBrokenPipe,
    FifoWriteError,
    RateWindowDiscarded,
    RateClassCandidate,
    WatchdogRestarted,
    WatchdogRestartFailed,
    WatchdogQuickDeath,
    ControlAcceptFailed,
    Count
};

// Instances per key: 0 means "no instance", inputs are numbered from 1.
inline constexpr int kLogKeyInstances = 4;

struct LogSlot
{
    std::uint16_t index;
};

// An instance outside [0, kLogKeyInstances) maps to 0.
constexpr LogSlot log_key(LogKey key, int instance = 0)
{
    const int inst = (instance >= 0 && instance < kLogKeyInstances) ? instance : 0;
    return LogSlot{static_cast<std::uint16_t>(
        static_cast<int>(key) * kLogKeyInstances + inst)};
}

// True if a line may be written now: the level is enabled and the slot's
// window has ended.  Otherwise the call is counted and false is returned.
// Preserves errno.
bool logger_rate_admit(MonitorLogLevel level, LogSlot slot, double seconds);

// Write one admitted line.  Does not re-check the level.  Returns true once
// the line has been handed to the queue (the queue may still drop it).
bool logger_log_rated(MonitorLogLevel level, LogSlot slot, const char* fmt, ...)
    __attribute__((format(printf, 3, 4)));

// Let the next call in this slot be admitted at once.
void logger_rate_rearm(LogSlot slot);

// Evaluates to true if the line was admitted and queued.
#define LOG_EVERY_(lvl, slot, secs, ...) \
    (logger_rate_admit((lvl), (slot), (secs)) \
        && logger_log_rated((lvl), (slot), __VA_ARGS__))
#define LOG_WARN_EVERY(slot, secs, ...)  LOG_EVERY_(MonitorLogLevel::Warn,  slot, secs, __VA_ARGS__)
#define LOG_INFO_EVERY(slot, secs, ...)  LOG_EVERY_(MonitorLogLevel::Info,  slot, secs, __VA_ARGS__)
#define LOG_DEBUG_EVERY(slot, secs, ...) LOG_EVERY_(MonitorLogLevel::Debug, slot, secs, __VA_ARGS__)


// =============================================================================
// Memory usage snapshot
//
// A self-contained facility (no dependency on the repeat feature's own
// /proc/meminfo reader in autostream_repeat.cpp) for the periodic
// memory-usage log line: process RSS/peak/locked from /proc/self/status,
// system-wide available/swap from /proc/meminfo, and glibc heap/arena
// figures from mallinfo2()/malloc_info(). Kept here, rather than in
// autostream_repeat.cpp, so it is reachable from AudioMonitor (which has no
// repeat-specific dependency) and from a test binary that links only this
// translation unit.
// =============================================================================

struct MemorySnapshot
{
    unsigned long rss_kib            = 0;  // /proc/self/status VmRSS
    unsigned long hwm_kib            = 0;  // /proc/self/status VmHWM (peak RSS)
    unsigned long lck_kib            = 0;  // /proc/self/status VmLck (mlockall'd)
    unsigned long mem_available_kib  = 0;  // /proc/meminfo MemAvailable
    unsigned long swap_used_kib      = 0;  // /proc/meminfo SwapTotal - SwapFree
    unsigned long heap_inuse_bytes   = 0;  // mallinfo2(): uordblks + hblkhd
    unsigned long heap_held_bytes    = 0;  // mallinfo2(): arena + hblkhd
    int           malloc_arenas      = -1; // malloc_info() "<heap nr=" count; -1 if unavailable
};

// Populates a MemorySnapshot from /proc/self/status, /proc/meminfo, and
// glibc's mallinfo2()/malloc_info(). Returns false only if /proc/self/status
// could not be opened (a non-Linux host, or a sandboxed process without
// /proc) -- every other source is best-effort, and a missing/unparseable
// field is simply left at its zero-initialised default rather than failing
// the whole call. Safe to call from any thread: it touches no shared
// process state beyond the read-only kernel interfaces and glibc's own
// internal locking inside mallinfo2()/malloc_info().
bool read_memory_snapshot(MemorySnapshot& out);

// Pure formatter for the periodic memory-usage log line -- factored out of
// AudioMonitor::log_memory_line() so the exact wording is unit-testable
// without a running daemon. arena_chunks/arena_spare/arena_target/
// chunk_bytes are RepeatController::arena_stats()'s outputs; capturing_inputs
// is the count of InputChannel objects currently capturing. reason, when
// non-null and non-empty, is appended as " - <reason>" (used for the
// end-of-capture-session line; the periodic cadence line passes nullptr).
std::string format_memory_line(const MemorySnapshot& m,
                                size_t                arena_chunks,
                                size_t                arena_spare,
                                size_t                arena_target,
                                size_t                chunk_bytes,
                                int                   capturing_inputs,
                                const char*           reason);


// =============================================================================
// CLI --help text
// =============================================================================

// Full "autostream_monitor --help" text, with default_socket_path
// interpolated into the --socket line. Factored out of main() (rather than
// left as an inline fprintf format string) purely so a unit test can assert
// its content -- e.g. that it mentions every flag main() actually parses --
// without linking ALSA/libsamplerate/AudioMonitor. main() is still the only
// production caller; this is not a general-purpose formatting utility.
std::string monitor_help_text(const std::string& default_socket_path);
