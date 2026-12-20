// =============================================================================
// autostream_monitor.h
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Header for the autostream audio monitor daemon.
//
// This native daemon replaces the previous Python AudioMonitor/sounddevice/
// ffmpeg pipeline.  It runs as a long-lived service, captures from up to two
// ALSA USB inputs, performs silence detection, rate correction, EQ/gain
// processing, and writes a 48 kHz stereo PCM stream to a named FIFO.
//
// Python remains responsible for higher-level orchestration, UI, settings, and
// playback-backend control.  At runtime it configures and polls the daemon via
// a newline-delimited JSON socket API.
//
// Documentation split:
//   - This header documents the code-facing API, object model, and invariants.
//   - docs/AUTOSTREAM-MONITOR-API.md is the canonical external protocol
//     reference for commands, responses, examples, and integration behavior.
//   - docs/AUTOSTREAM-MONITOR.md covers what the daemon is, how it runs, its
//     command-line options, and its processing order.
//
// Build dependencies:
//   apt-get install libasound2-dev libsamplerate0-dev libtwolame-dev libmpg123-dev
//   g++ -std=c++17 -O2 -o autostream_monitor \
//       autostream_monitor.cpp \
//       autostream_monitor_dsp.cpp \
//       autostream_monitor_io.cpp \
//       autostream_monitor_utils.cpp \
//       autostream_repeat.cpp \
//       -lasound -lsamplerate -lpthread -ltwolame -lmpg123
// =============================================================================

#pragma once

#include "autostream_monitor_utils.h"
#include "autostream_track_gap_detector.h"
#include "autostream_input_activity.h"
#include "autostream_dc_blocker.h"
#include "autostream_hiss_reducer.h"
#include "autostream_test_noise.h"
#include "autostream_repeat_buffer.h"
#include "autostream_id_tap.h"
#include "autostream_spsc_ring.h"
#include "autostream_recorder_queue.h"
#include "autostream_published.h"
#include "autostream_id_ring.h"
#include "autostream_wake.h"
#include "autostream_output_stage.h"
#include "autostream_input_lifecycle.h"
#include "autostream_replay_session.h"
#include "autostream_dvr_transport.h"
#include "autostream_dvr_recording.h"

#include <algorithm>
#include <string>
#include <vector>
#include <array>
#include <deque>
#include <set>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <memory>
#include <cstdint>
#include <functional>
#include <optional>
#include <sys/time.h>      // struct timeval for SO_RCVTIMEO

#include <alsa/asoundlib.h>
#include <samplerate.h>

// Build identifier compiled into the monitor binary and reported via the
// socket API.  This is intentionally maintained in source so an older running
// binary can be detected after an update if the monitor rebuild failed.
inline constexpr char AUTOSTREAM_MONITOR_BUILD[] = "0.8.3";


// =============================================================================
// AlsaDeviceInfo
//
// Describes one ALSA capture device as returned by list_alsa_capture_devices().
// =============================================================================

struct AlsaDeviceInfo
{
    std::string hw_name;        // ALSA hw:* address, e.g. "hw:1,0" or "hw:CARD=CODEC,DEV=0"
    std::string card_name;      // Human-readable card name, e.g. "Cubilux"
    std::string device_name;    // Human-readable device name, e.g. "USB Audio"
};

// Returns all ALSA capture devices visible on the system.
// Uses snd_device_name_hint() so it reflects the current hardware state.
std::vector<AlsaDeviceInfo> list_alsa_capture_devices();


// =============================================================================
// InputConfig
//
// Configuration for one capture channel.  Supplied by Python via the socket.
// =============================================================================

struct InputConfig
{
    std::string alsa_device;               // e.g. "hw:1,0" or "hw:CARD=CODEC,DEV=0"
    float       silence_threshold_dbfs       = -66.0f; // dBFS level below which is silent
    int         silence_seconds              = 30;      // silence duration before stopping
    float       track_change_silence_seconds = 1.25f;  // gap duration (s) that marks a track boundary [0.5, 5.0]
    int         minimum_playback_seconds     = 30;      // minimum playback hold, seconds; 0 disables [0, 300]
    std::string input_type;                 // "turntable", "cd" or "line"; empty when the coordinator sent none, which behaves as "line"
    bool        dynamic_rate_matching        = false;  // follow the delivered rate (see RateEstimator); off = fixed-rate behaviour
    int         start_after_ms               = kStartAfterDefaultMs;  // activity gate requirement [30, 250], every input
};


// =============================================================================
// EqBand
//
// Parameters for one band of the parametric equaliser.
// Coefficients are computed from these using the RBJ Audio EQ Cookbook.
// =============================================================================

struct EqBand
{
    enum class Type
    {
        Peak,
        LowShelf,
        HighShelf,
        LowPass,
        HighPass
    };

    Type  type     = Type::Peak;
    float freq_hz  = 1000.0f;
    float gain_db  = 0.0f;       // not used for LowPass / HighPass
    float q        = 0.707f;
};


// =============================================================================
// BiquadFilter
//
// A single second-order IIR filter section implemented as Direct Form I.
// Operates on interleaved stereo float samples (left-right pairs).
// =============================================================================

// One biquad's normalised coefficients (a0 = 1).
struct BiquadCoeffs
{
    float b0 = 1.0f, b1 = 0.0f, b2 = 0.0f;
    float a1 = 0.0f, a2 = 0.0f;
};

class BiquadFilter
{
public:
    BiquadFilter();

    // Compute and store normalised coefficients for the given EQ band.
    // sample_rate is the rate at which this filter will be called.
    void configure(const EqBand& band, float sample_rate);

    // Set coefficients directly (b0, b1, b2, a1, a2 -- a0 assumed = 1).
    void set_coefficients(float b0, float b1, float b2, float a1, float a2);
    void set_coefficients(const BiquadCoeffs& c) { set_coefficients(c.b0, c.b1, c.b2, c.a1, c.a2); }
    BiquadCoeffs coefficients() const { return BiquadCoeffs{_b0, _b1, _b2, _a1, _a2}; }

    // Process n_frames of interleaved stereo float samples in-place.
    void process(float* samples, int n_frames);

    // As process(), with the coefficients moving linearly from `from` at the
    // first frame to `to` at the last, which they are left at. Used for the
    // one block in which a new EQ setting takes over, so the change is not a
    // step. Every coefficient set on the way is a stable filter when both
    // ends are (the stable (a1, a2) region is convex).
    void process_ramped(float* samples, int n_frames, const BiquadCoeffs& from,
                        const BiquadCoeffs& to);

    // Reset all delay-line state to zero.
    void reset();

private:
    float _b0, _b1, _b2;   // feedforward coefficients
    float _a1, _a2;         // feedback coefficients (a0 normalised out)

    // Per-channel delay-line state (index 0 = left, index 1 = right).
    float _x1[2], _x2[2];  // previous two input samples
    float _y1[2], _y2[2];  // previous two output samples
};


// =============================================================================
// EqProgram, EqChain, EqRunner
//
// An EQ setting reaches an audio thread as an EqProgram: the coefficients of
// each band that is not flat, computed by the control thread that set it
// (EqChain::set_bands()) and published without a lock (Published<T>). The
// audio thread runs it with an EqRunner: a fixed array of filters, so no
// allocation, trigonometry or lock happens on that thread.
//
// EqChain also keeps the band list itself, for cold readers (get_bands()).
// =============================================================================

inline constexpr int kMaxEqBands = 16;   // validate_eq_bands() refuses more

struct EqProgram
{
    uint8_t      count = 0;              // bands in use, flat ones left out
    BiquadCoeffs band[kMaxEqBands];
};

class EqChain
{
public:
    EqChain();

    // Replace all bands.  Holds the mutex only long enough to swap the pointer.
    // Safe to call from any thread at any time.
    void set_bands(const std::vector<EqBand>& bands, float sample_rate);

    // Return the current band list.  The returned shared_ptr is immutable;
    // compare its address against a cached copy to detect changes.
    std::shared_ptr<const std::vector<EqBand>> get_bands() const;

    // The sample rate at which the current bands were configured.
    float sample_rate() const;

    // The published program, for EqRunner.
    const Published<EqProgram>& program() const { return _program; }

private:
    mutable std::mutex                          _mutex;
    std::shared_ptr<const std::vector<EqBand>>  _bands;
    float                                        _sample_rate = 0.0f;
    Published<EqProgram>                         _program;      // written under _mutex
};

// True for a band that leaves the audio as it is: a Peak, LowShelf or
// HighShelf at exactly 0 dB. A LowPass or HighPass always shapes the audio.
bool eq_band_is_identity(const EqBand& band);

// Replaces `filters` with one freshly reset filter per band that is not an
// identity band, in band order. An identity biquad is not exact in float, so
// leaving it out keeps a flat band from touching the audio at all, and the
// bands that are set still run. Each caller rebuilds whenever a new band
// list is published, so a band moved off 0 dB is back from the next block.
void build_eq_filters(const std::vector<EqBand>& bands, float sample_rate,
                      std::vector<BiquadFilter>& filters);

// The same bands as an EqProgram: identity bands left out, at most
// kMaxEqBands kept. Control threads.
EqProgram make_eq_program(const std::vector<EqBand>& bands, float sample_rate);

// Runs an EqChain's program on one audio thread. Picks a newly published
// program up at the start of a block: with the same number of bands (a slider
// moved) each filter keeps its state; otherwise every filter starts from zero.
class EqRunner
{
public:
    void process(const EqChain& chain, float* samples, int n_frames);

    // Zero every filter and re-read the program on the next block (a new
    // session, or a discontinuity such as a replay loop seam).
    void reset();

private:
    void adopt(const EqProgram& program);

    std::array<BiquadFilter, kMaxEqBands> _filters;
    std::array<BiquadCoeffs, kMaxEqBands> _ramp_from;   // a slider move's old coefficients
    bool     _ramp_pending = false;                     // ramp to the new ones next block
    int      _count = 0;
    uint32_t _seen  = 0;
};

// Multiplies n_frames of interleaved stereo by `target`. When that differs
// from `applied` (the gain the previous block ended on) the gain moves
// linearly across the block, landing exactly on `target` at the last frame,
// so a gain change (or an auto-trim cut) is not a step. A NaN `applied`
// means none yet: start at `target`. Unchanged, it is the plain multiply
// (skipped at unity), bit-identical to before.
inline void apply_gain_ramped(float* samples, int n_frames, float& applied, float target)
{
    if (n_frames <= 0)
        return;
    if (std::isnan(applied))
        applied = target;
    if (target == applied)
    {
        if (target != 1.0f)
            for (int i = 0; i < n_frames * 2; ++i)
                samples[i] *= target;
        return;
    }
    const float from = applied;
    const float step = (target - from) / static_cast<float>(n_frames);
    for (int f = 0; f < n_frames; ++f)
    {
        const float g = (f == n_frames - 1) ? target : from + step * static_cast<float>(f + 1);
        samples[2 * f]     *= g;
        samples[2 * f + 1] *= g;
    }
    applied = target;
}


// =============================================================================
// OutputGainState
//
// A snapshot of the current output-side gain state returned by
// OutputProcessor::get_gain_state() and included in get_status responses.
// =============================================================================

struct OutputGainState
{
    float manual_gain_db;    // configured manual output gain (set_output_gain)
    bool  auto_trim_enabled; // whether auto-trim is currently active
    float auto_trim_db;      // current auto-trim cut in dB (always <= 0)
    float effective_gain_db; // manual_gain_db + auto_trim_db
};


// =============================================================================
// OutputProcessor
//
// Applies a user-configurable parametric EQ to the output stream, applies
// manual and automatic output gain, and tracks clipping.  There is one
// instance owned by AudioMonitor; a reference to it is threaded into every
// InputChannel so each process thread can call apply() from the same location
// in the signal chain.
//
// Design notes:
//
//   EQ: set_bands() publishes an EqProgram (see EqChain); apply(), called by
//   the output thread only, runs it with an EqRunner. A flat EQ is a program
//   of no bands and costs one sequence load per block. The filter state
//   persists across input handoffs so the output stream is continuous.
//
//   Output gain: after the EQ step, apply() multiplies every sample by the
//   effective linear gain derived from manual_gain_db + auto_trim_db.  Both
//   values are read as atomics with relaxed ordering; a one-block lag on change
//   is imperceptible.  When both are zero the multiply loop is skipped entirely.
//
//   Auto-trim: when enabled, apply() detects post-gain clipping (peak > 1.0)
//   and cuts auto_trim_db by exactly the overshoot in dB, clamped to
//   AUTO_TRIM_FLOOR_DB.  The trim accumulates downward within a session (it is
//   never boosted back) and is reset to 0 by reset_auto_trim(), which is called
//   by AudioMonitor on input handoff (set_allow_capture(true)) and on stop_input.
//   Enabling auto-trim via set_auto_trim_enabled(true) also resets the trim.
//   The CAS keep-minimum loop in apply() handles the brief concurrent window
//   during handoff safely.
//
//   Clip tracking: the clip scan always runs, after the output gain step, so
//   it reflects the true final level seen before float-to-int16 conversion.
//   _clip_peak_linear is updated via a CAS keep-maximum loop;
//   poll_clip_overshoot_dbfs() exchanges it for 0.0f (matching the
//   poll_peak_dbfs reset pattern on inputs).
// =============================================================================

class OutputProcessor
{
public:
    OutputProcessor();

    // Replace all output EQ bands. Safe to call from any thread at any time;
    // the output thread picks the change up at its next block.
    void set_bands(const std::vector<EqBand>& bands, float sample_rate);

    // Apply the output EQ, output gain, and auto-trim to n_frames of
    // interleaved stereo float samples in-place, then scan for clipping.
    // Signal chain within apply():
    //   1. Output EQ (no bands when flat)
    //   2. Effective output gain = manual_gain_db + auto_trim_db (skipped at 0)
    //   3. Clip scan (always runs; updates _clip_peak_linear)
    //   4. Auto-trim update (when enabled and clipping detected)
    // The output thread only.
    void apply(float* samples, int n_frames);

    // Set the manual output gain applied after the output EQ.
    // gain_db must be in [OUTPUT_GAIN_MIN_DB, OUTPUT_GAIN_MAX_DB].
    // Safe to call from any thread at any time; a one-block lag is acceptable.
    void set_manual_gain(float gain_db);

    // Enable or disable automatic output trimming.
    // When enabled, apply() reacts to post-EQ/gain clipping by cutting the
    // trim enough to prevent equivalent future clipping.  The trim only cuts,
    // never boosts, and accumulates within a session (reset by reset_auto_trim).
    // Enabling and disabling both reset the current trim to 0.0 dB, so
    // turning it off restores the level live (ramped over one block).
    // Safe to call from any thread at any time.
    void set_auto_trim_enabled(bool enabled);

    // Reset the auto-trim attenuation to 0.0 dB.
    // Called by AudioMonitor on input handoff (set_allow_capture(true)) and on
    // stop_input so each new capture session starts from zero trim.
    // Does not change whether auto-trim is enabled.
    // Safe to call from any thread at any time.
    void reset_auto_trim();

    // The reset behind reset_auto_trim() with no log line: one atomic
    // exchange, returning the trim that was in force. For a caller that
    // holds a lock the output thread also takes and logs once it has let
    // go, through log_auto_trim_reset().
    float take_auto_trim();
    static void log_auto_trim_reset(float previous_trim_db);

    // Return the maximum absolute sample value (in dB above 0 dBFS) seen
    // since the last call, and atomically reset the accumulator to zero.
    // Returns 0.0f when no sample has exceeded 1.0 in absolute value.
    // Safe to call from any thread; uses a single atomic exchange.
    float poll_clip_overshoot_dbfs();

    // The same value without resetting the accumulator.
    float peek_clip_overshoot_dbfs() const;

    // Return a snapshot of the current output gain state.
    // Safe to call from any thread at any time.
    OutputGainState get_gain_state() const;

    // Manual gain range enforced by validate_output_gain_db().
    static constexpr float OUTPUT_GAIN_MIN_DB = -10.0f;
    static constexpr float OUTPUT_GAIN_MAX_DB = +10.0f;

    // Maximum attenuation the auto-trim is allowed to accumulate.
    static constexpr float AUTO_TRIM_FLOOR_DB = -10.0f;

private:
    // ── Band configuration ────────────────────────────────────────────────────
    EqChain _eq_chain;   // COW store; set_bands() publishes, apply() reads lazily

    // ── Filter and gain state (the output thread's own) ────────────────────────
    EqRunner _eq;
    float    _gain_applied = 1.0f;   // linear gain the last block ended on

    // ── Manual output gain ────────────────────────────────────────────────────
    // Written by set_manual_gain() (control thread), read by apply() (process
    // thread).  Relaxed ordering is sufficient; a one-block lag is acceptable.
    std::atomic<float> _manual_gain_db{0.0f};

    // ── Auto-trim state ───────────────────────────────────────────────────────
    // _auto_trim_enabled: written by set_auto_trim_enabled() (control thread),
    //   read by apply() (process thread).  Relaxed ordering is sufficient.
    // _auto_trim_db: written by apply() via a CAS keep-minimum loop when
    //   clipping is detected, and reset to 0 by set_auto_trim_enabled(true) and
    //   reset_auto_trim().  The auto-trim only accumulates downward, so the CAS
    //   loop handles concurrent calls during the brief input-handoff window.
    std::atomic<bool>  _auto_trim_enabled{false};
    std::atomic<float> _auto_trim_db{0.0f};

    // ── Clip accumulator ──────────────────────────────────────────────────────
    // Maximum absolute sample value seen since the last poll_clip_overshoot_dbfs()
    // call.  1.0 == 0 dBFS; values above 1.0 indicate clipping.
    // Updated with a CAS keep-maximum loop in apply(); reset via exchange(0)
    // in poll_clip_overshoot_dbfs().
    std::atomic<float> _clip_peak_linear{0.0f};
};


// =============================================================================
// RateEstimator
//
// Measures the actual sample rate of an ALSA capture device.  Every time the
// capture thread reads a block of frames, it calls feed().  RateEstimator
// accumulates frames over a rolling window and uses an IIR filter to produce a
// smoothed estimate of the true input rate.  This estimate is used to set the
// libsamplerate conversion ratio so that long-term clock drift between the
// source device and the Pi is corrected without audible pitch artefacts.
// =============================================================================

// Test-only (--test-pin-src-ratio, gated behind --test-hooks): pins the SRC
// ratio to the nominal reset() value so golden-reference runs are
// byte-deterministic. Defined in autostream_monitor_dsp.cpp (see the full
// rationale there); written once by main() before any thread starts.
extern bool g_test_pin_src_ratio;

// What the rate detector currently believes about the device.
enum class RateLockState : int
{
    Acquiring = 0,   // the last plausible detector window was not in the nominal's class, or none yet
    Locked    = 1,   // the last plausible detector window agreed with the nominal
    Mismatch  = 2,   // matching is off and enough windows agree on a different standard rate
};

class RateEstimator
{
public:
    RateEstimator();

    // Reset state and set the reference rates.  negotiated_rate is what ALSA
    // opened the device at; it is never stepped.  seed_rate is the nominal to
    // start from, and 0 means "use negotiated_rate".  input_index (1 to 3) is
    // only used in log lines.  Call this before the capture thread starts,
    // each time capture starts on a device.
    void reset(int negotiated_rate, int output_rate, int seed_rate = 0, int input_index = 0);

    // Any thread.  Dynamic rate matching on lets the detector move the
    // nominal to the standard rate the device really delivers; off, the
    // detector only reports.  Takes effect at the next detector window close.
    void set_dynamic_rate_matching(bool on);

    // Capture thread only: a recovered xrun lost an unknown number of frames
    // inside the current detector window, so that window is not evidence.
    void mark_capture_loss();

    // Call this from the capture thread each time n_frames new frames arrive.
    // wall_time should be the current monotonic clock time in seconds.
    // After each completed measurement window, the published ratio and rate
    // atomics are updated so other threads can read them without contention.
    void feed(int n_frames, double wall_time);

    // Returns the ratio to pass to libsamplerate: output_rate / estimated_input_rate.
    // Safe to call from any thread.  Reads an atomic -- no lock taken.
    double src_ratio() const;

    // Returns the IIR-smoothed estimate of the actual input rate (Hz).
    // Safe to call from any thread.  Reads an atomic -- no lock taken.
    double estimated_input_rate() const;

    // Any thread, relaxed loads.  dynamic_rate_matching() returns what
    // set_dynamic_rate_matching() last stored, which can lead the value the
    // capture thread has acted on by at most one detector window.
    RateLockState lock_state() const;
    int           mismatch_rate() const;     // 0, or the standard rate the device delivers while matching is off
    uint32_t      relock_count() const;      // steps of the nominal since reset()
    bool          dynamic_rate_matching() const;

    // Plain reads of capture-thread fields: valid only before the capture
    // thread is spawned, after it is joined, and in tests.
    int nominal_rate() const;
    int negotiated_rate() const;

private:
    // ── Capture-thread-only state ─────────────────────────────────────────────
    // These fields are read and written exclusively by the capture thread via
    // feed() and reset().  No synchronisation is needed for them.

    // Current nominal: seeded by reset(), stepped by the detector when dynamic
    // rate matching is on, put back to _negotiated_rate when it is turned off.
    int    _input_rate;
    int    _output_rate;
    double _smoothed_rate;
    double _window_start_time;
    long   _window_frame_count;
    bool   _initialised;
    int    _adjustment_count;   // number of windows completed; used to ramp window duration

    int    _negotiated_rate;        // what ALSA negotiated; never stepped
    int    _input_index;            // 1 to 3, for log lines; 0 in tests
    double _detect_start_time;      // detector window start (monotonic seconds)
    long   _detect_frames;          // frames delivered in the current detector window
    bool   _detect_tainted;         // an ALSA xrun fell inside the current detector window
    bool   _servo_tainted = false;  // ... inside the current servo window: it is discarded
    int    _run_class;              // class of the current run: a standard rate or the nominal; 0 = none
    int    _run_count;              // consecutive plausible windows in _run_class, saturates at DETECT_AGREE_WINDOWS
    bool   _rate_matching_applied;  // the flag value the capture thread last acted on
    bool   _mismatch_warned;        // the WARN for the current mismatch was written; the cleared INFO follows only then

    // ── Published values (written by capture thread, read by any thread) ──────
    // After each completed measurement window, feed() atomically publishes the
    // updated ratio and rate.  All other internal state stays private above.
    // Note: std::atomic<double> may not be lock-free on ARMv6, but is correct
    // regardless; these values are updated at most once every 10 seconds.
    // The monitor only ships on 64-bit OS (32-bit is supported solely for
    // autostream-dial, which has no monitor), and on aarch64
    // std::atomic<double> is is_always_lock_free (verified; the linked
    // binary has no libatomic dependency). This also covers the per-block
    // _stall_since atomics. See docs/AUTOSTREAM-MONITOR.md "Atomics and
    // lock-freedom".
    std::atomic<double> _published_ratio;   // output_rate / smoothed_rate
    std::atomic<double> _published_rate;    // smoothed_rate (Hz)

    // Cross-thread detector values.  The flag is written by the control
    // thread and read by the capture thread once per detector window; the
    // other three are written by the capture thread and read by status.
    // Relaxed everywhere, like the published ratio and rate.
    std::atomic<bool>     _rate_matching_enabled;
    std::atomic<int>      _published_lock_state;    // RateLockState as int
    std::atomic<int>      _published_mismatch_hz;   // 0, or the rate the device delivers
    std::atomic<uint32_t> _relock_count;

    // Maximum (steady-state) measurement window.  At startup the window is
    // ramped from 1 second up to this value over the first WINDOW_SECONDS
    // completed windows (i.e. windows of 1 s, 2 s, … 10 s).  This lets the
    // SRC ratio converge quickly on the first capture session while avoiding
    // audible artefacts from abrupt ratio changes during steady-state playback.
    static constexpr double WINDOW_SECONDS = 10.0;

    // IIR smoothing factor.  0.15 means each new measurement contributes 15%
    // of the new estimate and 85% carries over from the previous estimate.
    static constexpr double ALPHA = 0.15;

    // A servo measurement is blended only when within this fraction of the
    // current nominal.
    static constexpr double BAND_FRACTION = 0.05;

    // Rate detector.  Independent of the servo above: it closes a window on
    // the first read that brings the delivered frame count to at least
    // DETECT_WINDOW_FRAMES, so the frame count is exact and only the elapsed
    // time carries error.  Defined in frames so the duration does not depend
    // on the ALSA period size.
    static constexpr long   DETECT_WINDOW_FRAMES = 6144;

    // Consecutive plausible windows in one class needed to act on it, and to
    // clear a reported mismatch.
    static constexpr int    DETECT_AGREE_WINDOWS = 3;

    // A window is in a standard rate's class when within this fraction of it.
    // Narrower than BAND_FRACTION, so after a step the servo always finds the
    // true rate in band.
    static constexpr double CLASS_HALF_WIDTH = 0.035;

    // A window measuring below this took far longer than any real device
    // needs (a stall or data resuming after a gap) and is discarded.  The
    // floor actually applied is the lower of this and half the nominal, so a
    // device that negotiated a very low rate can still lock.
    static constexpr double DETECT_MIN_PLAUSIBLE_HZ = 16000.0;

    static constexpr std::array<int, 3> STANDARD_RATES = {32000, 44100, 48000};

    // A step is logged at INFO at most this often per input; others at DEBUG.
    static constexpr double STEP_LOG_INTERVAL_SECONDS = 10.0;

    // The mismatch WARN is written at most this often per input.
    static constexpr double MISMATCH_LOG_INTERVAL_SECONDS = 60.0;

    // The servo window: measures over a ramping window, blends in-band
    // measurements and republishes.
    void update_servo_window(double wall_time);
    void restart_servo(double now);
    void publish_ratio_and_rate();

    // The detector window.
    void close_detector_window(double now);
    void apply_mode_change(bool enabled, double now);
    void step_to(int new_nominal, double now);
    void report_mismatch(int delivered);
    int  classify(double measured) const;
    void clear_run();
    void publish_lock(RateLockState s);
};


// =============================================================================
// AlsaCapture
//
// Wraps a single ALSA PCM capture device.  Configured for:
//   - S32_LE format (signed 32-bit little-endian) requested first; falls
//     back to S16_LE if the device does not support 32-bit. read() always
//     hands back samples in the monitor's common 32-bit
//     internal representation regardless of which format was negotiated --
//     see read()'s comment for the widening convention.
//   - Interleaved stereo (2 channels)
//   - Highest available capture rate not exceeding 48000 Hz
//   - Hardware period of approximately 1024 frames
// =============================================================================

class AlsaCapture
{
public:
    AlsaCapture();
    ~AlsaCapture();

    // Open the device and configure hardware parameters.
    // Automatically selects the highest available capture rate <= 48000 Hz.
    // Requests SND_PCM_FORMAT_S32_LE first; falls back to SND_PCM_FORMAT_S16_LE
    // if the device rejects 32-bit. captured_as_s32() reports which one won.
    // Returns true on success; logs and returns false on any ALSA error.
    bool open(const std::string& hw_device, int channels = 2);

    // Close the device and release the ALSA handle.
    void close();

    // Read up to n_frames frames into buf (interleaved int32, n_frames * channels
    // values), always in the monitor's common 32-bit internal representation:
    // samples occupy the full 32-bit dynamic range (matches what libsamplerate's
    // src_int_to_float_array/src_float_to_int_array assume, i.e. AV_SAMPLE_FMT_S32-
    // style "24-in-32 left-justified" scaling). If the hardware negotiated
    // SND_PCM_FORMAT_S32_LE, ALSA already presents samples at this scale and
    // they are copied through unchanged. If it fell back to SND_PCM_FORMAT_S16_LE,
    // each 16-bit sample is left-shifted by 16 bits here (on the capture thread,
    // integer-only, no allocation once the internal scratch buffer has grown to
    // its steady-state size) so a downstream consumer never needs to know which
    // format was actually negotiated.
    //
    // Waits at most kReadWaitMs for a period to be ready, so a caller that
    // wants to stop is never held longer than that: a device can be open
    // and deliver nothing (an S/PDIF adapter whose source is off, a stalled
    // device). The result says which:
    //   Frames  *frames_out frames read (may be fewer than n_frames)
    //   NoData  nothing yet; call again
    //   Xrun    an overrun (or suspend) was recovered; frames were lost
    //   Fatal   unrecoverable (the device has gone); stop and reopen
    enum class ReadResult { Frames, NoData, Xrun, Fatal };
    static constexpr int kReadWaitMs = 100;
    ReadResult read(int32_t* buf, int n_frames, int* frames_out);

    // The period size that ALSA negotiated with the hardware.
    // Acquires _read_mutex; safe to call from any thread.
    int  period_frames() const;

    // The sample rate selected by the monitor and accepted by ALSA.
    // Valid only while is_open() is true; returns 0 after close().
    // Acquires _read_mutex; safe to call from any thread.
    int  actual_rate()   const;

    // True if the hardware negotiated SND_PCM_FORMAT_S32_LE; false if capture
    // fell back to SND_PCM_FORMAT_S16_LE. Valid only while is_open() is true.
    // Acquires _read_mutex; safe to call from any thread.
    bool captured_as_s32() const;

    // Acquires _read_mutex; safe to call from any thread.
    bool is_open()       const;

    // True for a device the kernel's timer drives (snd-aloop): no clock of
    // its own, and delivering nothing is its idle. Set at open; capture
    // thread only.
    bool timer_driven() const { return _timer_driven; }

private:
    // _read_mutex serialises close() against read(), is_open(), period_frames(),
    // and actual_rate().  All readers of _pcm, _period_frames, and _actual_rate
    // must hold this mutex, because close() (called from the stop/main thread)
    // writes all three fields concurrently with the capture thread reading them.
    // InputChannel::stop() joins the capture thread before it closes, so in
    // practice close() never waits; if it did, read() returns within
    // kReadWaitMs plus one non-blocking read.
    mutable std::mutex _read_mutex;

    snd_pcm_t* _pcm           = nullptr;
    int        _period_frames = 0;
    int        _actual_rate   = 0;
    int        _channels      = 2;
    bool       _captured_s32  = false;
    bool       _timer_driven  = false;

    // Scratch buffer used only when the device negotiated S16_LE, to hold the
    // raw 16-bit read before widening into the caller's int32 buffer. Grown
    // (never shrunk) by read() itself, on the capture thread -- same
    // resize-if-needed pattern InputChannel::capture_thread_func() already
    // uses for its own period buffer: the size is stable after the first call
    // for the lifetime of an open session, so this is not a steady-state
    // allocation.
    std::vector<int16_t> _s16_scratch;
};


// =============================================================================
// FifoWriter
//
// Writes raw PCM data to a named FIFO (mkfifo pipe) watched by OwnTone.
// The file descriptor is opened and kept in O_NONBLOCK mode throughout:
//
//   - If no reader has the FIFO open yet (ENXIO), try_open() fails silently;
//     the next write() call will retry.  This prevents blocking the process
//     thread while OwnTone is starting up.
//
//   - If the pipe buffer is full (EAGAIN), the bytes the pipe would not
//     accept are queued in a bounded backlog (_backlog) instead of being
//     dropped, and delivered -- in order, ahead of the next call's new data
//     -- once the reader catches up. The fd is never closed for this: a
//     reader stall is backpressure, not an error, and closing would only
//     force a resync that the backlog makes unnecessary. Frame alignment
//     survives by construction, since the backlog is a plain byte queue
//     that always resumes exactly where the pipe stopped accepting.
//     Only when the backlog itself would grow past its cap (a reader
//     stalled long enough to queue more than one second of audio) is data
//     actually lost: the whole backlog is dropped and a throttled warning
//     logged. Audio is also lost when the pipe cannot be opened (the block
//     is discarded), when a write fails hard (the backlog goes with the fd)
//     and when end_stream() drops a backlog nobody read. Every loss path
//     is counted; see counters().
//
//   - If the reader has gone away (EPIPE/EBADF), the fd is closed and the
//     backlog dropped -- there is nothing to resume once the peer is gone,
//     so the next write() call reopens and starts clean.
//
// Thread safety: the output thread only (OutputStage), which applies control
// threads' changes itself (OutputStage::post()); before that thread starts
// and after it stops, the owning thread. FifoWriter has no mutex of its own.
// The exceptions are stalled_seconds(), counters() and
// backlog_capacity_bytes(), which any thread may call: atomics and a constant.
// =============================================================================

class FifoWriter
{
public:
    FifoWriter();
    ~FifoWriter();

    // Store the FIFO path.  Closes any currently open fd.
    void set_path(const std::string& path);

    // As set_path(), exchanging strings so the caller gets the old path back
    // and nothing is allocated or freed here (the output thread calls this).
    void swap_path(std::string& path);

    // Write len bytes from data to the FIFO, delivering any queued backlog
    // first so byte order is preserved.
    // If not yet open, attempts to open first.
    // Returns true only once both the backlog and this block have reached
    // the pipe.
    // Returns false when the fd could not be opened (no reader yet), when
    // some or all of the data is now queued in the backlog for a later call
    // (pipe full), or when the backlog just overflowed its cap and both it
    // and this block were discarded (see the class comment).
    bool write(const void* data, size_t len);

    // Close the file descriptor (does not delete the FIFO) and drop any
    // queued backlog: the backlog's position only makes sense relative to
    // this fd's pipe, so a reopen -- whether from here or from a later
    // try_open() -- always starts with an empty backlog.
    void close();

    bool is_open()             const { return _fd >= 0; }
    const std::string& path()  const { return _path; }

    // Cumulative loss and health counters for get_status(). Every count is
    // since the daemon started; pipe_bytes and backlog_bytes are current.
    // Relaxed loads only, no lock: safe from the control thread while the
    // output thread is writing.
    struct Counters
    {
        uint64_t no_reader_bytes    = 0;   // discarded: the pipe was not open and could not be opened
        uint64_t overflow_bytes     = 0;   // discarded: the backlog overflowed its cap (what was queued plus the block)
        uint64_t overflow_events    = 0;
        uint64_t error_bytes        = 0;   // discarded: a hard write error (unwritten backlog plus the unwritten block)
        uint64_t write_errors       = 0;
        uint64_t stranded_bytes     = 0;   // discarded: still queued when the stream ended
        uint64_t opens              = 0;   // successful opens; reopens are opens - 1
        uint64_t stall_events       = 0;   // stall streaks started: a write() moved no bytes with none in progress
        double   stall_max_seconds  = 0.0; // longest stall streak that has ended
        int64_t  pipe_bytes         = -1;  // pipe size granted at the last open; -1 if unknown or not open
        uint64_t backlog_bytes      = 0;   // queued after the last write()
        uint64_t backlog_peak_bytes = 0;
    };
    Counters counters() const;

    // The bytes the backlog can hold, fixed when the writer is built. A
    // const member, so any thread may read it.
    size_t backlog_capacity_bytes() const { return _backlog_capacity; }

    // The backlog vector's own capacity, for tests; it must stay equal to
    // backlog_capacity_bytes(). Single-threaded use only.
    size_t backlog_vector_capacity() const { return _backlog.capacity(); }

    // What end_stream() discarded and closed.
    struct StreamEnd
    {
        size_t dropped_bytes = 0;    // backlog discarded: queued for a reader that never took it
        double stall_seconds = 0.0;  // the streak it closed, ending at the last write attempt; 0.0 if none was open
    };

    // Ends the current stream: drops the backlog, closes any open stall
    // streak and keeps the fd open. last_write_time is the monotonic time of
    // the stream's last write attempt; the streak is measured to that
    // moment, so idle time after the stream is not counted.
    // The output thread (see the class comment).
    StreamEnd end_stream(double last_write_time);

    // Seconds since this writer last moved a byte into the pipe while it had
    // something to send (ENXIO/EAGAIN/EPIPE/etc with nothing written, see
    // write()), for get_status()'s top-level "fifo.stalled_seconds"
    // (docs/AUTOSTREAM-MONITOR.md) -- an owntone-hang watchdog signal. A
    // reader that is taking bytes, even fewer than are offered, is not
    // stalled. 0.0 whenever the last write() moved bytes, OR once end_stream()
    // has closed the streak because the output went idle -- a stall streak
    // must never be reported as still-growing during a period this writer
    // was not being asked to write.
    // Single relaxed atomic, no lock: written on the output thread (write()
    // and end_stream()) and read from the control thread (get_status()) --
    // staleness of a few blocks is fine, never a correctness issue for a
    // monitoring-only signal.
    double stalled_seconds() const
    {
        double since = _stall_since.load(std::memory_order_relaxed);
        return since > 0.0 ? (get_monotonic_time() - since) : 0.0;
    }

private:
    bool try_open();    // internal: attempt non-blocking open
    // The actual write logic; write() wraps it with stall tracking. Returns
    // true when the whole block reached the pipe, and sets *moved to the
    // bytes (backlog and block) that reached the pipe in this call.
    bool write_impl(const void* data, size_t len, size_t* moved);

    // Attempts to write up to len bytes from data to _fd, looping over
    // short writes -- a non-blocking pipe can hand back fewer bytes than
    // requested, with no error, when a write larger than PIPE_BUF only
    // partially fits -- until either everything has been handed to the
    // kernel, the pipe will accept no more this call, or a hard error
    // occurs. On EAGAIN/EWOULDBLOCK, *would_block is set true and
    // *hard_errno is left 0. On any other error, *hard_errno is set to the
    // errno value and *would_block is left false. Returns the number of
    // bytes actually written before stopping (which may be 0 or len).
    size_t write_some(const uint8_t* data, size_t len, bool* would_block, int* hard_errno);

    // Appends [data, data+len) to the backlog, after whatever is already
    // queued, so delivery order is preserved. If doing so would exceed the
    // backlog cap, the entire existing backlog is dropped instead (the new
    // data is not appended either) and a throttled warning is logged --
    // see the class comment.
    void append_to_backlog(const uint8_t* data, size_t len);

    // Logs a hard write error (broken pipe or anything else), counts the
    // bytes it cost, and closes the fd, which also drops the backlog. Both
    // write paths in write_impl() end here on a hard error.
    void fail_and_close(int hard_errno, size_t lost_bytes);

    // Publishes the backlog depth after a write and raises the peak.
    void note_backlog_depth();

    // One second of audio at the process-wide output format -- the backlog
    // cap. Cached on first call: the output format is fixed before any
    // input starts (see g_output_format's doc comment), so this is
    // effectively constant for the life of the process, and a stalled
    // reader can call this repeatedly in a burst.
    size_t backlog_cap_bytes() const;

    int         _fd                  = -1;
    std::string _path;
    std::atomic<double> _stall_since{0.0};    // monotonic start of the current no-progress streak; 0 = healthy/idle
    bool        _pipe_resize_warned  = false; // F_SETPIPE_SZ failure logged once, not on every reopen

    // Bytes the pipe has not yet accepted, queued in delivery order.
    // _backlog_pos marks the next unread byte. The constructor sizes the
    // vector to the cap and touches every page; clear() and erase() keep
    // that capacity, and append_to_backlog() never lets the size pass the
    // cap, so the vector never allocates on the output thread.
    const size_t         _backlog_capacity;   // the cap, fixed at construction; read by the status path
    std::vector<uint8_t> _backlog;
    size_t                _backlog_pos = 0;

    // Loss and health counters, read by counters() without a lock. Written
    // only by the output thread (see the class comment), so counts use
    // fetch_add and the maxima and gauges plain stores, all relaxed: enough
    // for a monitoring-only signal, and one lock-free atomic each on the
    // output thread.
    std::atomic<uint64_t> _no_reader_bytes{0};
    std::atomic<uint64_t> _overflow_bytes{0};
    std::atomic<uint64_t> _overflow_events{0};
    std::atomic<uint64_t> _error_bytes{0};
    std::atomic<uint64_t> _write_errors{0};
    std::atomic<uint64_t> _stranded_bytes{0};
    std::atomic<uint64_t> _opens{0};
    std::atomic<uint64_t> _stall_events{0};
    std::atomic<double>   _stall_max_seconds{0.0};
    std::atomic<int64_t>  _pipe_bytes{-1};
    std::atomic<uint64_t> _backlog_bytes{0};
    std::atomic<uint64_t> _backlog_peak_bytes{0};

    // The monitor ships on 64-bit only. These atomics are written on the
    // real-time output thread, so a target where they would need a
    // libatomic lock fails the build here instead of the audio thread.
    static_assert(std::atomic<uint64_t>::is_always_lock_free &&
                  std::atomic<int64_t>::is_always_lock_free &&
                  std::atomic<double>::is_always_lock_free,
                  "FifoWriter counters are written on the real-time output thread "
                  "and must be lock-free");
};


// =============================================================================
// OutputDumpWriter
//
// Engineering-only tap that records the final processed audio stream to a WAV
// file on demand, without disturbing the normal FIFO delivery path.
//
// Signal tap point: inside OutputStage's thread loop (autostream_output_
// stage.cpp), immediately after OutputProcessor::apply() and the int32
// conversion of the mixed block -- the first (and only) point where the
// signal is the complete, single output stream after mixing, EQ, gain, and
// auto-trim, whichever source (either live input, or the replay) produced
// it. Pre-fill frames (the initial 0.5 s buffer accumulated before the first
// cold-start write) ARE captured; the WAV therefore starts from time zero
// even though OwnTone has not yet received those frames.
//
// Thread model:
//   - submit_block()    called by the output stage's own thread
//   - writer thread     drains the ring to disk; owned by this object
//   - start() / stop()  called by the control thread (ControlServer worker)
//
// The audio thread only copies frames into a bounded SPSC ring (never blocks).
// If the ring fills, frames are counted in dropped_frames and discarded —
// normal FIFO delivery is never delayed.  The writer thread drains the ring
// to a stdio-buffered FILE* on its own schedule.
//
// Control via the Unix socket API:
//   {"type":"start_output_dump","path":"/tmp/test.wav"}
//   {"type":"start_output_dump","path":"/tmp/test.wav","overwrite":true}
//   {"type":"stop_output_dump"}
// =============================================================================

class OutputDumpWriter
{
public:
    struct Status
    {
        bool        active         = false;
        std::string path;
        uint64_t    frames_written = 0;  // stereo frames written to disk
        uint64_t    dropped_frames = 0;  // stereo frames dropped (ring full)
    };

    OutputDumpWriter();
    ~OutputDumpWriter();

    // Open path and begin recording.  Writes a 44-byte WAV header built from
    // AudioMonitor::output_rate_hz()/output_bits_per_sample()/output_channels()
    // (reads the process-wide g_output_format descriptor) via the shared
    // build_wav_header() helper (sizes are placeholders, patched on
    // stop()).
    // Returns "" on success or a non-empty error string on failure.  Must
    // not be called while a dump is already active.
    // overwrite: if false, rejects the call when a file already exists at path.
    std::string start(const std::string& path, bool overwrite);

    // Flush, patch WAV header, and close.  No-op if no dump is active.
    // was_active_out (if non-null) is set to indicate whether a recording was
    // in progress before this call.  Called automatically by ~OutputDumpWriter().
    void stop(bool* was_active_out = nullptr);

    // Submit out_frames stereo samples for recording, in the monitor's
    // current output container width (int32_t -- see
    // AudioMonitor::OUTPUT_BITS).  The WAV header written by start()
    // describes this same format, so the file is
    // self-describing end to end.
    // Called from the output stage's thread.
    // Non-blocking: drops and counts frames when the ring is full.
    void submit_block(const int32_t* samples, int out_frames);

    // True while a dump is in progress.  Safe to call from any thread.
    bool is_active() const { return _active.load(std::memory_order_relaxed); }

    // Thread-safe snapshot of the current recording state.
    Status get_status() const;

private:
    void writer_thread_func();

    // SPSC ring buffer: 2^18 stereo int32 samples ≈ 2.73 s at 48 kHz (the
    // ring holds 1 MiB; element COUNT mirrors the output stage's own int32
    // payload width). submit_block() is the single producer; writer_thread_func() is
    // the single consumer. See autostream_spsc_ring.h for the SPSC proof
    // this relies on.
    static constexpr size_t DUMP_RING_SAMPLES = 1u << 18;   // 262144

    SpscRing<int32_t>       _ring{DUMP_RING_SAMPLES};

    // Scratch buffer for writer_thread_func()'s drain: sized once here (never
    // grown on the writer thread) so read()-into-buffer-then-fwrite adds no
    // allocation. Holds at most one drain's worth of samples, which can be up
    // to the full ring.
    std::vector<int32_t>    _read_scratch = std::vector<int32_t>(DUMP_RING_SAMPLES);

    std::thread             _writer_thread;
    std::mutex              _cv_mutex;
    std::condition_variable _cv;

    // _active is cleared before _stop_requested is set so the audio thread
    // stops submitting new frames as early as possible during stop().
    std::atomic<bool>       _active{false};
    std::atomic<bool>       _stop_requested{false};

    // _file is opened by start(), owned by the writer thread during the
    // recording session, and closed (after WAV header patch) by stop().
    FILE*                   _file{nullptr};

    // _path is written once in start() under _mutex; read in stop() and
    // get_status() — also under _mutex.
    std::string             _path;

    std::atomic<uint64_t>   _frames_written{0};  // updated by writer thread
    std::atomic<uint64_t>   _dropped_frames{0};  // updated by audio thread

    // Serialises start()/stop() against each other and protects _path reads
    // in get_status().  Held for the full duration of stop() (including the
    // writer thread join), which is fast in practice because draining an
    // in-memory ring to the stdio page cache takes microseconds.
    mutable std::mutex      _mutex;
};


// =============================================================================
// VuBin
//
// One 100 ms bin of stereo peak history, produced by the process thread after
// all output processing (gain, EQ, auto-trim) and before the float→int16
// conversion.  Used to drive the home-page delayed VU meter display.
// =============================================================================

struct VuBin
{
    uint32_t seq        = 0;       // monotonically increasing; resets on channel restart
    float    left_dbfs  = -90.0f;  // peak dBFS of the left channel in this bin
    float    right_dbfs = -90.0f;  // peak dBFS of the right channel in this bin
};


// =============================================================================
// InputChannelStatus
//
// A thread-safe snapshot of one input channel's current state.
// Returned by get_status() in response to a get_status socket command.
// =============================================================================

struct InputChannelStatus
{
    int    index                  = 0;
    float  level_dbfs             = -90.0f;  // peak dBFS of the most recent block
    float  poll_peak_dbfs         = -90.0f;  // max raw dBFS since the last get_status() call
    bool   is_silent              = true;
    bool   is_capturing           = false;
    double detected_hz            = 0.0;

    // Rate lock. negotiated_hz is set by start() and cleared by stop();
    // the other four are filled in by get_status() from the estimator's
    // atomics, and all five read as zero/false while the input is not started.
    int      negotiated_hz          = 0;       // rate ALSA accepted in open()
    int      rate_lock              = 0;       // RateLockState as int
    int      rate_mismatch_hz       = 0;       // delivered standard rate while dynamic_rate_matching is off, else 0
    uint32_t relock_count           = 0;       // detector steps since start
    bool     dynamic_rate_matching  = false;   // the flag as the estimator holds it

    float  raw_peak_dbfs         = -90.0f;  // maximum raw dBFS seen this capture session
    float  effective_peak_dbfs    = -90.0f;  // maximum dBFS after pre-amp and EQ this session

    // Thread lifecycle state -- used by the Python controller to detect
    // the degraded case where the capture thread self-stopped after an
    // unrecoverable ALSA error but stop_input has not been called.
    // A controller that sees is_started=true && is_running=false should
    // issue stop_input then start_input to recover.
    bool     is_started             = false;   // start() has been called and stop() not yet completed
    bool     is_running             = false;   // capture thread is actively running
    uint32_t track_change_seq       = 0;       // monotonically increasing; incremented on each detected track gap
};


// =============================================================================
// RepeatEncoder
//
// Pure abstract interface for the "repeat" feature's recording encode step.
// Concrete implementations (Mp2Encoder via
// libtwolame, PcmS16Encoder) are defined entirely inside autostream_repeat.cpp
// so this shared header stays free of the twolame include -- mirroring the
// pure/impure split already used for autostream_repeat_buffer.h. Obtain an
// instance via make_repeat_encoder().
// =============================================================================

class RepeatEncoder
{
public:
    virtual ~RepeatEncoder() = default;

    // Encodes frames stereo interleaved float samples (frames*2 floats).
    // Appends encoded bytes to out (out is cleared and resized by the
    // implementation as needed) and returns the number of bytes appended.
    // May return 0 if the encoder is still accumulating a partial frame
    // internally (MP2 tier).
    virtual size_t encode(const float* interleaved, int frames,
                          std::vector<uint8_t>& out) = 0;

    // Flushes any remaining buffered/partial output (end of recording).
    // Appends to out and returns the number of bytes appended.
    virtual size_t flush(std::vector<uint8_t>& out) = 0;

    // Nominal per-call output granularity used for silence-trim alignment
    // (SilenceTrimAccountant). Returns 1 when every encode() call
    // already returns a whole number of self-contained frames (true for both
    // implementations here), meaning no additional byte-rounding is needed
    // beyond the per-append-call granularity RepeatController already uses.
    virtual int frame_bytes() const = 0;
};

// Constructs the encoder implementation for the given codec tier. Returns
// nullptr for CodecChoice::Unavailable (callers must not reach this case --
// RepeatController::notify_capture_started() refuses to begin a session when
// pick_codec_for_target()/the pinned codec resolves to Unavailable).
std::unique_ptr<RepeatEncoder> make_repeat_encoder(CodecChoice codec, int sample_rate_hz);


// =============================================================================
// RepeatRecorder
//
// Tap + low-priority encode worker for the "repeat" feature's recording path.
// Direct adaptation of OutputDumpWriter's
// producer/consumer pattern (above): the audio process thread calls the
// non-blocking submit_block() to copy a drained float block (plus its
// above-threshold flag) into a bounded SPSC ring; a dedicated worker thread,
// niced to +10, drains the ring and hands each block to
// RepeatController::process_recorder_samples() for encoding and buffer
// append. If the ring fills, the block is dropped and counted -- the audio
// thread is never delayed.
//
// Unlike OutputDumpWriter, RepeatRecorder carries two parallel rings: one for
// the float sample payload and one for small per-block metadata (frame count
// + above-threshold flag), since a single submit_block() call corresponds to
// one whole audio block with one above-threshold flag, not a per-sample flag.
// =============================================================================

class RepeatController;   // forward declaration; RepeatRecorder only stores a reference

class RepeatRecorder
{
public:
    explicit RepeatRecorder(RepeatController& owner);
    ~RepeatRecorder();

    // Starts the worker thread. Called once at daemon init (AudioMonitor
    // construction); the thread runs for the daemon's lifetime, parked on a
    // condition variable while no blocks are submitted (i.e. while the
    // feature is disabled or between sessions).
    void start();

    // Signals the worker thread to exit and joins it. Called at daemon
    // shutdown (AudioMonitor::stop()).
    void stop();

    // Non-blocking; called from input `input_index`'s process thread
    // (already gated by RepeatController::recording_wanted()). Queues
    // frames*2 interleaved float samples plus above_threshold. Drops and
    // counts the block when the queue has no room, or when another input is
    // writing the shared sample ring at that instant (see
    // autostream_recorder_queue.h).
    void submit_block(int input_index, const float* interleaved, int frames,
                      bool above_threshold);

    uint64_t dropped_frames() const { return _dropped_frames.load(std::memory_order_relaxed); }

    // Wakes the worker thread to perform a deferred session start
    // (RepeatController::perform_pending_start(), which does the meminfo
    // read + encoder construction) instead of that work happening inline on
    // the audio thread inside notify_capture_started(). Cheap: sets an
    // atomic and notifies the same condition variable submit_block() already
    // uses, so the worker wakes promptly even with the ring otherwise idle.
    void request_pending_start()
    {
        _pending_start_requested.store(true, std::memory_order_release);
        _cv.notify_one();
    }

    // Queues a capture edge from input `input_index`'s process thread, in
    // order behind that input's blocks; the worker applies it under
    // _repeat_mutex (RepeatController::handle_capture_started() /
    // handle_capture_stopped()). Never blocks. False, counted in
    // edges_dropped(), when the input's item ring is full: the worker has
    // then been stalled for seconds.
    bool post_edge(int input_index, RecorderItem item);

    uint64_t edges_dropped() const { return _edges_dropped.load(std::memory_order_relaxed); }

    // The longest wait between an edge being posted and the worker applying
    // it, in microseconds, since the daemon started.
    uint64_t edge_latency_max_us() const
    {
        return _edge_latency_max_us.load(std::memory_order_relaxed);
    }

private:
    void worker_thread_func();

public:
    // Applies everything queued, in stamp order. Recorder worker thread
    // only: the worker's own loop, and RepeatController's arena build
    // between the slices of a chunk it populates (so an edge never waits
    // for a whole chunk).
    void drain_queue();

private:
    std::vector<float> _scratch;   // worker thread only

    RepeatController& _owner;

    // Sample ring size: interleaved stereo float samples. 1<<19 floats (double
    // the dump ring's seconds to give the nice'd encoder headroom).
    //
    // AUTOSTREAM_REPEAT_TEST_RING_FLOATS (test-only, must be a power of two)
    // overrides this to a tiny value so ring-overrun resilience can be
    // force-tested deterministically -- in practice, MP2/PCM
    // encoding is cheap enough that even heavy CPU contention rarely
    // overflows the production-sized ring before the nice(+10) worker gets a
    // CFS timeslice, so a real overrun needs either a much smaller ring or an
    // actual thread suspension. Never defined by autostream_install.sh's
    // production build.
#ifdef AUTOSTREAM_REPEAT_TEST_RING_FLOATS
    static constexpr size_t RING_FLOATS = AUTOSTREAM_REPEAT_TEST_RING_FLOATS;
#else
    static constexpr size_t RING_FLOATS = 1u << 19;   // 524288
#endif
    // Per-input item rings and the shared sample ring
    // (autostream_recorder_queue.h).
    RecorderQueue _queue{RING_FLOATS};

    std::thread             _worker_thread;
    std::mutex               _cv_mutex;
    std::condition_variable  _cv;

    std::atomic<bool> _running{false};
    std::atomic<bool> _stop_requested{false};

    // Set by request_pending_start(), consumed once per outer loop
    // iteration by worker_thread_func() BEFORE it drains any ring blocks --
    // so RepeatController::perform_pending_start() (meminfo read + encoder
    // construction) always runs before this thread hands any accumulated
    // blocks to RepeatController::process_recorder_samples(), which drops
    // blocks whenever the encoder is not ready yet.
    std::atomic<bool> _pending_start_requested{false};

    std::atomic<uint64_t> _dropped_frames{0};   // updated by the audio thread
    std::atomic<uint64_t> _edges_dropped{0};    // updated by the audio threads
    std::atomic<uint64_t> _edge_latency_max_us{0};   // written by the worker only
};


// =============================================================================
// ReplayEngine
//
// Dedicated thread that plays a finished RepeatBuffer recording back into the
// output mixer's Replay ring (OutputMixer::push(), autostream_output_stage.h)
// one slice at a time, looping until stopped. Never holds
// RepeatController::_repeat_mutex across a push; the mixer's own internal
// mutex is held only for the duration of a control call
// (activate()/set_gain()/deactivate()), never across push_paced()'s wait.
//
// Pacing: push_paced() loops on OutputMixer::push(), which never blocks and
// returns however many frames the ring had room for; when the ring is full
// (the mixer's own consumer thread paces the drain), push_paced() sleeps a
// short fixed interval and retries, re-checking the abort flag each time so
// abort latency stays bounded -- the ring itself is what paces replay,
// exactly as the reader's drain rate did before this fed a shared FIFO
// writer directly.
//
// Decode: libmpg123 for the MP2 tier (mpg123_open_feed/mpg123_decode, forced
// output format s16/output_rate/stereo); the PCM tier is a raw copy (no
// decoder needed). Both tiers funnel through the same slice/push loop; the
// fade itself is a gain ramp the output mixer runs on the Replay source
// (see RepeatController::handle_event_locked()), not anything this class
// computes.
//
// Track ID during replay: embeds its own TrackGapDetector and a
// 16 kHz mono ID tap, fed from the decoded s16 blocks -- mirroring
// InputChannel's own members so track-change events and Vibra snapshots work
// identically while replay is the source feeding the output mixer.
// =============================================================================

class ReplayEngine
{
public:
    explicit ReplayEngine(RepeatController& owner);
    ~ReplayEngine();

    // Starts the thread, parked until request_start(). Called once at daemon
    // init (mirrors RepeatRecorder::start()).
    void start_thread();

    // Signals the thread to exit and joins it. Called at daemon shutdown.
    void stop_thread();

    // Both the disarm and live-interrupt triggers ramp the output mixer's
    // Replay gain to zero over the identical kTakeoverCrossfadeSeconds span
    // (RepeatController::handle_event_locked(), autostream_repeat_buffer.h)
    // -- only RepeatController's POST-fade branching differs (its single
    // _pending_action, consulted by on_replay_session_ended()).
    // request_fade_out() itself only flags this thread's own session loop
    // (run_one_session()) to notice, once per slice batch, when that ramp
    // has reached zero -- the ramp's shape and length are entirely the
    // mixer's and the controller's concern, not this class's.
    //
    // Every request_*() call here (including request_seek() below) is
    // called by RepeatController under _repeat_mutex and only sets
    // atomics -- none of them ever block, so the caller's lock hold time
    // stays short.
    //
    // Each names the session it is for (RepeatController::_replay_seq). They
    // are latches, not one shared slot: a later request cannot erase an
    // earlier one, a fade asked for while the session is still starting is
    // honoured once it plays, and a request for a session that has already
    // ended is ignored. Every session that is asked to start reports its end
    // (RepeatController::on_replay_session_ended()), however it ends --
    // including one aborted before the thread got to it.
    void request_start(uint32_t session, CodecChoice codec, int sample_rate_hz,
                        const RepeatBuffer* buffer,
                        int origin_input,
                        int origin_silence_threshold_sample,
                        float origin_track_change_silence_seconds,
                        double start_position_seconds = 0.0);
    // DVR session: like request_start(), but the buffer may still
    // be appending. At the current end the engine waits for the live edge
    // to grow instead of wrapping; once request_dvr_finished() marks the
    // recording final, the loop mode decides (end / repeat all / repeat
    // track). Repeat Track also loops at its anchored track boundary
    // mid-buffer, from the track snapshot. Pause gates decoding/pushing
    // without ending the session. All request_dvr_*() calls only set
    // atomics / a small snapshot copy, never block.
    void request_start_dvr(uint32_t session, CodecChoice codec, int sample_rate_hz,
                           const RepeatBuffer* buffer,
                           int origin_input,
                           int origin_silence_threshold_sample,
                           float origin_track_change_silence_seconds,
                           double start_position_seconds,
                           dvr::LoopMode loop_mode, bool paused,
                           double origin_seconds = 0.0);
    void request_dvr_pause(bool paused);
    void request_dvr_finished(bool finished);
    void request_dvr_loop(dvr::LoopMode loop_mode);
    void request_dvr_tracks(std::vector<dvr::Track> tracks);

    void request_fade_out(uint32_t session);
    void request_abort(uint32_t session);   // hard stop, no fade (disable/reload/stop_input)

    // Requests a mid-session seek to position_seconds, applied by the
    // replay thread before its next slice batch. Only sets an atomic, never
    // blocks -- same contract as request_fade_out(). Ignored while the
    // session is fading out.
    void request_seek(uint32_t session, double position_seconds);

    struct Snapshot
    {
        bool     active           = false;
        double   position_seconds = 0.0;
        double   duration_seconds = 0.0;
        uint64_t loop_count       = 0;
    };
    Snapshot get_snapshot() const;

    // Track-ID plumbing during replay, read by AudioMonitor's
    // status/get_id_snapshot dispatch when routing the origin input's
    // entries to the replay tap instead of the (now-silent) InputChannel.
    uint32_t track_change_seq() const { return _track_change_seq.load(std::memory_order_relaxed); }
    unsigned get_id_snapshot(int16_t* out, unsigned max_frames) const;

    static constexpr unsigned ID_BUF_RATE   = 16000;
    // Matches InputChannel's own ID_BUF_FRAMES (autostream_monitor.h
    // ~1420) rather than a smaller replay-side value -- there is no reason
    // for the replay tap's track-ID lookback window to be shorter than the
    // live tap's; both feed the same Vibra snapshot consumer, and giving
    // replay a shorter history than live capture had is an inconsistency,
    // not a deliberate saving (the added cost is ~1 MiB: (1<<19 - 1<<17) * 2
    // bytes). ~32.8 s of 16 kHz mono s16 lookback.
    static constexpr unsigned ID_BUF_FRAMES = 1u << 19;   // 524288 ~= 32.8 s

private:
    // Per-session resources (decoder, ID tap, scratch buffers) live in this
    // RAII struct rather than as run_one_session() locals, so every exit path from a session --
    // including ones added in the future -- tears down the decoder/ID-tap by
    // construction rather than by each exit point remembering to do so by
    // hand. Defined in autostream_repeat.cpp (opaque here: the private
    // methods below only take it by reference, and it is only ever
    // constructed/destroyed inside that TU).
    struct ReplaySessionCtx;

    // Outcome of one decode_next_slice() call, driving run_one_session()'s
    // orchestration loop.
    enum class SliceBatchOutcome
    {
        Ready,        // ctx.pcm_staging holds a non-empty decoded batch to slice/write
        Retry,        // nothing to write yet (decoder still accumulating); loop again
        Wrapped,      // buffer-end loop wrap just happened; caller must write the
                      // inter-loop gap (write_loop_gap()) before looping again
        Ended,        // DVR: finished recording played to its end, loop=Once
        Aborted,      // Abort/stop observed; end the session
        DecodeError,  // codec decode failed; end the session
    };

    // What one push attempt came to.
    enum class PushResult
    {
        Pushed,    // every frame accepted (or the fade has finished: nothing more to push)
        Aborted,   // the session was aborted or the thread is stopping
        Blocked,   // the Replay source is no longer active and was not faded out
    };

    void thread_func();

    // Capture the session parameters and publish the start request:
    // the shared half of request_start() / request_start_dvr().
    void begin_session(uint32_t session, CodecChoice codec, int sample_rate_hz,
                       const RepeatBuffer* buffer, int origin_input,
                       int origin_silence_threshold_sample,
                       float origin_track_change_silence_seconds,
                       double start_position_seconds, bool dvr,
                       double origin_seconds);

    // Runs the session the thread was woken for (_session) through
    // decide_replay_step() (autostream_replay_session.h), one action per
    // step, and returns why it ended. thread_func() is the sole caller of
    // RepeatController::on_replay_session_ended().
    ReplayEnd run_one_session();
    bool      _session_played = false;   // the last session pushed audio (run_one_session())

    // The Init action: init_session(), the snapshot fields, and a start
    // partway through the buffer. False when the decoder could not start.
    bool start_session(ReplaySessionCtx& ctx);

    // The PlaySlice action: one decode batch and every slice of it.
    ReplayLast play_batch(ReplaySessionCtx& ctx);

    // This session was aborted (or the thread is stopping).
    bool aborted() const;

    // The seek requested for this session, if any, taken once.
    bool take_seek(double& position_seconds);

    // ── run_one_session()'s extracted stages ────────────────────────────────
    // Each takes the session ctx explicitly; no per-slice allocation, no new
    // locks, same execution order as the pre-split function.

    // Decoder construction, Reader/ID-tap setup, ID-buffer/track-change-seq
    // reset -- everything that must happen once before the per-slice loop
    // starts. (A request left from a prior session cannot leak into this
    // one: requests name their session.) Returns false (decoder init
    // failed) or true.
    bool init_session(ReplaySessionCtx& ctx, CodecChoice codec, int rate_hz,
                       const RepeatBuffer& buffer);

    // Seeks ctx.reader to `seconds` (byte-rate converted, frame-aligned per
    // codec) and resets the decoder/filter state at the new landing point --
    // the loop-wrap recipe decode_next_slice() runs at buffer-end, minus the
    // loop-count increment and the inter-loop gap, plus the position write.
    // Used both by a mid-session request_seek() (decode_next_slice()) and by
    // a replay that starts partway through the buffer (run_one_session(), a
    // seek-in-Hold). Returns false only if the decoder reset itself fails.
    bool seek_session(ReplaySessionCtx& ctx, CodecChoice codec, int rate_hz,
                       double seconds);

    // One reader.next() batch: abort check, buffer-end loop-wrap handling,
    // live gain/EQ pull, and codec decode/copy into ctx.pcm_staging.
    SliceBatchOutcome decode_next_slice(ReplaySessionCtx& ctx, CodecChoice codec);

    // One kSliceFrames-sized slice: track-gap detect -> ID tap -> gain -> EQ,
    // then push_paced() into the output mixer's Replay ring (the shared
    // OutputProcessor and the fade/crossfade envelope are applied once,
    // downstream, by OutputStage and OutputMixer::mix_block() respectively --
    // neither is this class's concern any more). Returns push_paced()'s
    // outcome.
    PushResult process_slice(ReplaySessionCtx& ctx, const int16_t* slice, size_t slice_samples,
                              int silence_threshold, double track_gap_seconds);

    // Pushes interleaved stereo float frames into the output mixer's Replay
    // ring (OutputMixer::push()), looping until every frame is accepted.
    // push() never blocks and returns 0 whenever the ring has no room (the
    // mixer's own consumer thread paces the drain) or the source is not
    // active -- a full ring sleeps a short fixed interval and retries. A
    // pending abort/shutdown ends the push (Aborted); a push stuck at 0
    // because a requested fade has run this source's gain to zero
    // (mix_block() auto-deactivates it once a ramp to zero completes) is a
    // clean end (Pushed); and a source that has gone inactive without that
    // fade is reported (Blocked) rather than waited on for ever.
    PushResult push_paced(const float* interleaved, size_t frames);

    // Pushes kLoopGapSeconds of silence into the Replay ring via
    // push_paced(), in kSliceFrames chunks, so the gap consumes real time at
    // the ring's actual drain rate. Not run through process_slice() -- no
    // DSP, no ID tap, no TrackGapDetector update -- it is not recorded
    // content, so none of those must observe it. _position_seconds is left
    // untouched by this call (see decode_next_slice()'s wrap-point comment:
    // it stays frozen at the just-finished loop's duration for the whole
    // gap, then resets to 0 as an ordinary side effect of the first real
    // post-gap slice). Returns push_paced()'s outcome for the first chunk
    // that did not push cleanly, else Pushed.
    PushResult write_loop_gap(int rate_hz);

    static constexpr size_t kSliceFrames     = 4096;   // 4096 stereo s16 frames = 16 KiB (8-16 KiB slices)
    static constexpr double kLoopGapSeconds  = 1.5;    // inter-loop silence gap

    RepeatController& _owner;
    std::thread       _thread;
    std::atomic<bool> _running{false};        // thread alive
    std::atomic<bool> _stop_requested{false};

    // Wakes the idle thread when a session is asked to start or the thread
    // to stop; the requests themselves are the atomics below.
    std::mutex               _cmd_mutex;
    std::condition_variable  _cmd_cv;

    // Requests, latched against session numbers (see request_start()).
    // Session numbers start at 1, so 0 means "none".
    std::atomic<uint32_t>    _start_seq{0};   // newest session asked to start
    std::atomic<uint32_t>    _abort_seq{0};   // every session up to this one must end, no fade
    std::atomic<uint32_t>    _fade_seq{0};    // the session a fade-out was asked for
    std::atomic<uint64_t>    _seek{0};        // (session << 32) | position in ms; 0 = none

    // Replay thread only: the session being run, and the last one that
    // reported its end.
    uint32_t                 _session  = 0;
    uint32_t                 _done_seq = 0;

    // Parameters captured by request_start(), read only by the replay thread
    // after it wakes (no concurrent writer while a session is active, since
    // RepeatController only calls request_start() from Hold/Idle).
    CodecChoice          _session_codec = CodecChoice::Unavailable;
    int                  _session_rate_hz = 48000;
    const RepeatBuffer*  _session_buffer = nullptr;
    int                  _session_origin_input = 0;
    int                  _session_silence_threshold_sample = 0;
    float                _session_track_change_silence_seconds = 1.25f;
    double               _session_start_position_seconds = 0.0;
    bool                 _session_dvr = false;
    double               _session_origin_seconds = 0.0;   // DVR session (see request_start_dvr)
    std::atomic<bool>    _dvr_paused{false};
    std::atomic<bool>    _dvr_finished{false};
    std::atomic<int>     _dvr_loop{0};          // dvr::LoopMode
    mutable std::mutex        _dvr_tracks_mutex;
    std::vector<dvr::Track>   _dvr_tracks_snapshot;  // loop boundaries

    // Live session state, updated by the replay thread, read by
    // get_snapshot()/track_change_seq()/get_id_snapshot() from other threads.
    std::atomic<bool>     _active{false};
    std::atomic<double>   _position_seconds{0.0};
    std::atomic<double>   _duration_seconds{0.0};
    std::atomic<uint64_t> _loop_count{0};
    std::atomic<uint32_t> _track_change_seq{0};

    // ── ID tap (16 kHz mono), as InputChannel's (autostream_id_ring.h) ──────
    IdSnapshotRing _id_ring{ID_BUF_FRAMES};
};


// =============================================================================
// RepeatController
//
// State machine + owner of the "repeat" feature's recording buffer.
// Implements the IDLE/RECORDING/HOLD/REPLAYING/FADING_OUT states plus
// session-arm and the ReplayEngine, including the live-interrupt crossfade
// trigger.
//
// Locking: all mutable state is protected by _repeat_mutex, EXCEPT the fast
// atomic mirrors (_enabled_fast/_state_fast/_origin_input_fast) used by
// recording_wanted(), which the audio thread calls on every processed block
// and which must therefore never take a lock. recording_wanted() short-
// circuits on a single relaxed load of _enabled_fast, so the feature is
// provably inert (one atomic load, no further work) when disabled.
//
// Lock-order note: _repeat_mutex may be taken while holding nothing. This
// class does not touch the FIFO writer: every write to the FIFO
// happens once, downstream, in OutputStage. The calls this class
// does make into OutputMixer (activate()/set_gain()/deactivate()) briefly
// take the mixer's own internal mutex, never nested with _repeat_mutex held
// across anything but that same brief call.
// =============================================================================

// "Armed" (the session-arm concept) is NOT a RepeatState value -- it is the
// orthogonal `_armed` bool tracked separately (a decision made on this flag,
// not a state of its own; see RepeatController::set_armed()).
//
// Pending: a should_capture edge has been observed and _origin_input/
// _origin_input_fast are already set, but the recorder worker thread has not
// yet finished the deferred session-start work (meminfo read + encoder
// construction -- RepeatController::perform_pending_start()). Audio-thread
// blocks for the origin input ARE admitted (RepeatController::
// recording_wanted() treats Pending like Recording) and buffered in
// RepeatRecorder's SPSC ring while this is in flight, so no audio is lost
// waiting for the worker to run; RepeatController::process_recorder_samples()
// still requires _state == Recording before it will actually encode a
// drained block, so anything buffered during Pending is encoded once the
// worker flips the state, not dropped. Appended at the end (not inserted
// between Idle and Recording) so existing numeric _state_fast values for
// Idle/Recording/Hold/Replaying/FadingOut are unchanged.
enum class RepeatState { Idle, Recording, Hold, Replaying, FadingOut, Pending };

// The lowercase RepeatState spellings the transport ack and the Python
// status object both depend on. Header-only (not in autostream_repeat.cpp)
// so test_repeat_transitions.cpp can pin these exact strings without
// linking libtwolame/libmpg123, the same link-independence reason
// decide_repeat_transition() itself lives here.
inline const char* repeat_state_name(RepeatState s)
{
    switch (s)
    {
        case RepeatState::Idle:       return "idle";
        case RepeatState::Recording:  return "recording";
        case RepeatState::Hold:       return "hold";
        case RepeatState::Replaying:  return "replaying";
        case RepeatState::FadingOut:  return "fading_out";
        case RepeatState::Pending:    return "pending";
    }
    return "idle";   // unreachable: every enumerator handled above
}

struct RepeatStatus
{
    bool        enabled              = false;
    bool        armed                = false;    // session arm
    std::string codec                = "auto";   // configured policy: auto|mp2_160|mp2_192|mp2_224|mp2_256|mp2_320|mp2_384|pcm
    int         target_minutes       = kDefaultRepeatTargetMinutes;   // target-duration goal
    long        max_recording_seconds = 0;
    // The requested-vs-delivered honesty surface: what was
    // ASKED for, in whole minutes, at the moment the arena was (re)planned --
    // i.e. _target_minutes_cfg. Companion to max_recording_seconds above,
    // which is what the arena actually DELIVERS: below the codec ladder's
    // 160 kbps floor, capacity_seconds degrades instead of quality, so the
    // two figures can legitimately diverge ("80 minutes requested, 50
    // minutes delivered" is a valid, truthfully reported outcome -- not a
    // bug). 0 when disabled; a UI shows both numbers together rather than
    // inferring degradation from either alone.
    int         requested_minutes    = 0;
    // The tier the estimate above actually assumes: the ACTIVE session's
    // codec while Recording, else the tier a session started right now would
    // get (same pick_codec_for_target() the idle estimate ran). Empty when
    // the estimate is unavailable (disabled / no meminfo yet / refused) --
    // the UI shows the number and this label together (setup page "Buffer:
    // 84 mins (256Kbps MP2)").
    std::string effective_codec;

    struct Recording
    {
        bool        active           = false;
        double      seconds          = 0.0;
        uint64_t    bytes            = 0;
        bool        truncated_head   = false;
        int         origin_input     = 0;
        uint64_t    dropped_frames   = 0;
        bool        full             = false;   // a one-chunk arena filled; the rest is not kept
        uint64_t    full_dropped_bytes = 0;    // encoded bytes not kept since it filled
        std::string unavailable_reason;   // empty = none
    } recording;

    struct Replay
    {
        bool     active            = false;
        bool     fading_out        = false;   // true only while _state == FadingOut; active stays true throughout
        double   position_seconds  = 0.0;
        double   duration_seconds  = 0.0;
        uint64_t loop_count        = 0;
        int      failures          = 0;       // failed sessions in a row (see kReplayRetries)
        bool     given_up          = false;   // disarmed itself after too many; cleared by arming
    } replay;

    // DVR (Buffered Playback Controls). While enabled=false
    // every other field is inert. state is live|playing|paused|ended.
    struct Dvr
    {
        bool        enabled           = false;
        bool        rendering         = false;  // feeding mixer from recording
        bool        paused            = false;
        std::string live_mode         = "live";  // live|live_waiting|behind
        std::string state             = "live";
        std::string loop_mode         = "once";
        double      position_seconds  = 0.0;
        double      live_edge_seconds = 0.0;
        double      behind_live_seconds = 0.0;
        int         track_index     = -1;     // at position, -1 in a gap
        struct TrackInfo { double start_seconds; double end_seconds; bool closed; };
        std::vector<TrackInfo> tracks;
        int epoch = 0;
        int evicted_tracks = 0;
        struct SideBreak { double at_seconds; double gap_seconds; };
        std::vector<SideBreak> side_breaks;
        // Deleted-track holes in the absolute timeline, so clients
        // do not read the span as silence.
        std::vector<TrackInfo> deleted_ranges;
    } dvr;

    // The queue from the input threads to the recorder worker.
    struct Queue
    {
        uint64_t edges_dropped       = 0;   // capture/probation edges a full ring refused
        uint64_t edge_latency_max_us = 0;   // longest post-to-apply wait for an edge
    } queue;
};

// =============================================================================
// Event-driven transition table for RepeatController's core state
// machine (RepeatState x _armed x PendingAction x _pending_interrupt_restorable).
// See the full state x event matrix comment above
// RepeatController::handle_event_locked() in autostream_repeat.cpp for the
// derivation. The types below live at namespace scope (rather than nested in
// RepeatController) purely so decide_repeat_transition() -- the pure decision
// core -- can be unit-tested (core/monitor/tests/test_repeat_transitions.cpp)
// without constructing a real RepeatController, which pulls in libtwolame/
// libmpg123 and spins up real worker threads.
// =============================================================================

// Single pending post-fade action for ReplayEngine's terminal handler
// (on_replay_session_ended()), replacing the former
// _pending_live_interrupt/_pending_discard_on_replay_end bool pair: a
// Discard and a live-restart must never both be pending at once with no
// defined precedence -- PendingAction enforces exactly one outcome per fade.
// Moved here (out of RepeatController, unchanged in meaning) so
// decide_repeat_transition() below can take it as a plain parameter.
//
//   None              -- default. Terminal handler falls to "-> Hold" (a
//                        plain disarm fade completing, or a hard write error
//                        with nothing else in flight).
//   InterruptProbation -- set by notify_capture_started() when a
//                        should_capture edge arrives while state ==
//                        Replaying (an ACTIVE replay, not already fading for
//                        some other reason). Does NOT fade or free anything
//                        yet -- it arms RepeatController's probation gate
//                        (kImmediateInterruptSustainSeconds for a line-level
//                        interrupting input, kInterruptSustainSeconds for a
//                        turntable-level one -- both autostream_repeat_
//                        buffer.h), which needs sustained above-threshold
//                        audio on the interrupting input before the
//                        interrupt is trusted. Resolves to either
//                        LiveInterrupt (ProbationConfirmed) or back to None
//                        (ProbationTimedOut) -- see those events' cells.
//                        FadingOut's own CaptureStarted cell deliberately
//                        does NOT go through probation (a fade is already
//                        in flight for some other reason there, so the
//                        "protect an active replay from a pop" concern this
//                        exists for does not apply) -- it still sets
//                        LiveInterrupt directly, exactly as before.
//   LiveInterrupt      -- the confirmed interrupt. Set either directly by
//                        notify_capture_started() (FadingOut's upgrade-in-
//                        place cell) or by decide_repeat_transition()'s
//                        ProbationConfirmed cell once InterruptProbation
//                        sustains its armed window.
//   Discard           -- set by set_enabled(false) or notify_input_stopped()
//                        while Replaying/FadingOut. ALWAYS overwrites a
//                        pending InterruptProbation or LiveInterrupt
//                        ("Discard wins" -- see RepeatController's
//                        _pending_action member comment for the full
//                        precedence writeup).
enum class PendingAction { None, Discard, InterruptProbation, LiveInterrupt };

// One value per real entry point into the six functions that are thin
// wrappers around decide_repeat_transition() (set_enabled()/
// notify_capture_started()/notify_capture_stopped()/set_armed()/
// notify_input_stopped()/on_replay_session_ended()), plus
// perform_pending_start()'s two outcomes (PendingStartSucceeded/Failed) and
// the interrupt-probation gate's two outcomes (ProbationConfirmed/
// ProbationTimedOut, RepeatController::notify_probation_block()).
// perform_pending_start()/notify_probation_block() are not among those six
// functions, but each is a genuine locked-decide-then-commit mutation site
// with exactly the same shape as the others -- folding them in here is a
// deliberate scope extension, not a silent addition.
enum class RepeatEvent
{
    EnabledOn,               // set_enabled(true), was disabled
    EnabledOff,               // set_enabled(false), was enabled
    CaptureStarted,           // notify_capture_started(input_index)
    CaptureStopped,           // notify_capture_stopped(input_index), origin matched
    Armed,                    // set_armed(true), was unarmed
    Disarmed,                 // set_armed(false), was armed
    InputStopped,             // notify_input_stopped(input_index), origin matched
    ReplaySessionEnded,       // on_replay_session_ended()
    PendingStartSucceeded,    // perform_pending_start(): codec/encoder construction ok
    PendingStartFailed,       // perform_pending_start(): refused (mem/encoder init)
    ProbationConfirmed,       // notify_probation_block(): sustained its armed window
                              // (kImmediateInterruptSustainSeconds or kInterruptSustainSeconds)
    ProbationTimedOut,        // notify_probation_block(): unconfirmed within the window
    StopRequested,            // request_stop()
    SeekRequested,            // request_seek(position)
    ReplayRetryDue,           // maybe_retry_replay(): a scheduled replay retry's time has come
};

// Read-only, event-specific extra data decide_repeat_transition() needs
// beyond the explicit (state, armed, enabled_cfg, pending_action,
// pending_restorable) parameters. Kept separate from those (rather than
// adding more positional parameters) because these vary per call, not per
// (state, event) cell.
struct RepeatEventCtx
{
    int  input_index         = 0;      // CaptureStarted
    int  interrupting_input  = 0;      // ReplaySessionEnded: snapshot of
                                        // _pending_interrupt_input taken by
                                        // the caller before it clears it
    // ReplaySessionEnded: _buffer.total_bytes() > 0 (a held recording is
    // being replayed). PendingStartFailed: also _buffer.total_bytes() > 0,
    // but there it means something different -- a LiveInterrupt promotion
    // deferred freeing the OLD held recording until admission was confirmed
    // (see perform_pending_start()'s admit-before-free comment), so a
    // non-empty buffer at PendingStartFailed time is that still-intact old
    // recording, not the (never-started) new one. A plain Idle/Hold ->
    // Pending attempt always has an empty buffer at this point (Hold's own
    // CaptureStarted cell frees eagerly, unaffected by this change), so this
    // flag cleanly distinguishes the two PendingStartFailed outcomes below.
    bool has_hold_bytes      = false;
    // CaptureStarted: DVR append preserves the held recording through
    // Pending (admit-before-free, as LiveInterrupt promotion does).
    bool preserve_recording  = false;
    // PendingStartFailed only: the origin input to revert to if
    // has_hold_bytes is true -- i.e. the OLD held recording's origin from
    // before the LiveInterrupt promotion overwrote _origin_input with the
    // interrupting input. Meaningless (left 0) whenever has_hold_bytes is
    // false. Populated by the caller from RepeatController's own
    // _pending_interrupt_revert_origin (set at the ReplaySessionEnded x
    // LiveInterrupt cell -- see that cell's log_tag comment).
    int  revert_origin_input = 0;

    // SeekRequested: the clamped target position, computed by the wrapper
    // (request_seek()) under _repeat_mutex before this event is raised.
    // Armed/ReplaySessionEnded: 0 (unused).
    double seek_position_seconds = 0.0;

    // ReplaySessionEnded: the session failed (replay_end_is_failure()), and
    // the consecutive failures so far, this one included.
    bool replay_failed   = false;
    int  replay_failures = 0;
};

// Which specific LOG_* call (if any) a decision corresponds to. Chosen by
// decide_repeat_transition() (so the branching that picks the message lives
// in exactly one place, the decision table) but actually printed by
// RepeatController::handle_event_locked(), since decide_repeat_transition()
// itself must stay pure (no I/O) to remain unit-testable without pulling in
// the logging macros/real member state. Messages that need data only the
// heavy, non-decision work computes (encoded codec, byte counts, trim
// bytes...) are NOT covered here -- those stay exactly where they are today,
// logged by the wrapper after handle_event_locked() returns.
enum class RepeatLogTag
{
    None,
    DisabledMidState,                    // EnabledOff, non-Idle non-fade states
    ReenabledRestoringLiveInterrupt,      // EnabledOn, Discard+restorable
    CaptureStartIgnoredFadeInProgress,    // CaptureStarted, Ignored (LiveInterrupt pending)
    CaptureStartIgnoredDiscardPending,    // CaptureStarted, Ignored (Discard pending)
    CaptureStartIgnoredProbationInProgress, // CaptureStarted, Ignored (InterruptProbation pending)
    CaptureStartArmsProbation,            // CaptureStarted, Replaying -> probation armed (no fade yet)
    LiveInterruptFadingOutReplay,         // ProbationConfirmed (or FadingOut-upgrade's own CaptureStarted), Replaying -> FadingOut
    LiveInterruptUpgradingDisarmFade,     // CaptureStarted or ProbationConfirmed, FadingOut upgrade
    ProbationTimedOutReplayContinues,     // ProbationTimedOut: unconfirmed: replay continues
    CaptureStoppedPendingCancelled,       // CaptureStopped, Pending -> Idle
    DisarmDuringReplayFadingOut,          // Disarmed, Replaying -> FadingOut
    ReplaySessionEndedDiscarded,          // ReplaySessionEnded, Discard
    ReplaySessionEndedLiveInterruptPending, // ReplaySessionEnded, LiveInterrupt, enabled: old recording retained, admission pending
    ReplaySessionEndedLiveInterruptDisabledFreed, // ReplaySessionEnded, LiveInterrupt, disabled before fade finished: freed, no new session
    ReplaySessionEndedRetainedHold,       // ReplaySessionEnded, None -> Hold
    PendingStartFailedRevertedToHold,     // PendingStartFailed, has_hold_bytes -> Hold (old recording survives)
    StopDuringReplayFadingOut,            // StopRequested, Replaying -> FadingOut
    SeekDuringReplay,                     // SeekRequested, Replaying -> RequestSeek
    SeekInHoldBeginReplay,                // SeekRequested, Hold -> BeginReplay at position
    ReplayRetryScheduled,                 // ReplaySessionEnded, None, failed, retries left
    ReplayGivenUp,                        // ReplaySessionEnded, None, failed, no retries left: disarmed
};

// Pure decision returned by decide_repeat_transition(): describes what
// should change and which of the wrapper's existing side-effect calls
// applies, but performs no mutation and no I/O itself -- the caller (the
// locked wrapper via RepeatController::handle_event_locked(), or a test) is
// responsible for actually writing the mirror fields (via
// RepeatController::transition_locked()/set_origin_locked()) and invoking
// the flagged side effects. Fields are additive flags, not a single variant,
// because some real cells combine more than one (e.g. CaptureStarted while
// Hold both frees the stale recording AND starts a new Pending session).
struct RepeatDecision
{
    enum class Kind
    {
        Apply,        // valid transition/action; apply the fields below
        Ignored,      // valid "nothing to do this time" cell (a fade or
                      // discard is already in flight) -- logged at DEBUG in
                      // the original code; kept distinct from NoOp so the
                      // matrix comment can call it out explicitly
        NoOp,         // valid, deliberately-defensive no-op cell (matches
                      // today's code's silent `return`) -- NOT an error
        Impossible,   // never reached in production (the wrapper's own
                      // re-validation excludes it before the event is ever
                      // raised); caller asserts-and-logs
    };
    Kind kind = Kind::NoOp;

    bool        change_state = false;
    RepeatState next_state    = RepeatState::Idle;

    bool set_origin    = false;
    int  origin_input   = 0;

    bool          set_pending_action           = false;
    PendingAction pending_action                = PendingAction::None;
    bool          set_pending_interrupt_input   = false;
    int           pending_interrupt_input       = 0;
    bool          set_pending_restorable        = false;
    bool          pending_restorable            = false;

    // Which of the wrapper's existing helper calls this cell's original code
    // issues, in addition to the plain field writes above. The wrapper still
    // owns the actual call; this only says which one applies. Applied (by
    // handle_event_locked()) in this fixed order, derived from the order the
    // original code performed them in every cell that combines more than
    // one: pending-bookkeeping fields (set_pending_interrupt_input before
    // set_pending_action -- the probation fast-mirror write folded into the
    // latter needs the former's new value already in place, for the one
    // cell that sets both at once), then do_free_recording, then
    // change_state/set_origin, then do_request_abort, then
    // do_request_fade_out, then do_request_seek, then do_begin_replay, then
    // do_request_pending_start.
    bool do_request_fade_out      = false;
    bool do_request_abort         = false;
    bool do_request_pending_start = false;
    bool do_free_recording        = false;   // discard_recording_locked() (arena persists -- see its own comment)
    bool do_begin_replay          = false;   // begin_replay_locked()
    bool do_request_seek          = false;   // ReplayEngine::request_seek(ctx.seek_position_seconds)
    bool do_schedule_replay_retry = false;   // retry after replay_retry_delay_seconds(ctx.replay_failures)
    bool do_disarm                = false;   // _armed = false

    RepeatLogTag log_tag = RepeatLogTag::None;
};

// =============================================================================
// The pure decision core + the RepeatState x RepeatEvent matrix it
// implements. Reproduces, cell for cell, the behaviour that used to be
// hand-coded across set_enabled()/notify_capture_started()/notify_capture_
// stopped()/set_armed()/notify_input_stopped()/on_replay_session_ended_
// locked_entry()/perform_pending_start(). Free function (not a
// RepeatController member), defined `inline` right here (not in
// autostream_repeat.cpp) so it stays link-independent of libtwolame/
// libmpg123 (real deps of the rest of that TU) -- it takes every input
// explicitly, touches no shared state, allocates nothing, blocks on
// nothing, and does no I/O, so it can be driven directly, cell by cell, by
// core/monitor/tests/test_repeat_transitions.cpp with a bare
// `g++ -I core/monitor`, the same zero-dependency pattern
// autostream_repeat_buffer.h/autostream_spsc_ring.h already use.
// RepeatController::handle_event_locked() (autostream_repeat.cpp) is the
// only production caller: it supplies the current locked state, applies the
// returned RepeatDecision's field writes via the transition_locked()/
// set_origin_locked() choke points, and runs the flagged side effects.
//
// Rows are RepeatState (declaration order: Idle, Recording, Hold, Replaying,
// FadingOut, Pending); columns are RepeatEvent. Each cell is one of:
//   Apply(...)    -- transition/action fires; "..." summarises the effect.
//   NoOp          -- deliberate no-op in today's code (a silent early
//                    `return`, e.g. a defensive "should not happen" guard).
//                    Not an error -- preserved exactly, not tightened.
//   Ignored(...)  -- a valid "nothing to do this time" cell today's code
//                    logs at LOG_DEBUG (a retrigger while a fade is already
//                    in flight); distinct from NoOp only for documentation.
//   IMPOSSIBLE    -- decide_repeat_transition() asserts-and-logs (via
//                    handle_event_locked()) rather than silently no-op'ing.
//                    Only reached here if a caller's own re-validation
//                    guard (which always runs first in production) is
//                    itself buggy -- see PendingStartSucceeded/Failed below.
//
// EnabledOn and EnabledOff do not depend on `state` for their branch choice
// except via the Replaying/FadingOut check baked into the cell text below
// (their original code -- set_enabled() -- guards on _state but the guard's
// *outcome* only really varies between "Idle" / "Replaying-or-FadingOut" /
// "everything else"; written out per-state below for completeness).
//
// ┌────────────┬───────────────────────────────┬──────────────────────────────┐
// │ state      │ EnabledOn                      │ EnabledOff                    │
// ├────────────┼───────────────────────────────┼──────────────────────────────┤
// │ Idle       │ NoOp                            │ NoOp (armed left untouched)   │
// │ Recording  │ NoOp                            │ Apply: FreeRecording, armed=0 │
// │ Hold       │ NoOp                            │ Apply: FreeRecording, armed=0 │
// │ Pending    │ NoOp                            │ Apply: FreeRecording, armed=0 │
// │ Replaying  │ Apply iff Discard+restorable:   │ Apply: pending=Discard        │
// │            │   pending->LiveInterrupt        │   (snapshot restorable),      │
// │            │ else NoOp                       │   RequestAbort, armed=0       │
// │ FadingOut  │ (same as Replaying)             │ (same as Replaying)           │
// └────────────┴───────────────────────────────┴──────────────────────────────┘
//
// ┌────────────┬────────────────────────────────────────────────────────────┐
// │ state      │ CaptureStarted (input_index)                                │
// ├────────────┼────────────────────────────────────────────────────────────┤
// │ (any)      │ !enabled_cfg -> NoOp (checked before state, all rows)       │
// │ Idle       │ Apply: origin=input, state->Pending, RequestPendingStart    │
// │ Recording  │ NoOp ("should not happen"; single origin input, defensive)  │
// │ Hold       │ Apply: FreeRecording (unless ctx.preserve_recording),      │
// │            │   origin=input, state->Pending, RequestPendingStart         │
// │ Replaying  │ pending==LiveInterrupt -> Ignored (retrigger, already going)│
// │            │ pending==Discard       -> Ignored (discard already pending) │
// │            │ else -> Apply: pending->LiveInterrupt(input),               │
// │            │   state->FadingOut, RequestFadeOut                          │
// │ FadingOut  │ (same Ignored branches); else ->                            │
// │            │   Apply: pending->LiveInterrupt(input), NO state change,   │
// │            │   no RequestFadeOut ("upgrade" -- the fade already running │
// │            │   is untouched)                                             │
// │ Pending    │ NoOp ("should not happen")                                  │
// └────────────┴────────────────────────────────────────────────────────────┘
//
// CaptureStarted delivery: notify_capture_started() (autostream_repeat.cpp)
// is called by InputChannel both on the should_capture false->true EDGE and,
// while capturing persists and this input is not yet the one actually being
// recorded (RepeatController::recording_wanted() false), by a bounded ~1/s
// RE-NOTIFY (compute_should_renotify_capture_started(), autostream_monitor_
// utils.h). This is what lets an Ignored outcome above (a fade/discard/
// probation already in flight) get revisited automatically once the
// blocking condition clears -- without it, a session that arrived mid-fade
// would never start for as long as it kept capturing. Every cell this can
// repeat into is either a defensive NoOp (Recording/Pending), an Ignored
// no-op cell that already tolerates repeats by design (fade/discard/
// probation), or an Apply cell that flips state_fast in a way that makes
// recording_wanted() true on its very next check (Idle/Hold -> Pending) --
// so no cell fires its side effects more than once per actual admission.
//
// ┌────────────┬────────────────────────────────────────────────────────────┐
// │ state      │ CaptureStopped (input_index; wrapper already matched origin)│
// ├────────────┼────────────────────────────────────────────────────────────┤
// │ Idle       │ NoOp                                                        │
// │ Recording  │ Apply: state->Hold (wrapper does the flush/trim/encoder-    │
// │            │   teardown around this call)                                │
// │ Hold       │ NoOp                                                        │
// │ Replaying  │ NoOp                                                        │
// │ FadingOut  │ NoOp                                                        │
// │ Pending    │ Apply: state->Idle, origin=0 ("cancelled" before the        │
// │            │   recorder worker even reached perform_pending_start())     │
// └────────────┴────────────────────────────────────────────────────────────┘
//
// ┌────────────┬─────────────────────────────┬──────────────────────────────┐
// │ state      │ Armed                        │ Disarmed                      │
// ├────────────┼─────────────────────────────┼──────────────────────────────┤
// │ Idle       │ NoOp                          │ NoOp                          │
// │ Recording  │ NoOp (replay starts at the    │ NoOp                          │
// │            │   next CaptureStopped)        │                                │
// │ Hold       │ Apply: BeginReplay            │ NoOp                          │
// │ Replaying  │ NoOp (already armed)          │ Apply: state->FadingOut,      │
// │            │                                │   RequestFadeOut              │
// │ FadingOut  │ NoOp                           │ NoOp (fade in flight          │
// │            │                                │   continues untouched)        │
// │ Pending    │ NoOp                           │ NoOp                          │
// └────────────┴─────────────────────────────┴──────────────────────────────┘
//
// ┌────────────┬───────────────────────────────┬──────────────────────────────┐
// │ state      │ StopRequested                  │ SeekRequested (ctx.seek_      │
// │            │                                │ position_seconds)             │
// ├────────────┼───────────────────────────────┼──────────────────────────────┤
// │ Idle       │ NoOp                            │ NoOp (wrapper answers          │
// │            │                                 │   no_recording first, never    │
// │            │                                 │   raises)                      │
// │ Recording  │ NoOp                            │ NoOp (wrapper answers          │
// │            │                                 │   source_active first)         │
// │ Hold       │ NoOp                            │ Apply: BeginReplay at ctx      │
// │            │                                 │   position (wrapper set        │
// │            │                                 │   _armed = true first)         │
// │ Replaying  │ Apply: state->FadingOut,        │ Apply: RequestSeek             │
// │            │   RequestFadeOut, log           │   (do_request_seek), log       │
// │            │   StopDuringReplayFadingOut     │   SeekDuringReplay             │
// │ FadingOut  │ Ignored (fade in flight         │ Ignored (wrapper answers       │
// │            │   continues)                    │   fading_out first)            │
// │ Pending    │ NoOp                            │ NoOp (wrapper answers          │
// │            │                                 │   source_active first)         │
// └────────────┴───────────────────────────────┴──────────────────────────────┘
//
// ┌────────────┬────────────────────────────────────────────────────────────┐
// │ state      │ InputStopped (input_index; wrapper already matched origin)  │
// ├────────────┼────────────────────────────────────────────────────────────┤
// │ Idle       │ Apply: FreeRecording (matches discard_recording_locked()'s  │
// │ Hold       │   own no-op-if-already-idle semantics)                      │
// │ Pending    │ Apply: FreeRecording                                        │
// │ Recording  │ Apply: FreeRecording (blocks still queued for it are        │
// │            │   dropped by the worker)                                    │
// │ Replaying  │ Apply: pending->Discard, RequestAbort (never restorable --  │
// │ FadingOut  │   _pending_interrupt_restorable deliberately left untouched)│
// └────────────┴────────────────────────────────────────────────────────────┘
//
// ┌────────────┬────────────────────────────────────────────────────────────┐
// │ state      │ ReplaySessionEnded (pending_action / interrupting_input /   │
// │            │ has_hold_bytes come from ctx; see RepeatEventCtx)           │
// ├────────────┼────────────────────────────────────────────────────────────┤
// │ Idle/Hold/ │ NoOp ("already handled by a racing notify_input_stopped()/  │
// │ Pending    │   set_enabled(false)")                                      │
// │ Replaying  │ pending==Discard      -> Apply: FreeRecording               │
// │ FadingOut  │ pending==LiveInterrupt-> Apply: FreeRecording; if enabled_cfg│
// │ (identical)│   also origin=interrupting_input, state->Pending,           │
// │            │   RequestPendingStart                                       │
// │            │ pending==None         -> Apply: state->Hold; if armed &&    │
// │            │   enabled_cfg && has_hold_bytes: BeginReplay, or after a    │
// │            │   failed session ScheduleReplayRetry (failures 1-3) or      │
// │            │   Disarm (the fourth)                                       │
// └────────────┴────────────────────────────────────────────────────────────┘
//
// ┌────────────┬────────────────────────────────────────────────────────────┐
// │ state      │ ReplayRetryDue (has_hold_bytes from ctx)                    │
// ├────────────┼────────────────────────────────────────────────────────────┤
// │ Hold       │ armed && enabled_cfg && has_hold_bytes -> Apply:            │
// │            │   BeginReplay; otherwise NoOp                               │
// │ (other 5)  │ NoOp (a re-arm, a new recording or a disable overtook it)   │
// └────────────┴────────────────────────────────────────────────────────────┘
//
// ┌────────────┬───────────────────────────────┬────────────────────────────┐
// │ state      │ PendingStartSucceeded          │ PendingStartFailed          │
// ├────────────┼───────────────────────────────┼────────────────────────────┤
// │ Pending    │ Apply: state->Recording        │ Apply: state->Idle, origin=0│
// │ (other 5)  │ IMPOSSIBLE (wrapper's own       │ IMPOSSIBLE (same guard)     │
// │            │   re-validation excludes this   │                              │
// │            │   before raising the event)     │                              │
// └────────────┴───────────────────────────────┴────────────────────────────┘
//
// No disagreement was found between the six functions' implied outcomes for
// any (state, event) cell: each RepeatEvent maps 1:1 to exactly one of the
// original six functions (plus perform_pending_start(), folded in above --
// see RepeatEvent's declaration comment), so no two functions ever compete
// to define the same cell. The later-added events, StopRequested,
// SeekRequested and ReplayRetryDue, map 1:1 the same way to
// RepeatController::request_stop()/request_seek()/maybe_retry_replay() -- the wrapper-level validation those two functions do
// under _repeat_mutex, before either event is ever raised, is what keeps
// every "wrapper answers X first" cell above unreachable in practice.
// =============================================================================

inline RepeatDecision decide_repeat_transition(RepeatState state, bool armed, bool enabled_cfg,
                                                PendingAction pending_action, bool pending_restorable,
                                                RepeatEvent event, const RepeatEventCtx& ctx)
{
    RepeatDecision d;

    switch (event)
    {
        case RepeatEvent::EnabledOn:
        {
            if ((state == RepeatState::Replaying || state == RepeatState::FadingOut) &&
                pending_action == PendingAction::Discard && pending_restorable)
            {
                d.kind = RepeatDecision::Kind::Apply;
                d.set_pending_action = true;
                d.pending_action = PendingAction::LiveInterrupt;
                d.set_pending_restorable = true;
                d.pending_restorable = false;
                d.log_tag = RepeatLogTag::ReenabledRestoringLiveInterrupt;
            }
            else
            {
                d.kind = RepeatDecision::Kind::NoOp;
            }
            return d;
        }

        case RepeatEvent::EnabledOff:
        {
            if (state == RepeatState::Idle)
            {
                d.kind = RepeatDecision::Kind::NoOp;
                return d;
            }
            d.kind = RepeatDecision::Kind::Apply;
            d.log_tag = RepeatLogTag::DisabledMidState;
            if (state == RepeatState::Replaying || state == RepeatState::FadingOut)
            {
                d.set_pending_restorable = true;
                d.pending_restorable = (pending_action == PendingAction::LiveInterrupt);
                d.set_pending_action = true;
                d.pending_action = PendingAction::Discard;
                d.do_request_abort = true;
            }
            else   // Recording, Hold, Pending
            {
                d.do_free_recording = true;
            }
            return d;
        }

        case RepeatEvent::CaptureStarted:
        {
            if (!enabled_cfg)
            {
                d.kind = RepeatDecision::Kind::NoOp;
                return d;
            }
            if (state == RepeatState::Recording || state == RepeatState::Pending)
            {
                d.kind = RepeatDecision::Kind::NoOp;   // "should not happen"; defensive
                return d;
            }
            if (state == RepeatState::Replaying || state == RepeatState::FadingOut)
            {
                if (pending_action == PendingAction::LiveInterrupt)
                {
                    d.kind = RepeatDecision::Kind::Ignored;
                    d.log_tag = RepeatLogTag::CaptureStartIgnoredFadeInProgress;
                    return d;
                }
                if (pending_action == PendingAction::Discard)
                {
                    d.kind = RepeatDecision::Kind::Ignored;
                    d.log_tag = RepeatLogTag::CaptureStartIgnoredDiscardPending;
                    return d;
                }
                if (pending_action == PendingAction::InterruptProbation)
                {
                    // A probation is already armed (this input's own bounded
                    // re-notify while it keeps capturing unrecorded, or a
                    // second input's edge) -- decide_repeat_transition() does
                    // not distinguish which input armed it, matching the
                    // LiveInterrupt/Discard-pending cells immediately above.
                    // The armed probation's own confirm/timeout (Probation
                    // Confirmed/ProbationTimedOut) is what resolves this, not
                    // a further CaptureStarted call.
                    d.kind = RepeatDecision::Kind::Ignored;
                    d.log_tag = RepeatLogTag::CaptureStartIgnoredProbationInProgress;
                    return d;
                }
                if (state == RepeatState::Replaying)
                {
                    // Interrupt probation (the core of the fix this cell
                    // implements): a should_capture edge during an ACTIVE
                    // replay no longer fades/frees immediately on its own --
                    // a brief noise pop must not be able to destroy both the
                    // replay and the held recording it is playing from. Arm
                    // the probation gate instead (RepeatController::
                    // notify_probation_block(), fed every block on this
                    // input regardless of recording_wanted() -- see that
                    // function's declaration comment for the data-path
                    // choice) and wait for either ProbationConfirmed
                    // (kInterruptSustainSeconds of continuous above-threshold
                    // audio: this cell's OLD unconditional behaviour, now
                    // gated) or ProbationTimedOut (nothing sustained within
                    // the window: replay never stopped, nothing was freed).
                    // No state change, no fade request, no pending_restorable
                    // write yet -- those all belong to the confirmed outcome.
                    d.kind = RepeatDecision::Kind::Apply;
                    d.set_pending_action = true;
                    d.pending_action = PendingAction::InterruptProbation;
                    d.set_pending_interrupt_input = true;
                    d.pending_interrupt_input = ctx.input_index;
                    d.log_tag = RepeatLogTag::CaptureStartArmsProbation;
                    return d;
                }

                // FadingOut: a fade is already in flight for some other
                // reason (a disarm, or an already-confirmed interrupt's own
                // fade) -- the "protect an active replay from a pop" concern
                // probation exists for does not apply here, so this keeps
                // its original, unprobated semantics: upgrade in place,
                // immediately, exactly as before.
                d.kind = RepeatDecision::Kind::Apply;
                d.set_pending_action = true;
                d.pending_action = PendingAction::LiveInterrupt;
                d.set_pending_interrupt_input = true;
                d.pending_interrupt_input = ctx.input_index;
                d.set_pending_restorable = true;
                d.pending_restorable = false;
                d.log_tag = RepeatLogTag::LiveInterruptUpgradingDisarmFade;
                return d;
            }

            // Idle or Hold: new capture session. DVR append preserves
            // the held recording; perform_pending_start() appends to it,
            // and PendingStartFailed reverts to Hold with it intact.
            d.kind = RepeatDecision::Kind::Apply;
            if (state == RepeatState::Hold && !ctx.preserve_recording)
                d.do_free_recording = true;
            d.change_state = true;
            d.next_state = RepeatState::Pending;
            d.set_origin = true;
            d.origin_input = ctx.input_index;
            d.do_request_pending_start = true;
            return d;
        }

        case RepeatEvent::CaptureStopped:
        {
            if (state == RepeatState::Pending)
            {
                d.kind = RepeatDecision::Kind::Apply;
                d.change_state = true;
                // A cancelled DVR append still holds the prior
                // recording/playback; revert to Hold, not Idle.
                d.next_state = ctx.has_hold_bytes ? RepeatState::Hold
                                                  : RepeatState::Idle;
                d.set_origin = true;
                d.origin_input = ctx.has_hold_bytes
                    ? ctx.revert_origin_input : 0;
                d.log_tag = RepeatLogTag::CaptureStoppedPendingCancelled;
                return d;
            }
            if (state != RepeatState::Recording)
            {
                d.kind = RepeatDecision::Kind::NoOp;
                return d;
            }
            d.kind = RepeatDecision::Kind::Apply;
            d.change_state = true;
            d.next_state = RepeatState::Hold;
            return d;
        }

        case RepeatEvent::Armed:
        {
            if (state == RepeatState::Hold)
            {
                d.kind = RepeatDecision::Kind::Apply;
                d.do_begin_replay = true;
            }
            else
            {
                d.kind = RepeatDecision::Kind::NoOp;
            }
            return d;
        }

        case RepeatEvent::Disarmed:
        {
            if (state == RepeatState::Replaying)
            {
                d.kind = RepeatDecision::Kind::Apply;
                d.change_state = true;
                d.next_state = RepeatState::FadingOut;
                d.do_request_fade_out = true;
                d.log_tag = RepeatLogTag::DisarmDuringReplayFadingOut;
            }
            else
            {
                d.kind = RepeatDecision::Kind::NoOp;
            }
            return d;
        }

        case RepeatEvent::InputStopped:
        {
            d.kind = RepeatDecision::Kind::Apply;
            if (state == RepeatState::Replaying || state == RepeatState::FadingOut)
            {
                d.set_pending_action = true;
                d.pending_action = PendingAction::Discard;
                d.do_request_abort = true;
            }
            else   // Idle, Recording, Hold, Pending
            {
                d.do_free_recording = true;
            }
            return d;
        }

        case RepeatEvent::ReplaySessionEnded:
        {
            if (state != RepeatState::Replaying && state != RepeatState::FadingOut)
            {
                d.kind = RepeatDecision::Kind::NoOp;
                return d;
            }
            d.kind = RepeatDecision::Kind::Apply;
            // Single pending action, consulted AND CLEARED exactly once
            // here, unconditionally, regardless of which of the three
            // branches below fires -- matches the original code's snapshot-
            // then-clear-then-branch order (on_replay_session_ended_locked_
            // entry()'s comment above). See PendingAction's declaration
            // comment for the full set/clear matrix.
            d.set_pending_action = true;
            d.pending_action = PendingAction::None;
            d.set_pending_restorable = true;
            d.pending_restorable = false;
            if (pending_action == PendingAction::Discard)
            {
                d.do_free_recording = true;
                d.log_tag = RepeatLogTag::ReplaySessionEndedDiscarded;
            }
            else if (pending_action == PendingAction::LiveInterrupt)
            {
                // Admit-before-free (see perform_pending_start()'s comment
                // for the full ordering): the old held recording is
                // DELIBERATELY NOT discarded here -- do_free_recording stays
                // false. _buffer (and _onset/_trim/_preroll_ring/
                // _tail_marker) are left completely untouched, still holding
                // the finished recording exactly as Hold left them, all the
                // way through Pending. Discarding is deferred to
                // perform_pending_start(): on admission it calls _buffer.
                // reset_cursors() (the arena persists -- this returns the old
                // recording's chunks to the spare pool, nothing is freed)
                // immediately before handing the buffer to the new session;
                // on refusal it discards nothing at all and PendingStartFailed
                // reverts to Hold instead of Idle so the old recording
                // survives -- see that
                // cell below. Enabled/Idle handling below is otherwise
                // unchanged from before this fix.
                if (enabled_cfg)
                {
                    d.log_tag = RepeatLogTag::ReplaySessionEndedLiveInterruptPending;
                    d.change_state = true;
                    d.next_state = RepeatState::Pending;
                    d.set_origin = true;
                    d.origin_input = ctx.interrupting_input;
                    d.do_request_pending_start = true;
                }
                else
                {
                    // Disabled before the fade finished: nothing to record
                    // into, and the deferred-free contract above only
                    // applies to a genuine Pending attempt -- fall back to
                    // freeing now, matching every other "nowhere for this
                    // recording to go" outcome in this table.
                    d.do_free_recording = true;
                    d.log_tag = RepeatLogTag::ReplaySessionEndedLiveInterruptDisabledFreed;
                }
            }
            else   // PendingAction::None (or InterruptProbation that never
                    // confirmed before this replay ended some other way,
                    // e.g. a hard write error while probation was armed --
                    // treated identically: nothing to promote, retain Hold)
            {
                d.change_state = true;
                d.next_state = RepeatState::Hold;
                d.log_tag = RepeatLogTag::ReplaySessionEndedRetainedHold;
                if (armed && enabled_cfg && ctx.has_hold_bytes)
                {
                    if (!ctx.replay_failed)
                        d.do_begin_replay = true;            // loop again (a disarm-fade re-arm)
                    else if (ctx.replay_failures <= kReplayRetries)
                    {
                        d.do_schedule_replay_retry = true;   // back off, then ReplayRetryDue
                        d.log_tag = RepeatLogTag::ReplayRetryScheduled;
                    }
                    else
                    {
                        d.do_disarm = true;                  // give up
                        d.log_tag = RepeatLogTag::ReplayGivenUp;
                    }
                }
            }
            return d;
        }

        case RepeatEvent::PendingStartSucceeded:
        {
            if (state != RepeatState::Pending)
            {
                d.kind = RepeatDecision::Kind::Impossible;
                return d;
            }
            d.kind = RepeatDecision::Kind::Apply;
            d.change_state = true;
            d.next_state = RepeatState::Recording;
            return d;
        }

        case RepeatEvent::PendingStartFailed:
        {
            if (state != RepeatState::Pending)
            {
                d.kind = RepeatDecision::Kind::Impossible;
                return d;
            }
            d.kind = RepeatDecision::Kind::Apply;
            if (ctx.has_hold_bytes)
            {
                // Admission was refused, but this Pending attempt came from
                // a LiveInterrupt promotion that deferred freeing the OLD
                // held recording (see ReplaySessionEnded's LiveInterrupt
                // cell above) -- that recording is still completely intact
                // in _buffer. Revert to Hold instead of discarding it, with
                // the ORIGINAL origin restored (ctx.revert_origin_input),
                // not the interrupting input _origin_input was overwritten
                // with at Pending-entry, so the surviving recording is
                // attributed to the right input and can be replayed again.
                d.change_state = true;
                d.next_state = RepeatState::Hold;
                d.set_origin = true;
                d.origin_input = ctx.revert_origin_input;
                d.log_tag = RepeatLogTag::PendingStartFailedRevertedToHold;
                // Mirrors ReplaySessionEnded's own None -> Hold cell: resume
                // replaying the surviving recording immediately if still
                // armed (an EnabledOff/InputStopped/Disarmed racing in while
                // this admission attempt was in flight already cleared
                // `armed`/`enabled_cfg` before this call, same as there).
                if (armed && enabled_cfg && !ctx.preserve_recording)
                    d.do_begin_replay = true;
            }
            else
            {
                // Plain Idle/Hold -> Pending attempt (no held recording in
                // play): unchanged from before this fix.
                d.change_state = true;
                d.next_state = RepeatState::Idle;
                d.set_origin = true;
                d.origin_input = 0;
            }
            return d;
        }

        case RepeatEvent::ProbationConfirmed:
        {
            // Only meaningful while the probation this call reports on is
            // still the live one -- pending_action may already have moved
            // on (Discard/LiveInterrupt/None) by the time
            // notify_probation_block() gets the lock, and the replay may
            // have ended entirely (state outside Replaying/FadingOut) via
            // some other route in the meantime. Either way, a stale
            // confirmation is moot: NoOp, nothing to promote.
            if (pending_action != PendingAction::InterruptProbation ||
                (state != RepeatState::Replaying && state != RepeatState::FadingOut))
            {
                d.kind = RepeatDecision::Kind::NoOp;
                return d;
            }
            // From here on this reproduces exactly what CaptureStarted's
            // Replaying/FadingOut cell did directly before probation-gating
            // existed -- see that cell's log_tag comments for the same text.
            // pending_interrupt_input/pending_restorable were already
            // latched at arm time (CaptureStarted's probation-arm branch);
            // nothing new to set there.
            d.kind = RepeatDecision::Kind::Apply;
            d.set_pending_action = true;
            d.pending_action = PendingAction::LiveInterrupt;
            d.set_pending_restorable = true;
            d.pending_restorable = false;
            if (state == RepeatState::Replaying)
            {
                d.change_state = true;
                d.next_state = RepeatState::FadingOut;
                d.do_request_fade_out = true;
                d.log_tag = RepeatLogTag::LiveInterruptFadingOutReplay;
            }
            else   // FadingOut: a disarm fade started while probation was
                    // still armed -- upgrade it in place, same as an
                    // immediate CaptureStarted would have.
            {
                d.log_tag = RepeatLogTag::LiveInterruptUpgradingDisarmFade;
            }
            return d;
        }

        case RepeatEvent::ProbationTimedOut:
        {
            // Same staleness guard as ProbationConfirmed: only act if this
            // timeout still refers to the currently-armed probation.
            if (pending_action != PendingAction::InterruptProbation)
            {
                d.kind = RepeatDecision::Kind::NoOp;
                return d;
            }
            // Silent reset: replay never stopped, nothing was freed, no
            // state change at all -- only the WARN-level log line (the one
            // operator-visible signal for a phantom-interrupt event) marks
            // this happened. Re-arms on the next CaptureStarted edge like
            // any other None-pending state.
            d.kind = RepeatDecision::Kind::Apply;
            d.set_pending_action = true;
            d.pending_action = PendingAction::None;
            d.log_tag = RepeatLogTag::ProbationTimedOutReplayContinues;
            return d;
        }

        case RepeatEvent::StopRequested:
        {
            // _armed is cleared by the wrapper (request_stop()) in every
            // state before this event is raised -- never by this table (a
            // stop always disarms, matching the class's own request_stop()
            // doc comment).
            if (state == RepeatState::Replaying)
            {
                d.kind = RepeatDecision::Kind::Apply;
                d.change_state = true;
                d.next_state = RepeatState::FadingOut;
                d.do_request_fade_out = true;
                d.log_tag = RepeatLogTag::StopDuringReplayFadingOut;
            }
            else if (state == RepeatState::FadingOut)
            {
                // A fade is already in flight (disarm or a confirmed
                // interrupt); a stop while it runs has nothing further to
                // do -- the fade already ends in Hold.
                d.kind = RepeatDecision::Kind::Ignored;
            }
            else
            {
                d.kind = RepeatDecision::Kind::NoOp;
            }
            return d;
        }

        case RepeatEvent::SeekRequested:
        {
            // The wrapper (request_seek()) has already validated the
            // position and the state under _repeat_mutex before raising
            // this event -- see request_seek()'s own comment for the
            // source_active/no_recording/fading_out/invalid_position
            // rejections this table never has to represent. It also sets
            // _armed = true itself, in the Hold branch only, before raising
            // this event -- never this table.
            if (state == RepeatState::Hold)
            {
                d.kind = RepeatDecision::Kind::Apply;
                d.do_begin_replay = true;
                d.log_tag = RepeatLogTag::SeekInHoldBeginReplay;
            }
            else if (state == RepeatState::Replaying)
            {
                d.kind = RepeatDecision::Kind::Apply;
                d.do_request_seek = true;
                d.log_tag = RepeatLogTag::SeekDuringReplay;
            }
            else if (state == RepeatState::FadingOut)
            {
                d.kind = RepeatDecision::Kind::Ignored;
            }
            else
            {
                d.kind = RepeatDecision::Kind::NoOp;
            }
            return d;
        }

        case RepeatEvent::ReplayRetryDue:
        {
            // Still waiting in Hold, armed, with something to play: try
            // again. Anything else (disarmed, a new recording, replay
            // already restarted by a re-arm) has overtaken the retry.
            if (state == RepeatState::Hold && armed && enabled_cfg && ctx.has_hold_bytes)
            {
                d.kind = RepeatDecision::Kind::Apply;
                d.do_begin_replay = true;
            }
            else
            {
                d.kind = RepeatDecision::Kind::NoOp;
            }
            return d;
        }
    }

    d.kind = RepeatDecision::Kind::Impossible;   // unreachable: all enumerators handled above
    return d;
}

class RepeatController
{
public:
    // mixer: AudioMonitor's shared OutputMixer. RepeatController drives the
    // Replay source's activate/gain-ramp/deactivate calls directly
    // (begin_replay_locked(), handle_event_locked(),
    // release_replay_output_locked()); ReplayEngine reaches the same mixer
    // as _owner._mixer (it is a friend of this class) to push decoded audio
    // and poll gain_is_zero().
    RepeatController(int sample_rate_hz, OutputMixer& mixer);
    ~RepeatController();

    // Starts the recorder and replay worker threads. Called once at daemon init.
    void start();

    // Stops both worker threads and frees any recording. Called at daemon shutdown.
    void stop();

    // Per-origin-input parameters ReplayEngine needs for its own
    // TrackGapDetector: the pre-computed silence-threshold sample
    // and the configured track-change gap duration. Queried once at
    // notify_capture_started() and snapshotted for the recording/replay's
    // lifetime -- replay never reaches back into a (possibly stopped)
    // InputChannel.
    struct InputParams
    {
        int   silence_threshold_sample        = 0;
        float track_change_silence_seconds    = 1.25f;
        int   silence_seconds                 = 30;
    };
    void set_input_params_query(std::function<InputParams(int)> query)
    {
        _input_params_query = std::move(query);
    }

    // Live DSP parameters ReplayEngine pulls from the origin
    // InputChannel each staging refill (~1 s cadence) so gain/EQ changes made
    // WHILE replay is active are heard, unlike InputParams above (which is a
    // one-shot snapshot taken at recording start). The origin InputChannel
    // stays alive and queryable throughout a replay session -- capture
    // stopping only clears _capturing/_allow_capture, it never destructs or
    // stop()s the channel -- so reaching back into it here (unlike
    // InputParams' snapshot-and-hold design) is safe for the whole replay
    // lifetime; notify_input_stopped() (the one path that DOES tear the
    // channel down) unconditionally aborts any active replay first.
    struct LiveDspParams
    {
        float gain_linear = 1.0f;
        const EqChain* eq_chain = nullptr;   // the origin input's; null if it is gone
        bool  hiss_enabled   = false;
        int   hiss_strength  = 60;
        bool  test_noise_on  = false;
        float test_noise_dbfs = -60.0f;
    };
    void set_live_dsp_query(std::function<LiveDspParams(int)> query)
    {
        _live_dsp_query = std::move(query);
    }

    // Called by ReplayEngine (its own thread); never blocks beyond the cost
    // of invoking the stored callback (a couple of atomic loads + a
    // shared_ptr copy on the AudioMonitor side -- see the wiring in
    // AudioMonitor's constructor). Returns flat/unity defaults if no query
    // has been installed (never happens in production; defensive for tests).
    LiveDspParams query_live_dsp_params(int input_index) const
    {
        return _live_dsp_query ? _live_dsp_query(input_index) : LiveDspParams{};
    }

    // {"type":"set_repeat_enabled",...} handler. codec_text must be one of
    // auto|mp2_160|mp2_192|mp2_224|mp2_256|mp2_320|mp2_384|pcm ("" is treated
    // as "auto"). target_minutes is the target-duration goal (the socket
    // API's optional "target_minutes" field): pass a negative value (the
    // socket handler's json_get_int(..., -1) default) to mean "field
    // omitted, leave whatever is already configured" -- it does NOT reset to
    // kDefaultRepeatTargetMinutes on every call, only the first time this
    // controller is ever constructed. A non-negative value is clamped to
    // [kMinRepeatTargetMinutes, kMaxRepeatTargetMinutes]. Returns "" on
    // success or a non-empty error string. Enabling takes effect at
    // the next capture session (no special-casing needed -- begin_session
    // only runs at a should_capture edge); disabling frees any recording
    // (RECORDING or HOLD) immediately, and fades+frees an active replay.
    std::string set_enabled(bool enabled, const std::string& codec_text, int target_minutes = -1);

    // Result of a transport/arm call (set_armed()/request_stop()/
    // request_seek()), the shape the socket ack and, downstream, the dial
    // protocol both surface. state/armed/position_seconds are always the
    // engine's values AFTER the call, even on a rejection -- a caller never
    // has to make a second query to redraw a correct screen from a
    // rejected request.
    struct TransportAck
    {
        bool        ok               = false;
        std::string error;                          // empty when ok
        RepeatState state             = RepeatState::Idle;
        bool        armed             = false;
        double      position_seconds  = 0.0;
    };

    // {"type":"set_repeat_armed",...} handler. Setting armed=true
    // while HOLD (finished recording, idle) starts replay immediately.
    // Setting armed=false while REPLAYING triggers the kTakeoverCrossfadeSeconds
    // disarm fade; the buffer is retained (HOLD) afterwards and remains re-armable.
    // Always ok (no rejectable inputs beyond the bool itself).
    TransportAck set_armed(bool armed);

    // {"type":"repeat_stop",...} handler. Idempotent: acks ok:true in every
    // state. Clears _armed unconditionally (a stop also disarms), then
    // fades an active replay (Replaying -> FadingOut) or is a no-op
    // everywhere else. Never rejects.
    TransportAck request_stop();

    // {"type":"repeat_seek",...} handler. Validated under _repeat_mutex
    // before anything is raised: not-finite/negative -> invalid_position;
    // disabled -> repeat_unavailable; Recording/Pending -> source_active;
    // FadingOut -> fading_out; Idle or an empty Hold buffer -> no_recording.
    // A valid seek in Hold arms and begins replay at clamp(position); a
    // valid seek while Replaying is applied by the replay thread at its
    // next slice batch. position_seconds in the ack is the clamped
    // requested position on an accepted seek, else the engine's current
    // position.
    TransportAck request_seek(double position_seconds);

    // ── DVR (Buffered Playback Controls) ──────────────────────────
    // Default off; repeat behaviour is unchanged while disabled.
    // Enabling also enables repeat recording (always-on: pause needs the
    // past to exist) with the configured codec/target; disabling stops
    // any DVR rendering and restores the prior repeat-enable state.
    // max_recorded_silence_seconds rides along (buffered_playback
    // knob): -1 leaves the current value, [0, 30] replaces it, even
    // when the enabled state itself does not change.
    // auto_clear_seconds likewise: -1 leaves the current value,
    // +infinity is never, otherwise a Setup step in [120, 7200].
    std::string set_dvr_enabled(bool enabled,
                                double max_recorded_silence_seconds = -1.0,
                                double auto_clear_seconds = -1.0);

    // Live configure of an input: if it is the recording origin,
    // adopt its track-change / silence-timeout knob values for DVR
    // segmentation and side-break timing from here on.
    void note_input_config(int input_index,
                           float track_change_silence_seconds,
                           int silence_seconds);

    struct DvrAck
    {
        bool        ok               = false;
        std::string error;
        std::string state            = "live";  // live|playing|paused|ended
        std::string live_mode        = "live";  // live|live_waiting|behind
        std::string loop_mode        = "once";
        bool        paused           = false;
        double      position_seconds = 0.0;
        double      live_edge_seconds = 0.0;
        std::string transport_command;
        int         track_count      = 0;  // wire: segment_count
        int         epoch            = 0;
    };
    // command: pause|play|toggle|next|previous|seek|go_live|stop|
    // clear|delete|merge|boundary
    DvrAck dvr_transport(const std::string& command, double seek_position_seconds = 0.0,
                         double from_position_seconds = -1.0);
    // mode: once|repeat_all|repeat_track, or "cycle" for the Home
    // selector. (Clients canonicalise the pre-rename "repeat_side"
    // before it reaches the daemon.)
    DvrAck dvr_set_loop(const std::string& mode);
    struct DvrDebugAck
    {
        bool                     ok = false;
        std::string              error;
        std::string              names_json;
        std::vector<std::string> names;
        uint64_t                 audio_bytes = 0;
        bool                     paused = false;
        double                   position_seconds = 0.0;
        double                   live_edge_seconds = 0.0;
    };
    DvrDebugAck dvr_debug(const std::string& action, const std::string& name,
                          const std::string& names_json);
    bool dvr_enabled() const { return _dvr_enabled_fast.load(std::memory_order_relaxed); }
    // DVR track naming: decode up to max_frames of 16 kHz mono
    // s16 audio from the recording at start_seconds into out (the same
    // shape get_id_snapshot returns), for per-track recognition.
    // Returns frames written; 0 when DVR is off, there is no recording,
    // or the offset is past the live edge. Runs on the control thread:
    // bounded by max_frames, reads via a private Reader (concurrent
    // append is safe), never touches the replay session's decoder/tap.
    unsigned dvr_track_snapshot(double start_seconds, unsigned max_frames,
                                  int16_t* out);
    // Recorder-worker tick (~50 ms): catch-up-to-live handoff.
    void dvr_tick();

    // Fast, lock-free check for the audio-thread tap call site. Must stay
    // cheap: a single relaxed atomic load in the common disabled case.
    // True while Recording/Pending for the origin input (as before), and
    // also while Replaying/FadingOut for the pending interrupt input once a
    // probation is armed or a live interrupt is confirmed -- so the block
    // still reaches process_recorder_samples() and can be fed into the
    // onset gate/pre-roll ring for the session probation may yet promote,
    // even though nothing is committed to the arena until that promotion
    // actually happens.
    bool recording_wanted(int input_index) const;

    // Fast, lock-free "is the repeat feature on at all" check -- a single
    // relaxed atomic load, the same mirror recording_wanted() itself
    // consults first. Exposed separately because InputChannel's
    // re-notify decision (see compute_should_renotify_capture_started(),
    // autostream_monitor_utils.h) needs to distinguish "disabled" from
    // "enabled but not recording ME" -- recording_wanted() alone collapses
    // both to false.
    bool enabled() const
    {
        return _enabled_fast.load(std::memory_order_relaxed);
    }

    // Forwards to the recorder's non-blocking ring submit. Only meaningful
    // immediately after recording_wanted(input_index) returned true (exactly
    // one input is ever the recording's origin at a time).
    void submit_float_block(int input_index, const float* interleaved, int frames,
                            bool above_threshold)
    {
        _recorder.submit_block(input_index, interleaved, frames, above_threshold);
    }

    // Called by InputChannel::process_thread_func at the should_capture
    // false->true / true->false edges -- already gated by _allow_capture via
    // should_capture. notify_capture_stopped() is where the capture-stop ->
    // replay-start transition happens, atomic within one _repeat_mutex
    // critical section.
    // While REPLAYING/FADING_OUT, a should_capture edge on
    // ANY input (the origin input resuming, or the other input going live)
    // is treated as the live-interrupt trigger -- transitions to
    // FADING_OUT(LiveInterrupt) (or upgrades an in-flight Disarm fade to
    // LiveInterrupt) rather than being ignored.
    // immediate_interrupt (InputChannel::immediate_interrupt()) selects the
    // interrupt-probation sustain window a confirmed interrupt on this input
    // goes on to use: kImmediateInterruptSustainSeconds for a line-level
    // input, kInterruptSustainSeconds for a turntable-level one (both
    // autostream_repeat_buffer.h).
    //
    // Both only queue the edge (RepeatRecorder::post_edge()), so they never
    // take _repeat_mutex on the audio thread; the recorder worker applies
    // them, in order with the input's own blocks, through the two handlers
    // below. While a start is queued, recording_wanted() already admits the
    // input's blocks (_start_edges_pending), so the head of the recording is
    // not lost; blocks that turn out not to belong to a session are dropped
    // by process_recorder_samples().
    void notify_capture_started(int input_index, bool immediate_interrupt);
    void notify_capture_stopped(int input_index);

    // The recorder worker's side of the two edges above; take _repeat_mutex.
    // A start posted before the input was last stopped (notify_input_
    // stopped()) is ignored: `epoch` no longer matches.
    void handle_capture_started(int input_index, bool immediate_interrupt, uint32_t epoch);
    void handle_capture_stopped(int input_index);

    // The recorder worker's side of notify_probation_block(); takes
    // _repeat_mutex.
    void handle_probation_block(int input_index, const SignalTime& signal, double now);

    // Feeds RepeatController's interrupt-probation gate, one call per
    // processed audio block, from InputChannel::process_thread_func() --
    // see that call site's comment for exactly why. `signal` is the block's
    // own signal, counted in the sample domain against the input's
    // threshold, never the silence-window-debounced flag or wall-clock
    // time: a debounced flag stays true for the whole configured silence
    // window after a single transient, and wall-clock time would credit a
    // block that follows a delivery stall with the stall. The recorder's
    // own feed cannot be reused directly because it only flows while
    // recording_wanted() is true -- never during an active replay. Called
    // UNCONDITIONALLY, for every input, every block -- deliberately cheap
    // (two relaxed atomic loads) in the overwhelmingly common case where no
    // probation is armed, via the same fast-mirror discipline as
    // recording_wanted(). While a probation for THIS input_index is in
    // flight (at most a few seconds around a live-interrupt attempt during
    // replay) the block is queued for the recorder worker, behind the
    // input's capture edges, and applied there (handle_probation_block());
    // the audio thread never takes _repeat_mutex.
    // See decide_repeat_transition()'s CaptureStarted (Replaying) cell for
    // where probation gets armed, and ProbationConfirmed/ProbationTimedOut
    // for the two ways it resolves.
    void notify_probation_block(int input_index, const SignalTime& signal, double now);

    // Called by InputChannel on stop_input() of the current origin input
    // (reload/teardown path): discards the buffer and cancels any
    // active replay unconditionally, no fade.
    void notify_input_stopped(int input_index);

    // Called by RepeatRecorder's worker thread for each drained block. A
    // block from an input other than the one the current state records
    // (block_input_locked()) is dropped.
    void process_recorder_samples(int input_index, const float* interleaved, int frames,
                                  bool above_threshold);

    // Whether replay is currently serving as the source of truth for
    // input_index's track-ID/snapshot data -- true while REPLAYING
    // or FADING_OUT and input_index == the recording's origin_input. Used by
    // AudioMonitor to route get_status()'s per-input track_change_seq and
    // get_id_snapshot() to the ReplayEngine tap instead of the InputChannel.
    bool is_replay_sourcing_input(int input_index) const;

    // Replay-routed accessors, valid only when is_replay_sourcing_input()
    // is true for the same input_index; harmless (return 0-ish defaults)
    // otherwise since the caller always checks is_replay_sourcing_input() first.
    uint32_t replay_track_change_seq() const { return _replay.track_change_seq(); }
    unsigned replay_get_id_snapshot(int16_t* out, unsigned max_frames) const
    {
        return _replay.get_id_snapshot(out, max_frames);
    }

    RepeatStatus get_status() const;

    // Snapshot of the repeat arena's chunk accounting, for the periodic
    // memory-usage log line (see AudioMonitor::log_memory_line()). Locks
    // _repeat_mutex briefly and only reads _buffer/_arena_plan -- it does
    // not call anything else that takes _repeat_mutex, so it is safe to call
    // from any thread, including the audio-adjacent thread that calls
    // notify_capture_stopped() (never nested under that same lock). target
    // is the same (_arena_plan.arena_bytes / _buffer.chunk_bytes()) figure
    // maybe_build_arena() computes internally; 0 if chunk_bytes() is 0.
    void arena_stats(size_t& chunks, size_t& spare, size_t& target, size_t& chunk_bytes) const;

    // ── Callbacks from ReplayEngine (its own thread); each takes _repeat_mutex ──
    // Fade completed (disarm) or the push path hit a hard abort: both land
    // the controller back in HOLD with the buffer retained and release the
    // Replay output source. Called by ReplayEngine's own thread once it has
    // stopped pushing.
    // Called by the replay thread when a session has ended, for any reason.
    // Takes _repeat_mutex itself. A session other than _replay_seq is stale
    // and ignored.
    // `played`: the session pushed some audio (a failure after that does
    // not count towards giving up).
    void on_replay_session_ended(uint32_t session, ReplayEnd end, bool played);

    // Recorder worker tick: raises ReplayRetryDue once a retry scheduled
    // by a failed replay is due. One relaxed load when none is.
    void maybe_retry_replay();

#ifdef AUTOSTREAM_REPEAT_TEST_HOOKS
    // Test-only: writes the current recording buffer's raw encoded bytes to
    // path for offline verification (e.g. ffprobe/mpg123 decode of an MP2
    // capture). Compiled only when AUTOSTREAM_REPEAT_TEST_HOOKS is defined at
    // build time; autostream_install.sh's production build line never
    // defines this macro, so it does not exist in the shipped binary
    // Returns "" on success or an error.
    std::string debug_dump_buffer(const std::string& path) const;
#endif

private:
    friend class ReplayEngine;
    friend class RepeatRecorder;   // calls perform_pending_start()

    // The input whose blocks the current state takes, 0 for none: the same
    // test as recording_wanted(), on the locked fields. Caller holds
    // _repeat_mutex.
    int block_input_locked() const;

    // handle_capture_started()'s body, the edge applied. Caller holds
    // _repeat_mutex.
    void apply_capture_started_locked(int input_index, bool immediate_interrupt);

    // Per input (index - 1): capture-start edges queued and not yet applied
    // (recording_wanted() admits the input's blocks while non-zero), and how
    // many times the input has been stopped (a queued start carries the
    // value it saw; handle_capture_started() ignores a stale one).
    std::atomic<int>      _start_edges_pending[RecorderQueue::kInputs] = {};
    std::atomic<uint32_t> _input_epoch[RecorderQueue::kInputs]         = {};

    // Single mutation choke points: every direct write to the
    // _state/_state_fast pair or the _origin_input/_origin_input_fast pair
    // funnels through exactly one of these two, so the atomic-mirror
    // invariant is enforced by construction instead of by convention -- see
    // autostream_repeat.cpp for the grep proof (exactly one line writes
    // _state_fast, one writes _origin_input_fast). Caller must already hold
    // _repeat_mutex (same precondition as every other *_locked() helper in
    // this class; this codebase has no "assert mutex held by this thread"
    // idiom elsewhere, so this is documented, not asserted, consistent with
    // discard_recording_locked()/begin_replay_locked() above). Also logs the
    // transition at LOG_DEBUG (the finest granularity already used for
    // repeat's non-terminal events, e.g. the CaptureStarted "ignoring"
    // messages below -- this codebase has no separate DIAG level).
    void transition_locked(RepeatState next);
    void set_origin_locked(int input_index);
    void set_enabled_locked(bool enabled);

    // Applies a RepeatDecision from decide_repeat_transition() --
    // writes the mirror fields it flags (via the choke points above) and
    // runs the flagged side-effect calls (discard_recording_locked() for
    // do_free_recording -- see that function's own comment for why this no
    // longer tears the arena down, unlike the pre-arena free_recording_
    // locked() it replaces --, begin_replay_locked(), ReplayEngine commands,
    // _recorder.request_pending_start()), plus the transition-specific
    // LOG_INFO/LOG_DEBUG the original branch used to print (see
    // RepeatLogTag). Does NOT touch _armed (no fast mirror; the six
    // wrappers still write it directly, exactly where they do today) and
    // does NOT unlock: callers call this only once a decision is ready
    // to commit. void return: discard_
    // recording_locked() frees nothing (the arena persists), so unlike the
    // pre-arena design there is no deque of freed chunks for a caller to
    // keep alive past the lock release. See the state x event matrix
    // comment above this function's definition in autostream_repeat.cpp.
    void handle_event_locked(RepeatEvent event,
                              const RepeatEventCtx& ctx = RepeatEventCtx{});

    // Begins replay from a HOLD recording, at start_position_seconds (0.0 =
    // the head, the default every caller but request_seek()'s Hold branch
    // uses). Caller holds _repeat_mutex. Used by notify_capture_stopped()
    // (armed at capture-stop), set_armed() (arm-while-HOLD),
    // on_replay_session_ended() (re-arm-during-a-disarm-fade
    // restart), and request_seek() (seek-in-Hold starts a replay at the
    // requested position).
    void begin_replay_locked(double start_position_seconds = 0.0);

    // Builds a TransportAck from the engine's CURRENT state (after whatever
    // mutation the caller already applied) -- state/armed/position_seconds
    // always reflect the post-call engine, ok/error are exactly what the
    // caller passes. Caller holds _repeat_mutex.
    TransportAck ack_locked(bool ok, const char* error) const;

    // The deferred second half of a session start, run by
    // RepeatRecorder's worker thread (never the audio thread) after
    // notify_capture_started() has already moved _state to Pending and
    // recorded _origin_input. Does the meminfo read + encoder construction
    // OUTSIDE _repeat_mutex, then re-validates _state == Pending after
    // reacquiring it before committing (a stop/disable/teardown may have
    // superseded the pending start while this ran). On success, flips
    // _state to Recording; on refusal (insufficient memory / encoder init
    // failure), flips back to Idle and records _unavailable_reason, exactly
    // matching what the old inline begin_session_locked() used to do.
    void perform_pending_start();

    // Deactivates the Replay output source (dropping its ring) and, for
    // either live source still held muted from a takeover crossfade or a
    // probation mute that never resolved into one, ramps it back to full
    // volume over one second -- a live input must not be left silenced by a
    // replay that no longer exists. Called by
    // on_replay_session_ended() and stop(), the two places a
    // replay session's lifetime definitively ends.
    void release_replay_output_locked();

    // Maps a 1-based input index to its OutputSource, mirroring
    // InputChannel::output_source()'s own index-to-source convention.
    static OutputSource live_source(int input_index);

    // One raw block's worth of encode()+append+trim-accounting, factored out
    // of process_recorder_samples() so the same logic serves both a live
    // recorder block and a block drained from the pre-roll ring after onset
    // confirms. Caller holds _repeat_mutex for the whole call (unlike the
    // pre-arena design, this never unlocks/relocks: append() in fixed-arena
    // mode draws from the spare pool or recycles the front chunk -- both a
    // pointer move, not an allocation or a /proc read -- so there is nothing
    // left on this path that needs to happen outside the lock). Caller has
    // already verified _state == Recording && _encoder.
    // Appends encoded bytes to the buffer; false when they were not kept
    // (a full one-chunk arena, counted, or a failed allocation).
    bool append_encoded_locked(const uint8_t* data, size_t n);

    void encode_and_append_locked(const float* interleaved, int frames,
                                   bool above_threshold);

    // Incremental arena-build loop step, called once per RepeatRecorder
    // worker-thread tick (same call site maybe_refresh_idle_meminfo_cache()
    // used to occupy) whenever enabled() but no arena exists yet (plan.codec
    // == Unavailable && !_buffer.fixed_capacity()). See the .cpp definition
    // for the settle-window/meminfo-read/per-chunk-floor-check/early-stop/
    // arena-ready-kick design.
    void maybe_build_arena();

    // Carries out a teardown deferred while a replay session was live.
    void finish_deferred_teardown_locked();

    // Frees arena storage retired by a deferred teardown, outside the lock.
    // Recorder worker thread only; one relaxed load when there is none.
    void release_retired_arena();

    // Scheduled arena re-plan, called once per worker-thread tick right after
    // maybe_build_arena(). At each offset in kArenaReplanOffsetsSeconds after
    // construction it asks what memory that was not there at build time can
    // buy: an arena short of the configured target is extended in place at
    // its own codec (chunks added under the same per-chunk floor check the
    // build loop applies, so a recording in memory is untouched); an arena
    // at target with nothing recorded or held is rebuilt at a higher
    // bitrate when one now fits the full target. Never a lower bitrate,
    // never a smaller arena. See the .cpp definition.
    void maybe_replan_arena();
    // The two halves of maybe_replan_arena(): the scheduled decision pass
    // and the per-tick extension commit step. Worker thread only.
    void replan_arena_pass();
    void extend_arena_step();

    // Session-start-without-teardown: _buffer.reset_cursors() + the same
    // encoder/trim/onset/tail-marker/preroll/state resets free_recording_
    // locked() used to do, MINUS the arena teardown -- the arena's committed
    // storage is left exactly as it was (reset_cursors() returns every chunk
    // to the spare pool without freeing anything). Used everywhere a
    // decide_repeat_transition() cell sets do_free_recording (see the matrix
    // comment above handle_event_locked() -- every one of those cells means
    // "the CURRENT recording is being discarded", never "tear down the
    // arena"; teardown is now a separate, narrower operation -- see
    // teardown_arena_locked()). Caller holds _repeat_mutex.
    void discard_recording_locked();

    // Feature-disable teardown: _buffer.steal_chunks(&out_spare) hands back
    // BOTH the live-chunk deque and the spare pool for the caller to destroy
    // outside _repeat_mutex (same declare-before-lock-guard discipline as
    // every other steal_chunks() call site -- see that function's own
    // comment), and resets _arena_plan/_active_codec/_unavailable_reason to
    // Unavailable. Called ONLY from set_enabled(false) (after the EnabledOff
    // event has already discarded any in-flight recording), stop(), and the
    // config-change re-plan (set_enabled() again, treating an in-place
    // target/codec change as an internal off+on) -- see why teardown is deliberately rarer than discard.
    // Caller holds _repeat_mutex. Returns the live-chunk deque (the spare
    // pool is returned via out_spare) -- same return-plus-outparam shape as
    // RepeatBuffer::steal_chunks() itself, one layer up.
    std::deque<RepeatBuffer::Chunk> teardown_arena_locked(
        std::deque<RepeatBuffer::ChunkStorage>& out_spare);

private:
    // Boot settle: when the daemon starts with repeat already enabled (a
    // config-load EnabledOn, not a runtime toggle), the arena build
    // (maybe_build_arena()) must not start until process uptime reaches this
    // many seconds -- sibling services (owntone-mini, Vibra, ...) are still
    // claiming their own footprints for a few seconds after boot, and sizing
    // the arena against a transient reading from that window would under- or
    // over-commit relative to steady state. Runtime toggles (the socket API,
    // after the daemon has been up for a while) trivially satisfy this the
    // instant they fire. Checked once, against a monotonic timestamp
    // captured at controller construction (_construct_time) -- see
    // maybe_build_arena().
    static constexpr double kArenaSettleSeconds = 30.0;
    // Trailing pad kept ahead of the tail cut, shared by both close-time
    // trims: the marker-based cut (last-sustained-run end + this pad, the
    // normal case once onset has confirmed) and the silence-timeout
    // fallback cut (measured trailing silence minus this pad). Same value,
    // same purpose either way -- never bite into the last audible moment.
    static constexpr double kSilenceTrimPadSeconds     = 1.0;
    // Onset-gated recording: once OnsetGate confirms, the pre-roll
    // ring built up while onset was pending is drained into the normal
    // encode/append path a bounded number of blocks per
    // process_recorder_samples() call, rather than in one single burst. A
    // full 5 s burst is not expensive CPU-wise (twolame/PCM encode is fast
    // relative to real time), but process_recorder_samples() holds
    // _repeat_mutex across each encode()+append() call, and this function is
    // called from the audio-adjacent recorder worker thread while other
    // callers (get_status(), notify_capture_started/stopped() -- the latter
    // on the real audio thread) block on the same mutex; encoding ~5 s of
    // backlog in one uninterrupted critical section would hold the lock far
    // longer than any other call on this path ever does. Amortizing over a
    // handful of blocks per call keeps every single call's lock-hold time in
    // the same ballpark as ordinary live-block processing, while still
    // draining a multi-second ring within a couple of seconds of real time
    // (recorder blocks arrive well under a second apart).
    static constexpr int    kOnsetRingDrainBlocksPerCall = 8;

    int _sample_rate_hz;
    OutputMixer& _mixer;   // AudioMonitor's shared OutputMixer (reference)
    std::function<InputParams(int)> _input_params_query;
    std::function<LiveDspParams(int)> _live_dsp_query;

    RepeatRecorder _recorder;
    ReplayEngine   _replay;

    mutable std::mutex _repeat_mutex;
    bool         _enabled_cfg = false;
    bool         _armed       = false;

    // Failed replays in a row (reset by a session that played, a new
    // recording, or arming), and when the scheduled retry is due (0 for
    // none; mirrored for the worker's lock-free check).
    int                 _replay_failures = 0;
    bool                _replay_given_up = false;
    double              _replay_retry_at = 0.0;
    std::atomic<bool>   _replay_retry_pending{false};

    // Single pending post-fade action for ReplayEngine's terminal handler
    // (on_replay_session_ended()). A single enum instead of a
    // _pending_live_interrupt/_pending_discard_on_replay_end bool pair gives
    // this a well-defined precedence: two independent booleans can both be
    // true at once with no rule for which wins, whereas one enum can only
    // hold one value. The PendingAction enum itself lives at namespace scope
    // so decide_repeat_transition() can take it as a plain parameter -- see
    // its declaration above class RepeatController for the full set/clear matrix
    // writeup (moved verbatim from here).
    //
    //   _pending_interrupt_input records which input triggered a
    //   LiveInterrupt. It is deliberately left untouched (not zeroed) when
    //   Discard overwrites a pending LiveInterrupt, purely so a
    //   set_enabled(true) arriving before the terminal handler runs can
    //   restore LiveInterrupt -- see _pending_interrupt_restorable
    //   immediately below and set_enabled()'s implementation.
    PendingAction _pending_action = PendingAction::None;
    int           _pending_interrupt_input = 0;
    // Snapshotted by notify_capture_started() from InputChannel::immediate_
    // interrupt() on every call (like ctx.input_index), but only consulted
    // the moment that same call's CaptureStarted decision arms a fresh
    // probation (handle_event_locked()'s armed_now branch): true picks
    // kImmediateInterruptSustainSeconds for the probation window, false
    // picks kInterruptSustainSeconds (both autostream_repeat_buffer.h).
    bool          _pending_interrupt_immediate = false;

    // True only while _pending_action == Discard AND that Discard
    // was produced by set_enabled(false) (never notify_input_stopped() --
    // that is an unconditional teardown of the origin input itself, so
    // there is nothing sensible to restore) overwriting an in-flight
    // LiveInterrupt. set_enabled(true) checks this flag: if it is still set
    // (the fade has not yet reached the terminal handler), it flips
    // _pending_action back to LiveInterrupt instead of leaving Discard
    // armed, so the terminal handler starts the new recording for
    // _pending_interrupt_input after freeing the old buffer. Decided
    // behaviour: disable alone during a live-interrupt fade means discard +
    // no new session, even though the fade was interrupt-triggered, UNLESS a
    // re-enable arrives before the fade's terminal handler runs, in which
    // case the interrupt is honoured after all.
    bool          _pending_interrupt_restorable = false;

    // The origin input the ReplaySessionEnded x LiveInterrupt cell
    // overwrote _origin_input FROM, snapshotted at that transition (see its
    // log_tag comment) purely so PendingStartFailed can restore it if the
    // new session's admission is refused -- _origin_input itself has
    // already moved on to the interrupting input by then (Pending's audio
    // routing needs it there; see recording_wanted()). Meaningless outside
    // that one window; not cleared on read since has_hold_bytes already
    // gates every consumer of it (RepeatEventCtx::revert_origin_input's
    // declaration comment).
    int           _pending_interrupt_revert_origin = 0;

    // Interrupt-probation gate: accumulates an unbroken run of signal on the
    // interrupting input while pending_action == InterruptProbation, fed by
    // notify_probation_block() (called for every input, every block,
    // regardless of recording_wanted() -- see that function's declaration
    // comment). kInterruptSustainSeconds is its own constant, deliberately
    // distinct from SustainTracker::kSustainSeconds (the RECORDER's onset-
    // commit gate) -- see kInterruptSustainSeconds' own declaration comment
    // (autostream_repeat_buffer.h) for the enumeration/coupling verdict.
    // reset() at every arm (CaptureStarted's probation-arm cell) so a stale
    // partial run from a previous, already-resolved probation attempt can
    // never leak into a new one.
    SignalRunTracker _interrupt_probation{kInterruptSustainSeconds};
    // Wall-clock timestamp probation was armed -- 0.0 while no probation is
    // in flight. The run above is measured in the audio itself, while the
    // TIMEOUT bound (kPreRollSeconds, autostream_repeat_buffer.h) is
    // measured from the arm instant regardless of what the audio has been
    // doing since -- "confirm within the window at all", not "sustain the
    // whole window".
    double        _probation_armed_time      = 0.0;
    // Lock-free fast mirrors of "a probation is currently armed, for this
    // input" -- written under _repeat_mutex at the single mutation choke
    // point in handle_event_locked() (alongside _pending_action itself),
    // read without the lock by notify_probation_block() so the overwhelming
    // majority of calls (no probation in flight) cost two relaxed loads and
    // nothing more, matching recording_wanted()'s fast-mirror discipline.
    // _probation_input_fast defaults to -1 (not 0) so input
    // index 0 is never mistaken for "armed for input 0" while unarmed.
    std::atomic<bool> _probation_armed_fast{false};
    std::atomic<int>  _probation_input_fast{-1};

    std::string  _codec_cfg   = "auto";
    // Target-duration goal in minutes for the codec-ladder selection
    // (pick_codec_for_target()); see set_enabled()'s doc comment for the
    // "field omitted" sentinel convention.
    int          _target_minutes_cfg = kDefaultRepeatTargetMinutes;
    RepeatState  _state       = RepeatState::Idle;
    int          _origin_input = 0;
    CodecChoice  _active_codec = CodecChoice::Unavailable;
    long         _max_recording_seconds = 0;
    std::string  _unavailable_reason;
    // Snapshotted at notify_capture_started() via _input_params_query(); held
    // for the recording/replay's lifetime so ReplayEngine's TrackGapDetector
    // seed values never need to reach back into a possibly-stopped
    // InputChannel.
    int          _origin_silence_threshold_sample     = 0;
    float        _origin_track_change_silence_seconds = 1.25f;
    int          _origin_silence_seconds              = 30;
#ifdef AUTOSTREAM_REPEAT_TEST_CHUNK_BYTES
    // Test-only: overrides RepeatBuffer's default 16 MiB chunk size so
    // memory-guard/sliding-window scenarios can be exercised
    // in seconds instead of minutes. Only defined by a hand-invoked test
    // build (never by autostream_install.sh's production g++ line), e.g.
    // -DAUTOSTREAM_REPEAT_TEST_CHUNK_BYTES=1048576.
    RepeatBuffer _buffer{static_cast<size_t>(AUTOSTREAM_REPEAT_TEST_CHUNK_BYTES)};
#else
    RepeatBuffer _buffer;
#endif
    SilenceTrimAccountant           _trim;
    // Onset-gated recording: OnsetGate decides when the recorder
    // may start committing audio; PreRollRing holds the raw backlog while
    // onset is still pending so nothing is lost once it confirms. Both are
    // (re)initialised when a new candidate session is chosen -- handle_
    // event_locked()'s CaptureStarted-Apply reset, at probation-arm, a
    // FadingOut upgrade, or Idle/Hold moving to Pending -- not at
    // perform_pending_start()'s later admission, so the lead-in accumulated
    // through probation/the takeover fade survives into the recording that
    // follows. Cleared at session end/discard (discard_recording_locked(),
    // notify_capture_stopped()) -- see process_recorder_samples()'s
    // implementation comment for the full state machine. The ring's
    // capacity is set once, in the constructor.
    OnsetGate    _onset;
    PreRollRing  _preroll_ring;
    // Tail offset gate: tracks the committed-buffer position at the end of
    // the last sustained (music) run, fed once per block actually appended
    // to _buffer (encode_and_append_locked()) -- same call site as _trim
    // above. Drives notify_capture_stopped()'s tail cut whenever it has a
    // mark (the normal case once onset has confirmed), taking over from the
    // silence-timeout cut so run-out crackle and a tonearm clunk are
    // excluded from the recording the same way the onset gate already
    // excludes a start thump. (Re)initialised alongside _onset/_preroll_ring
    // at session start and cleared at session end/discard -- see those
    // members' own comment for the exact call sites.
    TailMarker   _tail_marker;
    std::unique_ptr<RepeatEncoder>  _encoder;
    // Monotonic timestamp set at begin_replay_locked(); 0.0 when no replay
    // has started this Hold cycle.
    // The number of the newest replay session (see ReplayEngine's
    // request_*()); bumped by begin_replay_locked().
    uint32_t     _replay_seq             = 0;

    // A replay session is running and may be reading the arena: from
    // begin_replay_locked() until it reports its end. Not the same as the
    // state, which an input stop can move on while the session winds down.
    bool         _replay_live            = false;
    uint64_t     _dropped_frames_baseline = 0;

    // This recording filled a one-chunk arena (RepeatBuffer::try_append()
    // returned Full): what came after is not kept, and is counted here.
    // Reset at each session start.
    bool         _arena_full          = false;
    uint64_t     _full_dropped_bytes  = 0;
    std::vector<uint8_t> _encode_scratch;

    // ── Fixed arena ─────────────────────
    //
    // The current plan for the arena this controller has (attempted to)
    // build. codec == Unavailable means no arena exists (either never built,
    // or torn down by teardown_arena_locked()). "Arena ready" is
    // arena_ready_locked() below -- ALL THREE conditions, not any subset:
    // fixed_capacity() latches on the FIRST committed chunk, so plan-plus-
    // fixed-capacity alone is already true one tick into a ten-chunk build,
    // and treating that as ready is precisely the stall that once froze
    // every build at two chunks while status confidently reported the full
    // planned capacity (see arena_ready_locked()'s own comment). Only ever
    // written by maybe_build_arena() (the build loop) and
    // teardown_arena_locked() (resets to Unavailable); read by
    // perform_pending_start() (session start), get_status(), and
    // maybe_build_arena() itself (to know whether a build is even needed).
    ArenaPlan    _arena_plan{CodecChoice::Unavailable, 0, 0};

    // The single definition of "the arena exists and is usable": a plan was
    // derived, at least one chunk is committed under it, AND the build has
    // FINALIZED (finalization is what recomputes capacity_seconds from the
    // achieved chunk count -- until then the plan's figure is an intention,
    // not a fact). Callers: maybe_build_arena()'s need-build gate (an
    // in-progress build must keep running -- it is never "ready"),
    // perform_pending_start()'s admission, get_status()'s reporting, and
    // maybe_replan_arena()'s pass and extension step (which only ever act
    // on a ready arena). Caller holds _repeat_mutex.
    bool arena_ready_locked() const
    {
        return _arena_plan.codec != CodecChoice::Unavailable
            && _buffer.fixed_capacity()
            && !_arena_build_in_progress;
    }
    // True from the first build tick (the meminfo read + plan_arena() call)
    // until the build finalizes (target reached, an early stop, or zero
    // chunks achievable) -- distinguishes "no arena, build not yet started"
    // from "no arena, build in progress" for perform_pending_start()'s
    // arena_not_ready-vs-insufficient_memory refusal wording. Cleared by
    // maybe_build_arena() itself on finalization and by teardown_arena_
    // locked() (a torn-down arena is not a build in progress).
    bool         _arena_build_in_progress = false;
    // Monotonic timestamp captured once, at controller construction --
    // maybe_build_arena()'s boot-settle gate (kArenaSettleSeconds) measures
    // process uptime against this rather than an absolute clock, matching
    // every other timestamp in this class (get_monotonic_time()).
    double       _construct_time = 0.0;
    // Earliest monotonic time the NEXT arena-build attempt may start.
    // Written by maybe_build_arena()'s two insufficient-memory finalize
    // paths (now + kArenaSettleSeconds) so a memory-starved appliance
    // retries the build on a bounded cadence instead of re-reading
    // /proc/meminfo every ~50 ms worker tick, forever. Zero (the initial
    // value) never throttles; teardown deliberately leaves it alone -- a
    // teardown after a SUCCESSFUL build implies memory was sufficient, so
    // the follow-up build a config-change re-plan wants runs unthrottled.
    double       _next_build_attempt_time = 0.0;

    // Arena re-plan schedule: process-uptime offsets at which
    // maybe_replan_arena() runs a pass (the boot-time build often sizes the
    // arena against a transient reading while sibling services are still
    // starting -- see kArenaSettleSeconds -- and these later passes recover
    // the difference once the system has settled). _replan_next_index is
    // the next offset to fire; a pass consumes every offset already elapsed
    // so a late-enabled feature does not run three passes back to back.
    static constexpr double kArenaReplanOffsetsSeconds[] = {300.0, 600.0, 900.0};
    static constexpr size_t kArenaReplanCount =
        sizeof(kArenaReplanOffsetsSeconds) / sizeof(kArenaReplanOffsetsSeconds[0]);
    size_t       _replan_next_index = 0;
    // In-flight arena extension (maybe_replan_arena()): the chunk count the
    // extension is committing toward, 0 when none is in flight, and the
    // committed count when it started (for the completion log line). Unlike
    // _arena_build_in_progress this does not affect arena_ready_locked() --
    // the arena stays usable, and recordable into, throughout.
    size_t       _arena_extend_goal_chunks  = 0;
    size_t       _arena_extend_start_chunks = 0;
    // Capacity the re-plan projected for the rebuild it just started (a
    // higher bitrate can legitimately hold fewer seconds than the arena it
    // replaces, as long as it still meets the target), so the build that
    // follows can warn if it comes out smaller than projected -- memory
    // moved in between. 0 when the next build is not a re-plan rebuild.
    long         _rebuild_planned_capacity_seconds = 0;

    // A disable (or config change) while a replay session is live: the
    // replay thread reads the arena without the lock, so its teardown waits
    // for the session's end (on_replay_session_ended()), and no new build
    // starts until then. The torn-down storage is handed to the recorder
    // worker to free (release_retired_arena()), never freed on the replay
    // thread.
    bool         _teardown_deferred = false;
    std::deque<RepeatBuffer::Chunk>        _retired_chunks;
    std::deque<RepeatBuffer::ChunkStorage> _retired_spare;
    std::atomic<bool> _retired_pending{false};

    // Arena-ready kick: tracks
    // whether a PERMITTED input is currently capturing, updated
    // unconditionally by notify_capture_started()/notify_capture_stopped()
    // (regardless of _state -- cheap, under the lock those functions already
    // hold), so that when a build in flight during the settle window
    // completes, maybe_build_arena() can dispatch a synthetic CaptureStarted
    // for the input that was already capturing rather than waiting for the
    // next should_capture edge (which, for audio already playing at boot,
    // may never come -- see maybe_build_arena()'s own comment for the gap
    // this closes). _capture_active_input is meaningless while
    // !_capture_active (left at whatever it last was, never reset to a
    // sentinel -- every reader checks _capture_active first).
    bool         _capture_active       = false;
    int          _capture_active_input = 0;

    // ── DVR state (all under _repeat_mutex unless atomic) ─────────
    bool                 _dvr_enabled = false;
    double               _dvr_max_recorded_silence_s = 3.0;  // knob, [0, 30]
    double               _dvr_silence_run_s = 0.0;  // consecutive below-Sensitivity run
    double               _dvr_auto_clear_s =
        dvr::kDefaultAutoClearSeconds;  // knob; +inf = never
    bool                 _dvr_enabled_recording = false;  // DVR turned repeat on
    bool                 _dvr_rendering = false;          // DVR session feeding mixer
    bool                 _dvr_paused = false;
    bool                 _dvr_going_live = false;         // catch-up fade in flight
    dvr::LiveMode        _dvr_live_mode = dvr::LiveMode::Live;
    double               _dvr_position_s = 0.0;           // hold position (not rendering)
    double               _dvr_repeat_track_start_s = -1.0;  // live Repeat Track anchor
    double               _dvr_recorded_s = 0.0;           // frames committed / rate
    dvr::Transport       _dvr_transport;
    dvr::TrackSegmenter _dvr_tracks;
    double               _dvr_origin_s = 0.0;  // absolute time of buffer head
    int                  _dvr_epoch = 0;
    int                  _dvr_evicted_tracks = 0;
    bool                 _dvr_ended = false;
    bool                 _dvr_append_next = false;
    double               _dvr_idle_since = 0.0;   // monotonic, 0 = active
    double               _dvr_capture_stopped_at = 0.0;
    std::vector<dvr::SideBreak> _dvr_side_breaks;
    std::atomic<bool>    _dvr_enabled_fast{false};

    double dvr_live_edge_locked() const;
    double dvr_position_locked() const;
    dvr::Situation dvr_situation_locked() const;
    // position_s >= 0 reports that commanded position instead of the
    // rendering snapshot, which still shows the pre-command position
    // until the replay thread applies a seek/start.
    DvrAck dvr_ack_locked(bool ok, const std::string& error,
                          double position_s = -1.0) const;
    const char* dvr_state_name_locked(double position_s,
                                      double live_edge_s) const;
    void dvr_sync_transport_locked(double position_s, double live_edge_s);
    DvrDebugAck dvr_debug_list(const std::string& dir);
    DvrDebugAck dvr_debug_save_state(const std::string& dir);
    DvrDebugAck dvr_debug_restore_state(const std::string& dir);
    DvrDebugAck dvr_debug_save(const std::string& dir,
                               const std::string& name,
                               const std::string& names_json);
    DvrDebugAck dvr_debug_restore(const std::string& dir,
                                  const std::string& name);
    std::vector<dvr::Track> dvr_tracks_snapshot_locked() const;
    void dvr_push_tracks_locked();
    void dvr_start_rendering_locked(double target_s);
    void dvr_go_live_locked(bool ended_waiting = false);
    void dvr_stop_locked();        // abort rendering, unmute live, clear pause
    void dvr_reset_session_locked();
    void dvr_clear_locked(double before_s);  // <0 = all
    bool dvr_delete_locked(double start_s);  // one track, by start
    void dvr_evict_locked();
    bool dvr_playback_active_locked() const;
    // Lifecycle hooks called from repeat playback paths; defined in
    // autostream_dvr.cpp.
    void dvr_on_discard_locked();
    bool dvr_keeps_live_muted_locked(OutputSource src) const;
    void dvr_on_repeat_disabled();
    void dvr_on_capture_started_locked(int input_index, RepeatEventCtx& ctx);
    bool dvr_preserve_recording_locked() const;
    void dvr_note_track_change_silence_locked(double seconds);
    bool dvr_append_pending_locked() const;
    void dvr_on_pending_start_locked(bool dvr_append);
    void dvr_on_capture_stopped_locked();
    bool dvr_playback_holds_replay_locked() const;
    void dvr_on_input_stopped_locked();
    bool dvr_rendering_locked() const;
    bool dvr_on_replay_session_ended_locked(ReplayEnd end);
    bool dvr_buffer_full_locked(size_t n);
    int dvr_record_frames_locked(bool above_threshold, int frames);
    void dvr_evict_if_enabled_locked();
    void dvr_fill_status_locked(RepeatStatus::Dvr& dvr) const;

    // Fast lock-free mirrors of _enabled_cfg/_state/_origin_input, updated
    // under _repeat_mutex whenever those change, read without a lock by
    // recording_wanted() from the audio thread.
    std::atomic<bool> _enabled_fast{false};
    std::atomic<int>  _state_fast{0};          // mirrors RepeatState
    std::atomic<int>  _origin_input_fast{0};
    // Fast lock-free mirrors of _pending_action/_pending_interrupt_input,
    // written at the single store sites in handle_event_locked() (grep
    // "_pending_action_fast\.\|_pending_interrupt_input_fast\." in
    // autostream_repeat.cpp to confirm exactly one store site for each), read
    // without a lock by recording_wanted() so it can also admit pre-roll
    // audio for the pending interrupt input during Replaying/FadingOut.
    std::atomic<int>  _pending_action_fast{0};          // mirrors PendingAction
    std::atomic<int>  _pending_interrupt_input_fast{0};
};


// =============================================================================
// GapMeter
//
// The time between successive events on one thread (capture reads, or
// blocks delivered to the output): the longest gap since the last
// take_window_max_us(), the longest ever, and how many gaps exceeded a
// limit. note() and restart() are called only by the thread that has the
// events, with a time it already read; the readers are lock-free.
// =============================================================================

class GapMeter
{
public:
    // Before the owning thread starts.
    void set_limit(double seconds) { _limit_us = static_cast<uint64_t>(seconds * 1e6); }

    void note(double now)
    {
        if (_last > 0.0)
        {
            double   g  = now - _last;
            uint64_t us = g > 0.0 ? static_cast<uint64_t>(g * 1e6) : 0;
            if (us > _window_max_us.load(std::memory_order_relaxed))
                _window_max_us.store(us, std::memory_order_relaxed);
            if (us > _max_us.load(std::memory_order_relaxed))
                _max_us.store(us, std::memory_order_relaxed);
            if (_limit_us > 0 && us > _limit_us)
                _over.fetch_add(1, std::memory_order_relaxed);
        }
        _last = now;
    }

    // The next note() starts a new run: a gap across a known break (an
    // xrun, a session edge) is not a sample.
    void restart() { _last = 0.0; }

    uint64_t take_window_max_us() { return _window_max_us.exchange(0, std::memory_order_relaxed); }
    uint64_t max_us() const { return _max_us.load(std::memory_order_relaxed); }
    uint64_t over() const { return _over.load(std::memory_order_relaxed); }

private:
    double                _last     = 0.0;
    uint64_t              _limit_us = 0;
    std::atomic<uint64_t> _window_max_us{0};
    std::atomic<uint64_t> _max_us{0};
    std::atomic<uint64_t> _over{0};
};


// =============================================================================
// InputChannel
//
// Manages one audio input (one ALSA device).  Contains two threads:
//
//   capture thread  -- reads raw PCM from ALSA and pushes it into a ring buffer
//   process thread  -- drains the ring buffer, measures levels, resamples via
//                     libsamplerate, applies the shared EQ chain, and pushes
//                     the result into the output mixer's ring for this
//                     input's source when allow_capture is true
//
// Both threads are created only when start() is called; start() requires that
// configure() has been called first with a valid InputConfig.
// =============================================================================

class InputChannel
{
public:
    // index:             1 to 3, used only in log messages and to pick this
    //                    input's OutputSource (see output_source())
    // mixer:              the AudioMonitor's shared OutputMixer; deliver_output()
    //                    pushes this input's processed blocks into it, and
    //                    the process thread activates/deactivates this
    //                    input's source at capture session start/stop
    // repeat_controller: the AudioMonitor's RepeatController; recording_wanted()/
    //                    submit_float_block() are called at the float stage,
    //                    after apply_output_chain() and before deliver_output()
    InputChannel(int               index,
                 OutputMixer&      mixer,
                 RepeatController& repeat_controller);

    ~InputChannel();

    // Store the configuration.
    // If the channel is stopped: stores all fields.
    // If the channel is running: every field except alsa_device is applied
    //   immediately (silence_threshold_dbfs, silence_seconds,
    //   track_change_silence_seconds, minimum_playback_seconds,
    //   dynamic_rate_matching); changes to
    //   alsa_device are rejected (caller must stop the channel first).
    // Returns true on success, false if alsa_device was changed while running.
    bool configure(const InputConfig& cfg);

    // Start the capture and processing threads.
    // Returns false if no valid configuration has been set, if already running,
    // or if ALSA/libsamplerate setup fails. If error_out is non-null, it
    // receives a user-facing error string describing the failure.
    bool start(std::string* error_out = nullptr);

    // Stop both threads, close ALSA, and free libsamplerate state.
    void stop();

    // Allow or suppress writing to the FIFO.
    // When false, this channel continues monitoring levels but writes nothing.
    void set_allow_capture(bool allow);

    // The two halves of set_allow_capture(): the store alone, and its log
    // line alone, for a caller that holds a lock the output thread also
    // takes and wants to log only once it has let go.
    void store_allow_capture(bool allow);
    void log_allow_capture(bool allow) const;

    // Replace the EQ band list for this input.
    // Applied on the resampled output (48000 Hz) in the process thread.
    // Safe to call while running.
    void set_eq(const std::vector<EqBand>& bands);

    // Set the pre-amplifier gain applied to this input before EQ.
    // gain_db is in the range [-24, +24].  Applied in the float domain after SRC.
    // Safe to call while running.
    void set_gain(float gain_db);

    // Switch hiss reduction on or off for this input and set its Strength
    // (0 to 100, clamped). Applied after gain and before EQ. Safe to call
    // while running: the process thread picks both up at its next block.
    void set_hiss_reduction(bool enabled, int strength);

    // Developer test noise: add synthetic tape hiss at level_dbfs (broadband
    // RMS) to this input after gain and before hiss reduction, or switch it
    // off. Never saved; the raw identification and repeat taps do not see it.
    void set_test_noise(bool on, float level_dbfs);

    // Returns a snapshot of the channel's current state (thread-safe).
    // reset_peaks: also restart the poll peak (poll_peak_dbfs) window. Only
    // the coordinator's own poll asks for that; any other reader leaves the
    // window alone.
    InputChannelStatus get_status(bool reset_peaks = false) const;

    // Cumulative capture-side loss counts, for get_status(): recovered ALSA
    // xruns and periods dropped because the process thread fell behind.
    // Lock-free, safe from any thread.
    uint64_t capture_overruns() const { return _capture_overruns.load(std::memory_order_relaxed); }

    // A hardware device that has delivered nothing for kCaptureOfflineSeconds
    // (its source is off, say): reported, not a fault. See capture_thread_func().
    bool offline() const { return _offline.load(std::memory_order_relaxed); }
    static constexpr double kCaptureOfflineSeconds = 10.0;
    uint64_t capture_ring_drops() const { return _capture_ring_drops.load(std::memory_order_relaxed); }

    // Timing of the capture reads and of the blocks delivered to the output
    // while capturing (see GapMeter), for get_status(). Lock-free.
    const GapMeter& read_gaps() const { return _read_gaps; }
    const GapMeter& push_gaps() const { return _push_gaps; }

    bool is_running() const { return _running.load(); }

    // Lock-free, safe from any thread -- used by AudioMonitor::
    // log_memory_line() (which may run on either input's own process thread,
    // via the end-of-session hook, or on the main thread's periodic check)
    // to count currently-capturing inputs without touching _status_mutex.
    bool is_capturing() const { return _capturing.load(std::memory_order_relaxed); }

    // Returns true if this channel is currently allowed to write to the shared
    // FIFO (i.e. set_allow_capture(true) has been called and set_allow_capture(false)
    // has not yet been called).  Used by AudioMonitor to decide whether stopping
    // this input should also reset the output auto-trim.
    bool allow_capture_enabled() const
    {
        return _allow_capture.load(std::memory_order_relaxed);
    }

    // Snapshot of the two configuration values ReplayEngine needs to run its
    // own TrackGapDetector during replay: the
    // pre-computed silence-threshold sample (already an atomic on the hot
    // path) and the configured track-change gap duration. Captured once by
    // RepeatController::notify_capture_started() at the start of a recording
    // session and held for the lifetime of that recording/replay, so replay
    // never needs to reach back into a possibly-stopped InputChannel.
    //
    // Deliberate boundary conversion: the live path's internal threshold
    // is in the float domain (linear amplitude, 0.0..1.0 -- see
    // _silence_threshold_sample / compute_peak_sample()'s comments), but
    // ReplayEngine's own TrackGapDetector (autostream_repeat.cpp,
    // ReplayEngine::process_slice()) stays entirely in the legacy int16-scale
    // (0..32768) domain by design: replay stays int16 internally. This
    // accessor is the single seam between the two
    // domains -- it converts the internal linear threshold back to the
    // legacy int16-equivalent scale here, once, so every consumer on the
    // replay side keeps working against the same int scale it always has,
    // unaware that the live path's internal representation changed at all.
    int silence_threshold_sample() const
    {
        float linear = _silence_threshold_sample.load(std::memory_order_relaxed);
        int   scaled = static_cast<int>(linear * 32768.0f);
        return std::max(1, std::min(32767, scaled));
    }

    float track_change_silence_seconds() const
    {
        std::lock_guard<std::mutex> lock(_config_mutex);
        return _config.track_change_silence_seconds;
    }

    int silence_seconds() const
    {
        std::lock_guard<std::mutex> lock(_config_mutex);
        return _config.silence_seconds;
    }

    // Minimum playback hold configured for this input, seconds. Snapshotted
    // by RepeatController at recording start the same way as
    // track_change_silence_seconds() above, so a replay session uses the
    // hold duration that was in effect when its recording began.
    int minimum_playback_seconds() const
    {
        std::lock_guard<std::mutex> lock(_config_mutex);
        return _config.minimum_playback_seconds;
    }

    // Whether a live edge on this input gets the short replay-interrupt
    // probation window; resolved once in configure() so the process
    // thread reads a flag, not the config under its mutex.
    bool immediate_interrupt() const
    {
        return _immediate_interrupt.load(std::memory_order_relaxed);
    }

    // ── Live DSP pull-model accessors ─────────────────────────────────────
    // ReplayEngine polls these (~1 s cadence, once per staging refill) instead
    // of caching gain/EQ at recording time, so a gain/EQ change made WHILE
    // replay is playing is heard during the loop, not just during the next
    // recording. Both are already lock-free/cheap on this input's own hot
    // path (_gain_linear is a relaxed atomic; EqChain::get_bands() is a
    // shared_ptr copy under a brief mutex, no allocation) so polling them from
    // the replay thread costs nothing measurable and never blocks the audio
    // process thread.  NOTE: this deliberately returns the CURRENT gain, not
    // any fade-in ramp -- a capture session's own fade-in is a gain ramp the
    // output mixer runs on this input's source (see handle_session_edges()'s
    // sync_output_source() call), never replayed: only the settled per-input
    // gain applies during replay.
    float gain_linear() const
    {
        return _gain_linear.load(std::memory_order_relaxed);
    }

    // The hiss-reduction setting, pulled by the replay engine the same way,
    // and the corner the filter was at at the end of the last block (0 while
    // off), for get_status().
    bool hiss_enabled() const
    {
        return _hiss_enabled.load(std::memory_order_relaxed);
    }

    int hiss_strength() const
    {
        return _hiss_strength.load(std::memory_order_relaxed);
    }

    float hiss_corner_hz() const
    {
        return _hiss_corner_hz.load(std::memory_order_relaxed);
    }

    bool test_noise_on() const
    {
        return _noise_on.load(std::memory_order_relaxed);
    }

    float test_noise_dbfs() const
    {
        return _noise_dbfs.load(std::memory_order_relaxed);
    }

    // The input's EQ, for the replay of a recording made on it (which runs
    // the program with its own EqRunner). The channel outlives any replay.
    const EqChain& eq_chain() const { return _eq_chain; }

    // Returns true if start() has been called and stop() has not yet completed
    // (includes the case where the capture thread self-stopped after an ALSA
    // error but stop() has not been called to join the threads).  Use this to
    // detect the crashed-but-not-cleaned-up state in api_start_input().
    bool is_started() const { return _started.load(); }

    // Test-only (--test-hooks): arms a one-shot flag that makes the capture
    // thread take the exact same exit path as a genuine unrecoverable ALSA
    // read error on its next loop iteration (see capture_thread_func()).
    // Gated at the command-dispatch level (ControlServer::dispatch_command()/
    // AudioMonitor::api_debug_fail_input()) on AudioMonitor::test_hooks_enabled();
    // this setter itself has no gate of its own, by design -- one gate,
    // checked once, is simpler to audit than two.
    void debug_inject_capture_failure() { _debug_fail_injected.store(true, std::memory_order_relaxed); }

    // Installed by AudioMonitor at construction time so handle_session_edges()
    // can trigger the memory-usage log line's end-of-session variant without
    // InputChannel needing a back-reference to AudioMonitor (this is its only
    // reference to anything outside its own constructor arguments). Called on
    // this input's own process thread, on the _capturing true->false edge --
    // the hook itself (AudioMonitor::log_memory_line()) must be safe to call
    // from any thread; see that method's own comment.
    void set_session_end_hook(std::function<void()> hook) { _session_end_hook = std::move(hook); }

    // Copy the most recent min(max_frames, ID_BUF_FRAMES) mono s16le 16000 Hz
    // frames into out[0..return_value-1], ordered oldest-first.  Returns the
    // number of frames actually copied (may be less than max_frames if the
    // buffer has not yet accumulated that many frames since the last start()).
    // Thread-safe; takes the ring's lock (the process thread never waits for
    // it).  Safe to call while the channel is running or after it has stopped.
    unsigned get_id_snapshot(int16_t* out, unsigned max_frames) const;

    // Returns all retained VU history bins, oldest first.
    // Thread-safe; acquires _vu_history_mutex.  May return an empty vector
    // if no bins have been produced yet since the last start().
    std::vector<VuBin> get_vu_history() const;

    // Sample rate and capacity of the identification snapshot buffer.
    // ID_BUF_RATE matches Shazam's internal processing rate, eliminating any
    // resampling step inside the Vibra daemon.
    // ID_BUF_FRAMES must remain a power of two (the ring uses bitwise masking).
    // 2^19 = 524288 frames at 16000 Hz ≈ 32.8 s — above the 20 s daemon max.
    static constexpr unsigned ID_BUF_RATE   = 16000;
    static constexpr unsigned ID_BUF_FRAMES = 1u << 19;  // 524288 ≈ 32.8 s

private:
    // ── Thread functions ─────────────────────────────────────────────────────
    void capture_thread_func();
    void process_thread_func();

    // ── process_thread_func() stage helpers ─────────────────────────────────
    // Extracted from the single ~745-line process_thread_func() loop body,
    // preserving its exact per-iteration execution order. Each is private,
    // defined in the same TU (autostream_monitor_io.cpp), non-virtual, and
    // takes only the per-iteration values it needs as parameters/out-params
    // rather than new members, keeping state ownership where it already was.
    // See each
    // definition for the stage's proof comments (moved with the stage) and
    // process_thread_func()'s own comment for the call-order map.
    //
    // Runs unconditionally at the very top of each loop iteration (including
    // idle iterations), closing any VU bins whose window has elapsed. Kept
    // separate from update_metering() because it must run BEFORE the
    // ring-drain wait/continue below, whereas update_metering()'s peak
    // computation can only run AFTER data has been read -- folding both into
    // one call would either skip VU-bin closing on idle iterations or require
    // computing a peak over data that doesn't exist yet. See definition.
    void close_elapsed_vu_bins();

    // Waits (bounded, 5 ms) for at least MIN_SAMPLES to be available and, once
    // available, reads one block from _ring_buf into _pcm_in. Returns false
    // (having already performed the wait) when the caller should `continue`
    // the loop without processing a block; true with frames_in set otherwise.
    bool drain_capture_ring(int& frames_in);

    // Peak-level metering for the block just read by drain_capture_ring():
    // the raw peak (compute_peak_sample(), into _session_raw_peak_sample)
    // and the detection peak (_detect_peak, the same block with any DC
    // offset removed, into _current_peak_sample and the _poll_peak_sample
    // CAS loop). Returns the detection peak as a linear amplitude in
    // [0.0, 1.0] -- see compute_peak_sample()'s comment (the float domain).
    // Reads the silence threshold once for the iteration into
    // silence_threshold_sample, and counts the block's signal against it in
    // the same pass into `signal`.
    float update_metering(int frames_in, float& silence_threshold_sample, SignalCount& signal);

    // Silence/activity state machine: updates _last_above_threshold_time and
    // derives is_above_threshold / should_capture (activity threshold x
    // _allow_capture gate, unchanged). Also returns the config snapshot
    // (track_change_silence_seconds) the caller and handle_session_edges()
    // need, read exactly once per iteration as today.
    // peak_sample/silence_threshold_sample are linear amplitudes in
    // [0.0, 1.0], not int16-scale sample counts -- see compute_peak_sample().
    // frames_in sizes the block and `signal` is what the activity gate
    // counts of it. start_report says why the input became active on this
    // block, or that a gate window closed without it; the caller logs it,
    // since this method must not.
    bool update_silence_state(float                peak_sample,
                               int                  frames_in,
                               const SignalCount&   signal,
                               double               now,
                               float                silence_threshold_sample,
                               bool&                is_above_threshold,
                               float&               track_change_silence_seconds,
                               ActivityStartReport& start_report);

    // Debug lines for an ActivityStartReport (nothing for Kind::None).
    void log_activity_start(const ActivityStartReport& report,
                            float silence_threshold_sample) const;

    // Capture session start/stop transitions (SRC resets incl. the ID-tap
    // reset, RepeatController notifications, output-mixer source
    // activate/deactivate) and track-gap detection. TrackGapDetector::update()
    // is folded in here
    // (rather than into tap_for_id_and_repeat()) because it runs once per
    // OUTER loop iteration, before the SRC loop -- not once per SRC output
    // chunk like the ID/repeat taps; moving it into the per-chunk stage would
    // change how often it fires whenever a block spans more than one
    // src_process() call.
    void handle_session_edges(bool   should_capture,
                               float  peak_sample,
                               float  silence_threshold_sample,
                               double now,
                               float  track_change_silence_seconds);

    // Owns the main SRC loop (`while (frames_left > 0)`) and the periodic
    // drift-diagnostics accumulation (_stats_in_frames/_stats_out_frames).
    // For each produced output chunk, calls tap_for_id_and_repeat(),
    // apply_output_chain(), and deliver_output() in that order -- identical
    // to today's single nested block. Only called when _capturing and
    // _src_state are both set, exactly as today.
    void resample_block(int frames_in, float peak_sample, float silence_threshold_sample);

    // Post-SRC, pre-gain, pre-EQ taps for one produced chunk: the shared
    // IdTapResampler snapshot ring and the RepeatController recorder tap.
    void tap_for_id_and_repeat(int out_frames, float peak_sample, float silence_threshold_sample);

    // Per-input gain and EQ for one produced chunk (lock-free, no mutex
    // involved anywhere in this class any more).
    void apply_output_chain(int out_frames);

    // VU-bin peak accumulation (gated on _allow_capture) followed by
    // OutputMixer::push() of this input's source -- see output_source().
    // No mutex: the mixer's own push() is lock-free and never blocks.
    void deliver_output(int out_frames);

    // Activates or deactivates this input's OutputSource on the output
    // mixer to match "capturing and allowed to write", called only from the
    // process thread: once from each edge in handle_session_edges() and
    // once per block from process_thread_func() so a set_allow_capture()
    // change made on the control thread is picked up at the next block
    // rather than needing its own activate/deactivate call.
    void sync_output_source();

    // This input's OutputSource: Live1 for index 1, Live2 for 2, Live3 for
    // 3 (see AudioMonitor::NUM_INPUTS).
    OutputSource output_source() const
    {
        return live_source_for_input(_index);
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    // Returns the peak absolute sample value across all channels as a linear
    // amplitude in [0.0, 1.0].
    // The float domain: rather than re-parameterising the old int16-scale
    // peak (0..32768) for a bit depth
    // that can now be 16 or 32 depending on what AlsaCapture negotiated, this
    // normalises against the full 32-bit container scale unconditionally --
    // eliminating the 32767/32768 constants entirely instead of replacing
    // them with a second bit-depth-dependent constant. samples must already
    // be in the monitor's common 32-bit internal representation (the same
    // scale AlsaCapture::read() widens 16-bit captures to), so this is
    // correct regardless of which format the hardware actually negotiated.
    // Integer accumulation (int64_t, to avoid INT32_MIN overflow on abs()),
    // one float divide at the end -- the dBFS conversion itself is still
    // deferred to get_status() so log10 stays off the hot path.
    float compute_peak_sample(const int32_t* samples,
                               int            n_frames,
                               int            n_channels) const;

    // Mean power of the same samples, linear against full scale (a
    // full-scale square wave is 1.0). Only for blocks the activity gate
    // counts, and the block that makes an ungated input active.
    double compute_mean_square(const int32_t* samples,
                                int            n_frames,
                                int            n_channels) const;

    // ── Identity ─────────────────────────────────────────────────────────────
    int         _index;

    // ── Shared resources (owned by AudioMonitor) ─────────────────────────────
    OutputMixer&      _mixer;
    RepeatController& _repeat_controller;

    // True while this input's OutputSource is active on the mixer -- process
    // thread only (sync_output_source() is the sole reader/writer), so
    // activate()/deactivate() are never called more than once for the same
    // transition.
    bool _output_active = false;

    // Optional hook, set via set_session_end_hook() -- see that setter's
    // comment. Empty by default so a test-constructed InputChannel with no
    // AudioMonitor around it behaves exactly as before (checked-and-skipped
    // on the capturing true->false edge in handle_session_edges()).
    std::function<void()> _session_end_hook;

    // ── Per-input EQ (owned by this channel) ─────────────────────────────────
    // set_eq() publishes a program via EqChain::set_bands(); the process
    // thread runs it with _eq_runner, taking no lock.
    EqChain   _eq_chain;

    // ── Per-input pre-amp gain ────────────────────────────────────────────────
    // Stored as a linear multiplier so the process thread can apply it with a
    // single multiply loop -- no pow() on the hot path.
    // Written by set_gain() (control thread), read by process_thread_func().
    std::atomic<float> _gain_linear{1.0f};
    float              _gain_applied = 1.0f;   // process thread: where the last block ended

    // ── Per-input hiss reduction ─────────────────────────────────────────────
    // The control thread writes the setting; the process thread hands it to
    // _hiss at the top of each block (the _hiss_applied_* pair remembers what
    // it last handed over) and publishes the resulting corner for get_status().
    std::atomic<bool>  _hiss_enabled{false};
    std::atomic<int>   _hiss_strength{60};
    std::atomic<float> _hiss_corner_hz{0.0f};
    HissReducer        _hiss;                       // process thread only
    bool               _hiss_applied_enabled  = false;
    int                _hiss_applied_strength = 60;

    // Developer test noise, handed over the same way (set_test_noise()).
    std::atomic<bool>  _noise_on{false};
    std::atomic<float> _noise_dbfs{-60.0f};
    TestNoise          _noise;                      // process thread only
    bool               _noise_applied_on   = false;
    float              _noise_applied_dbfs = -60.0f;

    // ── Configuration ────────────────────────────────────────────────────────
    mutable std::mutex _config_mutex;
    InputConfig        _config;
    bool               _config_valid            = false;

    // The three timings the process thread reads every block, published by
    // configure() (under _config_mutex) so that thread takes no lock for
    // them. _timing_cache and _timing_seen are the process thread's own.
    struct SessionTiming
    {
        int32_t silence_seconds              = 0;
        float   track_change_silence_seconds = 0.0f;
        int32_t minimum_playback_seconds     = 0;
    };
    static SessionTiming session_timing_of(const InputConfig& cfg)
    {
        return SessionTiming{cfg.silence_seconds, cfg.track_change_silence_seconds,
                             cfg.minimum_playback_seconds};
    }
    Published<SessionTiming> _timing{session_timing_of(InputConfig{})};
    SessionTiming            _timing_cache;
    uint32_t                 _timing_seen = 0;
    // Last nominal rate the estimator reached on this input, and the ALSA
    // device it was learned on.  Seeds the estimator on the next start() when
    // dynamic_rate_matching is on and the device is the same, so the
    // watchdog's stop/start after a read error does not forget a learned
    // rate.  Guarded by _config_mutex; in memory only, lost with the process.
    int                _remembered_rate_hz      = 0;
    std::string        _remembered_device;
    // The device string start() opened, which is what the remembered rate is
    // filed under (_config.alsa_device may have changed since).  Written by
    // start() and read by stop(), both under _config_mutex.
    std::string        _opened_device;
    // Float domain: linear amplitude threshold in [0.0, 1.0],
    // pre-computed from config.silence_threshold_dbfs. See
    // compute_peak_sample()'s comment and the silence_threshold_sample()
    // accessor above for the deliberate boundary conversion back to the
    // legacy int16 scale for replay's own domain.
    std::atomic<float> _silence_threshold_sample{0.0f};
    std::atomic<bool> _immediate_interrupt{true};   // resolved from input_type in configure(); read lock-free per block
    std::atomic<int>  _start_after_ms{kStartAfterDefaultMs};  // set by configure(); read lock-free per block

    // ── ALSA capture ─────────────────────────────────────────────────────────
    AlsaCapture _alsa;

    // ── libsamplerate state (created in start(), freed in stop()) ────────────
    SRC_STATE*    _src_state    = nullptr;  // main stereo SRC (ALSA rate → 48000 Hz)

    // ID-tap resampler (48000 Hz mono → 16000 Hz, SRC_SINC_FASTEST).
    // Constructed in start(), destroyed (reset to nullptr) in stop(),
    // exactly the same lifetime _id_src_state had.
    std::unique_ptr<IdTapResampler> _id_tap;

    // ── Sample rate estimation ────────────────────────────────────────────────
    RateEstimator _rate_estimator;

    // ── SPSC ring buffer between capture thread and process thread ────────────
    // Stores interleaved stereo samples in the monitor's common 32-bit
    // internal representation (widened from int16_t -- element COUNT is
    // unchanged, so this ring holds 1 MiB instead of 512 KiB). At 48000 Hz
    // stereo, this holds approximately 2.7 seconds of audio. See
    // autostream_spsc_ring.h for the SPSC proof this relies on.
    //
    // Empty until the channel's first start(), which allocates it, so an
    // input that is never started (one that stays disabled) costs no ring.
    static constexpr size_t RING_BUF_SAMPLES = 1u << 18;  // 262144

    SpscRing<int32_t> _ring_buf;

    // Wakes the process thread when the capture thread has written to the
    // ring (or stop() wants it to exit). The process thread reads the
    // sequence before it checks the ring and sleeps against that value, so
    // no notify can be missed: it wakes once per capture period, and the
    // kProcessWakeBackstop timeout only paces the idle duties (VU bins, the
    // exit check) while no data comes.
    WakeWord _ring_wake;
    static constexpr std::chrono::milliseconds kProcessWakeBackstop{50};

    // ── Capture thread private state ─────────────────────────────────────────

    // Cumulative capture-side loss counters, one period per event. Read by
    // get_status() (relaxed load, same as the other polled counters in this
    // class); written only from the capture thread.
    std::atomic<bool>     _offline{false};
    std::atomic<uint64_t> _capture_overruns{0};    // recovered ALSA xruns (frames_read == 0)
    std::atomic<uint64_t> _capture_ring_drops{0};  // periods dropped, ring full

    // Gaps between successful capture reads; written by the capture thread.
    // A gap over 1.5 periods means the read was woken late.
    GapMeter _read_gaps;
    // Gaps between blocks delivered to the output while capturing; written by
    // the process thread. A long one with no long read gap means the process
    // thread was held off.
    GapMeter _push_gaps;

    // ── Silence tracking (process thread only) ────────────────────────────────
    double _last_above_threshold_time = 0.0;   // monotonic seconds; 0 = never

    // Minimum playback hold (session-end suppression): monotonic
    // timestamp the current capture session started, 0.0 when not capturing.
    // Set by handle_session_edges() on the should-capture false->true edge;
    // read by update_silence_state() via compute_should_capture_with_hold()
    // (autostream_monitor_utils.h) to decide whether an elapsed-silence
    // session-end should be suppressed. Does not affect is_above_threshold,
    // is_silent status, or track-change gap detection -- all three keep
    // using the raw debounced/per-block values, unaffected by the hold.
    double _capture_start_time     = 0.0;

    // Minimum playback hold (replay-takeover re-notify delivery):
    // monotonic timestamp of the most recent notify_capture_started() call
    // for the current capture session (the original start-edge call, or a
    // bounded re-notify -- see compute_should_renotify_capture_started(),
    // autostream_monitor_utils.h). 0.0 when not capturing. Re-notifying
    // recovers a session the repeat controller Ignored while a replay hold
    // was active (or otherwise dropped): once the controller is no longer
    // ignoring it, the very next re-notify is what actually starts it.
    double _last_notify_capture_started_time = 0.0;

    // Minimum spacing between minimum-playback-hold re-notify attempts
    // while a capture session persists unrecorded. 1 s is frequent enough
    // that the worst-case delay after a hold expires or a replay ends by
    // another route is one interval, and infrequent enough to be pure
    // noise against a ~30 s hold.
    static constexpr double MINIMUM_PLAYBACK_RENOTIFY_INTERVAL_SECONDS = 1.0;

    // ── Track-gap detection (process thread only) ─────────────────────────────
    TrackGapDetector       _track_gap_detector;
    std::atomic<uint32_t>  _track_change_seq{0};
    float                  _prev_track_change_silence_seconds{-1.0f};

    // ── Activity gate (process thread only) ──────────────────────────────────
    ActivityGate _activity_gate;
    float _gate_prev_threshold_sample = -1.0f;
    int   _gate_prev_start_after_ms   = -1;
    // Negotiated capture rate, copied from the ALSA handle in start() before
    // the threads exist, so the process thread can size a block in seconds
    // without calling into AlsaCapture, whose accessors lock.
    int   _capture_rate_hz = 0;

    // ── process_thread_func() constants and scratch buffers ──────────────────
    // Formerly local to process_thread_func(): a std::vector(size) local is
    // constructed exactly once per thread lifetime (thread start, not per
    // iteration), so promoting these to members sized once at the same point
    // (top of process_thread_func(), before the loop) introduces no new
    // allocation of any kind -- it only lets the stage methods above share
    // them without passing four buffers around as parameters.
    static constexpr int      MAX_FRAMES     = 2048;  // maximum input frames per loop iteration
    static constexpr int      MAX_SRC_OUTPUT = 4096;   // maximum output frames from libsamplerate
    static constexpr unsigned MIN_SAMPLES    = 512;    // minimum samples to accumulate before processing

    // _pcm_in is int32_t (the monitor's common 32-bit internal
    // representation / OUTPUT_BITS container); the wire and dump conversions
    // happen once, downstream, in OutputStage. This class only ever produces
    // float, feeding the mixer directly.
    std::vector<int32_t> _pcm_in;    // interleaved int32, sized MAX_FRAMES*2
    std::vector<float>   _float_in;  // interleaved float, sized MAX_FRAMES*2
    std::vector<float>   _float_out; // post-SRC float, sized MAX_SRC_OUTPUT*2

    // Periodic (30 s) buffer/drift diagnostics accumulators. Formerly locals
    // declared just above the while loop in process_thread_func(); now
    // members because resample_block() (which accumulates into
    // _stats_in_frames/_stats_out_frames on every src_process() call) and the
    // periodic log-and-reset block (still inline at the top of
    // process_thread_func(), see its definition) both need to observe and
    // reset the same running totals across loop iterations.
    double   _stats_last_log_time = 0.0;
    uint64_t _stats_in_frames     = 0;
    uint64_t _stats_out_frames    = 0;

    // ── Level metering ────────────────────────────────────────────────────────
    // Written by the process thread every block; read by get_status().
    // The float domain (linear amplitude, 0.0..1.0) rather than
    // re-parameterising the old int16-scale (0..32768) peak for 32-bit
    // samples -- see compute_peak_sample()'s comment for the full trace of
    // why this is the eliminate-the-32767-constant option rather than a
    // bit-depth-aware rescale. Stored as linear float so the process thread
    // never calls log10 -- that conversion still happens only in get_status().
    std::atomic<float> _current_peak_sample{0.0f};        // current-block raw peak, linear (0..1)
    mutable std::atomic<float> _poll_peak_sample{0.0f};    // max raw peak since last get_status() call, linear (0..1); mutable so exchange(0) is callable from const get_status()
    std::atomic<float> _session_raw_peak_sample{0.0f};     // session max raw peak, linear (0..1)
    // The level detection uses: the block peak with any DC offset removed.
    // Process thread only; reset in start() for the negotiated rate.
    DcBlockedPeak      _detect_peak;
    std::atomic<float> _session_effective_peak_linear{0.0f}; // session max effective peak (linear, >=0)

    // ── Stereo VU history (100 ms bins, post-output-processing tap) ───────────
    //
    // The process thread accumulates per-channel float peaks across each 100 ms
    // window and pushes a VuBin when the window closes.  Bins are kept in a
    // fixed-size circular buffer; the API thread reads them under _vu_history_mutex,
    // which the process thread only try-locks (a busy lock leaves the closed
    // bins for its next iteration, 5 ms later).
    //
    // All _vu_bin_* fields are written only by the process thread.
    // _vu_history, _vu_history_write_idx, and _vu_history_count are written by
    // the process thread and read by the API thread, both under _vu_history_mutex.
    //
    static constexpr double VU_BIN_SECONDS   = 0.1;   // one bin = 100 ms
    static constexpr int    VU_HISTORY_BINS  = 40;    // retain 4 s of history

    // Process-thread-only accumulators (no synchronisation needed):
    float    _vu_bin_left_peak  = 0.0f;   // peak left  linear amplitude in current bin
    float    _vu_bin_right_peak = 0.0f;   // peak right linear amplitude in current bin
    double   _vu_bin_start_time = 0.0;    // monotonic time when current bin started
    uint32_t _vu_bin_seq        = 0;      // sequence counter; incremented on each bin close

    // Shared between process thread (writer) and API thread (reader):
    mutable std::mutex _vu_history_mutex;
    VuBin _vu_history[VU_HISTORY_BINS];   // circular buffer, oldest→newest on read
    int   _vu_history_write_idx = 0;      // index of the next write slot
    int   _vu_history_count     = 0;      // number of valid bins (saturates at VU_HISTORY_BINS)

    // ── Per-channel EQ filter state (process thread only) ────────────────────
    EqRunner _eq_runner;

    // ── Thread control ────────────────────────────────────────────────────────
    std::atomic<bool> _running{false};
    std::atomic<bool> _allow_capture{false};
    std::atomic<bool> _capturing{false};

    // Whether the last processed block counted as silent; written by the
    // process thread each block, read by get_status() (no lock on the audio
    // side). True while stopped.
    std::atomic<bool> _block_silent{true};

    // Set true by start() before threads are spawned; cleared by stop() via
    // exchange(false).  Used instead of _running as the guard in stop() so
    // that stop() always runs full cleanup even when the capture thread has
    // already stored _running = false and exited after an unrecoverable error.
    std::atomic<bool> _started{false};

    // Test-only (--test-hooks): set by debug_inject_capture_failure(),
    // consumed (checked-and-cleared) once per capture_thread_func() loop
    // iteration. See that method's comment for the exact semantics.
    std::atomic<bool> _debug_fail_injected{false};

    // ── Status snapshot (mutex-protected fields) ─────────────────────────────
    mutable std::mutex _status_mutex;
    InputChannelStatus _status;

    // ── Identification snapshot buffer ────────────────────────────────────────
    //
    // A separate rolling buffer that accumulates mono s16le audio at 16000 Hz
    // for Shazam-based track identification via the Vibra daemon.
    //
    // Tap point: post-main-SRC (48000 Hz stereo float), pre-gain/pre-EQ.
    //   - Post-SRC: uses a stable, device-independent rate.
    //   - Pre-gain/pre-EQ: captures uncolored audio; user gain and EQ reflect
    //     personal preference and would skew frequency-domain fingerprints.
    //   - Gated by _capturing: fills only during active audio sessions.
    //
    // Downsampling: _id_tap (IdTapResampler, autostream_id_tap.h) downmixes
    // and converts the 48000 Hz stereo float signal to 16000 Hz mono using
    // SRC_SINC_FASTEST, giving the tap an anti-aliasing filter (the prior
    // SRC_LINEAR converter had none, so content above 8 kHz folded back into
    // the fingerprint signal).
    //
    // Concurrency: see IdSnapshotRing (autostream_id_ring.h). The process
    // thread try-locks; while a snapshot copy holds the lock, its samples
    // wait in the ring's carry buffer for the next block.
    IdSnapshotRing _id_ring{ID_BUF_FRAMES};   // allocated in start()

    // ── Thread handles ────────────────────────────────────────────────────────
    std::thread _capture_thr;
    std::thread _process_thr;
};


// =============================================================================
// AudioMonitor (forward declaration for ControlServer)
// =============================================================================

class AudioMonitor;
struct JsonValue;


// =============================================================================
// ControlServer
//
// Listens on a Unix domain socket for newline-delimited JSON commands from
// Python.  Supports multiple concurrent clients; each accepted socket is
// handled on its own worker thread. Each command receives exactly one response
// line. The accept loop runs on a background thread.
// =============================================================================

class ControlServer
{
public:
    explicit ControlServer(AudioMonitor& monitor);
    ~ControlServer();

    // Create the socket file, bind, and begin accepting connections.
    // Returns false if the socket cannot be created.
    bool start(const std::string& socket_path);

    // Signal the accept loop to stop, interrupt all clients, and join threads.
    void stop();

private:
    void accept_loop();

    // Read commands from one connected client until it disconnects.
    void handle_client(int client_fd);

    // Parse and dispatch one JSON command line; returns a JSON response
    // string. A line that is not a JSON object gets an "invalid JSON" ack.
    // For get_id_snapshot commands that succeed, snapshot_out is filled with
    // the binary PCM payload; the caller sends it immediately after the JSON
    // response line.  snapshot_out is always cleared on entry.
    std::string dispatch_command(const std::string& line,
                                  std::vector<int16_t>* snapshot_out);

    // Idle clients that send no command within this many seconds are disconnected.
    // Must be long enough to cover the coordinator's OwnTone HTTP callbacks
    // (owntone_disable_all_outputs + output-selection retries, each up to 3 s,
    // potentially chained for ~12 s when OwnTone is slow).  20 s gives adequate
    // headroom while still being short enough that a dead Python client (e.g.
    // mid-restart) is cleaned up well before Python's own 5 s connect timeout
    // would fire on a second reconnect attempt.
    static constexpr int CLIENT_TIMEOUT_SECONDS = 20;

    AudioMonitor&     _monitor;
    int               _server_fd = -1;
    std::string       _socket_path;
    std::atomic<bool> _running{false};
    std::thread       _accept_thread;

    // Tracked so stop() can interrupt all blocked clients and join their
    // worker threads cleanly.
    std::mutex              _clients_mutex;
    std::set<int>           _client_fds;

    // One entry per accepted connection whose worker thread has not yet been
    // joined. `done` is set as the last action of the worker lambda (after
    // handle_client() returns and the fd bookkeeping is done), so accept_loop()
    // can tell which entries have finished and reap them -- see the sweep in
    // accept_loop() and the comment there for why no mutex is needed. The flag
    // is a shared_ptr (rather than a plain atomic<bool> member) so it safely
    // outlives the ClientThread entry if it is ever erased while the lambda
    // still holds a copy of the pointer.
    struct ClientThread
    {
        std::thread                     thread;
        std::shared_ptr<std::atomic<bool>> done;
    };
    std::vector<ClientThread> _client_threads;
};


// =============================================================================
// AudioMonitor
//
// The top-level object.  Owns the InputChannels, the shared FifoWriter,
// and the ControlServer.  Provides the API methods that ControlServer calls
// in response to socket commands.
// =============================================================================

class AudioMonitor
{
public:
    // test_hooks_enabled: gates the debug_fail_input socket command (set via
    // the --test-hooks command-line flag; see main()). Defaults to false so
    // every other construction site (there is currently only the production
    // one in main()) keeps today's behaviour without having to name it.
    explicit AudioMonitor(const std::string& socket_path, bool test_hooks_enabled = false);
    ~AudioMonitor();

    // These read the process-wide g_output_format descriptor
    // (autostream_monitor_utils.h), so they cannot be constexpr (the
    // descriptor is a runtime value, set once in main() -- see
    // g_output_format's doc comment for the publication argument). The
    // names and call sites are unchanged: every existing
    // AudioMonitor::output_rate_hz()-style call across the codebase keeps
    // compiling and behaving identically under the default (native) mode.
    static int output_rate_hz() { return g_output_format.rate; }

    // Bits per sample / channel count for the output pipe wire format.
    // Public for the same reason as output_rate_hz()/output_bytes_per_frame()
    // above: OutputDumpWriter's WAV header builder and both FIFO
    // writers need these without becoming AudioMonitor members.
    static int output_bits_per_sample() { return g_output_format.bits; }
    static int output_channels() { return g_output_format.channels; }

    // Bytes per interleaved output frame (all channels), derived from the
    // g_output_format descriptor. Public so both FIFO writers -- the live
    // path's FifoWriter (InputChannel, this file) and the replay path's
    // ReplayEngine (autostream_repeat.cpp), neither of which is a member of
    // AudioMonitor -- share this single source of truth for the wire
    // format's byte width, instead of hand-rolling
    // "* 2 * sizeof(int16_t)"-style literals that silently go stale if the
    // format changes.
    static int output_bytes_per_frame()
    {
        return g_output_format.bytes_per_frame();
    }

    // The active output format's mode tag ("native"/"compatible" via
    // output_format_mode_name()), for status JSON's "output_format" field.
    static OutputFormatMode output_format_mode() { return g_output_format.mode; }

    // Test-only: true when the daemon was launched with --test-hooks.
    bool test_hooks_enabled() const { return _test_hooks_enabled; }

    // Start the control server, then block until stop() is called or a signal
    // is received.  Python polls status via the get_status socket command.
    // False, having stopped what it started, when the control server cannot
    // start.
    bool run();

    // Signal the monitor to shut down cleanly.
    void stop();

    // ── Socket API methods (called by ControlServer::dispatch_command) ────────
    // Each method returns a complete JSON response string. handle_client()
    // appends the trailing newline before sending it to the client.

    std::string api_list_devices();

    std::string api_configure_input(int input_index, const InputConfig& cfg);

    std::string api_set_fifo(const std::string& path);

    std::string api_start_input(int input_index);

    std::string api_stop_input(int input_index);

    std::string api_set_allow_capture(int input_index, bool allow);

    // Set EQ bands for one input (1 to 3).  Applied to the resampled output.
    std::string api_set_eq(int input_index, const std::vector<EqBand>& bands);

    // Set pre-amplifier gain for one input (1 to 3).  gain_db in [-24, +24].
    std::string api_set_gain(int input_index, float gain_db);

    // Set the output-side parametric EQ applied to the stream after per-input
    // processing and before the FIFO write.  Bands are shared across all inputs.
    // An empty band list (or all Peak/Shelf bands with 0 dB gain) enables the
    // quick-path so no filter arithmetic is performed on the hot path.
    std::string api_set_output_eq(const std::vector<EqBand>& bands);

    // Set the manual output gain applied after the output EQ.
    // gain_db must be in [OutputProcessor::OUTPUT_GAIN_MIN_DB,
    //                     OutputProcessor::OUTPUT_GAIN_MAX_DB].
    std::string api_set_output_gain(float gain_db);

    // Switch hiss reduction on or off for one input and set its Strength
    // (an integer 0 to 100; anything else is refused).
    std::string api_set_hiss_reduction(int input_index, bool enabled, int strength);

    // Developer test noise on one input: on at level_dbfs (-80 to -30), or off.
    std::string api_set_test_noise(int input_index, bool off, float level_dbfs);

    // Enable or disable automatic output trimming.
    // Enabling resets the current auto-trim attenuation to 0.0 dB.
    std::string api_set_output_auto_trim(bool enabled);

    // Update the monitor's runtime log level.
    std::string api_set_log_level(const std::string& level_text);

    // Return a status snapshot for all inputs plus top-level daemon metadata
    // such as the compiled-in monitor_build identifier. reset_peaks restarts
    // the per-input poll peak and the output clip windows after reading them
    // (off by default, so a plain get_status changes nothing); vu_history
    // false leaves out the VU bins.
    std::string api_get_status(bool reset_peaks = false, bool vu_history = true);

    // Copy up to max_seconds (1..32, clamped to [1,32]) of recent mono 16000 Hz
    // audio for the given input into binary_out (s16le, no header), returning a
    // JSON ack.  binary_out is populated only when "ok":true; the caller sends
    // the bytes as a raw binary payload immediately after the JSON response line.
    std::string api_get_id_snapshot(int input_index, int max_seconds,
                                     std::vector<int16_t>* binary_out);

    // Engineering output dump: record the final processed stream to a WAV file.
    // start: opens path and begins recording; rejects if already active.
    // stop:  flushes, patches WAV header, closes; no-op if not active.
    std::string api_start_output_dump(const std::string& path, bool overwrite);
    std::string api_stop_output_dump();

    // Repeat feature: enabled/codec/target_minutes setting; codec
    // must be auto|mp2_160|mp2_192|mp2_224|mp2_256|mp2_320|mp2_384|pcm.
    std::string api_set_repeat_enabled(bool enabled, const std::string& codec, int target_minutes = -1);

    // Repeat feature: session arm/disarm. The ack additionally carries
    // state/armed/position_seconds (transport_ack_json()) -- additive over
    // the plain ok:true this used to return, so an older Python client
    // still parses the ack, it just ignores the extra fields.
    std::string api_set_repeat_armed(bool armed);

    // Repeat feature transport: stop an active replay (idempotent; acks
    // ok:true in every state) and mid-buffer/mid-session seek. See
    // RepeatController::request_stop()/request_seek() for the full
    // validation/state-machine contract; these wrappers only convert the
    // TransportAck to the wire ack shape.
    std::string api_repeat_stop();
    std::string api_repeat_seek(double position_seconds);
    // DVR socket commands; nullopt when type is not a DVR command.
    // Defined in autostream_dvr.cpp.
    std::optional<std::string> api_dvr_command(
        const std::string& type, const JsonValue& cmd,
        std::vector<int16_t>* snapshot_out);
    std::string api_set_dvr_enabled(bool enabled,
                                    double max_recorded_silence_seconds = -1.0,
                                    double auto_clear_seconds = -1.0);
    std::string api_dvr_transport(const std::string& command, double position_seconds,
                                  double from_position_seconds = -1.0);
    std::string api_dvr_loop(const std::string& mode);
    std::string api_dvr_debug(const std::string& action, const std::string& name,
                              const std::string& names_json);
    // DVR track naming snapshot: like api_get_id_snapshot, but
    // decoded from the recording at start_seconds (see
    // RepeatController::dvr_track_snapshot). binary_out populated only
    // when "ok":true.
    std::string api_get_dvr_track_snapshot(double start_seconds,
                                             int max_seconds,
                                             std::vector<int16_t>* binary_out);

    // Test-only socket command ({"type":"debug_fail_input","input":N}),
    // gated at runtime by test_hooks_enabled() (--test-hooks), unlike the
    // AUTOSTREAM_REPEAT_TEST_HOOKS block below which is a compile-time gate.
    // Makes input N's capture thread take the same exit path as a genuine
    // unrecoverable ALSA read error on its next loop iteration, so the
    // watchdog auto-restart loop in run() can be exercised against a
    // real self-stopped capture thread without kernel-level fault injection.
    // Returns an error ack if test hooks are not enabled or input is invalid.
    std::string api_debug_fail_input(int input_index);

    // Emits one periodic memory-usage LOG_INFO line: a MemorySnapshot (RSS/
    // heap/system-available/swap), the repeat controller's arena_stats(),
    // and a count of currently-capturing inputs, formatted by
    // format_memory_line() (autostream_monitor_utils.h). reason is passed
    // straight through to format_memory_line() -- nullptr for the periodic
    // cadence line run() emits, a short string (e.g. "capture session
    // ended") for the end-of-session line InputChannel triggers via its
    // session-end hook.
    //
    // Thread-safety: called from run() (the main thread) AND, via the
    // per-input session-end hook installed in the constructor, from
    // whichever InputChannel's own process thread just ended a capture
    // session -- so this method itself must never touch AudioMonitor state
    // without synchronisation beyond what its callees already provide. It
    // touches only: read_memory_snapshot() (no shared state), each
    // InputChannel's is_capturing() (a relaxed atomic), and
    // _repeat_controller.arena_stats() (briefly locks _repeat_mutex,
    // release()d before this method calls anything else) -- so two
    // concurrent calls (one from run(), one from a session-end hook) can
    // safely interleave freely. _memory_last_logged is a
    // std::atomic<int64_t> for the same reason: both call sites write it.
    void log_memory_line(const char* reason);

#ifdef AUTOSTREAM_REPEAT_TEST_HOOKS
    // Test-only socket command ({"type":"debug_dump_repeat_buffer","path":...});
    // see RepeatController::debug_dump_buffer(). Never compiled into the
    // production build.
    std::string api_debug_dump_repeat_buffer(const std::string& path);
#endif

private:
    // Returns a pointer to the InputChannel for the given 1-based index,
    // or nullptr if the index is out of range.
    InputChannel* get_input(int input_index);

    // The full stop of one input: the repeat feature's notice, the channel's
    // stop and the auto-trim reset. `i` is the 0-based _inputs[] index.
    // Caller must have already verified _inputs[i] is non-null. Returns
    // was_active (whether this input was the active FIFO writer before
    // stop()), for the caller's log line. Reached only through drive_input().
    bool stop_input_with_teardown(int i);

    // The one way an input is started or stopped: start_input, stop_input,
    // the watchdog and shutdown all go through its lifecycle (see
    // autostream_input_lifecycle.h). `i` is 0-based. try_only: give up rather
    // than wait when another thread holds the input's lifecycle (the
    // watchdog, which must not queue behind a client mid-stop).
    InputLifecycle::Result drive_input(int i, InputLifeEvent ev, std::string* err,
                                       bool try_only = false);

    // Builds the wire ack shape shared by set_repeat_armed/repeat_stop/
    // repeat_seek: {"type":"ack","command":"<command>","ok":...,
    // "state":...,"armed":...,"position_seconds":...}, plus "error" only
    // when !a.ok. Numbers are formatted the same way api_get_status()'s
    // "repeat" block is (std::ostringstream, std::fixed,
    // std::setprecision(1)).
    static void dvr_status_json(std::ostringstream& oss,
                                const RepeatStatus::Dvr& dvr);
    static std::string dvr_ack_json(const char* command,
                                    const RepeatController::DvrAck& a);
    static std::string transport_ack_json(const char* command,
                                           const RepeatController::TransportAck& a);

    static constexpr int NUM_INPUTS  = 3;

    // The ack every per-input command returns for an index outside
    // [1, NUM_INPUTS]: {"type":"ack","command":"<command>","ok":false,
    // "error":"input index must be 1 to <NUM_INPUTS>"}.
    static std::string invalid_input_ack(const char* command);
    static_assert(kLogKeyInstances > NUM_INPUTS,
                  "the log rate limiter needs an instance slot per 1-based input number");

    // Output pipe format descriptor. The process-wide g_output_format
    // runtime descriptor (autostream_monitor_utils.h) is set once in
    // main() before any thread starts, so the same binary can run in either
    // native (default, 48000/32/2) or compatible (--compatible, 44100/16/2)
    // mode. This class no longer holds its own copy of the format --
    // output_rate_hz() and friends above simply read g_output_format
    // directly. It is the FIFO wire format the output stage writes
    // (autostream_output_stage.cpp), the only writer for every source;
    // reported at runtime via api_get_status() so the Python layer reads it
    // instead of assuming it -- including "output_format" so the mode
    // itself, not just the numbers, is legible.

    // Back-off interval (seconds) before retrying a failed auto-restart.
    static constexpr double RESTART_BACKOFF_SECONDS = 5.0;

    // An input that stops within this long of a watchdog restart is not
    // restarted again until RESTART_BACKOFF_SECONDS after that restart.
    static constexpr double kWatchdogQuickDeathSeconds = 5.0;

    std::string _socket_path;

    // Test-only: set once at construction from the --test-hooks command-line
    // flag; gates api_debug_fail_input(). Never mutated after construction,
    // so no synchronisation is needed to read it from the control thread.
    bool _test_hooks_enabled = false;

    // Mixes up to three sources (both live inputs, replay) into one
    // continuous stream; block size is one 20 ms block at the output rate
    // (g_output_format.rate / 50). Declared before the writer/processor/dump
    // objects below purely for readability -- none of them depend on it at
    // construction, only _output_stage does. Rate/format are set once by
    // main() before any AudioMonitor is constructed (see g_output_format's
    // doc comment), so this is a fixed value for the process's lifetime.
    OutputMixer      _mixer;
    FifoWriter       _fifo_writer;
    OutputProcessor  _output_processor;
    OutputDumpWriter _dump_writer;

    // The single thread that drives _mixer, applies _output_processor once
    // per block, feeds _dump_writer, and writes _fifo_writer -- see
    // autostream_output_stage.h. Declared after the four objects it holds
    // references to (member init order follows declaration order).
    OutputStage      _output_stage{_mixer, _fifo_writer, _output_processor, _dump_writer};

    // Repeat feature controller. Declared before _inputs
    // so it is fully constructed before the InputChannels that hold a
    // reference to it (member init order follows declaration order).
    RepeatController _repeat_controller;

    // _inputs[i] is input i + 1.
    std::array<std::unique_ptr<InputChannel>, NUM_INPUTS> _inputs;

    ControlServer _control_server;

    // Each input's lifecycle: its state, whether the control plane wants it
    // running, and the watchdog's back-offs, under one lock per input. See
    // drive_input().
    std::array<InputLifecycle, NUM_INPUTS> _lifecycle;

    // Whether the current quick-death deferral has been logged, per input
    // (main thread only).
    std::array<bool, NUM_INPUTS> _quick_death_noted{};

    std::atomic<bool> _running{false};

    // Condition variable used to wake run() early when stop() is called so
    // that shutdown latency is not bounded by the 100 ms watchdog interval.
    std::mutex              _run_cv_mutex;
    std::condition_variable _run_cv;

    // ── Periodic memory-usage log line ───────────────────────────────────────
    // Cadence: 300 s while any input is capturing, 3600 s otherwise (checked
    // once every 60 s in run(), cheap timestamp comparisons only). Seconds
    // since epoch (steady_clock's own epoch, consistent within one process
    // run -- never compared across a restart), std::atomic because both
    // run() (main thread) and InputChannel's session-end hook (a process
    // thread) write it. Initialised to "already due" (see the constructor)
    // so the very first line is emitted within the first minute of startup.
    std::atomic<int64_t> _memory_last_logged{0};
    static constexpr int MEMORY_LOG_INTERVAL_CAPTURING_SECONDS    = 300;
    static constexpr int MEMORY_LOG_INTERVAL_IDLE_SECONDS         = 3600;
    static constexpr int MEMORY_LOG_CHECK_INTERVAL_SECONDS        = 60;
};
