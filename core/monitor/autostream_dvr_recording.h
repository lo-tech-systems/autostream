// =============================================================================
// autostream_dvr_recording.h
//
// DVR (Buffered Playback Controls): recording-side decisions.
//
// Pure, header-only: when the buffer resets or a new side appends to
// it (the auto-clear interval), how much of a below-threshold block
// the recorder encodes (the max recorded silence cap), and which
// whole track eviction drops when the buffer would overflow. The
// controller executes these; they unit-test with a bare g++.
// =============================================================================
#pragma once

#include "autostream_dvr_model.h"

#include <cmath>
#include <cstddef>
#include <limits>
#include <vector>

namespace dvr {

// Buffer lifecycle: reset only after the auto-clear interval with
// neither input nor playback. Paused / play-once-ended count as no
// playback. The default interval is never (+infinity: no reset, and
// a new side always appends instead of superseding).
inline constexpr double kDefaultAutoClearSeconds =
    std::numeric_limits<double>::infinity();

// A configured auto-clear interval: one of the Setup slider's steps
// in [120, 7200], or +infinity for never. (The keep-current sentinel
// is the caller's, not a value this validates.)
inline bool valid_auto_clear_seconds(double auto_clear_s)
{
    if (std::isinf(auto_clear_s))
        return auto_clear_s > 0.0;
    for (double step : {120.0, 180.0, 300.0, 600.0, 900.0, 1800.0,
                        3600.0, 5400.0, 7200.0})
    {
        if (auto_clear_s == step)
            return true;
    }
    return false;
}

inline bool should_reset_buffer(bool has_buffer, bool input_active,
                                bool playback_active, double idle_s,
                                double auto_clear_s =
                                    kDefaultAutoClearSeconds)
{
    return has_buffer && !input_active && !playback_active
        && std::isfinite(auto_clear_s) && idle_s >= auto_clear_s;
}

inline bool should_append(bool has_buffer, bool playback_active,
                          double idle_s,
                          double auto_clear_s = kDefaultAutoClearSeconds)
{
    // Never (+infinity): idle_s < auto_clear_s always, so append.
    return has_buffer && (playback_active || idle_s < auto_clear_s);
}

// Recorder silence gate: how many frames of one block to encode.
// Programme (above the Sensitivity knob) always records in full and
// resets the silence run. Below-threshold blocks record only until
// the run reaches max_silence_s; the rest is dropped, so the
// recorded timeline compresses and the recorded gap is capped at
// max_silence_s. A block crossing the cap records its first frames
// up to the cap. max_silence_s = 0 drops all silence. silence_run_s
// tracks the whole consecutive below-threshold run (recorded or
// dropped), so raising the knob mid-run admits up to the new cap in
// total, never a second allowance. This gates only encoding:
// capture, live output and End detection are untouched.
inline int recorded_frames_for_block(bool above_threshold, int frames,
                                     int sample_rate_hz,
                                     double max_silence_s,
                                     double& silence_run_s)
{
    if (frames <= 0 || sample_rate_hz <= 0)
        return 0;
    if (above_threshold)
    {
        silence_run_s = 0.0;
        return frames;
    }
    const double block_s = static_cast<double>(frames)
        / static_cast<double>(sample_rate_hz);
    const double allowed_s = max_silence_s - silence_run_s;
    silence_run_s += block_s;
    if (!(allowed_s > 0.0))
        return 0;
    const double allowed_frames =
        std::floor(allowed_s * static_cast<double>(sample_rate_hz) + 1e-9);
    if (allowed_frames >= static_cast<double>(frames))
        return frames;
    return static_cast<int>(allowed_frames);
}

// Whole-track eviction: when the recorded span (live edge minus
// buffer-head origin) would overflow capacity, drop the oldest
// complete track -- never the playing or still-recording one.
// Returns the absolute time to drop up to (the next track's start),
// or -1 to keep everything: span within capacity, fewer than two
// closed tracks, playback still in the oldest track (new audio is
// dropped instead), or nothing ahead of the origin to drop.
// Eviction runs ahead of the arena filling, not at the last byte:
// the append path drops new audio once full.
inline constexpr double kEvictionHeadroomS = 5.0;

inline double eviction_drop_to_s(const std::vector<Track>& tracks,
                                 double position_s, double origin_s,
                                 double live_edge_s, double capacity_s)
{
    if (live_edge_s - origin_s <= capacity_s - kEvictionHeadroomS)
        return -1.0;
    if (tracks.size() < 2)
        return -1.0;
    if (position_s < tracks.front().end_s)
        return -1.0;
    const double drop_to = tracks[1].start_s;
    return drop_to - origin_s > 0.0 ? drop_to : -1.0;
}

} // namespace dvr
