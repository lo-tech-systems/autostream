// =============================================================================
// autostream_control_validation.h
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Range checks for the numbers control clients send. Each returns an error
// string for the reply, or "" when the value is acceptable.
//
// Every check goes through finite_in(): a comparison with NaN is false, so a
// plain "outside the range" test lets NaN through, and a NaN gain or filter
// coefficient then stays in the IIR state. Infinities are refused the same
// way.
//
// Header-only so the unit tests can include it without linking ALSA.
// =============================================================================

#pragma once

#include "autostream_monitor.h"

#include <cmath>
#include <string>
#include <vector>

inline bool finite_in(float v, float lo, float hi)
{
    return std::isfinite(v) && v >= lo && v <= hi;
}

// Return an error string describing why cfg is invalid, or "" if it is valid.
inline std::string validate_input_config(const InputConfig& cfg,
                                         bool allow_any_device)
{
    // Device name must begin with "hw:" and be at least 5 characters
    // (e.g. "hw:1,0" or "hw:CARD=CODEC,DEV=0"). Full hw:* validation is
    // left to ALSA, which will return a clear error when open() is called.
    //
    // allow_any_device (--test-hooks only): golden-reference runs capture
    // from a named ALSA `file`-plugin PCM (e.g. "golden_file" in
    // ~/.asoundrc), which cannot be spelled with an hw: prefix -- ALSA's
    // resolver intercepts hw:* as the built-in hw plugin before consulting
    // named pcm.* definitions. Production keeps the strict check.
    if (cfg.alsa_device.empty())
        return "device is empty";

    if (!allow_any_device
        && (cfg.alsa_device.size() < 5
            || cfg.alsa_device.substr(0, 3) != "hw:"))
    {
        return "device must be in ALSA hw:* format (e.g. hw:1,0)";
    }

    if (!finite_in(cfg.silence_threshold_dbfs, -120.0f, 0.0f))
        return "silence_threshold_dbfs must be in the range [-120.0, 0.0]";

    if (cfg.silence_seconds < 1 || cfg.silence_seconds > 3600)
        return "silence_seconds must be in the range [1, 3600]";

    if (!finite_in(cfg.track_change_silence_seconds, 0.5f, 5.0f))
        return "track_change_silence_seconds must be in the range [0.5, 5.0]";

    if (cfg.minimum_playback_seconds < 0 || cfg.minimum_playback_seconds > 300)
        return "minimum_playback_seconds must be in the range [0, 300]";

    if (cfg.start_after_ms < kStartAfterMinMs || cfg.start_after_ms > kStartAfterMaxMs)
        return "start_after_ms must be in the range [30, 250]";

    return "";
}

// The per-input pre-amplifier gain, [-24, +24] dB. EQ band gain has its own
// tighter range in validate_eq_bands().
inline std::string validate_gain_db(float gain_db)
{
    if (!finite_in(gain_db, -24.0f, 24.0f))
        return "gain_db must be in the range [-24.0, +24.0]";
    return "";
}

// The hiss-reduction Strength. A missing or non-numeric strength reaches here
// as -1.
inline std::string validate_hiss_strength(int strength)
{
    if (strength < 0 || strength > 100)
        return "strength must be an integer in the range [0, 100]";
    return "";
}

// The developer test-noise level.
inline std::string validate_test_noise_dbfs(float level_dbfs)
{
    if (!finite_in(level_dbfs, -80.0f, -30.0f))
        return "level_dbfs must be in the range [-80.0, -30.0]";
    return "";
}

// The output gain, narrower than the per-input gain: [-10, +10] dB.
inline std::string validate_output_gain_db(float gain_db)
{
    if (!finite_in(gain_db, OutputProcessor::OUTPUT_GAIN_MIN_DB,
                   OutputProcessor::OUTPUT_GAIN_MAX_DB))
        return "gain_db must be in the range [-10.0, +10.0]";
    return "";
}

// The EQ band list, for an output at output_rate_hz.
inline std::string validate_eq_bands(const std::vector<EqBand>& bands, int output_rate_hz)
{
    // Sanity-cap the number of bands to avoid runaway coefficient computation.
    if (bands.size() > 16)
        return "too many EQ bands (maximum 16)";

    const float nyquist = static_cast<float>(output_rate_hz) / 2.0f;

    for (size_t i = 0; i < bands.size(); ++i)
    {
        // Strictly inside (0, nyquist): finite_in's bounds are inclusive.
        if (!finite_in(bands[i].freq_hz, 0.0f, nyquist)
            || bands[i].freq_hz <= 0.0f || bands[i].freq_hz >= nyquist)
            return "freq_hz must be > 0 and < " + std::to_string(static_cast<int>(nyquist)) + " Hz";

        if (!std::isfinite(bands[i].q) || bands[i].q <= 0.0f)
            return "q must be > 0";

        if (!finite_in(bands[i].gain_db, -12.0f, 12.0f))
            return "gain_db must be in the range [-12.0, +12.0]";
    }

    return "";
}
