// =============================================================================
// autostream_test_noise.h
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Developer-only synthetic tape hiss, added to an input's audio so a filter
// that works on hiss (hiss reduction) can be heard on music that has none of
// its own. Not a setting: it is switched by a control-socket command, never
// saved, and ends when the monitor restarts.
//
// Independent noise per channel from a xorshift generator, the sum of two
// uniforms (a triangular distribution), tilted by a first-order high shelf of
// +6 dB above about 4 kHz (y = 2x - lowpass(x), so the gain is 1 at DC and 2
// at the top) and scaled so that its broadband RMS equals the level asked
// for. The shelf coefficient and the RMS scale come from the sample rate.
// On and off fade over 20 ms; off and settled, process() returns at once and
// touches nothing.
//
// Interleaved stereo float, in place, any block size. Header-only, <cmath>
// only, no allocation.
// =============================================================================

#pragma once

#include <cmath>
#include <cstddef>
#include <cstdint>

class TestNoise
{
public:
    // Sets the shelf, the RMS scale and the fade step from the sample rate.
    void configure(int rate_hz)
    {
        if (rate_hz <= 0 || rate_hz == _fs)
            return;
        _fs = rate_hz;

        const double a = 1.0 - std::exp(-2.0 * kPi * kShelfHz / rate_hz);
        _a = static_cast<float>(a);

        // Mean square of the shelf's gain over 0 to Nyquist: the response is
        // 2 - a / (1 - (1 - a) z^-1), whose power averages 4 - 4a + a / (2 - a).
        // The input is a sum of two uniforms on [-1, 1), variance 2/3.
        const double power = 4.0 - 4.0 * a + a / (2.0 - a);
        _unit = static_cast<float>(1.0 / (std::sqrt(2.0 / 3.0) * std::sqrt(power)));
        _step = static_cast<float>(1.0 / (kFadeS * rate_hz));
        _lp_l = _lp_r = 0.0f;
    }

    // Switches the noise on at level_dbfs (broadband RMS), or off. Switching
    // on from fully off starts the shelf from rest.
    void set_target(bool on, float level_dbfs)
    {
        if (on)
        {
            _amp = std::pow(10.0f, level_dbfs / 20.0f) * _unit;
            if (!_target && _w <= 0.0f)
                _lp_l = _lp_r = 0.0f;
        }
        _target = on;
    }

    void process(float* buf, size_t frames)
    {
        if ((!_target && _w <= 0.0f) || _fs == 0)
            return;

        uint32_t sl = _sl, sr = _sr;
        float lp_l = _lp_l, lp_r = _lp_r, w = _w;
        const float goal = _target ? 1.0f : 0.0f;

        for (size_t i = 0; i < frames; ++i)
        {
            if (w < goal)
            {
                w += _step;
                if (w > goal) w = goal;
            }
            else if (w > goal)
            {
                w -= _step;
                if (w < goal) w = goal;
            }

            sl ^= sl << 13; sl ^= sl >> 17; sl ^= sl << 5;
            sr ^= sr << 13; sr ^= sr >> 17; sr ^= sr << 5;
            const float nl = (static_cast<int16_t>(sl & 0xFFFFu)
                              + static_cast<int16_t>(sl >> 16)) * (1.0f / 32768.0f);
            const float nr = (static_cast<int16_t>(sr & 0xFFFFu)
                              + static_cast<int16_t>(sr >> 16)) * (1.0f / 32768.0f);

            lp_l += _a * (nl - lp_l);
            lp_r += _a * (nr - lp_r);
            const float g = _amp * w;
            buf[2 * i]     += g * (2.0f * nl - lp_l);
            buf[2 * i + 1] += g * (2.0f * nr - lp_r);
        }

        _sl = sl; _sr = sr;
        _lp_l = lp_l; _lp_r = lp_r; _w = w;
    }

private:
    static constexpr double kPi      = 3.14159265358979323846;
    static constexpr double kShelfHz = 4000.0;
    static constexpr double kFadeS   = 0.020;

    int      _fs = 0;
    bool     _target = false;
    float    _a = 0, _unit = 0, _step = 0, _amp = 0;
    float    _w = 0;
    float    _lp_l = 0, _lp_r = 0;
    uint32_t _sl = 0x9E3779B9u, _sr = 0x85EBCA6Bu;
};
