// =============================================================================
// autostream_hiss_reducer.h
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Per-input hiss reduction: a sliding low-pass driven by a treble side-chain.
// Hiss is only audible when the programme has little treble of its own, so a
// first-order low-pass on the main path opens (to an exact bypass) when the
// side-chain finds treble to mask the hiss, and closes (down to 1 kHz at the
// strongest setting) when it does not.
//
// Side-chain: a band-pass around 6 kHz on each channel, the larger channel's
// mean power per 8-frame sub-block, averaged over the last four sub-blocks,
// then a one-pole mean-square follower that attacks in 0.4 ms (the ear
// integrates over about 1 ms, so an onset is never dulled) and releases over
// about 60 ms, but only once the averaged power is well under the follower
// (decays pass through, noise is shut out before it is heard, and the dips
// between notes do not move the corner). The level is capped at the
// fully-open point, so the release starts from there whatever the treble
// level was.
//
// Control law, once per sub-block: the follower level in dBFS goes through
// a soft knee to s in [0, 1]; s picks the corner on a log scale from a
// Strength-set minimum up to 20 kHz; the last fifth of s blends the filter
// out so that fully open is an exact bypass. Strength (0 to 100) sets the
// minimum corner (4 kHz to 1 kHz) and the threshold (-62 to -44 dBFS), and
// glides over 30 ms when it changes.
//
// Main path: a first-order trapezoidal (zero-delay-feedback) low-pass, whose
// single state means the same at every corner, so a corner change makes no
// transient. The corner and blend are interpolated across each sub-block.
//
// Interleaved stereo float, in place, any block size, at the output rate.
// Allocates nothing and never blocks. Everything derives from the sample
// rate given to configure(). Off and settled, process() returns at once and
// touches nothing.
//
// Header-only, <cmath> only: included by autostream_monitor.h and by unit
// tests and tools that cannot depend on ALSA or libsamplerate.
// =============================================================================

#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>

class HissReducer
{
public:
    static constexpr int kSubBlockFrames = 8;

    // Sets every rate-dependent constant. The same rate again changes
    // nothing; a new rate also resets the state.
    void configure(int rate_hz)
    {
        if (rate_hz <= 0 || rate_hz == _fs)
            return;
        _fs = rate_hz;

        const double fs     = static_cast<double>(rate_hz);
        const double sub_s  = kSubBlockFrames / fs;

        // Band-pass: constant 0 dB peak, centre kBandHz, Q kBandQ.
        const double w0    = 2.0 * kPi * kBandHz / fs;
        const double alpha = std::sin(w0) / (2.0 * kBandQ);
        const double a0    = 1.0 + alpha;
        _bp_b0 = static_cast<float>(alpha / a0);
        _bp_a1 = static_cast<float>(-2.0 * std::cos(w0) / a0);
        _bp_a2 = static_cast<float>((1.0 - alpha) / a0);

        _c_attack = static_cast<float>(1.0 - std::exp(-sub_s / kAttackS));
        _c_release = static_cast<float>(1.0 - std::exp(-sub_s / kReleaseS));
        _c_glide   = static_cast<float>(1.0 - std::exp(-sub_s / kGlideS));
        _w_step    = static_cast<float>(sub_s / kFadeS);
        _fc_clamp  = static_cast<float>(0.4 * fs);
        _pi_over_fs = static_cast<float>(kPi / fs);

        _idle = !_target;
        _w    = 0.0f;
        reset();
    }

    // Starts again from silence: filters and envelope cleared, filter
    // closed. The enable state and the blend are kept, so a reset while
    // running fades nothing.
    void reset()
    {
        _bl = Biquad{};
        _br = Biquad{};
        _lp_l = _lp_r = 0.0f;
        _acc_l = _acc_r = 0.0f;
        _pos = 0;
        _p   = 0.0f;
        for (float& r : _ring)
            r = 0.0f;
        _ring_pos = 0;
        _k   = _kt;
        update_strength();
        _fc    = _f_min;
        _s     = 0.0f;
        _G     = _G_tgt = corner_to_g(_f_min);
        _m     = _m_tgt = _w;
        _dG    = _dm = 0.0f;
    }

    // Switches the module on or off. On, from fully off, resets and fades
    // in over 20 ms; off fades out over 20 ms and then stops processing.
    void set_target(bool enabled)
    {
        if (enabled == _target)
            return;
        _target = enabled;
        if (enabled && _idle)
        {
            _w = 0.0f;
            reset();
            _idle = false;
        }
    }

    // Strength 0 to 100. While running it glides over 30 ms; otherwise it
    // takes effect at once.
    void set_strength(float strength)
    {
        _kt = std::min(100.0f, std::max(0.0f, strength));
        if (_idle)
        {
            _k = _kt;
            update_strength();
        }
    }

    void process(float* buf, size_t frames)
    {
        if (_idle || _fs == 0 || frames == 0)
            return;

        Biquad bl = _bl, br = _br;
        float lp_l = _lp_l, lp_r = _lp_r;
        float acc_l = _acc_l, acc_r = _acc_r;
        float G = _G, m = _m, dG = _dG, dm = _dm;
        int   pos = _pos;
        const float b0 = _bp_b0, a1 = _bp_a1, a2 = _bp_a2;

        for (size_t i = 0; i < frames; ++i)
        {
            float* f = buf + 2 * i;
            const float xl = f[0];
            const float xr = f[1];

            // Side-chain.
            const float yl = b0 * (xl - bl.x2) - a1 * bl.y1 - a2 * bl.y2;
            const float yr = b0 * (xr - br.x2) - a1 * br.y1 - a2 * br.y2;
            bl.x2 = bl.x1; bl.x1 = xl; bl.y2 = bl.y1; bl.y1 = yl;
            br.x2 = br.x1; br.x1 = xr; br.y2 = br.y1; br.y1 = yr;
            acc_l += yl * yl;
            acc_r += yr * yr;

            // Main path.
            G += dG;
            m += dm;
            const float vl = G * (xl - lp_l);
            const float ol = vl + lp_l;
            lp_l = ol + vl;
            const float vr = G * (xr - lp_r);
            const float orr = vr + lp_r;
            lp_r = orr + vr;
            f[0] = xl + m * (ol - xl);
            f[1] = xr + m * (orr - xr);

            if (++pos == kSubBlockFrames)
            {
                pos = 0;
                m = _m_tgt;
                G = _G_tgt;
                control(std::max(acc_l, acc_r) * (1.0f / kSubBlockFrames));
                acc_l = acc_r = 0.0f;
                dG = (_G_tgt - G) * (1.0f / kSubBlockFrames);
                dm = (_m_tgt - m) * (1.0f / kSubBlockFrames);
                if (!_target && _w <= 0.0f && m == 0.0f && _m_tgt == 0.0f)
                    _idle = true;
            }
        }

        _bl = bl; _br = br;
        _lp_l = lp_l; _lp_r = lp_r;
        _acc_l = acc_l; _acc_r = acc_r;
        _G = G; _m = m; _dG = dG; _dm = dm;
        _pos = pos;
    }

    // The corner chosen at the last sub-block, in Hz; 0 while off.
    float last_corner_hz() const { return _idle ? 0.0f : _fc; }

    // The law's position at the last sub-block, 0 (closed) to 1 (open).
    float last_s() const { return _s; }

    // The follower level in dBFS (floored at -140).
    float envelope_dbfs() const
    {
        return 10.0f * std::log10(std::max(_p, kEnvFloor));
    }

    // Test hooks. Pins the corner (s follows from it and the current
    // minimum corner); 0 releases the pin.
    void set_control_override(float fc_hz) { _override_fc = fc_hz; }

    // Derived constants and the band-pass magnitude at f_hz, for tests.
    float attack_coeff() const { return _c_attack; }
    float release_coeff() const { return _c_release; }
    float glide_coeff() const { return _c_glide; }
    float corner_clamp_hz() const { return _fc_clamp; }
    double bandpass_gain(double f_hz) const
    {
        const double w = 2.0 * kPi * f_hz / static_cast<double>(_fs);
        const double c1 = std::cos(w), s1 = std::sin(w);
        const double c2 = std::cos(2 * w), s2 = std::sin(2 * w);
        const double nr = _bp_b0 * (1.0 - c2), ni = _bp_b0 * s2;
        const double dr = 1.0 + _bp_a1 * c1 + _bp_a2 * c2;
        const double di = -(_bp_a1 * s1 + _bp_a2 * s2);
        return std::sqrt((nr * nr + ni * ni) / (dr * dr + di * di));
    }
    float f_min_hz() const { return _f_min; }
    float threshold_dbfs() const { return _T; }

    static constexpr float kOpenSpanDb = 24.0f;      // R
    static constexpr float kBandHz     = 6000.0f;
    static constexpr float kBandQ      = 0.6f;
    static constexpr float kTopHz      = 20000.0f;

private:
    struct Biquad
    {
        float x1 = 0, x2 = 0, y1 = 0, y2 = 0;
    };

    static constexpr double kPi        = 3.14159265358979323846;
    static constexpr double kAttackS   = 0.0004;
    static constexpr double kReleaseS  = 0.0125;    // on the power
    static constexpr double kGlideS    = 0.030;
    static constexpr double kFadeS     = 0.020;
    static constexpr float  kEnvFloor  = 1e-14f;    // -140 dBFS
    static constexpr float  kLog2Hz4k  = 11.965784284662087f;   // log2(4000)
    static constexpr float  kLog2Top   = 14.287712379549449f;   // log2(20000)
    static constexpr float  kTenLog2   = 0.33219280948873623f;  // log2(10) / 10
    static constexpr float  kKneeDb    = 6.0f;
    static constexpr float  kBlendFrom = 0.8f;

    // Without these the corner follows every dip between notes and
    // audibly modulates the music. The power is averaged over four
    // sub-blocks (32 frames), and the follower releases only while that
    // average is more than kDeadBandDb below it, so it acts as a peak hold
    // for shallow dips while real decays and noise still shut the filter.
    static constexpr int    kAvgSubBlocks = 4;
    static constexpr int    kDeadBandDb   = 6;
    static constexpr float  kDeadBandFactor = 0.25118864f;   // 10^(-kDeadBandDb / 10)

    float corner_to_g(float fc) const
    {
        const float g = std::tan(_pi_over_fs * std::min(fc, _fc_clamp));
        return g / (1.0f + g);
    }

    // Threshold, minimum corner and ceiling for the working strength.
    void update_strength()
    {
        const float u = _k * 0.01f;
        _T         = -62.0f + 18.0f * u;
        _log2_fmin = kLog2Hz4k - 2.0f * u;
        _f_min     = std::exp2(_log2_fmin);
        _p_ceil    = std::exp2((_T + kOpenSpanDb) * kTenLog2);
    }

    // One sub-block's control law: envelope, knee, corner, blend.
    void control(float power)
    {
        // Detector power: the mean of the last kAvgSubBlocks sub-blocks.
        _ring[_ring_pos] = power;
        _ring_pos = (_ring_pos + 1) % kAvgSubBlocks;
        power = 0.25f * (_ring[0] + _ring[1] + _ring[2] + _ring[3]);

        // Attack at once; release only through the dead band below the
        // follower, so a dip shallower than that holds the corner.
        if (power > _p)
            _p += _c_attack * (power - _p);
        else if (power < _p * kDeadBandFactor)
            _p += _c_release * (power - _p);
        if (_p > _p_ceil)
            _p = _p_ceil;

        if (_k != _kt)
        {
            _k += _c_glide * (_kt - _k);
            if (std::fabs(_kt - _k) < 0.01f)
                _k = _kt;
            update_strength();
        }

        float s;
        if (_override_fc > 0.0f)
        {
            s = (std::log2(_override_fc) - _log2_fmin) / (kLog2Top - _log2_fmin);
        }
        else
        {
            const float x = 10.0f * std::log10(std::max(_p, kEnvFloor)) - _T;
            if (x <= -0.5f * kKneeDb)
            {
                s = 0.0f;
            }
            else if (x < 0.5f * kKneeDb)
            {
                const float u = x + 0.5f * kKneeDb;
                s = u * u / (2.0f * kKneeDb * kOpenSpanDb);
            }
            else
            {
                s = x / kOpenSpanDb;
            }
        }
        s = std::min(1.0f, std::max(0.0f, s));
        _s = s;

        _fc = std::min(std::exp2(_log2_fmin + s * (kLog2Top - _log2_fmin)),
                       _fc_clamp);
        const float g = std::tan(_pi_over_fs * _fc);
        _G_tgt = g / (1.0f + g);

        float blend = 1.0f;
        if (s > kBlendFrom)
            blend = std::max(0.0f, (1.0f - s) / (1.0f - kBlendFrom));

        const float w_goal = _target ? 1.0f : 0.0f;
        if (_w < w_goal)
            _w = std::min(w_goal, _w + _w_step);
        else if (_w > w_goal)
            _w = std::max(w_goal, _w - _w_step);
        _m_tgt = blend * _w;
    }

    int   _fs = 0;
    bool  _target = false;
    bool  _idle = true;

    // Rate-derived constants.
    float _bp_b0 = 0, _bp_a1 = 0, _bp_a2 = 0;
    float _c_attack = 0, _c_release = 0, _c_glide = 0, _w_step = 0;
    float _fc_clamp = 0, _pi_over_fs = 0;

    // Strength.
    float _kt = 60.0f, _k = 60.0f;
    float _T = 0, _log2_fmin = 0, _f_min = 0, _p_ceil = 0;

    // Side-chain and control state.
    Biquad _bl, _br;
    float  _acc_l = 0, _acc_r = 0;
    int    _pos = 0;
    float  _p = 0;
    float  _ring[kAvgSubBlocks] = {0, 0, 0, 0};
    int    _ring_pos = 0;
    float  _fc = 0;
    float  _s = 0;
    float  _w = 0;
    float  _override_fc = 0;

    // Main path.
    float _lp_l = 0, _lp_r = 0;
    float _G = 0, _G_tgt = 0, _dG = 0;
    float _m = 0, _m_tgt = 0, _dm = 0;
};
