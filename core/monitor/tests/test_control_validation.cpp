// =============================================================================
// test_control_validation.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Unit tests for the control-command range checks
// (autostream_control_validation.h). Every numeric check is driven with NaN,
// both infinities, each bound, and a value just inside and just outside each
// bound: a NaN gain or EQ coefficient that got through would sit in the
// filter state until the next session.
//
// Header-only: builds without linking ALSA or libsamplerate.
// =============================================================================

#include "autostream_control_validation.h"

#include <cmath>
#include <cstdio>
#include <functional>
#include <limits>

static int g_tests  = 0;
static int g_failed = 0;

#define CHECK(cond, msg) do { \
    ++g_tests; \
    if (!(cond)) { \
        ++g_failed; \
        std::fprintf(stderr, "FAIL [%s:%d] %s -- %s\n", \
                     __FILE__, __LINE__, #cond, (msg)); \
    } \
} while (0)

static const float kNan  = std::numeric_limits<float>::quiet_NaN();
static const float kInf  = std::numeric_limits<float>::infinity();

// Drive one float check over the non-finite values and its bounds (inclusive).
static void check_range(const char* name, const std::function<std::string(float)>& validate,
                        float lo, float hi)
{
    CHECK(!validate(kNan).empty(), name);
    CHECK(!validate(kInf).empty(), name);
    CHECK(!validate(-kInf).empty(), name);
    CHECK(validate(lo).empty(), name);
    CHECK(validate(hi).empty(), name);
    CHECK(validate(std::nextafter(lo, hi)).empty(), name);
    CHECK(validate(std::nextafter(hi, lo)).empty(), name);
    CHECK(!validate(std::nextafter(lo, -kInf)).empty(), name);
    CHECK(!validate(std::nextafter(hi, kInf)).empty(), name);
}

static void test_finite_in()
{
    CHECK(finite_in(0.0f, -1.0f, 1.0f), "inside");
    CHECK(finite_in(-1.0f, -1.0f, 1.0f), "lower bound inclusive");
    CHECK(finite_in(1.0f, -1.0f, 1.0f), "upper bound inclusive");
    CHECK(!finite_in(kNan, -1.0f, 1.0f), "NaN refused");
    CHECK(!finite_in(kInf, -kInf, kInf), "infinity refused even in an infinite range");
    CHECK(!finite_in(-kInf, -kInf, kInf), "minus infinity refused");
}

static void test_gains()
{
    check_range("gain_db", validate_gain_db, -24.0f, 24.0f);
    check_range("output gain_db", validate_output_gain_db,
                OutputProcessor::OUTPUT_GAIN_MIN_DB, OutputProcessor::OUTPUT_GAIN_MAX_DB);
    check_range("test noise", validate_test_noise_dbfs, -80.0f, -30.0f);
}

static InputConfig good_config()
{
    InputConfig cfg;
    cfg.alsa_device = "hw:1,0";
    return cfg;
}

static void test_input_config()
{
    CHECK(validate_input_config(good_config(), false).empty(), "defaults are valid");

    check_range("silence_threshold_dbfs", [](float v) {
        InputConfig cfg = good_config();
        cfg.silence_threshold_dbfs = v;
        return validate_input_config(cfg, false);
    }, -120.0f, 0.0f);

    check_range("track_change_silence_seconds", [](float v) {
        InputConfig cfg = good_config();
        cfg.track_change_silence_seconds = v;
        return validate_input_config(cfg, false);
    }, 0.5f, 5.0f);
}

static std::string one_band(float freq, float q, float gain)
{
    EqBand band;
    band.freq_hz = freq;
    band.q       = q;
    band.gain_db = gain;
    return validate_eq_bands({band}, 48000);
}

static void test_eq_bands()
{
    CHECK(one_band(1000.0f, 0.7f, 3.0f).empty(), "a sensible band is valid");
    CHECK(validate_eq_bands({}, 48000).empty(), "no bands is valid");

    check_range("band gain_db", [](float v) { return one_band(1000.0f, 0.7f, v); }, -12.0f, 12.0f);

    // Frequency: strictly between 0 and the Nyquist frequency.
    CHECK(!one_band(kNan, 0.7f, 0.0f).empty(), "freq NaN");
    CHECK(!one_band(kInf, 0.7f, 0.0f).empty(), "freq inf");
    CHECK(!one_band(-kInf, 0.7f, 0.0f).empty(), "freq -inf");
    CHECK(!one_band(0.0f, 0.7f, 0.0f).empty(), "freq 0");
    CHECK(one_band(std::nextafter(0.0f, 1.0f), 0.7f, 0.0f).empty(), "freq just above 0");
    CHECK(!one_band(24000.0f, 0.7f, 0.0f).empty(), "freq at Nyquist");
    CHECK(one_band(std::nextafter(24000.0f, 0.0f), 0.7f, 0.0f).empty(), "freq just below Nyquist");
    CHECK(!one_band(48000.0f, 0.7f, 0.0f).empty(), "freq above Nyquist");

    // Q: any finite positive value.
    CHECK(!one_band(1000.0f, kNan, 0.0f).empty(), "q NaN");
    CHECK(!one_band(1000.0f, kInf, 0.0f).empty(), "q inf");
    CHECK(!one_band(1000.0f, -kInf, 0.0f).empty(), "q -inf");
    CHECK(!one_band(1000.0f, 0.0f, 0.0f).empty(), "q 0");
    CHECK(!one_band(1000.0f, -0.5f, 0.0f).empty(), "q negative");
    CHECK(one_band(1000.0f, std::nextafter(0.0f, 1.0f), 0.0f).empty(), "q just above 0");

    std::vector<EqBand> seventeen(17);
    CHECK(!validate_eq_bands(seventeen, 48000).empty(), "seventeen bands");
}

static void test_hiss_strength()
{
    CHECK(!validate_hiss_strength(-1).empty(), "missing strength");
    CHECK(validate_hiss_strength(0).empty(), "0");
    CHECK(validate_hiss_strength(100).empty(), "100");
    CHECK(!validate_hiss_strength(101).empty(), "101");
}

int main()
{
    test_finite_in();
    test_gains();
    test_input_config();
    test_eq_bands();
    test_hiss_strength();

    std::printf("%d tests, %d failed\n", g_tests, g_failed);
    return g_failed == 0 ? 0 : 1;
}
