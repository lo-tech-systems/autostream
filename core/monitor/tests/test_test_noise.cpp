// =============================================================================
// test_test_noise.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Unit tests for TestNoise (autostream_test_noise.h): level, spectral tilt,
// independence of the two channels, exact bypass when off, and clean fades.
//
// Build (on Linux, from repo root):
//   g++ -std=c++17 -O2 -I core/monitor core/monitor/tests/test_test_noise.cpp
//       -o /tmp/test_test_noise && /tmp/test_test_noise
// =============================================================================

// Header-only, no external dependencies.
#include "autostream_test_noise.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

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

static const double kPi = 3.14159265358979323846;
static const int kRates[] = {32000, 44100, 48000, 96000};

using Buf = std::vector<float>;      // interleaved stereo

static double db_of_power(double p) { return 10.0 * std::log10(p); }

// Zeros of the given length, run through the noise.
static Buf render(TestNoise& n, size_t frames, size_t chunk = 4096)
{
    Buf b(frames * 2, 0.0f);
    for (size_t at = 0; at < frames; at += chunk)
        n.process(b.data() + 2 * at, std::min(chunk, frames - at));
    return b;
}

// Mean square of one channel over frames [from, to).
static double mean_square(const Buf& b, int ch, size_t from, size_t to)
{
    double s = 0;
    for (size_t i = from; i < to; ++i)
    {
        const double v = b[2 * i + ch];
        s += v * v;
    }
    return s / static_cast<double>(to - from);
}

// Mean power of one channel across n_bins frequencies between lo and hi,
// by Goertzel over the whole segment.
static double band_power(const Buf& b, int ch, int fs, double lo, double hi,
                         size_t from, size_t to, int n_bins = 400)
{
    double total = 0;
    for (int k = 0; k < n_bins; ++k)
    {
        const double f = lo + (hi - lo) * (k + 0.5) / n_bins;
        const double w = 2.0 * kPi * f / fs;
        const double c = 2.0 * std::cos(w);
        double s1 = 0, s2 = 0;
        for (size_t i = from; i < to; ++i)
        {
            const double s0 = b[2 * i + ch] + c * s1 - s2;
            s2 = s1;
            s1 = s0;
        }
        total += s1 * s1 + s2 * s2 - c * s1 * s2;
    }
    return total / n_bins / static_cast<double>(to - from);
}

// The shelf's gain, 2 - a / (1 - (1 - a) z^-1), at f_hz.
static double shelf_gain(double f_hz, int fs)
{
    const double a = 1.0 - std::exp(-2.0 * kPi * 4000.0 / fs);
    const double w = 2.0 * kPi * f_hz / fs;
    const double dr = 1.0 - (1.0 - a) * std::cos(w), di = (1.0 - a) * std::sin(w);
    const double d2 = dr * dr + di * di;
    const double lr = a * dr / d2, li = a * di / d2;
    const double re = 2.0 - lr, im = li;
    return std::sqrt(re * re + im * im);
}

static void test_level()
{
    for (int fs : kRates)
    {
        for (float level : {-80.0f, -60.0f, -50.0f, -30.0f})
        {
            TestNoise n;
            n.configure(fs);
            n.set_target(true, level);
            Buf b = render(n, static_cast<size_t>(fs) * 4);
            const size_t from = static_cast<size_t>(fs) / 10, to = b.size() / 2;
            for (int ch = 0; ch < 2; ++ch)
            {
                const double got = db_of_power(mean_square(b, ch, from, to));
                char msg[96];
                std::snprintf(msg, sizeof(msg), "fs=%d level=%.0f ch=%d RMS %.2f dBFS", fs, level, ch, got);
                CHECK(std::fabs(got - level) < 0.5, msg);
            }
        }
    }
}

static void test_tilt()
{
    for (int fs : {44100, 48000})
    {
        TestNoise n;
        n.configure(fs);
        n.set_target(true, -50.0f);
        Buf b = render(n, static_cast<size_t>(fs) * 3);
        const size_t from = static_cast<size_t>(fs) / 10, to = b.size() / 2;
        const double lo = band_power(b, 0, fs, 200.0, 800.0, from, to);
        const double hi = band_power(b, 0, fs, 12000.0, 20000.0, from, to);
        const double got = db_of_power(hi / lo);
        const double want = 20.0 * std::log10(shelf_gain(16000.0, fs) / shelf_gain(500.0, fs));
        char msg[96];
        std::snprintf(msg, sizeof(msg), "fs=%d tilt %.2f dB, shelf says %.2f dB", fs, got, want);
        CHECK(std::fabs(got - want) < 0.6, msg);
        CHECK(got > 3.0, "treble sits well above the bass");
    }
}

static void test_channels_independent()
{
    for (int fs : {44100, 48000})
    {
        TestNoise n;
        n.configure(fs);
        n.set_target(true, -40.0f);
        Buf b = render(n, static_cast<size_t>(fs) * 4);
        double lr = 0, ll = 0, rr = 0;
        for (size_t i = 0; i < b.size() / 2; ++i)
        {
            lr += static_cast<double>(b[2 * i]) * b[2 * i + 1];
            ll += static_cast<double>(b[2 * i]) * b[2 * i];
            rr += static_cast<double>(b[2 * i + 1]) * b[2 * i + 1];
        }
        const double corr = lr / std::sqrt(ll * rr);
        CHECK(std::fabs(corr) < 0.01, "left and right are uncorrelated");
    }
}

static void test_off_is_identity()
{
    for (int fs : {44100, 48000})
    {
        Buf in(20000, 0.0f);
        for (size_t i = 0; i < in.size(); ++i)
            in[i] = static_cast<float>(std::sin(0.01 * static_cast<double>(i)) * 0.3);

        TestNoise n;
        n.configure(fs);
        Buf a = in;
        n.process(a.data(), a.size() / 2);
        CHECK(std::memcmp(a.data(), in.data(), in.size() * sizeof(float)) == 0,
              "never enabled: bit-exact identity");

        n.set_target(true, -50.0f);
        render(n, static_cast<size_t>(fs) / 2);
        n.set_target(false, -50.0f);
        render(n, static_cast<size_t>(fs) / 10);      // past the 20 ms fade
        Buf b = in;
        n.process(b.data(), b.size() / 2);
        CHECK(std::memcmp(b.data(), in.data(), in.size() * sizeof(float)) == 0,
              "after switching off: bit-exact identity");
    }
}

static void test_fades_are_clean()
{
    for (int fs : {44100, 48000})
    {
        // The largest sample-to-sample step the noise makes at full level.
        TestNoise ref;
        ref.configure(fs);
        ref.set_target(true, -40.0f);
        Buf steady = render(ref, static_cast<size_t>(fs) * 2);
        double steady_step = 0;
        for (size_t i = static_cast<size_t>(fs) / 10 + 1; i < steady.size() / 2; ++i)
            steady_step = std::max(steady_step, static_cast<double>(
                std::fabs(steady[2 * i] - steady[2 * (i - 1)])));

        // Fading in, and fading out, never steps further than that.
        TestNoise n;
        n.configure(fs);
        n.set_target(true, -40.0f);
        Buf in = render(n, static_cast<size_t>(fs) / 20);
        n.set_target(false, -40.0f);
        Buf out = render(n, static_cast<size_t>(fs) / 20);
        double worst = 0;
        for (const Buf* b : {&in, &out})
            for (size_t i = 1; i < b->size() / 2; ++i)
                worst = std::max(worst, static_cast<double>(
                    std::fabs((*b)[2 * i] - (*b)[2 * (i - 1)])));
        CHECK(worst <= steady_step, "fade in and out make no step beyond the noise's own");

        // And it does ramp: the first millisecond is far quieter than steady.
        const size_t ms = static_cast<size_t>(fs) / 1000;
        CHECK(mean_square(in, 0, 0, ms) < 0.01 * mean_square(steady, 0, steady.size() / 4, steady.size() / 2 - 1),
              "fade in starts from silence");
    }
}

int main()
{
    test_level();
    test_tilt();
    test_channels_independent();
    test_off_is_identity();
    test_fades_are_clean();

    if (g_failed == 0)
    {
        std::printf("OK  %d/%d tests passed\n", g_tests, g_tests);
        return 0;
    }
    std::fprintf(stderr, "FAIL %d/%d tests failed\n", g_failed, g_tests);
    return 1;
}
