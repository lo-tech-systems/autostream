// =============================================================================
// test_hiss_reducer.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Unit tests for HissReducer (autostream_hiss_reducer.h): bypass, the fixed
// corner response, the detector and control law, attack and release timing,
// stereo linking, the four-block power average and the release dead band,
// clicks, block-size parity, silence and rate independence.
//
// Build (on Linux, from repo root):
//   g++ -std=c++17 -O2 -I core/monitor core/monitor/tests/test_hiss_reducer.cpp
//       -o /tmp/test_hiss_reducer && /tmp/test_hiss_reducer
// =============================================================================

// Header-only, no external dependencies.
#include "autostream_hiss_reducer.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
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

static const double kPi    = 3.14159265358979323846;
static const int    kRates[2] = {44100, 48000};

// ---------------------------------------------------------------------------
// Signals
// ---------------------------------------------------------------------------

using Buf = std::vector<float>;      // interleaved stereo

static double amp_of_rms_db(double db) { return std::pow(10.0, db / 20.0) * std::sqrt(2.0); }
static double rms_of_db(double db)     { return std::pow(10.0, db / 20.0); }

static size_t frames_of(const Buf& b) { return b.size() / 2; }

// A sine at f_hz with the given RMS level, on the channels selected, starting
// at the given phase frame.
static Buf tone(int fs, double f_hz, double rms_db, size_t frames,
                bool left = true, bool right = true, size_t phase0 = 0)
{
    Buf b(frames * 2, 0.0f);
    const double a = amp_of_rms_db(rms_db);
    for (size_t i = 0; i < frames; ++i)
    {
        const float v = static_cast<float>(
            a * std::sin(2.0 * kPi * f_hz * static_cast<double>(i + phase0) / fs));
        if (left)  b[2 * i]     = v;
        if (right) b[2 * i + 1] = v;
    }
    return b;
}

struct Rng
{
    uint32_t s;
    explicit Rng(uint32_t seed) : s(seed ? seed : 1u) {}
    double uniform()    // [-1, 1)
    {
        s ^= s << 13; s ^= s >> 17; s ^= s << 5;
        return static_cast<double>(s) / 2147483648.0 - 1.0;
    }
};

// White noise with the given RMS level (uniform, variance 1/3), independent
// per channel.
static Buf noise(double rms_db, size_t frames, uint32_t seed = 1,
                 bool left = true, bool right = true)
{
    Buf b(frames * 2, 0.0f);
    Rng rl(seed), rr(seed * 2654435761u + 7u);
    const double a = rms_of_db(rms_db) * std::sqrt(3.0);
    for (size_t i = 0; i < frames; ++i)
    {
        const double l = rl.uniform(), r = rr.uniform();
        if (left)  b[2 * i]     = static_cast<float>(a * l);
        if (right) b[2 * i + 1] = static_cast<float>(a * r);
    }
    return b;
}

static Buf silence(size_t frames) { return Buf(frames * 2, 0.0f); }

static void append(Buf& a, const Buf& b) { a.insert(a.end(), b.begin(), b.end()); }

static size_t ms_frames(int fs, double ms)
{
    return static_cast<size_t>(std::llround(ms * 0.001 * fs));
}

// A reducer already configured, with strength set and (by default) switched
// on. set_strength() is applied at once while it is off.
struct Rig
{
    HissReducer h;
    int         fs;
    Rig(int rate, float strength, bool on = true) : fs(rate)
    {
        h.configure(rate);
        h.set_strength(strength);
        h.set_target(on);
    }
};

// Process buf in place in chunks of `chunk` frames; after each chunk call
// probe(frames_done) if given.
static void run(HissReducer& h, Buf& buf, size_t chunk = 4096,
                const std::function<void(size_t)>& probe = nullptr)
{
    const size_t total = frames_of(buf);
    for (size_t at = 0; at < total; at += chunk)
    {
        const size_t n = std::min(chunk, total - at);
        h.process(buf.data() + 2 * at, n);
        if (probe) probe(at + n);
    }
}

// Quadrature amplitude of channel 0 of buf over frames [from, to) at f_hz.
static double amplitude_at(const Buf& b, int fs, double f_hz, size_t from, size_t to)
{
    double sc = 0, ss = 0;
    for (size_t i = from; i < to; ++i)
    {
        const double ph = 2.0 * kPi * f_hz * static_cast<double>(i) / fs;
        sc += b[2 * i] * std::cos(ph);
        ss += b[2 * i] * std::sin(ph);
    }
    return 2.0 * std::sqrt(sc * sc + ss * ss) / static_cast<double>(to - from);
}

static double db_of(double lin) { return 20.0 * std::log10(lin); }

// First-order bilinear low-pass magnitude.
static double bilinear_gain(double f, double fc, int fs)
{
    const double r = std::tan(kPi * f / fs) / std::tan(kPi * fc / fs);
    return 1.0 / std::sqrt(1.0 + r * r);
}

// The law's s for a detector level, as the header defines it.
static double law_s(double e_db, double t_db)
{
    const double x = e_db - t_db;
    double s;
    if (x <= -3.0)     s = 0.0;
    else if (x < 3.0)  s = (x + 3.0) * (x + 3.0) / (12.0 * 24.0);
    else               s = x / 24.0;
    return std::min(1.0, std::max(0.0, s));
}

static double f_min_of(double strength) { return 4000.0 * std::pow(0.25, strength / 100.0); }
static double t_of(double strength)     { return -62.0 + 18.0 * strength / 100.0; }

// Mean of x over a sequence, and the standard deviation.
static double mean_of(const std::vector<double>& v)
{
    double s = 0;
    for (double x : v) s += x;
    return v.empty() ? 0.0 : s / static_cast<double>(v.size());
}
static double sd_of(const std::vector<double>& v)
{
    const double m = mean_of(v);
    double s = 0;
    for (double x : v) s += (x - m) * (x - m);
    return v.empty() ? 0.0 : std::sqrt(s / static_cast<double>(v.size()));
}

// Level and corner statistics on steady input, read at each sub-block over
// the last `tail_ms` of a run.
struct Steady
{
    double e_db = 0;       // mean envelope, dBFS
    double fc_geo = 0;     // geometric mean corner
    double sd_oct = 0;     // standard deviation of log2 corner
};

static Steady measure_steady(int fs, float strength, Buf sig, double tail_ms,
                             float override_fc = 0.0f)
{
    Rig r(fs, strength);
    if (override_fc > 0) r.h.set_control_override(override_fc);
    const size_t total = frames_of(sig);
    const size_t from  = total - ms_frames(fs, tail_ms);
    std::vector<double> e, lf;
    run(r.h, sig, 8, [&](size_t done) {
        if (done > from)
        {
            e.push_back(r.h.envelope_dbfs());
            lf.push_back(std::log2(static_cast<double>(r.h.last_corner_hz())));
        }
    });
    Steady s;
    s.e_db   = mean_of(e);
    s.fc_geo = std::exp2(mean_of(lf));
    s.sd_oct = sd_of(lf);
    return s;
}

// ---------------------------------------------------------------------------
// 1. Off is bit-exact identity; fully open is identity within 1e-6
// ---------------------------------------------------------------------------

static void test_bypass()
{
    for (int fs : kRates)
    {
        Buf in = noise(-30.0, 20000, 3);
        Buf out = in;
        HissReducer h;
        h.configure(fs);
        h.process(out.data(), frames_of(out));
        CHECK(std::memcmp(in.data(), out.data(), in.size() * sizeof(float)) == 0,
              "T1 off, never enabled: bit-exact identity");

        // On and fully open: a loud 6 kHz tone holds s at 1.
        Rig r(fs, 50.0f);
        Buf warm = tone(fs, 6000.0, -15.0, ms_frames(fs, 200));
        run(r.h, warm);
        Buf sig = tone(fs, 6000.0, -15.0, ms_frames(fs, 100), true, true, frames_of(warm));
        Buf dry = sig;
        run(r.h, sig);
        double worst = 0;
        for (size_t i = 0; i < sig.size(); ++i)
            worst = std::max(worst, static_cast<double>(std::fabs(sig[i] - dry[i])));
        CHECK(worst < 1e-6, "T1 fully open is identity within 1e-6");
        CHECK(r.h.last_s() >= 0.9999f, "T1 fully open reads s = 1");

        // Off again and settled: bit-exact once more.
        r.h.set_target(false);
        Buf fade = noise(-40.0, ms_frames(fs, 50), 4);
        run(r.h, fade);
        Buf after = noise(-30.0, 5000, 5);
        Buf want = after;
        run(r.h, after);
        CHECK(std::memcmp(want.data(), after.data(), want.size() * sizeof(float)) == 0,
              "T1 off after disabling: bit-exact identity");
        CHECK(r.h.last_corner_hz() == 0.0f, "T1 off reports corner 0");
    }
}

// ---------------------------------------------------------------------------
// 2. Fixed corner: the bilinear first-order response
// ---------------------------------------------------------------------------

static void test_fixed_corner_response()
{
    for (int fs : kRates)
    {
        for (double fc : {1000.0, 4000.0})
        {
            const double probes[4] = {fc / 16.0, fc, 2.0 * fc, 4.0 * fc};
            for (double f : probes)
            {
                Rig r(fs, 100.0f);                       // f_min = 1 kHz
                r.h.set_control_override(static_cast<float>(fc));
                Buf sig = tone(fs, f, -40.0, ms_frames(fs, 600));
                run(r.h, sig);
                const size_t n = ms_frames(fs, 400);
                const size_t to = frames_of(sig);
                const double got = db_of(amplitude_at(sig, fs, f, to - n, to)
                                         / amp_of_rms_db(-40.0));
                const double want = db_of(bilinear_gain(f, fc, fs));
                char msg[96];
                std::snprintf(msg, sizeof(msg), "T2 fs=%d fc=%.0f f=%.0f got %.2f want %.2f dB",
                              fs, fc, f, got, want);
                CHECK(std::fabs(got - want) < 0.3, msg);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Detector calibration and the control law
// ---------------------------------------------------------------------------

// Mean of |H|^2 over 0 to fs/2: the band-pass's gain on white noise.
static double noise_gain_db(const HissReducer& h, int fs)
{
    const int n = 8192;
    double acc = 0;
    for (int i = 0; i < n; ++i)
    {
        const double g = h.bandpass_gain((i + 0.5) * (fs / 2.0) / n);
        acc += g * g;
    }
    return 10.0 * std::log10(acc / n);
}

static void test_detector_and_law()
{
    for (int fs : kRates)
    {
        const size_t two_s = ms_frames(fs, 2000);

        // A sine in the band reads its RMS.
        Steady st = measure_steady(fs, 100.0f, tone(fs, 6000.0, -30.0, two_s), 500);
        char msg[128];
        std::snprintf(msg, sizeof(msg), "T3 fs=%d sine reads %.2f dBFS, want -30", fs, st.e_db);
        CHECK(std::fabs(st.e_db + 30.0) < 0.5, msg);

        // White noise reads its RMS times the band-pass's noise gain, plus a
        // small offset from the asymmetric follower on the scatter.
        HissReducer probe;
        probe.configure(fs);
        const double ng = noise_gain_db(probe, fs);
        Steady sn = measure_steady(fs, 100.0f, noise(-40.0, two_s, 11), 1000);
        const double offset = sn.e_db - (-40.0 + ng);
        std::printf("    T3 fs=%d noise gain %.2f dB, follower offset on noise %.2f dB\n",
                    fs, ng, offset);
        CHECK(offset > 0.0 && offset < 4.0, "T3 noise offset between 0 and 4 dB");
        CHECK(sn.e_db - (-40.0) > -3.0 && sn.e_db - (-40.0) < 0.5,
              "T3 hiss reads within -3 to +0.5 dB of its broadband RMS");

        // Law: closed, closed, and a computed place on the slope.
        Steady a = measure_steady(fs, 100.0f, noise(-55.0, two_s, 12), 1000);
        CHECK(std::fabs(a.fc_geo / 1000.0 - 1.0) < 0.05, "T3 -55 dBFS noise at Strength 100 closes to 1 kHz");
        Steady b = measure_steady(fs, 0.0f, noise(-70.0, two_s, 13), 1000);
        CHECK(std::fabs(b.fc_geo / 4000.0 - 1.0) < 0.05, "T3 -70 dBFS noise at Strength 0 closes to 4 kHz");
        Steady c = measure_steady(fs, 0.0f, noise(-55.0, two_s, 14), 1000);
        const double want_c = 4000.0 * std::pow(5.0, law_s(c.e_db, t_of(0.0)));
        std::snprintf(msg, sizeof(msg), "T3 fs=%d Strength 0 on -55 dBFS noise: %.0f Hz, law %.0f Hz (E %.2f)",
                      fs, c.fc_geo, want_c, c.e_db);
        CHECK(std::fabs(c.fc_geo / want_c - 1.0) < 0.05, msg);
        std::printf("    T3 fs=%d corner jitter on steady noise %.3f octave\n", fs, c.sd_oct);
        CHECK(c.sd_oct < 0.1, "T3 corner jitter under 0.1 octave");

        // Loud treble opens fully at every Strength.
        for (float k : {0.0f, 25.0f, 50.0f, 100.0f})
        {
            Rig r(fs, k);
            Buf warm = tone(fs, 6000.0, -15.0, ms_frames(fs, 300));
            run(r.h, warm);
            Buf sig = tone(fs, 6000.0, -15.0, ms_frames(fs, 50), true, true, frames_of(warm));
            Buf dry = sig;
            run(r.h, sig);
            double worst = 0;
            for (size_t i = 0; i < sig.size(); ++i)
                worst = std::max(worst, static_cast<double>(std::fabs(sig[i] - dry[i])));
            CHECK(worst < 1e-6, "T3 6 kHz at -15 dBFS gives m = 0 at every Strength");
        }

        // A tone half way up the slope lands at the log midpoint corner.
        const float k = 50.0f;
        Steady mid = measure_steady(fs, k, tone(fs, 6000.0, t_of(k) + 12.0, two_s), 500);
        const double want_mid = std::sqrt(f_min_of(k) * 20000.0);
        std::snprintf(msg, sizeof(msg), "T3 fs=%d tone at T + R/2: %.0f Hz, want %.0f Hz",
                      fs, mid.fc_geo, want_mid);
        CHECK(std::fabs(mid.fc_geo / want_mid - 1.0) < 0.05, msg);
    }
}

// ---------------------------------------------------------------------------
// 4. Attack
// ---------------------------------------------------------------------------

// Silence, then a 6 kHz tone `above_db` over the open point, starting
// `offset` frames into a sub-block. Returns the milliseconds from the first
// tone frame to the end of the sub-block after the one in which the target
// first reaches s = 1 (the corner is interpolated across it), or -1. The
// detector power is a four-sub-block mean, so an onset takes a little longer
// than the follower's own 0.4 ms.
static double open_time_ms(int fs, double above_db, int offset, bool* moved_first)
{
    const float k = 50.0f;
    Rig r(fs, k);
    const size_t lead = ms_frames(fs, 100) / 8 * 8 + static_cast<size_t>(offset);
    Buf sig = silence(lead);
    const double open_pt = t_of(k) + 24.0;
    append(sig, tone(fs, 6000.0, open_pt + above_db, ms_frames(fs, 10)));
    double result = -1.0;
    bool first_seen = false;
    run(r.h, sig, 8, [&](size_t done) {
        if (done <= lead) return;
        if (!first_seen)
        {
            first_seen = true;
            if (moved_first) *moved_first = r.h.last_s() > 0.0f;
        }
        if (result < 0 && r.h.last_s() >= 0.9999f)
            result = (static_cast<double>(done - lead) + 8.0) * 1000.0 / fs;
    });
    return result;
}

static void test_attack()
{
    for (int fs : kRates)
    {
        for (int offset = 0; offset < 8; ++offset)
        {
            bool moved = false;
            const double t10 = open_time_ms(fs, 10.0, offset, &moved);
            const double t1  = open_time_ms(fs, 1.0, offset, nullptr);
            char msg[128];
            std::snprintf(msg, sizeof(msg), "T4 fs=%d offset %d: +10 dB opens in %.3f ms", fs, offset, t10);
            CHECK(t10 > 0 && t10 <= 0.7, msg);
            if (offset <= 5)
                CHECK(moved, "T4 the corner has moved at the first boundary after the onset");
            std::snprintf(msg, sizeof(msg), "T4 fs=%d offset %d: +1 dB opens in %.3f ms", fs, offset, t1);
            CHECK(t1 > 0 && t1 <= 1.5, msg);
            if (offset == 0 || offset == 7)
                std::printf("    T4 fs=%d offset %d: +10 dB %.3f ms, +1 dB %.3f ms\n", fs, offset, t10, t1);
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Release
// ---------------------------------------------------------------------------

static void test_release()
{
    for (int fs : kRates)
    {
        for (float k : {0.0f, 50.0f, 100.0f})
        {
            for (double above : {0.0, 10.0, 20.0})
            {
                Rig r(fs, k);
                const double level = t_of(k) + 24.0 + above;
                Buf sig = tone(fs, 6000.0, level, ms_frames(fs, 200));
                append(sig, silence(ms_frames(fs, 150)));
                const size_t end_tone = ms_frames(fs, 200);
                double t_closed = -1.0;
                run(r.h, sig, 8, [&](size_t done) {
                    if (done > end_tone && t_closed < 0 && r.h.last_s() <= 0.10f)
                        t_closed = static_cast<double>(done - end_tone) * 1000.0 / fs;
                });
                char msg[128];
                std::snprintf(msg, sizeof(msg),
                              "T5 fs=%d Strength %.0f +%.0f dB: closed at %.1f ms (want 45 to 70)",
                              fs, k, above, t_closed);
                CHECK(t_closed >= 45.0 && t_closed <= 70.0, msg);
            }
        }
    }
}

// A tone at the open point, then `dip_db` lower for 200 ms: the envelope
// reading s at the end of the dip, with the tone first held long enough to
// settle at the cap.
static double dip_s(int fs, double dip_db)
{
    const float k = 50.0f;
    Rig r(fs, k);
    const double open_pt = t_of(k) + 24.0;
    Buf sig = tone(fs, 6000.0, open_pt, ms_frames(fs, 300));
    append(sig, tone(fs, 6000.0, open_pt - dip_db, ms_frames(fs, 200), true, true, frames_of(sig)));
    run(r.h, sig, 8);
    return r.h.last_s();
}

static void test_dead_band()
{
    for (int fs : kRates)
    {
        char msg[128];

        // Dips under 6 dB are held: the corner stays fully open.
        for (double dip : {2.0, 4.0, 5.0})
        {
            const double s = dip_s(fs, dip);
            std::snprintf(msg, sizeof(msg), "T5b fs=%d a %.0f dB dip leaves s at %.4f (want 1)", fs, dip, s);
            CHECK(s >= 0.999, msg);
        }

        // A deeper dip releases, but only to within the dead band of the
        // new level: at -12 dB the follower rests 6 dB down, s = 18 / 24.
        const double deep = dip_s(fs, 12.0);
        std::snprintf(msg, sizeof(msg), "T5b fs=%d a 12 dB dip releases to s %.3f (want 0.75)", fs, deep);
        CHECK(std::fabs(deep - 0.75) < 0.03, msg);

        // And a dip well past the dead band closes right down.
        CHECK(dip_s(fs, 40.0) < 0.05, "T5b a 40 dB dip closes the filter");

        // A shallow dip is held however long it lasts.
        const double shallow = dip_s(fs, 3.0);
        CHECK(shallow >= 0.999, "T5b a 3 dB dip never moves the corner");
    }
}

// ---------------------------------------------------------------------------
// 5c. Detector power is the mean of four sub-blocks
// ---------------------------------------------------------------------------

static void test_power_average()
{
    for (int fs : kRates)
    {
        const float k = 50.0f;
        const double level = t_of(k) + 12.0;                // mid-slope

        // A steady tone, and the same mean power delivered as one loud
        // sub-block in four (6 dB up, three silent): after the average
        // they read alike and the envelope barely ripples.
        auto read = [&](bool gated, double* ripple_db) {
            Rig r(fs, k);
            const double a = amp_of_rms_db(level + (gated ? 6.0206 : 0.0));
            const size_t n = ms_frames(fs, 600) / 32 * 32;
            Buf sig(n * 2, 0.0f);
            for (size_t i = 0; i < n; ++i)
            {
                if (gated && (i % 32) >= 8)
                    continue;
                const float v = static_cast<float>(
                    a * std::sin(2.0 * kPi * 6000.0 * static_cast<double>(i) / fs));
                sig[2 * i] = sig[2 * i + 1] = v;
            }
            double lo = 1e9, hi = -1e9, sum = 0;
            int cnt = 0;
            run(r.h, sig, 8, [&](size_t done) {
                if (done > n - ms_frames(fs, 200))
                {
                    const double e = r.h.envelope_dbfs();
                    lo = std::min(lo, e); hi = std::max(hi, e); sum += e; ++cnt;
                }
            });
            *ripple_db = hi - lo;
            return sum / cnt;
        };
        double r_steady = 0, r_gated = 0;
        const double e_steady = read(false, &r_steady);
        const double e_gated  = read(true, &r_gated);
        char msg[128];
        std::snprintf(msg, sizeof(msg), "T5c fs=%d gated ripple %.2f dB (steady %.2f)", fs, r_gated, r_steady);
        std::printf("    %s; levels %.2f vs %.2f dBFS\n", msg, e_gated, e_steady);
        CHECK(r_gated < 1.0, msg);
        // (The gated burst spreads in frequency, so the band-pass sees a
        // little less of it; the point is that it reads near the steady one.)
        CHECK(std::fabs(e_gated - e_steady) < 1.5, "T5c equal mean power reads about the same level");

        // The average also delays the very first reading: after one
        // sub-block of a loud tone the envelope has seen a quarter of it.
        Rig fast(fs, k);
        Buf burst = tone(fs, 6000.0, level, 64);
        double e8 = 0, e32 = 0;
        run(fast.h, burst, 8, [&](size_t done) {
            if (done == 8)  e8 = fast.h.envelope_dbfs();
            if (done == 32) e32 = fast.h.envelope_dbfs();
        });
        CHECK(e32 > e8 + 3.0, "T5c the average builds over four sub-blocks");

        // reset() empties the average as well as the follower.
        Rig a(fs, k), b(fs, k);
        Buf loud = tone(fs, 6000.0, level, ms_frames(fs, 50));
        run(a.h, loud);
        a.h.reset();
        Buf quiet = silence(ms_frames(fs, 20));
        Buf quiet2 = quiet;
        run(a.h, quiet);
        run(b.h, quiet2);
        CHECK(a.h.envelope_dbfs() == b.h.envelope_dbfs(), "T5c reset clears the power average");
    }
}

// ---------------------------------------------------------------------------
// 6. The threshold sees the post-gain signal
// ---------------------------------------------------------------------------

static void test_gain_reference()
{
    for (int fs : kRates)
    {
        const float k = 50.0f;
        const size_t two_s = ms_frames(fs, 2000);
        // Find the level at which the detector reads T - 3 dB, then raise it
        // by 10 dB as a gain stage ahead of the reducer would.
        Steady probe = measure_steady(fs, k, noise(-60.0, two_s, 21), 1000);
        const double lvl = -60.0 + (t_of(k) - 3.0 - probe.e_db);
        Steady quiet = measure_steady(fs, k, noise(lvl, two_s, 21), 1000);
        CHECK(std::fabs(quiet.fc_geo / f_min_of(k) - 1.0) < 0.03,
              "T6 hiss 3 dB under T at 0 dB gain leaves the filter closed");
        Steady loud = measure_steady(fs, k, noise(lvl + 10.0, two_s, 21), 1000);
        const double want = f_min_of(k) * std::pow(20000.0 / f_min_of(k), law_s(loud.e_db, t_of(k)));
        char msg[128];
        std::snprintf(msg, sizeof(msg), "T6 fs=%d +10 dB gain: %.0f Hz, law %.0f Hz", fs, loud.fc_geo, want);
        CHECK(loud.fc_geo > f_min_of(k) * 1.5, "T6 +10 dB gain opens the filter part way");
        CHECK(std::fabs(loud.fc_geo / want - 1.0) < 0.05, msg);
    }
}

// ---------------------------------------------------------------------------
// 7. Stereo link
// ---------------------------------------------------------------------------

static void test_stereo_link()
{
    for (int fs : kRates)
    {
        // Treble on L only opens both channels: R's noise passes untouched.
        {
            Rig r(fs, 50.0f);
            Buf sig = noise(-55.0, ms_frames(fs, 400), 31, false, true);
            Buf t = tone(fs, 6000.0, -15.0, ms_frames(fs, 400), true, false);
            for (size_t i = 0; i < sig.size(); i += 2) sig[i] = t[i];
            Buf dry = sig;
            run(r.h, sig);
            double worst = 0;
            for (size_t i = ms_frames(fs, 200); i < frames_of(sig); ++i)
                worst = std::max(worst, static_cast<double>(std::fabs(sig[2 * i + 1] - dry[2 * i + 1])));
            CHECK(worst < 1e-6, "T7 treble on L alone leaves R unfiltered");
        }
        // The same hiss on either channel is reduced identically.
        {
            Rig a(fs, 100.0f), b(fs, 100.0f);
            Buf n  = noise(-55.0, ms_frames(fs, 500), 32, true, false);
            Buf na = n, nb(n.size(), 0.0f);
            for (size_t i = 0; i < n.size(); i += 2) nb[i + 1] = n[i];
            run(a.h, na);
            run(b.h, nb);
            bool same = true;
            for (size_t i = 0; i < n.size(); i += 2)
                if (na[i] != nb[i + 1]) same = false;
            CHECK(same, "T7 hiss on L or on R is reduced identically");
            CHECK(a.h.last_corner_hz() == b.h.last_corner_hz(), "T7 both channels see one corner");
        }
    }
}

// ---------------------------------------------------------------------------
// 8. No clicks
// ---------------------------------------------------------------------------

static double max_step(const Buf& b, size_t from, size_t to)
{
    double m = 0;
    for (size_t i = from + 1; i < to; ++i)
        for (int c = 0; c < 2; ++c)
            m = std::max(m, static_cast<double>(std::fabs(b[2 * i + c] - b[2 * (i - 1) + c])));
    return m;
}

static void test_no_clicks()
{
    for (int fs : kRates)
    {
        const double own_step = amp_of_rms_db(-20.0) * 2.0 * kPi * 1000.0 / fs;

        HissReducer h;
        h.configure(fs);
        h.set_strength(100.0f);
        Buf sig = tone(fs, 1000.0, -20.0, ms_frames(fs, 900));
        Buf dry = sig;
        const size_t on_at = ms_frames(fs, 200), off_at = ms_frames(fs, 500);
        h.process(sig.data(), on_at);
        h.set_target(true);
        h.process(sig.data() + 2 * on_at, off_at - on_at);
        h.set_target(false);
        h.process(sig.data() + 2 * off_at, frames_of(sig) - off_at);
        CHECK(max_step(sig, 0, frames_of(sig)) <= own_step * 1.02,
              "T8 enabling and disabling mid-tone makes no step beyond the tone's own");
        double worst = 0;
        for (size_t i = off_at + ms_frames(fs, 25); i < frames_of(sig); ++i)
            worst = std::max(worst, static_cast<double>(std::fabs(sig[2 * i] - dry[2 * i])));
        CHECK(worst < 1e-4, "T8 output matches dry 25 ms after disabling");

        // A Strength jump 0 to 100 glides rather than steps.
        const double quiet_step = amp_of_rms_db(-60.0) * 2.0 * kPi * 1000.0 / fs;
        Rig r(fs, 0.0f);
        Buf warm = tone(fs, 1000.0, -60.0, ms_frames(fs, 300));
        run(r.h, warm);
        r.h.set_strength(100.0f);
        Buf more = tone(fs, 1000.0, -60.0, ms_frames(fs, 400), true, true, frames_of(warm));
        const double lo = std::log2(1000.0), hi = std::log2(4000.0);
        double t90 = -1.0;
        run(r.h, more, 8, [&](size_t done) {
            const double pos = (std::log2(r.h.last_corner_hz()) - lo) / (hi - lo);
            if (t90 < 0 && pos <= 0.10)
                t90 = static_cast<double>(done) * 1000.0 / fs;
        });
        char msg[96];
        std::snprintf(msg, sizeof(msg), "T8 fs=%d Strength jump covers 90%% in %.1f ms (want 60 to 150)", fs, t90);
        CHECK(t90 >= 60.0 && t90 <= 150.0, msg);
        CHECK(max_step(more, 0, frames_of(more)) <= quiet_step * 1.02,
              "T8 a Strength jump makes no step beyond the tone's own");
    }
}

// ---------------------------------------------------------------------------
// 9. Block-size parity
// ---------------------------------------------------------------------------

static void test_block_parity()
{
    for (int fs : kRates)
    {
        Buf sig = noise(-50.0, ms_frames(fs, 300), 41);
        append(sig, tone(fs, 6000.0, -25.0, ms_frames(fs, 200)));
        append(sig, noise(-60.0, ms_frames(fs, 300), 42));
        append(sig, tone(fs, 1500.0, -10.0, ms_frames(fs, 200)));

        Rig a(fs, 70.0f), b(fs, 70.0f);
        Buf ya = sig, yb = sig;
        run(b.h, yb, 4096);

        const size_t sizes[] = {512, 1037, 4093, 777, 2049, 515, 3001, 1999};
        size_t at = 0, i = 0;
        const size_t total = frames_of(ya);
        while (at < total)
        {
            const size_t n = std::min(sizes[i++ % 8], total - at);
            a.h.process(ya.data() + 2 * at, n);
            at += n;
        }
        double worst = 0;
        for (size_t j = 0; j < ya.size(); ++j)
            worst = std::max(worst, static_cast<double>(std::fabs(ya[j] - yb[j])));
        CHECK(worst < 1e-6, "T9 varied chunk sizes match 4096-frame slices");
    }
}

// ---------------------------------------------------------------------------
// 10. Silence after a burst
// ---------------------------------------------------------------------------

static void test_silence()
{
    for (int fs : kRates)
    {
        Rig r(fs, 50.0f);
        Buf sig = noise(-30.0, ms_frames(fs, 500), 51);
        append(sig, tone(fs, 6000.0, -20.0, ms_frames(fs, 300)));
        append(sig, silence(ms_frames(fs, 2000)));
        run(r.h, sig);
        double worst = 0;
        bool finite = true;
        const size_t tail = frames_of(sig) - ms_frames(fs, 100);
        for (size_t i = tail; i < frames_of(sig); ++i)
            for (int c = 0; c < 2; ++c)
            {
                const float v = sig[2 * i + c];
                if (!std::isfinite(v)) finite = false;
                worst = std::max(worst, static_cast<double>(std::fabs(v)));
            }
        CHECK(finite, "T10 output stays finite through digital silence");
        CHECK(worst < 1e-30, "T10 output is zero in digital silence");
        CHECK(std::fabs(r.h.envelope_dbfs() + 140.0f) < 0.01f, "T10 envelope sits at the -140 dBFS floor");
        CHECK(std::fabs(r.h.last_corner_hz() / r.h.f_min_hz() - 1.0f) < 0.001f,
              "T10 corner closed to f_min after silence");
    }
}

// ---------------------------------------------------------------------------
// 11. Rate independence
// ---------------------------------------------------------------------------

// The frequency at which the band-pass is 3 dB under its peak, on either side.
static double bp_edge(const HissReducer& h, bool upper)
{
    const double target = 1.0 / std::sqrt(2.0);
    double lo = upper ? 6000.0 : 100.0, hi = upper ? 20000.0 : 6000.0;
    for (int i = 0; i < 60; ++i)
    {
        const double mid = 0.5 * (lo + hi);
        const double g = h.bandpass_gain(mid);
        if (upper) { if (g > target) lo = mid; else hi = mid; }
        else       { if (g > target) hi = mid; else lo = mid; }
    }
    return 0.5 * (lo + hi);
}

static double tau_ms(double coeff, int fs)
{
    return -(8.0 / fs) / std::log(1.0 - coeff) * 1000.0;
}

static void test_rate_independence()
{
    HissReducer a, b;
    a.configure(44100);
    b.configure(48000);
    CHECK(std::fabs(bp_edge(a, false) / bp_edge(b, false) - 1.0) < 0.02, "T11 band lower edge agrees across rates");
    CHECK(std::fabs(bp_edge(a, true) / bp_edge(b, true) - 1.0) < 0.03, "T11 band upper edge agrees across rates (bilinear warp)");
    CHECK(std::fabs(bp_edge(b, false) - 2900.0) < 200.0 && std::fabs(bp_edge(b, true) - 11000.0) < 500.0,
          "T11 band edges near 2.9 and 11 kHz (2.8 and 12.8 before the bilinear warp)");
    CHECK(std::fabs(tau_ms(a.attack_coeff(), 44100) / tau_ms(b.attack_coeff(), 48000) - 1.0) < 0.02,
          "T11 attack time constant agrees across rates");
    CHECK(std::fabs(tau_ms(a.release_coeff(), 44100) / tau_ms(b.release_coeff(), 48000) - 1.0) < 0.02,
          "T11 release time constant agrees across rates");
    CHECK(std::fabs(tau_ms(b.attack_coeff(), 48000) - 0.4) < 0.002, "T11 attack tau 0.4 ms");
    CHECK(std::fabs(tau_ms(b.release_coeff(), 48000) - 12.5) < 0.02, "T11 release tau 12.5 ms");

    // The measured release agrees in milliseconds (test 5's measurement).
    double t[2];
    for (int idx = 0; idx < 2; ++idx)
    {
        const int fs = kRates[idx];
        Rig r(fs, 50.0f);
        Buf sig = tone(fs, 6000.0, t_of(50.0) + 34.0, ms_frames(fs, 200));
        append(sig, silence(ms_frames(fs, 150)));
        const size_t end_tone = ms_frames(fs, 200);
        t[idx] = -1.0;
        run(r.h, sig, 8, [&](size_t done) {
            if (done > end_tone && t[idx] < 0 && r.h.last_s() <= 0.10f)
                t[idx] = static_cast<double>(done - end_tone) * 1000.0 / fs;
        });
    }
    CHECK(std::fabs(t[0] / t[1] - 1.0) < 0.02, "T11 measured release agrees in ms across rates");

    // Fixed corner in Hz: -3 dB at the corner at both rates.
    for (int fs : kRates)
    {
        for (double fc : {1000.0, 4000.0})
        {
            Rig r(fs, 100.0f);
            r.h.set_control_override(static_cast<float>(fc));
            Buf sig = tone(fs, fc, -40.0, ms_frames(fs, 600));
            run(r.h, sig);
            const size_t to = frames_of(sig), n = ms_frames(fs, 400);
            const double g = db_of(amplitude_at(sig, fs, fc, to - n, to) / amp_of_rms_db(-40.0));
            CHECK(std::fabs(g + 3.01) < 0.1, "T11 corner is -3 dB at fc at both rates");
        }
    }

    // 32 and 96 kHz: constants come from fs, never from 48 kHz.
    for (int fs : {32000, 96000})
    {
        HissReducer h;
        h.configure(fs);
        const double sub = 8.0 / fs;
        CHECK(std::fabs(h.attack_coeff() - (1.0 - std::exp(-sub / 0.0004))) < 1e-6, "T11 attack coefficient from fs");
        CHECK(std::fabs(h.release_coeff() - (1.0 - std::exp(-sub / 0.0125))) < 1e-6, "T11 release coefficient from fs");
        CHECK(std::fabs(h.corner_clamp_hz() - 0.4 * fs) < 1.0, "T11 corner clamp from fs");
        CHECK(std::fabs(h.bandpass_gain(6000.0) - 1.0) < 1e-3, "T11 band-pass peaks at 6 kHz at this rate");
        h.set_strength(60.0f);
        h.set_target(true);
        Buf s = noise(-40.0, ms_frames(fs, 300), 61);
        run(h, s);
        bool finite = true;
        for (float v : s) if (!std::isfinite(v)) finite = false;
        CHECK(finite, "T11 processing stays finite at this rate");
    }

    // Configuring twice at one rate changes nothing; a new rate resets.
    Rig r(48000, 50.0f);
    Buf s = tone(48000, 6000.0, -20.0, 4800);
    run(r.h, s);
    const float env = r.h.envelope_dbfs();
    r.h.configure(48000);
    CHECK(r.h.envelope_dbfs() == env, "T11 configure at the same rate changes nothing");
    r.h.configure(44100);
    CHECK(r.h.envelope_dbfs() < -139.0f, "T11 a new rate resets the state");
}

// ---------------------------------------------------------------------------

int main()
{
    test_bypass();
    test_fixed_corner_response();
    test_detector_and_law();
    test_attack();
    test_release();
    test_dead_band();
    test_power_average();
    test_gain_reference();
    test_stereo_link();
    test_no_clicks();
    test_block_parity();
    test_silence();
    test_rate_independence();

    if (g_failed == 0)
    {
        std::printf("OK  %d/%d tests passed\n", g_tests, g_tests);
        return 0;
    }
    std::fprintf(stderr, "FAIL %d/%d tests failed\n", g_failed, g_tests);
    return 1;
}
