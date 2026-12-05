// =============================================================================
// hiss_wav.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Offline hiss reduction: runs a stereo WAV through HissReducer exactly as the
// monitor does and writes the result, so the effect can be listened to and
// measured without a running appliance.
//
//   g++ -O2 -I core/monitor -o hiss_wav core/monitor/tools/hiss_wav.cpp
//   hiss_wav in.wav out.wav [--strength 0..100] [--gain-db dB]
//            [--diff diff.wav] [--csv corner.csv] [--corner Hz]
//
// Reads 16-bit PCM or 32-bit float stereo; writes 32-bit float stereo.
// --gain-db is applied before the reducer, as the input's Gain is. --diff
// writes dry minus wet. --csv writes the corner after each 8-frame sub-block.
// --corner pins the corner (a test hook) to measure the filter alone.
// =============================================================================

#include "autostream_hiss_reducer.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

static bool read_wav(const char* path, std::vector<float>& out, uint32_t& rate)
{
    FILE* f = std::fopen(path, "rb");
    if (!f)
        return false;
    std::vector<uint8_t> d;
    uint8_t buf[65536];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0)
        d.insert(d.end(), buf, buf + n);
    std::fclose(f);
    if (d.size() < 12 || std::memcmp(d.data(), "RIFF", 4) || std::memcmp(d.data() + 8, "WAVE", 4))
        return false;
    uint16_t fmt = 0, ch = 0, bits = 0;
    size_t pos = 12;
    while (pos + 8 <= d.size())
    {
        uint32_t len;
        std::memcpy(&len, &d[pos + 4], 4);
        const uint8_t* body = &d[pos + 8];
        if (pos + 8 + len > d.size())
            len = static_cast<uint32_t>(d.size() - pos - 8);
        if (!std::memcmp(&d[pos], "fmt ", 4) && len >= 16)
        {
            std::memcpy(&fmt, body, 2);
            std::memcpy(&ch, body + 2, 2);
            std::memcpy(&rate, body + 4, 4);
            std::memcpy(&bits, body + 14, 2);
        }
        else if (!std::memcmp(&d[pos], "data", 4))
        {
            if (ch != 2 || !((fmt == 1 && bits == 16) || (fmt == 3 && bits == 32)))
                return false;
            const size_t count = len / (bits / 8);
            out.resize(count);
            for (size_t i = 0; i < count; ++i)
            {
                if (bits == 16)
                {
                    int16_t s;
                    std::memcpy(&s, body + 2 * i, 2);
                    out[i] = static_cast<float>(s) / 32768.0f;
                }
                else
                {
                    std::memcpy(&out[i], body + 4 * i, 4);
                }
            }
            return true;
        }
        pos += 8 + len + (len & 1);
    }
    return false;
}

static bool write_wav(const char* path, const std::vector<float>& s, uint32_t rate)
{
    FILE* f = std::fopen(path, "wb");
    if (!f)
        return false;
    const uint32_t bytes = static_cast<uint32_t>(s.size() * 4);
    const uint32_t riff = 36 + bytes, fmt_len = 16, byte_rate = rate * 8;
    const uint16_t fmt = 3, ch = 2, align = 8, bits = 32;
    std::fwrite("RIFF", 1, 4, f);
    std::fwrite(&riff, 4, 1, f);
    std::fwrite("WAVEfmt ", 1, 8, f);
    std::fwrite(&fmt_len, 4, 1, f);
    std::fwrite(&fmt, 2, 1, f);
    std::fwrite(&ch, 2, 1, f);
    std::fwrite(&rate, 4, 1, f);
    std::fwrite(&byte_rate, 4, 1, f);
    std::fwrite(&align, 2, 1, f);
    std::fwrite(&bits, 2, 1, f);
    std::fwrite("data", 1, 4, f);
    std::fwrite(&bytes, 4, 1, f);
    std::fwrite(s.data(), 4, s.size(), f);
    return std::fclose(f) == 0;
}

int main(int argc, char** argv)
{
    if (argc < 3)
    {
        std::fprintf(stderr, "usage: %s in.wav out.wav [--strength N] [--gain-db dB] "
                             "[--diff f.wav] [--csv f.csv] [--corner Hz]\n", argv[0]);
        return 2;
    }
    float strength = 50.0f, gain_db = 0.0f, corner = 0.0f;
    const char *diff_path = nullptr, *csv_path = nullptr;
    for (int i = 3; i + 1 < argc; i += 2)
    {
        const std::string a = argv[i];
        if (a == "--strength")      strength = static_cast<float>(std::atof(argv[i + 1]));
        else if (a == "--gain-db")  gain_db = static_cast<float>(std::atof(argv[i + 1]));
        else if (a == "--corner")   corner = static_cast<float>(std::atof(argv[i + 1]));
        else if (a == "--diff")     diff_path = argv[i + 1];
        else if (a == "--csv")      csv_path = argv[i + 1];
        else { std::fprintf(stderr, "unknown option %s\n", a.c_str()); return 2; }
    }

    std::vector<float> dry;
    uint32_t rate = 0;
    if (!read_wav(argv[1], dry, rate))
    {
        std::fprintf(stderr, "cannot read %s as 16-bit PCM or 32-bit float stereo\n", argv[1]);
        return 1;
    }
    const float gain = std::pow(10.0f, gain_db / 20.0f);
    for (float& v : dry)
        v *= gain;

    HissReducer h;
    h.configure(static_cast<int>(rate));
    h.set_strength(strength);
    h.set_target(true);
    if (corner > 0.0f)
        h.set_control_override(corner);

    FILE* csv = csv_path ? std::fopen(csv_path, "w") : nullptr;
    if (csv)
        std::fprintf(csv, "time_s,corner_hz\n");
    std::vector<float> wet = dry;
    const size_t frames = wet.size() / 2;
    for (size_t at = 0; at < frames; at += 8)
    {
        const size_t n = frames - at < 8 ? frames - at : 8;
        h.process(&wet[2 * at], n);
        if (csv)
            std::fprintf(csv, "%.6f,%.1f\n", static_cast<double>(at + n) / rate, h.last_corner_hz());
    }
    if (csv)
        std::fclose(csv);

    if (!write_wav(argv[2], wet, rate))
        return 1;
    if (diff_path)
    {
        std::vector<float> diff(dry.size());
        for (size_t i = 0; i < dry.size(); ++i)
            diff[i] = dry[i] - wet[i];
        if (!write_wav(diff_path, diff, rate))
            return 1;
    }
    return 0;
}
