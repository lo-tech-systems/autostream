// =============================================================================
// test_published.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Published<T>: a reader sees the initial value once, then each new value
// once; a read never returns a torn value. The stress case runs a writer and
// a reader flat out, with a checksum in every value; run under --tsan as well.
// =============================================================================

#include "autostream_published.h"

#include <atomic>
#include <cstdio>
#include <thread>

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

struct Timing
{
    float    silence_seconds;
    float    track_change_seconds;
    int32_t  minimum_playback_seconds;
    uint8_t  flag;   // an odd size, so the last word is partial
};

struct Checked
{
    uint64_t a;
    uint64_t b;
    uint64_t c;
    uint64_t sum;   // a + b + c: a torn read breaks it
};

static void test_single_thread()
{
    Published<Timing> p(Timing{30.0f, 1.25f, 30, 1});
    uint32_t seen = 0;
    Timing t{};
    CHECK(p.read_if_changed(t, seen), "single: the initial value is read once");
    CHECK(t.silence_seconds == 30.0f && t.minimum_playback_seconds == 30 && t.flag == 1,
          "single: initial value whole");
    CHECK(!p.read_if_changed(t, seen), "single: nothing new");

    p.write(Timing{10.0f, 2.0f, 5, 0});
    CHECK(p.read_if_changed(t, seen), "single: a new value is seen");
    CHECK(t.silence_seconds == 10.0f && t.track_change_seconds == 2.0f
          && t.minimum_playback_seconds == 5 && t.flag == 0, "single: new value whole");
    CHECK(!p.read_if_changed(t, seen), "single: and only once");

    p.write(Timing{1.0f, 1.0f, 1, 1});
    p.write(Timing{2.0f, 2.0f, 2, 1});
    CHECK(p.read_if_changed(t, seen) && t.minimum_playback_seconds == 2,
          "single: two writes between reads give the latest");

    Published<Timing> defaulted;
    uint32_t seen2 = 0;
    CHECK(defaulted.read_if_changed(t, seen2) && t.minimum_playback_seconds == 0,
          "single: default-constructed publishes T{}");
}

static void test_stress()
{
    Published<Checked> p(Checked{0, 0, 0, 0});
    std::atomic<bool> stop{false};
    const uint64_t kWrites = 200000;

    std::thread writer([&]
    {
        for (uint64_t i = 1; i <= kWrites; ++i)
        {
            Checked v{i, i * 3, i ^ 0x5555, 0};
            v.sum = v.a + v.b + v.c;
            p.write(v);
        }
        stop.store(true, std::memory_order_release);
    });

    uint32_t seen = 0;
    uint64_t reads = 0, torn = 0, last = 0;
    bool backwards = false;
    for (;;)
    {
        const bool finished = stop.load(std::memory_order_acquire);
        Checked v{};
        if (p.read_if_changed(v, seen))
        {
            ++reads;
            if (v.a + v.b + v.c != v.sum)
                ++torn;
            if (v.a < last)
                backwards = true;
            last = v.a;
        }
        if (finished && !p.read_if_changed(v, seen))
            break;
    }
    writer.join();

    Checked v{};
    uint32_t fresh = 0;
    CHECK(p.read_if_changed(v, fresh) && v.a == kWrites, "stress: the last write is what remains");
    CHECK(torn == 0, "stress: no torn value is ever returned");
    CHECK(!backwards, "stress: values never go backwards");
    CHECK(reads > 0, "stress: the reader saw values");
}

int main()
{
    test_single_thread();
    test_stress();

    std::printf("%d tests, %d failed\n", g_tests, g_failed);
    return g_failed == 0 ? 0 : 1;
}
