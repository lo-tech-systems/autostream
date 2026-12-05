// =============================================================================
// test_id_ring.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// IdSnapshotRing: snapshots return the most recent audio, oldest first; a
// write while a snapshot holds the lock is carried, not lost and not
// reordered; a carry that overflows counts what it drops; a writer and a
// reader together under --tsan.
// =============================================================================

#include "autostream_id_ring.h"

#include <atomic>
#include <cstdio>
#include <thread>
#include <vector>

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

static std::vector<int16_t> seq(int from, int n)
{
    std::vector<int16_t> v(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i)
        v[static_cast<size_t>(i)] = static_cast<int16_t>(from + i);
    return v;
}

static bool in_order(const std::vector<int16_t>& v, unsigned n, int first)
{
    for (unsigned i = 0; i < n; ++i)
        if (v[i] != static_cast<int16_t>(first + static_cast<int>(i)))
            return false;
    return true;
}

static void test_basic_and_wrap()
{
    IdSnapshotRing r(16, 8);
    std::vector<int16_t> out(32);
    auto a = seq(0, 5);
    r.write(a.data(), 5);
    CHECK(r.snapshot(out.data(), 32) == 0, "basic: nothing before allocate");
    r.allocate();
    r.write(a.data(), 5);
    CHECK(r.snapshot(out.data(), 32) == 5 && in_order(out, 5, 0), "basic: what was written");
    CHECK(r.snapshot(out.data(), 3) == 3 && in_order(out, 3, 2), "basic: the most recent three");

    auto b = seq(5, 20);
    r.write(b.data(), 20);
    CHECK(r.snapshot(out.data(), 32) == 16 && in_order(out, 16, 9), "basic: wraps, keeps the last 16");

    r.allocate();
    CHECK(r.snapshot(out.data(), 32) == 0, "basic: allocate empties");
}

static void test_write_during_a_snapshot_is_carried()
{
    IdSnapshotRing r(64, 16);
    r.allocate();
    auto a = seq(0, 4);
    r.write(a.data(), 4);
    {
        std::lock_guard<std::mutex> hold(r.mutex_for_test());   // a long snapshot
        auto b = seq(4, 6);
        auto c = seq(10, 5);
        r.write(b.data(), 6);
        r.write(c.data(), 5);
    }
    std::vector<int16_t> out(64);
    CHECK(r.snapshot(out.data(), 64) == 4, "carry: held back while the lock was taken");
    auto d = seq(15, 3);
    r.write(d.data(), 3);
    CHECK(r.snapshot(out.data(), 64) == 18 && in_order(out, 18, 0),
          "carry: written ahead of the next block, nothing lost or reordered");
    CHECK(r.carry_dropped() == 0, "carry: nothing dropped");

    {
        std::lock_guard<std::mutex> hold(r.mutex_for_test());
        auto e = seq(100, 20);   // more than the 16-frame carry
        r.write(e.data(), 20);
    }
    CHECK(r.carry_dropped() == 4, "carry: an overflow counts what it drops");
    r.write(nullptr, 0);
    auto f = seq(200, 1);
    r.write(f.data(), 1);
    CHECK(r.snapshot(out.data(), 64) == 35, "carry: the kept part is written");
    std::vector<int16_t> tail(17);
    std::copy(out.begin() + 18, out.begin() + 35, tail.begin());
    CHECK(in_order(tail, 16, 100) && tail[16] == 200, "carry: the first 16 kept, then the next block");
}

static void test_writer_and_reader_together()
{
    IdSnapshotRing r(4096, 2048);
    r.allocate();
    std::atomic<bool> done{false};
    std::thread writer([&]
    {
        std::vector<int16_t> block(160);
        int16_t v = 0;
        for (int b = 0; b < 20000; ++b)
        {
            for (auto& s : block)
                s = v++;
            r.write(block.data(), static_cast<unsigned>(block.size()));
        }
        done.store(true, std::memory_order_release);
    });
    std::vector<int16_t> out(4096);
    bool ordered = true;
    while (!done.load(std::memory_order_acquire))
    {
        unsigned n = r.snapshot(out.data(), 4096);
        for (unsigned i = 1; i < n; ++i)
            if (static_cast<int16_t>(out[i - 1] + 1) != out[i])
                ordered = false;
    }
    writer.join();
    // A carry overflow (counted) is the one way a gap can appear.
    CHECK(ordered || r.carry_dropped() > 0, "threads: every snapshot is contiguous and in order");
}

int main()
{
    test_basic_and_wrap();
    test_write_during_a_snapshot_is_carried();
    test_writer_and_reader_together();

    std::printf("%d tests, %d failed\n", g_tests, g_failed);
    return g_failed == 0 ? 0 : 1;
}
