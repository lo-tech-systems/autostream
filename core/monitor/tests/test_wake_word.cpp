// =============================================================================
// test_wake_word.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// WakeWord: a wait with nothing notified runs to its deadline; a notify ends
// it at once; a notify before the wait (seq already moved) never sleeps; and
// 100,000 notify/wait pairs with no wake lost. Run under --tsan as well.
// =============================================================================

#include "autostream_wake.h"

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

using Clock = std::chrono::steady_clock;

static void test_timeout_and_wake()
{
    WakeWord w;
    auto t0 = Clock::now();
    w.wait_until(w.seq(), t0 + std::chrono::milliseconds(30));
    CHECK(Clock::now() - t0 >= std::chrono::milliseconds(30), "timeout: honoured");

    uint32_t seen = w.seq();
    w.notify();
    t0 = Clock::now();
    w.wait_until(seen, t0 + std::chrono::milliseconds(2000));
    CHECK(Clock::now() - t0 < std::chrono::milliseconds(100), "early notify: no sleep");

    seen = w.seq();
    std::thread n([&] { std::this_thread::sleep_for(std::chrono::milliseconds(20)); w.notify(); });
    t0 = Clock::now();
    w.wait_until(seen, t0 + std::chrono::milliseconds(2000));
    const auto took = Clock::now() - t0;
    n.join();
    CHECK(took < std::chrono::milliseconds(1000), "notify: ends the wait");
}

// The producer posts a counter and notifies; the consumer waits for each new
// value. A lost wake would cost the full one-second deadline.
static void test_no_lost_wake()
{
    WakeWord w;
    std::atomic<uint64_t> produced{0};
    std::atomic<uint64_t> acked{0};
    const uint64_t kPairs = 100000;
    std::atomic<bool> slow{false};

    std::thread producer([&]
    {
        for (uint64_t i = 1; i <= kPairs; ++i)
        {
            while (acked.load(std::memory_order_acquire) != i - 1)
                std::this_thread::yield();   // one value in flight at a time
            produced.store(i, std::memory_order_release);
            w.notify();
        }
    });

    uint64_t got = 0;
    while (got < kPairs)
    {
        const uint32_t seen = w.seq();
        if (produced.load(std::memory_order_acquire) > got)
        {
            got = produced.load(std::memory_order_acquire);
            acked.store(got, std::memory_order_release);
            continue;
        }
        const auto t0 = Clock::now();
        w.wait_until(seen, t0 + std::chrono::seconds(1));
        if (Clock::now() - t0 >= std::chrono::milliseconds(900))
            slow.store(true);
    }
    producer.join();
    CHECK(got == kPairs, "no lost wake: every value arrived");
    CHECK(!slow.load(), "no lost wake: no wait ran to its deadline");
}

int main()
{
    test_timeout_and_wake();
    test_no_lost_wake();

    std::printf("%d tests, %d failed\n", g_tests, g_failed);
    return g_failed == 0 ? 0 : 1;
}
