// =============================================================================
// test_command_slot.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// CommandSlot: a posted command is applied by the consumer between its
// "blocks" and post() returns true; a command nobody takes is taken back
// after the timeout and post() returns false with the slot empty; many
// posters against one consumer, under --tsan.
// =============================================================================

#include "autostream_command_slot.h"

#include <atomic>
#include <cstdio>
#include <string>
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

struct Cmd
{
    int               value = 0;
    std::string       text;
    std::atomic<bool> done{false};
};

static void test_applied_between_blocks()
{
    CommandSlot<Cmd> slot;
    std::atomic<bool> stop{false};
    std::string state = "old";   // the consumer's own state
    std::atomic<int> woken{0};

    std::thread consumer([&]
    {
        while (!stop.load(std::memory_order_acquire))
        {
            if (Cmd* c = slot.take())
            {
                state.swap(c->text);   // no allocation on the consumer
                CommandSlot<Cmd>::finish(*c);
            }
            std::this_thread::sleep_for(std::chrono::microseconds(500));   // a "block"
        }
    });

    Cmd cmd;
    cmd.text = "new";
    bool ok = slot.post(cmd, [&] { woken.fetch_add(1); }, std::chrono::milliseconds(1000));
    CHECK(ok, "applied: post returns true");
    CHECK(cmd.text == "old", "applied: the old value comes back to the poster");
    CHECK(woken.load() == 1, "applied: the consumer was woken once");

    stop.store(true, std::memory_order_release);
    consumer.join();
    CHECK(state == "new", "applied: the consumer's state changed");
}

static void test_timeout_takes_it_back()
{
    CommandSlot<Cmd> slot;
    Cmd cmd;
    const auto t0 = std::chrono::steady_clock::now();
    bool ok = slot.post(cmd, [] {}, std::chrono::milliseconds(50));
    const auto waited = std::chrono::steady_clock::now() - t0;
    CHECK(!ok, "timeout: not applied");
    CHECK(slot.take() == nullptr, "timeout: the slot is left empty");
    CHECK(waited >= std::chrono::milliseconds(50) && waited < std::chrono::milliseconds(1000),
          "timeout: honoured");
}

static void test_many_posters()
{
    CommandSlot<Cmd> slot;
    std::atomic<bool> stop{false};
    long long sum = 0;   // consumer-only
    std::thread consumer([&]
    {
        while (!stop.load(std::memory_order_acquire))
        {
            if (Cmd* c = slot.take())
            {
                sum += c->value;
                CommandSlot<Cmd>::finish(*c);
            }
            std::this_thread::yield();
        }
    });

    std::atomic<long long> posted{0};
    std::vector<std::thread> posters;
    for (int t = 0; t < 4; ++t)
        posters.emplace_back([&, t]
        {
            for (int i = 1; i <= 200; ++i)
            {
                Cmd c;
                c.value = t * 1000 + i;
                if (slot.post(c, [] {}, std::chrono::milliseconds(2000)))
                    posted.fetch_add(c.value);
            }
        });
    for (auto& p : posters)
        p.join();
    stop.store(true, std::memory_order_release);
    consumer.join();
    CHECK(sum == posted.load(), "many: every command reported applied was applied once");
    CHECK(posted.load() > 0, "many: commands got through");
}

int main()
{
    test_applied_between_blocks();
    test_timeout_takes_it_back();
    test_many_posters();

    std::printf("%d tests, %d failed\n", g_tests, g_failed);
    return g_failed == 0 ? 0 : 1;
}
