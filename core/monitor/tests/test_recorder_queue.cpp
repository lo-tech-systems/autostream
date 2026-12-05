// =============================================================================
// test_recorder_queue.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// RecorderQueue: blocks come out in the order they went in, within an input
// and across inputs; each block's samples are its own; a full ring and a
// taken sample writer drop the block whole. The threaded cases run three
// producers at once (the moment two inputs are admitted while the recording's
// origin changes, made permanent) and check every block's samples against its
// item; run under --tsan as well.
// =============================================================================

#include "autostream_recorder_queue.h"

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

// A block whose every sample says which input sent it and its number.
static std::vector<float> block_of(int input, int number, int frames)
{
    return std::vector<float>(static_cast<size_t>(frames) * 2u,
                              static_cast<float>(input * 100000 + number));
}

static bool samples_are(const std::vector<float>& s, int frames, float v)
{
    for (size_t i = 0; i < static_cast<size_t>(frames) * 2u; ++i)
        if (s[i] != v)
            return false;
    return true;
}

static void test_one_input_in_order()
{
    RecorderQueue q(1024);
    for (int n = 0; n < 5; ++n)
    {
        auto b = block_of(1, n, 8);
        CHECK(q.push_block(1, b.data(), 8, n % 2 == 0), "one input: queued");
    }
    CHECK(q.queued_frames() == 40, "one input: frames counted");

    RecorderItem item;
    std::vector<float> s;
    for (int n = 0; n < 5; ++n)
    {
        CHECK(q.pop(item, s), "one input: taken");
        CHECK(item.input == 1 && item.frames == 8, "one input: item fields");
        CHECK(item.above_threshold == (n % 2 == 0), "one input: flag kept");
        CHECK(samples_are(s, 8, static_cast<float>(100000 + n)), "one input: its own samples");
    }
    CHECK(!q.pop(item, s), "one input: then empty");
    CHECK(q.empty() && q.queued_frames() == 0, "one input: empty reported");
}

static void test_inputs_interleave_in_push_order()
{
    RecorderQueue q(1024);
    const int order[] = {1, 2, 1, 3, 2, 2, 1};
    int count[4] = {};
    for (int in : order)
    {
        auto b = block_of(in, count[in]++, 4);
        CHECK(q.push_block(in, b.data(), 4, false), "interleave: queued");
    }

    RecorderItem item;
    std::vector<float> s;
    int seen[4] = {};
    for (int in : order)
    {
        CHECK(q.pop(item, s), "interleave: taken");
        CHECK(item.input == in, "interleave: inputs come out in push order");
        CHECK(samples_are(s, 4, static_cast<float>(in * 100000 + seen[in]++)),
              "interleave: each block has its own samples");
    }
    CHECK(!q.pop(item, s), "interleave: then empty");
}

static void test_a_full_ring_drops_the_block_whole()
{
    RecorderQueue q(64);   // 32 frames of samples
    auto b = block_of(1, 0, 24);
    CHECK(q.push_block(1, b.data(), 24, false), "full: first block fits");
    auto c = block_of(2, 0, 16);
    CHECK(!q.push_block(2, c.data(), 16, false), "full: one that does not fit is refused");
    CHECK(q.queued_frames() == 24, "full: nothing of it was written");

    RecorderItem item;
    std::vector<float> s;
    CHECK(q.pop(item, s) && item.input == 1, "full: the kept block comes out");
    CHECK(!q.pop(item, s), "full: and only that one");

    RecorderQueue items(1u << 16);
    auto one = block_of(3, 0, 1);
    size_t accepted = 0;
    for (size_t n = 0; n < RecorderQueue::kItemRingSize + 5; ++n)
        accepted += items.push_block(3, one.data(), 1, false) ? 1 : 0;
    CHECK(accepted == RecorderQueue::kItemRingSize, "full: the item ring bounds one input");
    CHECK(items.push_block(1, one.data(), 1, false), "full: other inputs have their own rings");
}

static void test_bad_input_and_empty_block_refused()
{
    RecorderQueue q(64);
    auto b = block_of(1, 0, 2);
    CHECK(!q.push_block(0, b.data(), 2, false), "bad: input 0");
    CHECK(!q.push_block(RecorderQueue::kInputs + 1, b.data(), 2, false), "bad: input past the last");
    CHECK(!q.push_block(1, b.data(), 0, false), "bad: no frames");
    CHECK(q.empty(), "bad: nothing queued");
}

static RecorderItem edge(RecorderItem::Kind kind)
{
    RecorderItem e;
    e.kind = kind;
    return e;
}

// A stop posted right after an input's last block comes out after that
// block; another input's start posted between two blocks comes out between
// them.
static void test_edges_are_ordered_against_blocks()
{
    RecorderQueue q(1024);
    auto b0 = block_of(1, 0, 4);
    auto b1 = block_of(1, 1, 4);
    CHECK(q.push_block(1, b0.data(), 4, true), "edges: block 0");
    RecorderItem start = edge(RecorderItem::Kind::CaptureStarted);
    start.immediate_interrupt = true;
    start.epoch = 7;
    CHECK(q.push_edge(2, start), "edges: input 2 starts");
    CHECK(q.push_block(1, b1.data(), 4, true), "edges: block 1");
    CHECK(q.push_edge(1, edge(RecorderItem::Kind::CaptureStopped)), "edges: input 1 stops");

    RecorderItem item;
    std::vector<float> s;
    CHECK(q.pop(item, s) && item.kind == RecorderItem::Kind::Block && item.input == 1,
          "edges: block 0 first");
    CHECK(q.pop(item, s) && item.kind == RecorderItem::Kind::CaptureStarted && item.input == 2,
          "edges: then input 2's start");
    CHECK(item.immediate_interrupt && item.epoch == 7, "edges: the start's fields kept");
    CHECK(q.pop(item, s) && item.kind == RecorderItem::Kind::Block
          && samples_are(s, 4, 100001.0f), "edges: then block 1, its own samples");
    CHECK(q.pop(item, s) && item.kind == RecorderItem::Kind::CaptureStopped && item.input == 1,
          "edges: the stop last");
    CHECK(!q.pop(item, s), "edges: then empty");

    RecorderItem probation = edge(RecorderItem::Kind::ProbationBlock);
    probation.posted          = 1234.5;
    probation.signal_seconds  = 0.0213f;
    probation.signal_trailing = 0.0107f;
    probation.signal_gap      = true;
    CHECK(q.push_edge(3, probation), "edges: a probation block");
    CHECK(q.pop(item, s) && item.kind == RecorderItem::Kind::ProbationBlock && item.input == 3
          && item.posted == 1234.5 && item.signal_seconds == 0.0213f
          && item.signal_trailing == 0.0107f && item.signal_gap,
          "edges: a probation block keeps its time and signal");
}

static void test_edge_refusals()
{
    RecorderQueue q(64);
    CHECK(!q.push_edge(1, edge(RecorderItem::Kind::Block)), "edge refusals: a Block is not an edge");
    CHECK(!q.push_edge(0, edge(RecorderItem::Kind::CaptureStopped)), "edge refusals: input 0");
    size_t accepted = 0;
    for (size_t n = 0; n < RecorderQueue::kItemRingSize + 3; ++n)
        accepted += q.push_edge(2, edge(RecorderItem::Kind::CaptureStopped)) ? 1 : 0;
    CHECK(accepted == RecorderQueue::kItemRingSize, "edge refusals: a full ring refuses");
    auto b = block_of(2, 0, 1);
    CHECK(!q.push_block(2, b.data(), 1, false), "edge refusals: and so do its blocks");
}

// Three producers at once against one consumer. Every block taken must carry
// its own samples (no block reads another's), and each input's blocks must
// come out in its own order.
static void test_three_producers_at_once()
{
    RecorderQueue q(1u << 12);
    const int kBlocks = 20000;
    std::atomic<int> done{0};
    std::atomic<int> dropped{0};

    auto producer = [&](int input)
    {
        std::vector<float> b;
        for (int n = 0; n < kBlocks; ++n)
        {
            int frames = 1 + (n * 7 + input) % 64;
            b.assign(static_cast<size_t>(frames) * 2u,
                     static_cast<float>(input * 100000 + n % 100000));
            if (!q.push_block(input, b.data(), frames, n % 3 == 0))
                dropped.fetch_add(1, std::memory_order_relaxed);
        }
        done.fetch_add(1, std::memory_order_release);
    };

    std::thread p1(producer, 1), p2(producer, 2), p3(producer, 3);

    RecorderItem item;
    std::vector<float> s;
    int last[4] = {-1, -1, -1, -1};
    int taken = 0;
    bool own_samples = true, in_order = true;
    for (;;)
    {
        bool finished = done.load(std::memory_order_acquire) == 3;
        if (!q.pop(item, s))
        {
            if (finished && q.empty())
                break;
            std::this_thread::yield();
            continue;
        }
        ++taken;
        int number = static_cast<int>(s[0]) - item.input * 100000;
        int frames = 1 + (number * 7 + item.input) % 64;
        if (static_cast<int>(item.frames) != frames
            || !samples_are(s, frames, s[0]) || number < 0 || number >= kBlocks)
            own_samples = false;
        if (number <= last[item.input])
            in_order = false;
        last[item.input] = number;
    }
    p1.join(); p2.join(); p3.join();

    CHECK(own_samples, "threads: every block taken carries its own samples");
    CHECK(in_order, "threads: each input's blocks come out in its order");
    CHECK(taken + dropped.load() == 3 * kBlocks, "threads: every block is taken or counted as dropped");
    CHECK(taken > 0, "threads: blocks got through");
}

int main()
{
    test_one_input_in_order();
    test_inputs_interleave_in_push_order();
    test_a_full_ring_drops_the_block_whole();
    test_bad_input_and_empty_block_refused();
    test_edges_are_ordered_against_blocks();
    test_edge_refusals();
    test_three_producers_at_once();

    std::printf("%d tests, %d failed\n", g_tests, g_failed);
    return g_failed == 0 ? 0 : 1;
}
