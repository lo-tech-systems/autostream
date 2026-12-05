// =============================================================================
// autostream_test_hooks.h
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Named pause points for threaded unit tests. A race between two threads is
// hard to hit by luck; a test installs a hook that blocks at one named point
// (after the mixer's snapshot, say) while it runs the competing call on
// another thread, then lets it go. Each interleaving that matters becomes one
// exact, repeatable test, and ThreadSanitizer checks the memory side.
//
// Compiled in only under AUTOSTREAM_TEST_HOOKS (the test builds define it);
// in the daemon test_pause() is an empty inline and costs nothing.
// =============================================================================

#pragma once

// Points are added as the code they mark is written; keep them in the order
// the code reaches them.
enum class TestPoint : int {
    None = 0,
    MixAfterSnapshot,   // OutputMixer::mix_block, between its snapshot and its write-back
};

#ifdef AUTOSTREAM_TEST_HOOKS

#include <atomic>

using TestHook = void (*)(TestPoint);

inline std::atomic<TestHook>& test_hook_slot()
{
    static std::atomic<TestHook> hook{nullptr};
    return hook;
}

// Install (or, with nullptr, remove) the hook every test_pause() calls.
inline void set_test_hook(TestHook hook)
{
    test_hook_slot().store(hook, std::memory_order_release);
}

inline void test_pause(TestPoint point)
{
    if (TestHook hook = test_hook_slot().load(std::memory_order_acquire))
        hook(point);
}

#else

inline void test_pause(TestPoint) {}

#endif
