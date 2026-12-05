// =============================================================================
// test_input_lifecycle.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Unit tests for decide_input_lifecycle() and input_life_after()
// (autostream_input_lifecycle.h): every (state, event) cell of the table,
// including the dead-threads variant of Running and the two transient
// states, which must never be decided from.
// =============================================================================

#include "autostream_input_lifecycle.h"

#include <cstdio>
#include <string_view>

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

using L = InputLife;
using E = InputLifeEvent;
using A = InputLifeAction;
using K = InputLifeAck;

static InputLifeCtx ctx(bool wanted, bool alive, double now = 100.0, double not_before = 0.0)
{
    InputLifeCtx c;
    c.wanted           = wanted;
    c.threads_alive    = alive;
    c.now              = now;
    c.retry_not_before = not_before;
    return c;
}

static bool is(const InputLifeDecision& d, A action, K ack)
{
    return d.action == action && d.ack == ack && !d.impossible;
}

static bool sets_wanted(const InputLifeDecision& d, bool wanted)
{
    return d.set_wanted && d.wanted == wanted;
}

static void test_stopped()
{
    auto d = decide_input_lifecycle(L::Stopped, E::CmdStart, ctx(false, false));
    CHECK(is(d, A::Start, K::Ok) && sets_wanted(d, true), "start from stopped starts and wants");

    d = decide_input_lifecycle(L::Stopped, E::CmdStop, ctx(true, false));
    CHECK(is(d, A::None, K::Ok) && sets_wanted(d, false), "stop from stopped only clears wanted");

    d = decide_input_lifecycle(L::Stopped, E::Tick, ctx(true, false));
    CHECK(is(d, A::None, K::Ok) && !d.set_wanted, "the watchdog leaves a stopped input alone");

    d = decide_input_lifecycle(L::Stopped, E::Shutdown, ctx(false, false));
    CHECK(is(d, A::None, K::Ok), "shutdown has nothing to stop");
    CHECK(!d.mark_failed, "stopped is never failed");
}

static void test_running()
{
    auto d = decide_input_lifecycle(L::Running, E::CmdStart, ctx(true, true));
    CHECK(is(d, A::None, K::AlreadyRunning) && !d.set_wanted, "a second start is refused");

    d = decide_input_lifecycle(L::Running, E::CmdStop, ctx(true, true));
    CHECK(is(d, A::Stop, K::Ok) && sets_wanted(d, false), "stop stops and unwants");

    d = decide_input_lifecycle(L::Running, E::Tick, ctx(true, true));
    CHECK(is(d, A::None, K::Ok) && !d.mark_failed, "a healthy input needs nothing");

    d = decide_input_lifecycle(L::Running, E::Shutdown, ctx(true, true));
    CHECK(is(d, A::Stop, K::Ok) && sets_wanted(d, false), "shutdown stops");
}

static void test_running_with_dead_threads()
{
    // Decided as Failed, and marked so even when nothing runs now.
    auto d = decide_input_lifecycle(L::Running, E::Tick, ctx(true, false, 100.0, 0.0));
    CHECK(d.mark_failed && is(d, A::StopThenStart, K::Ok), "dead and wanted: restart now");

    d = decide_input_lifecycle(L::Running, E::Tick, ctx(true, false, 100.0, 105.0));
    CHECK(d.mark_failed && is(d, A::None, K::Ok), "dead within the back-off: failed, wait");

    d = decide_input_lifecycle(L::Running, E::CmdStart, ctx(true, false));
    CHECK(d.mark_failed && is(d, A::None, K::NeedsStop), "start on a dead input asks for a stop");

    d = decide_input_lifecycle(L::Running, E::CmdStop, ctx(true, false));
    CHECK(d.mark_failed && is(d, A::Stop, K::Ok) && sets_wanted(d, false), "stop cleans up a dead input");

    d = decide_input_lifecycle(L::Running, E::Shutdown, ctx(true, false));
    CHECK(d.mark_failed && is(d, A::Stop, K::Ok), "shutdown cleans up a dead input");
}

static void test_failed()
{
    auto d = decide_input_lifecycle(L::Failed, E::CmdStart, ctx(true, false));
    CHECK(is(d, A::None, K::NeedsStop) && !d.set_wanted, "start on a failed input asks for a stop");

    d = decide_input_lifecycle(L::Failed, E::CmdStop, ctx(true, false));
    CHECK(is(d, A::Stop, K::Ok) && sets_wanted(d, false), "stop on a failed input");

    d = decide_input_lifecycle(L::Failed, E::Tick, ctx(true, false, 100.0, 100.0));
    CHECK(is(d, A::StopThenStart, K::Ok), "wanted, back-off over (inclusive): restart");

    d = decide_input_lifecycle(L::Failed, E::Tick, ctx(true, false, 100.0, 100.5));
    CHECK(is(d, A::None, K::Ok), "wanted, back-off not over: wait");

    d = decide_input_lifecycle(L::Failed, E::Tick, ctx(false, false, 100.0, 0.0));
    CHECK(is(d, A::None, K::Ok), "not wanted: never restarted");

    d = decide_input_lifecycle(L::Failed, E::Shutdown, ctx(true, false));
    CHECK(is(d, A::Stop, K::Ok) && sets_wanted(d, false), "shutdown stops a failed input");
    CHECK(!d.mark_failed, "already failed: not marked again");
}

static void test_transient_states_are_never_decided()
{
    const E events[] = {E::CmdStart, E::CmdStop, E::Tick, E::Shutdown};
    for (L state : {L::Starting, L::Stopping})
    {
        for (E ev : events)
        {
            auto d = decide_input_lifecycle(state, ev, ctx(true, true));
            CHECK(d.impossible && d.action == A::None && d.ack == K::NotApplicable && !d.set_wanted,
                  "transient states are only held inside the lock");
        }
    }
}

static void test_after()
{
    CHECK(input_life_after(L::Stopped, A::Start, true) == L::Running, "start ok");
    CHECK(input_life_after(L::Stopped, A::Start, false) == L::Stopped, "start failed: stopped");
    CHECK(input_life_after(L::Running, A::Stop, true) == L::Stopped, "stop");
    CHECK(input_life_after(L::Failed, A::Stop, true) == L::Stopped, "stop from failed");
    CHECK(input_life_after(L::Failed, A::StopThenStart, true) == L::Running, "restart ok");
    CHECK(input_life_after(L::Failed, A::StopThenStart, false) == L::Failed, "restart failed: failed");
    CHECK(input_life_after(L::Running, A::None, true) == L::Running, "nothing done: unchanged");
    CHECK(input_life_after(L::Failed, A::None, true) == L::Failed, "nothing done from failed");
}

static void test_names()
{
    CHECK(std::string_view(input_life_name(L::Failed)) == "failed", "names are the wire words");
    CHECK(std::string_view(input_life_name(L::Starting)) == "starting", "starting");
}

int main()
{
    test_stopped();
    test_running();
    test_running_with_dead_threads();
    test_failed();
    test_transient_states_are_never_decided();
    test_after();
    test_names();

    std::printf("%d tests, %d failed\n", g_tests, g_failed);
    return g_failed == 0 ? 0 : 1;
}
