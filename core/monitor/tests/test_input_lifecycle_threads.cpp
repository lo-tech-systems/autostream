// =============================================================================
// test_input_lifecycle_threads.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// InputLifecycle::drive() against a fake channel, including the races the
// lifecycle lock exists for: a stop arriving while the watchdog is part way
// through a restart, two starts at once, shutdown during a restart, and the
// watchdog's try-lock finding a control client mid-stop. The fake's start
// and stop can be held at a latch, so each race is one exact interleaving;
// run under --tsan as well.
// =============================================================================

#include "autostream_input_lifecycle.h"

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <mutex>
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

// A one-shot gate: wait() blocks until open().
class Latch
{
public:
    void open()
    {
        std::lock_guard<std::mutex> lock(_m);
        _open = true;
        _cv.notify_all();
    }
    void wait()
    {
        std::unique_lock<std::mutex> lock(_m);
        _cv.wait(lock, [this] { return _open; });
    }
private:
    std::mutex              _m;
    std::condition_variable _cv;
    bool                    _open = false;
};

struct FakeChannel
{
    std::atomic<bool> alive{false};
    std::atomic<int>  starts{0};
    std::atomic<int>  stops{0};
    std::atomic<int>  fail_starts{0};    // the next N starts fail
    Latch*            hold_stop    = nullptr;
    Latch*            in_stop      = nullptr;   // opened when stop() is entered

    InputLifecycle::Ops ops()
    {
        InputLifecycle::Ops o;
        o.start = [this](std::string* err) {
            ++starts;
            if (fail_starts.load() > 0)
            {
                --fail_starts;
                if (err)
                    *err = "device absent";
                return false;
            }
            alive = true;
            return true;
        };
        o.stop = [this]() {
            ++stops;
            // Both read before in_stop opens: the test clears them only after
            // it has seen in_stop open.
            Latch* entered = in_stop;
            Latch* hold    = hold_stop;
            if (entered)
                entered->open();
            if (hold)
                hold->wait();
            alive = false;
            return false;
        };
        o.alive = [this]() { return alive.load(); };
        return o;
    }
};

static void test_start_and_stop()
{
    InputLifecycle lc;
    FakeChannel ch;
    auto r = lc.drive(InputLifeEvent::CmdStart, 1.0, ch.ops(), nullptr);
    CHECK(r.ack == InputLifeAck::Ok && r.action_ok, "started");
    CHECK(lc.state() == InputLife::Running && lc.wanted(), "running and wanted");

    r = lc.drive(InputLifeEvent::CmdStart, 2.0, ch.ops(), nullptr);
    CHECK(r.ack == InputLifeAck::AlreadyRunning && ch.starts == 1, "a second start is refused");

    r = lc.drive(InputLifeEvent::CmdStop, 3.0, ch.ops(), nullptr);
    CHECK(r.action == InputLifeAction::Stop && ch.stops == 1, "stopped");
    CHECK(lc.state() == InputLife::Stopped && !lc.wanted(), "stopped and not wanted");
}

static void test_a_failed_first_start_is_left_to_the_caller()
{
    InputLifecycle lc;
    FakeChannel ch;
    ch.fail_starts = 1;
    std::string err;
    auto r = lc.drive(InputLifeEvent::CmdStart, 1.0, ch.ops(), &err);
    CHECK(r.ack == InputLifeAck::Ok && !r.action_ok && err == "device absent", "start failed");
    CHECK(lc.state() == InputLife::Stopped && !lc.wanted(), "stopped, not wanted");
    r = lc.drive(InputLifeEvent::Tick, 100.0, ch.ops(), nullptr);
    CHECK(r.action == InputLifeAction::None && ch.starts == 1, "the watchdog does not retry it");
}

// N1: a failed restart is retried after the back-off, until the device returns.
static void test_a_failed_restart_is_retried_after_the_back_off()
{
    InputLifecycle lc;
    lc.set_timing(5.0, 5.0);
    FakeChannel ch;
    lc.drive(InputLifeEvent::CmdStart, 1.0, ch.ops(), nullptr);
    ch.alive = false;   // the capture thread gave up

    ch.fail_starts = 2;
    auto r = lc.drive(InputLifeEvent::Tick, 100.0, ch.ops(), nullptr);
    CHECK(r.became_failed && r.action == InputLifeAction::StopThenStart && !r.action_ok,
          "first restart fails");
    CHECK(lc.state() == InputLife::Failed && lc.wanted(), "failed, still wanted");

    r = lc.drive(InputLifeEvent::Tick, 102.0, ch.ops(), nullptr);
    CHECK(r.action == InputLifeAction::None && r.waiting_until == 105.0 && !r.quick_death,
          "inside the back-off: wait");

    r = lc.drive(InputLifeEvent::Tick, 105.0, ch.ops(), nullptr);
    CHECK(r.action == InputLifeAction::StopThenStart && !r.action_ok, "second restart fails");

    r = lc.drive(InputLifeEvent::Tick, 110.0, ch.ops(), nullptr);
    CHECK(r.action == InputLifeAction::StopThenStart && r.action_ok, "the device is back");
    CHECK(lc.state() == InputLife::Running && ch.starts == 4, "running again");
}

static void test_a_quick_death_waits_for_the_back_off()
{
    InputLifecycle lc;
    lc.set_timing(5.0, 5.0);
    FakeChannel ch;
    lc.drive(InputLifeEvent::CmdStart, 1.0, ch.ops(), nullptr);
    ch.alive = false;
    lc.drive(InputLifeEvent::Tick, 100.0, ch.ops(), nullptr);   // restarted at 100
    ch.alive = false;                                             // and died again at once
    auto r = lc.drive(InputLifeEvent::Tick, 101.0, ch.ops(), nullptr);
    CHECK(r.became_failed && r.action == InputLifeAction::None, "not restarted yet");
    CHECK(r.waiting_until == 105.0 && r.quick_death, "held by the quick-death back-off");
    r = lc.drive(InputLifeEvent::Tick, 105.0, ch.ops(), nullptr);
    CHECK(r.action == InputLifeAction::StopThenStart && r.action_ok, "restarted after it");
}

static void test_a_stopped_input_is_never_restarted()
{
    InputLifecycle lc;
    FakeChannel ch;
    lc.drive(InputLifeEvent::CmdStart, 1.0, ch.ops(), nullptr);
    ch.alive = false;
    lc.drive(InputLifeEvent::CmdStop, 2.0, ch.ops(), nullptr);
    auto r = lc.drive(InputLifeEvent::Tick, 100.0, ch.ops(), nullptr);
    CHECK(r.action == InputLifeAction::None && ch.starts == 1, "stopped wins");
}

// A stop_input lands while the watchdog is inside its restart's teardown.
static void test_a_stop_during_a_restart_wins()
{
    InputLifecycle lc;
    FakeChannel ch;
    lc.drive(InputLifeEvent::CmdStart, 1.0, ch.ops(), nullptr);
    ch.alive = false;

    Latch in_stop, hold;
    ch.in_stop   = &in_stop;
    ch.hold_stop = &hold;
    std::thread watchdog([&] { lc.drive(InputLifeEvent::Tick, 100.0, ch.ops(), nullptr); });
    in_stop.wait();
    CHECK(lc.state() == InputLife::Stopping, "the restart is part way through");

    // The watchdog's try-lock path, and a control client's blocking path.
    auto busy = lc.drive(InputLifeEvent::Tick, 100.1, ch.ops(), nullptr, /*try_only=*/true);
    CHECK(busy.skipped, "a second tick does not queue behind it");

    ch.in_stop   = nullptr;
    ch.hold_stop = nullptr;
    std::thread client([&] { lc.drive(InputLifeEvent::CmdStop, 100.2, ch.ops(), nullptr); });
    hold.open();
    watchdog.join();
    client.join();

    CHECK(lc.state() == InputLife::Stopped && !lc.wanted(), "the stop is the last word");
    CHECK(ch.starts == 2, "one restart, no second");
    auto r = lc.drive(InputLifeEvent::Tick, 200.0, ch.ops(), nullptr);
    CHECK(r.action == InputLifeAction::None, "and nothing restarts it later");
}

static void test_two_starts_at_once_start_once()
{
    InputLifecycle lc;
    FakeChannel ch;
    std::atomic<int> ok{0}, already{0};
    auto start = [&] {
        auto r = lc.drive(InputLifeEvent::CmdStart, 1.0, ch.ops(), nullptr);
        if (r.ack == InputLifeAck::Ok && r.action_ok)
            ++ok;
        else if (r.ack == InputLifeAck::AlreadyRunning)
            ++already;
    };
    std::thread a(start), b(start);
    a.join();
    b.join();
    CHECK(ok == 1 && already == 1 && ch.starts == 1, "one start, one refusal");
}

static void test_shutdown_during_a_restart()
{
    InputLifecycle lc;
    FakeChannel ch;
    lc.drive(InputLifeEvent::CmdStart, 1.0, ch.ops(), nullptr);
    ch.alive = false;
    Latch in_stop, hold;
    ch.in_stop   = &in_stop;
    ch.hold_stop = &hold;
    std::thread watchdog([&] { lc.drive(InputLifeEvent::Tick, 100.0, ch.ops(), nullptr); });
    in_stop.wait();
    ch.in_stop   = nullptr;
    ch.hold_stop = nullptr;
    std::thread shutdown([&] { lc.drive(InputLifeEvent::Shutdown, 100.1, ch.ops(), nullptr); });
    hold.open();
    watchdog.join();
    shutdown.join();
    CHECK(lc.state() == InputLife::Stopped && !ch.alive, "shut down");
}

int main()
{
    test_start_and_stop();
    test_a_failed_first_start_is_left_to_the_caller();
    test_a_failed_restart_is_retried_after_the_back_off();
    test_a_quick_death_waits_for_the_back_off();
    test_a_stopped_input_is_never_restarted();
    test_a_stop_during_a_restart_wins();
    test_two_starts_at_once_start_once();
    test_shutdown_during_a_restart();

    std::printf("%d tests, %d failed\n", g_tests, g_failed);
    return g_failed == 0 ? 0 : 1;
}
