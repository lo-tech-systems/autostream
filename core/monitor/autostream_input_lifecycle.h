// =============================================================================
// autostream_input_lifecycle.h
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// The lifecycle of one capture input, as a pure decision table. The control
// plane (start_input, stop_input), the watchdog and shutdown all reach an
// input through AudioMonitor::drive_input(), which takes the input's
// lifecycle lock, asks decide_input_lifecycle() what to do, runs the action
// and records input_life_after() as the new state. One path, one lock, so a
// stop cannot land between the watchdog's teardown and its restart, and two
// starts cannot both reach InputChannel::start().
//
//   Stopped --CmdStart--> Starting --ok--> Running
//                                  --failed--> Stopped (the caller's start never worked)
//   Running --threads died--> Failed --Tick, wanted, back-off over--> StopThenStart
//                                       --ok--> Running, --failed--> Failed (back-off again)
//   any --CmdStop or Shutdown--> Stopping --> Stopped
//
// Starting and Stopping exist only while drive_input() holds the lock and
// runs the action; they are visible to get_status (which reads an atomic
// mirror without the lock) and are never decided from.
//
// "wanted" is what the control plane last asked for. The watchdog restarts
// a failed input only while it is wanted, so a stop_input always wins.
//
// Standard library only; included by autostream_monitor.h and by unit tests.
// =============================================================================

#pragma once

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>

enum class InputLife : uint8_t { Stopped, Starting, Running, Failed, Stopping };
enum class InputLifeEvent : uint8_t { CmdStart, CmdStop, Tick, Shutdown };
enum class InputLifeAction : uint8_t { None, Start, Stop, StopThenStart };
enum class InputLifeAck : uint8_t { Ok, AlreadyRunning, NeedsStop, NotApplicable };

struct InputLifeCtx
{
    bool   wanted           = false;   // the control plane last asked for it to run
    bool   threads_alive    = false;   // InputChannel::is_running()
    double now              = 0.0;
    double retry_not_before = 0.0;     // back-off after a failed or quick-dying restart
};

struct InputLifeDecision
{
    InputLifeAction action      = InputLifeAction::None;
    InputLifeAck    ack         = InputLifeAck::Ok;
    bool            set_wanted  = false;   // when true, wanted becomes `wanted`
    bool            wanted      = false;
    bool            mark_failed = false;   // Running with dead threads: Failed now, whatever runs
    bool            impossible  = false;   // decided from a transient state
};

inline const char* input_life_name(InputLife state)
{
    switch (state)
    {
        case InputLife::Stopped:  return "stopped";
        case InputLife::Starting: return "starting";
        case InputLife::Running:  return "running";
        case InputLife::Failed:   return "failed";
        case InputLife::Stopping: return "stopping";
    }
    return "stopped";
}

inline InputLifeDecision decide_input_lifecycle(InputLife state, InputLifeEvent ev,
                                                const InputLifeCtx& ctx)
{
    InputLifeDecision d;

    if (state == InputLife::Starting || state == InputLife::Stopping)
    {
        d.impossible = true;
        d.ack        = InputLifeAck::NotApplicable;
        return d;
    }

    // A Running input whose capture thread has given up is Failed, and is
    // decided as one.
    if (state == InputLife::Running && !ctx.threads_alive)
    {
        d.mark_failed = true;
        state         = InputLife::Failed;
    }

    auto stop = [&d]() {
        d.action     = InputLifeAction::Stop;
        d.set_wanted = true;
        d.wanted     = false;
    };

    switch (state)
    {
        case InputLife::Stopped:
            if (ev == InputLifeEvent::CmdStart)
            {
                d.action     = InputLifeAction::Start;
                d.set_wanted = true;
                d.wanted     = true;
            }
            else if (ev == InputLifeEvent::CmdStop)
            {
                d.set_wanted = true;
                d.wanted     = false;
            }
            break;

        case InputLife::Running:
            if (ev == InputLifeEvent::CmdStart)
                d.ack = InputLifeAck::AlreadyRunning;
            else if (ev == InputLifeEvent::CmdStop || ev == InputLifeEvent::Shutdown)
                stop();
            break;

        case InputLife::Failed:
            if (ev == InputLifeEvent::CmdStart)
                d.ack = InputLifeAck::NeedsStop;
            else if (ev == InputLifeEvent::CmdStop || ev == InputLifeEvent::Shutdown)
                stop();
            else if (ev == InputLifeEvent::Tick && ctx.wanted && ctx.now >= ctx.retry_not_before)
                d.action = InputLifeAction::StopThenStart;
            break;

        case InputLife::Starting:
        case InputLife::Stopping:
            break;   // handled above
    }

    return d;
}

// The state after `action` ran from `state` (Failed when the decision marked
// it so) and succeeded or not. A failed Start leaves the input Stopped: the
// caller's start never worked, and the caller decides whether to try again.
// A failed restart leaves it Failed, to be retried after the back-off.
inline InputLife input_life_after(InputLife state, InputLifeAction action, bool action_ok)
{
    switch (action)
    {
        case InputLifeAction::None:          return state;
        case InputLifeAction::Start:         return action_ok ? InputLife::Running : InputLife::Stopped;
        case InputLifeAction::Stop:          return InputLife::Stopped;
        case InputLifeAction::StopThenStart: return action_ok ? InputLife::Running : InputLife::Failed;
    }
    return state;
}

// =============================================================================
// InputLifecycle -- the lock and the state around the table for one input.
//
// drive() is the only way an input is started or stopped. It takes the lock
// (or, for the watchdog, tries to: the main thread must not queue behind a
// control client that is mid-stop), decides, runs the action through the
// operations it is given, and records the outcome. The operations are
// InputChannel::start(), the monitor's full teardown and
// InputChannel::is_running() in the daemon, and fakes in the tests.
//
// Two back-offs feed a restart: after a failed restart, backoff_s; and an
// input that dies within quick_death_s of a restart is not restarted again
// until backoff_s after that restart.
// =============================================================================

class InputLifecycle
{
public:
    struct Ops
    {
        std::function<bool(std::string*)> start;   // true when the input started
        std::function<bool()>             stop;    // full teardown; true when it was feeding the output
        std::function<bool()>             alive;   // its threads are running
    };

    struct Result
    {
        InputLifeAck    ack             = InputLifeAck::Ok;
        InputLifeAction action          = InputLifeAction::None;
        bool            action_ok       = true;    // the action (if any) succeeded
        bool            became_failed   = false;   // this call found the threads dead
        bool            stop_was_active = false;
        double          waiting_until   = 0.0;     // a wanted failed input held by a back-off
        bool            quick_death     = false;   // ...the quick-death one
        bool            skipped         = false;   // try_only found the lock busy
    };

    void set_timing(double quick_death_s, double backoff_s)
    {
        _quick_death_s = quick_death_s;
        _backoff_s     = backoff_s;
    }

    Result drive(InputLifeEvent ev, double now, const Ops& ops, std::string* err,
                 bool try_only = false)
    {
        Result r;
        std::unique_lock<std::mutex> lock(_mutex, std::defer_lock);
        if (try_only)
        {
            if (!lock.try_lock())
            {
                r.skipped = true;
                r.ack     = InputLifeAck::NotApplicable;
                return r;
            }
        }
        else
        {
            lock.lock();
        }

        InputLifeCtx ctx;
        ctx.wanted           = _wanted;
        ctx.threads_alive    = ops.alive();
        ctx.now              = now;
        ctx.retry_not_before = _retry_not_before;
        double quick_not_before = 0.0;
        if (ev == InputLifeEvent::Tick && _restarted_at > 0.0 && now - _restarted_at < _quick_death_s)
        {
            quick_not_before     = std::max(now, _restarted_at + _backoff_s);
            ctx.retry_not_before = std::max(ctx.retry_not_before, quick_not_before);
        }

        const InputLifeDecision d = decide_input_lifecycle(_state, ev, ctx);
        if (d.impossible)
        {
            r.ack = InputLifeAck::NotApplicable;
            return r;
        }
        if (d.set_wanted)
            set_wanted(d.wanted);

        InputLife from = _state;
        if (d.mark_failed)
        {
            from            = InputLife::Failed;
            r.became_failed = true;
            publish(InputLife::Failed);
        }

        r.ack    = d.ack;
        r.action = d.action;
        switch (d.action)
        {
            case InputLifeAction::None:
                if (ev == InputLifeEvent::Tick && from == InputLife::Failed && _wanted
                    && now < ctx.retry_not_before)
                {
                    r.waiting_until = ctx.retry_not_before;
                    r.quick_death   = quick_not_before >= ctx.retry_not_before;
                }
                break;
            case InputLifeAction::Start:
                publish(InputLife::Starting);
                r.action_ok = ops.start(err);
                break;
            case InputLifeAction::Stop:
                publish(InputLife::Stopping);
                r.stop_was_active = ops.stop();
                break;
            case InputLifeAction::StopThenStart:
                publish(InputLife::Stopping);
                r.stop_was_active = ops.stop();
                publish(InputLife::Starting);
                r.action_ok = ops.start(err);
                break;
        }

        if (d.action == InputLifeAction::Start && !r.action_ok)
            set_wanted(false);
        if (d.action == InputLifeAction::StopThenStart)
        {
            if (r.action_ok)
                _restarted_at = now;
            else
                _retry_not_before = now + _backoff_s;
        }
        publish(input_life_after(from, d.action, r.action_ok));
        return r;
    }

    // Lock-free mirrors for get_status.
    InputLife state() const { return static_cast<InputLife>(_state_fast.load(std::memory_order_acquire)); }
    bool      wanted() const { return _wanted_fast.load(std::memory_order_acquire); }

private:
    void publish(InputLife state)
    {
        _state = state;
        _state_fast.store(static_cast<uint8_t>(state), std::memory_order_release);
    }

    void set_wanted(bool wanted)
    {
        _wanted = wanted;
        _wanted_fast.store(wanted, std::memory_order_release);
    }

    std::mutex           _mutex;   // control clients and the main thread only
    InputLife            _state            = InputLife::Stopped;
    bool                 _wanted           = false;
    double               _retry_not_before = 0.0;
    double               _restarted_at     = 0.0;
    double               _quick_death_s    = 5.0;
    double               _backoff_s        = 5.0;
    std::atomic<uint8_t> _state_fast{static_cast<uint8_t>(InputLife::Stopped)};
    std::atomic<bool>    _wanted_fast{false};
};
