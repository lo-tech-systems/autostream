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
// No dependencies; included by autostream_monitor.h and by unit tests.
// =============================================================================

#pragma once

#include <cstdint>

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
