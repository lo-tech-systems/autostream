// =============================================================================
// autostream_replay_session.h
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// One replay session's steps, as a pure decision table. The replay thread
// gathers what it knows (the requests latched against the session's
// number, the mixer's view of the Replay source, and how its last action
// went), asks decide_replay_step() what to do next, and does that one thing.
//
// Requests are latched against a session number rather than stored in one
// slot, so a later request cannot erase an earlier one, a request made while
// the session is still starting is honoured once it is playing, and a stale
// one names a session that is already over. Every session that starts
// reports its end, however it ends.
//
//   Idle --start--> Starting --init ok--> Playing --fade--> Fading --gain 0--> Ending --> Idle
//                            --init failed / aborted--> Ending
//
// No dependencies; included by autostream_monitor.h and by unit tests.
// =============================================================================

#pragma once

#include <cstdint>

enum class ReplayPhase : uint8_t { Idle, Starting, Playing, Fading, Ending };

// Why a session ended. FadeComplete is the normal end of a live takeover;
// InitFailed, DecodeError and SourceLost are failures the controller backs
// off from.
enum class ReplayEnd : uint8_t { None, FadeComplete, Aborted, InitFailed, DecodeError, SourceLost, Completed };

enum class ReplayDo : uint8_t { Wait, Init, PlaySlice, Seek, ReportEnded };

// How the thread's last action went.
enum class ReplayLast : uint8_t { None, InitOk, InitFailed, SliceOk, SliceError, PushBlocked, Completed };

struct ReplayInputs
{
    bool       start_pending  = false;   // a session newer than the last one ended was asked to start
    bool       aborted        = false;   // this session was aborted, or the thread is stopping
    bool       fade_requested = false;   // a fade-out was asked for this session
    bool       seek_pending   = false;   // a seek was asked for this session
    bool       gain_zero      = false;   // the mixer's Replay source has faded to zero
    bool       source_active  = false;   // the mixer's Replay source is active
    ReplayLast last           = ReplayLast::None;
};

struct ReplayStep
{
    ReplayPhase next   = ReplayPhase::Idle;
    ReplayDo    action = ReplayDo::Wait;
    ReplayEnd   end    = ReplayEnd::None;   // set with ReportEnded
};

inline bool replay_end_is_failure(ReplayEnd end)
{
    return end == ReplayEnd::InitFailed || end == ReplayEnd::DecodeError
        || end == ReplayEnd::SourceLost;
}

inline ReplayStep decide_replay_step(ReplayPhase phase, const ReplayInputs& in)
{
    auto end = [](ReplayEnd why) { return ReplayStep{ReplayPhase::Ending, ReplayDo::ReportEnded, why}; };

    switch (phase)
    {
        case ReplayPhase::Idle:
            if (in.start_pending)
                return {ReplayPhase::Starting, ReplayDo::Init, ReplayEnd::None};
            return {ReplayPhase::Idle, ReplayDo::Wait, ReplayEnd::None};

        case ReplayPhase::Starting:
            if (in.aborted)
                return end(ReplayEnd::Aborted);
            if (in.last == ReplayLast::InitFailed)
                return end(ReplayEnd::InitFailed);
            if (in.last == ReplayLast::InitOk)
                return {in.fade_requested ? ReplayPhase::Fading : ReplayPhase::Playing,
                        ReplayDo::PlaySlice, ReplayEnd::None};
            return {ReplayPhase::Starting, ReplayDo::Init, ReplayEnd::None};

        case ReplayPhase::Playing:
            if (in.aborted)
                return end(ReplayEnd::Aborted);
            if (in.last == ReplayLast::SliceError)
                return end(ReplayEnd::DecodeError);
            if (in.last == ReplayLast::Completed)
                return end(ReplayEnd::Completed);
            if (in.fade_requested)
                return {ReplayPhase::Fading, ReplayDo::PlaySlice, ReplayEnd::None};
            if (in.last == ReplayLast::PushBlocked && !in.source_active)
                return end(ReplayEnd::SourceLost);
            if (in.seek_pending)
                return {ReplayPhase::Playing, ReplayDo::Seek, ReplayEnd::None};
            return {ReplayPhase::Playing, ReplayDo::PlaySlice, ReplayEnd::None};

        case ReplayPhase::Fading:
            if (in.aborted)
                return end(ReplayEnd::Aborted);
            if (in.gain_zero)
                return end(ReplayEnd::FadeComplete);
            if (in.last == ReplayLast::SliceError)
                return end(ReplayEnd::DecodeError);
            return {ReplayPhase::Fading, ReplayDo::PlaySlice, ReplayEnd::None};   // a seek is ignored

        case ReplayPhase::Ending:
            return {ReplayPhase::Idle, ReplayDo::Wait, ReplayEnd::None};
    }
    return {ReplayPhase::Idle, ReplayDo::Wait, ReplayEnd::None};
}
