// =============================================================================
// test_replay_session.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Unit tests for decide_replay_step() (autostream_replay_session.h): every
// row of the table, in its first-match-wins order.
// =============================================================================

#include "autostream_replay_session.h"

#include <cstdio>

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

using P = ReplayPhase;
using D = ReplayDo;
using E = ReplayEnd;
using L = ReplayLast;

static bool is(const ReplayStep& s, P next, D action, E end = E::None)
{
    return s.next == next && s.action == action && s.end == end;
}

static ReplayInputs in(L last = L::None)
{
    ReplayInputs i;
    i.last = last;
    return i;
}

static void test_idle()
{
    ReplayInputs i = in();
    CHECK(is(decide_replay_step(P::Idle, i), P::Idle, D::Wait), "nothing asked: wait");
    i.start_pending = true;
    CHECK(is(decide_replay_step(P::Idle, i), P::Starting, D::Init), "a start: initialise");
    i.aborted = true;
    CHECK(is(decide_replay_step(P::Idle, i), P::Starting, D::Init),
          "a start already aborted still starts, so that it reports its end");
}

static void test_starting()
{
    ReplayInputs i = in(L::InitOk);
    i.aborted = true;
    CHECK(is(decide_replay_step(P::Starting, i), P::Ending, D::ReportEnded, E::Aborted),
          "aborted while starting: end, reported (an abort that overtook the start)");

    i = in(L::InitFailed);
    CHECK(is(decide_replay_step(P::Starting, i), P::Ending, D::ReportEnded, E::InitFailed),
          "init failed: end");

    i = in(L::InitOk);
    i.fade_requested = true;
    CHECK(is(decide_replay_step(P::Starting, i), P::Fading, D::PlaySlice),
          "a fade asked for during init is honoured");

    i = in(L::InitOk);
    CHECK(is(decide_replay_step(P::Starting, i), P::Playing, D::PlaySlice), "init ok: play");
}

static void test_playing()
{
    ReplayInputs i = in(L::SliceOk);
    i.aborted        = true;
    i.fade_requested = true;
    i.seek_pending   = true;
    CHECK(is(decide_replay_step(P::Playing, i), P::Ending, D::ReportEnded, E::Aborted),
          "an abort wins over everything");

    i = in(L::SliceError);
    i.fade_requested = true;
    CHECK(is(decide_replay_step(P::Playing, i), P::Ending, D::ReportEnded, E::DecodeError),
          "a decode error ends the session before a fade");

    i = in(L::SliceOk);
    i.fade_requested = true;
    i.seek_pending   = true;
    CHECK(is(decide_replay_step(P::Playing, i), P::Fading, D::PlaySlice), "a fade wins over a seek");

    i = in(L::PushBlocked);
    i.source_active = false;
    CHECK(is(decide_replay_step(P::Playing, i), P::Ending, D::ReportEnded, E::SourceLost),
          "blocked with the source gone: end");

    i = in(L::PushBlocked);
    i.source_active = true;
    CHECK(is(decide_replay_step(P::Playing, i), P::Playing, D::PlaySlice),
          "blocked with the source active: keep pushing");

    i = in(L::SliceOk);
    i.seek_pending = true;
    CHECK(is(decide_replay_step(P::Playing, i), P::Playing, D::Seek), "a seek");

    i = in(L::SliceOk);
    CHECK(is(decide_replay_step(P::Playing, i), P::Playing, D::PlaySlice), "carry on");
}

static void test_fading()
{
    ReplayInputs i = in(L::SliceOk);
    i.aborted   = true;
    i.gain_zero = true;
    CHECK(is(decide_replay_step(P::Fading, i), P::Ending, D::ReportEnded, E::Aborted), "abort first");

    i = in(L::SliceError);
    i.gain_zero = true;
    CHECK(is(decide_replay_step(P::Fading, i), P::Ending, D::ReportEnded, E::FadeComplete),
          "faded out: a normal end, even with a decode error in the same step");

    i = in(L::SliceError);
    CHECK(is(decide_replay_step(P::Fading, i), P::Ending, D::ReportEnded, E::DecodeError), "decode error");

    i = in(L::SliceOk);
    i.seek_pending = true;
    CHECK(is(decide_replay_step(P::Fading, i), P::Fading, D::PlaySlice), "a seek is ignored while fading");

    i = in(L::PushBlocked);
    i.source_active = false;
    CHECK(is(decide_replay_step(P::Fading, i), P::Fading, D::PlaySlice),
          "fading: keep going until the gain reaches zero");
}

static void test_ending()
{
    ReplayInputs i = in();
    i.start_pending = true;
    CHECK(is(decide_replay_step(P::Ending, i), P::Idle, D::Wait), "ending always returns to idle first");
}

static void test_failure_kinds()
{
    CHECK(replay_end_is_failure(E::InitFailed) && replay_end_is_failure(E::DecodeError)
          && replay_end_is_failure(E::SourceLost), "the three failures");
    CHECK(!replay_end_is_failure(E::FadeComplete) && !replay_end_is_failure(E::Aborted)
          && !replay_end_is_failure(E::None), "the rest are not");
}

int main()
{
    test_idle();
    test_starting();
    test_playing();
    test_fading();
    test_ending();
    test_failure_kinds();

    std::printf("%d tests, %d failed\n", g_tests, g_failed);
    return g_failed == 0 ? 0 : 1;
}
