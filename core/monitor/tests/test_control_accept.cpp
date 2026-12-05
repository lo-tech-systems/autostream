// =============================================================================
// test_control_accept.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// accept_error_action(): which accept() failures the control server rides
// out and which end its accept loop.
// =============================================================================

#include "autostream_control_accept.h"

#include <cstdio>
#include <initializer_list>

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

int main()
{
    for (int e : {EINTR, ECONNABORTED, EAGAIN, EWOULDBLOCK})
        CHECK(accept_error_action(e) == AcceptErrorAction::RetryNow, "transient: retry at once");

    for (int e : {EMFILE, ENFILE, ENOBUFS, ENOMEM})
        CHECK(accept_error_action(e) == AcceptErrorAction::RetryLater,
              "out of descriptors or memory: wait, then retry");

    // EINVAL is what accept() returns once stop() has shut the socket down.
    for (int e : {EINVAL, EBADF, ENOTSOCK, EOPNOTSUPP, EFAULT, 0})
        CHECK(accept_error_action(e) == AcceptErrorAction::Stop, "anything else ends the loop");

    CHECK(kAcceptRetryLaterMs > 0 && kAcceptRetryLaterMs <= 1000, "a short wait");

    std::printf("%d tests, %d failed\n", g_tests, g_failed);
    return g_failed == 0 ? 0 : 1;
}
