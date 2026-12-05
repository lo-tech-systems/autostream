// autostream_control_accept.h -- what the control server's accept loop does
// when accept() fails.
//
// Before, any failure ended the loop, and with it the control socket for the
// life of the daemon: a burst of EMFILE (too many open files) or an EINTR was
// enough to leave the coordinator unable to reconnect. Header-only, tested in
// tests/test_control_accept.cpp.

#pragma once

#include <cerrno>

enum class AcceptErrorAction
{
    RetryNow,     // transient: the call was interrupted or the peer gave up
    RetryLater,   // out of descriptors or memory: warn, wait a little, try again
    Stop,         // anything else (the socket was shut down, a real fault)
};

inline AcceptErrorAction accept_error_action(int err)
{
    switch (err)
    {
        case EINTR:
        case ECONNABORTED:
        case EAGAIN:
#if EWOULDBLOCK != EAGAIN
        case EWOULDBLOCK:
#endif
            return AcceptErrorAction::RetryNow;
        case EMFILE:
        case ENFILE:
        case ENOBUFS:
        case ENOMEM:
            return AcceptErrorAction::RetryLater;
        default:
            return AcceptErrorAction::Stop;
    }
}

// How long the loop waits before trying again after RetryLater.
inline constexpr int kAcceptRetryLaterMs = 200;
