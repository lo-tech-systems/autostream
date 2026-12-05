// =============================================================================
// autostream_pi_mutex.h
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// PiMutex: a mutex with priority inheritance, for a lock that a real-time
// thread shares with ordinary ones. While a normal-priority thread holds it
// and a SCHED_FIFO thread waits, the holder runs at the waiter's priority,
// so another thread cannot pre-empt the holder and leave the real-time
// thread waiting behind it. std::mutex cannot ask for this.
//
// Meets BasicLockable and Lockable, so std::lock_guard, std::unique_lock and
// std::condition_variable_any work with it. Linux (pthreads) only, like the
// rest of the daemon. If the platform refuses the protocol the mutex still
// works, as an ordinary one; inherits_priority() says which.
// =============================================================================

#pragma once

#include <pthread.h>

class PiMutex
{
public:
    PiMutex()
    {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        _inherits = pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) == 0;
        if (pthread_mutex_init(&_m, &attr) != 0)
        {
            _inherits = false;
            pthread_mutex_init(&_m, nullptr);
        }
        pthread_mutexattr_destroy(&attr);
    }

    ~PiMutex() { pthread_mutex_destroy(&_m); }

    PiMutex(const PiMutex&)            = delete;
    PiMutex& operator=(const PiMutex&) = delete;

    void lock()     { pthread_mutex_lock(&_m); }
    void unlock()   { pthread_mutex_unlock(&_m); }
    bool try_lock() { return pthread_mutex_trylock(&_m) == 0; }

    bool inherits_priority() const { return _inherits; }

private:
    pthread_mutex_t _m;
    bool            _inherits = false;
};
