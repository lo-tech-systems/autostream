// autostream_wake.h -- a futex-backed wake-up between two threads.
//
// One thread waits for "something changed" up to a deadline; others call
// notify(). The waiter passes the sequence number it last saw: the kernel
// compares the word atomically as it goes to sleep, so a notify that lands
// between the waiter's check and its sleep is never lost. notify() makes the
// system call only while someone is waiting.
//
// Linux only (the daemon's one platform). Header-only, tested in
// tests/test_wake_word.cpp.

#pragma once

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <ctime>

#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>

class WakeWord
{
public:
    uint32_t seq() const { return _seq.load(std::memory_order_acquire); }

    // Any thread.
    void notify()
    {
        _seq.fetch_add(1, std::memory_order_seq_cst);
        if (_waiting.load(std::memory_order_seq_cst))
            futex(FUTEX_WAKE_PRIVATE, 1, nullptr);
    }

    // One waiter at a time. Returns when seq() differs from `seen` or the
    // deadline passes (or spuriously, rarely; the caller re-checks).
    void wait_until(uint32_t seen, std::chrono::steady_clock::time_point deadline)
    {
        _waiting.store(true, std::memory_order_seq_cst);
        while (_seq.load(std::memory_order_seq_cst) == seen)
        {
            const auto left = deadline - std::chrono::steady_clock::now();
            if (left <= std::chrono::steady_clock::duration::zero())
                break;
            const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(left).count();
            struct timespec ts;
            ts.tv_sec  = static_cast<time_t>(ns / 1000000000LL);
            ts.tv_nsec = static_cast<long>(ns % 1000000000LL);
            futex(FUTEX_WAIT_PRIVATE, seen, &ts);   // returns at once if the word moved
        }
        _waiting.store(false, std::memory_order_relaxed);
    }

private:
    long futex(int op, uint32_t val, const struct timespec* timeout)
    {
        static_assert(sizeof(std::atomic<uint32_t>) == sizeof(uint32_t), "futex word");
        return syscall(SYS_futex, reinterpret_cast<uint32_t*>(&_seq), op, val, timeout, nullptr, 0);
    }

    std::atomic<uint32_t> _seq{0};
    std::atomic<bool>     _waiting{false};
};
