// autostream_command_slot.h -- hand one command at a time to a real-time
// thread, which applies it between blocks.
//
// A control thread that needs something done on a real-time thread's own
// state (swap the FIFO path, take the auto-trim) posts a command that lives
// on its own stack and waits for it to be done; the real-time thread picks
// it up with one atomic exchange at a point where nothing else is in flight,
// applies it and marks it done. No lock is shared with the real-time thread:
// the post mutex only serialises control threads.
//
// If the real-time thread does not take the command within the timeout, the
// poster takes it back (the slot is emptied by compare-exchange) and is told
// it was not applied; if the thread took it in that instant, the poster waits
// for it to finish instead. Either way the command is never touched after
// post() returns.
//
// Header-only, tested in tests/test_command_slot.cpp.

#pragma once

#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>

// Cmd must have a member `std::atomic<bool> done`.
template <typename Cmd>
class CommandSlot
{
public:
    // Control threads. `wake` nudges the real-time thread if it may be idle.
    // True once the command has been applied; false if it was taken back
    // unapplied after `timeout`.
    template <typename Wake>
    bool post(Cmd& cmd, Wake&& wake, std::chrono::milliseconds timeout)
    {
        std::lock_guard<std::mutex> lock(_post_mutex);
        cmd.done.store(false, std::memory_order_relaxed);
        _slot.store(&cmd, std::memory_order_release);
        wake();

        const auto deadline = std::chrono::steady_clock::now() + timeout;
        for (;;)
        {
            if (cmd.done.load(std::memory_order_acquire))
                return true;
            if (std::chrono::steady_clock::now() >= deadline)
            {
                Cmd* expected = &cmd;
                if (_slot.compare_exchange_strong(expected, nullptr, std::memory_order_acq_rel))
                    return false;   // never taken: not applied
                // Taken just now: it is being applied; wait for that.
                while (!cmd.done.load(std::memory_order_acquire))
                    std::this_thread::sleep_for(std::chrono::microseconds(200));
                return true;
            }
            std::this_thread::sleep_for(std::chrono::microseconds(200));
        }
    }

    // The real-time thread: the posted command, or nullptr. One exchange.
    // After applying it, call finish().
    Cmd* take() { return _slot.exchange(nullptr, std::memory_order_acquire); }

    static void finish(Cmd& cmd) { cmd.done.store(true, std::memory_order_release); }

private:
    std::atomic<Cmd*> _slot{nullptr};
    std::mutex        _post_mutex;
};
