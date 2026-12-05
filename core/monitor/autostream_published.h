// autostream_published.h -- a value a cold thread publishes for an audio
// thread to pick up, without a lock (a sequence lock).
//
// The writer side (a control thread) holds whatever mutex already serialises
// its updates; write() itself takes none. The reader (a real-time thread)
// calls read_if_changed() once per block: it never waits and never loops, so
// a writer descheduled half-way through cannot hold the audio thread up. If
// it catches a write in progress it returns false, and the next block tries
// again.
//
// The value is held as atomic 32-bit words, so a read racing a write is not a
// data race in the language sense (TSan-clean); on aarch64 these are plain
// loads and stores.
//
// Header-only, tested in tests/test_published.cpp.

#pragma once

#include <atomic>
#include <cstdint>
#include <cstring>
#include <type_traits>

template <typename T>
class Published
{
    static_assert(std::is_trivially_copyable<T>::value, "Published<T> copies T as raw words");

public:
    Published() : Published(T{}) {}

    explicit Published(const T& initial)
    {
        store_words(initial);
        _seq.store(2, std::memory_order_release);   // even, and != a reader's initial 0
    }

    // One writer at a time (callers serialise with their own mutex).
    void write(const T& value)
    {
        const uint32_t s = _seq.load(std::memory_order_relaxed);
        _seq.store(s + 1, std::memory_order_relaxed);          // odd: write in progress
        // Each word is a release store, so the odd sequence is visible before
        // any word of the new value is (no fences: TSan models these).
        store_words(value, std::memory_order_release);
        _seq.store(s + 2, std::memory_order_release);          // even: complete
    }

    // Wait-free. True, with `out` filled and `seen_seq` advanced, when a value
    // newer than `seen_seq` was read whole; false when there is nothing new or
    // a write was in progress (try again on the next call). Start seen_seq at 0
    // to get the current value on the first call.
    bool read_if_changed(T& out, uint32_t& seen_seq) const
    {
        const uint32_t s1 = _seq.load(std::memory_order_acquire);
        if (s1 == seen_seq || (s1 & 1u))
            return false;
        uint32_t words[kWords];
        for (size_t i = 0; i < kWords; ++i)
            words[i] = _words[i].load(std::memory_order_acquire);   // the re-check below cannot pass them
        if (_seq.load(std::memory_order_relaxed) != s1)
            return false;
        std::memcpy(&out, words, sizeof(T));
        seen_seq = s1;
        return true;
    }

private:
    static constexpr size_t kWords = (sizeof(T) + sizeof(uint32_t) - 1) / sizeof(uint32_t);

    void store_words(const T& value, std::memory_order order = std::memory_order_relaxed)
    {
        uint32_t words[kWords] = {};
        std::memcpy(words, &value, sizeof(T));
        for (size_t i = 0; i < kWords; ++i)
            _words[i].store(words[i], order);
    }

    std::atomic<uint32_t> _seq{0};
    std::atomic<uint32_t> _words[kWords] = {};
};
