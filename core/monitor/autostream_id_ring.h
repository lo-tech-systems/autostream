// autostream_id_ring.h -- the identification snapshot ring (16 kHz mono).
//
// Each input's process thread, and the replay thread, write the audio used
// for track identification into one of these; a control thread copies the
// most recent seconds out (get_id_snapshot). The copy holds the ring's lock
// for up to a few hundred microseconds, so the writer never waits for it: it
// try-locks, and if a snapshot is in progress the block's samples go to a
// small preallocated carry buffer and are written ahead of the next block.
// Samples that do not fit the carry buffer are dropped and counted
// (carry_dropped()); nothing is reordered.
//
// Threads: write() from one writer thread. allocate()/reset() only while
// that writer is not writing (before it starts, or from the writer thread
// itself). snapshot() from any thread.
//
// Header-only, tested in tests/test_id_ring.cpp.

#pragma once

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>

class IdSnapshotRing
{
public:
    // frames: the ring's size, a power of two. carry_frames: how much one
    // blocked write may hold back (several blocks' worth).
    explicit IdSnapshotRing(unsigned frames, unsigned carry_frames = 8192)
        : _frames(frames), _mask(frames - 1u), _carry_frames(carry_frames)
    {
    }

    // Allocates the ring (first call only) and empties it. Zero-fills when
    // `zero` is set (a fresh replay session), otherwise keeps old storage
    // contents, which are unreachable once emptied.
    void allocate(bool zero = false)
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_buf.size() != _frames || zero)
            _buf.assign(_frames, 0);
        if (_carry.size() != _carry_frames)
            _carry.assign(_carry_frames, 0);
        _write_pos    = 0;
        _avail        = 0;
        _carry_len    = 0;
        _allocated.store(true, std::memory_order_release);
    }

    bool allocated() const { return _allocated.load(std::memory_order_acquire); }

    // Writer thread. Never blocks.
    void write(const int16_t* data, unsigned count)
    {
        if (count == 0 || !allocated())
            return;
        std::unique_lock<std::mutex> lock(_mutex, std::try_to_lock);
        if (!lock.owns_lock())
        {
            const unsigned room = _carry_frames - _carry_len;
            const unsigned take = std::min(room, count);
            std::memcpy(_carry.data() + _carry_len, data, take * sizeof(int16_t));
            _carry_len += take;
            if (take < count)
                _carry_dropped.fetch_add(count - take, std::memory_order_relaxed);
            return;
        }
        if (_carry_len > 0)
        {
            put_locked(_carry.data(), _carry_len);
            _carry_len = 0;
        }
        put_locked(data, count);
    }

    // Any thread. Copies up to max_frames of the most recent audio, oldest
    // first; returns how many.
    unsigned snapshot(int16_t* out, unsigned max_frames) const
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_buf.empty())
            return 0;
        const unsigned avail = std::min(_avail, max_frames);
        if (avail == 0)
            return 0;
        const unsigned start  = (_write_pos - avail) & _mask;
        const unsigned to_end = _frames - start;
        if (avail <= to_end)
            std::memcpy(out, _buf.data() + start, avail * sizeof(int16_t));
        else
        {
            std::memcpy(out, _buf.data() + start, to_end * sizeof(int16_t));
            std::memcpy(out + to_end, _buf.data(), (avail - to_end) * sizeof(int16_t));
        }
        return avail;
    }

    uint64_t carry_dropped() const { return _carry_dropped.load(std::memory_order_relaxed); }

    // Tests only: hold the lock as a long snapshot would.
    std::mutex& mutex_for_test() { return _mutex; }

private:
    void put_locked(const int16_t* data, unsigned count)
    {
        const unsigned wp = _write_pos;
        for (unsigned i = 0; i < count; ++i)
            _buf[(wp + i) & _mask] = data[i];
        _write_pos = wp + count;
        _avail     = std::min(_avail + count, _frames);
    }

    const unsigned       _frames;
    const unsigned       _mask;
    const unsigned       _carry_frames;

    mutable std::mutex   _mutex;
    std::vector<int16_t> _buf;               // _frames entries once allocated
    unsigned             _write_pos = 0;     // total frames written; & _mask for the index
    unsigned             _avail     = 0;     // frames readable; saturates at _frames
    std::atomic<bool>    _allocated{false};

    // Writer thread only.
    std::vector<int16_t> _carry;
    unsigned             _carry_len = 0;
    std::atomic<uint64_t> _carry_dropped{0};
};
