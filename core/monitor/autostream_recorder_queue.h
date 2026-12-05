// autostream_recorder_queue.h -- the queue between the input process
// threads and the repeat recorder's worker.
//
// One item ring per input, each written only by that input's process thread,
// so anything an input posts is ordered exactly against its own blocks. Every
// item carries a stamp from one shared counter; the worker takes the item
// with the lowest stamp among the ring heads, which orders inputs against
// each other as well as a shared lock would have.
//
// Block samples go to one shared float ring. Normally only the recording's
// origin input writes it, but while the origin changes two process threads
// can both be admitted for a block or two. A writer flag makes the float
// ring single-writer at every instant: an input that finds it taken drops
// its block (counted) instead of waiting, so no real-time thread ever blocks
// here. The flag is taken with one atomic exchange; uncontended, which is
// all but always, that is the whole cost.
//
// Header-only and free of the encoder libraries, so it is tested on its own
// (tests/test_recorder_queue.cpp).

#pragma once

#include "autostream_spsc_ring.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

struct RecorderItem
{
    enum class Kind : uint8_t { Block, CaptureStarted, CaptureStopped, ProbationBlock };

    Kind     kind                = Kind::Block;
    bool     above_threshold     = false;   // Block
    bool     immediate_interrupt = false;   // CaptureStarted
    uint8_t  input               = 0;       // 1-based input index
    uint32_t frames              = 0;       // Block
    uint32_t epoch               = 0;       // CaptureStarted: the input's stop count when posted
    uint64_t seq                 = 0;       // order stamp, shared by all inputs
    uint64_t sample_pos          = 0;       // Block: float ring position of its first sample
    double   posted              = 0.0;     // edges: monotonic seconds when posted
                                            // (ProbationBlock: the block's own time)
    // ProbationBlock: the block's SignalTime, held as floats to keep the
    // item small (block-length durations; float is ample).
    float    signal_seconds      = 0.0f;
    float    signal_trailing     = 0.0f;
    bool     signal_gap          = false;
};

class RecorderQueue
{
public:
    static constexpr int    kInputs       = 3;
    static constexpr size_t kItemRingSize = 2048;

    // sample_floats: the float ring's size (a power of two).
    explicit RecorderQueue(size_t sample_floats)
        : _samples(sample_floats)
    {
        for (auto& r : _items)
            r.reset(kItemRingSize);
    }

    // ── Producer: input `input`'s process thread only ──────────────────────

    // Queues one block of interleaved stereo floats. Never blocks. False when
    // it was dropped: no room in either ring, another input holds the float
    // ring this instant, or an input index out of range.
    bool push_block(int input, const float* interleaved, int frames, bool above_threshold)
    {
        if (input < 1 || input > kInputs || frames <= 0)
            return false;
        SpscRing<RecorderItem>& items = _items[input - 1];
        const size_t n_floats = static_cast<size_t>(frames) * 2u;

        if (_sample_writer.exchange(true, std::memory_order_acquire))
            return false;

        bool ok = n_floats <= _samples.write_available() && items.write_available() > 0;
        if (ok)
        {
            RecorderItem item;
            item.kind            = RecorderItem::Kind::Block;
            item.above_threshold = above_threshold;
            item.input           = static_cast<uint8_t>(input);
            item.frames          = static_cast<uint32_t>(frames);
            item.sample_pos      = _samples.write_position();
            // Stamped inside the flag, so stamp order is float ring order.
            item.seq             = _seq.fetch_add(1, std::memory_order_relaxed);
            _samples.write(interleaved, n_floats);
            items.write(&item, 1);
        }
        _sample_writer.store(false, std::memory_order_release);
        return ok;
    }

    // Queues one edge (any kind but Block) behind everything this input has
    // already queued. Never blocks. False when the input's ring is full or
    // the index is out of range.
    bool push_edge(int input, RecorderItem item)
    {
        if (input < 1 || input > kInputs || item.kind == RecorderItem::Kind::Block)
            return false;
        SpscRing<RecorderItem>& items = _items[input - 1];
        if (items.write_available() == 0)
            return false;
        item.input = static_cast<uint8_t>(input);
        item.seq   = _seq.fetch_add(1, std::memory_order_relaxed);
        items.write(&item, 1);
        return true;
    }

    // ── Consumer: the recorder worker only ─────────────────────────────────

    // Takes the next item in stamp order. For a Block, its samples are
    // copied into `samples` (resized as needed). False when nothing is queued.
    bool pop(RecorderItem& item, std::vector<float>& samples)
    {
        // A Block whose samples do not start at the float ring's read
        // position has an earlier block queued on another input that this
        // scan did not see yet (that input pushed it before this one, but the
        // scan read its ring first). Having seen the later one, the earlier
        // one is now visible, so one more scan finds it.
        for (int attempt = 0; attempt < 2; ++attempt)
        {
            int best = -1;
            RecorderItem head;
            for (int i = 0; i < kInputs; ++i)
            {
                if (_items[i].read_available() == 0)
                    continue;
                RecorderItem h;
                _items[i].peek(&h, 1);
                if (best < 0 || h.seq < head.seq)
                {
                    best = i;
                    head = h;
                }
            }
            if (best < 0)
                return false;

            if (head.kind == RecorderItem::Kind::Block
                && head.sample_pos != _samples.read_position() && attempt == 0)
                continue;

            _items[best].skip(1);
            item = head;
            if (head.kind == RecorderItem::Kind::Block)
            {
                const size_t n_floats = static_cast<size_t>(head.frames) * 2u;
                // Never expected; would mean the float ring and the items
                // disagree. Realign rather than read another block's samples.
                if (head.sample_pos != _samples.read_position())
                    _samples.skip_to(static_cast<size_t>(head.sample_pos));
                if (samples.size() < n_floats)
                    samples.resize(n_floats);
                _samples.read(samples.data(), n_floats);
            }
            return true;
        }
        return false;
    }

    // Nothing queued on any input. Consumer, or any thread as a hint.
    bool empty() const
    {
        for (const auto& r : _items)
            if (r.read_available() != 0)
                return false;
        return true;
    }

    // Frames of block samples queued and not yet taken.
    uint64_t queued_frames() const
    {
        return static_cast<uint64_t>(_samples.read_available()) / 2u;
    }

private:
    SpscRing<float>        _samples;
    SpscRing<RecorderItem> _items[kInputs];
    std::atomic<uint64_t>  _seq{0};
    std::atomic<bool>      _sample_writer{false};
};
