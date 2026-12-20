// =============================================================================
// autostream_mp2_decoder.h
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
// =============================================================================
#pragma once

#include <mpg123.h>

#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>


// =============================================================================
// Mp2Decoder — libmpg123 wrapper for the replay path
//
// Not part of the RepeatEncoder hierarchy (decode, not encode); shared by the replay
// path and DVR track snapshots, keeping <mpg123.h> out of the shared
// monitor header. Forces s16/output_rate/stereo output regardless of
// what mpg123 auto-detects from the MP2 frame headers, since the recording is
// always made at the monitor's own output rate (the decoder forces the
// output format to s16/output_rate/stereo).
// =============================================================================

class Mp2Decoder
{
public:
    explicit Mp2Decoder(int sample_rate_hz)
        : _sample_rate_hz(sample_rate_hz)
    {
        static std::once_flag once;
        std::call_once(once, []() { mpg123_init(); });   // process-wide; safe to call once ever

        int err = 0;
        _mh = mpg123_new(nullptr, &err);
        if (!_mh)
            return;

        mpg123_param(_mh, MPG123_FLAGS, MPG123_QUIET, 0);
        // Disable mpg123's default resync byte limit (1024): a seek can
        // land mid-frame (pointer-shift semantics, no frame-boundary
        // search), and at the highest bitrate this ladder allows
        // (384 kbps, 1152-byte frames) the default limit is shorter than a
        // single frame, so a resync could fail outright. -1 means
        // unlimited.
        mpg123_param(_mh, MPG123_RESYNC_LIMIT, -1, 0);
        // Force a single fixed output format; reject anything else so a
        // format surprise never silently changes the pipe's byte layout.
        mpg123_format_none(_mh);
        if (mpg123_format(_mh, sample_rate_hz, MPG123_STEREO, MPG123_ENC_SIGNED_16) != MPG123_OK)
        {
            mpg123_delete(_mh);
            _mh = nullptr;
            return;
        }
        if (mpg123_open_feed(_mh) != MPG123_OK)
        {
            mpg123_delete(_mh);
            _mh = nullptr;
        }
    }

    // Discards all buffered bitstream state -- any fed-but-undecoded bytes
    // (including a trailing partial frame) and the decoder's own frame
    // history -- and reopens the feed stream, so the next feed_and_decode()
    // starts bit-exact fresh. The accepted-format table is re-forced the
    // same way the constructor forces it. Returns false (decoder unusable,
    // ok() also false from then on) only if the reopen itself fails.
    bool reset()
    {
        if (!_mh)
            return false;

        mpg123_close(_mh);
        mpg123_format_none(_mh);
        // Re-forced after the reopen, same reason as the constructor: a
        // fresh feed stream starts with mpg123's default resync limit,
        // which a mid-frame seek landing at the highest bitrate can exceed.
        mpg123_param(_mh, MPG123_RESYNC_LIMIT, -1, 0);
        if (mpg123_format(_mh, _sample_rate_hz, MPG123_STEREO, MPG123_ENC_SIGNED_16) != MPG123_OK
            || mpg123_open_feed(_mh) != MPG123_OK)
        {
            mpg123_delete(_mh);
            _mh = nullptr;
            return false;
        }
        return true;
    }

    ~Mp2Decoder()
    {
        if (_mh)
        {
            mpg123_close(_mh);
            mpg123_delete(_mh);
        }
    }

    bool ok() const { return _mh != nullptr; }

    // Feeds compressed bytes; decodes as many complete output frames as are
    // available into out (appended, not cleared -- caller pre-clears if
    // desired). Returns false only on an unrecoverable decoder error (caller
    // should treat the session as unplayable and abort replay).
    bool feed_and_decode(const uint8_t* data, size_t len, std::vector<int16_t>& out)
    {
        if (!_mh)
            return false;

        if (len > 0 && mpg123_feed(_mh, data, len) != MPG123_OK)
            return false;

        unsigned char buf[16384];
        size_t bytes_decoded = 0;
        for (;;)
        {
            int err = mpg123_read(_mh, buf, sizeof(buf), &bytes_decoded);
            if (err == MPG123_NEW_FORMAT)
                continue;   // format re-announced (harmless; we forced it above)
            if (bytes_decoded > 0)
            {
                size_t n_samples = bytes_decoded / sizeof(int16_t);
                size_t old_size = out.size();
                out.resize(old_size + n_samples);
                std::memcpy(out.data() + old_size, buf, bytes_decoded);
            }
            if (err == MPG123_NEED_MORE)
                return true;    // fed data exhausted; wait for the next feed
            if (err == MPG123_OK)
                continue;       // more output may be pending this feed
            if (err == MPG123_DONE)
                return true;
            return false;       // MPG123_ERR or other unrecoverable condition
        }
    }

private:
    mpg123_handle* _mh = nullptr;
    int            _sample_rate_hz = 0;
};
