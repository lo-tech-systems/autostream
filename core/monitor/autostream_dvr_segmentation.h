// =============================================================================
// autostream_dvr_segmentation.h
//
// DVR (Buffered Playback Controls): track segmentation.
//
// Pure, header-only, no ALSA/libsamplerate deps, so it unit-tests with a
// bare g++.
//
// The detector consumes the monitor's raw per-block above-threshold flag
// -- block peak against the input's Sensitivity knob
// (silence_threshold), the same signal track-gap detection uses -- with
// block durations, and emits track boundaries: a track is a run of
// programme material separated from the next by a silence gap. Vinyl
// track gaps are typically 2-6 s of near-silence (surface noise only);
// within-track quiet passages rarely sustain true near-silence that
// long, and the minimum track length guards against splitting on
// intros/outros and applause dips.
//
// Positions are in seconds from recording start; the transport layer
// maps seconds to buffer byte offsets via the codec byte rate.
// =============================================================================
#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <utility>
#include <vector>

#include "autostream_dvr_model.h"

namespace dvr {

struct SegmentationConfig
{
    // No silence level or gap duration of DVR's own: the threshold is
    // the input's existing Sensitivity knob, applied upstream to the
    // block peak, and min_gap_s is the existing track-change silence
    // knob (track_identification.track_change_silence_seconds, default
    // 1.25), pushed in via set_min_gap_s() at capture start and on
    // live configure. Reuse existing knobs rather than inventing
    // DVR-only ones.
    double min_gap_s       = 1.25; // sustained silence that ends a track
    // No existing knob means "shortest plausible track". Runs shorter
    // than this merge into the previous track, guarding quiet
    // intros/outros, applause dips, and spoken interludes from
    // splitting a track.
    double min_track_s     = 20.0;
    // Detector-internal: silence tolerated at a track start so a
    // quiet attack is not trimmed. Below user perception, no knob.
    double lead_in_grace_s = 1.0;
};

class TrackSegmenter
{
public:
    // Positions from recognition and the UI name a boundary only
    // approximately; this is how close counts as the same boundary.
    static constexpr double kBoundaryToleranceS = 1.0;
    // Float slack for "at or before" comparisons on recorded times.
    static constexpr double kEpsilonS = 0.001;

    explicit TrackSegmenter(SegmentationConfig cfg = {}) : _cfg(cfg) {}

    // Adopt the track-change silence knob's current value. Only the
    // gap still accumulating is judged by the new value; closed
    // tracks never move.
    void set_min_gap_s(double min_gap_s) { _cfg.min_gap_s = min_gap_s; }
    double min_gap_s() const { return _cfg.min_gap_s; }

    // Feed one block. above_threshold is the raw peak-vs-Sensitivity
    // flag (live-adjustable with the knob, exactly as track-gap
    // detection sees it). now_s is the block END time in seconds from
    // recording start; window_s is its duration.
    void feed(bool above_threshold, double now_s, double window_s)
    {
        const double window_start = now_s - window_s;
        const bool silent = !above_threshold;

        if (!_in_track)
        {
            if (!silent)
            {
                _in_track = true;
                _track_start = window_start;
                _silence_run = 0.0;
                _last_loud_end = now_s;
            }
            return;
        }

        if (!silent)
        {
            _silence_run = 0.0;
            _last_loud_end = now_s;
            return;
        }

        _silence_run += window_s;
        // A gap only counts once the track has real programme in it;
        // lead-in silence right after a boundary is not a new boundary.
        const double programme_s = _last_loud_end - _track_start;
        if (_silence_run >= _cfg.min_gap_s
            && programme_s >= _cfg.lead_in_grace_s)
        {
            close_track(_last_loud_end);
            _in_track = false;
            _silence_run = 0.0;
        }
    }

    // Side ended (silence timeout / session stop): close any open
    // track at the last programme sample.
    void finish()
    {
        if (_in_track)
        {
            close_track(_last_loud_end);
            _in_track = false;
        }
    }

    void load(std::vector<Track> tracks, std::vector<Track> deleted)
    {
        _tracks = std::move(tracks);
        _deleted = std::move(deleted);
        clear_open();
        _last_loud_end = _tracks.empty() ? 0.0 : _tracks.back().end_s;
    }

    void reset()
    {
        _tracks.clear();
        _deleted.clear();
        clear_open();
        _last_loud_end = 0.0;
    }

    const std::vector<Track>& tracks() const { return _tracks; }
    // Ranges deleted by remove_track(): holes in the absolute
    // timeline playback skips (see silence_skip_target()).
    const std::vector<Track>& deleted_ranges() const { return _deleted; }
    bool in_track() const { return _in_track; }
    double open_track_start() const { return _track_start; }

    // Start of the first closed track, or 0 when none is closed yet:
    // the repeat-all / restart target.
    double first_closed_track_start() const
    {
        return _tracks.empty() ? 0.0 : _tracks.front().start_s;
    }

    // Index of the track containing position_s, or -1 in a gap /
    // before the first track. The open (still recording) track
    // counts.
    int track_at(double position_s) const
    {
        for (size_t i = 0; i < _tracks.size(); ++i)
        {
            if (position_s >= _tracks[i].start_s
                && position_s < _tracks[i].end_s)
                return static_cast<int>(i);
        }
        if (_in_track && position_s >= _track_start)
            return static_cast<int>(_tracks.size());
        return -1;
    }

    // Start of the next track after position_s, or -1 if none yet.
    double next_track_start(double position_s) const
    {
        for (const auto& track : _tracks)
        {
            if (track.start_s > position_s + kEpsilonS)
                return track.start_s;
        }
        if (_in_track && _track_start > position_s + kEpsilonS)
            return _track_start;
        return -1.0;
    }

    // Start of the track at or before position_s, or -1 before the
    // first. The transport layer decides what "previous" means with
    // it.
    double track_start_at_or_before(double position_s) const
    {
        double best = -1.0;
        for (const auto& track : _tracks)
        {
            if (track.start_s <= position_s)
                best = track.start_s;
        }
        if (_in_track && _track_start <= position_s)
            best = _track_start;
        return best;
    }

    // Drop tracks ending at/before at_s (whole-track eviction /
    // clear-before). Returns count removed.
    size_t remove_before(double at_s)
    {
        size_t n = 0;
        while (!_tracks.empty()
               && _tracks.front().end_s <= at_s + kEpsilonS)
        {
            _tracks.erase(_tracks.begin());
            ++n;
        }
        _deleted.erase(std::remove_if(_deleted.begin(), _deleted.end(),
            [&](const Track& r) { return r.end_s <= at_s + kEpsilonS; }),
            _deleted.end());
        return n;
    }

    // Delete the closed track starting at start_s (boundary
    // tolerance, as move_boundary). The audio stays in the buffer as
    // a hole in the absolute timeline -- later tracks, names and
    // positions keep their times, and playback skips the range --
    // until clear/eviction drops past it. The open (still recording)
    // track is not in _tracks, so it cannot be deleted.
    // Returns the removed range, or {-1,-1} when not found.
    Track remove_track(double start_s)
    {
        for (size_t i = 0; i < _tracks.size(); ++i)
        {
            if (std::abs(_tracks[i].start_s - start_s)
                < kBoundaryToleranceS)
            {
                Track gone = _tracks[i];
                _tracks.erase(_tracks.begin() + i);
                _deleted.push_back(gone);
                std::sort(_deleted.begin(), _deleted.end(),
                          [](const Track& a, const Track& b)
                          { return a.start_s < b.start_s; });
                return gone;
            }
        }
        return {-1.0, -1.0, false};
    }

    // Skip target for playback sitting in a silence gap longer than
    // max_silence_s (buffered_playback.max_recorded_silence_seconds):
    // at most max_silence_s of the gap is heard, then playback jumps
    // to the next programme start. Returns -1 while the position is
    // still within that allowance (the caller re-checks each tick),
    // and for gaps no longer than the allowance. Deleted ranges skip
    // whole; one with nothing kept after it skips to live_edge_s
    // (the buffer end decides loop/stop), or -1 when unknown.
    double silence_skip_target(double position_s, double max_silence_s = 3.0,
                               double live_edge_s = -1.0,
                               bool deleted_only = false) const
    {
        for (const auto& r : _deleted)
        {
            if (position_s >= r.start_s && position_s < r.end_s)
            {
                const double next = next_track_start(r.end_s - kEpsilonS);
                if (next >= 0.0)
                    return next;
                return live_edge_s > position_s ? live_edge_s : -1.0;
            }
        }
        if (deleted_only)
            return -1.0;
        const auto gap_skip = [&](double prev_end, double next_start)
        {
            return prev_end >= 0.0 && next_start - prev_end > max_silence_s
                && position_s >= prev_end + max_silence_s
                && position_s < next_start;
        };
        double prev_end = -1.0;
        for (const auto& track : _tracks)
        {
            if (gap_skip(prev_end, track.start_s))
                return track.start_s;
            prev_end = track.end_s;
        }
        if (_in_track && gap_skip(prev_end, _track_start))
            return _track_start;
        return -1.0;
    }

    // Force a boundary at at_s (predicted track end confirmed by
    // recognition when the gap was too short to detect). Splits the
    // open track, or a closed track containing at_s. Returns
    // false when at_s is not strictly inside a track or a boundary
    // already exists within the tolerance (gap evidence wins).
    bool force_boundary(double at_s)
    {
        for (const auto& track : _tracks)
        {
            if (std::abs(track.start_s - at_s) < kBoundaryToleranceS
                || std::abs(track.end_s - at_s) < kBoundaryToleranceS)
                return false;
        }
        if (_in_track && std::abs(_track_start - at_s) < kBoundaryToleranceS)
            return false;
        if (_in_track && at_s > _track_start && at_s < _last_loud_end)
        {
            _tracks.push_back({_track_start, at_s, true});
            _track_start = at_s;
            return true;
        }
        for (size_t i = 0; i < _tracks.size(); ++i)
        {
            if (at_s > _tracks[i].start_s && at_s < _tracks[i].end_s)
            {
                Track tail{at_s, _tracks[i].end_s, true};
                _tracks[i].end_s = at_s;
                _tracks.insert(_tracks.begin() + i + 1, tail);
                return true;
            }
        }
        return false;
    }

    // Reconcile an existing boundary to the recognised track start:
    // move the track start at from_s to to_s, and the prior
    // track's end with it when the two were one forced boundary
    // (contiguous). A gap boundary keeps the prior end at its last
    // programme sample; the start may only move within the gap.
    // Rejected when to_s crosses a neighbouring boundary or the
    // playback position (which would flip the current track under
    // the listener). Rendering reads absolute positions, so a move
    // that passes these guards cannot disturb audio.
    bool move_boundary(double from_s, double to_s, double playback_s = -1.0)
    {
        if (!std::isfinite(from_s) || !std::isfinite(to_s) || to_s < 0.0
            || std::abs(to_s - from_s) < kMinBoundaryMoveS)
            return false;
        if (playback_s > std::min(from_s, to_s)
            && playback_s < std::max(from_s, to_s))
            return false;
        // Locate the track whose start is the boundary.
        size_t idx = _tracks.size();
        bool open = false;
        for (size_t i = 0; i < _tracks.size(); ++i)
        {
            if (std::abs(_tracks[i].start_s - from_s)
                < kBoundaryToleranceS)
            {
                idx = i;
                break;
            }
        }
        if (idx == _tracks.size() && _in_track
            && std::abs(_track_start - from_s) < kBoundaryToleranceS)
            open = true;
        else if (idx == _tracks.size())
            return false;
        const double track_end = open ? _last_loud_end : _tracks[idx].end_s;
        if (to_s >= track_end)
            return false;
        Track* prior = idx > 0 ? &_tracks[idx - 1] : nullptr;
        const bool contiguous =
            prior && std::abs(prior->end_s - from_s) < kBoundaryToleranceS;
        if (prior && to_s <= (contiguous ? prior->start_s : prior->end_s))
            return false;
        if (open)
            _track_start = to_s;
        else
            _tracks[idx].start_s = to_s;
        if (contiguous)
            prior->end_s = to_s;
        return true;
    }

    // Remove the boundary at at_s, joining the tracks either side.
    // Refused when a deleted range lies between them: joining across
    // a hole would resurrect it as programme.
    bool merge_boundary(double at_s)
    {
        for (size_t i = 1; i < _tracks.size(); ++i)
        {
            if (std::abs(_tracks[i].start_s - at_s) < kBoundaryToleranceS)
            {
                if (hole_between(_tracks[i - 1].end_s,
                                 _tracks[i].start_s))
                    return false;
                _tracks[i - 1].end_s = _tracks[i].end_s;
                _tracks.erase(_tracks.begin() + i);
                return true;
            }
        }
        if (_in_track && !_tracks.empty()
            && std::abs(_track_start - at_s) < kBoundaryToleranceS)
        {
            if (hole_between(_tracks.back().end_s, _track_start))
                return false;
            _track_start = _tracks.back().start_s;
            _tracks.pop_back();
            return true;
        }
        return false;
    }

private:
    // A boundary move smaller than this is not worth republishing.
    static constexpr double kMinBoundaryMoveS = 0.05;

    void clear_open()
    {
        _in_track = false;
        _silence_run = 0.0;
        _track_start = 0.0;
    }

    // A deleted range wholly inside [from_s, to_s].
    bool hole_between(double from_s, double to_s) const
    {
        for (const auto& r : _deleted)
        {
            if (r.start_s >= from_s && r.end_s <= to_s)
                return true;
        }
        return false;
    }

    void close_track(double end_s)
    {
        const Track track{_track_start, end_s, true};
        // Merge implausibly short runs (false gap in a quiet intro,
        // a spoken interlude) into the previous track, unless a
        // deleted hole separates them.
        if (!_tracks.empty()
            && !hole_between(_tracks.back().end_s, track.start_s)
            && (track.end_s - track.start_s) < _cfg.min_track_s)
        {
            _tracks.back().end_s = track.end_s;
            return;
        }
        _tracks.push_back(track);
    }

    SegmentationConfig _cfg;
    std::vector<Track> _tracks;
    std::vector<Track> _deleted;
    bool   _in_track = false;
    double _track_start = 0.0;
    double _last_loud_end = 0.0;
    double _silence_run = 0.0;
};

} // namespace dvr
