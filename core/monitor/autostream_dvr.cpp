// =============================================================================
// autostream_dvr.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// DVR (Buffered Playback Controls) policy for RepeatController: transport,
// recorded-track manifest upkeep, capture lifecycle hooks, status, and
// debug save/restore. Recording storage, arena planning, codecs and the
// replay render path are shared with repeat playback
// (autostream_repeat.cpp); this file owns only what DVR does with them.
// =============================================================================

#include "autostream_monitor.h"
#include "autostream_dvr_debug_store.h"
#include "autostream_json.h"
#include "autostream_mp2_decoder.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <optional>
#include <sstream>


void RepeatController::dvr_on_discard_locked()
{
    if (_dvr_rendering)
        _replay.request_abort(_replay_seq);
    _dvr_rendering = false;
    _dvr_paused = false;
    _dvr_going_live = false;
    _dvr_live_mode = dvr::LiveMode::Live;
    _dvr_tracks.reset();
    _dvr_transport.reset();
    _dvr_silence_run_s = 0.0;
    _dvr_recorded_s = 0.0;
    _dvr_position_s = 0.0;
}

bool RepeatController::dvr_keeps_live_muted_locked(OutputSource src) const
{
    // Explicit behind keeps the recording input muted; only
    // Play/Go Live (or a mode change to live) unmutes it.
    return _dvr_enabled && _dvr_live_mode == dvr::LiveMode::Behind
        && _origin_input > 0 && src == live_source(_origin_input)
        && (_state == RepeatState::Recording
            || _state == RepeatState::Pending);
}

void RepeatController::dvr_on_repeat_disabled()
{
    if (!_dvr_enabled_fast.load(std::memory_order_relaxed))
        return;
    // Recording is going away under DVR: stop rendering first.
    std::lock_guard<std::mutex> dvr_lock(_repeat_mutex);
    dvr_stop_locked();
    _dvr_enabled = false;
    _dvr_enabled_fast.store(false, std::memory_order_relaxed);
    _dvr_enabled_recording = false;
}

void RepeatController::dvr_on_capture_started_locked(int input_index,
                                                     RepeatEventCtx& ctx)
{
    // DVR buffer lifecycle: append the new side when playback is
    // active or idle < the auto-clear interval (never = always append);
    // otherwise the new side supersedes the buffer.
    if (_dvr_enabled && _state != RepeatState::Recording
        && _state != RepeatState::Pending)
    {
        const double now = get_monotonic_time();
        const double idle = _dvr_idle_since > 0.0 ? now - _dvr_idle_since : 0.0;
        // Rendering or paused playback is never superseded by a new
        // side: it appends, preserving buffer and position. Explicit
        // behind keeps playing; live/live-waiting jumps live in
        // perform_pending_start().
        _dvr_append_next = dvr::should_append(
            _buffer.total_bytes() > 0,
            dvr_playback_active_locked() || _dvr_rendering || _dvr_paused,
            idle, _dvr_auto_clear_s);
        if (!_dvr_append_next && (_dvr_rendering || _dvr_paused))
            dvr_stop_locked();
        ctx.preserve_recording = _dvr_append_next && _buffer.total_bytes() > 0;
        if (ctx.preserve_recording)
            _pending_interrupt_revert_origin = _origin_input;
        if (_dvr_rendering || _dvr_paused)
            _mixer.set_gain(live_source(input_index), 0.0f, 0.0);
        _dvr_idle_since = 0.0;
    }
}

bool RepeatController::dvr_preserve_recording_locked() const
{
    return _dvr_enabled && _dvr_append_next
        && (_dvr_rendering || _dvr_paused);
}

void RepeatController::dvr_note_track_change_silence_locked(double seconds)
{
    // Track gaps borrow the track-change silence knob.
    _dvr_tracks.set_min_gap_s(seconds);
}

bool RepeatController::dvr_append_pending_locked() const
{
    return _dvr_enabled && _dvr_append_next && _buffer.total_bytes() > 0;
}

void RepeatController::dvr_on_pending_start_locked(bool dvr_append)
{
    if (_dvr_enabled && dvr_append)
    {
        const double edge = dvr_live_edge_locked();
        // Capture stopped after silence_seconds of silence (the
        // general knob), so the wall-clock side break is that plus
        // the time since the stop. The estimate assumes the knob
        // still holds the value in force when the side ended.
        const double gap = _dvr_capture_stopped_at > 0.0
            ? get_monotonic_time() - _dvr_capture_stopped_at
                  + _origin_silence_seconds
            : _origin_silence_seconds;
        _dvr_side_breaks.push_back({edge, gap});
        _dvr_silence_run_s = 0.0;
        _dvr_recorded_s = edge;
        _dvr_ended = false;
        if (_dvr_rendering) _replay.request_dvr_finished(false);
        if (_dvr_live_mode == dvr::LiveMode::Behind)
        {
            if (_origin_input > 0)
                _mixer.set_gain(live_source(_origin_input), 0.0f, 0.0);
        }
        else if (_dvr_rendering || _dvr_paused)
        {
            dvr_go_live_locked();
        }
        else
        {
            _dvr_live_mode = dvr::LiveMode::Live;
            if (_origin_input > 0)
                _mixer.set_gain(live_source(_origin_input), 1.0f, 0.1);
        }
        LOG_INFO("[dvr] appending new side at %.1f s (gap ~%.0f s)", edge, gap);
    }
    else if (_dvr_enabled)
        dvr_reset_session_locked();
    _dvr_append_next = false;
}

void RepeatController::dvr_on_capture_stopped_locked()
{
    if (_dvr_enabled)
    {
        _dvr_capture_stopped_at = get_monotonic_time();
        _dvr_tracks.finish();
        // Live listening has no rendering session to reach the buffer
        // end, so loop mode acts here; paused/behind playback is
        // preserved (decide_capture_stop).
        const dvr::CaptureStopDecision stop = dvr::decide_capture_stop(
            dvr_situation_locked(), _dvr_transport.loop_mode(),
            _dvr_tracks, _armed);
        switch (stop.action)
        {
        case dvr::CaptureStopAction::StartRendering:
            _dvr_live_mode = dvr::LiveMode::LiveWaiting;
            _dvr_position_s = stop.target_s;
            dvr_sync_transport_locked(stop.target_s,
                                      dvr_live_edge_locked());
            dvr_start_rendering_locked(stop.target_s);
            LOG_INFO("[dvr] capture stopped at live edge; repeat all "
                     "rendering from %.1f s", stop.target_s);
            break;
        case dvr::CaptureStopAction::MarkEnded:
            _dvr_live_mode = dvr::LiveMode::LiveWaiting;
            _dvr_ended = true;
            _dvr_position_s = stop.target_s;
            dvr_sync_transport_locked(stop.target_s, stop.target_s);
            LOG_INFO("[dvr] capture stopped at live edge; ended");
            break;
        case dvr::CaptureStopAction::Preserve:
            if (_dvr_rendering)
            {
                _replay.request_dvr_finished(true);
                dvr_push_tracks_locked();
            }
            break;
        }
        if (!dvr_playback_active_locked())
            _dvr_idle_since = _dvr_capture_stopped_at;
    }
}

bool RepeatController::dvr_playback_holds_replay_locked() const
{
    return _dvr_enabled && (_dvr_rendering || _dvr_paused);
}

void RepeatController::dvr_on_input_stopped_locked()
{
    if (dvr_playback_holds_replay_locked())
        dvr_stop_locked();
}

bool RepeatController::dvr_rendering_locked() const
{
    return _dvr_rendering;
}

bool RepeatController::dvr_on_replay_session_ended_locked(ReplayEnd end)
{
    if (!_dvr_rendering)
        return false;
    // DVR session ended (completed / catch-up fade / abort):
    // release the output and hand live back; the RepeatState machine
    // was never in Replaying for this session.
    _dvr_rendering = false;
    _dvr_paused = false;
    _dvr_going_live = false;
    _dvr_ended = (end == ReplayEnd::Completed);
    if (end == ReplayEnd::Completed
        || end == ReplayEnd::FadeComplete)
        _dvr_live_mode = _state == RepeatState::Recording
            ? dvr::LiveMode::Live : dvr::LiveMode::LiveWaiting;
    if (_dvr_ended && _state != RepeatState::Recording)
        _dvr_idle_since = get_monotonic_time();
    release_replay_output_locked();
    LOG_INFO("[dvr] rendering ended [%s]",
             end == ReplayEnd::Completed ? "completed"
             : end == ReplayEnd::FadeComplete ? "caught up to live"
                                              : "aborted");
    finish_deferred_teardown_locked();
    return true;
}

bool RepeatController::dvr_buffer_full_locked(size_t n)
{
    if (!(_dvr_enabled && _buffer.arena_bytes() > 0 &&
        _buffer.total_bytes() + n > _buffer.arena_bytes()))
        return false;
    // Whole-track eviction already ran; if it could not free space
    // (playing oldest), drop new audio rather than recycle a chunk
    // out from under the DVR timeline.
    if (!_arena_full) { _arena_full = true; LOG_WARN("[dvr] buffer full, dropping new audio"); }
    _full_dropped_bytes += n;
    return true;
}

int RepeatController::dvr_record_frames_locked(bool above_threshold, int frames)
{
    // DVR silence gate: below the Sensitivity knob, record only up
    // to _dvr_max_recorded_silence_s of a consecutive run; beyond
    // that the block (or its tail past the cap) is not encoded, and
    // _dvr_recorded_s / the track feed stays frozen, so the
    // recorded timeline compresses and the recorded gap is capped.
    // Encoding only: capture, live output and End detection
    // (silence_seconds) run on untouched until the session ends.
    // DVR off: every frame records.
    int record_frames = frames;
    if (_dvr_enabled)
    {
        record_frames = dvr::recorded_frames_for_block(
            above_threshold, frames, _sample_rate_hz,
            _dvr_max_recorded_silence_s, _dvr_silence_run_s);
        if (record_frames <= 0)
            return record_frames;
        const double block_s = static_cast<double>(record_frames) /
                               static_cast<double>(_sample_rate_hz);
        _dvr_recorded_s += block_s;
        // Same raw peak-vs-Sensitivity flag track-gap detection
        // uses; the knob stays the one threshold control.
        _dvr_tracks.feed(above_threshold, _dvr_recorded_s, block_s);
    }
    return record_frames;
}

void RepeatController::dvr_evict_if_enabled_locked()
{
    if (_dvr_enabled) dvr_evict_locked();
}

void RepeatController::dvr_fill_status_locked(RepeatStatus::Dvr& dvr) const
{
    // DVR block (inert while disabled).
    dvr.enabled   = _dvr_enabled;
    dvr.rendering = _dvr_rendering;
    dvr.paused    = _dvr_paused;
    dvr.live_mode = dvr::live_mode_name(_dvr_live_mode);
    dvr.loop_mode = dvr::loop_mode_name(_dvr_transport.loop_mode());
    dvr.live_edge_seconds = dvr_live_edge_locked();
    dvr.position_seconds  = dvr_position_locked();
    dvr.behind_live_seconds =
        std::max(0.0, dvr.live_edge_seconds - dvr.position_seconds);
    dvr.state = _dvr_enabled
        ? dvr_state_name_locked(dvr.position_seconds,
                                dvr.live_edge_seconds)
        : "live";
    dvr.track_index = _dvr_tracks.track_at(dvr.position_seconds);
    dvr.epoch = _dvr_epoch;
    dvr.evicted_tracks = _dvr_evicted_tracks;
    for (auto& b : _dvr_side_breaks) dvr.side_breaks.push_back({b.at_s, b.gap_s});
    for (const auto& r : _dvr_tracks.deleted_ranges())
        dvr.deleted_ranges.push_back({r.start_s, r.end_s, true});
    for (const auto& track : _dvr_tracks.tracks())
        dvr.tracks.push_back({track.start_s, track.end_s, track.closed});
    if (_dvr_tracks.in_track())
        dvr.tracks.push_back({_dvr_tracks.open_track_start(),
                                  dvr.live_edge_seconds, false});
}

namespace {

// Drop side breaks matching `drop` (a break inside a cleared/deleted
// span is not a break in what remains).
template <typename Drop>
void erase_side_breaks(std::vector<dvr::SideBreak>& breaks,
                       Drop drop)
{
    breaks.erase(std::remove_if(breaks.begin(), breaks.end(), drop),
                 breaks.end());
}

// Write payload to path via a sibling tmp file and rename, so a
// crash mid-write never leaves a torn snapshot/state file. Creates
// dir first. On failure returns false with error set.
bool write_file_atomically(const std::filesystem::path& dir,
                           const std::filesystem::path& path,
                           const std::string& payload, std::string& error)
{
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec)
    {
        error = ec.message();
        return false;
    }
    const std::filesystem::path tmp = path.string() + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f)
        {
            error = "open_failed";
            return false;
        }
        f.write(payload.data(), static_cast<std::streamsize>(payload.size()));
        f.flush();
        if (!f)
        {
            error = "write_failed";
            return false;
        }
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec)
    {
        error = ec.message();
        return false;
    }
    return true;
}

} // namespace

double RepeatController::dvr_live_edge_locked() const
{
    long rate = (_active_codec != CodecChoice::Unavailable)
        ? byte_rate_for(_active_codec, _sample_rate_hz) : 0;
    if (rate > 0)
        return _dvr_origin_s + static_cast<double>(_buffer.total_bytes()) /
               static_cast<double>(rate);
    return _dvr_recorded_s;
}

double RepeatController::dvr_position_locked() const
{
    if (_dvr_rendering)
        return _replay.get_snapshot().position_seconds;
    if (_dvr_paused)
        return _dvr_position_s;
    return dvr_live_edge_locked();
}

dvr::Situation RepeatController::dvr_situation_locked() const
{
    dvr::Situation s;
    s.enabled       = _dvr_enabled;
    s.has_recording = _buffer.total_bytes() > 0;
    s.recording     = (_state == RepeatState::Recording);
    s.finished      = (_state == RepeatState::Hold);
    s.rendering     = _dvr_rendering;
    s.paused        = _dvr_paused;
    s.ended         = _dvr_ended;
    s.live_mode     = _dvr_live_mode;
    s.live_edge_s   = dvr_live_edge_locked();
    s.position_s    = dvr_position_locked();
    return s;
}

const char* RepeatController::dvr_state_name_locked(double position_s,
                                                    double live_edge_s) const
{
    if (_dvr_ended)
        return dvr::transport_state_name(dvr::TransportState::Ended);
    // The transport mirror may lag the rendering position; probe a
    // copy seeked to the position being reported.
    dvr::Transport probe = _dvr_transport;
    probe.seek(position_s, live_edge_s);
    if (_dvr_paused)
        probe.pause();
    return dvr::transport_state_name(probe.state(live_edge_s));
}

void RepeatController::dvr_sync_transport_locked(double position_s,
                                                 double live_edge_s)
{
    _dvr_transport.seek(position_s, live_edge_s);
    if (_dvr_paused)
        _dvr_transport.pause();
    else
        _dvr_transport.play();
}

RepeatController::DvrAck RepeatController::dvr_ack_locked(
    bool ok, const std::string& error, double position_s) const
{
    DvrAck a;
    a.ok = ok;
    a.error = error;
    a.loop_mode = dvr::loop_mode_name(_dvr_transport.loop_mode());
    a.live_mode = dvr::live_mode_name(_dvr_live_mode);
    a.paused = _dvr_paused;
    a.live_edge_seconds = dvr_live_edge_locked();
    a.position_seconds = position_s >= 0.0 ? position_s
                                           : dvr_position_locked();
    a.segment_count = static_cast<int>(_dvr_tracks.tracks().size())
        + (_dvr_tracks.in_track() ? 1 : 0);
    a.epoch = _dvr_epoch;
    a.state = dvr_state_name_locked(a.position_seconds, a.live_edge_seconds);
    return a;
}

std::vector<dvr::Track> RepeatController::dvr_tracks_snapshot_locked() const
{
    std::vector<dvr::Track> tracks = _dvr_tracks.tracks();
    if (_dvr_tracks.in_track())
        tracks.push_back({_dvr_tracks.open_track_start(),
                          dvr_live_edge_locked(), false});
    return tracks;
}

void RepeatController::dvr_push_tracks_locked()
{
    _replay.request_dvr_tracks(dvr_tracks_snapshot_locked());
}

void RepeatController::dvr_reset_session_locked()
{
    _dvr_tracks.reset();
    _dvr_origin_s = 0.0;
    _dvr_evicted_tracks = 0;
    _dvr_ended = false;
    _dvr_side_breaks.clear();
    ++_dvr_epoch;
    const dvr::LoopMode loop = _dvr_transport.loop_mode();
    _dvr_transport.reset();
    _dvr_transport.set_loop_mode(loop);
    _dvr_silence_run_s = 0.0;
    _dvr_recorded_s = 0.0;
    _dvr_position_s = 0.0;
    _dvr_repeat_track_start_s = -1.0;
    _dvr_paused = false;
    _dvr_going_live = false;
    _dvr_live_mode = dvr::LiveMode::Live;
}


bool RepeatController::dvr_playback_active_locked() const
{
    return _dvr_rendering && !_dvr_paused;
}

void RepeatController::dvr_clear_locked(double before_s)
{
    const double edge = dvr_live_edge_locked();
    if (before_s < 0.0 || before_s >= edge)
    {
        // Clear all: stop rendering, empty buffer, new epoch. Recording
        // in progress keeps capturing into the fresh buffer.
        if (_dvr_rendering) dvr_stop_locked();
        _buffer.reset_cursors();
        _dvr_tracks.reset();
        _dvr_side_breaks.clear();
        _dvr_origin_s = edge;
        _dvr_silence_run_s = 0.0;
        _dvr_recorded_s = edge;
        _dvr_position_s = edge;
        _dvr_repeat_track_start_s = -1.0;
        _dvr_evicted_tracks = 0;
        _dvr_ended = false;
        _dvr_paused = false;
        _dvr_live_mode = dvr::LiveMode::Live;
        ++_dvr_epoch;
        LOG_INFO("[dvr] buffer cleared");
        return;
    }
    long rate = byte_rate_for(_active_codec, _sample_rate_hz);
    if (rate <= 0 || before_s <= _dvr_origin_s) return;
    const double drop_s = before_s - _dvr_origin_s;
    _buffer.drop_front_bytes(static_cast<size_t>(drop_s * rate));
    _dvr_origin_s = before_s;
    _dvr_tracks.remove_before(before_s);
    erase_side_breaks(_dvr_side_breaks,
                      [&](const auto& b) { return b.at_s < before_s; });
    const double pos = dvr_position_locked();
    if (pos < before_s)
    {
        _dvr_position_s = before_s;
        _dvr_ended = false;
        if (_dvr_rendering) _replay.request_seek(_replay_seq, before_s);
    }
    dvr_push_tracks_locked();
    LOG_INFO("[dvr] cleared before %.1f s", before_s);
}

bool RepeatController::dvr_delete_locked(double start_s)
{
    // One track, by absolute start. The still-recording open track
    // has no closed track to remove, so it is refused; deleting
    // the only kept track is clear-all. Recording continues either
    // way; later tracks keep their absolute times (the range stays
    // as a hole playback skips).
    if (!std::isfinite(start_s) || start_s < 0.0)
        return false;
    if (_dvr_tracks.tracks().size() <= 1 &&
        !_dvr_tracks.in_track())
    {
        if (_dvr_tracks.tracks().empty() ||
            std::abs(_dvr_tracks.tracks().front().start_s - start_s)
                >= dvr::TrackSegmenter::kBoundaryToleranceS)
            return false;
        dvr_clear_locked(-1.0);
        return true;
    }
    const double pos = dvr_position_locked();
    const dvr::Track gone = _dvr_tracks.remove_track(start_s);
    if (gone.start_s < 0.0)
        return false;
    erase_side_breaks(_dvr_side_breaks, [&](const auto& b) {
        return b.at_s >= gone.start_s && b.at_s < gone.end_s;
    });
    const double next = _dvr_tracks.next_track_start(gone.end_s - dvr::TrackSegmenter::kEpsilonS);
    // Playback in the deleted track (or the gap after it, before
    // the next kept track) jumps to the next kept track, else back
    // to the previous kept track's start.
    if (pos >= gone.start_s && (next < 0.0 || pos < next))
    {
        double target = next;
        if (target < 0.0)
            target = _dvr_tracks.track_start_at_or_before(
                gone.start_s - dvr::TrackSegmenter::kEpsilonS);
        if (target >= 0.0)
        {
            _dvr_position_s = target;
            _dvr_ended = false;
            if (_dvr_rendering)
                _replay.request_seek(_replay_seq, target);
        }
    }
    dvr_push_tracks_locked();
    LOG_INFO("[dvr] deleted track %.1f-%.1f s", gone.start_s, gone.end_s);
    return true;
}

void RepeatController::dvr_evict_locked()
{
    // Whole-track eviction when arena would overflow: drop oldest
    // complete track(s), never the playing/recording track.
    if (!_dvr_enabled || _max_recording_seconds <= 0) return;
    long rate = byte_rate_for(_active_codec, _sample_rate_hz);
    if (rate <= 0) return;
    const double capacity_s = static_cast<double>(_max_recording_seconds);
    for (;;)
    {
        const double drop_to = dvr::eviction_drop_to_s(
            _dvr_tracks.tracks(), dvr_position_locked(), _dvr_origin_s,
            dvr_live_edge_locked(), capacity_s);
        if (drop_to < 0.0) return;
        const double drop_s = drop_to - _dvr_origin_s;
        _buffer.drop_front_bytes(static_cast<size_t>(drop_s * rate));
        _dvr_origin_s = drop_to;
        _dvr_tracks.remove_before(drop_to);
        ++_dvr_evicted_tracks;
        dvr_push_tracks_locked();
        LOG_INFO("[dvr] evicted oldest track (total %d)", _dvr_evicted_tracks);
    }
}

void RepeatController::dvr_start_rendering_locked(double target_s)
{
    // Live source muted (still read by the mixer, so its ring never drifts
    // and it keeps clocking the output stage); Replay source takes over.
    // Ramp 0, as the probation mute: a ramped fade to zero deactivates
    // the source at fade end, killing the clock and the output stream.
    if (_origin_input > 0)
        _mixer.set_gain(live_source(_origin_input), 0.0f, 0.0);
    _mixer.activate(OutputSource::Replay, 1.0f, 0.0);
    ++_replay_seq;
    _replay_live = true;
    _dvr_rendering = true;
    _dvr_going_live = false;
    _dvr_ended = false;
    dvr_push_tracks_locked();
    _replay.request_start_dvr(_replay_seq, _active_codec, _sample_rate_hz,
                              &_buffer, _origin_input,
                              _origin_silence_threshold_sample,
                              _origin_track_change_silence_seconds,
                              target_s, _dvr_transport.loop_mode(),
                              _dvr_paused, _dvr_origin_s);
    if (_state != RepeatState::Recording)
        _replay.request_dvr_finished(true);
    LOG_INFO("[dvr] rendering from %.1f s (live edge %.1f s, paused=%s)",
             target_s, dvr_live_edge_locked(),
             _dvr_paused ? "true" : "false");
}

void RepeatController::dvr_go_live_locked()
{
    _dvr_repeat_track_start_s = -1.0;
    _dvr_paused = false;
    _dvr_live_mode = (_state == RepeatState::Recording
                      || _state == RepeatState::Pending)
        ? dvr::LiveMode::Live : dvr::LiveMode::LiveWaiting;
    _dvr_transport.play();
    if (_dvr_rendering)
    {
        // Crossfade back to live; the session ends on gain-zero and
        // on_replay_session_ended() releases the output.
        _dvr_going_live = true;
        if (_origin_input > 0)
            _mixer.set_gain(live_source(_origin_input), 1.0f,
                            kTakeoverCrossfadeSeconds);
        _mixer.set_gain(OutputSource::Replay, 0.0f,
                        kTakeoverCrossfadeSeconds);
        _replay.request_fade_out(_replay_seq);
    }
    else if (_origin_input > 0)
    {
        _mixer.set_gain(live_source(_origin_input), 1.0f, 0.1);
    }
}

void RepeatController::dvr_stop_locked()
{
    _dvr_repeat_track_start_s = -1.0;
    if (_dvr_rendering)
        _replay.request_abort(_replay_seq);
    _dvr_rendering = false;
    _dvr_paused = false;
    _dvr_going_live = false;
    _dvr_live_mode = dvr::LiveMode::Live;
    release_replay_output_locked();
}

void RepeatController::note_input_config(int input_index,
                                         float track_change_silence_seconds,
                                         int silence_seconds)
{
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    if (input_index != _origin_input)
        return;
    _origin_track_change_silence_seconds = track_change_silence_seconds;
    _origin_silence_seconds = silence_seconds;
    _dvr_tracks.set_min_gap_s(track_change_silence_seconds);
}

std::string RepeatController::set_dvr_enabled(
    bool enabled, double max_recorded_silence_seconds,
    double auto_clear_seconds)
{
    // Validate both knobs before applying either: a rejected call
    // changes nothing. -1 keeps the current value; auto-clear
    // +infinity is never.
    if (max_recorded_silence_seconds >= 0.0 &&
        (!std::isfinite(max_recorded_silence_seconds) ||
         max_recorded_silence_seconds > 30.0))
        return "max_recorded_silence_seconds must be in [0, 30]";
    if (auto_clear_seconds != -1.0 &&
        !dvr::valid_auto_clear_seconds(auto_clear_seconds))
        return "auto_clear_seconds must be a step in [120, 7200] "
               "or null";
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (max_recorded_silence_seconds >= 0.0)
            _dvr_max_recorded_silence_s = max_recorded_silence_seconds;
        if (auto_clear_seconds != -1.0)
            _dvr_auto_clear_s = auto_clear_seconds;
    }
    if (enabled && !this->enabled())
    {
        // Recording always-on while buffered controls are enabled, with
        // the already-configured codec/target ("" would reset to auto).
        std::string codec;
        {
            std::lock_guard<std::mutex> lock(_repeat_mutex);
            codec = _codec_cfg;
        }
        std::string err = set_enabled(true, codec, -1);
        if (!err.empty())
            return err;
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        _dvr_enabled_recording = true;
    }
    bool restore_recording_off = false;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (enabled == _dvr_enabled)
            return "";
        if (!enabled)
        {
            dvr_stop_locked();
            restore_recording_off = _dvr_enabled_recording;
            _dvr_enabled_recording = false;
        }
        _dvr_enabled = enabled;
        _dvr_enabled_fast.store(enabled, std::memory_order_relaxed);
        // A fresh enable starts a fresh silence run (a knob-only
        // update above does not: no second allowance mid-gap).
        _dvr_silence_run_s = 0.0;
        if (enabled && _state == RepeatState::Recording)
            _dvr_recorded_s = dvr_live_edge_locked();  // track times stay aligned
        LOG_INFO("[dvr] buffered playback controls %s",
                 enabled ? "enabled" : "disabled");
    }
    if (restore_recording_off)
        set_enabled(false, "", -1);   // restore the repeat state DVR found
    return "";
}

RepeatController::DvrAck RepeatController::dvr_transport(
    const std::string& command, double seek_position_seconds,
    double from_position_seconds)
{
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    if (!_dvr_enabled)
        return dvr_ack_locked(false, "dvr_unavailable");
    if ((_state == RepeatState::Replaying || _state == RepeatState::FadingOut)
        && !_dvr_rendering)
        return dvr_ack_locked(false, "replay_active");

    dvr::Command cmd;
    if      (command == "pause")    cmd = dvr::Command::Pause;
    else if (command == "play")     cmd = dvr::Command::Play;
    else if (command == "toggle")   cmd = dvr::Command::Toggle;
    else if (command == "next")     cmd = dvr::Command::Next;
    else if (command == "previous") cmd = dvr::Command::Previous;
    else if (command == "seek")     cmd = dvr::Command::Seek;
    else if (command == "go_live")  cmd = dvr::Command::GoLive;
    else if (command == "stop")     cmd = dvr::Command::Stop;
    else if (command == "clear")
    {
        dvr_clear_locked(seek_position_seconds);
        return dvr_ack_locked(true, "");
    }
    else if (command == "delete")
    {
        const bool done = dvr_delete_locked(seek_position_seconds);
        return dvr_ack_locked(done, done ? "" : "not_deletable");
    }
    else if (command == "merge")
    {
        const bool done = _dvr_tracks.merge_boundary(seek_position_seconds);
        if (done)
            dvr_push_tracks_locked();
        return dvr_ack_locked(done, done ? "" : "merge_rejected");
    }
    else if (command == "boundary")
    {
        // Predicted-end boundary confirmed by recognition; with
        // from_position_seconds, reconcile that existing boundary to
        // the recognised track start instead of splitting.
        if (!std::isfinite(seek_position_seconds) ||
            seek_position_seconds < 0.0)
            return dvr_ack_locked(false, "invalid_position");
        const bool move = from_position_seconds >= 0.0;
        const bool done = move
            ? _dvr_tracks.move_boundary(from_position_seconds,
                                          seek_position_seconds,
                                          dvr_position_locked())
            : _dvr_tracks.force_boundary(seek_position_seconds);
        if (done)
            dvr_push_tracks_locked();
        LOG_INFO("[dvr] boundary %s %.1fs %s",
                 move ? "move to" : "at", seek_position_seconds,
                 done ? (move ? "moved" : "split")
                      : "rejected (guard)");
        return dvr_ack_locked(done, done ? "" : "boundary_rejected");
    }
    else return dvr_ack_locked(false, "unknown_command");
    if (cmd == dvr::Command::Seek &&
        (!std::isfinite(seek_position_seconds) || seek_position_seconds < 0.0))
        return dvr_ack_locked(false, "invalid_position");

    const dvr::Situation sit = dvr_situation_locked();
    // Transport mirror at the current position for target computation.
    _dvr_transport.seek(sit.position_s, sit.live_edge_s);
    const dvr::Decision d = dvr::decide_command(
        cmd, sit, _dvr_transport, _dvr_tracks, seek_position_seconds);
    _dvr_live_mode = d.live_mode;

    switch (d.action)
    {
        case dvr::Action::Reject:
            return dvr_ack_locked(false, "not_available");
        case dvr::Action::None:
            if (_dvr_rendering && cmd == dvr::Command::Play)
                _replay.request_dvr_pause(false);
            else if (_dvr_rendering && cmd == dvr::Command::Pause)
                _replay.request_dvr_pause(true);
            break;
        case dvr::Action::HoldAtLiveEdge:
            _dvr_paused = true;
            _dvr_position_s = d.target_s;
            _dvr_transport.pause();
            if (_origin_input > 0)
                // Ramp 0: a ramped fade deactivates the live clock source.
                _mixer.set_gain(live_source(_origin_input), 0.0f, 0.0);
            break;
        case dvr::Action::PauseRendering:
            _dvr_paused = true;
            _dvr_transport.pause();
            _replay.request_dvr_pause(true);
            break;
        case dvr::Action::ResumeRendering:
            _dvr_paused = false;
            _dvr_transport.play();
            _replay.request_dvr_pause(false);
            break;
        case dvr::Action::StartRendering:
            if (cmd == dvr::Command::Play || cmd == dvr::Command::Toggle
                || cmd == dvr::Command::GoLive || cmd == dvr::Command::Stop)
                _dvr_paused = false;
            dvr_sync_transport_locked(d.target_s, sit.live_edge_s);
            dvr_start_rendering_locked(d.target_s);
            break;
        case dvr::Action::SeekRendering:
            _dvr_transport.seek(d.target_s, sit.live_edge_s);
            dvr_push_tracks_locked();
            _replay.request_seek(_replay_seq, d.target_s);
            break;
        case dvr::Action::GoLive:
            dvr_go_live_locked();
            break;
    }
    // The ack reports where the command put playback, not where the
    // rendering snapshot still is: a seek/start is applied by the
    // replay thread after this returns, and clients sequence their
    // optimistic position against this ack -- the old position here
    // snaps their scrub bar back until the next status poll.
    const double ack_position =
        (d.action == dvr::Action::SeekRendering
         || d.action == dvr::Action::StartRendering
         || d.action == dvr::Action::HoldAtLiveEdge) ? d.target_s
        : d.action == dvr::Action::GoLive ? dvr_live_edge_locked()
        : -1.0;
    const DvrAck ack = dvr_ack_locked(true, "", ack_position);
    LOG_INFO("[dvr] transport %s -> state %s pos %.1f/%.1f",
             command.c_str(), ack.state.c_str(),
             ack.position_seconds, dvr_live_edge_locked());
    return ack;
}

RepeatController::DvrAck RepeatController::dvr_set_loop(const std::string& mode)
{
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    if (!_dvr_enabled)
        return dvr_ack_locked(false, "dvr_unavailable");
    if (mode == "cycle")
    {
        _dvr_transport.cycle_loop_mode();
    }
    else
    {
        dvr::LoopMode m;
        if (!dvr::loop_mode_from_name(mode.c_str(), m))
            return dvr_ack_locked(false, "invalid_loop_mode");
        _dvr_transport.set_loop_mode(m);
    }
    if (_dvr_transport.loop_mode() == dvr::LoopMode::RepeatTrack)
    {
        const double position = dvr_position_locked();
        _dvr_repeat_track_start_s = dvr::repeat_track_at(
            dvr_tracks_snapshot_locked(), position).start_s;
    }
    else
    {
        _dvr_repeat_track_start_s = -1.0;
    }
    if (_dvr_rendering)
    {
        dvr_push_tracks_locked();
        _replay.request_dvr_loop(_dvr_transport.loop_mode());
    }
    LOG_INFO("[dvr] loop mode %s",
             dvr::loop_mode_name(_dvr_transport.loop_mode()));
    return dvr_ack_locked(true, "");
}

unsigned RepeatController::dvr_track_snapshot(double start_seconds,
                                                unsigned max_frames,
                                                int16_t* out)
{
    if (!out || max_frames == 0 || !std::isfinite(start_seconds)
        || start_seconds < 0.0)
        return 0;

    CodecChoice codec;
    int rate_hz;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (!_dvr_enabled || _active_codec == CodecChoice::Unavailable
            || _buffer.total_bytes() == 0)
            return 0;
        codec   = _active_codec;
        rate_hz = _sample_rate_hz;
    }
    const long byte_rate = byte_rate_for(codec, rate_hz);
    if (byte_rate <= 0 || rate_hz <= 0)
        return 0;

    // Private reader/decoder/tap: concurrent append while recording is
    // safe (RepeatBuffer Reader contract), and the replay session's own
    // decoder and ID ring are never disturbed. Codec/rate are snapshotted
    // under the mutex; a teardown racing the decode can only shorten the
    // result (reader clamps to head / EOF), never corrupt it.
    RepeatBuffer::Reader reader(_buffer);
    const size_t align = (codec == CodecChoice::PcmS16) ? 4 : 1;
    double rel = 0.0;
    { std::lock_guard<std::mutex> lock(_repeat_mutex); rel = start_seconds - _dvr_origin_s; }
    if (rel < 0.0) return 0;
    size_t want = static_cast<size_t>(rel * static_cast<double>(byte_rate));
    want -= want % align;
    if (reader.seek_bytes(want) < want)
        return 0;   // offset past the live edge

    std::optional<Mp2Decoder> decoder;
    if (codec != CodecChoice::PcmS16)
    {
        decoder.emplace(rate_hz);
        if (!decoder->ok())
            return 0;
    }
    IdTapResampler tap(rate_hz, static_cast<int>(InputChannel::ID_BUF_RATE),
                       4096);
    if (!tap.valid())
        return 0;

    unsigned written = 0;
    std::vector<uint8_t> raw(65536);
    std::vector<int16_t> pcm;
    std::vector<float>   stereo_float;
    // Bound the work: at most ~2x the requested duration of source audio
    // (decoder resync after a mid-frame landing eats a little head).
    const double max_source_frames =
        2.0 * (static_cast<double>(max_frames)
               / static_cast<double>(InputChannel::ID_BUF_RATE))
        * static_cast<double>(rate_hz);
    double source_frames = 0.0;

    while (written < max_frames && source_frames < max_source_frames)
    {
        const size_t n = reader.next(raw.data(), raw.size());
        if (n == 0)
            break;   // live edge / end of recording
        pcm.clear();
        if (codec == CodecChoice::PcmS16)
        {
            const size_t n_samples = n / sizeof(int16_t);
            pcm.resize(n_samples);
            std::memcpy(pcm.data(), raw.data(),
                        n_samples * sizeof(int16_t));
        }
        else if (!decoder->feed_and_decode(raw.data(), n, pcm))
        {
            break;
        }
        // pcm is interleaved stereo s16 at rate_hz; hand it to the ID tap
        // in blocks no larger than the tap was sized for.
        const size_t frames = pcm.size() / 2;
        source_frames += static_cast<double>(frames);
        for (size_t at = 0; at < frames && written < max_frames; at += 4096)
        {
            const int block = static_cast<int>(
                std::min<size_t>(4096, frames - at));
            stereo_float.resize(static_cast<size_t>(block) * 2);
            for (int i = 0; i < block * 2; ++i)
                stereo_float[static_cast<size_t>(i)] =
                    static_cast<float>(pcm[at * 2 + static_cast<size_t>(i)])
                    / 32768.0f;
            int count = 0;
            const int16_t* mono = tap.process(stereo_float.data(), block,
                                              &count);
            if (!mono || count <= 0)
                continue;
            const unsigned take = std::min<unsigned>(
                static_cast<unsigned>(count), max_frames - written);
            std::memcpy(out + written, mono, take * sizeof(int16_t));
            written += take;
        }
    }
    return written;
}

RepeatController::DvrDebugAck RepeatController::dvr_debug(
    const std::string& action, const std::string& name,
    const std::string& names_json)
{
    const char* env_dir = std::getenv("AUTOSTREAM_DVR_DEBUG_DIR");
    const std::string dir =
        (env_dir && *env_dir) ? env_dir : "/var/lib/autostream/dvr-debug";
    if (action == "list")
        return dvr_debug_list(dir);
    if (action == "save_state")
        return dvr_debug_save_state(dir);
    if (action == "restore_state")
        return dvr_debug_restore_state(dir);

    DvrDebugAck ack;
    if (!dvr::debug_name_valid(name))
    {
        ack.error = "invalid_name";
        return ack;
    }
    if (action == "delete")
    {
        std::error_code ec;
        ack.ok = std::filesystem::remove(
            std::filesystem::path(dir) / (name + ".dvrdebug"), ec);
        if (!ack.ok)
            ack.error = ec ? ec.message() : "not_found";
        return ack;
    }
    if (action == "save")
        return dvr_debug_save(dir, name, names_json);
    if (action == "restore")
        return dvr_debug_restore(dir, name);
    ack.error = "invalid_action";
    return ack;
}

RepeatController::DvrDebugAck RepeatController::dvr_debug_list(
    const std::string& dir)
{
    DvrDebugAck ack;
    std::error_code ec;
    const std::filesystem::path path(dir);
    if (std::filesystem::exists(path, ec))
    {
        const std::string suffix = ".dvrdebug";
        for (const auto& entry : std::filesystem::directory_iterator(path, ec))
        {
            const std::string file = entry.path().filename().string();
            if (file.size() > suffix.size()
                && file.compare(file.size() - suffix.size(),
                                suffix.size(), suffix) == 0)
                ack.names.push_back(
                    file.substr(0, file.size() - suffix.size()));
        }
    }
    std::sort(ack.names.begin(), ack.names.end());
    ack.ok = !ec;
    if (!ack.ok)
        ack.error = ec.message();
    return ack;
}

RepeatController::DvrDebugAck RepeatController::dvr_debug_save_state(
    const std::string& dir)
{
    DvrDebugAck ack;
    dvr::CurrentState state;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        state = {dvr_position_locked(), _dvr_paused, _dvr_rendering,
                 _dvr_ended, _dvr_live_mode};
    }
    ack.ok = write_file_atomically(
        dir, std::filesystem::path(dir) / "current-state.json",
        dvr::current_state_json(state), ack.error);
    ack.paused = state.paused;
    ack.position_seconds = state.position_s;
    return ack;
}

RepeatController::DvrDebugAck RepeatController::dvr_debug_restore_state(
    const std::string& dir)
{
    DvrDebugAck ack;
    std::ifstream f(std::filesystem::path(dir) / "current-state.json");
    const std::string text((std::istreambuf_iterator<char>(f)),
                           std::istreambuf_iterator<char>());
    dvr::CurrentState state;
    if (!f || !dvr::current_state_parse(text, state))
    {
        ack.error = "not_found";
        return ack;
    }
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    const double edge = dvr_live_edge_locked();
    _dvr_position_s = std::min(state.position_s, edge);
    _dvr_paused = state.paused;
    _dvr_ended = state.ended;
    _dvr_live_mode = state.live_mode;
    dvr_sync_transport_locked(_dvr_position_s, edge);
    if (_origin_input > 0)
        _mixer.set_gain(live_source(_origin_input),
                        _dvr_paused || state.rendering ? 0.0f : 1.0f, 0.0);
    if (state.rendering && !_dvr_rendering)
    {
        dvr_start_rendering_locked(_dvr_position_s);
        _replay.request_dvr_pause(_dvr_paused);
    }
    else if (state.rendering && _dvr_rendering)
    {
        _replay.request_seek(_replay_seq, _dvr_position_s);
        _replay.request_dvr_pause(_dvr_paused);
    }
    else if (!state.rendering && _dvr_rendering && !_dvr_paused)
    {
        dvr_go_live_locked();
    }
    ack.ok = true;
    ack.paused = _dvr_paused;
    ack.position_seconds = _dvr_position_s;
    ack.live_edge_seconds = edge;
    return ack;
}

RepeatController::DvrDebugAck RepeatController::dvr_debug_save(
    const std::string& dir, const std::string& name,
    const std::string& names_json)
{
    DvrDebugAck ack;
    std::vector<uint8_t> audio;
    dvr::DebugManifest manifest;
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (!_dvr_enabled || _active_codec == CodecChoice::Unavailable
            || _buffer.total_bytes() == 0)
        {
            ack.error = "no_recording";
            return ack;
        }
        audio.resize(_buffer.total_bytes());
        RepeatBuffer::Reader reader(_buffer);
        size_t at = 0;
        while (at < audio.size())
        {
            const size_t n = reader.next(audio.data() + at,
                                         audio.size() - at);
            if (n == 0)
                break;
            at += n;
        }
        audio.resize(at);
        manifest.codec = codec_choice_to_string(_active_codec);
        manifest.sample_rate_hz = _sample_rate_hz;
        manifest.origin_input = _origin_input;
        manifest.origin_s = _dvr_origin_s;
        manifest.position_s = dvr_position_locked();
        manifest.loop_mode = dvr::loop_mode_name(_dvr_transport.loop_mode());
        manifest.evicted_tracks = _dvr_evicted_tracks;
        manifest.audio_bytes = audio.size();
        manifest.audio_checksum =
            dvr::debug_checksum(audio.data(), audio.size());
        manifest.tracks = _dvr_tracks.tracks();
        if (_dvr_tracks.in_track())
            manifest.tracks.push_back(
                {_dvr_tracks.open_track_start(),
                 dvr_live_edge_locked(), true});
        manifest.deleted_ranges = _dvr_tracks.deleted_ranges();
        manifest.side_breaks = _dvr_side_breaks;
        manifest.names_json = names_json.empty() ? "{}" : names_json;
        ack.position_seconds = manifest.position_s;
        ack.live_edge_seconds = dvr_live_edge_locked();
    }
    std::string payload = std::string(dvr::kDebugStoreMagic) + "\n"
        + dvr::debug_manifest_json(manifest) + "\n";
    payload.append(reinterpret_cast<const char*>(audio.data()),
                   audio.size());
    ack.ok = write_file_atomically(
        dir, std::filesystem::path(dir) / (name + ".dvrdebug"),
        payload, ack.error);
    ack.audio_bytes = audio.size();
    LOG_INFO("[dvr] debug save %s (%llu bytes) %s", name.c_str(),
             static_cast<unsigned long long>(audio.size()),
             ack.ok ? "ok" : ack.error.c_str());
    return ack;
}

RepeatController::DvrDebugAck RepeatController::dvr_debug_restore(
    const std::string& dir, const std::string& name)
{
    DvrDebugAck ack;
    std::ifstream f(std::filesystem::path(dir) / (name + ".dvrdebug"),
                    std::ios::binary);
    if (!f)
    {
        ack.error = "not_found";
        return ack;
    }
    std::string magic, manifest_text;
    std::getline(f, magic);
    std::getline(f, manifest_text);
    dvr::DebugManifest manifest;
    if (magic != dvr::kDebugStoreMagic
        || !dvr::debug_manifest_parse(manifest_text, manifest, ack.error))
    {
        if (ack.error.empty())
            ack.error = "corrupt";
        return ack;
    }
    std::vector<uint8_t> audio(static_cast<size_t>(manifest.audio_bytes));
    f.read(reinterpret_cast<char*>(audio.data()),
           static_cast<std::streamsize>(audio.size()));
    if (static_cast<uint64_t>(f.gcount()) != manifest.audio_bytes
        || f.peek() != std::char_traits<char>::eof()
        || dvr::debug_checksum(audio.data(), audio.size())
               != manifest.audio_checksum)
    {
        ack.error = "corrupt";
        return ack;
    }
    const CodecChoice codec = pinned_codec_from_config(manifest.codec);
    dvr::LoopMode loop;
    if (codec == CodecChoice::Unavailable
        || !dvr::loop_mode_from_name(manifest.loop_mode.c_str(), loop)
        || manifest.sample_rate_hz != _sample_rate_hz)
    {
        ack.error = "incompatible";
        return ack;
    }
    const long rate = byte_rate_for(codec, _sample_rate_hz);
    const double edge = manifest.origin_s
        + (rate > 0 ? static_cast<double>(audio.size()) / rate : 0.0);
    double prior_end = manifest.origin_s;
    for (const auto& track : manifest.tracks)
    {
        if (track.start_s < prior_end - dvr::TrackSegmenter::kEpsilonS
            || track.end_s > edge + dvr::TrackSegmenter::kEpsilonS)
        {
            ack.error = "corrupt";
            return ack;
        }
        prior_end = track.end_s;
    }
    {
        std::lock_guard<std::mutex> lock(_repeat_mutex);
        if (!_dvr_enabled || !arena_ready_locked()
            || _state == RepeatState::Replaying
            || _state == RepeatState::FadingOut || _dvr_rendering
            || ((_state == RepeatState::Recording
                 || _state == RepeatState::Pending)
                && codec != _active_codec))
        {
            ack.error = "busy";
            return ack;
        }
        if (audio.size() > _buffer.arena_bytes())
        {
            ack.error = "too_large";
            return ack;
        }
        _buffer.reset_cursors();
        size_t at = 0;
        while (at < audio.size())
        {
            const size_t n = std::min<size_t>(audio.size() - at, 1u << 20);
            if (!_buffer.append(audio.data() + at, n))
            {
                _buffer.reset_cursors();
                ack.error = "arena_full";
                return ack;
            }
            at += n;
        }
        _active_codec = codec;
        _max_recording_seconds = _arena_plan.capacity_seconds;
        set_origin_locked(manifest.origin_input > 0
                              ? manifest.origin_input : 1);
        _dvr_tracks.load(manifest.tracks, manifest.deleted_ranges);
        _dvr_side_breaks = manifest.side_breaks;
        _dvr_origin_s = manifest.origin_s;
        _dvr_recorded_s = edge;
        _dvr_position_s = std::min(manifest.position_s, edge);
        _dvr_evicted_tracks = manifest.evicted_tracks;
        _dvr_transport.reset();
        _dvr_transport.set_loop_mode(loop);
        _dvr_paused = _dvr_position_s < edge;
        dvr_sync_transport_locked(_dvr_position_s, edge);
        _dvr_ended = !_dvr_paused;
        _dvr_live_mode = _dvr_paused ? dvr::LiveMode::Behind
                                     : dvr::LiveMode::LiveWaiting;
        if (_dvr_paused && _origin_input > 0)
            _mixer.set_gain(live_source(_origin_input), 0.0f, 0.0);
        _dvr_going_live = false;
        _dvr_append_next = true;
        _dvr_silence_run_s = 0.0;
        _arena_full = false;
        _full_dropped_bytes = 0;
        _trim.reset();
        const long tail_byte_rate = byte_rate_for(codec, _sample_rate_hz);
        const size_t tail_pad_bytes = (tail_byte_rate > 0)
            ? static_cast<size_t>(static_cast<double>(tail_byte_rate)
                                  * kSilenceTrimPadSeconds)
            : 0;
        _tail_marker.reset(tail_pad_bytes);
        _dvr_idle_since = get_monotonic_time();
        _dvr_capture_stopped_at = 0.0;
        ++_dvr_epoch;
        if (_state != RepeatState::Recording
            && _state != RepeatState::Pending)
            transition_locked(RepeatState::Hold);
        ack.position_seconds = _dvr_position_s;
        ack.live_edge_seconds = edge;
        ack.paused = _dvr_paused;
    }
    ack.ok = true;
    ack.audio_bytes = audio.size();
    ack.names_json = manifest.names_json;
    LOG_INFO("[dvr] debug restore %s (%llu bytes, edge %.1f s)",
             name.c_str(),
             static_cast<unsigned long long>(audio.size()), edge);
    return ack;
}

void RepeatController::dvr_tick()
{
    if (!_dvr_enabled_fast.load(std::memory_order_relaxed))
        return;
    std::lock_guard<std::mutex> lock(_repeat_mutex);
    if (!_dvr_enabled)
        return;
    const bool input_active = (_state == RepeatState::Recording);
    const bool playback = dvr_playback_active_locked();
    if (input_active || playback)
        _dvr_idle_since = 0.0;
    else if (_dvr_idle_since == 0.0 && _buffer.total_bytes() > 0)
        _dvr_idle_since = get_monotonic_time();
    if (_dvr_idle_since > 0.0 && dvr::should_reset_buffer(
            _buffer.total_bytes() > 0, input_active, playback,
            get_monotonic_time() - _dvr_idle_since, _dvr_auto_clear_s))
    {
        LOG_INFO("[dvr] idle %.0f s, resetting buffer", _dvr_auto_clear_s);
        dvr_clear_locked(-1.0);
        _dvr_idle_since = 0.0;
        return;
    }
    if (_dvr_transport.loop_mode() == dvr::LoopMode::RepeatTrack
        && !_dvr_rendering && !_dvr_going_live && !_dvr_paused
        && _buffer.total_bytes() > 0
        && (_state == RepeatState::Recording
            || _state == RepeatState::Hold))
    {
        const double live_edge = dvr_live_edge_locked();
        const dvr::RepeatTrack repeat = dvr::refresh_repeat_track(
            dvr_tracks_snapshot_locked(), _dvr_repeat_track_start_s,
            live_edge);
        _dvr_repeat_track_start_s = repeat.start_s;
        if (repeat.boundary_s >= 0.0 && live_edge >= repeat.boundary_s)
        {
            LOG_INFO("[dvr] repeat track %.1f s; rendering from %.1f s",
                     repeat.boundary_s, repeat.start_s);
            if (_dvr_live_mode != dvr::LiveMode::Behind)
                _dvr_live_mode = _state == RepeatState::Recording
                    ? dvr::LiveMode::Live : dvr::LiveMode::LiveWaiting;
            _dvr_position_s = repeat.start_s;
            dvr_sync_transport_locked(repeat.start_s, live_edge);
            dvr_start_rendering_locked(repeat.start_s);
            return;
        }
    }
    if (!_dvr_rendering || _dvr_going_live || _dvr_paused)
        return;
    dvr_push_tracks_locked();
    // Repeat Track's engine boundary decides gap crossings; only a
    // deleted range still skips from here.
    const double skip = _dvr_tracks.silence_skip_target(
        dvr_position_locked(), _dvr_max_recorded_silence_s,
        dvr_live_edge_locked(),
        _dvr_transport.loop_mode() == dvr::LoopMode::RepeatTrack);
    if (skip > 0.0)
    {
        _replay.request_seek(_replay_seq, skip);
        return;
    }
    if (dvr::should_go_live(dvr_situation_locked()))
    {
        LOG_INFO("[dvr] caught up to live edge; handing back to live");
        dvr_go_live_locked();
    }
}


// =============================================================================
// AudioMonitor DVR command API, dispatch and status
// =============================================================================

std::optional<std::string> AudioMonitor::api_dvr_command(
    const std::string& type, const JsonValue& cmd,
    std::vector<int16_t>* snapshot_out)
{
    if (type == "set_dvr_enabled")
    {
        bool enabled = json_get_bool(cmd, "enabled", false);
        // Optional; -1 sentinel means "not provided" (keep current).
        float max_silence = json_get_float(
            cmd, "max_recorded_silence_seconds", -1.0f);
        // auto_clear_seconds: omitted keeps current (-1), null is
        // never (+infinity), a number is the interval; anything
        // else is NaN, which the controller rejects.
        double auto_clear = -1.0;
        if (const JsonValue* v = cmd.find("auto_clear_seconds"))
        {
            if (v->type == JsonValue::Type::Null)
                auto_clear = std::numeric_limits<double>::infinity();
            else if (v->type == JsonValue::Type::Number)
                auto_clear = v->num;
            else
                auto_clear = std::numeric_limits<double>::quiet_NaN();
        }
        return api_set_dvr_enabled(
            enabled, static_cast<double>(max_silence), auto_clear);
    }
    if (type == "dvr_transport")
    {
        std::string command = json_get_string(cmd, "command");
        float pos = json_get_float(cmd, "position_seconds", -1.0f); // clear-all
        float from = json_get_float(cmd, "from_position_seconds", -1.0f);
        return api_dvr_transport(command, static_cast<double>(pos),
                                          static_cast<double>(from));
    }
    if (type == "dvr_loop")
    {
        std::string mode = json_get_string(cmd, "mode");
        return api_dvr_loop(mode);
    }
    if (type == "dvr_debug")
    {
        return api_dvr_debug(json_get_string(cmd, "action"),
                                      json_get_string(cmd, "name"),
                                      json_get_string(cmd, "names_json"));
    }
    if (type == "get_dvr_segment_snapshot")
    {
        float start_seconds = json_get_float(cmd, "start_seconds", 0.0f);
        int max_seconds     = json_get_int(cmd, "max_seconds", 20);
        return api_get_dvr_track_snapshot(
            static_cast<double>(start_seconds), max_seconds, snapshot_out);
    }
    return std::nullopt;
}

void AudioMonitor::dvr_status_json(std::ostringstream& oss,
                                   const RepeatStatus::Dvr& dvr)
{
    // DVR block (additive; inert while disabled).
    oss << ",\"dvr\":{"
        << "\"enabled\":"    << (dvr.enabled ? "true" : "false") << ","
        << "\"rendering\":"  << (dvr.rendering ? "true" : "false") << ","
        << "\"paused\":"     << (dvr.paused ? "true" : "false") << ","
        << "\"live_mode\":\"" << dvr.live_mode << "\","
        << "\"state\":\""    << dvr.state << "\","
        << "\"loop_mode\":\"" << dvr.loop_mode << "\","
        << "\"position_seconds\":"    << dvr.position_seconds << ","
        << "\"live_edge_seconds\":"   << dvr.live_edge_seconds << ","
        << "\"behind_live_seconds\":" << dvr.behind_live_seconds << ","
        << "\"segment_index\":"       << dvr.track_index << ","
        << "\"epoch\":"               << dvr.epoch << ","
        << "\"evicted_tracks\":"      << dvr.evicted_tracks << ","
        << "\"side_breaks\":[";
    for (size_t i = 0; i < dvr.side_breaks.size(); ++i)
    {
        if (i > 0) oss << ",";
        oss << "{\"at_seconds\":" << dvr.side_breaks[i].at_seconds
            << ",\"gap_seconds\":" << dvr.side_breaks[i].gap_seconds << "}";
    }
    oss << "],\"deleted_ranges\":[";
    for (size_t i = 0; i < dvr.deleted_ranges.size(); ++i)
    {
        if (i > 0) oss << ",";
        const auto& r = dvr.deleted_ranges[i];
        oss << "{\"start_seconds\":" << r.start_seconds
            << ",\"end_seconds\":" << r.end_seconds << "}";
    }
    oss << "],\"segments\":[";
    for (size_t i = 0; i < dvr.tracks.size(); ++i)
    {
        if (i > 0) oss << ",";
        const auto& track = dvr.tracks[i];
        oss << "{\"start_seconds\":" << track.start_seconds
            << ",\"end_seconds\":"   << track.end_seconds
            << ",\"closed\":"        << (track.closed ? "true" : "false") << "}";
    }
    oss << "]}";
}

std::string AudioMonitor::dvr_ack_json(const char* command,
                                       const RepeatController::DvrAck& a)
{
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1);
    oss << "{\"type\":\"ack\",\"command\":\"" << command << "\","
        << "\"ok\":" << (a.ok ? "true" : "false") << ",";
    if (!a.ok)
        oss << "\"error\":\"" << json_escape(a.error) << "\",";
    oss << "\"state\":\"" << a.state << "\","
        << "\"loop_mode\":\"" << a.loop_mode << "\","
        << "\"paused\":" << (a.paused ? "true" : "false") << ","
        << "\"live_mode\":\"" << a.live_mode << "\","
        << "\"position_seconds\":" << a.position_seconds << ","
        << "\"live_edge_seconds\":" << a.live_edge_seconds << ","
        << "\"transport_command\":\"" << json_escape(a.transport_command)
        << "\",\"segment_count\":" << a.segment_count
        << ",\"epoch\":" << a.epoch << "}";
    return oss.str();
}

std::string AudioMonitor::api_set_dvr_enabled(
    bool enabled, double max_recorded_silence_seconds,
    double auto_clear_seconds)
{
    std::string err = _repeat_controller.set_dvr_enabled(
        enabled, max_recorded_silence_seconds, auto_clear_seconds);
    if (!err.empty())
    {
        LOG_WARN("[monitor] set_dvr_enabled rejected: %s", err.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"set_dvr_enabled\","
            << "\"ok\":false,\"error\":\"" << json_escape(err) << "\"}";
        return oss.str();
    }
    LOG_INFO("[monitor] set_dvr_enabled(enabled=%s) applied",
             enabled ? "true" : "false");
    return "{\"type\":\"ack\",\"command\":\"set_dvr_enabled\",\"ok\":true}";
}

std::string AudioMonitor::api_dvr_transport(const std::string& command,
                                            double position_seconds,
                                            double from_position_seconds)
{
    auto a = _repeat_controller.dvr_transport(command, position_seconds,
                                              from_position_seconds);
    a.transport_command = command;
    LOG_INFO("[monitor] dvr_transport(%s) %s (state=%s pos=%.1f/%.1f)",
             command.c_str(), a.ok ? "applied" : a.error.c_str(),
             a.state.c_str(), a.position_seconds, a.live_edge_seconds);
    return dvr_ack_json("dvr_transport", a);
}

std::string AudioMonitor::api_dvr_loop(const std::string& mode)
{
    auto a = _repeat_controller.dvr_set_loop(mode);
    LOG_INFO("[monitor] dvr_loop(%s) %s (loop=%s)", mode.c_str(),
             a.ok ? "applied" : a.error.c_str(), a.loop_mode.c_str());
    return dvr_ack_json("dvr_loop", a);
}

std::string AudioMonitor::api_dvr_debug(const std::string& action,
                                        const std::string& name,
                                        const std::string& names_json)
{
    auto a = _repeat_controller.dvr_debug(action, name, names_json);
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1);
    oss << "{\"type\":\"ack\",\"command\":\"dvr_debug\",\"ok\":"
        << (a.ok ? "true" : "false") << ",";
    if (!a.ok)
        oss << "\"error\":\"" << json_escape(a.error) << "\",";
    oss << "\"names\":[";
    bool first = true;
    for (const auto& item : a.names)
    {
        if (!first)
            oss << ",";
        first = false;
        oss << "\"" << json_escape(item) << "\"";
    }
    oss << "],\"names_json\":\"" << json_escape(a.names_json) << "\""
        << ",\"paused\":" << (a.paused ? "true" : "false")
        << ",\"audio_bytes\":" << a.audio_bytes
        << ",\"position_seconds\":" << a.position_seconds
        << ",\"live_edge_seconds\":" << a.live_edge_seconds << "}";
    return oss.str();
}

std::string AudioMonitor::api_get_dvr_track_snapshot(
    double start_seconds, int max_seconds,
    std::vector<int16_t>* binary_out)
{
    max_seconds = std::clamp(max_seconds, 1, 32);
    const unsigned max_frames =
        static_cast<unsigned>(max_seconds) * InputChannel::ID_BUF_RATE;
    binary_out->assign(max_frames, 0);
    const unsigned frames = _repeat_controller.dvr_track_snapshot(
        start_seconds, max_frames, binary_out->data());
    binary_out->resize(frames);
    if (frames == 0)
    {
        return "{\"type\":\"ack\",\"command\":\"get_dvr_segment_snapshot\","
               "\"ok\":false,\"error\":\"no segment audio available\"}";
    }
    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"get_dvr_segment_snapshot\","
        << "\"ok\":true,"
        << "\"format\":\"s16le\","
        << "\"rate\":"   << InputChannel::ID_BUF_RATE << ","
        << "\"channels\":1,"
        << "\"frames\":" << frames << "}";
    return oss.str();
}

