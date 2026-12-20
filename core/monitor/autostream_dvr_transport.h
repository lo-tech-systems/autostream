// =============================================================================
// autostream_dvr_transport.h
//
// DVR (Buffered Playback Controls): transport state and decisions.
//
// Pure, header-only. The monitor owns recording (RepeatBuffer) and
// rendering (FIFO writes); this module owns playback-position policy
// and what a transport command means:
//
//   - position_s advances in real time while playing, never past live edge
//   - pause freezes position; the recording keeps growing behind it
//   - play resumes from position (behind live by the pause duration)
//   - next/previous jump track boundaries (previous restarts the current
//     track when well into it, conventional CD behaviour)
//   - seek clamps to [0, live edge]
//   - end of side: once recording is finished and position reaches the end,
//     loop mode decides: stop, repeat side, repeat current track
//   - a command's meaning given the situation (live / paused-holding /
//     rendering-behind / finished), what reaching the end of the buffer
//     means, and when a rendering session has caught up to live
//
// Rendering model: while at the live edge the live InputChannel source
// feeds the mixer and no replay session runs. Pause (or a seek behind
// live) mutes the live source and starts a DVR replay session at the
// transport position; the recording keeps appending behind it.
// Catching up to the live edge stops the session and unmutes live.
//
// The caller ticks with elapsed wall time and the current live edge
// (recording duration), and reads position/state to drive the Reader.
// =============================================================================
#pragma once

#include "autostream_dvr_model.h"
#include "autostream_dvr_segmentation.h"

#include <algorithm>

namespace dvr {

class Transport
{
public:
    // Previous-track threshold: pressed further than this into a
    // track, restart it; earlier, go to the previous track.
    // Convention borrowed from CD players / Apple Music transport;
    // no existing knob means this. Unrelated to max recorded
    // silence (3 s default) despite the coincidental value.
    static constexpr double kPrevRestartThresholdS = 3.0;
    // Within this of the live edge, playback counts as live for
    // transport state: absorbs rendering/poll jitter so state does
    // not flap Live/Playing at the edge. Deliberately tighter than
    // the UI (1 s) and metadata (3 s) behind-live thresholds, which
    // guard different layers.
    static constexpr double kLiveEpsilonS = 0.25;

    void reset()
    {
        _position_s = 0.0;
        _paused = false;
        _ended = false;
        _recording_finished = false;
    }

    void set_loop_mode(LoopMode m) { _loop = m; }
    LoopMode loop_mode() const { return _loop; }
    // Cycle Once -> RepeatSide -> RepeatTrack -> Once (Home selector).
    LoopMode cycle_loop_mode()
    {
        _loop = _loop == LoopMode::Once       ? LoopMode::RepeatSide
              : _loop == LoopMode::RepeatSide ? LoopMode::RepeatTrack
                                              : LoopMode::Once;
        return _loop;
    }

    double position_s() const { return _position_s; }
    bool paused() const { return _paused; }
    bool ended() const { return _ended; }

    double behind_live_s(double live_edge_s) const
    {
        return std::max(0.0, live_edge_s - _position_s);
    }
    bool at_live_edge(double live_edge_s) const
    {
        return behind_live_s(live_edge_s) <= kLiveEpsilonS;
    }
    TransportState state(double live_edge_s) const
    {
        if (_ended)
            return TransportState::Ended;
        if (_paused)
            return TransportState::Paused;
        return at_live_edge(live_edge_s) ? TransportState::Live
                                         : TransportState::Playing;
    }

    void pause() { if (!_ended) _paused = true; }
    void play()  { _paused = false; _ended = false; }
    void toggle() { _paused ? play() : pause(); }

    void seek(double position_s, double live_edge_s)
    {
        _position_s = std::clamp(position_s, 0.0, live_edge_s);
        _ended = false;
    }

    // Jump to live edge (catch up), staying in play state.
    void go_live(double live_edge_s) { seek(live_edge_s, live_edge_s); }

    // Next track start; if none recorded yet, jump to live edge.
    void next(const TrackSegmenter& tracks, double live_edge_s)
    {
        const double target = tracks.next_track_start(_position_s);
        seek(target >= 0.0 ? target : live_edge_s, live_edge_s);
    }

    void previous(const TrackSegmenter& tracks, double live_edge_s)
    {
        const double current = tracks.track_start_at_or_before(_position_s);
        double target = 0.0;
        if (current >= 0.0
            && _position_s - current <= kPrevRestartThresholdS)
        {
            // Early in the track: go to the one before it.
            const double before = tracks.track_start_at_or_before(
                current - TrackSegmenter::kEpsilonS);
            target = before >= 0.0 ? before : 0.0;
        }
        else if (current >= 0.0)
        {
            target = current;
        }
        seek(target, live_edge_s);
    }

    void set_recording_finished(bool finished)
    {
        _recording_finished = finished;
    }
    bool recording_finished() const { return _recording_finished; }

    // Advance playback by dt wall seconds. live_edge_s is the current
    // recording duration. Returns true if the position wrapped (loop
    // restart) so the caller can re-seek its Reader.
    bool tick(double dt_s, double live_edge_s, const TrackSegmenter& tracks)
    {
        if (_paused || _ended || dt_s <= 0.0)
            return false;
        _position_s = std::min(_position_s + dt_s, live_edge_s);

        if (!_recording_finished || _position_s < live_edge_s - 1e-9)
            return false;

        // Reached the end of a finished recording.
        switch (_loop)
        {
        case LoopMode::Once:
            _ended = true;
            return false;
        case LoopMode::RepeatSide:
            _position_s = tracks.first_closed_track_start();
            return true;
        case LoopMode::RepeatTrack:
        {
            // The track just finished: last one at/before the end.
            const double start = tracks.track_start_at_or_before(
                live_edge_s - TrackSegmenter::kEpsilonS);
            _position_s = start >= 0.0 ? start : 0.0;
            return true;
        }
        }
        return false;
    }

private:
    double _position_s = 0.0;
    bool   _paused = false;
    bool   _ended = false;
    bool   _recording_finished = false;
    LoopMode _loop = LoopMode::Once;
};

// The DVR situation a command arrives in. `rendering` = a DVR replay
// session is feeding the mixer; `paused` = transport held (rendering
// or holding at the pause point with live muted); `finished` =
// capture stopped, recording is final (Hold); `has_recording` = bytes
// exist.
struct Situation
{
    bool enabled       = false;
    bool has_recording = false;
    bool recording     = false;   // capture still appending
    bool finished      = false;   // capture stopped, buffer final
    bool rendering     = false;
    bool paused        = false;
    bool ended         = false;   // play-once finished, waiting at end
    double position_s  = 0.0;     // transport position (rendering: engine's)
    double live_edge_s = 0.0;     // recording duration so far
};

enum class Command { Pause, Play, Toggle, Next, Previous, Seek, GoLive, Stop };

enum class Action
{
    Reject,          // not available in this situation
    None,            // accepted, nothing to change
    HoldAtLiveEdge,  // pause from live: mute live, hold position, no session yet
    PauseRendering,  // gate the running session
    ResumeRendering, // ungate the running session
    StartRendering,  // mute live, start session at target_s (paused per Situation)
    SeekRendering,   // seek the running session to target_s
    GoLive,          // stop session, unmute live, position = live edge
};

struct Decision
{
    Action action   = Action::Reject;
    double target_s = 0.0;   // for StartRendering / SeekRendering / HoldAtLiveEdge
};

// Decide one transport command. `transport`/`tracks` compute seek
// targets; the caller applies the returned action and mirrors pause
// state into the transport. Seek target is passed in for
// Command::Seek.
inline Decision decide_command(Command cmd, const Situation& s,
                               const Transport& transport,
                               const TrackSegmenter& tracks,
                               double seek_target_s = 0.0)
{
    if (!s.enabled)
        return {Action::Reject, 0.0};

    switch (cmd)
    {
    case Command::Pause:
        if (s.paused)
            return {Action::None, s.position_s};
        if (s.rendering)
            return {Action::PauseRendering, s.position_s};
        if (s.recording || (s.finished && s.has_recording))
            return {Action::HoldAtLiveEdge, s.live_edge_s};
        return {Action::Reject, 0.0};

    case Command::Play:
        if (s.ended && s.has_recording)
            return {Action::StartRendering,
                    tracks.first_closed_track_start()};
        if (s.rendering && s.paused)
            return {Action::ResumeRendering, s.position_s};
        if (s.paused && (s.has_recording || s.recording))
            return {Action::StartRendering, s.position_s};
        if (s.rendering || s.recording)
            return {Action::None, s.position_s};
        return {Action::Reject, 0.0};

    case Command::Toggle:
        return decide_command(s.paused ? Command::Play : Command::Pause,
                              s, transport, tracks, seek_target_s);

    case Command::Next:
    case Command::Previous:
    case Command::Seek:
    {
        if (!s.has_recording && !s.recording)
            return {Action::Reject, 0.0};
        if (cmd == Command::Next && s.ended && s.has_recording)
            return {Action::StartRendering,
                    tracks.first_closed_track_start()};
        Transport probe = transport;
        probe.seek(s.position_s, s.live_edge_s);
        if (cmd == Command::Next)
            probe.next(tracks, s.live_edge_s);
        else if (cmd == Command::Previous)
            probe.previous(tracks, s.live_edge_s);
        else
            probe.seek(seek_target_s, s.live_edge_s);
        const double target = probe.position_s();
        // Landing on the live edge while capture continues is just live.
        if (s.recording && !s.paused
            && s.live_edge_s - target <= Transport::kLiveEpsilonS)
            return s.rendering ? Decision{Action::GoLive, s.live_edge_s}
                               : Decision{Action::None, s.live_edge_s};
        if (s.rendering)
            return {Action::SeekRendering, target};
        return {Action::StartRendering, target};
    }

    case Command::GoLive:
    case Command::Stop:
        if (s.rendering || s.paused)
            return {Action::GoLive, s.live_edge_s};
        return {Action::None, s.live_edge_s};
    }
    return {Action::Reject, 0.0};
}

// What the decode loop does when the Reader reaches the current end
// of the buffer. While capture continues the end is not an end: wait
// for the live edge to grow (the controller's catch-up check hands
// back to live first if position reaches the edge). Once finished,
// loop mode decides; loop targets are track starts, 0 when none
// are known.
enum class BufferEnd { WaitForLive, EndSession, LoopTo };

struct BufferEndDecision
{
    BufferEnd action  = BufferEnd::WaitForLive;
    double    target_s = 0.0;   // for LoopTo
};

// From a snapshot of track starts (the ReplayEngine holds starts,
// not the detector): first/last start, -1 when none.
inline BufferEndDecision decide_buffer_end(bool recording_finished,
                                           LoopMode loop,
                                           double first_track_start_s,
                                           double last_track_start_s,
                                           double duration_s)
{
    if (!recording_finished)
        return {BufferEnd::WaitForLive, duration_s};
    switch (loop)
    {
    case LoopMode::Once:
        return {BufferEnd::EndSession, duration_s};
    case LoopMode::RepeatSide:
        return {BufferEnd::LoopTo,
                first_track_start_s >= 0.0 ? first_track_start_s : 0.0};
    case LoopMode::RepeatTrack:
        return {BufferEnd::LoopTo,
                last_track_start_s >= 0.0 ? last_track_start_s : 0.0};
    }
    return {BufferEnd::EndSession, duration_s};
}

inline BufferEndDecision decide_buffer_end(bool recording_finished,
                                           LoopMode loop,
                                           const TrackSegmenter& tracks,
                                           double duration_s)
{
    const double first = tracks.tracks().empty()
        ? -1.0 : tracks.first_closed_track_start();
    const double last = tracks.track_start_at_or_before(
        duration_s - TrackSegmenter::kEpsilonS);
    return decide_buffer_end(recording_finished, loop, first, last,
                             duration_s);
}

// Catch-up: a rendering, unpaused session whose pushed position has
// reached the live edge while capture continues should hand back to
// the live source. (Pushed position runs ahead of audible by the
// mixer ring depth; the crossfade absorbs that -- see controller.)
inline bool should_go_live(const Situation& s)
{
    return s.enabled && s.rendering && !s.paused && s.recording
        && s.live_edge_s - s.position_s <= Transport::kLiveEpsilonS;
}

} // namespace dvr
