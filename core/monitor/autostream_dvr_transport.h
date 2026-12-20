// =============================================================================
// autostream_dvr_transport.h
//
// DVR (Buffered Playback Controls): transport state and decisions.
//
// Pure, header-only. The monitor owns recording (RepeatBuffer) and
// rendering (FIFO writes); this module owns playback-position policy
// and what a transport command means:
//
//   - pause/play state and playback position for command decisions
//   - next/previous jump track boundaries (previous restarts the current
//     track when well into it, conventional CD behaviour)
//   - seek clamps to [0, live edge]
//   - repeat track loops at the current track's end, whether or not
//     later tracks are already recorded; at the end of a finished
//     recording, loop mode decides: stop, repeat all, repeat track.
//     Capture stopping under live listening is that same end arriving
//     with no rendering session to reach it, so it is decided here too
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
// The controller owns the live recording/rendering positions; this
// module decides what commands and loop boundaries mean.
// =============================================================================
#pragma once

#include "autostream_dvr_model.h"
#include "autostream_dvr_segmentation.h"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <vector>

namespace dvr {

// The track Repeat Track is anchored to: loop back to start_s when
// playback reaches boundary_s (the track's programme end). A still
// recording track has no known boundary yet (boundary_s < 0).
struct RepeatTrack
{
    double start_s    = -1.0;
    double boundary_s = -1.0;
};

inline RepeatTrack repeat_track_boundary(const std::vector<Track>& tracks,
                                         size_t index)
{
    const Track& track = tracks[index];
    return {track.start_s, track.closed ? track.end_s : -1.0};
}

// Anchor for a playback position inside a track. A position in the
// gap after a track has no anchor: the next track becomes the
// repeated track when playback enters it.
inline RepeatTrack repeat_track_at(const std::vector<Track>& tracks,
                                   double position_s)
{
    for (size_t i = 0; i < tracks.size(); ++i)
    {
        const Track& track = tracks[i];
        if (position_s >= track.start_s
            && (position_s < track.end_s
                || std::abs(position_s - track.end_s)
                       <= TrackSegmenter::kEpsilonS))
            return repeat_track_boundary(tracks, i);
    }
    return {};
}

// Refresh an existing anchor against a newer track snapshot. The
// anchor survives playback crossing into the next track, a boundary
// move, a split, and a merge; only losing the anchored track itself
// (delete/evict/clear) re-anchors at the current position.
inline RepeatTrack refresh_repeat_track(const std::vector<Track>& tracks,
                                        double anchor_start_s,
                                        double position_s)
{
    if (anchor_start_s < 0.0)
        return repeat_track_at(tracks, position_s);
    for (size_t i = 0; i < tracks.size(); ++i)
    {
        const Track& track = tracks[i];
        if (anchor_start_s >= track.start_s
            && anchor_start_s < track.end_s)
            return repeat_track_boundary(tracks, i);
        if (std::abs(anchor_start_s - track.start_s)
                <= TrackSegmenter::kBoundaryToleranceS)
            return repeat_track_boundary(tracks, i);
    }
    return repeat_track_at(tracks, position_s);
}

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
    }

    void set_loop_mode(LoopMode m) { _loop = m; }
    LoopMode loop_mode() const { return _loop; }
    // Cycle Once -> RepeatAll -> RepeatTrack -> Once (Home selector).
    LoopMode cycle_loop_mode()
    {
        _loop = _loop == LoopMode::Once      ? LoopMode::RepeatAll
              : _loop == LoopMode::RepeatAll ? LoopMode::RepeatTrack
                                             : LoopMode::Once;
        return _loop;
    }

    double position_s() const { return _position_s; }

    TransportState state(double live_edge_s) const
    {
        if (_paused)
            return TransportState::Paused;
        return live_edge_s - _position_s <= kLiveEpsilonS
            ? TransportState::Live : TransportState::Playing;
    }

    void pause() { _paused = true; }
    void play()  { _paused = false; }

    void seek(double position_s, double live_edge_s)
    {
        _position_s = std::clamp(position_s, 0.0, live_edge_s);
    }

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

private:
    double _position_s = 0.0;
    bool   _paused = false;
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
    LiveMode live_mode = LiveMode::Live;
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
    LiveMode live_mode = LiveMode::Live;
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
        return {Action::Reject, 0.0, s.live_mode};

    switch (cmd)
    {
    case Command::Pause:
        if (s.paused)
            return {Action::None, s.position_s, LiveMode::Behind};
        if (s.rendering)
            return {Action::PauseRendering, s.position_s, LiveMode::Behind};
        if (s.recording || (s.finished && s.has_recording))
            return {Action::HoldAtLiveEdge, s.live_edge_s, LiveMode::Behind};
        return {Action::Reject, 0.0, s.live_mode};

    case Command::Play:
        if (s.ended && s.has_recording)
            return {Action::StartRendering,
                    tracks.first_closed_track_start(), LiveMode::Behind};
        if (s.rendering && s.paused)
            return {Action::ResumeRendering, s.position_s, LiveMode::Behind};
        if (s.paused && (s.has_recording || s.recording))
            return {Action::StartRendering, s.position_s, LiveMode::Behind};
        if (s.rendering || s.recording)
            return {Action::None, s.position_s, s.live_mode};
        return {Action::Reject, 0.0, s.live_mode};

    case Command::Toggle:
        return decide_command(s.paused || s.ended ? Command::Play
                                                  : Command::Pause,
                              s, transport, tracks, seek_target_s);

    case Command::Next:
    case Command::Previous:
    case Command::Seek:
    {
        if (!s.has_recording && !s.recording)
            return {Action::Reject, 0.0, s.live_mode};
        if (cmd == Command::Next && s.ended && s.has_recording)
            return {Action::StartRendering,
                    tracks.first_closed_track_start(), LiveMode::Behind};
        Transport probe = transport;
        probe.seek(s.position_s, s.live_edge_s);
        double target = s.position_s;
        bool past_last = false;
        if (cmd == Command::Next)
        {
            const double next = tracks.next_track_start(s.position_s);
            if (next >= 0.0)
            {
                target = next;
            }
            else if (s.recording
                     && s.live_edge_s - s.position_s
                            <= Transport::kLiveEpsilonS)
            {
                // Next while live: loop mode decides. Repeat jumps
                // behind explicitly; Once stays live.
                if (transport.loop_mode() == LoopMode::RepeatAll)
                    target = tracks.first_closed_track_start();
                else if (transport.loop_mode() == LoopMode::RepeatTrack)
                {
                    target = tracks.track_start_at_or_before(s.position_s);
                    if (target < 0.0)
                        target = tracks.first_closed_track_start();
                }
                else
                    return {s.rendering ? Action::GoLive : Action::None,
                            s.live_edge_s, LiveMode::Live};
            }
            else
            {
                target = s.live_edge_s;
                past_last = true;
            }
        }
        else if (cmd == Command::Previous)
        {
            probe.previous(tracks, s.live_edge_s);
            target = probe.position_s();
        }
        else
        {
            target = seek_target_s;
            past_last = target >= s.live_edge_s - Transport::kLiveEpsilonS;
        }
        // Next/scrub past the last recorded track while capture
        // continues is live, even from explicit behind. A paused
        // seek to the edge stays held behind until Play/Go Live.
        if (past_last && !s.paused)
        {
            if (s.recording)
                return {s.rendering ? Action::GoLive : Action::None,
                        s.live_edge_s, LiveMode::Live};
            if (s.rendering)
                return {Action::None, s.position_s, LiveMode::LiveWaiting};
        }
        if (past_last && s.paused && s.rendering)
            return {Action::ResumeRendering, s.position_s,
                    s.recording ? LiveMode::Live : LiveMode::LiveWaiting};
        target = std::clamp(target, 0.0, s.live_edge_s);
        if (s.rendering)
            return {Action::SeekRendering, target, LiveMode::Behind};
        return {Action::StartRendering, target, LiveMode::Behind};
    }

    case Command::GoLive:
    case Command::Stop:
        if (s.recording)
            return {(s.rendering || s.paused) ? Action::GoLive : Action::None,
                    s.live_edge_s, LiveMode::Live};
        // No live input to jump to: keep playing where it is, but
        // new input will jump live. Resume a held session.
        if (s.rendering && s.paused)
            return {Action::ResumeRendering, s.position_s,
                    LiveMode::LiveWaiting};
        if (s.paused && s.has_recording && !s.ended)
            return {Action::StartRendering, s.position_s,
                    LiveMode::LiveWaiting};
        return {Action::None, s.position_s, LiveMode::LiveWaiting};
    }
    return {Action::Reject, 0.0, s.live_mode};
}

// What the decode loop does when the Reader reaches the current end
// of the buffer. While capture continues the end is not an end: wait
// for the live edge to grow (the controller's catch-up check hands
// back to live first if position reaches the edge). Once finished,
// loop mode decides; loop targets are track starts, 0 when none
// are known. Repeat Track normally loops earlier, at its anchored
// track boundary; this is the fallback when that boundary is past
// the recorded end (a short tail) or no anchor is known.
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
    case LoopMode::RepeatAll:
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

// Capture stopping is the buffer end arriving under whatever playback
// was doing. A rendering session reaches that end itself and
// decide_buffer_end() loops or ends it there; a paused transport
// (pause at the edge, pause behind live, speakers taken over and the
// transport paused for it) keeps its position. Only live listening --
// not rendering, not paused, at the edge -- has no session to reach
// the end, so loop mode acts at once: Repeat All starts rendering the
// first track, Play Once marks ended (Play then restarts from the
// first track). Repeat Track is preserved: the controller tick starts
// rendering the anchored track when that track closes. Mainline
// auto-replay armed owns capture-stop instead, as before.
enum class CaptureStopAction { Preserve, StartRendering, MarkEnded };

struct CaptureStopDecision
{
    CaptureStopAction action   = CaptureStopAction::Preserve;
    double            target_s = 0.0;   // for StartRendering
};

inline CaptureStopDecision decide_capture_stop(const Situation& s,
                                               LoopMode loop,
                                               const TrackSegmenter& tracks,
                                               bool armed = false)
{
    if (!s.enabled || !s.has_recording || tracks.tracks().empty()
        || s.rendering || s.paused
        || s.ended || armed || s.live_mode == LiveMode::Behind
        || s.live_edge_s - s.position_s > Transport::kLiveEpsilonS)
        return {};
    switch (loop)
    {
    case LoopMode::Once:
        return {CaptureStopAction::MarkEnded, s.live_edge_s};
    case LoopMode::RepeatAll:
        return {CaptureStopAction::StartRendering,
                tracks.first_closed_track_start()};
    case LoopMode::RepeatTrack:
        return {};
    }
    return {};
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
