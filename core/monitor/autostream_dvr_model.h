// =============================================================================
// autostream_dvr_model.h
//
// DVR (Buffered Playback Controls): value types shared by the DVR
// modules. Pure and header-only; no behaviour beyond the wire names
// for the enums.
//
// A track is a recorded run of programme material between silence
// gaps, in seconds from recording start on the absolute timeline:
// deleting or evicting earlier tracks never renumbers later ones.
// Playback position, recording position, and live edge are distinct
// positions on that timeline; the transport module owns the first,
// the recording module the rest.
// =============================================================================
#pragma once

#include <string_view>

namespace dvr {

struct Track
{
    double start_s = 0.0;   // first programme sample of the track
    double end_s   = 0.0;   // start of the following gap (or recording end)
    bool   closed  = false; // end_s is final (gap confirmed or side ended)
};

// Where one side ended and the next was appended: at_s on the
// absolute timeline, gap_s the wall-clock pause between sides.
struct SideBreak
{
    double at_s  = 0.0;
    double gap_s = 0.0;
};

enum class LoopMode { Once, RepeatAll, RepeatTrack };
enum class TransportState { Live, Playing, Paused, Ended };
// Playback provenance: Live follows input; LiveWaiting is automatic
// repeat/ended playback awaiting input; Behind is explicit user
// pause/navigation/selection. New input jumps live except in Behind.
enum class LiveMode { Live, LiveWaiting, Behind };

// Wire names for the enums above (status/ack JSON, debug manifest).
inline const char* loop_mode_name(LoopMode m)
{
    switch (m)
    {
    case LoopMode::Once:        return "once";
    case LoopMode::RepeatAll:   return "repeat_all";
    case LoopMode::RepeatTrack: return "repeat_track";
    }
    return "once";
}

inline bool loop_mode_from_name(const char* name, LoopMode& out)
{
    if (!name)
        return false;
    const std::string_view s(name);
    if (s == "once")         { out = LoopMode::Once;        return true; }
    // "repeat_side" is the pre-rename name; accepted, never emitted.
    if (s == "repeat_all" || s == "repeat_side")
                             { out = LoopMode::RepeatAll;   return true; }
    if (s == "repeat_track") { out = LoopMode::RepeatTrack; return true; }
    return false;
}

inline const char* live_mode_name(LiveMode m)
{
    switch (m)
    {
    case LiveMode::Live:        return "live";
    case LiveMode::LiveWaiting: return "live_waiting";
    case LiveMode::Behind:      return "behind";
    }
    return "live";
}

inline bool live_mode_from_name(const char* name, LiveMode& out)
{
    if (!name)
        return false;
    const std::string_view s(name);
    if (s == "live")         { out = LiveMode::Live;        return true; }
    if (s == "live_waiting") { out = LiveMode::LiveWaiting; return true; }
    if (s == "behind")       { out = LiveMode::Behind;      return true; }
    return false;
}

inline const char* transport_state_name(TransportState s)
{
    switch (s)
    {
    case TransportState::Live:    return "live";
    case TransportState::Playing: return "playing";
    case TransportState::Paused:  return "paused";
    case TransportState::Ended:   return "ended";
    }
    return "live";
}

} // namespace dvr
