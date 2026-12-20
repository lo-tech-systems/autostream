// test_dvr_capture_stop.cpp — capture-stop at the live edge: loop mode
// decides what happens when the side ends under live listening, and
// paused / behind-live / rendering playback is preserved as-is.
//   g++ -std=c++17 -Wall -Wextra -O2 -I core/monitor
//       core/monitor/tests/test_dvr_capture_stop.cpp
//       -o /tmp/test_dvr_capture_stop
#include "autostream_dvr_transport.h"

#include <cmath>
#include <cstdio>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond) do { \
    if (cond) { ++g_pass; } \
    else { ++g_fail; std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); } \
} while (0)
#define CHECK_NEAR(a, b) CHECK(std::fabs((a) - (b)) < 0.15)

// Two tracks: [3,183) and [187,387), live edge 392.
static dvr::TrackSegmenter make_tracks()
{
    dvr::TrackSegmenter tracks;
    double live = 0.0;
    auto run = [&](double s, bool above) {
        for (double x = 0; x < s - 1e-9; x += 0.1) {
            live += 0.1; tracks.feed(above, live, 0.1);
        }
    };
    run(3, false); run(180, true); run(4, false); run(200, true); run(5, false);
    tracks.finish();
    return tracks;
}

// Listening live at the edge as capture stops.
static dvr::Situation live_edge()
{
    dvr::Situation s;
    s.enabled = true;
    s.has_recording = true;
    s.finished = true;
    s.position_s = 392;
    s.live_edge_s = 392;
    return s;
}

int main()
{
    using namespace dvr;
    TrackSegmenter tracks = make_tracks();
    Transport tr;

    // Repeat All at the live edge starts rendering the first track.
    {
        CaptureStopDecision d =
            decide_capture_stop(live_edge(), LoopMode::RepeatAll, tracks);
        CHECK(d.action == CaptureStopAction::StartRendering);
        CHECK_NEAR(d.target_s, 3);
    }

    // Play Once at the live edge marks ended; Play (and the web
    // toggle) then restart from the first track.
    {
        CaptureStopDecision d =
            decide_capture_stop(live_edge(), LoopMode::Once, tracks);
        CHECK(d.action == CaptureStopAction::MarkEnded);
        Situation ended = live_edge();
        ended.ended = true;
        Decision play = decide_command(Command::Play, ended, tr, tracks);
        CHECK(play.action == Action::StartRendering);
        CHECK_NEAR(play.target_s, 3);
        Decision toggle = decide_command(Command::Toggle, ended, tr, tracks);
        CHECK(toggle.action == Action::StartRendering);
        CHECK_NEAR(toggle.target_s, 3);
    }

    // Repeat Track at the live edge is the tick's job (it starts
    // rendering the anchored track when that track closes).
    CHECK(decide_capture_stop(live_edge(), LoopMode::RepeatTrack, tracks)
              .action == CaptureStopAction::Preserve);

    // Paused, however it got there (pause at the edge, pause behind
    // live, speakers taken over): preserved, never restarted or ended.
    for (LoopMode loop : {LoopMode::Once, LoopMode::RepeatAll})
    {
        Situation s = live_edge();
        s.paused = true;
        CHECK(decide_capture_stop(s, loop, tracks).action ==
              CaptureStopAction::Preserve);
        s.rendering = true;
        s.position_s = 100;
        CHECK(decide_capture_stop(s, loop, tracks).action ==
              CaptureStopAction::Preserve);
    }

    // Rendering behind live: preserved; the engine's buffer-end
    // decision loops or ends it when it reaches the end. Rendering
    // at the edge (caught up, fade in flight) is the same path.
    for (LoopMode loop : {LoopMode::Once, LoopMode::RepeatAll})
    {
        Situation s = live_edge();
        s.rendering = true;
        s.position_s = 100;
        CHECK(decide_capture_stop(s, loop, tracks).action ==
              CaptureStopAction::Preserve);
        s.position_s = 392;
        CHECK(decide_capture_stop(s, loop, tracks).action ==
              CaptureStopAction::Preserve);
    }

    // Behind live without a rendering session is not the live edge.
    {
        Situation s = live_edge();
        s.live_mode = LiveMode::Behind;
        CHECK(decide_capture_stop(s, LoopMode::RepeatAll, tracks).action ==
              CaptureStopAction::Preserve);
    }

    // Nothing to decide: disabled, nothing recorded, already ended,
    // or mainline auto-replay armed (that path owns capture-stop).
    {
        Situation s = live_edge();
        s.enabled = false;
        CHECK(decide_capture_stop(s, LoopMode::RepeatAll, tracks).action ==
              CaptureStopAction::Preserve);
        s = live_edge();
        s.has_recording = false;
        CHECK(decide_capture_stop(s, LoopMode::Once, tracks).action ==
              CaptureStopAction::Preserve);
        s = live_edge();
        s.ended = true;
        CHECK(decide_capture_stop(s, LoopMode::RepeatAll, tracks).action ==
              CaptureStopAction::Preserve);
        CHECK(decide_capture_stop(live_edge(), LoopMode::RepeatAll, tracks,
                                  /*armed=*/true)
                  .action == CaptureStopAction::Preserve);
        CHECK(decide_capture_stop(live_edge(), LoopMode::Once, tracks,
                                  /*armed=*/true)
                  .action == CaptureStopAction::Preserve);
    }

    // A cleared buffer can still hold the max-recorded-silence tail:
    // bytes without a track are not a side to repeat or mark ended.
    {
        TrackSegmenter empty;
        empty.finish();
        for (LoopMode loop : {LoopMode::Once, LoopMode::RepeatAll})
            CHECK(decide_capture_stop(live_edge(), loop, empty).action ==
                  CaptureStopAction::Preserve);
    }

    std::printf("%s %d/%d tests passed\n",
                g_fail ? "FAIL" : "OK", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
