// test_dvr_transport.cpp — DVR transport state and command-decision tests.
//   g++ -std=c++17 -Wall -Wextra -O2 -I core/monitor
//       core/monitor/tests/test_dvr_transport.cpp -o /tmp/test_dvr_transport
#include "autostream_dvr_transport.h"

#include <cmath>
#include <cstdio>
#include <string>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond) do { \
    if (cond) { ++g_pass; } \
    else { ++g_fail; std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); } \
} while (0)
#define CHECK_NEAR(a, b) CHECK(std::fabs((a) - (b)) < 0.15)

// A side: lead-in 3, track 180, gap 4, track 200, gap 5. Total 392.
struct Side {
    dvr::TrackSegmenter tracks;
    dvr::Transport tr;
    double live = 0.0;
    Side() {
        auto run = [&](double s, bool above) {
            for (double x = 0; x < s - 1e-9; x += 0.1) {
                live += 0.1; tracks.feed(above, live, 0.1);
            }
        };
        run(3, false); run(180, true); run(4, false); run(200, true); run(5, false);
        tracks.finish();
        tr.set_recording_finished(true);
    }
};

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


int main()
{
    using namespace dvr;

    // Pause freezes position while live edge grows; play resumes behind.
    {
        dvr::TrackSegmenter tracks; dvr::Transport tr;
        tr.tick(60, 60, tracks);
        CHECK_NEAR(tr.position_s(), 60);
        CHECK(tr.state(60) == dvr::TransportState::Live);
        tr.pause();
        tr.tick(30, 90, tracks);               // 30 s pass, paused
        CHECK_NEAR(tr.position_s(), 60);
        CHECK_NEAR(tr.behind_live_s(90), 30);
        CHECK(tr.state(90) == dvr::TransportState::Paused);
        tr.play();
        tr.tick(10, 100, tracks);
        CHECK_NEAR(tr.position_s(), 70);     // resumed where it left off
        CHECK(tr.state(100) == dvr::TransportState::Playing);
        tr.go_live(100);
        CHECK(tr.state(100) == dvr::TransportState::Live);
    }
    // Position never passes live edge.
    {
        dvr::TrackSegmenter tracks; dvr::Transport tr;
        tr.tick(1000, 120, tracks);
        CHECK_NEAR(tr.position_s(), 120);
    }
    // Seek clamps both ways.
    {
        Side s; s.tr.seek(-5, s.live);  CHECK_NEAR(s.tr.position_s(), 0);
        s.tr.seek(9999, s.live);        CHECK_NEAR(s.tr.position_s(), s.live);
    }
    // Next/previous across tracks, previous restart threshold.
    {
        Side s;
        s.tr.seek(50, s.live);  s.tr.next(s.tracks, s.live);
        CHECK_NEAR(s.tr.position_s(), 187);
        s.tr.next(s.tracks, s.live);                 // no more tracks
        CHECK_NEAR(s.tr.position_s(), s.live);
        s.tr.seek(250, s.live); s.tr.previous(s.tracks, s.live);
        CHECK_NEAR(s.tr.position_s(), 187);        // restart current
        s.tr.seek(188, s.live); s.tr.previous(s.tracks, s.live);
        CHECK_NEAR(s.tr.position_s(), 3);          // early: previous track
        s.tr.seek(4, s.live);   s.tr.previous(s.tracks, s.live);
        CHECK_NEAR(s.tr.position_s(), 0);          // first track: start
    }
    // Loop modes at end of finished side.
    {
        Side s;
        s.tr.seek(s.live - 1, s.live);
        CHECK(!s.tr.tick(2, s.live, s.tracks));      // Once: ends
        CHECK(s.tr.ended());
        s.tr.play();                               // play revives
        CHECK(!s.tr.ended());

        s.tr.set_loop_mode(dvr::LoopMode::RepeatSide);
        s.tr.seek(s.live - 1, s.live);
        CHECK(s.tr.tick(2, s.live, s.tracks));       // wrapped
        CHECK_NEAR(s.tr.position_s(), 3);          // first track start

        s.tr.set_loop_mode(dvr::LoopMode::RepeatTrack);
        s.tr.seek(s.live - 1, s.live);
        CHECK(s.tr.tick(2, s.live, s.tracks));
        CHECK_NEAR(s.tr.position_s(), 187);        // last track start
    }
    // No loop wrap while recording still in progress.
    {
        Side s; s.tr.set_recording_finished(false);
        s.tr.set_loop_mode(dvr::LoopMode::RepeatSide);
        s.tr.seek(s.live - 1, s.live);
        CHECK(!s.tr.tick(2, s.live, s.tracks));
        CHECK_NEAR(s.tr.position_s(), s.live);
    }
    // Loop selector cycles Once -> RepeatSide -> RepeatTrack -> Once.
    {
        dvr::Transport tr;
        CHECK(tr.cycle_loop_mode() == dvr::LoopMode::RepeatSide);
        CHECK(tr.cycle_loop_mode() == dvr::LoopMode::RepeatTrack);
        CHECK(tr.cycle_loop_mode() == dvr::LoopMode::Once);
    }
    using namespace dvr;
    TrackSegmenter tracks = make_tracks();
    Transport tr;

    // Disabled: everything rejects (mainline identical).
    {
        Situation s;  // enabled=false
        s.recording = true; s.live_edge_s = 100; s.position_s = 100;
        CHECK(decide_command(Command::Pause, s, tr, tracks).action == Action::Reject);
        CHECK(decide_command(Command::Next, s, tr, tracks).action == Action::Reject);
        CHECK(!should_go_live(s));
    }

    // Pause from live holds at the edge; play then starts rendering there.
    {
        Situation s;
        s.enabled = true; s.recording = true; s.has_recording = true;
        s.live_edge_s = 100; s.position_s = 100;
        Decision d = decide_command(Command::Pause, s, tr, tracks);
        CHECK(d.action == Action::HoldAtLiveEdge);
        CHECK_NEAR(d.target_s, 100);

        s.paused = true; s.live_edge_s = 130;  // 30 s of pause
        d = decide_command(Command::Play, s, tr, tracks);
        CHECK(d.action == Action::StartRendering);
        CHECK_NEAR(d.target_s, 100);
        // Pause again while holding: no-op.
        CHECK(decide_command(Command::Pause, s, tr, tracks).action == Action::None);
    }

    // Rendering behind: pause gates, play ungates, seek seeks in place.
    {
        Situation s;
        s.enabled = true; s.recording = true; s.has_recording = true;
        s.rendering = true; s.position_s = 50; s.live_edge_s = 392;
        CHECK(decide_command(Command::Pause, s, tr, tracks).action ==
              Action::PauseRendering);
        s.paused = true;
        CHECK(decide_command(Command::Play, s, tr, tracks).action ==
              Action::ResumeRendering);
        s.paused = false;
        Decision d = decide_command(Command::Seek, s, tr, tracks, 20);
        CHECK(d.action == Action::SeekRendering);
        CHECK_NEAR(d.target_s, 20);
        // Next from inside track 1 jumps to track 2 start.
        s.position_s = 50;
        d = decide_command(Command::Next, s, tr, tracks);
        CHECK(d.action == Action::SeekRendering);
        CHECK_NEAR(d.target_s, 187);
        // Previous well into track 2 restarts it.
        s.position_s = 250;
        d = decide_command(Command::Previous, s, tr, tracks);
        CHECK_NEAR(d.target_s, 187);
    }

    // Seek/next landing on the live edge while recording = go live.
    {
        Situation s;
        s.enabled = true; s.recording = true; s.has_recording = true;
        s.rendering = true; s.position_s = 380; s.live_edge_s = 392;
        Decision d = decide_command(Command::Seek, s, tr, tracks, 392);
        CHECK(d.action == Action::GoLive);
        // From live (not rendering) the same seek is a no-op.
        s.rendering = false; s.position_s = 392;
        CHECK(decide_command(Command::Seek, s, tr, tracks, 392).action ==
              Action::None);
        // Seek behind from live starts rendering at the target.
        d = decide_command(Command::Seek, s, tr, tracks, 10);
        CHECK(d.action == Action::StartRendering);
        CHECK_NEAR(d.target_s, 10);
    }

    // Finished recording: pause holds, play renders, seek clamps.
    {
        Situation s;
        s.enabled = true; s.finished = true; s.has_recording = true;
        s.live_edge_s = 392; s.position_s = 392;
        CHECK(decide_command(Command::Pause, s, tr, tracks).action ==
              Action::HoldAtLiveEdge);
        Decision d = decide_command(Command::Seek, s, tr, tracks, 9999);
        CHECK(d.action == Action::StartRendering);
        CHECK_NEAR(d.target_s, 392);
        // Nothing recorded, not recording: reject transport.
        Situation empty;
        empty.enabled = true;
        CHECK(decide_command(Command::Pause, empty, tr, tracks).action ==
              Action::Reject);
        CHECK(decide_command(Command::Play, empty, tr, tracks).action ==
              Action::Reject);
    }

    // Toggle follows paused state.
    {
        Situation s;
        s.enabled = true; s.recording = true; s.has_recording = true;
        s.live_edge_s = 100; s.position_s = 100;
        CHECK(decide_command(Command::Toggle, s, tr, tracks).action ==
              Action::HoldAtLiveEdge);
        s.paused = true;
        CHECK(decide_command(Command::Toggle, s, tr, tracks).action ==
              Action::StartRendering);
    }

    // Buffer end: wait while recording, loop/end once finished.
    {
        CHECK(decide_buffer_end(false, LoopMode::Once, tracks, 392).action ==
              BufferEnd::WaitForLive);
        CHECK(decide_buffer_end(false, LoopMode::RepeatSide, tracks, 392).action ==
              BufferEnd::WaitForLive);
        CHECK(decide_buffer_end(true, LoopMode::Once, tracks, 392).action ==
              BufferEnd::EndSession);
        BufferEndDecision d =
            decide_buffer_end(true, LoopMode::RepeatSide, tracks, 392);
        CHECK(d.action == BufferEnd::LoopTo);
        CHECK_NEAR(d.target_s, 3);
        d = decide_buffer_end(true, LoopMode::RepeatTrack, tracks, 392);
        CHECK(d.action == BufferEnd::LoopTo);
        CHECK_NEAR(d.target_s, 187);
        TrackSegmenter none;
        d = decide_buffer_end(true, LoopMode::RepeatSide, none, 10);
        CHECK_NEAR(d.target_s, 0);
    }

    // Catch-up only while rendering, unpaused, still recording.
    {
        Situation s;
        s.enabled = true; s.rendering = true; s.recording = true;
        s.position_s = 391.9; s.live_edge_s = 392;
        CHECK(should_go_live(s));
        s.paused = true;
        CHECK(!should_go_live(s));
        s.paused = false; s.position_s = 300;
        CHECK(!should_go_live(s));
        s.position_s = 392; s.recording = false; s.finished = true;
        CHECK(!should_go_live(s));
    }

    // Loop mode names round-trip.
    {
        LoopMode m;
        CHECK(loop_mode_from_name("repeat_track", m) &&
              m == LoopMode::RepeatTrack);
        CHECK(!loop_mode_from_name("bogus", m));
        CHECK(std::string(loop_mode_name(LoopMode::RepeatSide)) ==
              "repeat_side");
    }

    std::printf("%s %d/%d tests passed\n",
                g_fail ? "FAIL" : "OK", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
