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

    // State follows the mirrored position and pause flag.
    {
        dvr::Transport tr;
        tr.seek(60, 60);
        CHECK(tr.state(60) == dvr::TransportState::Live);
        tr.pause();
        CHECK(tr.state(90) == dvr::TransportState::Paused);
        tr.play();
        CHECK(tr.state(90) == dvr::TransportState::Playing);
        tr.seek(100, 100);
        CHECK(tr.state(100) == dvr::TransportState::Live);
    }
    // Seek clamps both ways.
    {
        Side s; s.tr.seek(-5, s.live);  CHECK_NEAR(s.tr.position_s(), 0);
        s.tr.seek(9999, s.live);        CHECK_NEAR(s.tr.position_s(), s.live);
    }
    // Previous across tracks and its restart threshold. (Next is
    // decide_command's, covered below.)
    {
        Side s;
        s.tr.seek(250, s.live); s.tr.previous(s.tracks, s.live);
        CHECK_NEAR(s.tr.position_s(), 187);        // restart current
        s.tr.seek(188, s.live); s.tr.previous(s.tracks, s.live);
        CHECK_NEAR(s.tr.position_s(), 3);          // early: previous track
        s.tr.seek(4, s.live);   s.tr.previous(s.tracks, s.live);
        CHECK_NEAR(s.tr.position_s(), 0);          // first track: start
    }
    // Repeat Track anchor: current track only, refreshed across a
    // crossing into the next track, a split, and a merge.
    {
        std::vector<Track> snapshot = {
            {0, 180, true}, {183, 383, true}, {386, 589, false}};
        RepeatTrack repeat = repeat_track_at(snapshot, 200);
        CHECK_NEAR(repeat.start_s, 183);
        CHECK_NEAR(repeat.boundary_s, 383);
        repeat = refresh_repeat_track(snapshot, repeat.start_s, 400);
        CHECK_NEAR(repeat.start_s, 183);
        CHECK_NEAR(repeat.boundary_s, 383);
        CHECK(repeat_track_at(snapshot, 384).start_s < 0);
        repeat = repeat_track_at(snapshot, 400);
        CHECK_NEAR(repeat.start_s, 386);
        CHECK(repeat.boundary_s < 0);       // still recording
        snapshot[1].end_s = 300;            // split at 300
        snapshot.insert(snapshot.begin() + 2, {300, 383, true});
        repeat = refresh_repeat_track(snapshot, 183, 250);
        CHECK_NEAR(repeat.boundary_s, 300);
        snapshot.erase(snapshot.begin() + 2);
        snapshot[1].end_s = 383;
        snapshot[0].end_s = 383;            // merged into Track 1
        snapshot.erase(snapshot.begin() + 1);
        repeat = refresh_repeat_track(snapshot, 183, 250);
        CHECK_NEAR(repeat.start_s, 0);
        CHECK_NEAR(repeat.boundary_s, 383);
    }

    // Loop selector cycles Once -> RepeatAll -> RepeatTrack -> Once.
    {
        dvr::Transport tr;
        CHECK(tr.cycle_loop_mode() == dvr::LoopMode::RepeatAll);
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
        CHECK(decide_buffer_end(false, LoopMode::Once, 3, 187, 392).action ==
              BufferEnd::WaitForLive);
        CHECK(decide_buffer_end(false, LoopMode::RepeatAll, 3, 187, 392).action ==
              BufferEnd::WaitForLive);
        CHECK(decide_buffer_end(true, LoopMode::Once, 3, 187, 392).action ==
              BufferEnd::EndSession);
        BufferEndDecision d =
            decide_buffer_end(true, LoopMode::RepeatAll, 3, 187, 392);
        CHECK(d.action == BufferEnd::LoopTo);
        CHECK_NEAR(d.target_s, 3);
        d = decide_buffer_end(true, LoopMode::RepeatTrack, 3, 187, 392);
        CHECK(d.action == BufferEnd::LoopTo);
        CHECK_NEAR(d.target_s, 187);
        d = decide_buffer_end(true, LoopMode::RepeatAll, -1, -1, 10);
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
        CHECK(std::string(loop_mode_name(LoopMode::RepeatAll)) ==
              "repeat_all");
        // The pre-rename alias is canonicalised client-side; the
        // daemon rejects it.
        CHECK(!loop_mode_from_name("repeat_side", m));
    }

    // Live-mode provenance: explicit transport is behind; auto-repeat
    // remains live-waiting; Go Live without recording follows the
    // paused/loop matrix below; Next at live respects loop mode.
    {
        Situation s;
        s.enabled = true; s.recording = true; s.has_recording = true;
        s.live_edge_s = 392; s.position_s = 392; s.live_mode = LiveMode::Live;
        tr.set_loop_mode(LoopMode::RepeatAll);
        Decision d = decide_command(Command::Next, s, tr, tracks);
        CHECK(d.action == Action::StartRendering);
        CHECK_NEAR(d.target_s, 3);
        CHECK(d.live_mode == LiveMode::Behind);
        tr.set_loop_mode(LoopMode::RepeatTrack);
        d = decide_command(Command::Next, s, tr, tracks);
        CHECK(d.action == Action::StartRendering);
        CHECK_NEAR(d.target_s, 187);
        CHECK(d.live_mode == LiveMode::Behind);
        tr.set_loop_mode(LoopMode::Once);
        d = decide_command(Command::Next, s, tr, tracks);
        CHECK(d.action == Action::None);
        CHECK(d.live_mode == LiveMode::Live);

        // Explicit behind, Next past last while recording -> live.
        s.rendering = true; s.position_s = 250; s.live_mode = LiveMode::Behind;
        tr.set_loop_mode(LoopMode::RepeatAll);
        d = decide_command(Command::Next, s, tr, tracks);
        CHECK(d.action == Action::GoLive);
        CHECK(d.live_mode == LiveMode::Live);
        // Scrub past last while recording -> live.
        d = decide_command(Command::Seek, s, tr, tracks, 9999);
        CHECK(d.action == Action::GoLive);
        CHECK(d.live_mode == LiveMode::Live);

        // Go Live behind without recording: playing keeps position;
        // paused Repeat resumes there; paused Play Once jumps to
        // the end and waits silently. All become live-waiting.
        s.recording = false; s.finished = true; s.position_s = 100;
        s.live_mode = LiveMode::Behind; s.paused = false;
        tr.set_loop_mode(LoopMode::Once);
        d = decide_command(Command::GoLive, s, tr, tracks);
        CHECK(d.action == Action::None);
        CHECK_NEAR(d.target_s, 100);
        CHECK(d.live_mode == LiveMode::LiveWaiting);
        s.paused = true;
        d = decide_command(Command::GoLive, s, tr, tracks);
        CHECK(d.action == Action::GoLive);
        CHECK_NEAR(d.target_s, 392);
        CHECK(d.live_mode == LiveMode::LiveWaiting);
        s.rendering = false;
        d = decide_command(Command::GoLive, s, tr, tracks);
        CHECK(d.action == Action::GoLive);
        CHECK_NEAR(d.target_s, 392);
        CHECK(d.live_mode == LiveMode::LiveWaiting);
        for (LoopMode loop : {LoopMode::RepeatAll,
                              LoopMode::RepeatTrack})
        {
            tr.set_loop_mode(loop);
            d = decide_command(Command::GoLive, s, tr, tracks);
            CHECK(d.action == Action::StartRendering);
            CHECK_NEAR(d.target_s, 100);
            CHECK(d.live_mode == LiveMode::LiveWaiting);
            s.rendering = true;
            d = decide_command(Command::GoLive, s, tr, tracks);
            CHECK(d.action == Action::ResumeRendering);
            CHECK_NEAR(d.target_s, 100);
            CHECK(d.live_mode == LiveMode::LiveWaiting);
            s.rendering = false;
        }
        s.rendering = true;

        // Next/scrub past last without recording -> live-waiting.
        s.paused = false; s.position_s = 250; s.live_mode = LiveMode::Behind;
        d = decide_command(Command::Next, s, tr, tracks);
        CHECK(d.action == Action::None);
        CHECK(d.live_mode == LiveMode::LiveWaiting);
        d = decide_command(Command::Seek, s, tr, tracks, 9999);
        CHECK(d.action == Action::None);
        CHECK(d.live_mode == LiveMode::LiveWaiting);

        // Pause/nav/select are explicit behind.
        s.paused = false; s.live_mode = LiveMode::LiveWaiting;
        d = decide_command(Command::Pause, s, tr, tracks);
        CHECK(d.live_mode == LiveMode::Behind);
        d = decide_command(Command::Previous, s, tr, tracks);
        CHECK(d.live_mode == LiveMode::Behind);
        d = decide_command(Command::Seek, s, tr, tracks, 187);
        CHECK(d.live_mode == LiveMode::Behind);
    }

    std::printf("%s %d/%d tests passed\n",
                g_fail ? "FAIL" : "OK", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
