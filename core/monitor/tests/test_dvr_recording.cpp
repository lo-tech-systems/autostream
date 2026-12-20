// test_dvr_recording.cpp — DVR recording-decision tests.
//   g++ -std=c++17 -Wall -Wextra -O2 -I core/monitor
//       core/monitor/tests/test_dvr_recording.cpp -o /tmp/test_dvr_recording
#include "autostream_dvr_recording.h"
#include "autostream_dvr_transport.h"

#include <cmath>
#include <limits>
#include <cstdio>
#include <vector>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond) do { \
    if (cond) { ++g_pass; } \
    else { ++g_fail; std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); } \
} while (0)
#define CHECK_NEAR(a, b) CHECK(std::fabs((a) - (b)) < 0.15)

int main()
{
    using namespace dvr;

    // Buffer lifecycle decisions + play-once restart.
    {
        CHECK(should_reset_buffer(true, false, false, 120, 120));
        CHECK(!should_reset_buffer(true, false, false, 119, 120));
        CHECK(!should_reset_buffer(true, true, false, 999, 120));
        CHECK(!should_reset_buffer(true, false, true, 999, 120));
        CHECK(should_append(true, true, 999, 120));
        CHECK(should_append(true, false, 60, 120));
        CHECK(!should_append(true, false, 120, 120));
        // The default interval is 2h. Explicit never neither resets nor
        // supersedes, however long the idle.
        const double never = std::numeric_limits<double>::infinity();
        CHECK(kDefaultAutoClearSeconds == 7200);
        CHECK(!should_reset_buffer(true, false, false, 7199));
        CHECK(should_reset_buffer(true, false, false, 7200));
        CHECK(should_append(true, false, 7199));
        CHECK(!should_append(true, false, 7200));
        CHECK(!should_reset_buffer(true, false, false, 299, 300));
        CHECK(should_reset_buffer(true, false, false, 300, 300));
        CHECK(should_append(true, false, 299, 300));
        CHECK(!should_append(true, false, 300, 300));
        CHECK(!should_reset_buffer(true, false, false, 1e9, never));
        CHECK(should_append(true, false, 1e9, never));
        // Steps: the Setup slider's steps in [120, 7200], or never.
        CHECK(valid_auto_clear_seconds(120));
        CHECK(valid_auto_clear_seconds(180));
        CHECK(valid_auto_clear_seconds(300));
        CHECK(valid_auto_clear_seconds(5400));
        CHECK(valid_auto_clear_seconds(7200));
        CHECK(valid_auto_clear_seconds(never));
        CHECK(!valid_auto_clear_seconds(60));
        CHECK(!valid_auto_clear_seconds(119));
        CHECK(!valid_auto_clear_seconds(121));
        CHECK(!valid_auto_clear_seconds(240));
        CHECK(!valid_auto_clear_seconds(7260));
        CHECK(!valid_auto_clear_seconds(-never));
        CHECK(!valid_auto_clear_seconds(
            std::numeric_limits<double>::quiet_NaN()));
        TrackSegmenter tracks; Transport t;
        Situation s; s.enabled = true; s.has_recording = true;
        s.finished = true; s.ended = true; s.live_edge_s = 400;
        s.position_s = 400;
        Decision d = decide_command(Command::Play, s, t, tracks);
        CHECK(d.action == Action::StartRendering);
        CHECK_NEAR(d.target_s, 0.0);
        d = decide_command(Command::Next, s, t, tracks);
        CHECK(d.action == Action::StartRendering);
    }
    // Recorder silence gate: cap a below-Sensitivity run at the
    // knob, drop beyond it, resume in full on programme.
    {
        const int rate = 48000;
        double run = 0.0;
        // Programme always records in full.
        CHECK(recorded_frames_for_block(true, rate, rate, 3.0,
                                                run) == rate);
        CHECK(run == 0.0);
        // Silence records up to the cap, partial block included:
        // 2 s + 2 s against a 3 s cap records 2 s then 1 s.
        CHECK(recorded_frames_for_block(false, 2 * rate, rate,
                                                3.0, run) == 2 * rate);
        CHECK(recorded_frames_for_block(false, 2 * rate, rate,
                                                3.0, run) == rate);
        // Beyond the cap: dropped, run keeps counting the whole gap.
        CHECK(recorded_frames_for_block(false, 10 * rate, rate,
                                                3.0, run) == 0);
        CHECK_NEAR(run, 14.0);
        // Raising the knob mid-run admits up to the new cap in
        // total (20 - 14 = 6 s), not a second allowance.
        CHECK(recorded_frames_for_block(false, 10 * rate, rate,
                                                20.0, run) == 6 * rate);
        // Resume: programme records in full and resets the run, so
        // the next gap gets its own cap.
        CHECK(recorded_frames_for_block(true, rate / 2, rate,
                                                3.0, run) == rate / 2);
        CHECK(run == 0.0);
        CHECK(recorded_frames_for_block(false, 2 * rate, rate,
                                                3.0, run) == 2 * rate);
        // Max 0 drops all silence; programme still records.
        run = 0.0;
        CHECK(recorded_frames_for_block(false, rate, rate, 0.0,
                                                run) == 0);
        CHECK(recorded_frames_for_block(true, rate, rate, 0.0,
                                                run) == rate);
        // Sub-second cap crossing at frame granularity.
        run = 0.0;
        CHECK(recorded_frames_for_block(false, rate, rate, 0.25,
                                                run) == rate / 4);
    }
    // Whole-track eviction: drop to the next track's start only
    // when the span overflows capacity (less headroom), at least
    // two closed tracks exist, and playback has left the oldest.
    {
        const std::vector<Track> tracks = {{0.0, 180.0, true},
                                           {184.0, 384.0, true},
                                           {388.0, 500.0, true}};
        // Span 392 within capacity 400 - 5 headroom: keep.
        CHECK(eviction_drop_to_s(tracks, 392, 0, 392, 400) == -1.0);
        // Span 396 overflows: drop oldest, up to track 2's start.
        CHECK_NEAR(eviction_drop_to_s(tracks, 392, 0, 396, 400), 184.0);
        // Playback still in the oldest track: keep, drop new audio.
        CHECK(eviction_drop_to_s(tracks, 100, 0, 396, 400) == -1.0);
        // Fewer than two closed tracks: nothing to evict whole.
        const std::vector<Track> one = {{0.0, 180.0, true}};
        CHECK(eviction_drop_to_s(one, 392, 0, 396, 400) == -1.0);
        CHECK(eviction_drop_to_s({}, 392, 0, 396, 400) == -1.0);
        // Origin already at/past the next start: nothing to drop.
        CHECK(eviction_drop_to_s(tracks, 392, 184, 580, 400) == -1.0);
        // After evicting once (oldest removed, origin moved), the
        // next call judges the new span against the remaining tracks.
        const std::vector<Track> rest(tracks.begin() + 1, tracks.end());
        CHECK_NEAR(eviction_drop_to_s(rest, 700, 184, 700, 400), 388.0);
    }
    std::printf("%s %d/%d tests passed\n", g_fail ? "FAIL" : "OK",
                g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
