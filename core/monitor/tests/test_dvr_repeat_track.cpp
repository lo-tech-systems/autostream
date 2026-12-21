// test_dvr_repeat_track.cpp — Repeat Track boundary regression tests.
//   g++ -std=c++17 -Wall -Wextra -O2 -I core/monitor
//       core/monitor/tests/test_dvr_repeat_track.cpp
//       -o /tmp/test_dvr_repeat_track
#include "autostream_dvr_transport.h"

#include <cmath>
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

    // Regression: Repeat Track anchored on Track 2 must loop Track 2
    // at 383 s even though Track 3 is already recorded. Refreshing the
    // anchor after playback crosses into Track 3 must not re-anchor
    // there; the engine caps decoding at boundary_s and seeks start_s.
    {
        const std::vector<Track> tracks = {
            {0, 180, true}, {183, 383, true}, {386, 586, true}};
        RepeatTrack repeat = repeat_track_at(tracks, 382.0);
        CHECK_NEAR(repeat.start_s, 183.0);
        CHECK_NEAR(repeat.boundary_s, 383.0);
        repeat = refresh_repeat_track(tracks, repeat.start_s, 400.0);
        CHECK_NEAR(repeat.start_s, 183.0);
        CHECK_NEAR(repeat.boundary_s, 383.0);
    }

    // Seeking back to an earlier track repeats that track, not the
    // final track in the buffer.
    {
        const std::vector<Track> tracks = {
            {0, 180, true}, {183, 383, true}, {386, 586, true}};
        const RepeatTrack repeat = repeat_track_at(tracks, 179.0);
        CHECK_NEAR(repeat.start_s, 0.0);
        CHECK_NEAR(repeat.boundary_s, 180.0);
    }

    // A still-recording track has no boundary until it closes; the
    // refreshed anchor then gains the recorded programme end.
    {
        std::vector<Track> tracks = {
            {0, 180, true}, {183, 400, false}};
        RepeatTrack repeat = repeat_track_at(tracks, 382.0);
        CHECK_NEAR(repeat.start_s, 183.0);
        CHECK(repeat.boundary_s < 0.0);
        tracks[1] = {183, 383, true};
        tracks.push_back({386, 400, false});
        repeat = refresh_repeat_track(tracks, repeat.start_s, 382.0);
        CHECK_NEAR(repeat.start_s, 183.0);
        CHECK_NEAR(repeat.boundary_s, 383.0);
    }

    std::printf("%s %d/%d tests passed\n",
                g_fail ? "FAIL" : "OK", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
