// test_dvr_segmentation.cpp — DVR track segmentation unit tests.
// Pure C++17, bare g++:
//   g++ -std=c++17 -Wall -Wextra -O2 -I core/monitor
//       core/monitor/tests/test_dvr_segmentation.cpp -o /tmp/test_dvr_segmentation
#include "autostream_dvr_segmentation.h"

#include <cmath>
#include <cstdio>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond) do { \
    if (cond) { ++g_pass; } \
    else { ++g_fail; std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); } \
} while (0)
#define CHECK_NEAR(a, b) CHECK(std::fabs((a) - (b)) < 0.15)

// Synthetic input proxy: feed programme/silence runs in 0.1 s windows.
struct Proxy {
    dvr::TrackSegmenter det;
    double t = 0.0;
    void run(double seconds, bool above) {
        const double step = 0.1;
        for (double s = 0; s < seconds - 1e-9; s += step) {
            t += step;
            det.feed(above, t, step);
        }
    }
    // Above/below the Sensitivity knob, as the monitor's raw
    // peak-vs-threshold flag reports it.
    void track(double s)   { run(s, true); }   // programme
    void quiet(double s)   { run(s, true); }   // quiet passage, still above
    void gap(double s)     { run(s, false); }  // surface-noise gap
    void leadin(double s)  { run(s, false); }  // needle drop silence
};

int main()
{
    // Two tracks separated by a 4 s gap, lead-in silence first.
    {
        Proxy p; p.leadin(3); p.track(180); p.gap(4); p.track(200); p.gap(5);
        p.det.finish();
        CHECK(p.det.tracks().size() == 2);
        CHECK_NEAR(p.det.tracks()[0].start_s, 3.0);
        CHECK_NEAR(p.det.tracks()[0].end_s, 183.0);
        CHECK_NEAR(p.det.tracks()[1].start_s, 187.0);
        CHECK_NEAR(p.det.tracks()[1].end_s, 387.0);
    }
    // Quiet passage inside a track does not split it.
    {
        Proxy p; p.track(60); p.quiet(10); p.track(60); p.gap(4); p.det.finish();
        CHECK(p.det.tracks().size() == 1);
    }
    // Short silence dip (< min gap) does not split.
    {
        Proxy p; p.track(60); p.gap(1.0); p.track(60); p.gap(4); p.det.finish();
        CHECK(p.det.tracks().size() == 1);
    }
    // Short interlude merges into previous segment.
    {
        Proxy p; p.track(120); p.gap(3); p.track(8); p.gap(3); p.track(120);
        p.gap(4); p.det.finish();
        CHECK(p.det.tracks().size() == 2);
        CHECK_NEAR(p.det.tracks()[0].end_s, 131.0);
        CHECK_NEAR(p.det.tracks()[1].start_s, 134.0);
    }
    // Open segment is visible while recording; lookups behave.
    {
        Proxy p; p.track(100); p.gap(4); p.track(50);
        CHECK(p.det.in_track());
        CHECK(p.det.track_at(50) == 0);
        CHECK(p.det.track_at(102) == -1);        // in the gap
        CHECK(p.det.track_at(120) == 1);         // open segment
        CHECK_NEAR(p.det.next_track_start(50), 104.0);
        CHECK(p.det.next_track_start(120) == -1.0);
        CHECK_NEAR(p.det.track_start_at_or_before(120), 104.0);
        CHECK_NEAR(p.det.track_start_at_or_before(102), 0.0);
    }
    // finish() with no programme: no segments.
    {
        Proxy p; p.leadin(10); p.det.finish();
        CHECK(p.det.tracks().empty());
    }
    // reset() clears state for the next side.
    {
        Proxy p; p.track(100); p.gap(4); p.det.finish();
        CHECK(p.det.tracks().size() == 1);
        p.det.reset();
        CHECK(p.det.tracks().empty());
        CHECK(!p.det.in_track());
    }
    // force_boundary splits the open segment (missed gap).
    {
        Proxy p; p.track(300);
        CHECK(p.det.force_boundary(180.0));
        CHECK(p.det.tracks().size() == 1);
        CHECK_NEAR(p.det.tracks()[0].end_s, 180.0);
        CHECK_NEAR(p.det.open_track_start(), 180.0);
        CHECK(p.det.track_at(200) == 1);
        CHECK_NEAR(p.det.next_track_start(50), 180.0);
        CHECK(!p.det.force_boundary(180.4));
        CHECK(!p.det.force_boundary(0.0));
    }
    // force_boundary splits a closed segment.
    {
        Proxy p; p.track(300); p.gap(4); p.det.finish();
        CHECK(p.det.force_boundary(150.0));
        CHECK(p.det.tracks().size() == 2);
        CHECK_NEAR(p.det.tracks()[1].start_s, 150.0);
        CHECK_NEAR(p.det.tracks()[1].end_s, 300.0);
    }
    // move_boundary reconciles a forced boundary to the recognised
    // start: prior end and segment start move together.
    {
        Proxy p; p.track(300);
        CHECK(p.det.force_boundary(180.0));
        CHECK(p.det.move_boundary(180.0, 174.3));
        CHECK_NEAR(p.det.tracks()[0].end_s, 174.3);
        CHECK_NEAR(p.det.open_track_start(), 174.3);
        CHECK(p.det.track_at(176) == 1);
        // Later move also works.
        CHECK(p.det.move_boundary(174.3, 182.0));
        CHECK_NEAR(p.det.tracks()[0].end_s, 182.0);
        CHECK_NEAR(p.det.open_track_start(), 182.0);
    }
    // move_boundary guards: playback position, neighbours, no-op.
    {
        Proxy p; p.track(180); p.gap(4); p.track(200); p.gap(5);
        p.det.finish();
        // Gap boundary: start moves within the gap, prior end stays.
        CHECK(p.det.move_boundary(184.0, 182.0));
        CHECK_NEAR(p.det.tracks()[0].end_s, 180.0);
        CHECK_NEAR(p.det.tracks()[1].start_s, 182.0);
        // Into the prior programme, past own end, across playback,
        // and no-op moves are rejected.
        CHECK(!p.det.move_boundary(182.0, 179.0));
        CHECK(!p.det.move_boundary(182.0, 400.0));
        CHECK(!p.det.move_boundary(182.0, 190.0, 186.0));
        CHECK(!p.det.move_boundary(182.0, 182.0));
        CHECK(!p.det.move_boundary(999.0, 100.0));
        CHECK_NEAR(p.det.tracks()[1].start_s, 182.0);
    }
    // Silence skip + whole-track removal (buffer lifecycle).
    {
        Proxy p; p.track(180); p.gap(30); p.track(200); p.gap(3); p.track(100);
        p.det.finish();
        CHECK(p.det.silence_skip_target(182) < 0);  // within 3s allowance
        CHECK_NEAR(p.det.silence_skip_target(185), 210.0);
        CHECK(p.det.silence_skip_target(185, 3.0, -1.0, true) < 0);
        CHECK(p.det.silence_skip_target(185, 10.0) < 0);  // knob raises allowance
        CHECK(p.det.silence_skip_target(100) < 0);
        CHECK(p.det.silence_skip_target(412) < 0);  // 3s gap not skipped
        CHECK(p.det.remove_before(210.0) == 1);
        CHECK(p.det.tracks().size() == 2);
        CHECK_NEAR(p.det.tracks()[0].start_s, 210.0);
    }
    // Delete one track: hole in the absolute timeline, neighbours
    // keep their times, playback skips the range.
    {
        Proxy p; p.track(180); p.gap(3); p.track(200); p.gap(3);
        p.track(100);  // open, still recording
        // Middle track deletable; open track is not in segments.
        CHECK(p.det.remove_track(999.0).start_s < 0);
        auto gone = p.det.remove_track(183.0);
        CHECK_NEAR(gone.start_s, 183.0);
        CHECK_NEAR(gone.end_s, 383.0);
        CHECK(p.det.tracks().size() == 1);
        CHECK_NEAR(p.det.tracks()[0].start_s, 0.0);
        CHECK(p.det.track_at(200) == -1);        // in the hole
        CHECK(p.det.track_at(400) == 1);         // open segment
        CHECK_NEAR(p.det.next_track_start(200), 386.0);
        CHECK_NEAR(p.det.track_start_at_or_before(400), 386.0);
        CHECK_NEAR(p.det.silence_skip_target(200, 5.0, 486.0), 386.0);
        CHECK_NEAR(p.det.silence_skip_target(200, 5.0, 486.0, true), 386.0);
        CHECK_NEAR(p.det.silence_skip_target(384, 5.0, 486.0), 386.0);
        CHECK(p.det.deleted_ranges().size() == 1);
        // First track deletable too; then no kept track before the
        // open one and the holes prune with remove_before.
        CHECK_NEAR(p.det.remove_track(0.0).end_s, 180.0);
        CHECK(p.det.tracks().empty());
        CHECK_NEAR(p.det.silence_skip_target(10, 5.0, 486.0), 386.0);
        p.det.remove_before(386.0);
        CHECK(p.det.deleted_ranges().empty());
    }
    // Delete the last closed track with nothing after it: skip to
    // the live edge (buffer end decides loop/stop), not back.
    {
        Proxy p; p.track(180); p.gap(3); p.track(200); p.gap(30);
        p.det.finish();
        CHECK_NEAR(p.det.remove_track(183.0).end_s, 383.0);
        CHECK_NEAR(p.det.silence_skip_target(200, 5.0, 413.0), 413.0);
        CHECK(p.det.silence_skip_target(200) < 0);  // edge unknown
        p.det.reset();
        CHECK(p.det.deleted_ranges().empty());
    }

    // peaks from the recording, t=619.0): programme peaks ~-37.5 fade
    // smoothly to the floor at 630.0, next track attacks 630.75 with a
    // quiet intro (peak -40.6). The old DVR-only -50 RMS threshold
    // stamped programme end at 622.0 and derived an 8.9 s "silence".
    // Feeding the Sensitivity knob's raw peak flag instead: at the
    // turntable preset -45 the fade stays programme until 623.5; at
    // -60 (CD/line preset) until 627.25, a 3.5 s gap with no silence
    // line. The knob, live-adjustable, is the only threshold control.
    {
        static const double peaks[] = {
            -38.2,-38.2,-38.9,-38.6,-38.6,-40.1,-39.2,-40.1,-39.5,-40.3,
            -40.9,-40.1,-42.4,-42.0,-44.6,-46.7,-44.7,-44.4,-45.7,-47.1,
            -47.1,-46.3,-47.5,-46.8,-50.2,-51.8,-54.2,-56.2,-56.2,-56.3,
            -57.2,-58.3,-59.9,-61.4,-65.7,-63.1,-61.7,-64.3,-65.7,-65.2,
            -67.4,-70.3,-73.4,-73.4,-74.7,-74.7,-69.5,-40.6,-44.0,-44.0,
        };
        for (double knob : {-45.0, -60.0}) {
            Proxy p; p.track(619.0);
            for (double peak : peaks) {
                p.t += 0.25;
                p.det.feed(peak >= knob, p.t, 0.25);
            }
            p.track(60);
            p.det.finish();
            CHECK(p.det.tracks().size() == 2);
            CHECK_NEAR(p.det.tracks()[1].start_s, 630.75);
            if (knob == -45.0) {
                CHECK_NEAR(p.det.tracks()[0].end_s, 623.5);
            } else {
                CHECK_NEAR(p.det.tracks()[0].end_s, 627.25);
                CHECK(p.det.tracks()[1].start_s -
                      p.det.tracks()[0].end_s < 5.0);
            }
        }
    }
    {
        Proxy p; p.track(120); p.gap(2); p.track(60);
        CHECK(p.det.merge_boundary(122.0));
        CHECK(p.det.tracks().empty());
        CHECK_NEAR(p.det.open_track_start(), 0.0);
        p.det.finish();
        CHECK(p.det.tracks().size() == 1);
        CHECK_NEAR(p.det.tracks()[0].end_s, 182.0);
    }
    {
        Proxy p; p.track(120); p.gap(2); p.track(60); p.gap(2);
        p.det.finish();
        CHECK(p.det.merge_boundary(122.0));
        CHECK(p.det.tracks().size() == 1);
        CHECK_NEAR(p.det.tracks()[0].end_s, 182.0);
        CHECK(!p.det.merge_boundary(122.0));
    }
    std::printf("%s %d/%d tests passed\n",
                g_fail ? "FAIL" : "OK", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
