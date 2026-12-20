// test_dvr_model.cpp — DVR value-type and wire-name tests.
//   g++ -std=c++17 -Wall -Wextra -O2 -I core/monitor
//       core/monitor/tests/test_dvr_model.cpp -o /tmp/test_dvr_model
#include "autostream_dvr_model.h"

#include <cstdio>
#include <string>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond) do { \
    if (cond) { ++g_pass; } \
    else { ++g_fail; std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

int main()
{
    using namespace dvr;

    // Defaults: an empty, unclosed track at the origin.
    const Track track;
    CHECK(track.start_s == 0.0 && track.end_s == 0.0 && !track.closed);
    const SideBreak brk;
    CHECK(brk.at_s == 0.0 && brk.gap_s == 0.0);

    // Loop-mode wire names round-trip; unknown and null reject.
    for (LoopMode m : {LoopMode::Once, LoopMode::RepeatAll,
                       LoopMode::RepeatTrack})
    {
        LoopMode back = LoopMode::Once;
        CHECK(loop_mode_from_name(loop_mode_name(m), back) && back == m);
    }
    LoopMode m = LoopMode::RepeatAll;
    CHECK(!loop_mode_from_name("repeat", m));
    CHECK(!loop_mode_from_name(nullptr, m));
    CHECK(m == LoopMode::RepeatAll);   // untouched on failure
    // The pre-rename alias is canonicalised client-side; the daemon
    // rejects it, and the emitted name is canonical.
    CHECK(!loop_mode_from_name("repeat_side", m));
    CHECK(m == LoopMode::RepeatAll);   // untouched on failure
    CHECK(std::string(loop_mode_name(m)) == "repeat_all");

    // Transport-state wire names.
    CHECK(std::string(transport_state_name(TransportState::Live)) == "live");
    CHECK(std::string(transport_state_name(TransportState::Playing))
          == "playing");
    CHECK(std::string(transport_state_name(TransportState::Paused))
          == "paused");
    CHECK(std::string(transport_state_name(TransportState::Ended)) == "ended");

    std::printf("%s %d/%d tests passed\n", g_fail ? "FAIL" : "OK",
                g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
