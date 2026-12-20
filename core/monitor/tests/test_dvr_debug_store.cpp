#include "autostream_dvr_debug_store.h"

#include <cassert>
#include <cstdio>
#include <string>

int main()
{
    assert(dvr::debug_name_valid("kill-to-get-crimson_1"));
    assert(!dvr::debug_name_valid("../escape"));
    assert(!dvr::debug_name_valid("a/b"));
    assert(!dvr::debug_name_valid(""));

    const uint8_t audio[] = {1, 2, 3, 4, 5};
    dvr::DebugManifest in;
    in.codec = "pcm";
    in.sample_rate_hz = 48000;
    in.origin_input = 1;
    in.origin_s = 10.0;
    in.position_s = 42.5;
    in.loop_mode = "repeat_all";
    in.evicted_tracks = 2;
    in.audio_bytes = sizeof(audio);
    in.audio_checksum = dvr::debug_checksum(audio, sizeof(audio));
    in.tracks = {{10.0, 40.0, true}, {43.0, 70.0, true}};
    in.deleted_ranges = {{40.0, 43.0, true}};
    in.side_breaks = {{70.0, 95.0}};
    in.names_json = "{\"10.0\":{\"title\":\"A \\\"quote\\\"\"}}";

    dvr::DebugManifest out;
    std::string error;
    assert(dvr::debug_manifest_parse(dvr::debug_manifest_json(in), out, error));
    assert(out.codec == in.codec);
    assert(out.position_s == in.position_s);
    dvr::CurrentState state{42.5, true, true, false}, restored;
    assert(dvr::current_state_parse(dvr::current_state_json(state), restored));
    assert(restored.position_s == 42.5 && restored.paused && restored.rendering);
    assert(dvr::current_state_parse(
        "{\"position_s\":1,\"paused\":true,\"rendering\":false,\"ended\":false}",
        restored));
    assert(restored.live_mode == dvr::LiveMode::Behind);
    assert(out.tracks.size() == 2);
    assert(out.deleted_ranges.size() == 1);
    assert(out.side_breaks.size() == 1);
    assert(out.names_json == in.names_json);
    assert(out.audio_checksum == in.audio_checksum);

    std::string corrupt = dvr::debug_manifest_json(in);
    corrupt[0] = '[';
    assert(!dvr::debug_manifest_parse(corrupt, out, error));

    in.version = 99;
    assert(!dvr::debug_manifest_parse(dvr::debug_manifest_json(in), out, error));
    assert(error == "unsupported version");

    std::printf("dvr_debug_store: all tests passed\n");
    return 0;
}
