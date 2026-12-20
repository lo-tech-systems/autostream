// =============================================================================
// test_control_protocol.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// Source-inspection tests for the JSON control protocol.  These tests assert
// that every command name sent by MonitorClient (in any core Python module) has a
// matching dispatch branch in ControlServer::dispatch_command().  They do not
// link against ALSA or libsamplerate — they operate entirely on the source
// text so they can be compiled and run on any machine with g++.
//
// Build (on Linux or macOS/Windows, from repo root):
//   g++ -std=c++17 -O2 \
//       core/monitor/tests/test_control_protocol.cpp \
//       -o /tmp/test_control_protocol && /tmp/test_control_protocol
//
// The test reads the C++ dispatcher (default core/monitor/autostream_monitor.cpp,
// or argv[1]) and the Python client sources: the files named by argv[2..], or,
// with no such argument, every core/*.py, concatenated.
// =============================================================================

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// Minimal assertion harness
// ---------------------------------------------------------------------------

static int g_tests  = 0;
static int g_failed = 0;

#define CHECK(cond, msg) do { \
    ++g_tests; \
    if (!(cond)) { \
        ++g_failed; \
        std::fprintf(stderr, "FAIL [%s:%d] %s — %s\n", \
                     __FILE__, __LINE__, #cond, (msg)); \
    } \
} while (0)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static std::string read_file(const std::string& path)
{
    std::ifstream f(path);
    if (!f.is_open())
        return "";
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

static bool contains(const std::string& haystack, const std::string& needle)
{
    return haystack.find(needle) != std::string::npos;
}

// ---------------------------------------------------------------------------
// Test: command names that MonitorClient emits are dispatched in the C++ code
// ---------------------------------------------------------------------------

// Every string in this table must be found in dispatch_command() in
// autostream_monitor.cpp.  They are the exact values of the "type" field
// sent by MonitorClient.
static const std::vector<std::string> EXPECTED_COMMANDS = {
    "configure_input",
    "set_fifo",
    "start_input",
    "stop_input",
    "set_allow_capture",
    "set_eq",
    "set_gain",
    "set_hiss_reduction",
    "set_output_eq",
    "set_output_gain",
    "set_output_auto_trim",
    "set_log_level",
    "get_status",
    "get_id_snapshot",
    "start_output_dump",
    "stop_output_dump",
    "list_devices",
    "repeat_stop",
    "repeat_seek",
    "set_dvr_enabled",
    "dvr_transport",
    "dvr_loop",
};

static void test_all_commands_dispatched(const std::string& dispatcher_src)
{
    for (const auto& cmd : EXPECTED_COMMANDS) {
        CHECK(contains(dispatcher_src, "\"" + cmd + "\""),
              ("dispatch_command handles command: " + cmd).c_str());
    }
}

static void test_all_commands_sent_by_python(const std::string& python_src)
{
    for (const auto& cmd : EXPECTED_COMMANDS) {
        // Python sends commands as: {"type": "command_name", ...}
        // Accept either single or double quoted strings.
        bool found = contains(python_src, "\"type\": \"" + cmd + "\"") ||
                     contains(python_src, "\"type\":\"" + cmd + "\"")  ||
                     contains(python_src, "'type': '"  + cmd + "'")    ||
                     contains(python_src, "'type':'"   + cmd + "'");
        CHECK(found, ("Python sends command: " + cmd).c_str());
    }
}

// ---------------------------------------------------------------------------
// Test: get_id_snapshot response includes length header protocol
// ---------------------------------------------------------------------------

static void test_length_header_in_dispatcher(const std::string& src)
{
    // The dispatcher must write a length-prefixed binary payload for
    // get_id_snapshot.  Check that the source references a "length" or "len"
    // field in the JSON response, which MonitorClient reads as a header.
    bool has_length_field =
        contains(src, "\"length\"") ||
        contains(src, "\"len\"")    ||
        contains(src, "snapshot_out");
    CHECK(has_length_field, "dispatch_command emits length field or snapshot payload for get_id_snapshot");
}

// ---------------------------------------------------------------------------
// Test: response JSON always contains "ok" field
// ---------------------------------------------------------------------------

static void test_ok_field_in_responses(const std::string& src)
{
    CHECK(contains(src, "\"ok\":true")  || contains(src, "\"ok\": true"),
          "dispatcher emits ok:true responses");
    CHECK(contains(src, "\"ok\":false") || contains(src, "\"ok\": false"),
          "dispatcher emits ok:false responses");
}

// ---------------------------------------------------------------------------
// Test: debug_fail_input test hook is dispatched AND runtime-gated
//
// debug_fail_input is deliberately NOT in EXPECTED_COMMANDS above: it is a
// test-only command (docs/AUTOSTREAM-MONITOR-API.md), never sent by the
// production Python client, so it must not be
// asserted present there. This is a narrower, source-text-only check (no
// ALSA link needed, matching this file's whole approach) that the command
// exists in the dispatcher and that its runtime gate (--test-hooks /
// test_hooks_enabled()) is present, rather than compile-time-only like
// AUTOSTREAM_REPEAT_TEST_HOOKS's debug_dump_repeat_buffer (also
// intentionally absent from EXPECTED_COMMANDS, for the same reason).
// ---------------------------------------------------------------------------

static void test_debug_fail_input_gated(const std::string& src)
{
    CHECK(contains(src, "\"debug_fail_input\""),
          "dispatch_command handles command: debug_fail_input");
    CHECK(contains(src, "test hooks not enabled"),
          "api_debug_fail_input rejects when test hooks are not enabled");
    CHECK(contains(src, "--test-hooks"),
          "main() parses --test-hooks");
}

// ---------------------------------------------------------------------------
// Test: set_hiss_reduction is dispatched, validated and acknowledged
//
// Not in EXPECTED_COMMANDS: that list is also checked against the Python
// client, and this command is sent by the coordinator only once its settings
// reach the monitor. Source-text checks, as for the other commands here.
// ---------------------------------------------------------------------------

static void test_hiss_reduction_command(const std::string& src)
{
    CHECK(contains(src, "\"set_hiss_reduction\""),
          "dispatch_command handles command: set_hiss_reduction");
    CHECK(contains(src, "\"enabled\"") && contains(src, "\"strength\""),
          "set_hiss_reduction reads enabled and strength");
    CHECK(contains(src, "strength must be an integer in the range [0, 100]"),
          "set_hiss_reduction refuses a strength outside 0 to 100");
    CHECK(contains(src, "\\\"command\\\":\\\"set_hiss_reduction\\\""),
          "set_hiss_reduction is acknowledged");
    CHECK(contains(src, "\\\"hiss_reduction\\\":") && contains(src, "\\\"hiss_corner_hz\\\":"),
          "get_status reports hiss_reduction and hiss_corner_hz per input");
}

// ---------------------------------------------------------------------------
// Test: set_test_noise (developer only) is dispatched, validated and reported
//
// Never sent by the production client, so not in EXPECTED_COMMANDS; sent by
// tools/dev/monitor_test_noise.py only.
// ---------------------------------------------------------------------------

static void test_test_noise_command(const std::string& src)
{
    CHECK(contains(src, "\"set_test_noise\""),
          "dispatch_command handles command: set_test_noise");
    CHECK(contains(src, "\"level_dbfs\"") && contains(src, "\"off\""),
          "set_test_noise reads level_dbfs and off");
    CHECK(contains(src, "level_dbfs must be in the range [-80.0, -30.0]"),
          "set_test_noise refuses a level outside -80 to -30 dBFS");
    CHECK(contains(src, "\\\"command\\\":\\\"set_test_noise\\\""),
          "set_test_noise is acknowledged");
    CHECK(contains(src, "\\\"test_noise_dbfs\\\":"),
          "get_status reports test_noise_dbfs per input");
}

// ---------------------------------------------------------------------------
// Test: client worker threads are reaped promptly, not just at shutdown
//
// Regression coverage for a thread-stack leak: accept_loop() used to
// emplace_back a bare std::thread per connection and never touch the vector
// again until stop() joined everything, so every finished client thread's
// stack stayed mapped for the life of the process. The fix sweeps the
// container for finished entries (tracked via a completion flag set as the
// last action of the client lambda) before accepting the next connection.
// These are source-text checks only (this file has no ALSA/libsamplerate
// link, matching its whole approach); the container-bounding behaviour
// itself is exercised by test_control_thread_reap.cpp against a structural
// mirror of this same algorithm, and will additionally be verified live
// against the real ControlServer wherever the full monitor can be linked
// (see that file's header comment for why it can't be linked here).
// ---------------------------------------------------------------------------

static void test_client_threads_reaped_before_accept(const std::string& src)
{
    // The accept_loop() sweep must join+erase finished entries using the
    // completion flag, not just append forever.
    CHECK(contains(src, "done->load()"),
          "accept_loop() checks a per-thread completion flag before reaping");
    CHECK(contains(src, "done->store(true)"),
          "the client lambda marks itself done as its last action");

    // The flag-set must be the truly-last statement in the lambda, i.e. it
    // comes after the fd is closed and erased from _client_fds -- otherwise
    // a flagged thread could still be doing real work when reaped.
    size_t close_pos  = src.find("::close(client_fd);");
    size_t store_pos  = src.find("done->store(true);");
    CHECK(close_pos != std::string::npos && store_pos != std::string::npos &&
          store_pos > close_pos,
          "done->store(true) happens after ::close(client_fd) in the client lambda");

    // stop() must still join every remaining entry unconditionally (running
    // or already-finished), so no thread is ever silently dropped.
    CHECK(contains(src, "_client_threads.clear()"),
          "stop() still drains _client_threads after joining");
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

int main(int argc, char** argv)
{
    // Locate source files relative to CWD (expected: repo root).
    std::string dispatcher_path = "core/monitor/autostream_monitor.cpp";

    if (argc >= 2) dispatcher_path = argv[1];

    std::vector<std::string> python_paths;
    for (int i = 2; i < argc; ++i)
        python_paths.push_back(argv[i]);
    if (python_paths.empty()) {
        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator("core", ec)) {
            if (entry.is_regular_file() && entry.path().extension() == ".py")
                python_paths.push_back(entry.path().generic_string());
        }
        std::sort(python_paths.begin(), python_paths.end());
    }

    std::string dispatcher_src = read_file(dispatcher_path);
    // The dispatcher's range checks and DVR commands live beside it.
    for (const char* beside : {"autostream_control_validation.h",
                               "autostream_dvr.cpp"})
    {
        std::filesystem::path beside_path =
            std::filesystem::path(dispatcher_path).parent_path() / beside;
        if (std::filesystem::exists(beside_path))
            dispatcher_src += '\n' + read_file(beside_path.generic_string());
    }
    std::string python_src;
    for (const auto& path : python_paths)
        python_src += read_file(path) + '\n';

    if (dispatcher_src.empty()) {
        std::fprintf(stderr, "ERROR: could not read %s\n", dispatcher_path.c_str());
        return 2;
    }
    if (python_src.empty()) {
        std::fprintf(stderr, "ERROR: could not read any Python client source\n");
        return 2;
    }

    test_all_commands_dispatched(dispatcher_src);
    test_all_commands_sent_by_python(python_src);
    test_length_header_in_dispatcher(dispatcher_src);
    test_ok_field_in_responses(dispatcher_src);
    test_debug_fail_input_gated(dispatcher_src);
    test_hiss_reduction_command(dispatcher_src);
    test_test_noise_command(dispatcher_src);
    test_client_threads_reaped_before_accept(dispatcher_src);

    if (g_failed == 0) {
        std::printf("OK  %d/%d tests passed\n", g_tests, g_tests);
        return 0;
    }
    std::fprintf(stderr, "FAIL %d/%d tests failed\n", g_failed, g_tests);
    return 1;
}
