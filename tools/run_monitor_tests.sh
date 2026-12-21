#!/usr/bin/env bash
# run_monitor_tests.sh — build and run the native monitor unit tests.
#
# Usage (from repo root):
#   bash tools/run_monitor_tests.sh              # -O2 build of every suite
#   bash tools/run_monitor_tests.sh --sanitize   # ASan/UBSan build of every suite
#   bash tools/run_monitor_tests.sh --tsan       # ThreadSanitizer build of the threaded suites
#
# Requirements (Linux only):
#   apt-get install g++ libasound2-dev libsamplerate0-dev
#
# --sanitize runs every suite under -fsanitize=address,undefined: use after
# free, overflows and UB in the sizing arithmetic. GCC's sanitizers cover the
# same classes as clang's and g++ is the only compiler this script (and CI)
# assumes. Known blind spot: a stale Reader over a RECYCLED repeat chunk is
# valid, owned memory, so ASan cannot flag it; test_repeat_buffer.cpp covers
# that class with content assertions, which run in every mode.
#
# --tsan runs the suites that start threads under -fsanitize=thread. TSan
# supports only 39-, 42- and 48-bit address spaces on aarch64, so it cannot
# run on a 16K-page kernel such as the Pi 5's (47-bit; "unsupported VMA
# range"); run this mode on x86-64 (WSL, CI) or a 4K-page aarch64 kernel.
#
# Run from a plain shell, not under nohup: a SIGHUP ends the run part-way.
#
# Exit code: 0 if all tests pass, 1 if any fail, 2 if a build fails.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MONITOR_DIR="$REPO_ROOT/core/monitor"
TEST_DIR="$MONITOR_DIR/tests"

MODE="${1:-default}"
case "$MODE" in
    default)
        FLAGS="-std=c++17 -Wall -Wextra -O2"
        BUILD_DIR="${TMPDIR:-/tmp}/autostream_monitor_tests"
        ;;
    --sanitize)
        FLAGS="-std=c++17 -Wall -Wextra -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer"
        BUILD_DIR="${TMPDIR:-/tmp}/autostream_monitor_tests_sanitize"
        export ASAN_OPTIONS="detect_leaks=1"
        export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"
        ;;
    --tsan)
        FLAGS="-std=c++17 -Wall -Wextra -g -O1 -fsanitize=thread -fno-omit-frame-pointer"
        BUILD_DIR="${TMPDIR:-/tmp}/autostream_monitor_tests_tsan"
        export TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1"
        ;;
    *)
        echo "usage: $0 [--sanitize | --tsan]" >&2
        exit 2
        ;;
esac
FLAGS="$FLAGS -DAUTOSTREAM_TEST_HOOKS"

# One row per suite: name | sources besides the test (under core/monitor) |
# libraries | threaded (runs under --tsan) | run from the repo root.
SUITES=(
    "test_control_protocol|||no|root"
    "test_control_validation|||no|"
    "test_control_accept|||no|"
    "test_json|||no|"
    "test_input_lifecycle|||no|"
    "test_input_lifecycle_threads||-lpthread|yes|"
    "test_replay_session|||no|"
    "test_control_thread_reap||-pthread|yes|"
    "test_monitor_utils|autostream_monitor_utils.cpp|-lpthread|yes|"
    "test_monitor_memory|autostream_monitor_utils.cpp|-lpthread|no|"
    "test_monitor_dsp|autostream_monitor_dsp.cpp autostream_monitor_utils.cpp|-lpthread -lasound -lsamplerate -latomic|no|"
    "test_fifo_writer|autostream_fifo_writer.cpp autostream_monitor_utils.cpp|-lpthread|yes|"
    "test_output_stage||-lpthread|yes|"
    "test_spsc_ring||-lpthread|yes|"
    "test_published||-lpthread|yes|"
    "test_id_ring||-lpthread|yes|"
    "test_command_slot||-lpthread|yes|"
    "test_wake_word||-lpthread|yes|"
    "test_recorder_queue||-lpthread|yes|"
    "test_repeat_buffer||-lpthread|yes|"
    "test_dvr_model|||no|"
    "test_dvr_segmentation|||no|"
    "test_dvr_transport|||no|"
    "test_dvr_capture_stop|||no|"
    "test_dvr_repeat_track|||no|"
    "test_dvr_recording|||no|"
    "test_dvr_debug_store|||no|"
    "test_repeat_transitions||-lpthread|no|"
    "test_hiss_reducer|||no|"
    "test_test_noise|||no|"
    "test_id_tap||-lsamplerate|no|"
    "test_dc_blocker|||no|"
    "test_input_activity|||no|"
    "test_track_gap_detector|||no|"
)

mkdir -p "$BUILD_DIR"

selected=()
for row in "${SUITES[@]}"; do
    IFS='|' read -r name _ _ threaded _ <<< "$row"
    if [ "$MODE" = "--tsan" ] && [ "$threaded" != "yes" ]; then
        continue
    fi
    selected+=("$row")
done

for row in "${selected[@]}"; do
    IFS='|' read -r name sources libs _ _ <<< "$row"
    echo "=== [$MODE] Building $name ==="
    srcs=()
    for s in $sources; do srcs+=("$MONITOR_DIR/$s"); done
    # shellcheck disable=SC2086  # FLAGS and libs are deliberate word-split flag lists
    if ! g++ $FLAGS -I "$MONITOR_DIR" "$TEST_DIR/$name.cpp" "${srcs[@]}" $libs -o "$BUILD_DIR/$name"; then
        echo "BUILD FAILED: $name" >&2
        exit 2
    fi
done

failed=()
for row in "${selected[@]}"; do
    IFS='|' read -r name _ _ _ where <<< "$row"
    echo ""
    echo "=== [$MODE] Running $name ==="
    if [ "$where" = "root" ]; then
        (cd "$REPO_ROOT" && "$BUILD_DIR/$name") || failed+=("$name")
    else
        "$BUILD_DIR/$name" || failed+=("$name")
    fi
done

echo ""
if [ "${#failed[@]}" -gt 0 ]; then
    echo "FAILED ($MODE): ${failed[*]}"
    exit 1
fi
echo "All native monitor tests passed ($MODE, ${#selected[@]} suites)."
