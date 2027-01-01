# Monitor test hooks and shutdown

Developer notes on the monitor's test-only options and on closing its socket. The command line is on [The monitor](../architecture/monitor.md#command-line-and-test-hooks).

## Test hooks

With `--test-hooks` the daemon accepts the `debug_fail_input` command (used by `tools/dev/repeat_test_driver.py` against a standalone instance), and `configure_input` accepts any non-empty ALSA device string, not only `hw:*`. Golden-reference runs capture from a named ALSA `file`-plugin PCM, which replays a fixed file into the capture stream; it cannot be spelled with `hw:` because ALSA resolves `hw:*` before named `pcm.*` definitions. `--test-pin-src-ratio` pins the resampling ratio to the nominal value published at capture start (exactly 1.0 where the capture rate equals 48kHz), turning drift correction off so that the pipeline is a pure function of its input, which byte-compare tests need; without it, runs diverge after roughly 0.5 s. `debug_dump_repeat_buffer` exists only in test builds.

## Shutting down the control server

The control server must `shutdown()` its listening socket before `close()`: on Linux, `close()` alone does not wake a thread blocked in `accept()`, and a SIGTERM stop would hang until systemd sent SIGKILL.
