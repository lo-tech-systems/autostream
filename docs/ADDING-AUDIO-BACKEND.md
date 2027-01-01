# Adding A New Audio Backend

autostream talks to the program that sends audio to the speakers through a small
adapter layer, so support for another one can be added. In this guide the
*engine* is that streaming program, and the *backend adapter* (or just
*adapter*) is the Python class that drives it.

The layer is intentionally small:

- `core/autostream_players.py` defines the normalized adapter contract.
- `core/autostream_player_service.py` resolves and caches the active adapter.
- Concrete adapters such as `core/autostream_owntone.py` and
  `core/autostream_owntone_mini.py` translate between autostream's normalized
  model and a specific engine's API.

This document describes how to add support for another engine. What any engine
must do, how autostream drives it and why the boundary sits where it does are in
[Streaming engines](architecture/engines.md).

## Overview

At runtime, the rest of autostream does not talk to adapter modules
directly. Instead it goes through `autostream_player_service`, which:

1. Detects which engine is available at the configured `base_url`.
2. Creates the matching adapter.
3. Exposes engine-neutral operations such as:
   - listing outputs
   - enabling/disabling outputs
   - setting output volume/offset
   - reading/saving normalized settings

The web UI and core capture/playback flow then branch only on capability flags,
not on concrete adapter types.

## Files To Understand First

Read these files before implementing a new adapter:

- `core/autostream_players.py`
- `core/autostream_player_service.py`
- `core/autostream_owntone.py`
- `core/autostream_owntone_mini.py`
- `core/autostream_core.py`
- `core/webui/browser/owntone.py`

The two existing OwnTone adapters are the best reference implementations:

- `autostream_owntone.py` drives full OwnTone, which has a broad output API but
  very few runtime settings that autostream can change.
- `autostream_owntone_mini.py` drives owntone-mini, which has fewer output
  features than full OwnTone but more settings that autostream can change, plus
  pipe refresh and restart reporting.

## Step 1: Create A Backend Module

Add a new module in `core/`, for example:

- `core/autostream_mybackend.py`

The module should define one concrete class implementing `PlayerBackend`, or
more commonly subclassing `OwnToneHttpBackendBase` if the engine is
HTTP/JSON based and close enough to reuse those helpers.

Typical pattern:

```python
from autostream_players import (
    ActionResult,
    BACKEND_OWNTONE,
    BackendCapabilities,
    BackendStatus,
    DetectionResult,
    GetOutputResult,
    ListOutputsResult,
    OwnToneHttpBackendBase,
    REGISTRY,
    SaveSettingResult,
    SettingDescriptor,
    SettingValueResult,
)


class MyBackend(OwnToneHttpBackendBase):
    BACKEND_ID = "my-backend"

    @classmethod
    def backend_id_cls(cls) -> str:
        return cls.BACKEND_ID

    # implement the required methods here


REGISTRY.register(MyBackend)
```

Registration is explicit. The module must register itself with `REGISTRY`.

## Step 2: Add A Stable Backend Identifier

In `core/autostream_players.py`, add:

- a new `BACKEND_*` constant
- the id to `KNOWN_BACKEND_IDS`
- the id to `PREFERRED_DETECTION_ORDER` if it should be probed early

Detection order matters. Put more specific backends first and more generic
fallbacks later.

Example:

```python
BACKEND_MY_BACKEND = "my-backend"

KNOWN_BACKEND_IDS = (
    BACKEND_OWNTONE,
    BACKEND_OWNTONE_MINI,
    BACKEND_MY_BACKEND,
)

PREFERRED_DETECTION_ORDER = (
    BACKEND_MY_BACKEND,
    BACKEND_OWNTONE_MINI,
    BACKEND_OWNTONE,
)
```

## Step 3: Ensure The Built-In Import Path Knows About It

`create_backend()` and `detect_backend()` rely on
`ensure_builtin_backends_registered()`.

Add your module import there:

```python
import autostream_mybackend  # noqa: F401
```

Without this, your adapter will never be registered in normal startup.

## Step 4: Implement Detection Carefully

Your adapter's `detect()` method should answer one question:

"Does the target at `base_url` look like this engine?"

Keep detection:

- fast
- read-only
- specific
- log-friendly

Good detection signals:

- a config endpoint of its own
- a product name or version field
- a unique capability or route that only that engine exposes
- a distinctive response shape

Avoid detection based only on very generic endpoints if another engine might
also satisfy them.

Return a `DetectionResult` with:

- `matched=True` when the engine is confidently identified
- a useful `detail` string for logs

## Step 5: Advertise Capabilities Honestly

`get_capabilities()` is how the rest of the app decides what UI and runtime
features can be used safely.

Set these flags conservatively:

- `can_list_outputs`
- `can_get_output`
- `can_set_output_enabled`
- `can_set_selected_outputs`
- `can_set_output_volume`
- `can_set_output_offset`
- `can_submit_output_pin`
- `can_set_output_mode`
- `can_play`
- `can_stop`
- `can_ensure_pipe_source_ready`
- `can_refresh_runtime_state`
- `can_push_metadata`
- `can_restart`
- `supports_runtime_settings`
- `supports_restart_required_reporting`

If the engine cannot do something reliably, return `False` and have the method
return an `unsupported` result instead of trying to fake support.

## Step 6: Normalize Outputs Into `OutputInfo`

The rest of autostream expects outputs to look like `OutputInfo`.

Populate these fields where possible:

- `id`
- `name`
- `type`
- `selected`
- `volume_percent`
- `offset_ms`
- `has_password`
- `requires_auth`
- `needs_auth_key`
- `available`
- `current_mode`
- `supported_modes`
- `extra`

Important conventions:

- `id` must be stable enough to persist config against it.
- `name` is user-facing and appears throughout the web UI.
- `volume_percent` should be clamped to `0..100`.
- `offset_ms` should be `None` if the engine does not expose or support it.
- `supported_modes` should contain normalized mode ids from
  `autostream_players.py`, not the engine's own strings.

If your engine is OwnTone-like, `OwnToneHttpBackendBase._normalize_output_info`
already handles the common fields.

## Step 7: Map Engine Modes To Normalized Modes

autostream uses these normalized output-mode values:

- `OUTPUT_MODE_AUTO`
- `OUTPUT_MODE_AIRPLAY1`
- `OUTPUT_MODE_AIRPLAY2`

If your engine exposes transport/protocol selection, convert to and from these
values inside the adapter.

The service layer already provides helpers for config compatibility:

- `config_airplay_mode_to_backend()`
- `backend_output_mode_to_config()`
- `output_supported_config_modes()`

Mode selection is handled inside `update_output()`, not as a separate method.
If your engine does not support mode, absorb the `mode` parameter silently
inside `update_output()`: log at `INFO` and omit the mode field from any
request payload.  Return `ok=True` so callers are not affected.
Set `can_set_output_mode=False` in `get_capabilities()` so the web UI hides
mode controls for outputs served by this engine.

## Step 8: Support Normalized Settings Where They Make Sense

Normalized settings currently defined in `autostream_players.py`:

- `SETTING_BUFFERED_AUDIO_ENABLED`
- `SETTING_DEVICE_REMOVAL_GRACE_PERIOD`
- `SETTING_IPV6`
- `SETTING_LOG_LEVEL`
- `SETTING_PIPE_AUTOSTART`
- `SETTING_PIPE_PATH`
- `SETTING_PIPE_SAMPLE_RATE`
- `SETTING_PIPE_BITS_PER_SAMPLE`
- `SETTING_RESAMPLE_QUALITY`
- `SETTING_START_BUFFER_MS`
- `SETTING_UNCOMPRESSED_ALAC`
- `SETTING_USER_AGENT`

If your engine supports any of these, implement:

- `get_setting(key)`
- `save_setting(key, value)`
- `list_supported_settings()`

Use `SettingDescriptor` to describe:

- value type
- label
- writable status
- restart requirements
- bounds / allowed values

If a setting is unsupported, return:

- `SettingValueResult(ok=False, unsupported=True, error_code="unsupported", ...)`
- `SaveSettingResult(ok=False, unsupported=True, error_code="unsupported", ...)`

That is how the web UI knows to hide or disable controls cleanly.

## Step 9: Declare Your Pipe Format Requirement

The monitor daemon (`autostream_monitor`) can write its FIFO in one of two
formats: `"native"` (48000Hz / 32-bit / 2ch, the default) or `"compatible"`
(44100Hz / 16-bit / 2ch, started with `--compatible`). Which one your
engine needs is declared through a single contract method:

```python
def required_monitor_format(self) -> Optional[str]:
    ...
```

defined on `PlayerBackend` in `core/autostream_players.py`, returning one of:

- `"native"`: the engine can consume 48000Hz / 32-bit / 2ch.
- `"compatible"`: the engine needs (or is safest assuming) 44100Hz /
  16-bit / 2ch.
- `None`: unknown right now, for example because the engine is unreachable.
  Callers (`reconcile_monitor_format()` in `autostream_player_service.py`) take
  no action on that pass, and never treat `None` as either format.

**The default, and why.** `PlayerBackend.required_monitor_format()` has a
default implementation that returns `"compatible"`. A new adapter that does not
override it inherits that answer. 44.1kHz / 16-bit is what a fixed pipe input
that cannot be configured expects (full OwnTone's case, see
`core/autostream_owntone.py`), so an unknown engine can consume it. Defaulting to
`"native"` would feed a 48kHz / 32-bit stream to an engine that never said it
could accept one. Override the default only if your engine supports or requires
`"native"`.

**A static answer is usually enough.** If your engine has one fixed pipe format,
a one-line override is all you need: see
`OwnToneBackend.required_monitor_format()`, which always returns `"compatible"`
because full OwnTone's named-pipe input has no setting to change it.

**A probed answer.** If the answer depends on the engine build that is installed,
probe for it with `get_setting()` instead of hard-coding it. See
`OwnToneMiniBackend.required_monitor_format()` in
`core/autostream_owntone_mini.py`.

## Step 9a: The Output Resampler Quality Setting Is Optional

`SETTING_RESAMPLE_QUALITY` (`"high"` / `"standard"`) is an owntone-mini
extension, not part of the core contract. It only means something to an engine
that resamples when an output's format differs, and lets that be tuned. Most
engines have no such setting, and that is fine.

`push_resample_quality()` in `core/autostream_player_service.py` calls
`save_setting()` and treats an `unsupported` result as a no-op that is logged at
debug level, never as a failure. An adapter that leaves
`SETTING_RESAMPLE_QUALITY` out of its setting specs, or that has no settings at
all like `OwnToneBackend`, is covered without any code. **Full OwnTone therefore
keeps its own resampling behaviour, whatever Input Resampling Quality is set to**
in **Setup > Playback**.

If your adapter does implement this key and the engine rejects it as unknown, log
it and let the caller retry on the next reconcile pass.

## Step 10: Preserve Result Semantics

The result types are part of the contract. Try to follow the existing patterns:

- `ActionResult`
  - use for mutating operations
  - set `restart_required=True` when the change needs an engine restart
- `ListOutputsResult`
  - use for output enumeration
- `GetOutputResult`
  - use for single-output fetches
- `SettingValueResult`
  - use for reads
- `SaveSettingResult`
  - use for writes

Each result has a `.message`: `error` if set, otherwise `error_code` (for
`ActionResult`, `error`, then `detail`, then `error_code`). This is what the rest of the
app reads when it surfaces a failure to the logs or the UI (for example
the modules under `core/webui/` and `autostream_player_service.py`), so populate
`error` / `error_code` consistently on every method rather than only on the
mutating ones.

Recommended error-code conventions already used by the project:

- `unsupported`
- `request_failed`
- `http_error`
- `no_response`
- `invalid_payload`
- `missing_output_id`
- `not_found`
- `missing_pin`
- `pin_required`
- `pin_invalid`
- `not_ready`

Reuse these where possible so the rest of the app can react consistently.

## Step 11: Handle Startup And Runtime Hooks

`autostream_core.py` uses engine-neutral calls during startup and playback.
A new adapter should consider these operations especially carefully:

- `ensure_pipe_source_ready()`
  - called during startup before monitors begin streaming
  - useful when the engine needs to index or discover the configured FIFO/pipe
- `refresh_runtime_state()`
  - used after reconnect/restart to re-apply transient state
- `push_metadata()`
  - part of the contract, but autostream does not call it: now-playing details
    reach the engine through the metadata pipe
- `stop()` and `set_selected_outputs([])`
  - used during teardown and input handoff

If an engine does not support one of these, return `unsupported` cleanly.
Do not silently succeed unless "no-op success" is actually the correct
behavior.

## Step 12: Think About Persistence Keys

autostream persists some speaker-specific state in config sections such as:

- `owntone_offsets`
- `owntone_airplay_modes`
- `owntone_known_outputs`

Today these sections are still named around OwnTone, but they are really
stores of per-output settings for whichever engine is in use, keyed by output id.

For a new engine to work well:

- output ids should remain stable across restarts when possible
- output names should be reasonably stable for UI continuity
- a rediscovered output should ideally come back with the same id

If your engine cannot provide stable ids, plan for extra translation or a new
persistence strategy before enabling advanced per-output settings.

## Step 13: Update Installation Or Provisioning Only If Needed

If the new engine requires:

- extra packages
- a different daemon
- config-file provisioning
- systemd units
- bootstrap scripts

then update the installation path as needed, likely in:

- `autostream_install.sh`
- `system/systemd/*`
- `system/sudoers/*`
- helper scripts of its own if required

Keep the adapter itself focused on the runtime control plane. Avoid
mixing system provisioning logic into the Python adapter module.

## Suggested Implementation Checklist

1. Create `core/autostream_<name>.py` and register the class with
   `REGISTRY.register(...)` (step 1).
2. Add the id constants and detection ordering in `core/autostream_players.py`
   (step 2).
3. Import the new module in `ensure_builtin_backends_registered()` (step 3).
4. Implement `detect()` (step 4).
5. Implement `get_capabilities()` (step 5).
6. Implement output listing, output changes and mode mapping (steps 6 and 7).
7. Implement settings methods for any supported normalized settings (step 8).
8. Override `required_monitor_format()` if your engine supports `"native"`;
   otherwise the default `"compatible"` answer covers it (step 9).
9. Return the result types consistently (step 10).
10. Verify startup, reconnect, teardown and the now-playing metadata path in
    `autostream_core.py` (step 11).
11. Check that the web UI renders correctly when capabilities are unsupported.

## Testing Recommendations

Minimum checks before considering a new engine complete:

- Detection selects the new adapter at the intended `base_url`.
- Detection does not falsely match an existing engine.
- `/setup` still lists available outputs correctly.
- `/owntone-setup` behaves sensibly for unsupported controls.
- The home page can enable/disable outputs and change volume.
- Startup does not regress if the engine is temporarily unavailable.
- Teardown and reconnect do not leave stale selected outputs behind.
- Unsupported features degrade gracefully instead of throwing exceptions.

## Design Notes

The current abstraction is intentionally pragmatic rather than fully generic.
It is optimized around the operations autostream already needs today.

That means:

- the adapter contract is output/playback oriented
- some legacy naming still references OwnTone
- UI routes such as `/owntone-setup` are still OwnTone-branded even though they
  now use the normalized services

If a future engine is substantially different, it may be better to extend the
normalized contract first rather than force a poor translation layer.

## Example Starting Point

If the new engine is:

- another OwnTone-compatible API: subclass `OwnToneHttpBackendBase`
- HTTP/JSON but not OwnTone-shaped: implement `PlayerBackend` directly, and
  copy only the helper patterns you need
- file/config driven rather than HTTP driven: implement `PlayerBackend`
  directly and keep detection/settings logic local to that module

In general, start with the smallest honest capability set, get detection and
basic output control working first, then add settings, metadata, and advanced
mode support afterwards.
