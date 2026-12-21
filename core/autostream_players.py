#!/usr/bin/env python3
"""autostream_players.py

Backend-neutral player interface for autostream.

This module defines the small surface area that autostream should depend on
when talking to a playback/output backend. Concrete implementations can then
adapt different players, API variants, or config-file-backed fallbacks behind
this interface.

Initial backend identifiers:
  - owntone
  - owntone-mini
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import logging
from typing import Any, Optional

import requests

# Single seam for HTTP calls to the playback backend (owntone / owntone-mini):
# tests patch _session.get/_session.put at this one point. Deliberately the
# plain requests module (a fresh connection per call) rather than a pooled
# requests.Session -- owntone restarts are routine here (format reconciles
# trigger them), and a pooled keep-alive socket would turn each restart into a
# stale-connection error on the next call. The urllib3 connection-setup log
# lines this would have avoided are already pinned to WARNING in setup_logging.
_session = requests


class TimeoutDetail(str):
    """The error text of a request that timed out.

    The HTTP helpers return their failure as text; this subclass lets a caller
    tell a timeout (the player is busy, for example starting a speaker) from a
    refused or reset connection without changing the helpers' return shape.
    """


def is_timeout(detail: object) -> bool:
    """True when *detail* is the error text of a request timeout."""
    return isinstance(detail, TimeoutDetail)


def failure_code(detail: object) -> str:
    """The error code for a failed request: "timeout" or "request_failed"."""
    return "timeout" if is_timeout(detail) else "request_failed"


BACKEND_OWNTONE = "owntone"
BACKEND_OWNTONE_MINI = "owntone-mini"

KNOWN_BACKEND_IDS = (
    BACKEND_OWNTONE,
    BACKEND_OWNTONE_MINI,
)

PREFERRED_DETECTION_ORDER = (
    BACKEND_OWNTONE_MINI,
    BACKEND_OWNTONE,
)


# Normalized autostream-facing setting keys. Implementations are responsible
# for mapping these onto backend-specific API endpoints or config storage.
SETTING_LOG_LEVEL = "log_level"
SETTING_PIPE_AUTOSTART = "pipe_autostart"
SETTING_PIPE_PATH = "pipe_path"
SETTING_START_BUFFER_MS = "start_buffer_ms"
# AirPlay User-Agent header override, restart-required. Empty string means
# "use the backend-derived default" rather than a literal empty header.
SETTING_USER_AGENT = "user_agent"
SETTING_UNCOMPRESSED_ALAC = "uncompressed_alac"
SETTING_BUFFERED_AUDIO_ENABLED = "buffered_audio_enabled"
SETTING_IPV6 = "ipv6"
SETTING_DEVICE_REMOVAL_GRACE_PERIOD = "device_removal_grace_period"
# Restart-required pipe-format keys: mirror owntone_config.c's flat
# "pipe_sample_rate" / "pipe_bits_per_sample" keys exactly so the reconcile in
# autostream_player_service.py can push the monitor's reported output format
# straight through without a name translation layer.
SETTING_PIPE_SAMPLE_RATE = "pipe_sample_rate"
SETTING_PIPE_BITS_PER_SAMPLE = "pipe_bits_per_sample"
# Output-resampler quality knob, an owntone-mini extension (no restart
# required -- read at filtergraph creation, so a change takes effect on the
# next playback session). Full/stock OwnTone has no normalized-settings
# surface at all (see OwnToneBackend.get_setting/save_setting), so a push
# against it is naturally absorbed as "unsupported" by the same mechanism
# that already covers every other setting key on that backend.
SETTING_RESAMPLE_QUALITY = "resample_quality"
SETTING_RESAMPLE_QUALITY_ALLOWED = ("high", "standard")

# Valid range and UI step for SETTING_START_BUFFER_MS.
SETTING_START_BUFFER_MS_MIN = 300
SETTING_START_BUFFER_MS_MAX = 3500
SETTING_START_BUFFER_MS_STEP = 50
SETTING_START_BUFFER_MS_DEFAULT = 2250

# Max byte length for SETTING_USER_AGENT, matching owntone-mini's API validation.
SETTING_USER_AGENT_MAX_LEN = 255

# Allowed value sets for the pipe-format settings, mirroring the validation
# owntone-mini enforces at owntone_config.c ~730-738 (which itself mirrors
# pipe.c's accepted sets at init) -- kept here so callers can pre-validate
# without a round trip, though owntone-mini remains the source of truth.
SETTING_PIPE_SAMPLE_RATE_ALLOWED = (44100, 48000, 88200, 96000)
SETTING_PIPE_BITS_PER_SAMPLE_ALLOWED = (16, 32)

# Valid range (in minutes) for SETTING_DEVICE_REMOVAL_GRACE_PERIOD UI control.
# The API stores and accepts values in seconds; the UI presents minutes.
SETTING_DEVICE_REMOVAL_GRACE_PERIOD_MIN_MINUTES = 1
SETTING_DEVICE_REMOVAL_GRACE_PERIOD_MAX_MINUTES = 15
SETTING_DEVICE_REMOVAL_GRACE_PERIOD_DEFAULT_MINUTES = 2


# Normalized output mode names used by autostream.
OUTPUT_MODE_AUTO = "auto"
OUTPUT_MODE_AIRPLAY1 = "airplay1"
OUTPUT_MODE_AIRPLAY2 = "airplay2"
OUTPUT_MODE_AIRPLAY2_BUFFERED = "airplay2_buffered"
OUTPUT_MODE_AIRPLAY2_BUFFERED_24 = "airplay2_buffered_24"
OUTPUT_MODE_AIRPLAY2_SURROUND_STEREO = "airplay2_surround_stereo"
OUTPUT_MODE_AIRPLAY2_SURROUND_UPMIX = "airplay2_surround_upmix"

# Why a speaker's start or session ended, as owntone-mini names it in a row's
# session.failure and in an output_state event's reason.
SESSION_FAILURES = (
    "none", "pin_required", "pin_invalid", "refused", "unreachable", "timeout",
    "no_clock", "capacity", "cancelled", "lost", "taken",
)

# What the player will do next about a failed speaker that stays on its row
SESSION_RETRY_STATES = ("none", "waiting", "exhausted")


def session_failure_for(state: str, reason) -> str:
    """A row's or an event's failure reason as autostream reads it: a known
    reason as it is; an unknown one on a failed speaker as refused, on a
    speaker waiting for a PIN as pin_required, and otherwise none."""
    text = str(reason or "").strip().lower()
    if text in SESSION_FAILURES:
        return text
    if state == "failed":
        return "refused"
    if state == "password":
        return "pin_required"
    return "none"


@dataclass(frozen=True)
class DetectionResult:
    """Result of probing whether a backend matches the current target."""

    matched: bool
    backend_id: str
    detail: str = ""
    version: str = ""


@dataclass(frozen=True)
class ActionResult:
    """Result for a generic backend action."""

    ok: bool
    error: str = ""
    error_code: str = ""
    restart_required: bool = False
    detail: str = ""

    @property
    def message(self) -> str:
        return self.error or self.detail or self.error_code


@dataclass(frozen=True)
class SettingValueResult:
    """Read result for a normalized backend setting."""

    ok: bool
    value: Optional[Any] = None
    unsupported: bool = False
    error: str = ""
    error_code: str = ""

    @property
    def message(self) -> str:
        return self.error or self.error_code


@dataclass(frozen=True)
class SaveSettingResult:
    """Write result for a normalized backend setting."""

    ok: bool
    applied_live: bool = False
    saved_persistently: bool = False
    restart_required: bool = False
    unsupported: bool = False
    error: str = ""
    error_code: str = ""

    @property
    def message(self) -> str:
        return self.error or self.error_code


@dataclass(frozen=True)
class SettingDescriptor:
    """Describes a normalized setting supported by a backend."""

    key: str
    value_type: str
    label: str = ""
    writable: bool = True
    requires_restart_on_change: bool = False
    min_value: Optional[int] = None
    max_value: Optional[int] = None
    allowed_values: tuple[str, ...] = ()


@dataclass(frozen=True)
class BackendCapabilities:
    """Feature flags exposed by a backend implementation."""

    can_list_outputs: bool = False
    can_get_output: bool = False
    can_set_output_enabled: bool = False
    can_set_selected_outputs: bool = False
    can_set_output_volume: bool = False
    can_set_output_offset: bool = False
    can_submit_output_pin: bool = False
    can_set_output_mode: bool = False
    can_play: bool = False
    can_stop: bool = False
    can_ensure_pipe_source_ready: bool = False
    can_refresh_runtime_state: bool = False
    can_push_metadata: bool = False
    can_restart: bool = False
    can_request_library_update: bool = False
    supports_runtime_settings: bool = False
    supports_restart_required_reporting: bool = False
    supported_setting_keys: tuple[str, ...] = ()
    # How output changes and device events reach autostream: "unix_socket"
    # (owntone-mini's event channel), "websocket" (upstream OwnTone) or "poll".
    event_source: str = "poll"
    # receiver_command and device_volume events arrive on that channel.
    delivers_device_events: bool = False
    # Output rows carry a session object: availability and failed starts can be told.
    supports_session_state: bool = False
    # Rows carry has_homepods, and PUT /api/outputs/{id} takes include_tv.
    supports_include_tv: bool = False
    # Rows carry session.retry and output_state events carry retry_state.
    supports_recovery: bool = False


@dataclass(frozen=True)
class OutputInfo:
    """Normalized output model used by autostream."""

    id: str
    name: str
    type: str = ""
    selected: bool = False
    volume_percent: int = 0
    offset_ms: Optional[int] = None
    has_password: bool = False
    requires_auth: bool = False
    needs_auth_key: bool = False
    pin_pending: bool = False
    available: bool = True
    current_mode: str = OUTPUT_MODE_AUTO
    supported_modes: tuple[str, ...] = ()
    extra: tuple[tuple[str, Any], ...] = ()
    # Session and has_homepods fields of a backend whose rows carry them; the
    # defaults stand for a backend whose rows do not.
    session_state: str = ""  # "" when the backend has no session object
    session_failure: str = "none"  # one of SESSION_FAILURES
    # An Apple TV whose HomePods are present; None: the row has no such field.
    has_homepods: Optional[bool] = None
    # The speaker paused itself and the player holds it, and whether a hold
    # would be accepted now
    session_held: bool = False
    session_holdable: bool = False
    # The player keeps the speaker silent on autostream's word; volume_percent
    # is then the level it returns to
    muted: bool = False
    # Speakers of the row's group not playing while another one is
    members_missing: int = 0
    # The player's retry plan for a failed speaker of the row: "" when the
    # row carries none (a player without the recovery feature), else none,
    # waiting (the retry begins in session_retry_due_ms, the
    # session_retry_attempt'th since the budget was last reset) or exhausted
    session_retry_state: str = ""
    session_retry_due_ms: int = 0
    session_retry_attempt: int = 0

    def extra_dict(self) -> dict[str, Any]:
        """Return extra metadata as a plain dict when needed."""
        return dict(self.extra)


@dataclass(frozen=True)
class EventChannelInfo:
    """How a backend can push output changes, as it reports it right now."""

    kind: str  # "unix_socket" | "websocket" | "poll"
    protocol: int = 0  # event channel protocol version, 0 when off
    socket_path: Optional[str] = None
    websocket_port: int = 0
    reachable: bool = False  # the probe got an answer


@dataclass(frozen=True)
class ListOutputsResult:
    """Result of enumerating backend outputs."""

    ok: bool
    outputs: tuple[OutputInfo, ...] = ()
    error: str = ""
    error_code: str = ""
    status: int = 0  # the HTTP status of an answer that was not ok; 0 when the player gave none

    @property
    def message(self) -> str:
        return self.error or self.error_code


@dataclass(frozen=True)
class GetOutputResult:
    """Result of fetching a single backend output."""

    ok: bool
    output: Optional[OutputInfo] = None
    error: str = ""
    error_code: str = ""

    @property
    def message(self) -> str:
        return self.error or self.error_code


@dataclass(frozen=True)
class BackendStatus:
    """Coarse status for a playback backend."""

    ok: bool
    reachable: bool = True
    ready: bool = True
    restart_required: bool = False
    detail: str = ""


@dataclass(frozen=True)
class PlaybackMetadata:
    """Track metadata that may be pushed to outputs."""

    title: str = ""
    artist: str = ""
    album: str = ""
    artwork_url: str = ""


class PlayerBackend(ABC):
    """Abstract player backend interface for autostream."""

    @classmethod
    @abstractmethod
    def backend_id_cls(cls) -> str:
        """Return a stable backend identifier, e.g. 'owntone'."""

    @property
    def backend_id(self) -> str:
        return self.backend_id_cls()

    @abstractmethod
    def detect(self) -> DetectionResult:
        """Probe whether this backend matches the configured target."""

    @abstractmethod
    def get_capabilities(self) -> BackendCapabilities:
        """Return the feature set supported by this backend."""

    @abstractmethod
    def get_status(self) -> BackendStatus:
        """Return coarse backend health/readiness information."""

    @abstractmethod
    def restart(self) -> ActionResult:
        """Request a backend restart, if supported."""

    @abstractmethod
    def list_outputs(self) -> ListOutputsResult:
        """Return the currently known outputs."""

    @abstractmethod
    def get_output(self, output_id: str) -> GetOutputResult:
        """Return one output by id, or None if not found."""

    @abstractmethod
    def set_output_enabled(self, output_id: str, enabled: bool) -> ActionResult:
        """Enable or disable a single output."""

    @abstractmethod
    def set_selected_outputs(self, output_ids: list[str]) -> ActionResult:
        """Replace the selected output set."""

    @abstractmethod
    def set_output_volume(self, output_id: str, volume_percent: int) -> ActionResult:
        """Set one output's volume."""

    @abstractmethod
    def set_output_offset(self, output_id: str, offset_ms: int) -> ActionResult:
        """Set one output's timing offset."""

    @abstractmethod
    def update_output(
        self,
        output_id: str,
        *,
        enabled: Optional[bool] = None,
        volume_percent: Optional[int] = None,
        offset_ms: Optional[int] = None,
        mode: Optional[str] = None,
        include_tv: Optional[bool] = None,
        muted: Optional[bool] = None,
    ) -> ActionResult:
        """Update multiple fields on one output in a single backend request.

        mode should be a normalized backend mode string (e.g. OUTPUT_MODE_AUTO,
        OUTPUT_MODE_AIRPLAY1, OUTPUT_MODE_AIRPLAY2).  Backends that do not
        support mode must absorb an unsupported-mode condition internally:
        log at INFO and return ok=True rather than propagating a failure.

        include_tv chooses, for an Apple TV that leads its HomePods,
        whether the TV itself plays too.  Backends without the option ignore it.

        muted, when given, is applied before enabled, so a speaker switched on
        muted starts silent; volume_percent is then the level it returns to.
        """

    def set_output_hold(self, output_id: str, held: bool) -> ActionResult:
        """Hold a speaker that paused itself, so it is sent no audio, or end
        the hold, which restarts it at the live position. A backend that
        cannot hold a speaker refuses with not_holdable."""
        return ActionResult(ok=False, error="This player cannot hold a speaker", error_code="not_holdable")

    @abstractmethod
    def set_output_muted(self, output_id: str, muted: bool) -> ActionResult:
        """Silence a speaker, keeping its level, or end that. Its row then
        reads muted, with volume_percent the level it returns to."""

    @abstractmethod
    def submit_output_pin(self, output_id: str, pin: str, *, select: bool = False,
                          volume_percent: Optional[int] = None,
                          muted: Optional[bool] = None) -> ActionResult:
        """Submit an authorization PIN for an output. With *select*, the
        speaker is switched on once paired, at that level and mute, in one
        request."""

    @abstractmethod
    def play(self) -> ActionResult:
        """Start or resume playback if the backend supports it."""

    @abstractmethod
    def stop(self) -> ActionResult:
        """Stop playback."""

    @abstractmethod
    def ensure_pipe_source_ready(self) -> ActionResult:
        """Ensure the backend's pipe/FIFO source is available and usable."""

    @abstractmethod
    def refresh_runtime_state(self) -> ActionResult:
        """Re-apply selected runtime state after reconnect or restart."""

    @abstractmethod
    def request_library_update(self) -> ActionResult:
        """Request the backend to rescan or refresh its library state."""

    @abstractmethod
    def push_metadata(self, metadata: PlaybackMetadata) -> ActionResult:
        """Push metadata to active outputs if supported."""

    @abstractmethod
    def get_setting(self, key: str) -> SettingValueResult:
        """Read a normalized backend setting."""

    @abstractmethod
    def save_setting(self, key: str, value: Any) -> SaveSettingResult:
        """Save a normalized backend setting."""

    @abstractmethod
    def list_supported_settings(self) -> list[SettingDescriptor]:
        """Return normalized settings that this backend supports."""

    def event_channel_info(self) -> EventChannelInfo:
        """How this backend can push output changes right now.

        Concrete default: polling, nothing reachable. Backends with a push
        channel override it. It may make a request, so a caller keeps it off
        request threads.
        """
        return EventChannelInfo(kind="poll", reachable=False)

    def supports_live_offset(self) -> bool:
        """Whether set_output_offset()/update_output(offset_ms=...) takes
        effect on an already-selected output without a reconnect.

        Concrete default False: a backend must positively confirm live
        support (e.g. by probing its own capability advertisement) before a
        caller skips the "store now, apply on next enable/reconnect"
        fallback. This mirrors required_monitor_format()'s safe-default
        idiom above.
        """
        return False

    def required_monitor_format(self) -> Optional[str]:
        """Return the monitor pipe-input format this backend expects.

        One of:
          - ``"native"``     -- 48000 Hz / 32-bit / 2ch (autostream_monitor's
            default, no ``--compatible`` flag).
          - ``"compatible"`` -- 44100 Hz / 16-bit / 2ch (monitor started with
            ``--compatible``).
          - ``None``         -- unknown right now (e.g. the backend is
            unreachable). Callers MUST treat ``None`` as "take no
            enforcement action this pass", never as either concrete format.

        This is a concrete (non-abstract) method with a deliberate default
        of ``"compatible"``, not ``"native"``. That default is the safe
        answer for any backend that does not override it -- including
        third-party backends added after this contract existed (see
        docs/ADDING-AUDIO-BACKEND.md) and any adapter that has not been
        taught the native/compatible distinction. A compatible-mode
        monitor's 44.1kHz/16-bit wire format is what a fixed, un-configurable
        pipe input already expects (that is exactly the official OwnTone
        adapter's situation below), so it is universally consumable;
        defaulting to "native" instead would silently start feeding a
        48kHz/32-bit stream to a backend that never declared it could
        accept one. Backends that actually support/require the native
        format (e.g. a probed owntone-mini build with settable pipe-format
        keys) must override this method to say so.
        """
        return "compatible"


class PlayerBackendRegistry:
    """Simple registry for backend implementations."""

    def __init__(self) -> None:
        self._backend_classes: dict[str, type[PlayerBackend]] = {}

    def register(self, backend_cls: type[PlayerBackend]) -> None:
        backend_id = backend_cls.backend_id_cls()
        if not backend_id:
            raise ValueError("Backend class must implement backend_id_cls()")
        self._backend_classes[str(backend_id)] = backend_cls

    def backend_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._backend_classes.keys()))

    def create(self, backend_id: str, *args, **kwargs) -> PlayerBackend:
        try:
            backend_cls = self._backend_classes[backend_id]
        except KeyError as exc:
            raise KeyError(f"Unknown backend id: {backend_id}") from exc
        return backend_cls(*args, **kwargs)


REGISTRY = PlayerBackendRegistry()


def ensure_builtin_backends_registered() -> None:
    """Import built-in backend modules so they can self-register."""
    registered = set(REGISTRY.backend_ids())
    if BACKEND_OWNTONE in registered and BACKEND_OWNTONE_MINI in registered:
        return

    # Imported lazily to avoid circular imports during module initialization.
    try:
        import autostream_owntone
        import autostream_owntone_mini
    except ImportError:
        logging.exception("Failed to import built-in backend modules")
        return

    # These modules register themselves as a side effect of being imported
    # (REGISTRY.register(...) at module bottom), which only runs the first
    # time the module is imported. If something later clears REGISTRY (e.g.
    # a test fixture that snapshots/restores it), re-importing here is a
    # no-op because the module is already in sys.modules, leaving the
    # registry permanently empty. Re-register explicitly so this function
    # actually "ensures" registration rather than assuming import ran once.
    registered = set(REGISTRY.backend_ids())
    if BACKEND_OWNTONE not in registered:
        REGISTRY.register(autostream_owntone.OwnToneBackend)
    if BACKEND_OWNTONE_MINI not in registered:
        REGISTRY.register(autostream_owntone_mini.OwnToneMiniBackend)


def create_backend(backend_id: str, *args, **kwargs) -> PlayerBackend:
    """Create one registered backend instance by id."""
    ensure_builtin_backends_registered()
    return REGISTRY.create(backend_id, *args, **kwargs)


def detect_backend(
    base_url: str = "http://localhost:3689",
    *,
    timeout: float = 3.0,
    preferred_backend_ids: Optional[tuple[str, ...]] = None,
) -> tuple[Optional[PlayerBackend], tuple[DetectionResult, ...]]:
    """Detect the first registered backend that matches the current target.

    Probes backends in preferred_backend_ids order (defaulting to
    PREFERRED_DETECTION_ORDER), then any remaining registered backends not
    already in that list.
    """
    ensure_builtin_backends_registered()

    ordered_ids: list[str] = []
    seen: set[str] = set()
    for backend_id in preferred_backend_ids or PREFERRED_DETECTION_ORDER:
        if backend_id and backend_id not in seen:
            ordered_ids.append(backend_id)
            seen.add(backend_id)
    for backend_id in REGISTRY.backend_ids():
        if backend_id not in seen:
            ordered_ids.append(backend_id)
            seen.add(backend_id)

    logging.debug(
        "Playback backend detection start for %s: probe_order=%s timeout=%.1fs",
        base_url,
        ",".join(ordered_ids) or "-",
        timeout,
    )

    detections: list[DetectionResult] = []
    for backend_id in ordered_ids:
        logging.debug(
            "Playback backend detection probing %s for %s",
            backend_id,
            base_url,
        )
        backend = REGISTRY.create(backend_id, base_url=base_url, timeout=timeout)
        detection = backend.detect()
        detections.append(detection)
        logging.debug(
            "Playback backend detection result for %s on %s: matched=%s detail=%s",
            backend_id,
            base_url,
            detection.matched,
            detection.detail or "-",
        )
        if detection.matched:
            logging.debug(
                "Playback backend detection matched %s for %s",
                backend_id,
                base_url,
            )
            return backend, tuple(detections)

    logging.info("Playback backend detection found no match for %s", base_url)
    return None, tuple(detections)


# busy: a PIN sent while the player is still busy with that speaker; it was
# not taken, and may be sent again in a moment
_CONFLICT_CODES = ("reselect_required", "group_not_present", "not_holdable", "busy")


@dataclass(frozen=True)
class BackendError:
    """A refusal as owntone-mini names it in a JSON body: {"error": name,
    "field": name, "message": text}. Empty when the body names none."""

    name: str = ""
    field: str = ""
    message: str = ""

    @property
    def text(self) -> str:
        """One line for a detail: the name, the field in brackets and the
        message, as far as they are given; "" when nothing is."""
        head = f"{self.name} ({self.field})" if self.field else self.name
        return f"{head}: {self.message}" if head and self.message else head or self.message


def backend_error(payload: object) -> BackendError:
    """The error a JSON body names, or an empty BackendError."""
    if not isinstance(payload, dict):
        return BackendError()
    return BackendError(
        name=str(payload.get("error") or "").strip(),
        field=str(payload.get("field") or "").strip(),
        message=str(payload.get("message") or "").strip(),
    )


def _conflict_code(payload: object) -> str:
    """The conflict a 409 body names, or "" for a body that names none."""
    name = backend_error(payload).name
    return name if name in _CONFLICT_CODES else ""


class OwnToneHttpBackendBase(PlayerBackend, ABC):
    """Shared HTTP helpers for OwnTone-flavoured backends."""

    def __init__(self, base_url: str = "http://localhost:3689", *, timeout: float = 3.0) -> None:
        self._base_url = (base_url or "http://localhost:3689").rstrip("/")
        self._timeout = float(timeout)
        self._log = logging.getLogger(type(self).__name__)

    def _unsupported_action(self, action: str) -> ActionResult:
        return ActionResult(
            ok=False,
            error=f"{action} is not supported by the {self.backend_id} backend",
            error_code="unsupported",
        )

    def _normalize_output_info(self, output: dict[str, Any]) -> OutputInfo:
        out_id = str(output.get("id") or "").strip()
        name = str(output.get("name") or out_id or "Unknown Output").strip()
        try:
            volume = int(output.get("volume", 0))
        except Exception:
            volume = 0
        volume = max(0, min(100, volume))

        offset_ms: Optional[int]
        if "offset_ms" in output:
            try:
                offset_ms = int(output.get("offset_ms"))
            except Exception:
                offset_ms = None
        else:
            offset_ms = None

        extra_items: list[tuple[str, Any]] = []
        if "format" in output:
            extra_items.append(("format", output.get("format")))
        if "supported_formats" in output and isinstance(output.get("supported_formats"), list):
            extra_items.append(("supported_formats", tuple(output.get("supported_formats") or ())))

        return OutputInfo(
            id=out_id,
            name=name,
            type=str(output.get("type") or "").strip(),
            selected=bool(output.get("selected")),
            volume_percent=volume,
            offset_ms=offset_ms,
            has_password=bool(output.get("has_password")),
            requires_auth=bool(output.get("requires_auth")),
            needs_auth_key=bool(output.get("needs_auth_key")),
            pin_pending=bool(output.get("pin_pending", False)),
            available=True,
            current_mode=OUTPUT_MODE_AUTO,
            supported_modes=(OUTPUT_MODE_AUTO,),
            extra=tuple(extra_items),
        )

    def _url(self, path: str) -> str:
        return self._base_url + path

    def _get_json(
        self,
        path: str,
    ) -> tuple[Optional[dict[str, Any]], Optional[requests.Response], str]:
        try:
            resp = _session.get(self._url(path), timeout=self._timeout)
        except requests.Timeout as exc:
            return None, None, TimeoutDetail(str(exc))
        except requests.RequestException as exc:
            return None, None, str(exc)
        if not resp.content:
            return {}, resp, ""
        try:
            payload = resp.json()
        except ValueError:
            return None, resp, "Invalid JSON response"
        if isinstance(payload, dict):
            return payload, resp, ""
        return None, resp, "Unexpected JSON payload shape"

    def _put_json(
        self,
        path: str,
        payload: Optional[dict[str, Any]],
        *,
        success_statuses: tuple[int, ...],
    ) -> ActionResult:
        _payload, resp, err = self._put_json_for_response(path, payload, success_statuses=success_statuses)
        if resp is not None and resp.status_code not in success_statuses:
            return ActionResult(
                ok=False,
                error=f"Backend returned HTTP {resp.status_code}",
                error_code="http_error",
                detail=backend_error(_payload).text or (resp.text or "").strip() or err,
            )
        if err:
            return ActionResult(ok=False, error="Backend request failed", error_code=failure_code(err), detail=err)
        return ActionResult(ok=True)

    def _put_json_for_response(
        self,
        path: str,
        payload: Optional[dict[str, Any]],
        *,
        success_statuses: tuple[int, ...],
    ) -> tuple[Optional[dict[str, Any]], Optional[requests.Response], str]:
        try:
            if payload is None:
                resp = _session.put(self._url(path), timeout=self._timeout)
            else:
                resp = _session.put(self._url(path), json=payload, timeout=self._timeout)
        except requests.Timeout as exc:
            return None, None, TimeoutDetail(str(exc))
        except requests.RequestException as exc:
            return None, None, str(exc)

        if not resp.content:
            if resp.status_code in success_statuses:
                return {}, resp, ""
            return None, resp, f"Unexpected HTTP {resp.status_code} with empty response body"

        try:
            result_payload = resp.json()
        except ValueError:
            if resp.status_code in success_statuses:
                return None, resp, "Invalid JSON response"
            return None, resp, ""
        if isinstance(result_payload, dict):
            return result_payload, resp, ""
        if resp.status_code in success_statuses:
            return None, resp, "Unexpected JSON payload shape"
        return None, resp, ""

    def _refused_enable_result(
        self,
        out_id: str,
        body: Optional[dict[str, Any]],
        resp: requests.Response,
    ) -> ActionResult:
        """Say why a 400 refused an enable.

        A body that names the reason is believed: rejected is a start the
        player could not make, invalid_value a request it would not take,
        pin_required a PIN request. Otherwise the output's own row decides:
        only a speaker that says it needs pairing is asking for a PIN.
        """
        err = backend_error(body)
        detail = err.text or (resp.text or "").strip()
        if err.name == "invalid_value":
            return ActionResult(
                ok=False,
                error="Backend refused the request",
                error_code="invalid_value",
                detail=detail,
            )
        if err.name == "pin_required":
            reason = "pin_required"
        elif err.name in ("rejected", "start_failed"):
            reason = "start_failed"
        else:
            row = self.get_output(out_id)
            needs_pin = bool(
                row.ok and row.output is not None
                and (row.output.needs_auth_key or row.output.requires_auth)
            )
            reason = "pin_required" if needs_pin else "start_failed"
        if reason == "pin_required":
            return ActionResult(
                ok=False,
                error="Output requires PIN authorization",
                error_code="pin_required",
                detail=detail,
            )
        return ActionResult(
            ok=False,
            error="Output failed to start",
            error_code="start_failed",
            detail=detail,
        )

    def _put_output_fields(
        self,
        output_id: str,
        payload: dict[str, Any],
        *,
        allow_pin_invalid: bool = False,
        allow_pin_required: bool = False,
    ) -> ActionResult:
        if allow_pin_invalid and allow_pin_required:
            raise ValueError("allow_pin_invalid and allow_pin_required cannot both be True")

        out_id = str(output_id or "").strip()
        if not out_id:
            return ActionResult(ok=False, error="Missing output id", error_code="missing_output_id")

        response_payload, resp, err = self._put_json_for_response(
            f"/api/outputs/{out_id}",
            payload,
            success_statuses=(204,),
        )
        if resp is not None and resp.status_code == 400:
            if allow_pin_invalid:
                return ActionResult(
                    ok=False,
                    error="PIN was rejected",
                    error_code="pin_invalid",
                    detail=(resp.text or "").strip(),
                )
            if allow_pin_required:
                return self._refused_enable_result(out_id, response_payload, resp)
        if resp is not None and resp.status_code == 409:
            conflict = _conflict_code(response_payload)
            if conflict:
                return ActionResult(
                    ok=False,
                    error=f"Backend refused the change: {conflict}",
                    error_code=conflict,
                    detail=backend_error(response_payload).text or (resp.text or "").strip(),
                )
        if resp is not None and resp.status_code == 503:
            refusal = backend_error(response_payload)
            if refusal.name == "encoder_capacity" or "encoder_capacity" in (resp.text or ""):
                return ActionResult(
                    ok=False,
                    error="Output declined: appliance CPU cannot encode another stream",
                    error_code="encoder_capacity",
                    detail=refusal.text or (resp.text or "").strip(),
                )
            if refusal.name == "player_unresponsive":
                return ActionResult(
                    ok=False,
                    error="The player did not take the request",
                    error_code="player_unresponsive",
                    detail=refusal.text,
                )
        if resp is not None and resp.status_code != 204:
            return ActionResult(
                ok=False,
                error=f"Backend returned HTTP {resp.status_code}",
                error_code="http_error",
                detail=backend_error(response_payload).text or (resp.text or "").strip() or err,
            )
        if err:
            return ActionResult(ok=False, error="Backend request failed", error_code=failure_code(err), detail=err)
        if resp is None:
            return ActionResult(ok=False, error="No backend response", error_code="no_response")
        return ActionResult(ok=True)
