"""webui/dial/management.py

Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.

HTTP handler functions for all dial management endpoints. Dial authorisation is
written by the appliance state module; the routes here submit it as intents.

All host-side proxy handlers normalize responses for the main autostream NGINX
boundary (see docs/API-ERROR-CONTRACT.md). Statuses 404/502/503/504 cannot be
used as browser transport status because NGINX intercepts them; they are tunneled
through HTTP 200 with error_status carrying the semantic code.

Host error contract:
  - dial UUID absent from live registry -> transport 200, error: dial_offline, error_status: 404
  - connection refused / network failure / socket timeout -> transport 200, error: dial_unreachable, error_status: 502
  - target body not valid JSON / non-object JSON / oversized body -> transport 200, error: dial_bad_response, error_status: 502
  - target 3xx -> rejected before JSON pass-through as dial_bad_response (error_status: 502)
  - target 404/502/503/504 -> tunneled through transport 200 with error_status
  - target 400/403/429/500 -> passed through natively (not intercepted by NGINX)
"""
from __future__ import annotations

import http.client
import json as _json
import logging

from autostream_dials import get_dial_sighting
from autostream_intents import Intent, submit
from autostream_state import Origin
from webui.common import _NGINX_INTERCEPTED_STATUSES
from webui import common

_PROXY_TIMEOUT = 4  # seconds — short; dial is on the same LAN

# Starting an update is synchronous on the dial (it schedules the update unit
# before answering), which can take over 10 s on a Pi Zero.
_UPDATE_START_TIMEOUT = 20

# Maximum target-response body size. A body of exactly 65,536 bytes is accepted;
# 65,537 bytes is rejected as dial_bad_response before JSON parsing.
_MAX_PROXY_RESPONSE_BYTES = 64 * 1024  # 65,536

# Maximum size for a binary proxy response (e.g. a screenshot) — a
# 640x480 PNG of the panel is well under this.
_MAX_PROXY_IMAGE_BYTES = 2 * 1024 * 1024

# Default error identifiers for tunneled target statuses.
_TARGET_STATUS_ERRORS: dict[int, str] = {
    404: "not_found",
    502: "dial_bad_response",
    503: "dial_unavailable",
    504: "dial_timeout",
}


class _BadTargetResponse(Exception):
    """Raised inside _proxy_call when the target body must be rejected."""


# ---------------------------------------------------------------------------
# Proxy helper
# ---------------------------------------------------------------------------

def _proxy_call(method: str, ip: str, port: int, path: str,
                body: bytes | None = None,
                timeout: float = _PROXY_TIMEOUT) -> tuple[int, dict]:
    """Send HTTP request to a dial and return (target_status, parsed_json_object).

    Raises:
      ConnectionError (or subclass) on network failure.
      _BadTargetResponse if the body is oversized, is a redirect (3xx), is not
        valid JSON, or the JSON root is not an object.
    """
    conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    headers = {"Content-Type": "application/json"} if body else {}
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        target_status = resp.status

        # Read with an overflow sentinel byte so we can detect 65,537 bytes
        # without buffering the entire oversized body.
        raw = resp.read(_MAX_PROXY_RESPONSE_BYTES + 1)

        if len(raw) > _MAX_PROXY_RESPONSE_BYTES:
            raise _BadTargetResponse("target response exceeded size limit")

        # Reject redirects before JSON parsing — no dial endpoint legitimately
        # redirects, and a redirect body that happens to be valid JSON must not
        # be passed through to the browser.
        if 300 <= target_status <= 399:
            raise _BadTargetResponse(f"target returned redirect {target_status}")

        try:
            parsed = _json.loads(raw)
        except Exception:
            raise _BadTargetResponse("target body is not valid JSON")

        if not isinstance(parsed, dict):
            raise _BadTargetResponse("target body JSON root is not an object")

        return target_status, parsed
    finally:
        conn.close()


def _get_sighting_or_error(handler, uuid: str):
    """Return DialSighting for uuid, or send a tunneled 404 and return None."""
    sighting = get_dial_sighting(uuid)
    if sighting is None:
        common.send_browser_api_error(handler, 404, "dial_offline", retryable=True)
    return sighting


def _normalize_target_response(
    handler,
    target_status: int,
    data: dict,
) -> None:
    """Send the final browser-facing response after a successful _proxy_call().

    Non-intercepted target statuses (400/403/429/500) pass through natively.
    Intercepted statuses (404/502/503/504) are tunneled through HTTP 200 with
    error_status; safe object fields from the target body are preserved.
    """
    if target_status not in _NGINX_INTERCEPTED_STATUSES:
        # Native pass-through — NGINX will not intercept this status.
        common.send_json(handler, target_status, data)
        return

    # Tunnel the intercepted status.  Use the target's stable error identifier
    # if it provided one; otherwise fall back to a safe default for this status.
    error_id = data.get("error") if isinstance(data.get("error"), str) and data["error"] else None
    if not error_id:
        error_id = _TARGET_STATUS_ERRORS.get(target_status, "dial_bad_response")

    # Build normalized body, then merge safe endpoint-specific fields.
    # The caller cannot override ok, error, or error_status via the target body.
    retryable_field: dict = {}
    if target_status in (502, 503, 504):
        retryable_field = {"retryable": True}
    elif target_status == 404:
        # For 404, preserve a target-provided retryable if present.
        if "retryable" in data:
            retryable_field = {"retryable": data["retryable"]}

    payload: dict = {"ok": False, "error": error_id, "error_status": target_status}
    payload.update(retryable_field)

    # Merge safe target fields (anything that is not a reserved key).
    reserved = {"ok", "error", "error_status", "retryable"}
    for k, v in data.items():
        if k not in reserved:
            payload[k] = v

    common.send_json(handler, 200, payload)


def _proxy_get(handler, uuid: str, dial_path: str) -> None:
    sighting = _get_sighting_or_error(handler, uuid)
    if sighting is None:
        return
    try:
        target_status, data = _proxy_call("GET", sighting.ip, sighting.port, dial_path)
    except OSError as e:
        logging.debug("dial proxy GET %s: %s", dial_path, e)
        common.send_browser_api_error(handler, 502, "dial_unreachable", retryable=True)
        return
    except _BadTargetResponse as e:
        logging.debug("dial proxy GET %s bad response: %s", dial_path, e)
        common.send_browser_api_error(handler, 502, "dial_bad_response", retryable=True)
        return
    _normalize_target_response(handler, target_status, data)


def _proxy_post(handler, uuid: str, dial_path: str, body_dict,
                timeout: float = _PROXY_TIMEOUT) -> None:
    sighting = _get_sighting_or_error(handler, uuid)
    if sighting is None:
        return
    body_bytes = _json.dumps(body_dict).encode() if body_dict is not None else None
    try:
        target_status, data = _proxy_call("POST", sighting.ip, sighting.port,
                                          dial_path, body=body_bytes, timeout=timeout)
    except OSError as e:
        logging.debug("dial proxy POST %s: %s", dial_path, e)
        common.send_browser_api_error(handler, 502, "dial_unreachable", retryable=True)
        return
    except _BadTargetResponse as e:
        logging.debug("dial proxy POST %s bad response: %s", dial_path, e)
        common.send_browser_api_error(handler, 502, "dial_bad_response", retryable=True)
        return
    _normalize_target_response(handler, target_status, data)


def _proxy_get_bytes(handler, uuid: str, dial_path: str, *, accept_type: str) -> None:
    """Proxy a binary GET to the dial: the body is streamed back with the
    dial's content type when it is *accept_type*; the dial's JSON error
    replies (and every transport failure) are normalized exactly as
    _proxy_get() normalizes them, so the browser sees the same error
    contract for an image as for a settings call."""
    sighting = _get_sighting_or_error(handler, uuid)
    if sighting is None:
        return
    conn = http.client.HTTPConnection(sighting.ip, sighting.port, timeout=_PROXY_TIMEOUT)
    try:
        conn.request("GET", dial_path)
        resp = conn.getresponse()
        status = resp.status
        content_type = (resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        raw = resp.read(_MAX_PROXY_IMAGE_BYTES + 1)
    except OSError as e:
        logging.debug("dial proxy GET %s: %s", dial_path, e)
        common.send_browser_api_error(handler, 502, "dial_unreachable", retryable=True)
        return
    finally:
        conn.close()
    if len(raw) > _MAX_PROXY_IMAGE_BYTES or 300 <= status <= 399:
        common.send_browser_api_error(handler, 502, "dial_bad_response", retryable=True)
        return
    if status == 200 and content_type == accept_type:
        common.send_bytes(handler, 200, accept_type, raw, extra_headers={"Cache-Control": "no-store"})
        return
    if content_type == "application/json":
        try:
            data = _json.loads(raw)
        except Exception:
            data = None
        if isinstance(data, dict):
            _normalize_target_response(handler, status, data)
            return
    common.send_browser_api_error(handler, 502, "dial_bad_response", retryable=True)


# ---------------------------------------------------------------------------
# Management dispatcher (session + CSRF required)
# ---------------------------------------------------------------------------

def dispatch_dial_management_post(handler, path: str, json_obj) -> None:
    body = json_obj if isinstance(json_obj, dict) else {}
    if path == "/api/dial/authorize":
        handle_dial_authorize_post(handler, body)
    elif path == "/api/dial/revoke":
        handle_dial_revoke_post(handler, body)
    elif path == "/api/dial/configure":
        handle_dial_configure_post(handler, body)
    elif path == "/api/dial/pin_recovery/complete":
        handle_dial_pin_recovery_complete_post(handler, body)
    elif path == "/api/dial/recovery/arm":
        handle_dial_recovery_arm_post(handler, body)
    elif path == "/api/dial/recovery/disarm":
        handle_dial_recovery_disarm_post(handler, body)
    else:
        # Known dispatcher, unknown management path — tunnel the semantic 404
        # so it survives NGINX interception on the browser boundary.
        common.send_browser_api_error(handler, 404, "not_found")


# ---------------------------------------------------------------------------
# Authorize / revoke
# ---------------------------------------------------------------------------

def handle_dial_authorize_post(handler, json_obj: dict) -> None:
    uuid = json_obj.get("uuid", "")
    name = json_obj.get("name", "")
    if not isinstance(uuid, str) or not uuid:
        common.send_json(handler, 400, {"ok": False, "error": "missing_uuid"})
        return
    if not isinstance(name, str) or not name:
        common.send_json(handler, 400, {"ok": False, "error": "missing_name"})
        return
    reply = submit(Intent("dials.authorize", {"uuid": uuid, "name": name},
                          Origin.USER, "webui"))
    _send_auth_reply(handler, reply)


def handle_dial_revoke_post(handler, json_obj: dict) -> None:
    uuid = json_obj.get("uuid", "")
    if not isinstance(uuid, str) or not uuid:
        common.send_json(handler, 400, {"ok": False, "error": "missing_uuid"})
        return
    reply = submit(Intent("dials.revoke", {"uuid": uuid}, Origin.USER, "webui"))
    _send_auth_reply(handler, reply)


def _send_auth_reply(handler, reply) -> None:
    if reply.ok:
        common.send_json(handler, 200, {"ok": True})
    elif reply.error == "invalid_name":
        common.send_json(handler, 400, {"ok": False, "error": "invalid_name"})
    else:
        common.send_json(handler, 500, {"ok": False, "error": reply.error or "internal_error"})


# ---------------------------------------------------------------------------
# Configure (proxy to dial's /configure endpoint)
# ---------------------------------------------------------------------------

def handle_dial_configure_post(handler, json_obj: dict) -> None:
    uuid = json_obj.get("uuid", "")
    if not isinstance(uuid, str) or not uuid:
        common.send_json(handler, 400, {"ok": False, "error": "missing_uuid"})
        return
    body = {k: v for k, v in json_obj.items() if k != "uuid"}
    _proxy_post(handler, uuid, "/configure", body)


def handle_dial_pin_recovery_complete_post(handler, json_obj: dict) -> None:
    uuid = json_obj.get("uuid", "")
    if not isinstance(uuid, str) or not uuid:
        common.send_json(handler, 400, {"ok": False, "error": "missing_uuid"})
        return
    body = {k: v for k, v in json_obj.items() if k != "uuid"}
    _proxy_post(handler, uuid, "/configure", body)


def handle_dial_recovery_arm_post(handler, json_obj: dict) -> None:
    uuid = json_obj.get("uuid", "")
    if not isinstance(uuid, str) or not uuid:
        common.send_json(handler, 400, {"ok": False, "error": "missing_uuid"})
        return
    _proxy_post(handler, uuid, "/recovery/arm", None)


def handle_dial_recovery_disarm_post(handler, json_obj: dict) -> None:
    uuid = json_obj.get("uuid", "")
    if not isinstance(uuid, str) or not uuid:
        common.send_json(handler, 400, {"ok": False, "error": "missing_uuid"})
        return
    _proxy_post(handler, uuid, "/recovery/disarm", None)


def handle_dial_configure_get(handler, uuid: str) -> None:
    _proxy_get(handler, uuid, "/configure")


def handle_dial_pin_recovery_status(handler, uuid: str) -> None:
    _proxy_get(handler, uuid, "/recovery_status")


# ---------------------------------------------------------------------------
# Update (proxy to dial's /update endpoint)
# ---------------------------------------------------------------------------

def handle_dial_update_post(handler, uuid: str, json_obj=None) -> None:
    """Start the dial's update. The dial's PIN, when the browser sent one, is
    the only field forwarded; a dial with no PIN set takes the request bare."""
    pin = json_obj.get("current_pin") if isinstance(json_obj, dict) else None
    _proxy_post(handler, uuid, "/update", {"current_pin": pin} if isinstance(pin, str) and pin else None,
                timeout=_UPDATE_START_TIMEOUT)


def handle_dial_update_status(handler, uuid: str) -> None:
    _proxy_get(handler, uuid, "/update/status")


# ---------------------------------------------------------------------------
# Screen settings (proxy to dial's /screen/settings endpoint)
# ---------------------------------------------------------------------------

def handle_dial_screen_settings_get(handler, uuid: str) -> None:
    _proxy_get(handler, uuid, "/screen/settings")


def handle_dial_screen_settings_post(handler, json_obj: dict) -> None:
    uuid = json_obj.get("uuid", "")
    if not isinstance(uuid, str) or not uuid:
        common.send_json(handler, 400, {"ok": False, "error": "missing_uuid"})
        return
    body = {k: v for k, v in json_obj.items() if k != "uuid"}
    _proxy_post(handler, uuid, "/screen/settings", body)


# ---------------------------------------------------------------------------
# Screen image (proxy to dial's /screen/image endpoint)
# ---------------------------------------------------------------------------

def handle_dial_screen_image_get(handler, uuid: str) -> None:
    _proxy_get_bytes(handler, uuid, "/screen/image", accept_type="image/png")


# ---------------------------------------------------------------------------
# SD card health (proxy to the dial's /sdcard-health endpoint)
# ---------------------------------------------------------------------------

def handle_dial_sdcard_health_get(handler, uuid: str) -> None:
    _proxy_get(handler, uuid, "/sdcard-health")


def handle_dial_sdcard_health_post(handler, json_obj: dict) -> None:
    uuid = json_obj.get("uuid", "")
    if not isinstance(uuid, str) or not uuid:
        common.send_json(handler, 400, {"ok": False, "error": "missing_uuid"})
        return
    body = {k: v for k, v in json_obj.items() if k != "uuid"}
    _proxy_post(handler, uuid, "/sdcard-health", body)


# -----------------------------------------------------------------------------
# Route-table adapters
# -----------------------------------------------------------------------------



def _route_post_dial_management(handler, state, body_str):
    dispatch_dial_management_post(handler, handler._normalized_path(), common._route_post_json_obj(handler))


def _route_post_dial_update(handler, state, body_str):
    path = handler._normalized_path()
    dial_id = path.rsplit("/", 1)[-1]
    if not dial_id:
        handler.send_error(404, "Not found")
        return
    handle_dial_update_post(handler, dial_id, common._route_post_json_obj(handler))


def _route_post_dial_screen_settings(handler, state, body_str):
    json_obj = common._route_post_json_obj(handler)
    handle_dial_screen_settings_post(handler, json_obj if isinstance(json_obj, dict) else {})


def _route_post_dial_sdcard_health(handler, state, body_str):
    json_obj = common._route_post_json_obj(handler)
    handle_dial_sdcard_health_post(handler, json_obj if isinstance(json_obj, dict) else {})


def _route_get_dial_configure(handler, state):
    handle_dial_configure_get(handler, handler._normalized_path().rsplit("/", 1)[-1])


def _route_get_dial_pin_recovery_status(handler, state):
    handle_dial_pin_recovery_status(handler, handler._normalized_path().rsplit("/", 1)[-1])


def _route_get_dial_update_status(handler, state):
    handle_dial_update_status(handler, handler._normalized_path().rsplit("/", 1)[-1])


def _route_get_dial_screen_settings(handler, state):
    handle_dial_screen_settings_get(handler, handler._normalized_path().rsplit("/", 1)[-1])


def _route_get_dial_screen_image(handler, state):
    handle_dial_screen_image_get(handler, handler._normalized_path().rsplit("/", 1)[-1])


def _route_get_dial_sdcard_health(handler, state):
    handle_dial_sdcard_health_get(handler, handler._normalized_path().rsplit("/", 1)[-1])

