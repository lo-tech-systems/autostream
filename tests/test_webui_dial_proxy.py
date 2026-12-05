"""Dial proxy and handler tests.

Covers: _proxy_call() connection closure and bounded read, dial-offline tunneling,
502 on OSError / invalid JSON / oversized body / 3xx target, target-status
normalization, non-intercepted pass-through, authorize / revoke / management
dispatcher, and the complete GET + POST proxy contract.
"""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).parent.parent
_core = str(REPO_ROOT / "core")
if _core not in sys.path:
    sys.path.insert(0, _core)

from webui.dial.management import handle_dial_sdcard_health_post
from webui.dial.management import handle_dial_sdcard_health_get
from webui.dial.management import handle_dial_screen_image_get
from webui.dial.management import handle_dial_screen_settings_post
from webui.dial.management import handle_dial_screen_settings_get
from webui.dial.management import handle_dial_configure_get
from webui.dial.management import handle_dial_recovery_disarm_post
from webui.dial.management import handle_dial_recovery_arm_post
from webui.dial.management import handle_dial_configure_post
from webui.dial.management import handle_dial_revoke_post
from webui.dial.management import handle_dial_authorize_post
from webui.dial.management import dispatch_dial_management_post
from webui.dial.management import _proxy_get_bytes
from webui.dial.management import _proxy_post
from webui.dial.management import _proxy_get
from webui.dial.management import _proxy_call
from webui.dial.management import _BadTargetResponse
from webui.dial.management import _MAX_PROXY_IMAGE_BYTES
from webui.dial.management import _MAX_PROXY_RESPONSE_BYTES


# ---------------------------------------------------------------------------
# Mock builder helpers
# ---------------------------------------------------------------------------

def _make_conn_mock(resp_status=200, resp_body=b'{"ok":true}',
                    request_exc=None, getresponse_exc=None, read_exc=None):
    """Build a mock HTTPConnection with configurable failure points."""
    conn = MagicMock()
    if request_exc:
        conn.request.side_effect = request_exc
    else:
        resp = MagicMock()
        resp.status = resp_status
        if read_exc:
            resp.read.side_effect = read_exc
        else:
            resp.read.return_value = resp_body
        if getresponse_exc:
            conn.getresponse.side_effect = getresponse_exc
        else:
            conn.getresponse.return_value = resp
    return conn


def _conn_success(body: bytes = b'{"ok":true}', status: int = 200):
    conn = MagicMock()
    resp = MagicMock()
    resp.status = status
    resp.read.return_value = body
    conn.getresponse.return_value = resp
    return conn


def _conn_bytes(body: bytes, status: int = 200, content_type: str = "image/png"):
    """A mock HTTPConnection whose response also answers getheader(), for
    _proxy_get_bytes() (which reads Content-Type off the response)."""
    conn = MagicMock()
    resp = MagicMock()
    resp.status = status
    resp.getheader.return_value = content_type
    resp.read.return_value = body
    conn.getresponse.return_value = resp
    return conn


def _capture_sent(fn, *args, **kwargs) -> list[tuple[int, dict]]:
    """Call fn(*args, **kwargs), capturing every send_json / send_browser_api_error call."""
    sent = []

    def fake_send_json(handler, code, data):
        sent.append((code, dict(data)))

    with patch("webui.common.send_json", side_effect=fake_send_json), \
         patch("webui.common.send_json", side_effect=fake_send_json):
        fn(*args, **kwargs)

    return sent


def _capture_sent_bytes(fn, *args, **kwargs) -> list:
    """Like _capture_sent(), but for a handler that may answer through
    either send_json/send_browser_api_error (JSON error path) or
    send_bytes (binary success path). Each captured item is either
    ('json', code, dict) or ('bytes', code, content_type, body, extra_headers)."""
    sent: list = []

    def fake_send_json(handler, code, data):
        sent.append(("json", code, dict(data)))

    def fake_send_bytes(handler, code, content_type, body, extra_headers=None):
        sent.append(("bytes", code, content_type, body, dict(extra_headers or {})))

    with patch("webui.common.send_json", side_effect=fake_send_json), \
         patch("webui.common.send_json", side_effect=fake_send_json), \
         patch("webui.common.send_bytes", side_effect=fake_send_bytes):
        fn(*args, **kwargs)

    return sent


# ---------------------------------------------------------------------------
# _proxy_call: connection closure
# ---------------------------------------------------------------------------

class TestProxyCallConnectionClosure:
    def _call(self, conn_mock, **kwargs):
        with patch("webui.dial.management.http.client.HTTPConnection",
                   return_value=conn_mock):
            try:
                return _proxy_call("GET", "10.0.0.1", 7000, "/configure", **kwargs)
            except Exception:
                pass
        return None

    def test_success_closes_connection(self):
        conn = _make_conn_mock(resp_status=200, resp_body=b'{"ok":true}')
        result = self._call(conn)
        assert result == (200, {"ok": True})
        conn.close.assert_called_once()

    def test_non_200_status_closes_connection(self):
        conn = _make_conn_mock(resp_status=403, resp_body=b'{"ok":false}')
        result = self._call(conn)
        assert result == (403, {"ok": False})
        conn.close.assert_called_once()

    def test_request_oserror_closes_connection(self):
        conn = _make_conn_mock(request_exc=OSError("refused"))
        with pytest.raises(OSError):
            with patch("webui.dial.management.http.client.HTTPConnection",
                       return_value=conn):
                _proxy_call("GET", "10.0.0.1", 7000, "/configure")
        conn.close.assert_called_once()

    def test_getresponse_oserror_closes_connection(self):
        conn = _make_conn_mock(getresponse_exc=OSError("timeout"))
        with pytest.raises(OSError):
            with patch("webui.dial.management.http.client.HTTPConnection",
                       return_value=conn):
                _proxy_call("GET", "10.0.0.1", 7000, "/configure")
        conn.close.assert_called_once()

    def test_read_oserror_closes_connection(self):
        conn = _make_conn_mock(read_exc=OSError("broken pipe"))
        with pytest.raises(OSError):
            with patch("webui.dial.management.http.client.HTTPConnection",
                       return_value=conn):
                _proxy_call("GET", "10.0.0.1", 7000, "/configure")
        conn.close.assert_called_once()

    def test_invalid_json_raises_bad_target_response_and_closes_connection(self):
        conn = _make_conn_mock(resp_body=b"not-json")
        with pytest.raises(_BadTargetResponse):
            with patch("webui.dial.management.http.client.HTTPConnection",
                       return_value=conn):
                _proxy_call("GET", "10.0.0.1", 7000, "/configure")
        conn.close.assert_called_once()

    def test_post_with_body_closes_connection(self):
        conn = _make_conn_mock(resp_status=200, resp_body=b'{"ok":true}')
        result = self._call(conn, body=b'{"foo":1}')
        assert result == (200, {"ok": True})
        conn.close.assert_called_once()
        _, call_kwargs = conn.request.call_args
        assert call_kwargs.get("headers", {}).get("Content-Type") == "application/json"


# ---------------------------------------------------------------------------
# _proxy_call: bounded read and 3xx rejection
# ---------------------------------------------------------------------------

class TestProxyCallBoundedRead:
    def _call_raw(self, conn_mock):
        with patch("webui.dial.management.http.client.HTTPConnection",
                   return_value=conn_mock):
            return _proxy_call("GET", "10.0.0.1", 7000, "/configure")

    def test_exactly_max_bytes_is_accepted(self):
        # Build a 65,536-byte valid JSON object
        # Use a string value padded to hit exactly 65,536 bytes total.
        key = "x"
        # '{"x":"' + padding + '"}' — calculate exact padding
        prefix = b'{"x":"'
        suffix = b'"}'
        pad_len = _MAX_PROXY_RESPONSE_BYTES - len(prefix) - len(suffix)
        body = prefix + (b"a" * pad_len) + suffix
        assert len(body) == _MAX_PROXY_RESPONSE_BYTES
        conn = _make_conn_mock(resp_status=200, resp_body=body)
        status, data = self._call_raw(conn)
        assert status == 200
        assert "x" in data

    def test_one_over_max_bytes_raises_bad_target_response(self):
        body = b'{"x":"' + b"a" * (_MAX_PROXY_RESPONSE_BYTES + 10) + b'"}'
        conn = _make_conn_mock(resp_status=200, resp_body=body)
        with pytest.raises(_BadTargetResponse):
            with patch("webui.dial.management.http.client.HTTPConnection",
                       return_value=conn):
                _proxy_call("GET", "10.0.0.1", 7000, "/configure")

    def test_3xx_with_html_body_raises_bad_target_response(self):
        conn = _make_conn_mock(resp_status=301, resp_body=b"<html>redirect</html>")
        with pytest.raises(_BadTargetResponse):
            with patch("webui.dial.management.http.client.HTTPConnection",
                       return_value=conn):
                _proxy_call("GET", "10.0.0.1", 7000, "/configure")

    def test_3xx_with_valid_json_body_raises_bad_target_response(self):
        # Even a valid JSON body in a redirect must be rejected before parsing.
        conn = _make_conn_mock(resp_status=302, resp_body=b'{"ok":true}')
        with pytest.raises(_BadTargetResponse):
            with patch("webui.dial.management.http.client.HTTPConnection",
                       return_value=conn):
                _proxy_call("GET", "10.0.0.1", 7000, "/configure")

    def test_non_object_json_root_raises_bad_target_response(self):
        conn = _make_conn_mock(resp_status=200, resp_body=b'[1,2,3]')
        with pytest.raises(_BadTargetResponse):
            with patch("webui.dial.management.http.client.HTTPConnection",
                       return_value=conn):
                _proxy_call("GET", "10.0.0.1", 7000, "/configure")

    def test_json_string_root_raises_bad_target_response(self):
        conn = _make_conn_mock(resp_status=200, resp_body=b'"hello"')
        with pytest.raises(_BadTargetResponse):
            with patch("webui.dial.management.http.client.HTTPConnection",
                       return_value=conn):
                _proxy_call("GET", "10.0.0.1", 7000, "/configure")


# ---------------------------------------------------------------------------
# _proxy_get: full browser-facing contract
# ---------------------------------------------------------------------------

class TestProxyGetContracts:
    def _call_proxy_get(self, uuid: str, conn_mock=None, dial_path="/configure") -> list:
        def run():
            if conn_mock is not None:
                with patch("webui.dial.management.http.client.HTTPConnection",
                           return_value=conn_mock):
                    _proxy_get(MagicMock(), uuid, dial_path)
            else:
                _proxy_get(MagicMock(), uuid, dial_path)

        return _capture_sent(run)

    # 1. unknown registry UUID → transport 200, dial_offline, error_status 404, retryable
    def test_dial_offline_tunneled_200(self):
        with patch("webui.dial.management.get_dial_sighting", return_value=None):
            sent = self._call_proxy_get("unknown-uuid")
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_offline"
        assert data["error_status"] == 404
        assert data["retryable"] is True

    # 2. connection refusal → transport 200, dial_unreachable, error_status 502
    def test_oserror_tunneled_502_unreachable(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = MagicMock()
        conn.request.side_effect = OSError("refused")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_unreachable"
        assert data["error_status"] == 502

    # 3. socket timeout follows same contract
    def test_timeout_tunneled_502_unreachable(self):
        import socket
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = MagicMock()
        conn.request.side_effect = socket.timeout("timed out")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_unreachable"
        assert data["error_status"] == 502

    # 4. malformed JSON → transport 200, dial_bad_response, error_status 502
    def test_invalid_json_tunneled_502_bad_response(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b"not-json")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_bad_response"
        assert data["error_status"] == 502

    # 5. non-object JSON is rejected as dial_bad_response
    def test_non_object_json_tunneled_502_bad_response(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'[1,2,3]')
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_bad_response"
        assert data["error_status"] == 502

    # 6a. exactly 65,536 byte body accepted if otherwise valid
    def test_max_body_size_accepted(self):
        prefix = b'{"x":"'
        suffix = b'"}'
        pad = _MAX_PROXY_RESPONSE_BYTES - len(prefix) - len(suffix)
        body = prefix + b"a" * pad + suffix
        assert len(body) == _MAX_PROXY_RESPONSE_BYTES
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=body)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data.get("ok") is not False or "error_status" not in data  # success path

    # 6b. 65,537 byte body rejected as dial_bad_response
    def test_overflow_body_tunneled_502_bad_response(self):
        body = b'{"x":"' + b"a" * (_MAX_PROXY_RESPONSE_BYTES + 10) + b'"}'
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=body)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_bad_response"
        assert data["error_status"] == 502

    # 7. target 400 passes through as native 400
    def test_target_400_passes_through_natively(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false,"error":"bad_input"}', status=400)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 400
        assert "error_status" not in data

    # 8. target 403 passes through as native 403
    def test_target_403_passes_through_natively(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false,"error":"wrong_pin"}', status=403)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 403
        assert "error_status" not in data

    # 9. target 404 {"active": false} → transport 200, error_status 404, error: not_found, active retained
    def test_target_404_with_active_false_tunneled_with_field_preserved(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"active":false}', status=404)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn, dial_path="/recovery_status")
        code, data = sent[0]
        assert code == 200
        assert data["error_status"] == 404
        assert data["error"] == "not_found"
        assert data["active"] is False
        assert data["ok"] is False

    # 10. target 429 passes through as native 429
    def test_target_429_passes_through_natively(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false,"error":"too_many_attempts"}', status=429)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 429
        assert "error_status" not in data

    # 11. target 500 passes through as native 500
    def test_target_500_passes_through_natively(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false,"error":"save_failed"}', status=500)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 500
        assert "error_status" not in data

    # 12a. GET target 502 → transport 200, error_status 502
    def test_get_target_502_tunneled(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false,"error":"upstream_error"}', status=502)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error_status"] == 502

    # 12b. GET target 503 → transport 200, error_status 503
    def test_get_target_503_tunneled(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false}', status=503)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error_status"] == 503
        assert data["error"] == "dial_unavailable"

    # 12c. GET target 504 → transport 200, error_status 504
    def test_get_target_504_tunneled(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false}', status=504)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error_status"] == 504
        assert data["error"] == "dial_timeout"

    # 13. target-provided error_status cannot spoof the normalized value
    def test_target_error_status_cannot_spoof(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false,"error_status":200}', status=502)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error_status"] == 502  # must be actual target status, not spoofed 200

    # 14a. target 3xx with HTML body rejected as dial_bad_response
    def test_3xx_html_body_tunneled_502_bad_response(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b"<html>redirect</html>", status=302)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_bad_response"
        assert data["error_status"] == 502

    # 14b. target 3xx with valid JSON body rejected before pass-through
    def test_3xx_json_body_still_tunneled_502_bad_response(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":true}', status=301)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_bad_response"
        assert data["error_status"] == 502

    # 15. success passes through transport 200 with original JSON object
    def test_success_passes_response_body(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":true,"name":"Test","step_percent":3}')
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["name"] == "Test"
        assert data["step_percent"] == 3

    # can_confirm_presence on /configure must reach the browser verbatim —
    # the webui gates the PIN controls on it and the proxy is generic
    # pass-through, so this is coverage rather than a proxy code change.
    def test_configure_can_confirm_presence_passed_through(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"pin_set":true,"can_confirm_presence":false}')
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn, dial_path="/configure")
        code, data = sent[0]
        assert code == 200
        assert data["can_confirm_presence"] is False
        assert data["pin_set"] is True

    def test_configure_can_confirm_presence_true_passed_through(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"pin_set":false,"can_confirm_presence":true}')
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn, dial_path="/configure")
        code, data = sent[0]
        assert code == 200
        assert data["can_confirm_presence"] is True

    # can_confirm_presence and recovery_remaining_ms on the pin_recovery
    # status poll must also reach the browser verbatim — the recovery modal
    # uses both to show a countdown and to detect an expired window.
    def test_pin_recovery_status_remaining_ms_and_can_confirm_passed_through(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"active":true,"volume_confirmed":false,'
                 b'"can_confirm_presence":true,"recovery_remaining_ms":512000}')
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn, dial_path="/pin_recovery/status")
        code, data = sent[0]
        assert code == 200
        assert data["active"] is True
        assert data["can_confirm_presence"] is True
        assert data["recovery_remaining_ms"] == 512000

    def test_pin_recovery_status_can_confirm_presence_false_passed_through(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"active":true,"volume_confirmed":false,'
                 b'"can_confirm_presence":false,"recovery_remaining_ms":0}')
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_get("uuid", conn_mock=conn, dial_path="/pin_recovery/status")
        code, data = sent[0]
        assert code == 200
        assert data["can_confirm_presence"] is False
        assert data["recovery_remaining_ms"] == 0

    # 16. connection closes on success and every failure path (tested in TestProxyCallConnectionClosure)

    def test_correct_path_forwarded(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success()
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            _proxy_get(MagicMock(), "uuid", "/recovery_status")
        called_path = conn.request.call_args[0][1]
        assert called_path == "/recovery_status"


# ---------------------------------------------------------------------------
# _proxy_get_bytes: binary proxy contract (screenshot pass-through)
# ---------------------------------------------------------------------------

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


class TestProxyGetBytesContracts:
    def _call(self, uuid: str, conn_mock=None, dial_path="/screen/image") -> list:
        def run():
            if conn_mock is not None:
                with patch("webui.dial.management.http.client.HTTPConnection",
                           return_value=conn_mock):
                    _proxy_get_bytes(MagicMock(), uuid, dial_path, accept_type="image/png")
            else:
                _proxy_get_bytes(MagicMock(), uuid, dial_path, accept_type="image/png")

        return _capture_sent_bytes(run)

    def test_unknown_uuid_tunneled_dial_offline(self):
        with patch("webui.dial.management.get_dial_sighting", return_value=None):
            sent = self._call("unknown-uuid")
        kind, code, data = sent[0]
        assert kind == "json"
        assert code == 200
        assert data["error"] == "dial_offline"
        assert data["error_status"] == 404

    def test_connection_error_tunneled_dial_unreachable(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = MagicMock()
        conn.request.side_effect = OSError("refused")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call("uuid", conn_mock=conn)
        kind, code, data = sent[0]
        assert kind == "json"
        assert code == 200
        assert data["error"] == "dial_unreachable"
        assert data["error_status"] == 502
        conn.close.assert_called_once()

    def test_png_body_passed_through_byte_for_byte(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        png_bytes = _PNG_SIGNATURE + b"the-rest-of-a-fake-encoded-frame"
        conn = _conn_bytes(png_bytes, status=200, content_type="image/png")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call("uuid", conn_mock=conn)
        kind, code, content_type, body, extra_headers = sent[0]
        assert kind == "bytes"
        assert code == 200
        assert content_type == "image/png"
        assert body == png_bytes
        assert extra_headers.get("Cache-Control") == "no-store"
        conn.close.assert_called_once()

    def test_dial_404_no_frame_tunneled_as_200_with_error_status_404(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_bytes(b'{"ok":false,"error":"no_frame"}', status=404,
                          content_type="application/json")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call("uuid", conn_mock=conn)
        kind, code, data = sent[0]
        assert kind == "json"
        assert code == 200
        assert data == {"ok": False, "error": "no_frame", "error_status": 404}

    def test_3xx_tunneled_dial_bad_response(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_bytes(b"", status=302, content_type="text/html")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call("uuid", conn_mock=conn)
        kind, code, data = sent[0]
        assert kind == "json"
        assert code == 200
        assert data["error"] == "dial_bad_response"
        assert data["error_status"] == 502

    def test_oversized_body_tunneled_dial_bad_response(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        oversized = _PNG_SIGNATURE + b"a" * _MAX_PROXY_IMAGE_BYTES
        conn = _conn_bytes(oversized, status=200, content_type="image/png")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call("uuid", conn_mock=conn)
        kind, code, data = sent[0]
        assert kind == "json"
        assert code == 200
        assert data["error"] == "dial_bad_response"
        assert data["error_status"] == 502

    def test_wrong_content_type_on_200_tunneled_dial_bad_response(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_bytes(b"not an image", status=200, content_type="text/plain")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call("uuid", conn_mock=conn)
        kind, code, data = sent[0]
        assert kind == "json"
        assert code == 200
        assert data["error"] == "dial_bad_response"
        assert data["error_status"] == 502

    def test_malformed_json_on_non_matching_response_tunneled_dial_bad_response(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_bytes(b"not-json", status=500, content_type="application/json")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call("uuid", conn_mock=conn)
        kind, code, data = sent[0]
        assert kind == "json"
        assert code == 200
        assert data["error"] == "dial_bad_response"
        assert data["error_status"] == 502

    def test_connection_closed_on_success(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_bytes(_PNG_SIGNATURE, status=200, content_type="image/png")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            self._call("uuid", conn_mock=conn)
        conn.close.assert_called_once()

    def test_connection_closed_on_read_error(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = MagicMock()
        resp = MagicMock()
        resp.status = 200
        resp.getheader.return_value = "image/png"
        resp.read.side_effect = OSError("connection closed")
        conn.getresponse.return_value = resp
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call("uuid", conn_mock=conn)
        kind, code, data = sent[0]
        assert data["error"] == "dial_unreachable"
        conn.close.assert_called_once()

    def test_correct_path_and_method_forwarded(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_bytes(_PNG_SIGNATURE, status=200, content_type="image/png")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            self._call("uuid", conn_mock=conn, dial_path="/screen/image")
        method, path = conn.request.call_args[0][:2]
        assert method == "GET"
        assert path == "/screen/image"


# ---------------------------------------------------------------------------
# _proxy_post: full browser-facing contract (GET/POST symmetry)
# ---------------------------------------------------------------------------

class TestProxyPostContracts:
    def _call_proxy_post(self, uuid: str, body_dict=None, conn_mock=None,
                         dial_path="/configure") -> list:
        def run():
            if conn_mock is not None:
                with patch("webui.dial.management.http.client.HTTPConnection",
                           return_value=conn_mock):
                    _proxy_post(MagicMock(), uuid, dial_path, body_dict)
            else:
                _proxy_post(MagicMock(), uuid, dial_path, body_dict)

        return _capture_sent(run)

    # 1. unknown UUID → tunneled 404 dial_offline
    def test_dial_offline_tunneled(self):
        with patch("webui.dial.management.get_dial_sighting", return_value=None):
            sent = self._call_proxy_post("unknown")
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_offline"
        assert data["error_status"] == 404

    # connection refusal → transport 200, dial_unreachable, error_status 502
    def test_oserror_tunneled_502(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = MagicMock()
        conn.request.side_effect = OSError("timeout")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_post("uuid", body_dict={"x": 1}, conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_unreachable"
        assert data["error_status"] == 502

    # 17a. POST target 502 → transport 200, error_status 502
    def test_post_target_502_tunneled(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false}', status=502)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_post("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error_status"] == 502

    # 17b. POST target 503 → transport 200, error_status 503
    def test_post_target_503_tunneled(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false}', status=503)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_post("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error_status"] == 503

    # 17c. POST target 504 → transport 200, error_status 504
    def test_post_target_504_tunneled(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false}', status=504)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_post("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error_status"] == 504

    # 18. POST target error body: endpoint-specific fields retained, reserved fields not spoofable
    def test_post_target_502_endpoint_fields_retained(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":false,"error":"upstream_error","detail":"some context","error_status":999}',
            status=502,
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting):
            sent = self._call_proxy_post("uuid", conn_mock=conn)
        code, data = sent[0]
        assert code == 200
        assert data["error_status"] == 502       # spoofed 999 must not win
        assert data["ok"] is False               # ok must remain false
        assert data.get("detail") == "some context"  # endpoint field retained

    # 19. GET and POST obey the same contract
    def test_get_and_post_same_contract_for_offline(self):
        """Offline UUID produces the same tunneled error for GET and POST."""
        from webui.dial.management import _proxy_get
        sent_get = _capture_sent(
            lambda: _proxy_get(MagicMock(), "unknown", "/configure"),
        )
        sent_post = _capture_sent(
            lambda: _proxy_post(MagicMock(), "unknown", "/configure", None),
        )
        # Both captured via the patched send_json
        # They both go through get_dial_sighting → None path, but
        # the patches need to be active. Let's test with patches.
        def run_get():
            with patch("webui.dial.management.get_dial_sighting", return_value=None):
                _proxy_get(MagicMock(), "unknown", "/configure")

        def run_post():
            with patch("webui.dial.management.get_dial_sighting", return_value=None):
                _proxy_post(MagicMock(), "unknown", "/configure", None)

        sg = _capture_sent(run_get)
        sp = _capture_sent(run_post)
        assert sg[0] == sp[0]  # same transport code and body

    def test_body_forwarded_to_dial(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success()
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            _proxy_post(MagicMock(), "uuid", "/configure", {"name": "Test"})

        _, call_kwargs = conn.request.call_args
        sent_body = json.loads(call_kwargs["body"])
        assert sent_body["name"] == "Test"

    def test_none_body_sends_no_body(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success()
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            _proxy_post(MagicMock(), "uuid", "/update", None)

        _, call_kwargs = conn.request.call_args
        assert call_kwargs["body"] is None


# ---------------------------------------------------------------------------
# Screen settings proxy (GET/POST) — no appliance-side persistence
# ---------------------------------------------------------------------------

class TestHandleDialScreenSettings:
    def test_get_proxies_to_dial_screen_settings_path(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"screen":{"fitted":true,"rotate":true},"runtime":{"fitted":true,'
                 b'"rotate":true,'
                 b'"active":false,"backend":"noop","backend_loaded":false,'
                 b'"showing":"noop","last_error":"","last_error_at":null}}'
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json") as mock_send, \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_get(MagicMock(), "uuid")
        called_path = conn.request.call_args[0][1]
        assert called_path == "/screen/settings"
        code, data = mock_send.call_args[0][1], mock_send.call_args[0][2]
        assert code == 200
        assert data["screen"] == {"fitted": True, "rotate": True}
        assert data["runtime"]["rotate"] is True

    def test_get_offline_tunneled(self):
        with patch("webui.dial.management.get_dial_sighting", return_value=None):
            sent = _capture_sent(handle_dial_screen_settings_get, MagicMock(), "unknown")
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_offline"

    def test_post_missing_uuid_returns_400(self):
        sent = _capture_sent(handle_dial_screen_settings_post, MagicMock(), {"screen": {"fitted": True}})
        code, data = sent[0]
        assert code == 400
        assert data["error"] == "missing_uuid"

    def test_post_proxies_uuid_stripped_body(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":true,"screen":{"fitted":true,"rotate":true},"runtime":{},"restart_required":false}')
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_post(
                MagicMock(),
                {"uuid": "my-uuid", "current_pin": "1234", "screen": {"fitted": True, "rotate": True}},
            )
        called_path = conn.request.call_args[0][1]
        assert called_path == "/screen/settings"
        _, call_kwargs = conn.request.call_args
        sent_body = json.loads(call_kwargs["body"])
        assert sent_body == {"current_pin": "1234", "screen": {"fitted": True, "rotate": True}}
        assert "uuid" not in sent_body

    def test_post_dial_400_passes_through_natively(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false,"error":"invalid_screen_settings"}', status=400)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            sent = _capture_sent(
                handle_dial_screen_settings_post,
                MagicMock(),
                {"uuid": "x", "screen": {}},
            )
        code, data = sent[0]
        assert code == 400
        assert data["error"] == "invalid_screen_settings"

    def test_get_passes_through_supported_and_new_screen_fields_verbatim(self):
        """`supported` is the capability gate the browser uses to show the
        new controls, and screen_type/bgr must reach it unaltered -- the
        proxy is a generic pass-through and must not reshape the payload."""
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"screen":{"fitted":true,"rotate":false,"screen_type":"ips_2in","bgr":true},'
                 b'"supported":[{"key":"ips_2in","text":"2.0 inch IPS"},{"key":"tft_1in3","text":"1.3 inch TFT"}],'
                 b'"runtime":{"fitted":true,"rotate":false,"active":false,"backend":"noop",'
                 b'"backend_loaded":false,"showing":"noop","last_error":"","last_error_at":null}}'
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json") as mock_send, \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_get(MagicMock(), "uuid")
        called_path = conn.request.call_args[0][1]
        assert called_path == "/screen/settings"
        code, data = mock_send.call_args[0][1], mock_send.call_args[0][2]
        assert code == 200
        assert data["screen"] == {
            "fitted": True, "rotate": False, "screen_type": "ips_2in", "bgr": True,
        }
        assert data["supported"] == [
            {"key": "ips_2in", "text": "2.0 inch IPS"},
            {"key": "tft_1in3", "text": "1.3 inch TFT"},
        ]

    def test_post_body_with_screen_type_and_bgr_passes_through_verbatim(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"screen":{"fitted":true,"rotate":true,"screen_type":"tft_1in3","bgr":false},'
                 b'"runtime":{},"restart_required":false}'
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_post(
                MagicMock(),
                {
                    "uuid": "my-uuid",
                    "current_pin": "1234",
                    "screen": {"fitted": True, "rotate": True, "screen_type": "tft_1in3", "bgr": False},
                },
            )
        called_path = conn.request.call_args[0][1]
        assert called_path == "/screen/settings"
        _, call_kwargs = conn.request.call_args
        sent_body = json.loads(call_kwargs["body"])
        assert sent_body == {
            "current_pin": "1234",
            "screen": {"fitted": True, "rotate": True, "screen_type": "tft_1in3", "bgr": False},
        }
        assert "uuid" not in sent_body

    def test_get_and_post_pass_through_surface_brightness_and_sleep_verbatim(self):
        """The HD fields travel both ways unaltered; the proxy neither
        gates nor strips them."""
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"screen":{"fitted":true,"rotate":false,"surface":"kiosk",'
                 b'"sleep_after_s":900,"brightness":45},"runtime":{"backend":"noop"}}'
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json") as mock_send, \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_get(MagicMock(), "uuid")
        data = mock_send.call_args[0][2]
        assert data["screen"]["surface"] == "kiosk"
        assert data["screen"]["sleep_after_s"] == 900
        assert data["screen"]["brightness"] == 45

        conn = _conn_success(body=b'{"ok":true,"screen":{},"runtime":{}}')
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_post(
                MagicMock(),
                {"uuid": "my-uuid", "screen": {"fitted": True, "sleep_after_s": 60, "brightness": 20}},
            )
        sent_body = json.loads(conn.request.call_args[1]["body"])
        assert sent_body["screen"] == {"fitted": True, "sleep_after_s": 60, "brightness": 20}

    def test_get_passes_through_volume_and_mute_scope_and_scope_block_verbatim(self):
        """volume_scope/mute_scope and the informational `scope` block must
        reach the browser unaltered -- the proxy is a generic pass-through
        and must not reshape the payload."""
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"screen":{"fitted":true,"rotate":false,"volume_scope":"all",'
                 b'"mute_scope":"current"},'
                 b'"scope":{"volume":"all","mute":"all"},'
                 b'"runtime":{"fitted":true,"rotate":false,"active":false,"backend":"noop",'
                 b'"backend_loaded":false,"showing":"noop","last_error":"","last_error_at":null}}'
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json") as mock_send, \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_get(MagicMock(), "uuid")
        called_path = conn.request.call_args[0][1]
        assert called_path == "/screen/settings"
        code, data = mock_send.call_args[0][1], mock_send.call_args[0][2]
        assert code == 200
        assert data["screen"]["volume_scope"] == "all"
        assert data["screen"]["mute_scope"] == "current"
        assert data["scope"] == {"volume": "all", "mute": "all"}

    def test_post_body_with_volume_and_mute_scope_passes_through_verbatim(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"screen":{"fitted":true,"volume_scope":"all","mute_scope":"all"},'
                 b'"runtime":{},"restart_required":false}'
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_post(
                MagicMock(),
                {
                    "uuid": "my-uuid",
                    "current_pin": "1234",
                    "screen": {"fitted": True, "volume_scope": "all", "mute_scope": "all"},
                },
            )
        called_path = conn.request.call_args[0][1]
        assert called_path == "/screen/settings"
        _, call_kwargs = conn.request.call_args
        sent_body = json.loads(call_kwargs["body"])
        assert sent_body == {
            "current_pin": "1234",
            "screen": {"fitted": True, "volume_scope": "all", "mute_scope": "all"},
        }
        assert "uuid" not in sent_body

    def test_get_passes_through_supported_touch_and_touch_type_verbatim(self):
        """`supported_touch` is a SEPARATE capability array from `supported`
        -- a dial can publish screen profiles with no touch capability at
        all, so touch_type and supported_touch must reach the browser
        unaltered just like the screen fields do. The proxy is a generic
        pass-through and must not reshape the payload."""
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"screen":{"fitted":true,"rotate":false,"screen_type":"ips_2in","bgr":true,'
                 b'"touch_type":"resistive"},'
                 b'"supported":[{"key":"ips_2in","text":"2.0 inch IPS"}],'
                 b'"supported_touch":[{"key":"resistive","text":"Resistive"},{"key":"capacitive","text":"Capacitive"}],'
                 b'"runtime":{"fitted":true,"rotate":false,"active":false,"backend":"noop",'
                 b'"backend_loaded":false,"showing":"noop","last_error":"","last_error_at":null}}'
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json") as mock_send, \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_get(MagicMock(), "uuid")
        called_path = conn.request.call_args[0][1]
        assert called_path == "/screen/settings"
        code, data = mock_send.call_args[0][1], mock_send.call_args[0][2]
        assert code == 200
        assert data["screen"] == {
            "fitted": True, "rotate": False, "screen_type": "ips_2in", "bgr": True,
            "touch_type": "resistive",
        }
        assert data["supported_touch"] == [
            {"key": "resistive", "text": "Resistive"},
            {"key": "capacitive", "text": "Capacitive"},
        ]

    def test_post_body_with_touch_type_passes_through_verbatim(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"screen":{"fitted":true,"rotate":true,"screen_type":"tft_1in3","bgr":false,'
                 b'"touch_type":"capacitive"},'
                 b'"runtime":{},"restart_required":false}'
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_post(
                MagicMock(),
                {
                    "uuid": "my-uuid",
                    "current_pin": "1234",
                    "screen": {
                        "fitted": True, "rotate": True, "screen_type": "tft_1in3",
                        "bgr": False, "touch_type": "capacitive",
                    },
                },
            )
        called_path = conn.request.call_args[0][1]
        assert called_path == "/screen/settings"
        _, call_kwargs = conn.request.call_args
        sent_body = json.loads(call_kwargs["body"])
        assert sent_body == {
            "current_pin": "1234",
            "screen": {
                "fitted": True, "rotate": True, "screen_type": "tft_1in3",
                "bgr": False, "touch_type": "capacitive",
            },
        }
        assert "uuid" not in sent_body

    def test_get_passes_through_always_show_controls_verbatim(self):
        """`always_show_controls` follows the same capability-gate pattern
        as screen_type/bgr/touch_type -- the proxy is a generic pass-through
        and must not reshape the payload."""
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"screen":{"fitted":true,"rotate":false,"screen_type":"ips_2in","bgr":true,'
                 b'"touch_type":"resistive","always_show_controls":true},'
                 b'"supported":[{"key":"ips_2in","text":"2.0 inch IPS"}],'
                 b'"supported_touch":[{"key":"resistive","text":"Resistive"}],'
                 b'"runtime":{"fitted":true,"rotate":false,"active":false,"backend":"noop",'
                 b'"backend_loaded":false,"showing":"noop","last_error":"","last_error_at":null}}'
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json") as mock_send, \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_get(MagicMock(), "uuid")
        called_path = conn.request.call_args[0][1]
        assert called_path == "/screen/settings"
        code, data = mock_send.call_args[0][1], mock_send.call_args[0][2]
        assert code == 200
        assert data["screen"] == {
            "fitted": True, "rotate": False, "screen_type": "ips_2in", "bgr": True,
            "touch_type": "resistive", "always_show_controls": True,
        }

    def test_post_body_with_always_show_controls_passes_through_verbatim(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"screen":{"fitted":true,"rotate":true,"screen_type":"tft_1in3",'
                 b'"bgr":false,"touch_type":"capacitive","always_show_controls":true},'
                 b'"runtime":{},"restart_required":false}'
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_screen_settings_post(
                MagicMock(),
                {
                    "uuid": "my-uuid",
                    "current_pin": "1234",
                    "screen": {
                        "fitted": True, "rotate": True, "screen_type": "tft_1in3",
                        "bgr": False, "touch_type": "capacitive", "always_show_controls": True,
                    },
                },
            )
        called_path = conn.request.call_args[0][1]
        assert called_path == "/screen/settings"
        _, call_kwargs = conn.request.call_args
        sent_body = json.loads(call_kwargs["body"])
        assert sent_body == {
            "current_pin": "1234",
            "screen": {
                "fitted": True, "rotate": True, "screen_type": "tft_1in3",
                "bgr": False, "touch_type": "capacitive", "always_show_controls": True,
            },
        }
        assert "uuid" not in sent_body


# ---------------------------------------------------------------------------
# SD card health proxy (GET/POST) — no appliance-side persistence
# ---------------------------------------------------------------------------

class TestHandleDialSdcardHealth:
    def test_get_proxies_to_sdcard_health_path(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(
            body=b'{"ok":true,"state":{"tool_present":true,"timer_enabled":true,'
                 b'"check":"passed","health_percent":87},"requested":true,'
                 b'"probe":{"running":false,"outcome":"passed","reason":"","finished_at":null}}'
        )
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json") as mock_send, \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_sdcard_health_get(MagicMock(), "uuid")
        called_path = conn.request.call_args[0][1]
        assert called_path == "/sdcard-health"
        code, data = mock_send.call_args[0][1], mock_send.call_args[0][2]
        assert code == 200
        assert data["requested"] is True
        assert data["state"]["health_percent"] == 87

    def test_get_offline_tunneled(self):
        with patch("webui.dial.management.get_dial_sighting", return_value=None):
            sent = _capture_sent(handle_dial_sdcard_health_get, MagicMock(), "unknown")
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "dial_offline"

    def test_post_missing_uuid_returns_400(self):
        sent = _capture_sent(handle_dial_sdcard_health_post, MagicMock(), {"enabled": True})
        code, data = sent[0]
        assert code == 400
        assert data["error"] == "missing_uuid"

    def test_post_proxies_uuid_stripped_body(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":true,"probe":{"running":true}}')
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_sdcard_health_post(
                MagicMock(),
                {"uuid": "my-uuid", "enabled": True, "method": "auto", "current_pin": "1234"},
            )
        called_path = conn.request.call_args[0][1]
        assert called_path == "/sdcard-health"
        _, call_kwargs = conn.request.call_args
        sent_body = json.loads(call_kwargs["body"])
        assert sent_body == {"enabled": True, "method": "auto", "current_pin": "1234"}
        assert "uuid" not in sent_body

    def test_post_dial_tool_missing_passes_through_natively(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":false,"error":"tool_missing"}', status=200)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            sent = _capture_sent(
                handle_dial_sdcard_health_post,
                MagicMock(),
                {"uuid": "x", "enabled": True},
            )
        code, data = sent[0]
        assert code == 200
        assert data["error"] == "tool_missing"


# ---------------------------------------------------------------------------
# Recovery arm / disarm proxy handlers
# ---------------------------------------------------------------------------

class TestHandleDialRecoveryArm:
    def test_missing_uuid_returns_400(self):
        sent = _capture_sent(handle_dial_recovery_arm_post, MagicMock(), {})
        code, data = sent[0]
        assert code == 400
        assert data["error"] == "missing_uuid"

    def test_non_string_uuid_returns_400(self):
        sent = _capture_sent(handle_dial_recovery_arm_post, MagicMock(), {"uuid": 42})
        code, data = sent[0]
        assert code == 400
        assert data["error"] == "missing_uuid"

    def test_forwards_to_recovery_arm_path(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success()
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_recovery_arm_post(MagicMock(), {"uuid": "my-uuid"})
        called_path = conn.request.call_args[0][1]
        assert called_path == "/recovery/arm"

    def test_no_body_fields_other_than_uuid_forwarded(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success()
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_recovery_arm_post(
                MagicMock(), {"uuid": "my-uuid", "extra": "should-not-forward"})
        _, call_kwargs = conn.request.call_args
        assert call_kwargs["body"] is None

    def test_success_returns_ok_true(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":true}')
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            sent = _capture_sent(handle_dial_recovery_arm_post, MagicMock(), {"uuid": "my-uuid"})
        code, data = sent[0]
        assert code == 200
        assert data["ok"] is True

    def test_dial_unreachable_surfaces_existing_tunneled_error(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = MagicMock()
        conn.request.side_effect = OSError("refused")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            sent = _capture_sent(handle_dial_recovery_arm_post, MagicMock(), {"uuid": "my-uuid"})
        code, data = sent[0]
        assert code == 200
        assert data["ok"] is False
        assert data["error"] == "dial_unreachable"
        assert data["error_status"] == 502

    def test_dial_offline_surfaces_existing_tunneled_error(self):
        with patch("webui.dial.management.get_dial_sighting", return_value=None):
            sent = _capture_sent(handle_dial_recovery_arm_post, MagicMock(), {"uuid": "unknown"})
        code, data = sent[0]
        assert code == 200
        assert data["ok"] is False
        assert data["error"] == "dial_offline"
        assert data["error_status"] == 404


class TestHandleDialRecoveryDisarm:
    def test_missing_uuid_returns_400(self):
        sent = _capture_sent(handle_dial_recovery_disarm_post, MagicMock(), {})
        code, data = sent[0]
        assert code == 400
        assert data["error"] == "missing_uuid"

    def test_forwards_to_recovery_disarm_path(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success()
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            handle_dial_recovery_disarm_post(MagicMock(), {"uuid": "my-uuid"})
        called_path = conn.request.call_args[0][1]
        assert called_path == "/recovery/disarm"

    def test_success_returns_ok_true(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":true}')
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            sent = _capture_sent(handle_dial_recovery_disarm_post, MagicMock(), {"uuid": "my-uuid"})
        code, data = sent[0]
        assert code == 200
        assert data["ok"] is True

    def test_dial_unreachable_surfaces_existing_tunneled_error(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = MagicMock()
        conn.request.side_effect = OSError("refused")
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            sent = _capture_sent(handle_dial_recovery_disarm_post, MagicMock(), {"uuid": "my-uuid"})
        code, data = sent[0]
        assert code == 200
        assert data["ok"] is False
        assert data["error"] == "dial_unreachable"
        assert data["error_status"] == 502


class TestRecoveryArmDisarmDispatcherRouting:
    def test_dispatch_routes_arm(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success()
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            dispatch_dial_management_post(
                MagicMock(), "/api/dial/recovery/arm", {"uuid": "my-uuid"})
        called_path = conn.request.call_args[0][1]
        assert called_path == "/recovery/arm"

    def test_dispatch_routes_disarm(self):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success()
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.common.send_json"), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            dispatch_dial_management_post(
                MagicMock(), "/api/dial/recovery/disarm", {"uuid": "my-uuid"})
        called_path = conn.request.call_args[0][1]
        assert called_path == "/recovery/disarm"


# ---------------------------------------------------------------------------
# Authorize / revoke handler validation
# ---------------------------------------------------------------------------

class TestHandleDialAuthorize:
    def _call(self, body: dict) -> tuple:
        sent = []

        def fake_send_json(handler, status, data):
            sent.append((status, data))

        with patch("webui.common.send_json", side_effect=fake_send_json), \
             patch("autostream_appliance_state.write_dial_entry"):
            handle_dial_authorize_post(MagicMock(), body)

        return sent[0] if sent else (None, {})

    def test_missing_uuid_returns_400(self):
        status, data = self._call({"name": "Test"})
        assert status == 400
        assert data["error"] == "missing_uuid"

    def test_empty_uuid_returns_400(self):
        status, data = self._call({"uuid": "", "name": "Test"})
        assert status == 400
        assert data["error"] == "missing_uuid"

    def test_missing_name_returns_400(self):
        status, data = self._call({"uuid": "abc"})
        assert status == 400
        assert data["error"] == "missing_name"

    def test_invalid_name_pipe_returns_400(self):
        status, data = self._call({"uuid": "abc", "name": "bad|name"})
        assert status == 400
        assert data["error"] == "invalid_name"

    def test_invalid_name_semicolon_returns_400(self):
        status, data = self._call({"uuid": "abc", "name": "a;b"})
        assert status == 400
        assert data["error"] == "invalid_name"

    def test_non_string_uuid_returns_400(self):
        status, data = self._call({"uuid": 42, "name": "Test"})
        assert status == 400
        assert data["error"] == "missing_uuid"

    def test_valid_authorize_returns_200(self):
        status, data = self._call({"uuid": "abc", "name": "Valid Name"})
        assert status == 200
        assert data["ok"] is True

    def test_valid_authorize_calls_write_dial_entry(self):
        with patch("webui.common.send_json"), \
             patch("autostream_appliance_state.write_dial_entry") as mock_write:
            handle_dial_authorize_post(MagicMock(), {"uuid": "x", "name": "Test"})
        mock_write.assert_called_once_with("x", "Test")


class TestHandleDialRevoke:
    def _call(self, body: dict) -> tuple:
        sent = []

        def fake_send_json(handler, status, data):
            sent.append((status, data))

        with patch("webui.common.send_json", side_effect=fake_send_json), \
             patch("autostream_appliance_state.remove_dial_entry"):
            handle_dial_revoke_post(MagicMock(), body)

        return sent[0] if sent else (None, {})

    def test_missing_uuid_returns_400(self):
        status, data = self._call({})
        assert status == 400
        assert data["error"] == "missing_uuid"

    def test_empty_uuid_returns_400(self):
        status, data = self._call({"uuid": ""})
        assert status == 400
        assert data["error"] == "missing_uuid"

    def test_valid_revoke_returns_200(self):
        status, data = self._call({"uuid": "valid-uuid"})
        assert status == 200
        assert data["ok"] is True

    def test_revoke_calls_remove_dial_entry(self):
        with patch("webui.common.send_json"), \
             patch("autostream_appliance_state.remove_dial_entry") as mock_remove:
            handle_dial_revoke_post(MagicMock(), {"uuid": "my-uuid"})
        mock_remove.assert_called_once_with("my-uuid")


# ---------------------------------------------------------------------------
# Management dispatcher fallback
# ---------------------------------------------------------------------------

class TestManagementDispatcherFallback:
    def _call_dispatch(self, path: str) -> tuple:
        sent = []

        def fake_send_json(h, code, data):
            sent.append((code, data))

        with patch("webui.common.send_json", side_effect=fake_send_json), \
             patch("webui.common.send_json", side_effect=fake_send_json):
            dispatch_dial_management_post(MagicMock(), path, {})

        return sent[0] if sent else (None, {})

    def test_unknown_management_path_tunneled_404(self):
        code, data = self._call_dispatch("/api/dial/nonexistent")
        assert code == 200
        assert data["error"] == "not_found"
        assert data["error_status"] == 404

    def test_unknown_management_path_ok_is_false(self):
        _, data = self._call_dispatch("/api/dial/mystery")
        assert data["ok"] is False

    def test_known_paths_do_not_fall_to_dispatcher_fallback(self):
        """Known paths route to handlers, not the fallback."""
        sent = []

        def fake_send_json(h, code, data):
            sent.append((code, data))

        with patch("webui.common.send_json", side_effect=fake_send_json), \
             patch("webui.common.send_json", side_effect=fake_send_json), \
             patch("autostream_appliance_state.write_dial_entry"):
            dispatch_dial_management_post(
                MagicMock(), "/api/dial/authorize", {"uuid": "x", "name": "Y"}
            )

        code, data = sent[0]
        assert code == 200
        assert data.get("ok") is True  # success, not not_found


# ---------------------------------------------------------------------------
# Firmware update proxy: the dial's PIN is forwarded, nothing else
# ---------------------------------------------------------------------------

class TestHandleDialUpdatePost:
    def _sent(self, json_obj, status=200, body=b'{"ok":true}'):
        from webui.dial.management import handle_dial_update_post
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=body, status=status)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.dial.management.http.client.HTTPConnection", return_value=conn):
            sent = _capture_sent(handle_dial_update_post, MagicMock(), "uuid", json_obj)
        args, kwargs = conn.request.call_args
        return args, kwargs, sent

    def test_the_pin_is_forwarded_as_current_pin(self):
        args, kwargs, _ = self._sent({"current_pin": "1234", "uuid": "x", "other": 1})
        assert args[:2] == ("POST", "/update")
        assert json.loads(kwargs["body"]) == {"current_pin": "1234"}

    @pytest.mark.parametrize("json_obj", [None, {}, {"current_pin": ""}, {"current_pin": 1234}])
    def test_no_pin_sends_no_body(self, json_obj):
        _, kwargs, _ = self._sent(json_obj)
        assert kwargs["body"] is None

    @pytest.mark.parametrize("status, error", [(403, "wrong_pin"), (429, "too_many_attempts"), (409, "cooldown")])
    def test_refusals_pass_through_natively(self, status, error):
        _, _, sent = self._sent({"current_pin": "1"}, status=status,
                                body=json.dumps({"ok": False, "error": error}).encode())
        assert sent == [(status, {"ok": False, "error": error})]

    def test_the_route_adapter_reads_the_body(self):
        from webui.dial import management
        handler = MagicMock()
        handler._normalized_path.return_value = "/api/dial/update/abc"
        handler._parsed_body = ("", None, {"current_pin": "4321"})
        with patch.object(management, "handle_dial_update_post") as post:
            management._route_post_dial_update(handler, None, "")
        post.assert_called_once_with(handler, "abc", {"current_pin": "4321"})


class TestProxyTimeouts:
    """Only the update start gets the long timeout; every other call keeps the
    short one."""

    def _timeout_used(self, call):
        sighting = MagicMock(ip="1.2.3.4", port=7842)
        conn = _conn_success(body=b'{"ok":true}', status=200)
        with patch("webui.dial.management.get_dial_sighting", return_value=sighting), \
             patch("webui.dial.management.http.client.HTTPConnection",
                   return_value=conn) as ctor:
            _capture_sent(call)
        return ctor.call_args.kwargs["timeout"]

    def test_the_update_start_waits_twenty_seconds(self):
        from webui.dial.management import handle_dial_update_post
        assert self._timeout_used(
            lambda: handle_dial_update_post(MagicMock(), "uuid", {})) == 20

    def test_other_posts_keep_the_short_timeout(self):
        from webui.dial import management
        assert self._timeout_used(
            lambda: management._proxy_post(MagicMock(), "uuid", "/configure", {})
        ) == management._PROXY_TIMEOUT == 4

    def test_gets_keep_the_short_timeout(self):
        from webui.dial import management
        assert self._timeout_used(
            lambda: management.handle_dial_update_status(MagicMock(), "uuid")) == 4
