#!/usr/bin/python3
"""wifi_status.py

Copyright (c) 2025 Lo-tech Systems Limited. All rights reserved.

Runtime network-status snapshot construction for the Autostream Wi-Fi watcher.

This module builds the nested ``schema_version: 1`` snapshot from facts plus the
watcher's recovery state and publishes it atomically.  All derived meaning
(device.state, health.state, policy.action, primary-adapter selection,
stale/unknown interpretation) is platform policy and lives here — never in
``core/autostream_wifi_network.py``.

The public builders take a :class:`StatusContext` as their first argument — a
narrow view of the watcher exposing only the STATE, SnapshotState fragment,
constants and fact helpers the snapshot builder uses.  The watcher constructs
it once and passes it in.
``autostream_wifi_network`` is imported directly because it is a shared module
object (patching it affects both modules).
"""
from __future__ import annotations

import logging
import ipaddress
import time
from dataclasses import dataclass
from typing import Callable, NamedTuple, Optional

import autostream_wifi_network as wifi_net
import autostream_wifi_signal as wifi_signal

logger = logging.getLogger(__name__)

_WIFI_KINDS = ("builtin_wifi", "usb_wifi")

# Module-level latch so the schema-initialised line is logged once.
_status_schema_logged = False


@dataclass
class StatusContext:
    """Narrow view of the watcher that the status builder depends on.

    Constructed once by the watcher and passed to the snapshot builders.  It
    carries the shared STATE object and its lock, the AdoptionState fragment
    (for the published ``using_builtin_fallback`` flag), the three recovery
    constants the snapshot surfaces, and the fact helpers it calls — nothing
    else of the watcher is reachable from this module.
    """

    STATE: object
    LOG_STATE: object
    SNAPSHOT_STATE: object
    ADOPTION_STATE: object
    state_lock: object
    RECOVERY_STATE: object
    # Constants
    NO_ACTIVE_PATH_REBOOT_AFTER: float
    USB_MAX_RESETS_PER_WINDOW: int
    RESET_ATTEMPT_INTERVAL: float
    EMPTY_SCAN_RESET_STREAK: int
    # Fact helpers
    is_wired_connected: Callable
    any_wired_path_healthy: Callable
    is_gateway_reachable: Callable
    resolve_hotspot_adapter: Callable
    hotspot_station_count: Callable
    _adapter_recovery_facts: Callable
    # (ifname, now) -> the transmit power the radio reports in dBm, or None.
    reported_txpower_dbm: Optional[Callable] = None
    # () -> whether a Wi-Fi network is saved; used only when the caller has no
    # per-pass fact to hand (a publish between passes).
    is_wifi_configured: Optional[Callable] = None
    # () -> the SSID of the committed network profile, or "".
    configured_ssid: Optional[Callable] = None
    # () -> {ifname: dBm or None} from /proc/net/wireless; None publishes no
    # signal readings.
    read_signal_levels: Optional[Callable] = None
    # (ifname) -> "2.4 GHz" | "5 GHz" | "6 GHz" | "" for the primary Wi-Fi
    # interface's association, read once per full pass; None publishes "".
    read_band: Optional[Callable] = None


def _effective_log_level_name(ctx) -> str:
    """Return the effective runtime log level name (warning/info/debug)."""
    with ctx.state_lock:
        temp = ctx.LOG_STATE.temporary_log_level
        default = ctx.LOG_STATE.default_log_level_name
    if temp:
        return temp
    return default or "info"


def _primary_addresses(addresses: dict, ifname: str) -> tuple[str, str]:
    """Return (primary_ipv4, primary_ipv6) preferring global over link-local."""
    ipv4 = ""
    ipv6 = ""
    for a in addresses.get(ifname, []):
        if a["family"] == "ipv4":
            if a.get("scope") == "global" and not ipv4:
                ipv4 = a["address"]
        elif a["family"] == "ipv6":
            if a.get("scope") == "global" and not ipv6:
                ipv6 = a["address"]
    return ipv4, ipv6


def _primary_ipv4_info(addresses: dict, ifname: str, gateway: str) -> dict:
    """Return active-path IPv4 details for the selected primary interface."""
    for a in addresses.get(ifname, []):
        if a.get("family") != "ipv4":
            continue
        address = a.get("address", "")
        if a.get("scope") != "global" or not address:
            continue
        prefixlen = a.get("prefixlen")
        netmask = ""
        if isinstance(prefixlen, int) and not isinstance(prefixlen, bool):
            try:
                netmask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefixlen}").netmask)
            except ValueError:
                pass
        return {
            "address": address,
            "prefixlen": prefixlen if isinstance(prefixlen, int) else None,
            "netmask": netmask,
            "gateway": gateway,
        }
    return {"address": "", "prefixlen": None, "netmask": "", "gateway": ""}


def _adapter_ip_lists(addresses: dict, ifname: str) -> tuple[list, list]:
    v4 = [a for a in addresses.get(ifname, []) if a["family"] == "ipv4"]
    v6 = [a for a in addresses.get(ifname, []) if a["family"] == "ipv6"]
    return v4, v6


def _has_usable_ipv4(addresses: dict, ifname: str) -> bool:
    for a in addresses.get(ifname, []):
        if a.get("family") == "ipv4" and wifi_net.is_usable_unicast_ipv4(a.get("address", "")):
            return True
    return False


def _primary_wired_ifname(addresses: dict) -> str:
    for name in addresses:
        if name.startswith(("eth", "en")) and _has_usable_ipv4(addresses, name):
            return name
    return ""


class AdapterHealthVerdict(NamedTuple):
    """The single adapter-health presentation verdict.

    `_classify_adapter_health` is the one place that maps facts + recovery flags
    to what the status surface shows for an adapter — `state`/`severity` plus the
    web-card `warning` code and the `health.checks`/`health.reason` detail — so
    those parallel ladders can no longer disagree on precedence order.
    """
    state: str
    severity: str
    warning: str
    checks: int
    reason: str


def _classify_adapter_health(*, present, managed, carrier, healthy, nm_state,
                             is_dead, is_link_down, quarantined, is_hotspot,
                             is_no_ip=False, noip_suppressed=False,
                             budget_exhausted=False, recent_reset_count=0,
                             dead_checks=0, noip_count=0):
    """Map facts + recovery flags to the adapter health presentation verdict."""
    if not present:
        state = "absent"
    elif is_hotspot:
        state = "hotspot_active"
    elif not managed:
        state = "unmanaged"
    elif quarantined:
        state = "quarantined"
    elif is_dead:
        state = "dead_phy"
    elif healthy:
        state = "healthy"
    elif noip_suppressed:
        # No-IP ledger spent (retries suppressed): the adapter has been *held
        # back* / demoted out of service.  Distinct from a transient
        # degraded_no_ip, and surfaced regardless of carrier so a demoted
        # carrier-down spare is no longer indistinguishable from a plain
        # link_down / "".
        state = "no_ip_held_back"
    elif is_no_ip:
        # Overlay verdict: associated/carrier-up but repeatedly could not get a
        # usable IP/gateway — distinct from a transient `connecting`.
        state = "degraded_no_ip"
    elif is_link_down:
        state = "link_down"
    elif nm_state in ("connecting", "config", "ip-config", "prepare", "need-auth"):
        state = "connecting"
    elif nm_state in ("connected", "activated"):
        # NM-connected but not a usable client (no gateway yet).
        state = "degraded"
    else:
        state = "idle"

    ok_states = {"healthy", "idle", "connecting", "hotspot_active"}
    severity = "ok" if state in ok_states else "degraded"

    # Web-card warning code — same precedence as the state ladder above.
    if quarantined:
        warning = "quarantined"
    elif is_dead:
        warning = "resetting"
    elif budget_exhausted:
        warning = "reset_budget_exhausted"
    elif noip_suppressed:
        # Retries suppressed: demoted/held back out of service.  A
        # distinct code from the transient "no_ip_address" so the web card can
        # say the adapter was taken out of service, not merely slow.
        warning = "no_ip_held_back"
    elif is_no_ip:
        warning = "no_ip_address"
    elif recent_reset_count:
        warning = "recent_resets"
    else:
        warning = ""

    # health.checks / health.reason detail.  Held-back takes precedence over the
    # transient no-IP reason, matching the state ladder's order: a
    # held-back adapter publishes its no-IP count even carrier-down, where the
    # old transient-only ternary published checks:0/reason:"".
    if is_dead:
        checks = dead_checks
        reason = "link_down_unhealthy"
    elif noip_suppressed:
        checks = noip_count
        reason = "no_ip_held_back"
    elif is_no_ip:
        checks = noip_count
        reason = "associated_no_ip"
    else:
        checks = 0
        reason = ""

    return AdapterHealthVerdict(state, severity, warning, checks, reason)


def build_network_status_snapshot(ctx, adapters: Optional[list] = None,
                                  wired_connected: Optional[bool] = None,
                                  wired_ok: Optional[bool] = None,
                                  addresses: Optional[dict] = None,
                                  health_fn=None,
                                  wifi_configured: Optional[bool] = None) -> dict:
    """Build the schema_version:1 runtime network-status snapshot.

    Uses the watcher's facts and the dead-PHY recovery ledger.  All derived
    meaning is computed here (platform policy); core only supplies facts.  When
    *addresses* is supplied (the per-tick Facts snapshot) it is reused
    rather than re-enumerated via ``ip``.  *wifi_configured* is the same pass's
    fact that a Wi-Fi network is saved; when absent it is looked up.
    """
    if adapters is None:
        try:
            adapters = wifi_net.discover_adapters()
        except Exception:
            adapters = []
    if wired_connected is None:
        wired_connected = ctx.is_wired_connected()
    if wired_ok is None:
        wired_ok = ctx.any_wired_path_healthy()

    if addresses is None:
        addresses = wifi_net.list_interface_addresses()
    now_wall = time.time()
    now_monotonic = time.monotonic()
    levels = _signal_levels(ctx)

    with ctx.state_lock:
        active_ifname = ctx.STATE.active_client_ifname
        active_mac = ctx.STATE.active_client_mac
        using_fallback = ctx.ADOPTION_STATE.using_builtin_fallback
        roaming_managed = ctx.ADOPTION_STATE.roaming_managed
        txpower_level = ctx.ADOPTION_STATE.wifi_txpower
        empty_scan_streaks = dict(ctx.ADOPTION_STATE.empty_scan_streaks)
        in_setup = ctx.STATE.setup_mode
        dead_ifname = ctx.RECOVERY_STATE.dead_adapter_ifname
        dead_since = ctx.RECOVERY_STATE.dead_adapter_since
        dead_checks = ctx.RECOVERY_STATE.dead_adapter_checks
        last_reset_method = ctx.RECOVERY_STATE.last_reset_method
        last_reset_attempt = ctx.RECOVERY_STATE.last_reset_attempt
        reboot_retry_after = ctx.STATE.conn_reboot_retry_after
        temp_expires = ctx.LOG_STATE.temporary_log_level_until
        default_level = ctx.LOG_STATE.default_log_level_name
        last_active_path_seen = ctx.STATE.last_active_path_seen

    hotspot_adapter = ctx.resolve_hotspot_adapter(adapters)
    hotspot_ifname = hotspot_adapter.ifname if (in_setup and hotspot_adapter) else ""

    adapter_records = []
    adapter_default_gateways = {}
    any_healthy = False
    any_unhealthy = False
    for a in adapters:
        # Shared per-adapter recovery facts (single source of truth with the
        # recovery-ladder classifier); presentation-only fields stay here.
        rf = ctx._adapter_recovery_facts(a, now_monotonic, health_fn)
        healthy = rf.healthy
        link_down = rf.link_down
        operstate = wifi_net.read_operstate(a.ifname)
        carrier = rf.carrier
        is_dead = (a.ifname == dead_ifname)
        is_hotspot = (a.ifname == hotspot_ifname)
        quarantined_until = rf.quarantined_until
        quarantined = rf.quarantined
        recent_reset_count = rf.recent_reset_count
        total_reset_count = rf.total_reset_count
        budget_exhausted = rf.budget_exhausted
        v4, v6 = _adapter_ip_lists(addresses, a.ifname)

        # Overlay no-IP verdict: managed + carrier-up + not healthy +
        # repeated no-IP failures recorded in the overlay ledger.
        noip_count = rf.noip_count
        is_no_ip = rf.is_no_ip
        noip_suppressed = rf.noip_suppressed

        # Last activation-worker failure for this adapter, or None; age is
        # computed fresh at snapshot build (same freshness convention as
        # gateway.last_checked_at above, but expressed as an age in seconds
        # since the record is a monotonic timestamp, not a wall clock one).
        last_activation_failure = None
        if rf.last_activation_failure:
            last_activation_failure = {
                "reason": rf.last_activation_failure["reason"],
                "rc": rf.last_activation_failure["rc"],
                "age_seconds": max(0.0, now_monotonic - rf.last_activation_failure["at"]),
            }

        if is_hotspot:
            role = "hotspot"
        elif a.ifname == active_ifname or (active_mac and a.permanent_mac == active_mac):
            role = "client"
        else:
            role = "idle"

        if healthy:
            any_healthy = True
        elif a.managed and not is_hotspot and (
            role == "client" or is_no_ip or noip_suppressed or is_dead or quarantined
        ):
            # Only an *attributed* problem degrades whole-device state: the active
            # client, a no-IP adapter, a dead-PHY adapter, or a quarantined one.
            # An idle unusable spare (merely unhealthy, no attribution) does not
            # silently flip device.state to degraded.
            any_unhealthy = True

        gw_ipv4 = wifi_net.default_gateway_ipv4(a.ifname)
        adapter_default_gateways[a.ifname] = gw_ipv4
        gw_reachable = ctx.is_gateway_reachable(a.ifname) if gw_ipv4 else False

        verdict = _classify_adapter_health(
            present=True, managed=a.managed, carrier=carrier, healthy=healthy,
            nm_state=a.state, is_dead=is_dead, is_link_down=(link_down is True),
            quarantined=quarantined, is_hotspot=is_hotspot, is_no_ip=is_no_ip,
            noip_suppressed=noip_suppressed, budget_exhausted=budget_exhausted,
            recent_reset_count=recent_reset_count, dead_checks=dead_checks,
            noip_count=noip_count,
        )
        state = verdict.state
        severity = verdict.severity
        warning = verdict.warning

        if quarantined:
            action = "quarantined"
            next_after = quarantined_until
        elif is_dead:
            action = "reset_backoff"
            base = last_reset_attempt if last_reset_attempt is not None else None
            next_after = (base + ctx.RESET_ATTEMPT_INTERVAL) if base is not None else None
        else:
            action = "none"
            next_after = None
        last_action = (
            f"usb_reset_method_{last_reset_method.lower()}"
            if (is_dead and last_reset_method) else ""
        )
        adapter_records.append({
            "ifname": a.ifname,
            "stable_id": a.stable_id,
            "kind": a.kind + ("_wifi" if a.kind in ("usb", "builtin") else ""),
            "role": role,
            "facts": {
                "present": True,
                "managed": a.managed,
                "carrier": carrier,
                "operstate": operstate,
                "nm_state": a.state,
                "ipv4": v4,
                "ipv6": v6,
                # dBm from /proc/net/wireless; null with no reading (no row,
                # a driver reporting a raw quality unit, not wireless).
                "signal_dbm": levels.get(a.ifname),
                "gateway": {
                    "ipv4": gw_ipv4,
                    "ipv4_reachable": gw_reachable,
                    "ipv6": "",
                    "ipv6_reachable": None,
                    "last_checked_at": now_wall,
                },
            },
            "health": {
                "state": state,
                "severity": severity,
                "since": dead_since if is_dead else None,
                "checks": verdict.checks,
                "reason": verdict.reason,
            },
            "policy": {
                "eligible": a.managed,
                "preferred": (role == "client" and not quarantined),
                "quarantined": quarantined,
                "action": action,
                "last_action": last_action,
                "next_action_after": next_after,
                "resets_24h": recent_reset_count,
                "reset_budget_24h": ctx.USB_MAX_RESETS_PER_WINDOW,
                "warning": warning,
                # Demoted/held back out of service after repeated no-IP failures:
                # the no-IP retry budget is spent for this adapter.
                "held_back": bool(noip_suppressed),
                # No-IP failure count: the meaningful number for a
                # held-back / transient-no-IP adapter, which the dead-PHY reset
                # ledger ("resets_24h") never ticks.  The web card renders this
                # published field directly; schema-additive.
                "noip_failures": noip_count,
                # Empty adoption-scan streak: how many consecutive scans of an
                # idle USB candidate returned zero rows, and the threshold at
                # which the shared unusable-USB remediation fires.  Count is 0
                # when the adapter has no streak recorded.
                "empty_scan_streak": {
                    "count": empty_scan_streaks.get(a.stable_id, 0),
                    "threshold": ctx.EMPTY_SCAN_RESET_STREAK,
                },
                # Failure-mode reason passed to quarantine_adapter; "" when not
                # currently quarantined (cleared alongside quarantined_until on
                # expiry, so it never outlives the quarantine it describes).
                "quarantine_reason": rf.quarantined_reason if quarantined else "",
            },
            "last_activation_failure": last_activation_failure,
        })

    client_ok = any_healthy
    active_path_ok = bool((wired_ok or client_ok) and not in_setup)
    online_path = active_path_ok

    primary_ifname = ""
    primary_kind = ""
    wifi_primary_ifname = ""
    wifi_primary_kind = ""
    if active_ifname and any(
        r["ifname"] == active_ifname and r["health"]["state"] == "healthy"
        for r in adapter_records
    ):
        wifi_primary_ifname = active_ifname
        wifi_primary_kind = next(r["kind"] for r in adapter_records if r["ifname"] == active_ifname)

    wired_primary_ifname = _primary_wired_ifname(addresses) if wired_ok else ""

    if wifi_primary_ifname and wired_primary_ifname:
        wifi_has_default = bool(adapter_default_gateways.get(wifi_primary_ifname))
        wired_has_default = bool(wifi_net.default_gateway_ipv4(wired_primary_ifname))
        if wifi_has_default and not wired_has_default:
            primary_ifname = wifi_primary_ifname
            primary_kind = wifi_primary_kind
        else:
            primary_ifname = wired_primary_ifname
            primary_kind = "ethernet"
    elif wifi_primary_ifname:
        primary_ifname = wifi_primary_ifname
        primary_kind = wifi_primary_kind
    elif wired_primary_ifname:
        primary_ifname = wired_primary_ifname
        primary_kind = "ethernet"

    primary_ipv4, primary_ipv6 = (
        _primary_addresses(addresses, primary_ifname) if primary_ifname else ("", "")
    )
    primary_gateway = wifi_net.default_gateway_ipv4(primary_ifname) if primary_ifname else ""
    primary_ipv4_info = (
        _primary_ipv4_info(addresses, primary_ifname, primary_gateway)
        if primary_ifname else {"address": "", "prefixlen": None, "netmask": "", "gateway": ""}
    )
    primary_ssid = ""
    wifi_primary = primary_ifname if primary_kind in _WIFI_KINDS else ""
    if primary_kind in _WIFI_KINDS:
        # The SSID of the profile active on the primary (not the committed
        # one, so this stays truthful in the transient active != committed
        # window), from the pass's device list and the profile cache.  Works
        # for a hidden network too, which a scan list never shows.
        conn = wifi_net.get_active_wifi_connection_name(primary_ifname)
        primary_ssid = wifi_net.get_connection_ssid(conn) if conn else ""
    configured_ssid = ""
    if ctx.configured_ssid is not None:
        try:
            configured_ssid = ctx.configured_ssid() or ""
        except Exception:
            configured_ssid = ""

    if in_setup:
        device_state = "setup_mode"
    elif reboot_retry_after == float("inf"):
        device_state = "reboot_pending"
    elif online_path:
        device_state = "degraded" if (using_fallback or any_unhealthy) else "online"
    elif dead_ifname:
        device_state = "recovering"
    else:
        device_state = "offline"

    hotspot_reason = ""
    hotspot_ssid = ""
    hotspot_clients = None
    with ctx.state_lock:
        saved_ssid_visible = bool(ctx.STATE.saved_ssid_visible)
        saved_ssid = ctx.STATE.saved_ssid_name
    if in_setup:
        with ctx.state_lock:
            session = ctx.STATE.hotspot
        hotspot_reason = session.purpose.value if session else ""
        hotspot_ssid = session.ssid if session else ""
        if hotspot_ifname:
            hotspot_clients = ctx.hotspot_station_count(hotspot_ifname)

    if in_setup or last_active_path_seen is None:
        no_active_age = None
        no_active_remaining = None
    else:
        no_active_age = max(0.0, now_monotonic - last_active_path_seen)
        no_active_remaining = max(0.0, ctx.NO_ACTIVE_PATH_REBOOT_AFTER - no_active_age)

    if wifi_configured is None:
        lookup = ctx.is_wifi_configured
        wifi_configured = bool(lookup()) if lookup else False

    # Publish the authoritative STATE.mode the loop applies from the pure
    # next_mode() classifier each pass (set just before publish).  Standalone
    # diagnostic/test builds reflect the current STATE.mode.
    with ctx.state_lock:
        mode_value = ctx.STATE.mode.value
        monitor_phase = ctx.SNAPSHOT_STATE.monitor_phase

    return {
        "schema_version": wifi_net.NETWORK_STATUS_SCHEMA_VERSION,
        "updated_at": now_wall,
        # How fresh the facts are: a full pass checked them at
        # last_full_pass_at; a cheap tick may republish the signal since.
        "monitor": {
            "last_full_pass_at": now_wall,
            "last_tick": "full",
            "phase": monitor_phase,
        },
        "device": {
            "state": device_state,
            "mode": mode_value,
            # True when the client is running on the built-in radio as a fallback
            # because a configured USB path failed/was demoted: lets the
            # web card say "running on on-board WiFi".
            "using_builtin_fallback": bool(using_fallback),
            "primary_ifname": primary_ifname,
            "primary_kind": primary_kind,
            "primary_ssid": primary_ssid,
            "primary_ipv4": primary_ipv4,
            "primary_ipv4_info": primary_ipv4_info,
            "primary_ipv6": primary_ipv6,
            # Whether a Wi-Fi network is saved on the device.
            "wifi_configured": bool(wifi_configured),
            # The SSID of the saved (committed) network, joined or not.
            "configured_ssid": configured_ssid,
            # The primary Wi-Fi interface's signal, graded as the dial grades it.
            "primary_signal": _primary_signal(
                levels, wifi_primary, _band(ctx, wifi_primary), now_wall),
        },
        "hotspot": {
            "active": bool(hotspot_ifname),
            "ifname": hotspot_ifname,
            "reason": hotspot_reason,
            # The hotspot's advertised name; empty until it is up.
            "ssid": hotspot_ssid,
            "clients": hotspot_clients,
            "saved_ssid_visible": saved_ssid_visible,
            "saved_ssid": saved_ssid,
        },
        "connectivity": {
            "active_path_ok": active_path_ok,
            "client_ok": client_ok,
            "wired_carrier": bool(wired_connected),
            "wired_ok": bool(wired_ok),
            "last_active_path_seen_monotonic": last_active_path_seen,
            "no_active_path_age_seconds": no_active_age,
            "no_active_path_reboot_after_seconds": ctx.NO_ACTIVE_PATH_REBOOT_AFTER,
            "no_active_path_reboot_remaining_seconds": no_active_remaining,
        },
        "logging": {
            "effective_level": _effective_log_level_name(ctx),
            "default_level": default_level or "info",
            "temporary_level_expires_at": temp_expires,
        },
        "roaming": {
            "managed": bool(roaming_managed),
        },
        "radio": _radio_block(ctx, adapters, txpower_level, now_monotonic),
        "adapters": adapter_records,
    }


def _radio_block(ctx, adapters: list, level: str, now: float) -> dict:
    """The built-in radio's transmit power: the chosen level and what the radio reports.

    ``builtin_present`` is False when there is no built-in radio to apply the
    level to (USB-only, or the onboard radio disabled).
    """
    builtin = next((a.ifname for a in adapters if getattr(a, "is_builtin", False)), "")
    reported = None
    if builtin and ctx.reported_txpower_dbm is not None:
        try:
            reported = ctx.reported_txpower_dbm(builtin, now)
        except Exception:
            reported = None
    return {
        "txpower": level,
        "txpower_dbm": wifi_net.TXPOWER_LEVELS_MBM.get(level, 0) // 100,
        "builtin_present": bool(builtin),
        "reported_dbm": reported,
    }


def publish_network_status(ctx, adapters: Optional[list] = None,
                           wired_connected: Optional[bool] = None,
                           wired_ok: Optional[bool] = None,
                           addresses: Optional[dict] = None,
                           health_fn=None,
                           wifi_configured: Optional[bool] = None) -> None:
    """Build and publish the latest runtime status snapshot in memory."""
    global _status_schema_logged
    try:
        snapshot = build_network_status_snapshot(
            ctx, adapters, wired_connected, wired_ok, addresses, health_fn, wifi_configured)
        snapshot["ok"] = True
        with ctx.state_lock:
            ctx.SNAPSHOT_STATE.network_status_snapshot = snapshot
            ctx.SNAPSHOT_STATE.network_status_updated_at = snapshot.get("updated_at")
            ctx.SNAPSHOT_STATE.last_full_pass_wall = snapshot["monitor"]["last_full_pass_at"]
        if not _status_schema_logged:
            _status_schema_logged = True
            logger.info("Network status snapshot schema v%d initialised in memory",
                        wifi_net.NETWORK_STATUS_SCHEMA_VERSION)
        else:
            logger.debug("Published network status snapshot")
    except Exception as e:
        logger.warning("Network status snapshot publish failed: %s", e)


# ---- Signal readings and cheap-tick republishing ----
#
# A full pass publishes a whole new snapshot.  Between full passes the loop
# may republish only the signal fields; it never mutates a published
# snapshot (/network_status serialises the reference outside the lock), so
# every republish builds new dicts for the parts it changes and shares the
# rest by reference.

def _signal_levels(ctx) -> dict:
    """{ifname: dBm or None} from the context's reader, {} without one."""
    if ctx.read_signal_levels is None:
        return {}
    try:
        return ctx.read_signal_levels() or {}
    except Exception:
        return {}


def _band(ctx, ifname: str) -> str:
    """The band *ifname* is associated on, "" when unknown or not Wi-Fi."""
    if not ifname or ctx.read_band is None:
        return ""
    try:
        return ctx.read_band(ifname) or ""
    except Exception:
        return ""


def _primary_signal(levels: dict, ifname: str, band: str, read_at: float) -> dict:
    """The ``device.primary_signal`` block for the primary Wi-Fi *ifname*
    ("" when the primary is not Wi-Fi)."""
    dbm = levels.get(ifname) if ifname else None
    return {
        "dbm": dbm,
        "grade": wifi_signal.grade_from_dbm(dbm) if dbm is not None else "",
        "band": band if ifname else "",
        "read_at": read_at,
    }


def _quantised(dbm) -> Optional[tuple]:
    """A reading as compared for republishing: its grade and nearest 5 dB, so
    a decibel or two of jitter does not republish every tick."""
    if dbm is None:
        return None
    return wifi_signal.grade_from_dbm(dbm), int(round(dbm / 5.0)) * 5


def publish_signal_refresh(ctx, levels: dict) -> bool:
    """Republish the signal fields from *levels* when a quantised reading moved.

    Compares each published adapter's ``facts.signal_dbm`` and the primary's
    reading with *levels*; when none moved by a grade or 5 dB, nothing is
    published.  Otherwise publishes a copy of the current snapshot whose
    ``device``, ``adapters``, each adapter's ``facts`` and the ``monitor``
    block are new dicts with the readings replaced, ``updated_at`` set and
    ``monitor.last_tick`` "cheap"; everything else is shared, and nothing
    already published is written to.  Before the first full pass this does
    nothing.  Returns True when it published.
    """
    with ctx.state_lock:
        snap = ctx.SNAPSHOT_STATE.network_status_snapshot
    if not snap or "monitor" not in snap:
        return False
    adapters = snap.get("adapters") or []
    moved = any(_quantised(rec.get("facts", {}).get("signal_dbm")) != _quantised(levels.get(rec.get("ifname")))
                for rec in adapters)
    if not moved:
        return False
    now_wall = time.time()
    device = dict(snap["device"])
    old_primary = device.get("primary_signal") or {}
    primary_ifname = device.get("primary_ifname", "") if device.get("primary_kind") in _WIFI_KINDS else ""
    device["primary_signal"] = _primary_signal(levels, primary_ifname, old_primary.get("band", ""), now_wall)
    new_adapters = []
    for rec in adapters:
        rec = dict(rec)
        rec["facts"] = dict(rec.get("facts", {}))
        rec["facts"]["signal_dbm"] = levels.get(rec.get("ifname"))
        new_adapters.append(rec)
    monitor = dict(snap["monitor"])
    monitor["last_tick"] = "cheap"
    fresh = dict(snap)
    fresh.update(device=device, adapters=new_adapters, monitor=monitor, updated_at=now_wall)
    with ctx.state_lock:
        if ctx.SNAPSHOT_STATE.network_status_snapshot is not snap:
            return False   # a full pass published meanwhile; it is newer
        ctx.SNAPSHOT_STATE.network_status_snapshot = fresh
        ctx.SNAPSHOT_STATE.network_status_updated_at = now_wall
    logger.debug("Republished Wi-Fi signal readings")
    return True


def publish_monitor_phase(ctx, phase: str) -> None:
    """Record the monitor loop's cadence *phase* and, when a snapshot is
    published, republish it with the new phase (copy-on-write, as above)."""
    with ctx.state_lock:
        ctx.SNAPSHOT_STATE.monitor_phase = phase
        snap = ctx.SNAPSHOT_STATE.network_status_snapshot
        if not snap or "monitor" not in snap or snap["monitor"].get("phase") == phase:
            return
        fresh = dict(snap)
        fresh["monitor"] = dict(snap["monitor"], phase=phase)
        ctx.SNAPSHOT_STATE.network_status_snapshot = fresh
