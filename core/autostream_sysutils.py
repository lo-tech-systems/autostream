"""autostream_sysutils.py

Copyright (c) 2025 Lo-tech Systems Limited. All rights reserved.

This module contains system-level functions e.g. reboot helper
"""


from pathlib import Path
import subprocess
import shutil
import socket
import re
import logging
import os
import tempfile
import time
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, IO, Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Atomic file writer
# ---------------------------------------------------------------------------

def atomic_write_file(
    path: "str | Path",
    writer: Callable[[IO], None],
    *,
    preserve_mode: bool = True,
    mode: Optional[int] = None,
) -> None:
    """Write to *path* atomically: temp file -> writer() -> fsync -> os.replace.

    *writer* receives an open text-mode file object and is responsible for
    writing all content.  The destination file is only replaced once the
    write and fsync have both succeeded, so a crash or kill mid-write leaves
    the original file intact.

    If *preserve_mode* is True (the default) and the destination file already
    exists, its permission bits are copied to the temporary file before the
    rename so the replacement inherits the same mode.

    If *mode* is given, the temporary file gets exactly those permission bits
    before *writer* runs (so the content is never readable more widely), and
    *preserve_mode* is ignored. A failure to set it is raised, because a mode
    asked for by name is a security property.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    kept_mode: Optional[int] = None
    if preserve_mode and mode is None:
        try:
            kept_mode = path.stat().st_mode
        except FileNotFoundError:
            pass
        except Exception:
            pass

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp = Path(tmp_name)
    if mode is not None:
        try:
            os.chmod(tmp, mode)
        except Exception:
            os.close(fd)
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            writer(fh)
            fh.flush()
            os.fsync(fh.fileno())

        if kept_mode is not None:
            try:
                os.chmod(tmp, kept_mode)
            except Exception:
                logger.warning("atomic_write_file: could not apply mode to %s", tmp)

        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise

SDCARD_HEALTH_JSON_FILE = Path("/var/lib/autostream/sdcardhealth.json")
SDCARD_HEALTH_STATUS_FILE = Path("/var/lib/autostream/sdcardhealth-status.json")
SDCARD_SYSFS_DEVICE = Path("/sys/block/mmcblk0/device")
SDMON_BIN = Path("/usr/local/sbin/sdmon")

# SD card health bands, shared by the web UI and the dial. The storage guard
# supervisor script keeps its own copy of the low, recover and stale values (it
# is stdlib-only and runs as root outside the app tree); a test keeps the
# copies equal.
SD_HEALTH_FAILING_THRESHOLD = 10    # a reading below this is failing
SD_HEALTH_FAILING_RECOVER_THRESHOLD = 15  # failing clears only once strictly above this
SD_HEALTH_LOW_THRESHOLD = 20        # a reading below this raises the warning
SD_HEALTH_RECOVER_THRESHOLD = 25    # a warning clears only once strictly above this
SD_HEALTH_STALE_HOURS = 36          # a health file older than this is not a current reading

SD_LEVEL_OK = "ok"
SD_LEVEL_LOW = "low"
SD_LEVEL_FAILING = "failing"

SD_CARD_TITLE = "microSD card"


def sd_level(percent: "int | None", previous: str = SD_LEVEL_OK) -> str:
    """The microSD wear level for a life-left percentage: "failing" below 10 %
    until above 15 %, "low" below 20 % until above 25 %, else "ok". Unknown is
    "ok". *previous* is the level held from the last reading."""
    if percent is None:
        return SD_LEVEL_OK
    if percent < SD_HEALTH_FAILING_THRESHOLD or (
            previous == SD_LEVEL_FAILING and percent <= SD_HEALTH_FAILING_RECOVER_THRESHOLD):
        return SD_LEVEL_FAILING
    if percent < SD_HEALTH_LOW_THRESHOLD or (
            previous in (SD_LEVEL_LOW, SD_LEVEL_FAILING) and percent <= SD_HEALTH_RECOVER_THRESHOLD):
        return SD_LEVEL_LOW
    return SD_LEVEL_OK


def format_day(iso: "str | None") -> str:
    """An ISO 8601 date or date and time as "3 Mar 2026"; "" when *iso* is
    missing or does not parse."""
    try:
        day = datetime.fromisoformat(str(iso).strip())
    except (TypeError, ValueError):
        return ""
    return f"{day.day} {day:%b %Y}"


def sd_card_text(level: str, percent: int, read_at: "str | None" = None) -> "tuple[str, str, str]":
    """The title, message and detail of the microSD wear warning for a non-ok
    *level*: the message says what to do, the detail how much life is left and,
    when *read_at* (ISO 8601) is known, when it was read."""
    urgency = "now" if level == SD_LEVEL_FAILING else "soon"
    detail = f"{percent}% of its life left."
    day = format_day(read_at)
    if day:
        detail += f" Read {day}."
    return SD_CARD_TITLE, f"Replace {urgency}", detail

# Manufacturer-id families that appear in the health tool's own support
# table. Advisory only: a consumer card from the same manufacturer shares
# the id, so this says "worth trying", not "known to work" -- only an
# actual probe (sdcard_health_check()) proves support.
SDCARD_LIKELY_SUPPORTED_MANFIDS = {0x03, 0x27, 0x74, 0xfe}

# Methods accepted by the sdcard-health-* autostream_admin verbs, matching
# the health tool's own vendor-query dialects.
SDCARD_HEALTH_METHODS = frozenset({
    "auto", "sandisk", "adata", "transcend", "micron", "swissbit", "2step", "innodisk",
})

OS_RELEASE_FILE = Path("/etc/os-release")

# Privileged helper (installed outside /opt/autostream)
AUTOSTREAM_ADMIN_BIN = os.environ.get("AUTOSTREAM_ADMIN_BIN", "/usr/local/libexec/autostream/autostream_admin")


@dataclass(frozen=True)
class StaticSystemFacts:
    os_pretty_name: str = "unknown"
    os_version_id: str = "unknown"
    os_version_codename: str = "unknown"
    raspberry_pi_model: str = "unknown"
    nginx_version: str = "unknown"


_static_system_facts: StaticSystemFacts | None = None


# ---------------------------------------------------------------------------
# Service lifecycle log lines
# ---------------------------------------------------------------------------

LIFECYCLE_LOGGER = "autostream.lifecycle"


def log_lifecycle(message: str, *args) -> None:
    """Write a service lifecycle line (starting, stopping) to the service's
    log whatever its configured level. The services run at WARNING by
    default to spare the SD card, which would otherwise drop the one line a
    log bundle most needs: which version was running, and when it started.
    The record goes straight to each of the root logger's handlers, so
    neither a logger's nor a handler's level can filter it; handler filters
    and locking still apply. Never raises."""
    try:
        logger = logging.getLogger(LIFECYCLE_LOGGER)
        record = logger.makeRecord(logger.name, logging.INFO, __file__, 0, message, args, None)
        for handler in logging.getLogger().handlers:
            handler.handle(record)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# AP SSID helper
# ---------------------------------------------------------------------------

def get_ap_ssid(ifname: str = "wlan0") -> str:
    """Return the AP SSID for the given interface based on its MAC address.

    Format: autostream_XXXX where XXXX are the last four hex digits of the MAC.
    Falls back to autostream_SETUP if the MAC cannot be read.
    """
    try:
        mac = Path(f"/sys/class/net/{ifname}/address").read_text(
            encoding="ascii", errors="ignore"
        ).strip().replace(":", "")
        suffix = mac[-4:].upper() if len(mac) >= 4 else "0000"
        return f"autostream_{suffix}"
    except Exception:
        return "autostream_SETUP"

# ---------------------------------------------------------------------------
# Command helpers
# ---------------------------------------------------------------------------

def run_cmd(
    cmd: list[str],
    timeout: float | None = None,
    log_cmd: list[str] | None = None,
    warn_on_failure: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run a command, logging stderr on failure, but never raising.

    Returns a CompletedProcess for further inspection.
    Pass warn_on_failure=False for best-effort probes whose failure is expected
    and should not appear in the log (e.g. optional nmcli fields absent from
    older NetworkManager builds).
    """
    safe_cmd = log_cmd if log_cmd is not None else cmd
    try:
        kwargs: dict = {
            "capture_output": True,
            "text": True,
        }
        if timeout is not None:
            kwargs["timeout"] = timeout

        result: subprocess.CompletedProcess[str] = subprocess.run(
            cmd,
            **kwargs,
        )
        if result.returncode != 0 and warn_on_failure:
            logger.warning(
                "Command failed: %s (rc=%s, stderr=%s)",
                " ".join(safe_cmd),
                result.returncode,
                (result.stderr or "").strip(),
            )
        return result
    except subprocess.TimeoutExpired:
        logger.warning(
            "Command timed out: %s (timeout=%ss)",
            " ".join(safe_cmd),
            timeout,
        )
        # Provide a consistent return type.
        return subprocess.CompletedProcess(
            cmd,
            124,  # common timeout rc (like GNU timeout)
            stdout="",
            stderr=f"timeout after {timeout}s" if timeout is not None else "timeout",
        )
    except Exception:
        logger.exception("Exception while running command: %s", " ".join(safe_cmd))
        # Provide a consistent return type.
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

_last_prime: dict[tuple[str, str], float] = {}

def prime_gateway(gw: str, ifname: str, min_interval: float = 5.0) -> None:
    """Send a single ping through *ifname* to populate the kernel neighbour table.

    Keyed by (gw, ifname) so priming one interface does not suppress priming
    another that shares the same gateway address.  We do not treat ping
    success/failure as connectivity evidence; it only nudges the neighbour cache.
    """
    if not gw or not ifname:
        return
    try:
        now = time.monotonic()
        key = (gw, ifname)
        last = _last_prime.get(key, 0.0)
        if now - last < min_interval:
            return
        # A no-reply exit (ping rc=1) is an expected outcome for a best-effort
        # nudge, not a command failure, so it must not log a WARNING; the
        # health verdict comes from the neighbour-table state afterwards.
        result = run_cmd(
            ["ping", "-I", ifname, "-c", "1", "-W", "1", gw],
            timeout=2, warn_on_failure=False,
        )
        if result.returncode != 0:
            logger.debug(
                "Gateway prime ping got no reply on %s (gw=%s, rc=%s)",
                ifname, gw, result.returncode,
            )
        _last_prime[key] = now
    except Exception:
        # Never fail hard due to priming; it's a best-effort nudge.
        pass



# ---------------------------------------------------------------------------
# Privileged helper wrapper (sudo)
# ---------------------------------------------------------------------------

def run_admin_cmd(
    args: list[str],
    timeout: float | None = 10.0,
) -> subprocess.CompletedProcess[str]:
    """Run autostream_admin via sudo (non-interactive).

    This assumes a tight sudoers rule for the web user, and that the helper is
    installed at AUTOSTREAM_ADMIN_BIN (default /usr/local/libexec/autostream/autostream_admin).
    """
    cmd = ["sudo", "-n", AUTOSTREAM_ADMIN_BIN, *args]
    # For logs, avoid leaking the full filesystem path if you prefer;
    # but keep enough detail to diagnose failures.
    log_cmd = ["sudo", "-n", "autostream_admin", *args]
    return run_cmd(cmd, timeout=timeout, log_cmd=log_cmd)


def process_running(name: str, proc: "Path | str" = "/proc") -> bool:
    """Whether a process whose command name is *name* exists, read from the
    comm files under /proc (readable by any user). A process that exits
    while the scan runs is skipped."""
    try:
        entries = list(Path(proc).iterdir())
    except OSError:
        return False
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            if (entry / "comm").read_text(encoding="utf-8", errors="replace").strip() == name:
                return True
        except OSError:
            continue
    return False


# ---------------------------------------------------------------------------
# Startup system diagnostics
# ---------------------------------------------------------------------------

def _strip_env_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        value = value[1:-1]
    return value


def get_os_release_info(path: Path | str = OS_RELEASE_FILE) -> dict[str, str]:
    """Parse /etc/os-release without sourcing it."""
    info = {
        "pretty_name": "unknown",
        "version_id": "unknown",
        "version_codename": "unknown",
    }
    try:
        for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = _strip_env_quotes(value)
            if key == "PRETTY_NAME":
                info["pretty_name"] = value or "unknown"
            elif key == "VERSION_ID":
                info["version_id"] = value or "unknown"
            elif key == "VERSION_CODENAME":
                info["version_codename"] = value or "unknown"
    except Exception:
        pass
    return info


def get_nginx_version() -> str:
    """Return the installed NGINX version string, or "unknown" if unavailable."""
    result = run_cmd(["nginx", "-v"], timeout=2.0, warn_on_failure=False)
    if result.returncode != 0:
        return "unknown"
    text = " ".join(
        part.strip()
        for part in (result.stderr, result.stdout)
        if part and part.strip()
    )
    if not text:
        return "unknown"
    m = re.search(r"nginx version:\s*(\S+)", text)
    if m:
        return m.group(1).strip() or "unknown"
    m = re.search(r"\b(nginx/\S+)", text)
    if m:
        return m.group(1).strip() or "unknown"
    return "unknown"


def audit_static_system_facts() -> StaticSystemFacts:
    """Collect startup static system facts once, store them, and log them."""
    global _static_system_facts

    os_info = get_os_release_info()
    try:
        from autostream_system_stats import get_raspberry_pi_model
        rpi_model = get_raspberry_pi_model()
    except Exception:
        rpi_model = "unknown"

    facts = StaticSystemFacts(
        os_pretty_name=os_info.get("pretty_name") or "unknown",
        os_version_id=os_info.get("version_id") or "unknown",
        os_version_codename=os_info.get("version_codename") or "unknown",
        raspberry_pi_model=rpi_model or "unknown",
        nginx_version=get_nginx_version(),
    )
    _static_system_facts = facts

    logger.info(
        "System audit: OS=%r version_id=%s codename=%s",
        facts.os_pretty_name,
        facts.os_version_id,
        facts.os_version_codename,
    )
    logger.info("System audit: Device=%r", facts.raspberry_pi_model)
    logger.info("System audit: NGINX version=%r", facts.nginx_version)
    return facts


def get_static_system_facts() -> StaticSystemFacts:
    """Return the startup-collected static system facts, or unknown defaults."""
    return _static_system_facts or StaticSystemFacts()



# ---------------------------------------------------------------------------
# Reboot request helper
# ---------------------------------------------------------------------------

def reboot_system(reason: str = "UserRequestNormal", delay_s: int | None = None) -> bool:
    """Request a reboot via the privileged autostream_admin helper.

    Returns True if the reboot was accepted, False if rate-limited or failed.
    Possible values for `reason`: AutostreamUpdate, UserRequestNormal,
    UserRequestSystemError, NetworkDown.
    """
    reason = (reason or "").strip()
    if not reason:
        reason = "UserRequestNormal"

    args: list[str] = ["reboot"]
    if delay_s is not None:
        try:
            d = int(delay_s)
        except Exception:
            d = 0
        if d > 0:
            args += ["--delay", str(d)]

    args.append(reason)

    p = run_admin_cmd(args, timeout=10.0)
    if p.returncode == 0:
        if delay_s and int(delay_s) > 0:
            logger.info("Delayed reboot requested via autostream_admin: delay=%ss reason=%s", delay_s, reason)
        else:
            logger.info("Reboot requested via autostream_admin: %s", reason)
        return True

    if p.returncode == 2:
        logger.info(
            "Reboot request rate-limited by autostream_admin: %s (will retry later)",
            reason,
        )
        return False

    logger.error(
        "Reboot request via autostream_admin failed (rc=%s, stderr=%s)",
        p.returncode,
        (p.stderr or "").strip(),
    )
    return False


# ---------------------------------------------------------------------------
# Factory reset request helper
# ---------------------------------------------------------------------------

def factory_reset_system() -> None:
    """Request a factory reset via the privileged autostream_admin helper.

    The helper schedules the actual reset as a transient systemd unit (to
    escape the autostream.service cgroup) and returns immediately, so this
    function returns before the reset sequence begins. The caller should
    navigate the user to the nginx-served /offline/resetting holding page
    immediately after calling this function.

    Raises RuntimeError if the scheduling call fails.
    """
    p = run_admin_cmd(["factory-reset"], timeout=15.0)
    if p.returncode == 0:
        logger.info("Factory reset scheduled via autostream_admin")
        return
    raise RuntimeError(
        f"Factory reset scheduling failed via autostream_admin "
        f"(rc={p.returncode}): {(p.stderr or '').strip()}"
    )


# ---------------------------------------------------------------------------
# Disk space & health related functions.
# ---------------------------------------------------------------------------

def get_root_disk_usage() -> tuple[int, int, int] | None:
    """Return (total_bytes, used_bytes, free_bytes) for the root filesystem, or None if unavailable."""
    try:
        du = shutil.disk_usage("/")
        return du.total, du.used, du.free
    except Exception:
        return None


def get_effective_memory_info(
    meminfo_path: "Path | str" = "/proc/meminfo",
) -> "tuple[int, int] | None":
    """Return (effective_free_mib, total_mib) from /proc/meminfo, or None if unavailable.

    *meminfo_path* defaults to the real system path; it is only overridden by
    tests.

    The effective-available figure is simply the kernel's MemAvailable
    estimate, with no swap adjustment: these appliances are autostream-owned
    and swap is zram-only, so treating swapped-out pages as extra
    memory pressure on top of MemAvailable double-charges them and can
    understate genuinely free headroom. Any admission/sizing floor is
    applied separately by the caller, not folded into this figure.
    """
    try:
        fields: dict = {}
        for line in Path(meminfo_path).read_text(encoding="utf-8").splitlines():
            key, _, rest = line.partition(":")
            rest = rest.strip()
            if rest.endswith("kB"):
                rest = rest[:-2].strip()
            fields[key.strip()] = int(rest)

        mem_total_kib = fields["MemTotal"]
        mem_available_kib = fields["MemAvailable"]

        return mem_available_kib // 1024, mem_total_kib // 1024
    except Exception:
        return None


def fmt_bytes(n: int) -> str:
    """Human-friendly bytes (GiB)."""
    try:
        gib = n / (1024**3)
        return f"{gib:.1f} GB"
    except Exception:
        return str(n)


def _coerce_float(value) -> float | None:
    try:
        return float(value)
    except Exception:
        return None


def _coerce_bool(value) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        v = value.strip().lower()
        if v in {"true", "yes", "1"}:
            return True
        if v in {"false", "no", "0"}:
            return False
    return None


def _parse_sdcard_health_percent(data: dict) -> int | None:
    success = _coerce_bool(data.get("success"))
    if success is not True:
        return None

    remaining: float | None = None

    if "enduranceRemainLifePercent" in data:
        remaining = _coerce_float(data.get("enduranceRemainLifePercent"))
    elif "healthStatusPercentUsed" in data:
        used = _coerce_float(data.get("healthStatusPercentUsed"))
        if used is not None:
            remaining = 100.0 - used

    if remaining is None:
        return None

    if remaining < -0.5 or remaining > 100.5:
        return None

    return max(0, min(100, int(round(remaining))))


# Public name for the dial's reader; the underscore name stays for existing callers.
parse_sdcard_health_percent = _parse_sdcard_health_percent


def get_sdcard_health_percent() -> int | None:
    """
    Return SD card remaining health as a rounded whole percent, or None if unavailable.

    Input file is expected to contain the full sdmon JSON output.
    """
    try:
        if not SDCARD_HEALTH_JSON_FILE.is_file():
            return None

        raw = SDCARD_HEALTH_JSON_FILE.read_text(encoding="utf-8").strip()
        if not raw:
            return None

        data = json.loads(raw)
        if not isinstance(data, dict):
            return None

        return _parse_sdcard_health_percent(data)
    except Exception:
        return None


def _read_json_dict(path: "str | Path") -> dict | None:
    """Read and parse a JSON file, returning None on any error or non-dict."""
    try:
        raw = Path(path).read_text(encoding="utf-8").strip()
        if not raw:
            return None
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _read_sdcard_sysfs_field(sysfs_dir: Path, name: str) -> str:
    try:
        return (sysfs_dir / name).read_text(encoding="utf-8", errors="replace").strip()
    except Exception:
        return ""


def _parse_sdcard_hex_field(raw: str) -> int | None:
    """Parse a sysfs hex attribute (e.g. "0x000003" or "03") to an int."""
    if not raw:
        return None
    try:
        return int(raw, 16)
    except ValueError:
        return None


def sdcard_card_identity(sysfs_dir: Path = SDCARD_SYSFS_DEVICE) -> dict:
    """Read the card's manufacturer id, OEM id, name and serial from sysfs.

    These attributes were read by the kernel at boot and cost nothing to
    read again here; nothing about this touches the card itself, unlike
    the vendor health query. Never raises: a missing sysfs directory (no
    card, or a non-MMC boot device) yields empty/None fields and
    likely_supported=False.
    """
    sysfs_dir = Path(sysfs_dir)
    manfid = _parse_sdcard_hex_field(_read_sdcard_sysfs_field(sysfs_dir, "manfid"))
    oemid = _parse_sdcard_hex_field(_read_sdcard_sysfs_field(sysfs_dir, "oemid"))
    name = _read_sdcard_sysfs_field(sysfs_dir, "name")
    serial = _read_sdcard_sysfs_field(sysfs_dir, "serial")
    return {
        "manfid": manfid,
        "oemid": oemid,
        "name": name,
        "serial": serial,
        "likely_supported": manfid in SDCARD_LIKELY_SUPPORTED_MANFIDS if manfid is not None else False,
    }


def sdcard_health_state() -> dict:
    """Assemble the SD card health monitoring state for the Setup/About pages.

    Merges the wrapper's status file (SDCARD_HEALTH_STATUS_FILE), the
    card's sysfs identity, and the parsed health percentage
    (get_sdcard_health_percent()). A status record whose serial does not
    match the card currently in the slot describes a different card -- an
    SD image was cloned onto another card, or the card was swapped -- so
    it is reported as check "none" with no reason rather than claiming a
    result that was never measured on the card actually present. Never
    raises.
    """
    identity = sdcard_card_identity(SDCARD_SYSFS_DEVICE)
    card_serial = identity.get("serial") or ""

    status = _read_json_dict(SDCARD_HEALTH_STATUS_FILE)
    if status is None:
        try:
            tool_present = SDMON_BIN.exists()
        except Exception:
            tool_present = False
        state = {
            "tool_present": tool_present,
            "timer_enabled": False,
            "method": "auto",
            "check": "none",
            "serial": "",
            "at": "",
            "reason": "",
        }
    else:
        state = {
            "tool_present": bool(status.get("tool_present")),
            "timer_enabled": bool(status.get("timer_enabled")),
            "method": str(status.get("method") or "auto"),
            "check": str(status.get("check") or "none"),
            "serial": str(status.get("serial") or ""),
            "at": str(status.get("at") or ""),
            "reason": str(status.get("reason") or ""),
        }
        if state["serial"] and state["serial"] != card_serial:
            state["check"] = "none"
            state["reason"] = ""

    state["card"] = identity
    state["health_percent"] = get_sdcard_health_percent()
    health_json = _read_json_dict(SDCARD_HEALTH_JSON_FILE)
    state["last_sampled_at"] = health_json.get("date") if health_json else None
    if not state["timer_enabled"]:
        # Monitoring is off: never report a reading, however recent, as current.
        state["health_percent"] = None
        state["last_sampled_at"] = None
    return state


def sdcard_health_reading() -> "tuple[Optional[int], Optional[str]]":
    """Return the SD card's remaining-health percent and the date it was read,
    but only while monitoring is enabled; otherwise (None, None).

    Reads the status file's timer_enabled flag directly rather than going
    through sdcard_health_state(), so callers that only need the display
    values avoid the sysfs identity read that function also does. Never
    raises.
    """
    try:
        status = _read_json_dict(SDCARD_HEALTH_STATUS_FILE)
        if not status or not status.get("timer_enabled"):
            return None, None
        percent = get_sdcard_health_percent()
        if percent is None:
            return None, None
        health_json = _read_json_dict(SDCARD_HEALTH_JSON_FILE)
        return percent, (health_json.get("date") if health_json else None)
    except Exception:
        return None, None


def sdcard_health_display() -> Optional[int]:
    """Return the SD card's remaining-health percent, but only while monitoring is enabled."""
    return sdcard_health_reading()[0]


def _sdcard_health_validate_method(method: str) -> str:
    m = str(method or "").strip().lower()
    if m not in SDCARD_HEALTH_METHODS:
        raise ValueError(f"Invalid SD card health method: {method!r}")
    return m


def _sdcard_health_admin_call(args: list[str], timeout: float) -> tuple[bool, int, dict]:
    """Run one sdcard-health-* autostream_admin verb and parse its output.

    Returns (ok, exit_code, payload): ok is True only on exit 0. payload is
    the verb's stdout parsed as a JSON object when possible, else
    {"output": <raw text>}. run_admin_cmd() (via run_cmd()) never raises --
    a missing admin binary or a sudo failure that never runs the verb comes
    back as a CompletedProcess with returncode 1, which this maps the same
    way as any other non-zero exit.
    """
    p = run_admin_cmd(args, timeout=timeout)
    out = (p.stdout or "").strip()
    payload = _read_json_dict_from_text(out) if out else {}
    return p.returncode == 0, p.returncode, payload


def _read_json_dict_from_text(text: str) -> dict:
    try:
        data = json.loads(text)
    except ValueError:
        return {"output": text}
    return data if isinstance(data, dict) else {"output": text}


def sdcard_health_check(method: str) -> tuple[bool, int, dict]:
    """Run the guarded SD card health probe for *method* (never enables anything)."""
    m = _sdcard_health_validate_method(method)
    return _sdcard_health_admin_call(["sdcard-health-check", m], timeout=120.0)


def sdcard_health_enable(method: str) -> tuple[bool, int, dict]:
    """Enable scheduled SD card health monitoring using *method*."""
    m = _sdcard_health_validate_method(method)
    return _sdcard_health_admin_call(["sdcard-health-enable", m], timeout=30.0)


def sdcard_health_disable() -> tuple[bool, int, dict]:
    """Disable scheduled SD card health monitoring."""
    return _sdcard_health_admin_call(["sdcard-health-disable"], timeout=30.0)

# ---------------------------------------------------------------------------
# System Hostname Related functions.
# ---------------------------------------------------------------------------

def get_system_hostname() -> str:
    """Return the current system hostname."""
    try:
        return socket.gethostname()
    except Exception:
        return ""


def format_hostname(raw: str) -> str:
    """The hostname as shown to people: trimmed, without a ".local" suffix,
    and "autostream" when nothing is left."""
    hostname = str(raw or "").strip()
    if hostname.lower().endswith(".local"):
        hostname = hostname[:-6]
    return hostname.strip() or "autostream"


def set_system_hostname(new_hostname: str) -> None:
    """Set the system hostname and trigger mDNS announcements.

    Uses the privileged autostream_admin helper via sudo.
    """
    new_hostname = new_hostname.strip()
    if not new_hostname:
        return

    # conservative RFC 952/1123-style hostname validation
    if not re.fullmatch(
        r"[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
        r"(?:\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*",
        new_hostname,
    ):
        raise ValueError("Invalid hostname")

    p = run_admin_cmd(["sethostname", new_hostname], timeout=15.0)
    if p.returncode == 0:
        logger.info("Hostname change requested via autostream_admin: %s", new_hostname)
        return
    raise RuntimeError(
        f"Failed to set hostname via autostream_admin (rc={p.returncode}): {(p.stderr or '').strip()}"
    )

# ---------------------------------------------------------------------------
# File handling functions.
# ---------------------------------------------------------------------------

def tail_lines(path: str, n: int = 100) -> list[str]:
    """Return the last n lines of a text file efficiently."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            end = f.tell()
            size = 1024
            data = b""
            while end > 0 and data.count(b"\n") <= n:
                start = max(0, end - size)
                f.seek(start)
                chunk = f.read(end - start)
                data = chunk + data
                end = start
            return data.decode("utf-8", errors="replace").splitlines()[-n:]
    except Exception as e:
        return [f"[Error reading log file: {e}]"]


# ---------------------------------------------------------------------------
# Install state helpers
# ---------------------------------------------------------------------------

def get_install_state(path) -> dict:
    """Parse a KEY=VALUE env file without sourcing it.

    Strips surrounding single/double quotes from values; skips blank lines
    and lines beginning with '#'.  Returns a plain str->str dict.
    Silent on FileNotFoundError.
    """
    result: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                    value = value[1:-1]
                if key:
                    result[key] = value
    except FileNotFoundError:
        pass
    except Exception:
        logger.warning("get_install_state: could not read %s", path)
    return result


def set_nginx_verbose_logging(enabled: bool) -> bool:
    """Switch NGINX access logging between verbose (all requests) and normal (2xx suppressed).

    Calls autostream_admin set-nginx-access-log verbose|normal via sudo.
    Returns True on success; False on any failure.  Non-fatal: logs a warning.
    """
    mode = "verbose" if enabled else "normal"
    p = run_admin_cmd(["set-nginx-access-log", mode], timeout=10.0)
    if p.returncode == 0:
        return True
    logger.warning(
        "set_nginx_verbose_logging: admin call failed (rc=%s, mode=%s)", p.returncode, mode
    )
    return False


# Success marker for the journald DIAG-tier toggle. Written ONLY after the
# privileged admin call fully succeeded (drop-in written/removed AND journald
# restarted). Deliberately NOT the drop-in file itself: the admin script can
# write/remove the drop-in and then fail the journald restart, and inferring
# state from the drop-in's existence would short-circuit every later call and
# permanently mask the failed restart. Removed by the installer/uninstaller
# alongside the zz- override so an upgrade reset cannot be masked either.
_JOURNALD_STATE_MARKER = Path("/var/lib/autostream/journald-persistent.applied")


def set_journald_persistent(enabled: bool) -> bool:
    """Couple persistent journald storage to the DIAG (debug/spam) log tier.

    When *enabled* is True, writes a higher-priority drop-in
    (/etc/systemd/journald.conf.d/zz-autostream-diag-persistent.conf, sorting after
    99-autostream-storage.conf) forcing Storage=persistent and restarts
    systemd-journald. When False, removes the drop-in (falling back to the
    volatile baseline), restarts journald, and best-effort reclaims the
    persisted DIAG data.

    Calls autostream_admin set-journald-persistent on|off via sudo, mirroring
    set_nginx_verbose_logging's privilege mechanism. A success marker (see
    _JOURNALD_STATE_MARKER) makes repeat calls with an unchanged desired state
    free -- no sudo call, no journald restart -- while a failed or partial
    apply leaves no marker, so the next apply (including the storage guard's
    pending-reapply retry) re-drives the admin helper. Returns True on success
    (including already-applied); False on any failure. Non-fatal: logs a
    warning, never raises.
    """
    mode = "on" if enabled else "off"

    try:
        if _JOURNALD_STATE_MARKER.read_text(encoding="utf-8").strip() == mode:
            return True  # last fully-successful apply matches; nothing to do
    except OSError:
        pass  # no marker (or unreadable): fall through to the admin helper

    p = run_admin_cmd(["set-journald-persistent", mode], timeout=15.0)
    if p.returncode == 0:
        try:
            _JOURNALD_STATE_MARKER.write_text(mode + "\n", encoding="utf-8")
        except OSError as e:
            # Marker write failure just means the next apply repeats the
            # (idempotent) admin call; log and carry on.
            logger.warning(
                "set_journald_persistent: could not write state marker: %s", e
            )
        return True
    logger.warning(
        "set_journald_persistent: admin call failed (rc=%s, mode=%s)", p.returncode, mode
    )
    return False


# ---------------------------------------------------------------------------
# Bluetooth privileged actions
# ---------------------------------------------------------------------------

# What autostream_admin's bt-services-enable exits with, and prints as its
# last line, when the board's only Bluetooth radio is on the mini UART.
_BT_REFUSED_EXIT = 3
_BT_REFUSED_MINI_UART = "refused-mini-uart"
# bt_services_enable's message when it was refused for that reason.
BT_SERVICES_REFUSED = "Refused: the board's only Bluetooth radio is on the mini UART."


def _admin_answer(p: subprocess.CompletedProcess) -> str:
    """The admin's answer: its last line of output. The admin logs INFO
    lines to the same output first."""
    lines = (p.stdout or "").strip().splitlines()
    return lines[-1].strip() if lines else ""


def bt_services_enable() -> tuple[bool, str]:
    """Unmask, enable, and start the Bluetooth service set via autostream_admin.

    Calls `sudo autostream_admin bt-services-enable`, which unmasks/enables
    bluetooth.service, enables the bluealsa unit, disables bluealsa-aplay
    (it conflicts with our own capture pump), and enables+starts
    autostream_bluetooth.service. Returns (ok, human-readable message).
    Returns ``(False, BT_SERVICES_REFUSED)`` when the admin refused because
    the board's only radio is on the mini UART.
    """
    p = run_admin_cmd(["bt-services-enable"], timeout=30.0)
    if p.returncode == 0:
        return True, "Bluetooth services enabled."
    if p.returncode == _BT_REFUSED_EXIT and _admin_answer(p) == _BT_REFUSED_MINI_UART:
        return False, BT_SERVICES_REFUSED
    logger.warning("bt_services_enable: admin call failed (rc=%s)", p.returncode)
    return False, "Failed to enable Bluetooth services."


def bt_services_disable() -> tuple[bool, str]:
    """Disable and stop the Bluetooth service set via autostream_admin.

    Calls `sudo autostream_admin bt-services-disable`. Stopping
    bluetooth.service drops any active A2DP stream immediately; pairing
    bonds are preserved for re-enable. Returns (ok, human-readable message).
    """
    p = run_admin_cmd(["bt-services-disable"], timeout=30.0)
    if p.returncode == 0:
        return True, "Bluetooth services disabled."
    logger.warning("bt_services_disable: admin call failed (rc=%s)", p.returncode)
    return False, "Failed to disable Bluetooth services."


def bt_onboard_set(enabled: bool) -> tuple[bool, str, bool]:
    """Toggle the onboard Bluetooth radio (config.txt dtoverlay=disable-bt).

    Calls `sudo autostream_admin bt-onboard-on|bt-onboard-off`. The change
    only takes effect after a reboot, which this function does not perform
    -- the caller drives the existing reboot holding-page flow. Returns
    (ok, human-readable message, reboot_required). The admin answers
    ``reboot-required`` when it changed config.txt and ``no-change`` when
    it did not, as its last line of output; only a change needs a reboot.
    An answer that is neither is taken as a change, as before.
    """
    verb = "bt-onboard-on" if enabled else "bt-onboard-off"
    state = "enabled" if enabled else "disabled"
    p = run_admin_cmd([verb], timeout=30.0)
    if p.returncode != 0:
        logger.warning("bt_onboard_set: admin call failed (rc=%s, verb=%s)", p.returncode, verb)
        return False, f"Failed to set onboard Bluetooth ({state}).", False
    answer = _admin_answer(p)
    if answer == "no-change":
        return True, f"Onboard Bluetooth already {state}.", False
    if answer != "reboot-required":
        logger.warning("bt_onboard_set: unexpected admin answer %r (verb=%s)", answer, verb)
    return True, f"Onboard Bluetooth {state}; a reboot is required to take effect.", True
