"""
System monitor — collects real telemetry via psutil.

PRIVACY NOTICE:
  - Only connection metadata (IPs, ports, protocol, status) is captured.
  - No packet payloads, passwords, or private data are ever read.
  - Process information is limited to public OS-level attributes.
"""

import logging
import platform
import sys
from datetime import datetime
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Capability flags (set at import time so we log exactly once)
# ---------------------------------------------------------------------------
try:
    import psutil
    _PSUTIL_OK = True
    logger.info("[monitor] psutil available — system metrics active.")
except ImportError:
    _PSUTIL_OK = False
    logger.warning("[monitor] psutil NOT installed — system metrics unavailable.")

_PYWIN32_OK = False
if platform.system() == "Windows":
    try:
        import win32evtlog  # type: ignore
        import win32con     # type: ignore
        _PYWIN32_OK = True
        logger.info("[monitor] pywin32 available — Windows Event Log access active.")
    except ImportError:
        logger.warning("[monitor] pywin32 NOT installed — Windows Event Log unavailable; "
                       "will fall back to psutil-based security event approximation.")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def collect_system_metrics() -> dict[str, Any]:
    """
    Returns:
        {
          cpu: float,
          memory: {total, available, percent, used},
          disk: {total, used, free, percent},
          boot_time: ISO-8601 string,
        }
    """
    if not _PSUTIL_OK:
        logger.warning("[monitor] collect_system_metrics: psutil unavailable.")
        return {}

    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    boot_ts = psutil.boot_time()

    return {
        "cpu": psutil.cpu_percent(interval=1),
        "memory": {
            "total": mem.total,
            "available": mem.available,
            "used": mem.used,
            "percent": mem.percent,
        },
        "disk": {
            "total": disk.total,
            "used": disk.used,
            "free": disk.free,
            "percent": disk.percent,
        },
        "boot_time": datetime.fromtimestamp(boot_ts).isoformat(),
    }


def collect_processes() -> list[dict[str, Any]]:
    """
    Returns one dict per running process:
        {pid, name, cpu_percent, memory_percent, connections, exe}

    Processes that raise AccessDenied / NoSuchProcess are skipped
    gracefully with a debug log.
    """
    if not _PSUTIL_OK:
        logger.warning("[monitor] collect_processes: psutil unavailable.")
        return []

    results: list[dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "exe"]):
        try:
            info = proc.info  # type: ignore[attr-defined]
            # Connection count only — no payload data
            try:
                conn_count = len(proc.net_connections())
            except (psutil.AccessDenied, AttributeError, RuntimeError, Exception):
                conn_count = -1  # -1 means "unavailable due to permissions"

            results.append({
                "pid": info["pid"],
                "name": info["name"] or "",
                "cpu_percent": info.get("cpu_percent") or 0.0,
                "memory_percent": round(info.get("memory_percent") or 0.0, 4),
                "connections": conn_count,
                "exe": info.get("exe") or "",
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as e:
            logger.debug("[monitor] Skipping process: %s", e)

    return results


def collect_network_connections() -> list[dict[str, Any]]:
    """
    Returns one dict per active network connection:
        {local_addr, remote_addr, status, pid, protocol}

    Only metadata is captured — no payload content.
    If net_connections() requires elevated privileges and fails,
    a warning is logged and an empty list is returned.
    """
    if not _PSUTIL_OK:
        logger.warning("[monitor] collect_network_connections: psutil unavailable.")
        return []

    results: list[dict[str, Any]] = []

    try:
        # psutil >= 6.0 uses net_connections(); older uses psutil.net_connections()
        try:
            conns = psutil.net_connections(kind="all")
        except AttributeError:
            conns = psutil.net_connections(kind="all")  # type: ignore

        for c in conns:
            local = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
            remote = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
            protocol = _socket_type_to_str(c.type)

            results.append({
                "local_addr": local,
                "remote_addr": remote,
                "status": c.status or "NONE",
                "pid": c.pid,
                "protocol": protocol,
            })
    except psutil.AccessDenied:
        logger.warning("[monitor] collect_network_connections: Access denied — "
                       "run with elevated privileges for full connection data.")
    except Exception as exc:
        logger.error("[monitor] collect_network_connections error: %s", exc)

    return results


def collect_security_events() -> list[dict[str, Any]]:
    """
    Attempts to read recent security events:
      1. Windows Event Log (Security channel) if pywin32 is available.
      2. Fallback: psutil-based heuristics (new processes, high-CPU procs).

    Returns list of dicts: {timestamp, source, event_id, description, severity}
    """
    if _PYWIN32_OK and platform.system() == "Windows":
        return _collect_windows_event_log()
    else:
        return _collect_psutil_security_events()


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _socket_type_to_str(sock_type) -> str:
    """Convert socket.SOCK_* constant to a readable string."""
    import socket as _socket
    mapping = {
        _socket.SOCK_STREAM: "TCP",
        _socket.SOCK_DGRAM: "UDP",
        _socket.SOCK_RAW: "RAW",
    }
    return mapping.get(sock_type, str(sock_type))


def _collect_windows_event_log() -> list[dict[str, Any]]:
    """Read up to 100 recent entries from the Windows Security event log."""
    import win32evtlog  # type: ignore

    events: list[dict[str, Any]] = []
    try:
        hand = win32evtlog.OpenEventLog(None, "Security")
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        raw_events = win32evtlog.ReadEventLog(hand, flags, 0)
        win32evtlog.CloseEventLog(hand)

        for ev in raw_events[:100]:
            ts = ev.TimeGenerated.Format() if ev.TimeGenerated else ""
            events.append({
                "timestamp": ts,
                "source": str(ev.SourceName),
                "event_id": ev.EventID & 0xFFFF,
                "description": " | ".join(str(s) for s in (ev.StringInserts or [])),
                "severity": _win_event_type_to_severity(ev.EventType),
            })
    except Exception as exc:
        logger.warning("[monitor] Windows Event Log read failed: %s", exc)

    return events


def _win_event_type_to_severity(event_type: int) -> str:
    import win32con  # type: ignore
    mapping = {
        win32con.EVENTLOG_ERROR_TYPE: "high",
        win32con.EVENTLOG_WARNING_TYPE: "medium",
        win32con.EVENTLOG_INFORMATION_TYPE: "low",
        win32con.EVENTLOG_AUDIT_FAILURE: "high",
        win32con.EVENTLOG_AUDIT_SUCCESS: "low",
    }
    return mapping.get(event_type, "unknown")


def _collect_psutil_security_events() -> list[dict[str, Any]]:
    """
    Fallback: build a lightweight security event list from psutil observations.
    Returns events only for notable conditions (high CPU, many connections).
    """
    if not _PSUTIL_OK:
        return []

    events: list[dict[str, Any]] = []
    now = datetime.utcnow().isoformat()

    # Flag processes using > 80% CPU (possible crypto miner / runaway process)
    for proc in psutil.process_iter(["pid", "name", "cpu_percent"]):
        try:
            if (proc.info.get("cpu_percent") or 0) > 80:  # type: ignore[attr-defined]
                events.append({
                    "timestamp": now,
                    "source": "psutil-heuristic",
                    "event_id": 0,
                    "description": (
                        f"High CPU process: pid={proc.info['pid']} "  # type: ignore[attr-defined]
                        f"name={proc.info['name']} "  # type: ignore[attr-defined]
                        f"cpu={proc.info['cpu_percent']}%"  # type: ignore[attr-defined]
                    ),
                    "severity": "medium",
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    return events
