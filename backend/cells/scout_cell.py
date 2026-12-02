"""
Scout Cell — Biological Immune Architecture Module
Role: Continuous passive telemetry surveillance, anomaly flagging, and initial IOC detection.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger("cells.scout")

SUSPICIOUS_PORTS = {
    4444, 1337, 31337, 6667, 6668, 6669,  # RATs / IRC C2
    8080, 8443, 9001, 9050, 9150,          # Alt HTTP / Tor
    3389, 22, 23, 21,                      # RDP, SSH, Telnet, FTP
    135, 139, 445,                         # SMB / RPC
    6379, 27017, 5432, 3306                # DB exposures
}

SUSPICIOUS_PROCESS_NAMES = {
    "mimikatz", "procdump", "pwdump", "fgdump", "gsecdump",
    "meterpreter", "nc", "ncat", "netcat", "psexec", "paexec",
    "tor", "proxychains", "nmap", "masscan", "zmap",
    "xmrig", "cryptominer", "minerd", "wannacry"
}

class ScoutCell:
    """
    Scout Cell continuously scans device telemetry, extracting actionable indicators
    and identifying suspicious behavioral patterns.
    """

    def __init__(self):
        self.active = True
        self.scanned_records_count = 0
        self.flagged_events_count = 0

    def inspect_telemetry(self, agent_id: str, telemetry_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Inspect incoming telemetry report from an enrolled agent.
        Extracts network metadata, process behavior, and metric anomalies.
        """
        self.scanned_records_count += 1
        flags: List[str] = []
        indicators: Dict[str, Any] = {
            "suspicious_ports": [],
            "suspicious_processes": [],
            "abnormal_rates": [],
            "target_ips": []
        }
        severity = "low"
        anomaly_detected = False

        # 1. Connection analysis
        connections = telemetry_data.get("connections", [])
        unique_ips = set()
        unique_ports = set()

        for conn in connections:
            r_ip = conn.get("remote_ip")
            r_port = conn.get("remote_port")
            if r_ip:
                unique_ips.add(r_ip)
            if r_port:
                unique_ports.add(r_port)
                if r_port in SUSPICIOUS_PORTS:
                    indicators["suspicious_ports"].append(r_port)
                    flags.append(f"Connection to suspicious port: {r_port} ({r_ip or 'unknown'})")

        if len(unique_ips) > 20:
            flags.append(f"High outbound IP diversity: {len(unique_ips)} unique targets (possible sweep/scan)")
            indicators["abnormal_rates"].append("high_destination_diversity")
            severity = "medium"
            anomaly_detected = True

        if len(unique_ports) > 25:
            flags.append(f"High port diversity: {len(unique_ports)} unique ports (possible port scan)")
            indicators["abnormal_rates"].append("port_scan_pattern")
            severity = "high"
            anomaly_detected = True

        indicators["target_ips"] = list(unique_ips)[:20]

        # 2. Process inspection
        processes = telemetry_data.get("processes", [])
        for proc in processes:
            p_name = (proc.get("name") or "").lower()
            for bad in SUSPICIOUS_PROCESS_NAMES:
                if bad in p_name:
                    flags.append(f"Suspicious process detected: {p_name} (PID: {proc.get('pid')})")
                    indicators["suspicious_processes"].append({
                        "name": p_name,
                        "pid": proc.get("pid"),
                        "cpu": proc.get("cpu_percent", 0),
                        "mem": proc.get("memory_percent", 0)
                    })
                    severity = "critical"
                    anomaly_detected = True

        # 3. Resource utilization spikes
        metrics = telemetry_data.get("metrics", {})
        cpu = metrics.get("cpu", 0)
        mem = metrics.get("memory", {}).get("percent", 0)

        if cpu > 92.0:
            flags.append(f"Sustained extreme CPU load: {cpu}%")
            severity = "high" if severity != "critical" else severity
            anomaly_detected = True

        if mem > 95.0:
            flags.append(f"Critical memory saturation: {mem}%")
            anomaly_detected = True

        if indicators["suspicious_ports"]:
            anomaly_detected = True
            if severity == "low":
                severity = "medium"

        if anomaly_detected:
            self.flagged_events_count += 1

        return {
            "scout_timestamp": datetime.now(timezone.utc).isoformat(),
            "agent_id": agent_id,
            "anomaly_detected": anomaly_detected,
            "severity": severity,
            "flags": flags,
            "indicators": indicators,
            "metrics_summary": {
                "connection_count": len(connections),
                "unique_ips": len(unique_ips),
                "unique_ports": len(unique_ports),
                "process_count": len(processes),
                "cpu_percent": cpu,
                "memory_percent": mem
            }
        }
