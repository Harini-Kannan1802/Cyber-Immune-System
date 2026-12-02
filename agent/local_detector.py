"""
Local anomaly detector — rule-based checks run on-device before data
is forwarded to the server.  Returns a structured result dict so the
agent can decide whether to escalate immediately.
"""

import logging
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Thresholds (can be overridden via vaccination updates from the server)
# ---------------------------------------------------------------------------
DEFAULTS = {
    "port_scan_unique_dest_threshold": 20,   # unique IPs in one sample → port scan
    "port_scan_unique_port_threshold": 15,   # unique ports to same host → port scan
    "high_conn_rate_threshold": 100,         # total connections → high rate
    "suspicious_ports": {                    # commonly abused ports
        4444, 1337, 31337, 6666, 6667, 6668, 6669,  # C2 / IRC
        9001, 9050, 9150,                            # Tor
        5900, 5901,                                  # VNC
    },
    "suspicious_process_names": {
        "mimikatz", "procdump", "pwdump", "fgdump", "gsecdump",
        "wce", "lsadump", "ntdsutil",
        "meterpreter", "nc", "ncat", "netcat",
        "psexec", "paexec", "remcom",
        "tor", "proxychains",
        "nmap", "masscan", "zmap",
        "cryptominer", "xmrig", "minerd",
    },
}


class LocalDetector:
    """Rule-based, fully local anomaly detector."""

    def __init__(self, rules: dict | None = None):
        self.rules = dict(DEFAULTS)
        if rules:
            self.rules.update(rules)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze(
        self,
        connections: list[dict[str, Any]],
        processes: list[dict[str, Any]],
        metrics: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Run all rule checks and return a consolidated result.

        Returns:
            {
              is_suspicious: bool,
              reason: str,
              severity: "low" | "medium" | "high" | "critical",
              indicators: [str],
            }
        """
        indicators: list[str] = []
        severity_rank = 0  # 0=clean 1=low 2=medium 3=high 4=critical

        # --- Check 1: Port scan (many unique destinations) ---------------
        result = self._check_port_scan_destinations(connections)
        if result:
            indicators.append(result["indicator"])
            severity_rank = max(severity_rank, result["rank"])

        # --- Check 2: Port scan (many unique ports to same host) ---------
        result = self._check_port_scan_ports(connections)
        if result:
            indicators.append(result["indicator"])
            severity_rank = max(severity_rank, result["rank"])

        # --- Check 3: High connection rate --------------------------------
        result = self._check_high_connection_rate(connections)
        if result:
            indicators.append(result["indicator"])
            severity_rank = max(severity_rank, result["rank"])

        # --- Check 4: Unusual / suspicious ports -------------------------
        result = self._check_unusual_ports(connections)
        if result:
            indicators.append(result["indicator"])
            severity_rank = max(severity_rank, result["rank"])

        # --- Check 5: Suspicious process names ----------------------------
        result = self._check_suspicious_processes(processes)
        if result:
            indicators.append(result["indicator"])
            severity_rank = max(severity_rank, result["rank"])

        # --- Check 6: Extreme resource usage -----------------------------
        result = self._check_resource_abuse(metrics)
        if result:
            indicators.append(result["indicator"])
            severity_rank = max(severity_rank, result["rank"])

        severity_map = {0: "clean", 1: "low", 2: "medium", 3: "high", 4: "critical"}
        severity = severity_map.get(severity_rank, "clean")
        is_suspicious = severity_rank > 0

        reason = "; ".join(indicators) if indicators else "No anomalies detected."
        logger.debug("[detector] is_suspicious=%s severity=%s", is_suspicious, severity)

        return {
            "is_suspicious": is_suspicious,
            "reason": reason,
            "severity": severity,
            "indicators": indicators,
        }

    def update_rules(self, vaccination_data: dict):
        """
        Apply rule overrides received via a vaccination update from the server.
        Only known keys are accepted; unknown keys are silently ignored.
        """
        for key in DEFAULTS:
            if key in vaccination_data:
                self.rules[key] = vaccination_data[key]
                logger.info("[detector] Rule updated via vaccination: %s = %s",
                            key, vaccination_data[key])

    # ------------------------------------------------------------------
    # Individual rule checks
    # Each returns None (clean) or {"indicator": str, "rank": int}
    # ------------------------------------------------------------------

    def _check_port_scan_destinations(self, connections: list[dict]) -> dict | None:
        threshold = self.rules["port_scan_unique_dest_threshold"]
        remote_ips = {
            c["remote_addr"].split(":")[0]
            for c in connections
            if c.get("remote_addr") and c["remote_addr"] not in ("", ":")
        }
        if len(remote_ips) >= threshold:
            return {
                "indicator": f"Possible port scan: {len(remote_ips)} unique destination IPs "
                             f"(threshold {threshold})",
                "rank": 3,
            }
        return None

    def _check_port_scan_ports(self, connections: list[dict]) -> dict | None:
        threshold = self.rules["port_scan_unique_port_threshold"]
        # Group ports by destination IP
        dest_ports: dict[str, set] = {}
        for c in connections:
            remote = c.get("remote_addr", "")
            if not remote or ":" not in remote:
                continue
            ip, port = remote.rsplit(":", 1)
            dest_ports.setdefault(ip, set()).add(port)

        for ip, ports in dest_ports.items():
            if len(ports) >= threshold:
                return {
                    "indicator": f"Possible port scan: {len(ports)} unique ports to {ip} "
                                 f"(threshold {threshold})",
                    "rank": 3,
                }
        return None

    def _check_high_connection_rate(self, connections: list[dict]) -> dict | None:
        threshold = self.rules["high_conn_rate_threshold"]
        total = len(connections)
        if total >= threshold:
            return {
                "indicator": f"High connection count: {total} (threshold {threshold})",
                "rank": 2,
            }
        return None

    def _check_unusual_ports(self, connections: list[dict]) -> dict | None:
        suspicious_ports = self.rules["suspicious_ports"]
        hits: list[str] = []
        for c in connections:
            for addr_key in ("local_addr", "remote_addr"):
                addr = c.get(addr_key, "")
                if addr and ":" in addr:
                    try:
                        port = int(addr.rsplit(":", 1)[1])
                        if port in suspicious_ports:
                            hits.append(f"{addr_key}={addr}")
                    except ValueError:
                        pass
        if hits:
            return {
                "indicator": f"Connections on suspicious ports: {', '.join(hits[:5])}",
                "rank": 3,
            }
        return None

    def _check_suspicious_processes(self, processes: list[dict]) -> dict | None:
        suspicious_names = self.rules["suspicious_process_names"]
        found: list[str] = []
        for p in processes:
            name = (p.get("name") or "").lower().split(".")[0]  # strip .exe etc.
            if name in suspicious_names:
                found.append(f"{p.get('name')} (pid={p.get('pid')})")
        if found:
            return {
                "indicator": f"Suspicious process(es) detected: {', '.join(found)}",
                "rank": 4,
            }
        return None

    def _check_resource_abuse(self, metrics: dict) -> dict | None:
        cpu = metrics.get("cpu", 0)
        mem_pct = (metrics.get("memory") or {}).get("percent", 0)
        issues = []
        rank = 0

        if cpu > 95:
            issues.append(f"CPU at {cpu}%")
            rank = max(rank, 2)
        if mem_pct > 95:
            issues.append(f"Memory at {mem_pct}%")
            rank = max(rank, 1)

        if issues:
            return {
                "indicator": "Resource saturation: " + ", ".join(issues),
                "rank": rank,
            }
        return None
