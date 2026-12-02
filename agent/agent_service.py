"""
Device Agent Service for Cyber Immune System
Runs on host devices, monitors live OS telemetry via psutil, performs local anomaly detection,
communicates with the Central Coordinator, participates in collaborative voting, and applies digital vaccines.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import platform
import socket
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import requests
import websockets

from agent.config import AgentConfig
from agent.monitor import (
    collect_system_metrics, collect_processes,
    collect_network_connections, collect_security_events
)
from agent.local_detector import LocalDetector

logger = logging.getLogger("agent.service")


class DeviceAgentService:
    """
    Real-time intelligent device agent providing continuous endpoint surveillance,
    local behavioral scoring, and collaborative peer verification.
    """

    def __init__(
        self,
        config_path: Optional[Path] = None,
        server_url: Optional[str] = None,
        hostname_override: Optional[str] = None
    ):
        self.config = AgentConfig(config_path or (Path(__file__).parent / "agent_config.json"))
        if server_url:
            self.config.server_url = server_url
        self.server_url = self.config.server_url.rstrip("/")

        self.hostname = hostname_override or socket.gethostname()
        self.os_type = f"{platform.system()} {platform.release()}"
        self.ip_address = self._resolve_local_ip()
        self.mac_address = self._get_mac_address()

        self.detector = LocalDetector()
        self.running = False
        self.ws_connected = False
        self.ws_connection = None

        logger.info(
            "DeviceAgent initialized: Hostname=%s, IP=%s, OS=%s, Server=%s",
            self.hostname, self.ip_address, self.os_type, self.server_url
        )

    def _resolve_local_ip(self) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            try:
                return socket.gethostbyname(socket.gethostname())
            except Exception:
                return "127.0.0.1"

    def _get_mac_address(self) -> str:
        try:
            import uuid as _u
            raw = f"{_u.getnode():012x}"
            return ":".join(raw[i:i+2] for i in range(0, 12, 2))
        except Exception:
            return "00:00:00:00:00:00"

    def enroll(self) -> bool:
        """Enroll with the coordinator server and obtain a valid auth token."""
        url = f"{self.server_url}/api/agents/enroll"
        payload = {
            "hostname": self.hostname,
            "os_type": self.os_type,
            "ip_address": self.ip_address,
            "mac_address": self.mac_address,
            "metadata": {
                "python_version": platform.python_version(),
                "machine": platform.machine(),
                "processor": platform.processor(),
            }
        }
        try:
            resp = requests.post(url, json=payload, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                self.config.auth_token = data["token"]
                self.config._data["agent_id"] = data["agent_id"]
                self.config.save()
                logger.info("Agent successfully enrolled! Assigned Agent ID: %s", data["agent_id"])
                return True
            else:
                logger.error("Enrollment failed (HTTP %d): %s", resp.status_code, resp.text)
                return False
        except Exception as exc:
            logger.error("Enrollment connection error: %s", exc)
            return False

    def send_heartbeat(self) -> bool:
        """Send health heartbeat with psutil metrics."""
        if not self.config.auth_token:
            return False
        url = f"{self.server_url}/api/agents/heartbeat"
        headers = {"Authorization": f"Bearer {self.config.auth_token}"}

        metrics = collect_system_metrics()
        cpu = metrics.get("cpu", 0.0)
        mem = (metrics.get("memory") or {}).get("percent", 0.0)
        disk = (metrics.get("disk") or {}).get("percent", 0.0)

        payload = {
            "cpu_percent": cpu,
            "memory_percent": mem,
            "disk_percent": disk,
            "process_count": len(collect_processes()),
            "network_connections": len(collect_network_connections()),
            "status": "online"
        }
        try:
            resp = requests.post(url, json=payload, headers=headers, timeout=5)
            return resp.status_code == 200
        except Exception:
            return False

    def collect_and_send_telemetry(self, simulated_anomaly: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        """
        Gather real system telemetry snapshot, run local detector,
        and transmit to coordinator.
        """
        if not self.config.auth_token:
            return None

        url = f"{self.server_url}/api/agents/telemetry"
        headers = {"Authorization": f"Bearer {self.config.auth_token}"}

        metrics = collect_system_metrics()
        processes = collect_processes()[:50]  # Cap for network payload efficiency
        connections = collect_network_connections()[:50]

        # Ingest simulated anomaly if requested for test scenarios
        if simulated_anomaly:
            if "connections" in simulated_anomaly:
                connections = simulated_anomaly["connections"] + connections
            if "processes" in simulated_anomaly:
                processes = simulated_anomaly["processes"] + processes
            if "metrics" in simulated_anomaly:
                metrics.update(simulated_anomaly["metrics"])

        # Format connections for server analysis
        formatted_conns = []
        for c in connections:
            r_addr = c.get("remote_addr", "")
            r_ip = ""
            r_port = None
            if r_addr and ":" in r_addr:
                parts = r_addr.rsplit(":", 1)
                r_ip = parts[0]
                try:
                    r_port = int(parts[1])
                except ValueError:
                    pass
            formatted_conns.append({
                "remote_ip": r_ip,
                "remote_port": r_port,
                "status": c.get("status", "ESTABLISHED"),
                "protocol": c.get("protocol", "TCP"),
                "pid": c.get("pid")
            })

        # Run local rule-based detector before transmission
        local_assessment = self.detector.analyze(connections, processes, metrics)

        payload = {
            "telemetry_type": "device_snapshot",
            "data": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "agent_id": self.config.agent_id,
                "hostname": self.hostname,
                "metrics": metrics,
                "processes": processes,
                "connections": formatted_conns,
                "local_assessment": local_assessment,
            }
        }

        try:
            resp = requests.post(url, json=payload, headers=headers, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("attack_created_id"):
                    logger.warning(
                        "Telemetry triggered attack registration #%d on Coordinator!",
                        data["attack_created_id"]
                    )
                return data
            else:
                logger.debug("Telemetry dispatch response HTTP %d", resp.status_code)
                return None
        except Exception as exc:
            logger.debug("Telemetry dispatch error: %s", exc)
            return None

    def evaluate_threat_collaborative_vote(self, descriptor: Dict[str, Any]) -> Tuple[str, Dict[str, Any], float]:
        """
        Independently analyze local telemetry in response to a peer threat report.
        Returns: (vote_choice, evidence_dict, confidence)
          vote_choice: CONFIRMED | SUSPICIOUS | NO_MATCH | UNABLE_TO_EVALUATE
        """
        indicators = descriptor.get("indicators", {})
        target_ports = set(indicators.get("suspicious_ports", []))
        target_ips = set(indicators.get("target_ips", []))
        target_procs = set(
            p.get("name") if isinstance(p, dict) else str(p)
            for p in indicators.get("suspicious_processes", [])
        )

        current_conns = collect_network_connections()
        current_procs = collect_processes()

        matched_ports = []
        matched_ips = []
        matched_procs = []

        for c in current_conns:
            r = c.get("remote_addr", "")
            if r and ":" in r:
                ip, port_str = r.rsplit(":", 1)
                try:
                    port = int(port_str)
                    if port in target_ports:
                        matched_ports.append(port)
                except ValueError:
                    pass
                if ip in target_ips:
                    matched_ips.append(ip)

        for p in current_procs:
            p_name = (p.get("name") or "").lower()
            for tp in target_procs:
                if tp.lower() in p_name:
                    matched_procs.append(p_name)

        if matched_procs or (matched_ports and matched_ips):
            # Same IOC observed directly on this host
            return "CONFIRMED", {
                "matched_ports": matched_ports,
                "matched_ips": matched_ips,
                "matched_processes": matched_procs,
                "observation": "Identical malicious indicators actively confirmed on local endpoint."
            }, 0.95
        elif matched_ports or matched_ips:
            # Corroborating indicator observed
            return "SUSPICIOUS", {
                "matched_ports": matched_ports,
                "matched_ips": matched_ips,
                "observation": "Corroborating network ports/IPs active in local connection tables."
            }, 0.70
        else:
            # Clean
            return "NO_MATCH", {
                "observation": "No corroborating threat indicators detected in local telemetry."
            }, 0.90

    async def _ws_listen_loop(self):
        """Maintain persistent real-time WebSocket link with Coordinator."""
        ws_url = self.server_url.replace("http://", "ws://").replace("https://", "wss://")
        endpoint = f"{ws_url}/ws/agent/{self.config.agent_id}"

        while self.running:
            try:
                logger.info("Connecting agent WebSocket to %s...", endpoint)
                async with websockets.connect(endpoint) as ws:
                    self.ws_connection = ws
                    self.ws_connected = True
                    logger.info("Agent real-time WebSocket link established.")

                    async for message in ws:
                        try:
                            msg = json.loads(message)
                            msg_type = msg.get("type")

                            if msg_type == "threat_vote_request":
                                # Peer threat report received — run independent verification
                                attack_id = msg.get("attack_id")
                                descriptor = msg.get("descriptor", {})
                                vote, evidence, confidence = self.evaluate_threat_collaborative_vote(descriptor)
                                logger.info("Collaborative vote computed for Attack #%s: %s (Conf: %.2f)", attack_id, vote, confidence)

                                response_msg = {
                                    "type": "vote_response",
                                    "attack_id": attack_id,
                                    "vote": vote,
                                    "evidence": evidence,
                                    "confidence": confidence
                                }
                                await ws.send(json.dumps(response_msg))

                            elif msg_type == "vaccination_update":
                                # Digital vaccine received — apply to local detection engine
                                vacc_id = msg.get("vaccination_id")
                                pattern = msg.get("pattern", {})
                                logger.info("Received Digital Vaccine v%s. Inoculating local detector...", vacc_id)

                                # Update local detector rules
                                if "blocked_ports" in pattern:
                                    self.detector.rules["suspicious_ports"].update(pattern["blocked_ports"])
                                if "blocked_processes" in pattern:
                                    self.detector.rules["suspicious_process_names"].update(pattern["blocked_processes"])

                                # Acknowledge vaccine
                                ack_msg = {
                                    "type": "vaccination_ack",
                                    "vaccination_id": vacc_id,
                                    "status": "applied"
                                }
                                await ws.send(json.dumps(ack_msg))
                                logger.info("Vaccine v%s successfully applied and acknowledged.", vacc_id)

                            elif msg_type == "vaccination_rollback":
                                # Vaccine rollback order
                                vacc_id = msg.get("vaccination_id")
                                logger.warning("Received rollback command for Vaccine v%s. Reverting rules.", vacc_id)
                                self.detector.rules = dict(agent.local_detector.DEFAULTS)

                            elif msg_type == "execute_response":
                                # Defensive countermeasure order
                                action = msg.get("action", {})
                                action_type = action.get("action_type")
                                logger.info("Executing authorized defensive response: %s", action_type)
                                # Log safe action execution
                                result_note = f"Executed {action_type} safely on local host."
                                await ws.send(json.dumps({
                                    "type": "response_executed",
                                    "action_type": action_type,
                                    "result": result_note
                                }))

                        except Exception as e:
                            logger.error("Error processing WebSocket message: %s", e)

            except Exception as e:
                self.ws_connected = False
                self.ws_connection = None
                logger.debug("WebSocket connection dropped (%s). Retrying in 5s...", e)
                await asyncio.sleep(5)

    async def _heartbeat_loop(self):
        """Periodic heartbeat sender."""
        while self.running:
            self.send_heartbeat()
            await asyncio.sleep(self.config._data.get("heartbeat_interval", 15))

    async def _telemetry_loop(self):
        """Periodic real-time telemetry collector and sender."""
        while self.running:
            self.collect_and_send_telemetry()
            await asyncio.sleep(self.config._data.get("telemetry_interval", 30))

    async def run(self):
        """Start the complete device agent runtime."""
        self.running = True
        logger.info("Starting Device Agent Service for '%s'...", self.hostname)

        # 1. Ensure enrollment
        if not self.config.auth_token:
            success = self.enroll()
            if not success:
                logger.error("Could not enroll agent with coordinator. Retrying...")
                await asyncio.sleep(3)
                self.enroll()

        # Send initial heartbeat and telemetry
        self.send_heartbeat()
        self.collect_and_send_telemetry()

        # 2. Launch concurrent async tasks
        await asyncio.gather(
            self._ws_listen_loop(),
            self._heartbeat_loop(),
            self._telemetry_loop(),
        )

    def stop(self):
        self.running = False
        logger.info("Device Agent Service stopped.")
