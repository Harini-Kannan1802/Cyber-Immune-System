"""
Analysis Cell — Biological Immune Architecture Module
Role: Multi-model threat analysis, feature vector synthesis, ML anomaly detection,
and attack taxonomy classification.
"""
from __future__ import annotations

import logging
import math
from typing import Any, Dict, List, Tuple
import numpy as np

from ml.detector import AnomalyDetector, DetectionResult, FEATURE_NAMES

logger = logging.getLogger("cells.analysis")

class AnalysisCell:
    """
    Analysis Cell evaluates evidence, runs machine learning inference,
    computes multi-method anomaly scores, and categorizes threats.
    """

    def __init__(self, detector: AnomalyDetector | None = None):
        self.detector = detector or AnomalyDetector()
        self.analyzed_count = 0
        self._ensure_baseline()

    def _ensure_baseline(self):
        """Train baseline if detector hasn't been fitted yet."""
        if not self.detector.is_fitted:
            # Generate a realistic baseline representation of normal enterprise host telemetry
            rng = np.random.RandomState(42)
            n_samples = 300
            # [conn_freq, bytes_sent, bytes_recv, uniq_dest, uniq_ports, proto_div, flow_dur, cpu, mem, procs, conns]
            baseline_data = np.zeros((n_samples, len(FEATURE_NAMES)))
            baseline_data[:, 0] = rng.uniform(1.0, 20.0, n_samples)      # normal conn freq
            baseline_data[:, 1] = rng.exponential(15000, n_samples)       # bytes sent
            baseline_data[:, 2] = rng.exponential(35000, n_samples)       # bytes recv
            baseline_data[:, 3] = rng.randint(1, 15, n_samples)           # unique destinations
            baseline_data[:, 4] = rng.randint(1, 8, n_samples)            # unique ports
            baseline_data[:, 5] = rng.randint(1, 3, n_samples)            # protocols
            baseline_data[:, 6] = rng.uniform(0.1, 15.0, n_samples)      # flow duration
            baseline_data[:, 7] = rng.normal(18.0, 8.0, n_samples).clip(1.0, 65.0)  # cpu %
            baseline_data[:, 8] = rng.normal(42.0, 10.0, n_samples).clip(10.0, 75.0) # mem %
            baseline_data[:, 9] = rng.normal(120, 20, n_samples).clip(40, 250)      # procs
            baseline_data[:, 10] = rng.normal(25, 10, n_samples).clip(2, 80)        # conns

            self.detector.fit(baseline_data)
            logger.info("Analysis Cell initialized and calibrated baseline model.")

    def extract_features(self, telemetry_data: Dict[str, Any]) -> Tuple[List[float], Dict[str, float]]:
        """
        Extract normalized numerical features corresponding to FEATURE_NAMES.
        """
        connections = telemetry_data.get("connections", [])
        processes = telemetry_data.get("processes", [])
        metrics = telemetry_data.get("metrics", {})

        unique_ips = len(set(c.get("remote_ip") for c in connections if c.get("remote_ip")))
        unique_ports = len(set(c.get("remote_port") for c in connections if c.get("remote_port")))
        protocols = len(set(c.get("status") for c in connections if c.get("status"))) or 1

        cpu = float(metrics.get("cpu", 0.0))
        mem = float(metrics.get("memory", {}).get("percent", 0.0))
        proc_count = len(processes) or int(metrics.get("process_count", 0))
        conn_count = len(connections) or int(metrics.get("network_connections", 0))

        # Approximate rate/flow values from real telemetry snapshot
        conn_freq = float(conn_count)
        bytes_sent = float(sum(p.get("cpu_percent", 0) for p in processes) * 5000)
        bytes_recv = float(conn_count * 8192)
        flow_duration = 5.0

        raw_dict = {
            "connection_frequency": conn_freq,
            "bytes_sent": bytes_sent,
            "bytes_recv": bytes_recv,
            "unique_destinations": float(unique_ips),
            "unique_ports": float(unique_ports),
            "protocol_diversity": float(protocols),
            "flow_duration": flow_duration,
            "cpu_percent": cpu,
            "memory_percent": mem,
            "process_count": float(proc_count),
            "connection_count": float(conn_count),
        }

        feature_vector = [raw_dict[name] for name in FEATURE_NAMES]
        return feature_vector, raw_dict

    def analyze_event(self, telemetry_data: Dict[str, Any], scout_flags: List[str] | None = None) -> Dict[str, Any]:
        """
        Run deep multi-method ML and rule analysis on telemetry event.
        """
        self.analyzed_count += 1
        feature_vector, raw_features = self.extract_features(telemetry_data)

        # Run multi-method detector (Isolation Forest + Stats + Rules)
        detection: DetectionResult = self.detector.score(feature_vector)

        # Classify attack category and severity
        category, severity = self.classify_threat(raw_features, scout_flags or [], detection)

        # Synthesize combined anomaly score taking Scout Cell IOC flags into account
        final_score = detection.anomaly_score
        is_anom = detection.is_anomaly
        conf = detection.confidence

        if severity == "critical":
            final_score = max(final_score, 0.92)
            is_anom = True
            conf = max(conf, 0.95)
        elif severity == "high":
            final_score = max(final_score, 0.78)
            is_anom = True
            conf = max(conf, 0.86)
        elif severity == "medium":
            final_score = max(final_score, 0.58)
            is_anom = True
            conf = max(conf, 0.72)

        return {
            "anomaly_score": round(final_score, 4),
            "is_anomaly": is_anom,
            "confidence_score": round(conf, 4),
            "category": category,
            "severity": severity,
            "method_scores": detection.method_scores,
            "triggered_rules": detection.triggered_rules + (scout_flags or []),
            "explanation": detection.explanation,
            "feature_values": raw_features,
        }

    def classify_threat(
        self,
        features: Dict[str, float],
        flags: List[str],
        detection: DetectionResult
    ) -> Tuple[str, str]:
        """
        Determine formal threat category and severity level based on behavioral patterns.
        """
        flags_text = " ".join(flags).lower()

        # Classification heuristics based on behavioral features
        if "port_scan" in flags_text or features.get("unique_ports", 0) > 20 or features.get("unique_destinations", 0) > 30:
            category = "PORT_SCAN_RECONNAISSANCE"
            severity = "high"
        elif "process" in flags_text or any("mimikatz" in f or "meterpreter" in f or "xmrig" in f for f in flags):
            category = "MALICIOUS_PROCESS_EXECUTION"
            severity = "critical"
        elif features.get("connection_frequency", 0) > 150:
            category = "DOS_TRAFFIC_FLOOD"
            severity = "high"
        elif any(p in flags_text for p in ["4444", "1337", "31337", "9001"]):
            category = "COMMAND_AND_CONTROL_BEACON"
            severity = "critical"
        elif features.get("cpu_percent", 0) > 90 and features.get("memory_percent", 0) > 90:
            category = "ANOMALOUS_RESOURCE_EXHAUSTION"
            severity = "medium"
        elif detection.is_anomaly:
            category = "BEHAVIORAL_STATISTICAL_ANOMALY"
            severity = "high" if detection.anomaly_score > 0.75 else "medium"
        else:
            category = "BENIGN_BASELINE_ACTIVITY"
            severity = "low"

        return category, severity
