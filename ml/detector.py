"""
Anomaly Detection Engine for the Cyber Immune System.

Combines:
  - IsolationForest (sklearn) for behavioral anomaly detection
  - Statistical methods: Z-score and IQR
  - Rule-based detection: port anomalies, connection spikes, known bad patterns
"""

from __future__ import annotations

import json
import logging
import os
import pickle
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from scipy import stats
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)

try:
    from sklearn.ensemble import IsolationForest
except (ImportError, OSError) as _exc:
    logger.warning(
        "sklearn.ensemble unavailable (%s); using pure-NumPy IsolationForest fallback.",
        _exc,
    )

    def _c_factor(n: int) -> float:
        if n <= 1:
            return 0.0
        if n == 2:
            return 1.0
        return 2.0 * (np.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n

    class _IsoTreeNode:
        __slots__ = ("feature", "threshold", "left", "right", "size")

        def __init__(self, size: int = 0, feature: int = -1, threshold: float = 0.0,
                     left: "_IsoTreeNode | None" = None, right: "_IsoTreeNode | None" = None):
            self.size = size
            self.feature = feature
            self.threshold = threshold
            self.left = left
            self.right = right

    class IsolationForest:  # type: ignore[no-redef]
        """Pure-NumPy Isolation Forest (Liu et al., 2008) fallback."""

        def __init__(self, n_estimators: int = 100, contamination: float = 0.05,
                     random_state: int = 42, n_jobs: int | None = None, max_samples: int = 256):
            self.n_estimators = n_estimators
            self.contamination = contamination
            self.random_state = random_state
            self.max_samples = max_samples
            self._trees: list[_IsoTreeNode] = []
            self._sample_size: int = 256
            self._offset: float = 0.5

        def _build_tree(self, X: np.ndarray, depth: int, max_depth: int, rng: np.random.RandomState) -> _IsoTreeNode:
            n, d = X.shape
            if depth >= max_depth or n <= 1:
                return _IsoTreeNode(size=n)
            mins = X.min(axis=0)
            maxs = X.max(axis=0)
            valid = np.where(maxs > mins)[0]
            if len(valid) == 0:
                return _IsoTreeNode(size=n)
            feat = int(rng.choice(valid))
            thresh = float(rng.uniform(mins[feat], maxs[feat]))
            mask = X[:, feat] < thresh
            return _IsoTreeNode(
                size=n,
                feature=feat,
                threshold=thresh,
                left=self._build_tree(X[mask], depth + 1, max_depth, rng),
                right=self._build_tree(X[~mask], depth + 1, max_depth, rng),
            )

        def _path_length(self, x: np.ndarray, node: _IsoTreeNode, depth: int) -> float:
            if node.left is None or node.right is None:
                return float(depth) + _c_factor(node.size)
            if x[node.feature] < node.threshold:
                return self._path_length(x, node.left, depth + 1)
            return self._path_length(x, node.right, depth + 1)

        def fit(self, X: np.ndarray) -> "IsolationForest":
            rng = np.random.RandomState(self.random_state)
            n = X.shape[0]
            self._sample_size = min(self.max_samples, n)
            max_depth = int(np.ceil(np.log2(max(2, self._sample_size))))
            self._trees = []
            for _ in range(self.n_estimators):
                idx = rng.choice(n, size=self._sample_size, replace=False)
                self._trees.append(self._build_tree(X[idx], 0, max_depth, rng))
            scores = self._anomaly_scores(X)
            q = float(np.clip(1.0 - self.contamination, 0.5, 0.99))
            self._offset = float(np.percentile(scores, q * 100.0))
            return self

        def _anomaly_scores(self, X: np.ndarray) -> np.ndarray:
            c = max(_c_factor(self._sample_size), 1e-9)
            out = np.empty(X.shape[0], dtype=float)
            for i, x in enumerate(X):
                avg_h = float(np.mean([self._path_length(x, t, 0) for t in self._trees]))
                out[i] = 2.0 ** (-avg_h / c)
            return out

        def decision_function(self, X: np.ndarray) -> np.ndarray:
            # Positive for inliers, negative for outliers
            return self._offset - self._anomaly_scores(X)

# ---------------------------------------------------------------------------
# Feature order must match feature_extractor.combine_features output
# ---------------------------------------------------------------------------
FEATURE_NAMES = [
    "connection_frequency",
    "bytes_sent",
    "bytes_recv",
    "unique_destinations",
    "unique_ports",
    "protocol_diversity",
    "flow_duration",
    "cpu_percent",
    "memory_percent",
    "process_count",
    "connection_count",
]

# Known bad / suspicious ports (commonly used by malware, C2, etc.)
SUSPICIOUS_PORTS = {
    4444, 1337, 31337, 6667, 6668, 6669,  # common RAT / IRC C2
    8080, 8443,                             # alt HTTP / HTTPS (not always bad, but weighted)
    3389, 22,                               # RDP / SSH - flag unusual remote traffic
    135, 139, 445,                          # Windows SMB / RPC
    23,                                     # Telnet
    21,                                     # FTP
    6379, 27017, 5432, 3306,               # DB ports exposed externally
}

# Thresholds for rule-based checks
RULE_THRESHOLDS = {
    "connection_frequency_spike": 500,    # connections / s
    "bytes_sent_spike": 100 * 1024 * 1024,  # 100 MB/s
    "unique_destinations_spike": 200,       # many distinct IPs → scan or exfil
    "unique_ports_spike": 100,              # port scan indicator
    "cpu_percent_critical": 95.0,
    "memory_percent_critical": 95.0,
}


@dataclass
class DetectionResult:
    anomaly_score: float          # 0.0 (normal) → 1.0 (highly anomalous)
    is_anomaly: bool
    method_scores: dict[str, float] = field(default_factory=dict)
    triggered_rules: list[str] = field(default_factory=list)
    confidence: float = 0.0
    explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "anomaly_score": round(self.anomaly_score, 4),
            "is_anomaly": self.is_anomaly,
            "confidence": round(self.confidence, 4),
            "method_scores": {k: round(v, 4) for k, v in self.method_scores.items()},
            "triggered_rules": self.triggered_rules,
            "explanation": self.explanation,
        }


class AnomalyDetector:
    """
    Multi-method anomaly detector.

    Weights:
      - IsolationForest   : 50 %
      - Statistical (Z/IQR): 30 %
      - Rule-based         : 20 %

    Call flow:
      1. detector.fit(normal_data_matrix)         # train on clean baseline
      2. result = detector.score(observation_vec) # score a new sample
    """

    # Weight of each detection method in the combined score
    METHOD_WEIGHTS = {
        "isolation_forest": 0.50,
        "statistical": 0.30,
        "rule_based": 0.20,
    }

    # Anomaly threshold: combined score above this → is_anomaly = True
    ANOMALY_THRESHOLD = 0.55

    def __init__(
        self,
        contamination: float = 0.05,
        n_estimators: int = 200,
        random_state: int = 42,
        zscore_threshold: float = 3.0,
        iqr_multiplier: float = 2.5,
    ) -> None:
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.zscore_threshold = zscore_threshold
        self.iqr_multiplier = iqr_multiplier

        self._iso_forest: IsolationForest | None = None
        self._scaler: StandardScaler = StandardScaler()

        # Stored baseline statistics for statistical detection
        self._baseline_mean: np.ndarray | None = None
        self._baseline_std: np.ndarray | None = None
        self._baseline_q1: np.ndarray | None = None
        self._baseline_q3: np.ndarray | None = None
        self._baseline_iqr: np.ndarray | None = None

        self._is_fitted = False

    # ------------------------------------------------------------------
    # Training
    # ------------------------------------------------------------------

    def fit(self, normal_data: np.ndarray) -> "AnomalyDetector":
        """
        Fit detector on a matrix of normal observations.

        Parameters
        ----------
        normal_data:
            Shape (n_samples, n_features).  Must correspond to FEATURE_NAMES.
        """
        if normal_data.ndim != 2 or normal_data.shape[1] != len(FEATURE_NAMES):
            raise ValueError(
                f"Expected shape (n, {len(FEATURE_NAMES)}), got {normal_data.shape}"
            )
        if len(normal_data) < 10:
            raise ValueError("Need at least 10 samples to fit the detector.")

        logger.info("Fitting AnomalyDetector on %d samples …", len(normal_data))

        # Scale
        scaled = self._scaler.fit_transform(normal_data)

        # IsolationForest
        self._iso_forest = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1,
        )
        self._iso_forest.fit(scaled)

        # Statistical baselines
        self._baseline_mean = np.mean(normal_data, axis=0)
        self._baseline_std = np.std(normal_data, axis=0) + 1e-9  # avoid /0
        self._baseline_q1 = np.percentile(normal_data, 25, axis=0)
        self._baseline_q3 = np.percentile(normal_data, 75, axis=0)
        self._baseline_iqr = self._baseline_q3 - self._baseline_q1 + 1e-9

        self._is_fitted = True
        logger.info("AnomalyDetector fitted successfully.")
        return self

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------

    def score(self, observation: np.ndarray | dict) -> DetectionResult:
        """
        Score a single observation.

        Parameters
        ----------
        observation:
            Either a 1-D numpy array of length len(FEATURE_NAMES), or a dict
            keyed by feature name (missing keys default to 0).
        """
        vec = self._to_vector(observation)
        method_scores: dict[str, float] = {}
        triggered_rules: list[str] = []

        # 1. IsolationForest score
        if_score = self._isolation_forest_score(vec)
        method_scores["isolation_forest"] = if_score

        # 2. Statistical score
        if self._is_fitted:
            stat_score, zscore_flags, iqr_flags = self._statistical_score(vec)
        else:
            stat_score, zscore_flags, iqr_flags = 0.0, [], []
        method_scores["statistical"] = stat_score
        triggered_rules.extend(zscore_flags + iqr_flags)

        # 3. Rule-based score
        rule_score, rule_flags = self._rule_based_score(vec)
        method_scores["rule_based"] = rule_score
        triggered_rules.extend(rule_flags)

        # Combined weighted score
        combined = sum(
            self.METHOD_WEIGHTS[m] * method_scores[m] for m in self.METHOD_WEIGHTS
        )
        combined = float(np.clip(combined, 0.0, 1.0))

        is_anomaly = combined >= self.ANOMALY_THRESHOLD or rule_score >= 0.8
        confidence = self._compute_confidence(method_scores, triggered_rules)

        explanation = self._build_explanation(
            combined, method_scores, triggered_rules, is_anomaly
        )

        return DetectionResult(
            anomaly_score=combined,
            is_anomaly=is_anomaly,
            method_scores=method_scores,
            triggered_rules=triggered_rules,
            confidence=confidence,
            explanation=explanation,
        )

    # ------------------------------------------------------------------
    # Individual method implementations
    # ------------------------------------------------------------------

    def _isolation_forest_score(self, vec: np.ndarray) -> float:
        """Return 0–1 anomaly score from IsolationForest."""
        if self._iso_forest is None or not self._is_fitted:
            return 0.0
        scaled = self._scaler.transform(vec.reshape(1, -1))
        # decision_function: negative → more anomalous, positive → more normal
        raw = self._iso_forest.decision_function(scaled)[0]
        # Map to [0, 1]: raw ≈ [-0.5, 0.5] in practice
        score = float(np.clip(0.5 - raw, 0.0, 1.0))
        return score

    def _statistical_score(
        self, vec: np.ndarray
    ) -> tuple[float, list[str], list[str]]:
        """Z-score + IQR combined statistical anomaly score."""
        # Z-scores
        z_scores = np.abs((vec - self._baseline_mean) / self._baseline_std)
        z_flags = [
            f"Z-score alert: {FEATURE_NAMES[i]} = {z_scores[i]:.2f}σ"
            for i in range(len(FEATURE_NAMES))
            if z_scores[i] > self.zscore_threshold
        ]

        # IQR
        lower = self._baseline_q1 - self.iqr_multiplier * self._baseline_iqr
        upper = self._baseline_q3 + self.iqr_multiplier * self._baseline_iqr
        iqr_flags = [
            f"IQR outlier: {FEATURE_NAMES[i]} = {vec[i]:.2f} outside "
            f"[{lower[i]:.2f}, {upper[i]:.2f}]"
            for i in range(len(FEATURE_NAMES))
            if vec[i] < lower[i] or vec[i] > upper[i]
        ]

        # Score = fraction of features that are anomalous, boosted by severity
        z_severity = float(np.mean(np.clip(z_scores / self.zscore_threshold, 0, 1)))
        iqr_violations = len(iqr_flags) / len(FEATURE_NAMES)
        combined = 0.6 * z_severity + 0.4 * iqr_violations
        combined = float(np.clip(combined, 0.0, 1.0))

        return combined, z_flags, iqr_flags

    def _rule_based_score(
        self, vec: np.ndarray
    ) -> tuple[float, list[str]]:
        """Hard-coded rules; returns score 0–1 and human-readable flags."""
        feature_map = dict(zip(FEATURE_NAMES, vec))
        flags: list[str] = []
        hits = 0
        total_rules = 6  # number of rules checked below

        # Rule 1: connection frequency spike
        if feature_map["connection_frequency"] > RULE_THRESHOLDS["connection_frequency_spike"]:
            flags.append(
                f"Connection frequency spike: {feature_map['connection_frequency']:.0f}/s "
                f"(threshold {RULE_THRESHOLDS['connection_frequency_spike']})"
            )
            hits += 1

        # Rule 2: bytes_sent spike (potential exfiltration)
        if feature_map["bytes_sent"] > RULE_THRESHOLDS["bytes_sent_spike"]:
            flags.append(
                f"Data exfiltration risk: bytes_sent={feature_map['bytes_sent'] / 1e6:.1f} MB/s"
            )
            hits += 2  # weighted double

        # Rule 3: port scan (many unique ports)
        if feature_map["unique_ports"] > RULE_THRESHOLDS["unique_ports_spike"]:
            flags.append(
                f"Port scan detected: {feature_map['unique_ports']:.0f} unique ports"
            )
            hits += 1

        # Rule 4: many unique destinations (network recon / worm)
        if feature_map["unique_destinations"] > RULE_THRESHOLDS["unique_destinations_spike"]:
            flags.append(
                f"Network recon / worm: {feature_map['unique_destinations']:.0f} unique IPs"
            )
            hits += 1

        # Rule 5: extreme CPU
        if feature_map["cpu_percent"] > RULE_THRESHOLDS["cpu_percent_critical"]:
            flags.append(
                f"CPU critical: {feature_map['cpu_percent']:.1f}%"
            )
            hits += 0.5

        # Rule 6: extreme memory
        if feature_map["memory_percent"] > RULE_THRESHOLDS["memory_percent_critical"]:
            flags.append(
                f"Memory critical: {feature_map['memory_percent']:.1f}%"
            )
            hits += 0.5

        score = float(np.clip(hits / total_rules, 0.0, 1.0))
        return score, flags

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _to_vector(self, observation: np.ndarray | dict) -> np.ndarray:
        if isinstance(observation, dict):
            vec = np.array(
                [float(observation.get(f, 0.0)) for f in FEATURE_NAMES],
                dtype=np.float64,
            )
        else:
            vec = np.asarray(observation, dtype=np.float64).flatten()
            if vec.shape[0] != len(FEATURE_NAMES):
                raise ValueError(
                    f"Expected {len(FEATURE_NAMES)} features, got {vec.shape[0]}"
                )
        return vec

    def _compute_confidence(
        self, method_scores: dict[str, float], triggered_rules: list[str]
    ) -> float:
        """
        Confidence in the detection result.
        High when multiple methods agree and the model is fitted.
        """
        if not self._is_fitted:
            return 0.3
        scores = list(method_scores.values())
        mean_score = float(np.mean(scores))
        std_score = float(np.std(scores))
        # Agreement between methods increases confidence
        agreement = 1.0 - std_score
        # More triggered rules → more evidence
        rule_evidence = min(1.0, len(triggered_rules) / 3.0)
        confidence = 0.5 * agreement + 0.3 * mean_score + 0.2 * rule_evidence
        return float(np.clip(confidence, 0.0, 1.0))

    def _build_explanation(
        self,
        combined_score: float,
        method_scores: dict[str, float],
        triggered_rules: list[str],
        is_anomaly: bool,
    ) -> str:
        status = "ANOMALY DETECTED" if is_anomaly else "Normal behaviour"
        lines = [
            f"{status} (combined score: {combined_score:.3f})",
            f"  IsolationForest: {method_scores.get('isolation_forest', 0):.3f}",
            f"  Statistical:     {method_scores.get('statistical', 0):.3f}",
            f"  Rule-based:      {method_scores.get('rule_based', 0):.3f}",
        ]
        if triggered_rules:
            lines.append("Triggered rules:")
            lines.extend(f"  • {r}" for r in triggered_rules)
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save(self, path: str) -> None:
        """Pickle the detector to *path*."""
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        state = {
            "iso_forest": self._iso_forest,
            "scaler": self._scaler,
            "baseline_mean": self._baseline_mean,
            "baseline_std": self._baseline_std,
            "baseline_q1": self._baseline_q1,
            "baseline_q3": self._baseline_q3,
            "baseline_iqr": self._baseline_iqr,
            "is_fitted": self._is_fitted,
            "params": {
                "contamination": self.contamination,
                "n_estimators": self.n_estimators,
                "random_state": self.random_state,
                "zscore_threshold": self.zscore_threshold,
                "iqr_multiplier": self.iqr_multiplier,
            },
        }
        with open(path, "wb") as fh:
            pickle.dump(state, fh)
        logger.info("AnomalyDetector saved to %s", path)

    @classmethod
    def load(cls, path: str) -> "AnomalyDetector":
        """Load a previously saved detector."""
        with open(path, "rb") as fh:
            state = pickle.load(fh)
        params = state.get("params", {})
        detector = cls(**params)
        detector._iso_forest = state["iso_forest"]
        detector._scaler = state["scaler"]
        detector._baseline_mean = state["baseline_mean"]
        detector._baseline_std = state["baseline_std"]
        detector._baseline_q1 = state["baseline_q1"]
        detector._baseline_q3 = state["baseline_q3"]
        detector._baseline_iqr = state["baseline_iqr"]
        detector._is_fitted = state["is_fitted"]
        logger.info("AnomalyDetector loaded from %s", path)
        return detector

    def is_fitted(self) -> bool:
        return self._is_fitted
