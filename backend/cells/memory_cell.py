"""
Memory Cell — Biological Immune Architecture Module
Role: Persistent Attack Memory, multi-dimensional historical similarity search,
historical solution retrieval, and immune memory aging.
"""
from __future__ import annotations

import json
import logging
import math
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from sqlalchemy.orm import Session
from sqlalchemy import desc

from database.models import (
    Attack, AttackIndicator, HistoricalSimilarity, SolutionEffectiveness,
    ImmuneMemory, DefensiveRecommendation, ResponseOutcome
)
from ml.detector import FEATURE_NAMES

logger = logging.getLogger("cells.memory")

class MemoryCell:
    """
    Memory Cell provides biological persistence for threat recognition,
    similarity matching against historical encounters, and continuous relevance aging.
    """

    def __init__(self, db: Session):
        self.db = db

    def store_attack(
        self,
        attack_uuid: str,
        category: str,
        severity: str,
        description: str,
        observed_behavior: str,
        network_indicators: Dict[str, Any],
        detection_method: str,
        feature_values: Dict[str, float],
        anomaly_score: float,
        confidence_score: float,
        evidence: Dict[str, Any],
        source_agent_id: Optional[int] = None,
        target_agent_id: Optional[int] = None,
    ) -> Attack:
        """
        Persist a new attack or suspicious event to permanent Attack Memory.
        """
        now = datetime.now(timezone.utc)
        attack = Attack(
            attack_uuid=attack_uuid,
            detected_at=now,
            first_observed=now,
            last_observed=now,
            category=category,
            severity=severity,
            source_agent_id=source_agent_id,
            target_agent_id=target_agent_id,
            description=description,
            observed_behavior=observed_behavior,
            network_indicators_json=json.dumps(network_indicators),
            detection_method=detection_method,
            feature_values_json=json.dumps(feature_values),
            anomaly_score=anomaly_score,
            confidence_score=confidence_score,
            evidence_json=json.dumps(evidence),
            status="active",
            is_false_positive=False,
            frequency=1,
            relevance_score=1.0,
            expires_at=now + timedelta(days=90),
        )
        self.db.add(attack)
        self.db.flush()

        # Add indicators
        for ind_type, vals in network_indicators.items():
            if isinstance(vals, list):
                for v in vals:
                    ind = AttackIndicator(
                        attack_id=attack.id,
                        indicator_type=ind_type,
                        value=str(v),
                        confidence=confidence_score,
                    )
                    self.db.add(ind)
            elif vals:
                ind = AttackIndicator(
                    attack_id=attack.id,
                    indicator_type=ind_type,
                    value=str(vals),
                    confidence=confidence_score,
                )
                self.db.add(ind)

        self.db.commit()
        logger.info("Memory Cell persisted attack %s (Category: %s)", attack_uuid, category)
        return attack

    def search_similar_attacks(
        self,
        current_features: Dict[str, float],
        current_category: str,
        current_indicators: Dict[str, Any],
        exclude_attack_id: Optional[int] = None,
        top_k: int = 5,
        min_threshold: float = 0.25,
    ) -> List[Dict[str, Any]]:
        """
        Search historical Attack Memory and calculate multi-dimensional similarity:
          - Feature vector distance (Euclidean/Cosine on numerical metrics): 45%
          - Category exact match: 25%
          - Network indicator overlap (Jaccard similarity on ports/IPs): 20%
          - Behavioral text match: 10%
        """
        query = self.db.query(Attack).filter(Attack.is_false_positive == False)
        if exclude_attack_id:
            query = query.filter(Attack.id != exclude_attack_id)

        historical_attacks = query.order_by(desc(Attack.detected_at)).limit(100).all()
        if not historical_attacks:
            return []

        results = []
        curr_vec = np.array([current_features.get(f, 0.0) for f in FEATURE_NAMES], dtype=float)
        # Normalize vector for fair distance comparison
        norm_curr = np.linalg.norm(curr_vec)
        if norm_curr > 0:
            curr_vec = curr_vec / norm_curr

        curr_ports = set(current_indicators.get("suspicious_ports", []))
        curr_procs = set(p.get("name") if isinstance(p, dict) else str(p) for p in current_indicators.get("suspicious_processes", []))

        for hist in historical_attacks:
            try:
                hist_feats = json.loads(hist.feature_values_json or "{}")
                hist_ind = json.loads(hist.network_indicators_json or "{}")
            except Exception:
                continue

            # 1. Feature vector similarity (cosine)
            hist_vec = np.array([hist_feats.get(f, 0.0) for f in FEATURE_NAMES], dtype=float)
            norm_hist = np.linalg.norm(hist_vec)
            if norm_hist > 0:
                hist_vec = hist_vec / norm_hist
            vec_sim = max(0.0, float(np.dot(curr_vec, hist_vec))) if norm_curr > 0 and norm_hist > 0 else 0.5

            # 2. Category match
            cat_sim = 1.0 if hist.category == current_category else 0.2

            # 3. Indicator Jaccard similarity
            hist_ports = set(hist_ind.get("suspicious_ports", []))
            hist_procs = set(p.get("name") if isinstance(p, dict) else str(p) for p in hist_ind.get("suspicious_processes", []))

            union_ports = curr_ports.union(hist_ports)
            port_jaccard = (len(curr_ports.intersection(hist_ports)) / len(union_ports)) if union_ports else 0.5

            union_procs = curr_procs.union(hist_procs)
            proc_jaccard = (len(curr_procs.intersection(hist_procs)) / len(union_procs)) if union_procs else 0.5

            ind_sim = (port_jaccard * 0.5) + (proc_jaccard * 0.5)

            # 4. Severity alignment
            sev_sim = 1.0 if hist.severity == current_features.get("severity") else 0.6

            # Combined weighted score
            total_sim = (vec_sim * 0.45) + (cat_sim * 0.25) + (ind_sim * 0.20) + (sev_sim * 0.10)
            total_sim = round(min(1.0, max(0.0, total_sim)), 4)

            if total_sim >= min_threshold:
                # Retrieve past solutions and outcomes for this historical attack
                past_solution = None
                past_outcome = None
                if hist.recommendations:
                    rec = hist.recommendations[0]
                    past_solution = {
                        "recommendation_type": rec.recommendation_type,
                        "description": rec.description,
                        "approval_status": rec.approval_status,
                    }
                if hist.outcomes:
                    out = hist.outcomes[0]
                    past_outcome = {
                        "status": out.outcome_status,
                        "effectiveness_notes": out.effectiveness_notes,
                        "recurrence_detected": out.recurrence_detected,
                    }
                elif hist.solution_records:
                    sol = hist.solution_records[0]
                    past_outcome = {
                        "status": sol.outcome,
                        "effectiveness_notes": sol.effectiveness_notes,
                    }

                results.append({
                    "historical_attack_id": hist.id,
                    "attack_uuid": hist.attack_uuid,
                    "similarity_score": total_sim,
                    "category": hist.category,
                    "severity": hist.severity,
                    "detected_at": hist.detected_at.isoformat() if hist.detected_at else "",
                    "description": hist.description,
                    "matching_features": {
                        "feature_vector_similarity": round(vec_sim, 3),
                        "category_match": (hist.category == current_category),
                        "common_ports": list(curr_ports.intersection(hist_ports)),
                        "common_processes": list(curr_procs.intersection(hist_procs)),
                    },
                    "previous_solution": past_solution,
                    "previous_outcome": past_outcome,
                    "lessons_learned": hist.lessons_learned or "No previous operational notes recorded."
                })

        # Sort descending by similarity score
        results.sort(key=lambda x: x["similarity_score"], reverse=True)
        return results[:top_k]

    def record_similarity_link(self, new_attack_id: int, historical_attack_id: int, similarity_score: float, matching_features: Dict[str, Any]):
        """Persist a discovered similarity relation to the database."""
        link = HistoricalSimilarity(
            new_attack_id=new_attack_id,
            historical_attack_id=historical_attack_id,
            similarity_score=similarity_score,
            matching_features_json=json.dumps(matching_features),
            calculated_at=datetime.now(timezone.utc),
        )
        self.db.add(link)
        self.db.commit()

    def apply_memory_aging(self, half_life_days: float = 30.0) -> Dict[str, Any]:
        """
        Immune Memory Aging algorithm (Section 11).
        Relevance score decays over time unless reaffirmed by recurring observations:
          R(t) = R_0 * exp(-lambda * delta_t) * log2(1 + frequency)
        Outdated patterns lose relevance but remain archived.
        """
        now = datetime.now(timezone.utc)
        decay_lambda = math.log(2) / half_life_days
        attacks = self.db.query(Attack).all()
        aged_count = 0
        expired_count = 0

        for atk in attacks:
            if not atk.last_observed:
                continue
            delta_days = (now - atk.last_observed.replace(tzinfo=timezone.utc)).total_seconds() / 86400.0
            if delta_days <= 0:
                continue

            # Exponential decay factor
            decay = math.exp(-decay_lambda * delta_days)
            freq_boost = math.log2(1 + max(1, atk.frequency or 1))

            new_relevance = round(min(1.0, max(0.05, decay * freq_boost)), 4)
            atk.relevance_score = new_relevance

            if new_relevance < 0.2 and atk.status == "active":
                atk.status = "dormant_aged"
                expired_count += 1
            aged_count += 1

        self.db.commit()
        logger.info("Memory Cell applied aging: %d records aged, %d marked dormant", aged_count, expired_count)
        return {
            "aged_records_count": aged_count,
            "dormant_patterns_count": expired_count,
            "half_life_days": half_life_days
        }
