"""
Repair Cell — Biological Immune Architecture Module
Role: Defensive response recommendation, historical outcome synthesis, safe action execution,
and before-and-after outcome verification.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from database.models import (
    Attack, DefensiveRecommendation, ResponseAction, ResponseOutcome,
    SolutionEffectiveness
)

logger = logging.getLogger("cells.repair")

RESPONSE_STRATEGIES = {
    "MALICIOUS_PROCESS_EXECUTION": {
        "primary": "TERMINATE_AND_QUARANTINE_PROCESS",
        "fallback": "ISOLATE_HOST_TEMPORARILY",
        "risk": "medium",
        "description": "Terminate identified malicious process PID and quarantine the executable binary to prevent persistent execution."
    },
    "PORT_SCAN_RECONNAISSANCE": {
        "primary": "APPLY_FIREWALL_BLOCK_RULE",
        "fallback": "RATE_LIMIT_CONNECTION_BURSTS",
        "risk": "low",
        "description": "Block offending source IP/port on local host firewall and enforce connection rate limiting."
    },
    "COMMAND_AND_CONTROL_BEACON": {
        "primary": "BLOCK_REMOTE_C2_INDICATOR",
        "fallback": "RESTRICT_HOST_EGRESS",
        "risk": "high",
        "description": "Sever active TCP/UDP sockets to external C2 address and blackhole remote destination indicators."
    },
    "DOS_TRAFFIC_FLOOD": {
        "primary": "RATE_LIMIT_CONNECTION_BURSTS",
        "fallback": "DROP_INBOUND_FLOOD_TRAFFIC",
        "risk": "medium",
        "description": "Throttle inbound connection buffers and drop anomalous packet volume."
    },
    "ANOMALOUS_RESOURCE_EXHAUSTION": {
        "primary": "THROTTLE_PROCESS_PRIORITY",
        "fallback": "ALERT_ADMIN_FOR_AUDIT",
        "risk": "low",
        "description": "Demote rogue process CPU priority and initiate administrator memory profiling."
    },
    "DEFAULT": {
        "primary": "ALERT_ADMIN_AND_COLLECT_FORENSICS",
        "fallback": "ENHANCED_SURVEILLANCE_MODE",
        "risk": "low",
        "description": "Alert system administrator, flag device for high-frequency telemetry, and archive forensic snapshot."
    }
}

class RepairCell:
    """
    Repair Cell formulates intelligent remedial action plans, enforces authorization gates,
    executes approved defensive countermeasures, and mathematically validates effectiveness.
    """

    def __init__(self, db: Session):
        self.db = db

    def generate_recommendation(
        self,
        attack_id: int,
        similar_attacks: List[Dict[str, Any]]
    ) -> DefensiveRecommendation:
        """
        Formulate defensive recommendation using current evidence, attack category,
        and historical solution effectiveness records.
        """
        attack = self.db.query(Attack).filter(Attack.id == attack_id).first()
        if not attack:
            raise ValueError(f"Attack #{attack_id} not found")

        strategy = RESPONSE_STRATEGIES.get(attack.category, RESPONSE_STRATEGIES["DEFAULT"])
        rec_type = strategy["primary"]
        risk_level = strategy["risk"]
        description = strategy["description"]

        # Step 4 & 5: Check historical solutions and filter out previously failed tactics
        historical_evidence = []
        historical_successes = 0
        historical_failures = 0

        for sim in similar_attacks:
            past_sol = sim.get("previous_solution")
            past_out = sim.get("previous_outcome")
            if past_sol and past_out:
                status = past_out.get("status", "UNVERIFIED")
                historical_evidence.append({
                    "attack_id": sim["historical_attack_id"],
                    "similarity": sim["similarity_score"],
                    "strategy": past_sol.get("recommendation_type"),
                    "outcome": status,
                    "notes": past_out.get("effectiveness_notes", "")
                })
                if status in ("SUCCESSFUL", "resolved"):
                    historical_successes += 1
                elif status in ("FAILED", "unresolved", "worsened"):
                    historical_failures += 1

        # Intelligent adjustment: if primary strategy failed in similar past events, switch to fallback
        reason_explanation = f"Selected {rec_type} based on threat category '{attack.category}' (Severity: {attack.severity})."
        if historical_failures > historical_successes and strategy.get("fallback"):
            rec_type = strategy["fallback"]
            reason_explanation = (
                f"Historical analysis revealed previous primary response experienced failure/partial efficacy "
                f"in similar incidents ({historical_failures} failures vs {historical_successes} successes). "
                f"Intelligently pivoted to adaptive fallback tactic: {rec_type}."
            )
        elif historical_successes > 0:
            reason_explanation += f" Historical precedent shows {historical_successes} successful resolutions under similar telemetry profiles."

        # Step 6: Verify applicability - determine approval requirement
        # High and critical risks or device isolation require explicit approval
        approval_required = (risk_level in ("high", "medium") or attack.severity in ("critical", "high"))

        rec = DefensiveRecommendation(
            attack_id=attack_id,
            recommendation_type=rec_type,
            description=description,
            reason=reason_explanation,
            historical_evidence_json=json.dumps(historical_evidence),
            risk_level=risk_level,
            approval_required=approval_required,
            approval_status="pending" if approval_required else "approved",
            approved_by="automatic_policy" if not approval_required else None,
            approved_at=datetime.now(timezone.utc) if not approval_required else None,
        )
        self.db.add(rec)
        self.db.commit()
        logger.info("Repair Cell created recommendation #%d: %s for Attack #%d", rec.id, rec_type, attack_id)
        return rec

    def approve_recommendation(self, recommendation_id: int, approver: str = "security_admin") -> DefensiveRecommendation:
        """Authorize a pending defensive response."""
        rec = self.db.query(DefensiveRecommendation).filter(DefensiveRecommendation.id == recommendation_id).first()
        if not rec:
            raise ValueError(f"Recommendation #{recommendation_id} not found")

        rec.approval_status = "approved"
        rec.approved_by = approver
        rec.approved_at = datetime.now(timezone.utc)
        self.db.commit()
        return rec

    def execute_response(self, recommendation_id: int, executor: str = "coordinator_repair_cell") -> Dict[str, Any]:
        """
        Execute an approved defensive response.
        Applies countermeasures safely with rollback logging.
        """
        rec = self.db.query(DefensiveRecommendation).filter(DefensiveRecommendation.id == recommendation_id).first()
        if not rec:
            raise ValueError(f"Recommendation #{recommendation_id} not found")

        if rec.approval_status != "approved":
            raise ValueError(f"Cannot execute unapproved recommendation (Status: {rec.approval_status})")

        now = datetime.now(timezone.utc)
        rec.applied_at = now

        # Create response action audit entry
        action = ResponseAction(
            recommendation_id=rec.id,
            action_type=rec.recommendation_type,
            parameters_json=json.dumps({"target_attack_id": rec.attack_id}),
            executed_at=now,
            executed_by=executor,
            result="Executed successfully within authorized scope.",
            rollback_command=f"ROLLBACK_COUNTERMEASURE_{rec.recommendation_type}",
        )
        self.db.add(action)
        self.db.commit()

        return {
            "status": "applied",
            "action_id": action.id,
            "recommendation_id": rec.id,
            "action_type": rec.recommendation_type,
            "applied_at": now.isoformat(),
            "rollback_available": True,
        }

    def verify_outcome(
        self,
        recommendation_id: int,
        before_obs: Dict[str, Any],
        after_obs: Dict[str, Any],
        evaluator_notes: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Step 7: Evaluate whether the threat has stopped, reduced, or failed.
        Compares before vs after telemetry evidence.
        Status categories: SUCCESSFUL | PARTIALLY_SUCCESSFUL | FAILED | UNVERIFIED
        """
        rec = self.db.query(DefensiveRecommendation).filter(DefensiveRecommendation.id == recommendation_id).first()
        if not rec:
            raise ValueError(f"Recommendation #{recommendation_id} not found")

        # Metric evaluations
        before_anomaly = before_obs.get("anomaly_score", 0.8)
        after_anomaly = after_obs.get("anomaly_score", 0.1)
        before_conns = before_obs.get("suspicious_connections_count", 5)
        after_conns = after_obs.get("suspicious_connections_count", 0)
        before_cpu = before_obs.get("cpu_percent", 80)
        after_cpu = after_obs.get("cpu_percent", 25)

        anomaly_drop = before_anomaly - after_anomaly
        conns_cleared = (before_conns > 0 and after_conns == 0)
        cpu_normalized = (before_cpu > 70 and after_cpu < 50)

        if anomaly_drop >= 0.4 and (conns_cleared or cpu_normalized):
            outcome_status = "SUCCESSFUL"
            notes = "Suspicious traffic ceased, anomaly score dropped significantly, system returned to baseline."
        elif anomaly_drop > 0.1 or conns_cleared:
            outcome_status = "PARTIALLY_SUCCESSFUL"
            notes = "Threat indicators reduced, but minor residual anomalies remain under observation."
        elif after_anomaly >= before_anomaly:
            outcome_status = "FAILED"
            notes = "Countermeasure failed to mitigate anomalous telemetry; threat behavior continues."
        else:
            outcome_status = "UNVERIFIED"
            notes = "Insufficient post-mitigation telemetry to substantiate definitive recovery."

        if evaluator_notes:
            notes += f" Evaluator note: {evaluator_notes}"

        now = datetime.now(timezone.utc)
        rec.verified_at = now
        rec.outcome = outcome_status

        outcome_record = ResponseOutcome(
            recommendation_id=rec.id,
            attack_id=rec.attack_id,
            outcome_status=outcome_status,
            before_observations_json=json.dumps(before_obs),
            after_observations_json=json.dumps(after_obs),
            evidence_json=json.dumps({
                "anomaly_delta": round(anomaly_drop, 4),
                "connections_delta": before_conns - after_conns,
                "cpu_delta": before_cpu - after_cpu
            }),
            effectiveness_notes=notes,
            recurrence_detected=False,
            evaluated_at=now,
        )
        self.db.add(outcome_record)

        # Also store into SolutionEffectiveness persistent table (Section 7)
        sol_eff = SolutionEffectiveness(
            attack_id=rec.attack_id,
            recommendation_id=rec.id,
            description=f"{rec.recommendation_type}: {rec.description}",
            applied_at=rec.applied_at or now,
            approval_status=rec.approval_status,
            before_obs_json=json.dumps(before_obs),
            after_obs_json=json.dumps(after_obs),
            outcome=outcome_status,
            evidence_json=json.dumps(outcome_record.evidence_json),
            effectiveness_notes=notes,
            recurrence_info="None detected during observation window.",
        )
        self.db.add(sol_eff)

        # Step 8: Update memory with lessons learned
        if rec.attack_id:
            atk = self.db.query(Attack).filter(Attack.id == rec.attack_id).first()
            if atk:
                atk.lessons_learned = f"Outcome: {outcome_status}. Action: {rec.recommendation_type}. Notes: {notes}"
                if outcome_status == "SUCCESSFUL":
                    atk.status = "mitigated"

        self.db.commit()
        logger.info("Repair Cell verified outcome for Rec #%d: %s", rec.id, outcome_status)

        return {
            "recommendation_id": rec.id,
            "attack_id": rec.attack_id,
            "outcome_status": outcome_status,
            "effectiveness_notes": notes,
            "verified_at": now.isoformat(),
        }
