"""
Verification Cell — Biological Immune Architecture Module
Role: Multi-agent collaborative voting, quorum calculation, peer verification,
and collective threat consensus determination.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from database.models import Attack, Agent, AgentVote

logger = logging.getLogger("cells.verification")

# Vote weight constants
VOTE_WEIGHTS = {
    "CONFIRMED": 1.0,
    "SUSPICIOUS": 0.5,
    "NO_MATCH": -0.6,
    "UNABLE_TO_EVALUATE": 0.0,
    # Also support alternate lowercase casing gracefully
    "confirmed": 1.0,
    "suspicious": 0.5,
    "benign": -0.6,
    "uncertain": 0.0,
}

class VerificationCell:
    """
    Verification Cell collects independent peer agent assessments,
    evaluates corroborating evidence, and computes democratic quorum consensus.
    """

    def __init__(self, db: Session, quorum_threshold: float = 0.6):
        self.db = db
        self.quorum_threshold = quorum_threshold

    def record_agent_vote(
        self,
        attack_id: int,
        agent_id: int,
        vote_choice: str,
        evidence: Optional[Dict[str, Any]] = None,
        confidence: float = 1.0,
    ) -> AgentVote:
        """
        Record or update an agent's collaborative assessment of a threat.
        """
        # Check if vote already exists for this agent and attack
        existing = (
            self.db.query(AgentVote)
            .filter(AgentVote.attack_id == attack_id, AgentVote.agent_id == agent_id)
            .first()
        )
        if existing:
            existing.vote = vote_choice
            existing.evidence_json = str(evidence or {})
            existing.confidence = confidence
            existing.voted_at = datetime.now(timezone.utc)
            self.db.commit()
            vote_record = existing
        else:
            vote_record = AgentVote(
                attack_id=attack_id,
                agent_id=agent_id,
                vote=vote_choice,
                evidence_json=str(evidence or {}),
                confidence=confidence,
                voted_at=datetime.now(timezone.utc),
            )
            self.db.add(vote_record)
            self.db.commit()

        logger.info("Verification Cell recorded vote '%s' from Agent #%d for Attack #%d", vote_choice, agent_id, attack_id)
        # Re-evaluate consensus for this attack
        self.calculate_consensus(attack_id)
        return vote_record

    def calculate_consensus(self, attack_id: int) -> Dict[str, Any]:
        """
        Calculate collective confidence score and quorum status:
          - Quorum threshold (e.g. 60% agreement weighted by agent reliability)
          - Accounts for confirming vs contradicting agents
          - Updates the attack's status to 'confirmed' if quorum reached, or 'suspicious' / 'benign'
        """
        attack = self.db.query(Attack).filter(Attack.id == attack_id).first()
        if not attack:
            return {"error": "Attack not found"}

        votes: List[AgentVote] = self.db.query(AgentVote).filter(AgentVote.attack_id == attack_id).all()
        enrolled_agents_count = self.db.query(Agent).filter(Agent.is_revoked == False).count()

        confirming = []
        contradicting = []
        suspicious_list = []
        unable_list = []

        total_weighted_score = 0.0
        total_possible_weight = 0.0

        for v in votes:
            agent = self.db.query(Agent).filter(Agent.id == v.agent_id).first()
            reliability = agent.reliability_score if agent and agent.reliability_score is not None else 1.0
            weight = VOTE_WEIGHTS.get(v.vote, 0.0)
            effective_weight = weight * v.confidence * reliability

            total_weighted_score += effective_weight
            total_possible_weight += (1.0 * reliability)

            vote_upper = v.vote.upper()
            agent_info = {
                "agent_id": v.agent_id,
                "hostname": agent.hostname if agent else f"Agent-{v.agent_id}",
                "confidence": v.confidence,
                "reliability": reliability,
            }

            if vote_upper in ("CONFIRMED", "MALICIOUS"):
                confirming.append(agent_info)
            elif vote_upper in ("NO_MATCH", "BENIGN"):
                contradicting.append(agent_info)
            elif vote_upper == "SUSPICIOUS":
                suspicious_list.append(agent_info)
            else:
                unable_list.append(agent_info)

        # Baseline: if only one reporting agent, confidence is capped
        num_reporting = len(votes)
        quorum_reached = False

        if total_possible_weight > 0:
            raw_ratio = max(0.0, total_weighted_score / total_possible_weight)
            # Factor in independent corroboration
            corroboration_factor = min(1.0, 0.6 + (0.2 * len(confirming)))
            collective_confidence = round(raw_ratio * corroboration_factor, 4)
        else:
            collective_confidence = attack.confidence_score or 0.5

        # Quorum condition: minimum 2 confirming agents or single agent if only 1 agent enrolled
        min_agents_needed = 2 if enrolled_agents_count > 1 else 1
        if len(confirming) >= min_agents_needed and collective_confidence >= self.quorum_threshold:
            quorum_reached = True
            attack.status = "confirmed"
            attack.confidence_score = max(attack.confidence_score or 0.0, collective_confidence)
        elif len(contradicting) > len(confirming) and collective_confidence < 0.3:
            attack.status = "benign"
        else:
            attack.status = "pending_verification" if not quorum_reached else attack.status

        self.db.commit()

        return {
            "attack_id": attack_id,
            "total_enrolled_agents": enrolled_agents_count,
            "reporting_agents_count": num_reporting,
            "confirming_agents": confirming,
            "contradicting_agents": contradicting,
            "suspicious_agents": suspicious_list,
            "unable_to_evaluate_agents": unable_list,
            "collective_confidence": collective_confidence,
            "quorum_threshold": self.quorum_threshold,
            "quorum_reached": quorum_reached,
            "status": attack.status,
            "evidence_summary": {
                "confirm_count": len(confirming),
                "contradict_count": len(contradicting),
                "suspicious_count": len(suspicious_list),
                "neutral_count": len(unable_list),
            }
        }
