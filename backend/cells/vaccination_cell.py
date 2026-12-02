"""
Vaccination Cell — Biological Immune Architecture Module
Role: Digital vaccine generation, defensive IOC signature synthesis, distribution tracking,
agent acknowledgement management, and rollback coordination.
"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from database.models import (
    Vaccination, VaccinationAcknowledgement, ThreatIntelligence, Agent, Attack
)

logger = logging.getLogger("cells.vaccination")

class VaccinationCell:
    """
    Vaccination Cell generates defensive threat signatures (antibodies) from confirmed
    attacks and distributes them to inoculate the entire agent fleet against recurrence.
    """

    def __init__(self, db: Session):
        self.db = db

    def generate_vaccine(
        self,
        attack_id: int,
        custom_rules: Optional[Dict[str, Any]] = None
    ) -> Vaccination:
        """
        Generate a digital vaccine package containing defensive behavioral patterns
        and network indicators derived from a confirmed attack.
        """
        attack = self.db.query(Attack).filter(Attack.id == attack_id).first()
        if not attack:
            raise ValueError(f"Attack #{attack_id} not found")

        # Parse indicators
        try:
            indicators = json.loads(attack.network_indicators_json or "{}")
        except Exception:
            indicators = {}

        # Synthesize defensive antibody pattern
        pattern_data = {
            "origin_attack_id": attack.id,
            "origin_category": attack.category,
            "severity": attack.severity,
            "blocked_ports": indicators.get("suspicious_ports", []),
            "blocked_processes": [
                p.get("name") if isinstance(p, dict) else str(p)
                for p in indicators.get("suspicious_processes", [])
            ],
            "target_ip_blacklist": indicators.get("target_ips", []),
            "behavioral_rules": {
                "max_connections_per_sec": 40,
                "flag_sweep_patterns": True,
            },
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        if custom_rules:
            pattern_data.update(custom_rules)

        raw_pattern = json.dumps(pattern_data, sort_keys=True)
        pattern_hash = hashlib.sha256(raw_pattern.encode("utf-8")).hexdigest()

        # Check existing version
        latest_vacc = (
            self.db.query(Vaccination)
            .order_by(Vaccination.version.desc())
            .first()
        )
        new_version = (latest_vacc.version + 1) if latest_vacc else 1

        # Register ThreatIntelligence record
        threat = ThreatIntelligence(
            attack_id=attack.id,
            threat_hash=pattern_hash,
            category=attack.category,
            severity=attack.severity,
            indicators_json=json.dumps(indicators),
            pattern_json=raw_pattern,
            distributed_at=datetime.now(timezone.utc),
            acknowledgement_count=0,
            version=new_version,
        )
        self.db.add(threat)
        self.db.flush()

        # Create Vaccination record
        vaccination = Vaccination(
            threat_id=threat.id,
            pattern_hash=pattern_hash,
            pattern_data_json=raw_pattern,
            version=new_version,
            distributed_at=datetime.now(timezone.utc),
            is_rolled_back=False,
        )
        self.db.add(vaccination)
        self.db.flush()

        # Initialize pending acknowledgements for all active agents
        active_agents = self.db.query(Agent).filter(Agent.is_revoked == False).all()
        for agent in active_agents:
            ack = VaccinationAcknowledgement(
                vaccination_id=vaccination.id,
                agent_id=agent.id,
                status="pending",
            )
            self.db.add(ack)

        self.db.commit()
        logger.info(
            "Vaccination Cell synthesized vaccine v%d (Hash: %s) for %d agents",
            new_version, pattern_hash[:12], len(active_agents)
        )
        return vaccination

    def record_acknowledgement(
        self,
        vaccination_id: int,
        agent_uuid: str,
        status: str = "applied"
    ) -> VaccinationAcknowledgement:
        """Record an agent's confirmation that a vaccine was successfully installed."""
        agent = self.db.query(Agent).filter(Agent.agent_uuid == agent_uuid).first()
        if not agent:
            raise ValueError(f"Agent {agent_uuid} not found")

        ack = (
            self.db.query(VaccinationAcknowledgement)
            .filter(
                VaccinationAcknowledgement.vaccination_id == vaccination_id,
                VaccinationAcknowledgement.agent_id == agent.id,
            )
            .first()
        )
        now = datetime.now(timezone.utc)
        if not ack:
            ack = VaccinationAcknowledgement(
                vaccination_id=vaccination_id,
                agent_id=agent.id,
                acknowledged_at=now,
                status=status,
            )
            self.db.add(ack)
        else:
            ack.acknowledged_at = now
            ack.status = status

        # Update threat intelligence acknowledgement count
        vacc = self.db.query(Vaccination).filter(Vaccination.id == vaccination_id).first()
        if vacc and vacc.threat:
            vacc.threat.acknowledgement_count = (
                self.db.query(VaccinationAcknowledgement)
                .filter(
                    VaccinationAcknowledgement.vaccination_id == vaccination_id,
                    VaccinationAcknowledgement.status == "applied"
                )
                .count()
            )

        self.db.commit()
        logger.info("Agent %s acknowledged vaccine v%s with status '%s'", agent_uuid, vaccination_id, status)
        return ack

    def rollback_vaccine(self, vaccination_id: int, reason: str = "Admin requested rollback") -> Vaccination:
        """Rollback a distributed vaccination across the network."""
        vacc = self.db.query(Vaccination).filter(Vaccination.id == vaccination_id).first()
        if not vacc:
            raise ValueError(f"Vaccination #{vaccination_id} not found")

        vacc.is_rolled_back = True
        vacc.rollback_reason = reason
        vacc.rollback_at = datetime.now(timezone.utc)

        # Mark all agent acknowledgements as rolled back
        acks = (
            self.db.query(VaccinationAcknowledgement)
            .filter(VaccinationAcknowledgement.vaccination_id == vaccination_id)
            .all()
        )
        for a in acks:
            a.status = "rolled_back"

        self.db.commit()
        logger.warning("Vaccine v%d rolled back: %s", vacc.version, reason)
        return vacc

    def get_vaccination_status(self, vaccination_id: int) -> Dict[str, Any]:
        """Query deployment status and per-agent delivery progress."""
        vacc = self.db.query(Vaccination).filter(Vaccination.id == vaccination_id).first()
        if not vacc:
            return {"error": "Vaccination not found"}

        acks = (
            self.db.query(VaccinationAcknowledgement)
            .filter(VaccinationAcknowledgement.vaccination_id == vaccination_id)
            .all()
        )
        total = len(acks)
        applied = sum(1 for a in acks if a.status == "applied")
        pending = sum(1 for a in acks if a.status == "pending")
        failed = sum(1 for a in acks if a.status in ("failed", "rejected"))

        per_agent = []
        for a in acks:
            ag = self.db.query(Agent).filter(Agent.id == a.agent_id).first()
            per_agent.append({
                "agent_id": a.agent_id,
                "agent_uuid": ag.agent_uuid if ag else "unknown",
                "hostname": ag.hostname if ag else "unknown",
                "status": a.status,
                "acknowledged_at": a.acknowledged_at.isoformat() if a.acknowledged_at else None,
            })

        return {
            "vaccination_id": vacc.id,
            "version": vacc.version,
            "pattern_hash": vacc.pattern_hash,
            "distributed_at": vacc.distributed_at.isoformat() if vacc.distributed_at else None,
            "is_rolled_back": vacc.is_rolled_back,
            "rollback_reason": vacc.rollback_reason,
            "total_agents": total,
            "applied_count": applied,
            "pending_count": pending,
            "failed_count": failed,
            "deployment_progress_pct": round((applied / total * 100), 1) if total > 0 else 100.0,
            "agents": per_agent,
        }
