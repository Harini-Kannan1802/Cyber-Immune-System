"""
SQLAlchemy ORM Models for the Cyber Immune System.
"""
from __future__ import annotations

import datetime
from typing import Optional

from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey, Index,
    Integer, String, Text, UniqueConstraint, func,
)
from sqlalchemy.orm import DeclarativeBase, relationship


# ---------------------------------------------------------------------------
# Base
# ---------------------------------------------------------------------------

class Base(DeclarativeBase):
    """Common declarative base for all models."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now() -> datetime.datetime:
    return datetime.datetime.utcnow()


# ---------------------------------------------------------------------------
# OrganizationalGroup
# ---------------------------------------------------------------------------

class OrganizationalGroup(Base):
    __tablename__ = "organizational_groups"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    name        = Column(String(128), nullable=False, unique=True)
    description = Column(Text)
    policy_json = Column(Text, default="{}")
    created_at  = Column(DateTime, default=_now)

    # relationships
    agents       = relationship("Agent", back_populates="group", foreign_keys="Agent.group_id")
    memberships  = relationship("AgentGroupMembership", back_populates="group", cascade="all, delete-orphan")


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------

class Agent(Base):
    __tablename__ = "agents"
    __table_args__ = (
        Index("idx_agents_uuid",      "agent_uuid"),
        Index("idx_agents_status",    "status"),
        Index("idx_agents_group",     "group_id"),
        Index("idx_agents_last_seen", "last_seen"),
    )

    id               = Column(Integer, primary_key=True, autoincrement=True)
    agent_uuid       = Column(String(36), nullable=False, unique=True)
    hostname         = Column(String(255), nullable=False)
    os_type          = Column(String(64))
    ip_address       = Column(String(45))
    mac_address      = Column(String(17))
    group_id         = Column(Integer, ForeignKey("organizational_groups.id", ondelete="SET NULL"), nullable=True)
    status           = Column(String(32), nullable=False, default="offline")
    auth_token       = Column(Text, unique=True)
    token_expires_at = Column(DateTime)
    enrolled_at      = Column(DateTime, default=_now)
    last_seen        = Column(DateTime)
    is_revoked       = Column(Boolean, nullable=False, default=False)
    reliability_score = Column(Float, nullable=False, default=1.0)
    metadata_json    = Column(Text, default="{}")

    # relationships
    group            = relationship("OrganizationalGroup", back_populates="agents", foreign_keys=[group_id])
    heartbeats       = relationship("AgentHeartbeat", back_populates="agent", cascade="all, delete-orphan")
    telemetry_records = relationship("Telemetry", back_populates="agent", cascade="all, delete-orphan")
    security_events  = relationship("SecurityEvent", back_populates="agent", cascade="all, delete-orphan")
    votes            = relationship("AgentVote", back_populates="agent", cascade="all, delete-orphan")
    memberships      = relationship("AgentGroupMembership", back_populates="agent", cascade="all, delete-orphan")
    vacc_acks        = relationship("VaccinationAcknowledgement", back_populates="agent", cascade="all, delete-orphan")
    attacks_as_source = relationship("Attack", back_populates="source_agent", foreign_keys="Attack.source_agent_id")
    attacks_as_target = relationship("Attack", back_populates="target_agent", foreign_keys="Attack.target_agent_id")


# ---------------------------------------------------------------------------
# AgentGroupMembership
# ---------------------------------------------------------------------------

class AgentGroupMembership(Base):
    __tablename__ = "agent_group_memberships"
    __table_args__ = (
        UniqueConstraint("agent_id", "group_id", name="uq_agm_agent_group"),
        Index("idx_agm_agent", "agent_id"),
        Index("idx_agm_group", "group_id"),
    )

    id        = Column(Integer, primary_key=True, autoincrement=True)
    agent_id  = Column(Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    group_id  = Column(Integer, ForeignKey("organizational_groups.id", ondelete="CASCADE"), nullable=False)
    joined_at = Column(DateTime, default=_now)
    role      = Column(String(64), nullable=False, default="member")

    agent = relationship("Agent", back_populates="memberships")
    group = relationship("OrganizationalGroup", back_populates="memberships")


# ---------------------------------------------------------------------------
# AgentHeartbeat
# ---------------------------------------------------------------------------

class AgentHeartbeat(Base):
    __tablename__ = "agent_heartbeats"
    __table_args__ = (
        Index("idx_heartbeats_agent",     "agent_id"),
        Index("idx_heartbeats_timestamp", "timestamp"),
    )

    id                  = Column(Integer, primary_key=True, autoincrement=True)
    agent_id            = Column(Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    timestamp           = Column(DateTime, default=_now)
    cpu_percent         = Column(Float)
    memory_percent      = Column(Float)
    disk_percent        = Column(Float)
    process_count       = Column(Integer)
    network_connections = Column(Integer)
    status              = Column(String(32), default="ok")

    agent = relationship("Agent", back_populates="heartbeats")


# ---------------------------------------------------------------------------
# Telemetry
# ---------------------------------------------------------------------------

class Telemetry(Base):
    __tablename__ = "telemetry"
    __table_args__ = (
        Index("idx_telemetry_agent",     "agent_id"),
        Index("idx_telemetry_timestamp", "timestamp"),
        Index("idx_telemetry_type",      "telemetry_type"),
    )

    id             = Column(Integer, primary_key=True, autoincrement=True)
    agent_id       = Column(Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    timestamp      = Column(DateTime, default=_now)
    telemetry_type = Column(String(64), nullable=False)
    data_json      = Column(Text, default="{}")
    anomaly_score  = Column(Float, default=0.0)

    agent = relationship("Agent", back_populates="telemetry_records")


# ---------------------------------------------------------------------------
# SecurityEvent
# ---------------------------------------------------------------------------

class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        Index("idx_sevents_agent",     "agent_id"),
        Index("idx_sevents_timestamp", "timestamp"),
        Index("idx_sevents_severity",  "severity"),
        Index("idx_sevents_processed", "processed"),
    )

    id            = Column(Integer, primary_key=True, autoincrement=True)
    agent_id      = Column(Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    timestamp     = Column(DateTime, default=_now)
    event_type    = Column(String(64), nullable=False)
    severity      = Column(String(32), nullable=False, default="low")
    source        = Column(String(255))
    description   = Column(Text)
    raw_data_json = Column(Text, default="{}")
    processed     = Column(Boolean, nullable=False, default=False)

    agent = relationship("Agent", back_populates="security_events")


# ---------------------------------------------------------------------------
# Attack
# ---------------------------------------------------------------------------

class Attack(Base):
    __tablename__ = "attacks"
    __table_args__ = (
        Index("idx_attacks_uuid",         "attack_uuid"),
        Index("idx_attacks_detected",     "detected_at"),
        Index("idx_attacks_severity",     "severity"),
        Index("idx_attacks_status",       "status"),
        Index("idx_attacks_category",     "category"),
        Index("idx_attacks_source_agent", "source_agent_id"),
        Index("idx_attacks_target_agent", "target_agent_id"),
    )

    id                      = Column(Integer, primary_key=True, autoincrement=True)
    attack_uuid             = Column(String(36), nullable=False, unique=True)
    detected_at             = Column(DateTime, default=_now)
    category                = Column(String(128), nullable=False)
    severity                = Column(String(32), nullable=False, default="medium")
    source_agent_id         = Column(Integer, ForeignKey("agents.id", ondelete="SET NULL"), nullable=True)
    target_agent_id         = Column(Integer, ForeignKey("agents.id", ondelete="SET NULL"), nullable=True)
    description             = Column(Text)
    observed_behavior       = Column(Text)
    network_indicators_json = Column(Text, default="{}")
    detection_method        = Column(String(128))
    feature_values_json     = Column(Text, default="{}")
    anomaly_score           = Column(Float, default=0.0)
    confidence_score        = Column(Float, default=0.0)
    evidence_json           = Column(Text, default="{}")
    status                  = Column(String(32), nullable=False, default="active")
    is_false_positive       = Column(Boolean, nullable=False, default=False)
    false_positive_reason   = Column(Text)
    lessons_learned         = Column(Text)
    related_attack_ids_json = Column(Text, default="[]")
    first_observed          = Column(DateTime)
    last_observed           = Column(DateTime)
    frequency               = Column(Integer, default=1)
    relevance_score         = Column(Float, default=1.0)
    expires_at              = Column(DateTime)

    # relationships
    source_agent     = relationship("Agent", back_populates="attacks_as_source", foreign_keys=[source_agent_id])
    target_agent     = relationship("Agent", back_populates="attacks_as_target", foreign_keys=[target_agent_id])
    indicators       = relationship("AttackIndicator", back_populates="attack", cascade="all, delete-orphan")
    votes            = relationship("AgentVote", back_populates="attack", cascade="all, delete-orphan")
    similarities_new = relationship("HistoricalSimilarity", back_populates="new_attack",
                                    foreign_keys="HistoricalSimilarity.new_attack_id", cascade="all, delete-orphan")
    similarities_hist = relationship("HistoricalSimilarity", back_populates="historical_attack",
                                     foreign_keys="HistoricalSimilarity.historical_attack_id")
    threat_intel     = relationship("ThreatIntelligence", back_populates="attack")
    recommendations  = relationship("DefensiveRecommendation", back_populates="attack")
    outcomes         = relationship("ResponseOutcome", back_populates="attack")
    fp_reviews       = relationship("FalsePositiveReview", back_populates="attack", cascade="all, delete-orphan")
    solution_records = relationship("SolutionEffectiveness", back_populates="attack")


# ---------------------------------------------------------------------------
# AttackIndicator
# ---------------------------------------------------------------------------

class AttackIndicator(Base):
    __tablename__ = "attack_indicators"
    __table_args__ = (
        Index("idx_indicators_attack", "attack_id"),
        Index("idx_indicators_type",   "indicator_type"),
        Index("idx_indicators_value",  "value"),
    )

    id             = Column(Integer, primary_key=True, autoincrement=True)
    attack_id      = Column(Integer, ForeignKey("attacks.id", ondelete="CASCADE"), nullable=False)
    indicator_type = Column(String(64), nullable=False)
    value          = Column(Text, nullable=False)
    confidence     = Column(Float, default=1.0)
    first_seen     = Column(DateTime, default=_now)
    last_seen      = Column(DateTime, default=_now)

    attack = relationship("Attack", back_populates="indicators")


# ---------------------------------------------------------------------------
# HistoricalSimilarity
# ---------------------------------------------------------------------------

class HistoricalSimilarity(Base):
    __tablename__ = "historical_similarity"
    __table_args__ = (
        Index("idx_hsim_new",   "new_attack_id"),
        Index("idx_hsim_hist",  "historical_attack_id"),
        Index("idx_hsim_score", "similarity_score"),
    )

    id                    = Column(Integer, primary_key=True, autoincrement=True)
    new_attack_id         = Column(Integer, ForeignKey("attacks.id", ondelete="CASCADE"), nullable=False)
    historical_attack_id  = Column(Integer, ForeignKey("attacks.id"), nullable=False)
    similarity_score      = Column(Float, nullable=False, default=0.0)
    matching_features_json = Column(Text, default="{}")
    calculated_at         = Column(DateTime, default=_now)

    new_attack       = relationship("Attack", back_populates="similarities_new", foreign_keys=[new_attack_id])
    historical_attack = relationship("Attack", back_populates="similarities_hist", foreign_keys=[historical_attack_id])


# ---------------------------------------------------------------------------
# AgentVote
# ---------------------------------------------------------------------------

class AgentVote(Base):
    __tablename__ = "agent_votes"
    __table_args__ = (
        UniqueConstraint("attack_id", "agent_id", name="uq_vote_attack_agent"),
        Index("idx_votes_attack", "attack_id"),
        Index("idx_votes_agent",  "agent_id"),
    )

    id            = Column(Integer, primary_key=True, autoincrement=True)
    attack_id     = Column(Integer, ForeignKey("attacks.id", ondelete="CASCADE"), nullable=False)
    agent_id      = Column(Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    vote          = Column(String(32), nullable=False)
    evidence_json = Column(Text, default="{}")
    confidence    = Column(Float, default=1.0)
    voted_at      = Column(DateTime, default=_now)

    attack = relationship("Attack", back_populates="votes")
    agent  = relationship("Agent", back_populates="votes")


# ---------------------------------------------------------------------------
# ThreatIntelligence
# ---------------------------------------------------------------------------

class ThreatIntelligence(Base):
    __tablename__ = "threat_intelligence"
    __table_args__ = (
        Index("idx_ti_hash",     "threat_hash"),
        Index("idx_ti_category", "category"),
        Index("idx_ti_attack",   "attack_id"),
    )

    id                   = Column(Integer, primary_key=True, autoincrement=True)
    attack_id            = Column(Integer, ForeignKey("attacks.id", ondelete="SET NULL"), nullable=True)
    threat_hash          = Column(String(128), nullable=False, unique=True)
    category             = Column(String(128), nullable=False)
    severity             = Column(String(32), nullable=False, default="medium")
    indicators_json      = Column(Text, default="{}")
    pattern_json         = Column(Text, default="{}")
    distributed_at       = Column(DateTime, default=_now)
    acknowledgement_count = Column(Integer, nullable=False, default=0)
    version              = Column(Integer, nullable=False, default=1)

    attack       = relationship("Attack", back_populates="threat_intel")
    vaccinations = relationship("Vaccination", back_populates="threat")


# ---------------------------------------------------------------------------
# ImmuneMemory
# ---------------------------------------------------------------------------

class ImmuneMemory(Base):
    __tablename__ = "immune_memory"
    __table_args__ = (
        Index("idx_imem_hash",      "pattern_hash"),
        Index("idx_imem_category",  "category"),
        Index("idx_imem_relevance", "relevance_score"),
    )

    id                     = Column(Integer, primary_key=True, autoincrement=True)
    pattern_hash           = Column(String(128), nullable=False, unique=True)
    category               = Column(String(128), nullable=False)
    indicators_json        = Column(Text, default="{}")
    behavioral_pattern_json = Column(Text, default="{}")
    first_seen             = Column(DateTime, default=_now)
    last_seen              = Column(DateTime, default=_now)
    frequency              = Column(Integer, nullable=False, default=1)
    confidence             = Column(Float, nullable=False, default=0.5)
    is_confirmed           = Column(Boolean, nullable=False, default=False)
    relevance_score        = Column(Float, nullable=False, default=1.0)
    aging_factor           = Column(Float, nullable=False, default=1.0)


# ---------------------------------------------------------------------------
# Vaccination
# ---------------------------------------------------------------------------

class Vaccination(Base):
    __tablename__ = "vaccinations"
    __table_args__ = (
        Index("idx_vacc_threat", "threat_id"),
        Index("idx_vacc_hash",   "pattern_hash"),
        Index("idx_vacc_dist",   "distributed_at"),
    )

    id               = Column(Integer, primary_key=True, autoincrement=True)
    threat_id        = Column(Integer, ForeignKey("threat_intelligence.id", ondelete="SET NULL"), nullable=True)
    pattern_hash     = Column(String(128), nullable=False)
    pattern_data_json = Column(Text, default="{}")
    version          = Column(Integer, nullable=False, default=1)
    distributed_at   = Column(DateTime, default=_now)
    is_rolled_back   = Column(Boolean, nullable=False, default=False)
    rollback_reason  = Column(Text)
    rollback_at      = Column(DateTime)

    threat = relationship("ThreatIntelligence", back_populates="vaccinations")
    acknowledgements = relationship("VaccinationAcknowledgement", back_populates="vaccination",
                                    cascade="all, delete-orphan")


# ---------------------------------------------------------------------------
# VaccinationAcknowledgement
# ---------------------------------------------------------------------------

class VaccinationAcknowledgement(Base):
    __tablename__ = "vaccination_acknowledgements"
    __table_args__ = (
        UniqueConstraint("vaccination_id", "agent_id", name="uq_vack_vacc_agent"),
        Index("idx_vack_vacc",  "vaccination_id"),
        Index("idx_vack_agent", "agent_id"),
    )

    id              = Column(Integer, primary_key=True, autoincrement=True)
    vaccination_id  = Column(Integer, ForeignKey("vaccinations.id", ondelete="CASCADE"), nullable=False)
    agent_id        = Column(Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    acknowledged_at = Column(DateTime, default=_now)
    status          = Column(String(32), nullable=False, default="pending")

    vaccination = relationship("Vaccination", back_populates="acknowledgements")
    agent       = relationship("Agent", back_populates="vacc_acks")


# ---------------------------------------------------------------------------
# DefensiveRecommendation
# ---------------------------------------------------------------------------

class DefensiveRecommendation(Base):
    __tablename__ = "defensive_recommendations"
    __table_args__ = (
        Index("idx_defrec_attack",  "attack_id"),
        Index("idx_defrec_status",  "approval_status"),
        Index("idx_defrec_risk",    "risk_level"),
    )

    id                      = Column(Integer, primary_key=True, autoincrement=True)
    attack_id               = Column(Integer, ForeignKey("attacks.id", ondelete="SET NULL"), nullable=True)
    recommendation_type     = Column(String(128), nullable=False)
    description             = Column(Text)
    reason                  = Column(Text)
    historical_evidence_json = Column(Text, default="{}")
    risk_level              = Column(String(32), nullable=False, default="low")
    approval_required       = Column(Boolean, nullable=False, default=False)
    approval_status         = Column(String(32), nullable=False, default="pending")
    approved_by             = Column(String(255))
    approved_at             = Column(DateTime)
    applied_at              = Column(DateTime)
    verified_at             = Column(DateTime)
    outcome                 = Column(Text)
    is_rolled_back          = Column(Boolean, nullable=False, default=False)

    attack           = relationship("Attack", back_populates="recommendations")
    response_actions = relationship("ResponseAction", back_populates="recommendation", cascade="all, delete-orphan")
    outcomes         = relationship("ResponseOutcome", back_populates="recommendation")
    solution_records = relationship("SolutionEffectiveness", back_populates="recommendation")


# ---------------------------------------------------------------------------
# ResponseAction
# ---------------------------------------------------------------------------

class ResponseAction(Base):
    __tablename__ = "response_actions"
    __table_args__ = (
        Index("idx_raction_rec", "recommendation_id"),
    )

    id                = Column(Integer, primary_key=True, autoincrement=True)
    recommendation_id = Column(Integer, ForeignKey("defensive_recommendations.id", ondelete="CASCADE"), nullable=False)
    action_type       = Column(String(128), nullable=False)
    parameters_json   = Column(Text, default="{}")
    executed_at       = Column(DateTime)
    executed_by       = Column(String(255))
    result            = Column(Text)
    rollback_command  = Column(Text)

    recommendation = relationship("DefensiveRecommendation", back_populates="response_actions")


# ---------------------------------------------------------------------------
# ResponseOutcome
# ---------------------------------------------------------------------------

class ResponseOutcome(Base):
    __tablename__ = "response_outcomes"
    __table_args__ = (
        Index("idx_routcome_rec",    "recommendation_id"),
        Index("idx_routcome_attack", "attack_id"),
    )

    id                      = Column(Integer, primary_key=True, autoincrement=True)
    recommendation_id       = Column(Integer, ForeignKey("defensive_recommendations.id", ondelete="SET NULL"), nullable=True)
    attack_id               = Column(Integer, ForeignKey("attacks.id", ondelete="SET NULL"), nullable=True)
    outcome_status          = Column(String(32), nullable=False, default="unknown")
    before_observations_json = Column(Text, default="{}")
    after_observations_json = Column(Text, default="{}")
    evidence_json           = Column(Text, default="{}")
    effectiveness_notes     = Column(Text)
    recurrence_detected     = Column(Boolean, nullable=False, default=False)
    evaluated_at            = Column(DateTime, default=_now)

    recommendation = relationship("DefensiveRecommendation", back_populates="outcomes")
    attack         = relationship("Attack", back_populates="outcomes")


# ---------------------------------------------------------------------------
# FalsePositiveReview
# ---------------------------------------------------------------------------

class FalsePositiveReview(Base):
    __tablename__ = "false_positive_reviews"
    __table_args__ = (
        Index("idx_fpr_attack", "attack_id"),
    )

    id               = Column(Integer, primary_key=True, autoincrement=True)
    attack_id        = Column(Integer, ForeignKey("attacks.id", ondelete="CASCADE"), nullable=False)
    reviewed_by      = Column(String(255), nullable=False)
    review_status    = Column(String(32), nullable=False, default="pending")
    reason           = Column(Text)
    reviewed_at      = Column(DateTime, default=_now)
    suppression_level = Column(String(32), nullable=False, default="none")

    attack = relationship("Attack", back_populates="fp_reviews")


# ---------------------------------------------------------------------------
# AuditLog
# ---------------------------------------------------------------------------

class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("idx_audit_timestamp", "timestamp"),
        Index("idx_audit_actor",     "actor_id"),
        Index("idx_audit_action",    "action"),
    )

    id           = Column(Integer, primary_key=True, autoincrement=True)
    timestamp    = Column(DateTime, default=_now)
    actor_type   = Column(String(32), nullable=False)
    actor_id     = Column(String(255), nullable=False)
    action       = Column(String(255), nullable=False)
    target_type  = Column(String(128))
    target_id    = Column(String(255))
    details_json = Column(Text, default="{}")
    ip_address   = Column(String(45))


# ---------------------------------------------------------------------------
# SolutionEffectiveness
# ---------------------------------------------------------------------------

class SolutionEffectiveness(Base):
    __tablename__ = "solution_effectiveness"
    __table_args__ = (
        Index("idx_soleff_attack", "attack_id"),
        Index("idx_soleff_rec",    "recommendation_id"),
    )

    id                 = Column(Integer, primary_key=True, autoincrement=True)
    attack_id          = Column(Integer, ForeignKey("attacks.id", ondelete="SET NULL"), nullable=True)
    recommendation_id  = Column(Integer, ForeignKey("defensive_recommendations.id", ondelete="SET NULL"), nullable=True)
    description        = Column(Text)
    applied_at         = Column(DateTime)
    approval_status    = Column(String(32), nullable=False, default="pending")
    before_obs_json    = Column(Text, default="{}")
    after_obs_json     = Column(Text, default="{}")
    outcome            = Column(Text)
    evidence_json      = Column(Text, default="{}")
    effectiveness_notes = Column(Text)
    recurrence_info    = Column(Text)

    attack         = relationship("Attack", back_populates="solution_records")
    recommendation = relationship("DefensiveRecommendation", back_populates="solution_records")


# ---------------------------------------------------------------------------
# Convenience export
# ---------------------------------------------------------------------------

__all__ = [
    "Base",
    "OrganizationalGroup",
    "Agent",
    "AgentGroupMembership",
    "AgentHeartbeat",
    "Telemetry",
    "SecurityEvent",
    "Attack",
    "AttackIndicator",
    "HistoricalSimilarity",
    "AgentVote",
    "ThreatIntelligence",
    "ImmuneMemory",
    "Vaccination",
    "VaccinationAcknowledgement",
    "DefensiveRecommendation",
    "ResponseAction",
    "ResponseOutcome",
    "FalsePositiveReview",
    "AuditLog",
    "SolutionEffectiveness",
]
