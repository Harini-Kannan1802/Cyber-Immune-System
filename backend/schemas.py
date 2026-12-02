"""
Pydantic schemas for request / response validation.
"""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Shared / base types
# ---------------------------------------------------------------------------

class PaginationMeta(BaseModel):
    total: int
    page: int
    page_size: int


# ---------------------------------------------------------------------------
# Agent schemas
# ---------------------------------------------------------------------------

class AgentEnrollRequest(BaseModel):
    hostname: str
    os_type: str
    ip_address: str
    mac_address: Optional[str] = None
    group_id: Optional[int] = None
    metadata: Optional[Dict[str, Any]] = None


class AgentEnrollResponse(BaseModel):
    agent_id: str
    token: str
    message: str = "Enrollment successful"


class AgentBase(BaseModel):
    agent_uuid: str
    hostname: str
    os_type: str
    ip_address: str
    mac_address: Optional[str]
    group_id: Optional[int]
    status: str
    enrolled_at: Optional[datetime]
    last_seen: Optional[datetime]
    reliability_score: Optional[float]
    is_revoked: bool

    class Config:
        from_attributes = True


class AgentDetail(AgentBase):
    recent_heartbeat: Optional[HeartbeatOut] = None


class HeartbeatRequest(BaseModel):
    cpu_percent: Optional[float] = None
    memory_percent: Optional[float] = None
    disk_percent: Optional[float] = None
    process_count: Optional[int] = None
    network_connections: Optional[int] = None
    status: str = "online"


class HeartbeatOut(BaseModel):
    id: int
    agent_id: int
    timestamp: datetime
    cpu_percent: Optional[float]
    memory_percent: Optional[float]
    disk_percent: Optional[float]
    process_count: Optional[int]
    network_connections: Optional[int]
    status: str

    class Config:
        from_attributes = True


class TelemetryRequest(BaseModel):
    telemetry_type: str
    data: Dict[str, Any]


class TelemetryOut(BaseModel):
    id: int
    agent_id: int
    timestamp: datetime
    telemetry_type: str
    data: Dict[str, Any]
    anomaly_score: Optional[float]

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Attack schemas
# ---------------------------------------------------------------------------

class AttackCreateRequest(BaseModel):
    category: str
    severity: str  # critical | high | medium | low
    description: str
    observed_behavior: Optional[str] = None
    network_indicators: Optional[Dict[str, Any]] = None
    detection_method: Optional[str] = None
    feature_values: Optional[Dict[str, Any]] = None
    anomaly_score: Optional[float] = None
    confidence_score: Optional[float] = None
    evidence: Optional[Dict[str, Any]] = None
    source_agent_id: Optional[str] = None
    target_agent_id: Optional[str] = None


class AttackOut(BaseModel):
    id: int
    attack_uuid: str
    detected_at: datetime
    category: str
    severity: str
    description: str
    status: str
    is_false_positive: bool
    anomaly_score: Optional[float]
    confidence_score: Optional[float]

    class Config:
        from_attributes = True


class AttackDetail(AttackOut):
    observed_behavior: Optional[str]
    network_indicators: Optional[Dict[str, Any]]
    detection_method: Optional[str]
    feature_values: Optional[Dict[str, Any]]
    evidence: Optional[Dict[str, Any]]
    similar_attacks: List[SimilarAttackOut] = []
    recommendation: Optional[RecommendationOut] = None
    votes: List[VoteOut] = []


class SimilarAttackOut(BaseModel):
    historical_attack_id: int
    similarity_score: float
    matching_features: Optional[Dict[str, Any]]
    calculated_at: datetime

    class Config:
        from_attributes = True


class VoteRequest(BaseModel):
    vote: str  # malicious | benign | uncertain
    evidence: Optional[Dict[str, Any]] = None
    confidence: float = 1.0


class VoteOut(BaseModel):
    id: int
    attack_id: int
    agent_id: int
    vote: str
    confidence: float
    voted_at: datetime

    class Config:
        from_attributes = True


class FalsePositiveRequest(BaseModel):
    reason: str
    suppression_level: str = "single"  # single | category | global


class AttackStatsOut(BaseModel):
    total: int
    by_severity: Dict[str, int]
    by_status: Dict[str, int]
    by_category: Dict[str, int]
    false_positives: int
    confirmed: int


# ---------------------------------------------------------------------------
# Recommendation schemas
# ---------------------------------------------------------------------------

class RecommendationOut(BaseModel):
    id: int
    attack_id: int
    recommendation_type: str
    description: str
    reason: Optional[str]
    risk_level: Optional[str]
    approval_required: bool
    approval_status: str
    approved_at: Optional[datetime]
    applied_at: Optional[datetime]
    verified_at: Optional[datetime]
    outcome: Optional[str]

    class Config:
        from_attributes = True


class RecommendationApproveRequest(BaseModel):
    notes: Optional[str] = None


class RecommendationApplyRequest(BaseModel):
    parameters: Optional[Dict[str, Any]] = None
    force: bool = False


class OutcomeVerificationRequest(BaseModel):
    outcome_status: str  # resolved | partially_resolved | unresolved | worsened
    before_observations: Optional[Dict[str, Any]] = None
    after_observations: Optional[Dict[str, Any]] = None
    evidence: Optional[Dict[str, Any]] = None
    effectiveness_notes: Optional[str] = None
    recurrence_detected: bool = False


# ---------------------------------------------------------------------------
# Vaccination schemas
# ---------------------------------------------------------------------------

class VaccinationCreateRequest(BaseModel):
    threat_id: int
    pattern_data: Dict[str, Any]


class VaccinationOut(BaseModel):
    id: int
    threat_id: Optional[int]
    pattern_hash: str
    version: int
    distributed_at: datetime
    is_rolled_back: bool
    acknowledgement_count: int = 0

    class Config:
        from_attributes = True


class VaccinationDeliveryStatus(BaseModel):
    vaccination_id: int
    total_agents: int
    acknowledged: int
    pending: int
    per_agent: List[AcknowledgementOut]


class AcknowledgementOut(BaseModel):
    agent_id: int
    acknowledged_at: Optional[datetime]
    status: str

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Dashboard schemas
# ---------------------------------------------------------------------------

class DashboardStats(BaseModel):
    total_agents: int
    online_agents: int
    offline_agents: int
    threats_critical: int
    threats_high: int
    threats_medium: int
    threats_low: int
    success_rate: float
    total_attacks: int
    confirmed_attacks: int
    false_positives: int
    active_vaccinations: int


class LiveEvent(BaseModel):
    event_type: str  # attack | vote | heartbeat_change | vaccination
    event_id: int
    timestamp: datetime
    description: str
    metadata: Optional[Dict[str, Any]] = None


class AgentNetworkEntry(BaseModel):
    agent_id: int
    agent_uuid: str
    hostname: str
    ip_address: str
    status: str
    group_id: Optional[int]
    group_name: Optional[str]
    last_seen: Optional[datetime]
    reliability_score: Optional[float]


class ThreatIntelligenceOut(BaseModel):
    id: int
    attack_id: Optional[int]
    threat_hash: str
    category: str
    severity: str
    distributed_at: datetime
    acknowledgement_count: int
    version: int

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Group schemas
# ---------------------------------------------------------------------------

class GroupCreateRequest(BaseModel):
    name: str
    description: Optional[str] = None
    policy: Optional[Dict[str, Any]] = None


class GroupUpdateRequest(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    policy: Optional[Dict[str, Any]] = None


class GroupOut(BaseModel):
    id: int
    name: str
    description: Optional[str]
    policy: Optional[Dict[str, Any]]
    created_at: datetime

    class Config:
        from_attributes = True


class GroupMemberAddRequest(BaseModel):
    agent_id: int
    role: str = "member"


class GroupMemberOut(BaseModel):
    id: int
    agent_id: int
    group_id: int
    joined_at: datetime
    role: str

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Fix forward references
# ---------------------------------------------------------------------------
AgentDetail.model_rebuild()
AttackDetail.model_rebuild()
