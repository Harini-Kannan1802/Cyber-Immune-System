-- ============================================================
-- Cyber Immune System - SQLite Database Schema
-- ============================================================

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- ============================================================
-- Organizational Groups
-- ============================================================
CREATE TABLE IF NOT EXISTS organizational_groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL UNIQUE,
    description TEXT,
    policy_json TEXT    DEFAULT '{}',
    created_at  DATETIME DEFAULT (datetime('now'))
);

-- ============================================================
-- Agents
-- ============================================================
CREATE TABLE IF NOT EXISTS agents (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_uuid       TEXT    NOT NULL UNIQUE,
    hostname         TEXT    NOT NULL,
    os_type          TEXT,
    ip_address       TEXT,
    mac_address      TEXT,
    group_id         INTEGER REFERENCES organizational_groups(id) ON DELETE SET NULL,
    status           TEXT    NOT NULL DEFAULT 'offline',   -- online | offline | quarantined | revoked
    auth_token       TEXT    UNIQUE,
    token_expires_at DATETIME,
    enrolled_at      DATETIME DEFAULT (datetime('now')),
    last_seen        DATETIME,
    is_revoked       INTEGER NOT NULL DEFAULT 0,           -- boolean
    reliability_score REAL   NOT NULL DEFAULT 1.0,
    metadata_json    TEXT    DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_agents_uuid     ON agents(agent_uuid);
CREATE INDEX IF NOT EXISTS idx_agents_status   ON agents(status);
CREATE INDEX IF NOT EXISTS idx_agents_group    ON agents(group_id);
CREATE INDEX IF NOT EXISTS idx_agents_last_seen ON agents(last_seen);

-- ============================================================
-- Agent Group Memberships
-- ============================================================
CREATE TABLE IF NOT EXISTS agent_group_memberships (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id  INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    group_id  INTEGER NOT NULL REFERENCES organizational_groups(id) ON DELETE CASCADE,
    joined_at DATETIME DEFAULT (datetime('now')),
    role      TEXT NOT NULL DEFAULT 'member',
    UNIQUE (agent_id, group_id)
);

CREATE INDEX IF NOT EXISTS idx_agm_agent ON agent_group_memberships(agent_id);
CREATE INDEX IF NOT EXISTS idx_agm_group ON agent_group_memberships(group_id);

-- ============================================================
-- Agent Heartbeats
-- ============================================================
CREATE TABLE IF NOT EXISTS agent_heartbeats (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id            INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    timestamp           DATETIME DEFAULT (datetime('now')),
    cpu_percent         REAL,
    memory_percent      REAL,
    disk_percent        REAL,
    process_count       INTEGER,
    network_connections INTEGER,
    status              TEXT DEFAULT 'ok'
);

CREATE INDEX IF NOT EXISTS idx_heartbeats_agent     ON agent_heartbeats(agent_id);
CREATE INDEX IF NOT EXISTS idx_heartbeats_timestamp ON agent_heartbeats(timestamp);

-- ============================================================
-- Telemetry
-- ============================================================
CREATE TABLE IF NOT EXISTS telemetry (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id       INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    timestamp      DATETIME DEFAULT (datetime('now')),
    telemetry_type TEXT    NOT NULL,
    data_json      TEXT    DEFAULT '{}',
    anomaly_score  REAL    DEFAULT 0.0
);

CREATE INDEX IF NOT EXISTS idx_telemetry_agent     ON telemetry(agent_id);
CREATE INDEX IF NOT EXISTS idx_telemetry_timestamp ON telemetry(timestamp);
CREATE INDEX IF NOT EXISTS idx_telemetry_type      ON telemetry(telemetry_type);

-- ============================================================
-- Security Events
-- ============================================================
CREATE TABLE IF NOT EXISTS security_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id      INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    timestamp     DATETIME DEFAULT (datetime('now')),
    event_type    TEXT NOT NULL,
    severity      TEXT NOT NULL DEFAULT 'low',  -- low | medium | high | critical
    source        TEXT,
    description   TEXT,
    raw_data_json TEXT DEFAULT '{}',
    processed     INTEGER NOT NULL DEFAULT 0    -- boolean
);

CREATE INDEX IF NOT EXISTS idx_sevents_agent     ON security_events(agent_id);
CREATE INDEX IF NOT EXISTS idx_sevents_timestamp ON security_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_sevents_severity  ON security_events(severity);
CREATE INDEX IF NOT EXISTS idx_sevents_processed ON security_events(processed);

-- ============================================================
-- Attacks
-- ============================================================
CREATE TABLE IF NOT EXISTS attacks (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_uuid             TEXT    NOT NULL UNIQUE,
    detected_at             DATETIME DEFAULT (datetime('now')),
    category                TEXT    NOT NULL,
    severity                TEXT    NOT NULL DEFAULT 'medium',
    source_agent_id         INTEGER REFERENCES agents(id) ON DELETE SET NULL,
    target_agent_id         INTEGER REFERENCES agents(id) ON DELETE SET NULL,
    description             TEXT,
    observed_behavior       TEXT,
    network_indicators_json TEXT    DEFAULT '{}',
    detection_method        TEXT,
    feature_values_json     TEXT    DEFAULT '{}',
    anomaly_score           REAL    DEFAULT 0.0,
    confidence_score        REAL    DEFAULT 0.0,
    evidence_json           TEXT    DEFAULT '{}',
    status                  TEXT    NOT NULL DEFAULT 'active',  -- active | mitigated | resolved | false_positive
    is_false_positive       INTEGER NOT NULL DEFAULT 0,
    false_positive_reason   TEXT,
    lessons_learned         TEXT,
    related_attack_ids_json TEXT    DEFAULT '[]',
    first_observed          DATETIME,
    last_observed           DATETIME,
    frequency               INTEGER DEFAULT 1,
    relevance_score         REAL    DEFAULT 1.0,
    expires_at              DATETIME
);

CREATE INDEX IF NOT EXISTS idx_attacks_uuid        ON attacks(attack_uuid);
CREATE INDEX IF NOT EXISTS idx_attacks_detected    ON attacks(detected_at);
CREATE INDEX IF NOT EXISTS idx_attacks_severity    ON attacks(severity);
CREATE INDEX IF NOT EXISTS idx_attacks_status      ON attacks(status);
CREATE INDEX IF NOT EXISTS idx_attacks_category    ON attacks(category);
CREATE INDEX IF NOT EXISTS idx_attacks_source_agent ON attacks(source_agent_id);
CREATE INDEX IF NOT EXISTS idx_attacks_target_agent ON attacks(target_agent_id);

-- ============================================================
-- Attack Indicators
-- ============================================================
CREATE TABLE IF NOT EXISTS attack_indicators (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_id    INTEGER NOT NULL REFERENCES attacks(id) ON DELETE CASCADE,
    indicator_type TEXT NOT NULL,       -- ip | domain | hash | port | user_agent ...
    value        TEXT NOT NULL,
    confidence   REAL DEFAULT 1.0,
    first_seen   DATETIME DEFAULT (datetime('now')),
    last_seen    DATETIME DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_indicators_attack ON attack_indicators(attack_id);
CREATE INDEX IF NOT EXISTS idx_indicators_type   ON attack_indicators(indicator_type);
CREATE INDEX IF NOT EXISTS idx_indicators_value  ON attack_indicators(value);

-- ============================================================
-- Historical Similarity
-- ============================================================
CREATE TABLE IF NOT EXISTS historical_similarity (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    new_attack_id        INTEGER NOT NULL REFERENCES attacks(id) ON DELETE CASCADE,
    historical_attack_id INTEGER NOT NULL REFERENCES attacks(id) ON DELETE CASCADE,
    similarity_score     REAL    NOT NULL DEFAULT 0.0,
    matching_features_json TEXT  DEFAULT '{}',
    calculated_at        DATETIME DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_hsim_new      ON historical_similarity(new_attack_id);
CREATE INDEX IF NOT EXISTS idx_hsim_hist     ON historical_similarity(historical_attack_id);
CREATE INDEX IF NOT EXISTS idx_hsim_score    ON historical_similarity(similarity_score);

-- ============================================================
-- Agent Votes
-- ============================================================
CREATE TABLE IF NOT EXISTS agent_votes (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_id    INTEGER NOT NULL REFERENCES attacks(id) ON DELETE CASCADE,
    agent_id     INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    vote         TEXT NOT NULL,          -- confirm | reject | abstain
    evidence_json TEXT DEFAULT '{}',
    confidence   REAL DEFAULT 1.0,
    voted_at     DATETIME DEFAULT (datetime('now')),
    UNIQUE (attack_id, agent_id)
);

CREATE INDEX IF NOT EXISTS idx_votes_attack ON agent_votes(attack_id);
CREATE INDEX IF NOT EXISTS idx_votes_agent  ON agent_votes(agent_id);

-- ============================================================
-- Threat Intelligence
-- ============================================================
CREATE TABLE IF NOT EXISTS threat_intelligence (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_id            INTEGER REFERENCES attacks(id) ON DELETE SET NULL,
    threat_hash          TEXT NOT NULL UNIQUE,
    category             TEXT NOT NULL,
    severity             TEXT NOT NULL DEFAULT 'medium',
    indicators_json      TEXT DEFAULT '{}',
    pattern_json         TEXT DEFAULT '{}',
    distributed_at       DATETIME DEFAULT (datetime('now')),
    acknowledgement_count INTEGER NOT NULL DEFAULT 0,
    version              INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_ti_hash     ON threat_intelligence(threat_hash);
CREATE INDEX IF NOT EXISTS idx_ti_category ON threat_intelligence(category);
CREATE INDEX IF NOT EXISTS idx_ti_attack   ON threat_intelligence(attack_id);

-- ============================================================
-- Immune Memory
-- ============================================================
CREATE TABLE IF NOT EXISTS immune_memory (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern_hash          TEXT NOT NULL UNIQUE,
    category              TEXT NOT NULL,
    indicators_json       TEXT DEFAULT '{}',
    behavioral_pattern_json TEXT DEFAULT '{}',
    first_seen            DATETIME DEFAULT (datetime('now')),
    last_seen             DATETIME DEFAULT (datetime('now')),
    frequency             INTEGER NOT NULL DEFAULT 1,
    confidence            REAL    NOT NULL DEFAULT 0.5,
    is_confirmed          INTEGER NOT NULL DEFAULT 0,  -- boolean
    relevance_score       REAL    NOT NULL DEFAULT 1.0,
    aging_factor          REAL    NOT NULL DEFAULT 1.0
);

CREATE INDEX IF NOT EXISTS idx_imem_hash     ON immune_memory(pattern_hash);
CREATE INDEX IF NOT EXISTS idx_imem_category ON immune_memory(category);
CREATE INDEX IF NOT EXISTS idx_imem_relevance ON immune_memory(relevance_score);

-- ============================================================
-- Vaccinations
-- ============================================================
CREATE TABLE IF NOT EXISTS vaccinations (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_id        INTEGER REFERENCES threat_intelligence(id) ON DELETE SET NULL,
    pattern_hash     TEXT NOT NULL,
    pattern_data_json TEXT DEFAULT '{}',
    version          INTEGER NOT NULL DEFAULT 1,
    distributed_at   DATETIME DEFAULT (datetime('now')),
    is_rolled_back   INTEGER NOT NULL DEFAULT 0,  -- boolean
    rollback_reason  TEXT,
    rollback_at      DATETIME
);

CREATE INDEX IF NOT EXISTS idx_vacc_threat  ON vaccinations(threat_id);
CREATE INDEX IF NOT EXISTS idx_vacc_hash    ON vaccinations(pattern_hash);
CREATE INDEX IF NOT EXISTS idx_vacc_dist    ON vaccinations(distributed_at);

-- ============================================================
-- Vaccination Acknowledgements
-- ============================================================
CREATE TABLE IF NOT EXISTS vaccination_acknowledgements (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    vaccination_id  INTEGER NOT NULL REFERENCES vaccinations(id) ON DELETE CASCADE,
    agent_id        INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    acknowledged_at DATETIME DEFAULT (datetime('now')),
    status          TEXT NOT NULL DEFAULT 'pending',  -- pending | acknowledged | failed
    UNIQUE (vaccination_id, agent_id)
);

CREATE INDEX IF NOT EXISTS idx_vack_vacc  ON vaccination_acknowledgements(vaccination_id);
CREATE INDEX IF NOT EXISTS idx_vack_agent ON vaccination_acknowledgements(agent_id);

-- ============================================================
-- Defensive Recommendations
-- ============================================================
CREATE TABLE IF NOT EXISTS defensive_recommendations (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_id             INTEGER REFERENCES attacks(id) ON DELETE SET NULL,
    recommendation_type   TEXT NOT NULL,
    description           TEXT,
    reason                TEXT,
    historical_evidence_json TEXT DEFAULT '{}',
    risk_level            TEXT NOT NULL DEFAULT 'low',   -- low | medium | high | critical
    approval_required     INTEGER NOT NULL DEFAULT 0,    -- boolean
    approval_status       TEXT NOT NULL DEFAULT 'pending', -- pending | approved | rejected
    approved_by           TEXT,
    approved_at           DATETIME,
    applied_at            DATETIME,
    verified_at           DATETIME,
    outcome               TEXT,
    is_rolled_back        INTEGER NOT NULL DEFAULT 0     -- boolean
);

CREATE INDEX IF NOT EXISTS idx_defrec_attack   ON defensive_recommendations(attack_id);
CREATE INDEX IF NOT EXISTS idx_defrec_status   ON defensive_recommendations(approval_status);
CREATE INDEX IF NOT EXISTS idx_defrec_risk     ON defensive_recommendations(risk_level);

-- ============================================================
-- Response Actions
-- ============================================================
CREATE TABLE IF NOT EXISTS response_actions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    recommendation_id INTEGER NOT NULL REFERENCES defensive_recommendations(id) ON DELETE CASCADE,
    action_type       TEXT NOT NULL,
    parameters_json   TEXT DEFAULT '{}',
    executed_at       DATETIME,
    executed_by       TEXT,
    result            TEXT,
    rollback_command  TEXT
);

CREATE INDEX IF NOT EXISTS idx_raction_rec ON response_actions(recommendation_id);

-- ============================================================
-- Response Outcomes
-- ============================================================
CREATE TABLE IF NOT EXISTS response_outcomes (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    recommendation_id       INTEGER REFERENCES defensive_recommendations(id) ON DELETE SET NULL,
    attack_id               INTEGER REFERENCES attacks(id) ON DELETE SET NULL,
    outcome_status          TEXT NOT NULL DEFAULT 'unknown',  -- success | partial | failure | unknown
    before_observations_json TEXT DEFAULT '{}',
    after_observations_json TEXT DEFAULT '{}',
    evidence_json           TEXT DEFAULT '{}',
    effectiveness_notes     TEXT,
    recurrence_detected     INTEGER NOT NULL DEFAULT 0,       -- boolean
    evaluated_at            DATETIME DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_routcome_rec    ON response_outcomes(recommendation_id);
CREATE INDEX IF NOT EXISTS idx_routcome_attack ON response_outcomes(attack_id);

-- ============================================================
-- False Positive Reviews
-- ============================================================
CREATE TABLE IF NOT EXISTS false_positive_reviews (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_id        INTEGER NOT NULL REFERENCES attacks(id) ON DELETE CASCADE,
    reviewed_by      TEXT NOT NULL,
    review_status    TEXT NOT NULL DEFAULT 'pending',  -- pending | confirmed_fp | rejected
    reason           TEXT,
    reviewed_at      DATETIME DEFAULT (datetime('now')),
    suppression_level TEXT NOT NULL DEFAULT 'none'    -- none | session | permanent
);

CREATE INDEX IF NOT EXISTS idx_fpr_attack ON false_positive_reviews(attack_id);

-- ============================================================
-- Audit Logs
-- ============================================================
CREATE TABLE IF NOT EXISTS audit_logs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    DATETIME DEFAULT (datetime('now')),
    actor_type   TEXT NOT NULL,   -- agent | admin | system
    actor_id     TEXT NOT NULL,
    action       TEXT NOT NULL,
    target_type  TEXT,
    target_id    TEXT,
    details_json TEXT DEFAULT '{}',
    ip_address   TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp  ON audit_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_actor      ON audit_logs(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_action     ON audit_logs(action);

-- ============================================================
-- Solution Effectiveness
-- ============================================================
CREATE TABLE IF NOT EXISTS solution_effectiveness (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_id          INTEGER REFERENCES attacks(id) ON DELETE SET NULL,
    recommendation_id  INTEGER REFERENCES defensive_recommendations(id) ON DELETE SET NULL,
    description        TEXT,
    applied_at         DATETIME,
    approval_status    TEXT NOT NULL DEFAULT 'pending',
    before_obs_json    TEXT DEFAULT '{}',
    after_obs_json     TEXT DEFAULT '{}',
    outcome            TEXT,
    evidence_json      TEXT DEFAULT '{}',
    effectiveness_notes TEXT,
    recurrence_info    TEXT
);

CREATE INDEX IF NOT EXISTS idx_soleff_attack ON solution_effectiveness(attack_id);
CREATE INDEX IF NOT EXISTS idx_soleff_rec    ON solution_effectiveness(recommendation_id);
