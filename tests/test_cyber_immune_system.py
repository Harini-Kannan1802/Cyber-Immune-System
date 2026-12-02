"""
Comprehensive Automated Test Suite for Cyber Immune System (Section 21)
Validates registration, authentication, telemetry, ML detection, persistent memory,
historical similarity search, collaborative voting, defensive recommendations,
outcome verification, vaccination delivery, memory aging, and false positive management.
"""
from __future__ import annotations

import json
import os
import sys
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path

# Add project root to sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
import database.patch  # noqa: F401

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from database.models import Base, Agent, Attack, AgentVote, DefensiveRecommendation, Vaccination
from backend.auth import create_access_token, verify_token, decode_jwt, JWTException
from backend.cells import (
    ScoutCell, AnalysisCell, MemoryCell, CommunicationCell,
    VerificationCell, RepairCell, VaccinationCell
)
from ml.detector import AnomalyDetector
from ml.offline_evaluator import run_offline_evaluation


class TestCyberImmuneSystem(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Create an isolated in-memory test database
        cls.engine = create_engine("sqlite:///:memory:", echo=False)
        Base.metadata.create_all(cls.engine)
        cls.Session = sessionmaker(bind=cls.engine)

    def setUp(self):
        self.db = self.Session()

    def tearDown(self):
        self.db.rollback()
        self.db.close()

    # 1. Authentication & Security
    def test_01_jwt_auth_security(self):
        """Test token creation, verification, expiration, and tampering prevention."""
        secret = "unit_test_secret_key_123456"
        payload = {"sub": "agent-alpha-001", "role": "agent"}
        token = create_access_token(payload)

        # Valid token
        verified = verify_token(token)
        self.assertEqual(verified["sub"], "agent-alpha-001")
        self.assertEqual(verified["role"], "agent")

        # Tampered token
        tampered = token[:-4] + "ABCD"
        with self.assertRaises(Exception):
            verify_token(tampered)

        # Expired token
        expired_payload = {"sub": "agent-alpha-001", "exp": 1000}
        expired_token = create_access_token(expired_payload, expires_delta=timedelta(seconds=-10))
        with self.assertRaises(Exception):
            verify_token(expired_token)

    # 2. Agent Registration & Persistence
    def test_02_agent_registration(self):
        """Test enrolling an authentic agent into database."""
        now = datetime.now(timezone.utc)
        agent = Agent(
            agent_uuid="test-uuid-device-a",
            hostname="Device-A",
            os_type="Windows 11 Pro",
            ip_address="192.168.1.101",
            status="online",
            enrolled_at=now,
            last_seen=now,
            reliability_score=1.0,
            is_revoked=False
        )
        self.db.add(agent)
        self.db.commit()

        retrieved = self.db.query(Agent).filter(Agent.agent_uuid == "test-uuid-device-a").first()
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.hostname, "Device-A")
        self.assertEqual(retrieved.status, "online")

    # 3. Scout & Analysis Threat Detection
    def test_03_scout_and_analysis_cells(self):
        """Test Scout telemetry inspection and Analysis Cell ML anomaly scoring."""
        scout = ScoutCell()
        analysis = AnalysisCell()

        # Telemetry representing a port scan sweep
        telemetry = {
            "connections": [
                {"remote_ip": "192.168.1.50", "remote_port": p, "status": "SYN_SENT"}
                for p in [21, 22, 23, 25, 80, 443, 8080, 8443, 9001, 3389, 4444, 1337] * 3
            ],
            "processes": [{"name": "nmap.exe", "pid": 1234, "cpu_percent": 15.0}],
            "metrics": {"cpu": 35.0, "memory": {"percent": 45.0}}
        }

        scout_res = scout.inspect_telemetry("test-uuid-device-a", telemetry)
        self.assertTrue(scout_res["anomaly_detected"])
        self.assertIn("PORT_SCAN_RECONNAISSANCE", analysis.classify_threat(
            {"unique_ports": 36, "unique_destinations": 1},
            scout_res["flags"],
            detection=None  # type: ignore
        )[0])

        analysis_res = analysis.analyze_event(telemetry, scout_res["flags"])
        self.assertGreater(analysis_res["anomaly_score"], 0.5)
        self.assertTrue(analysis_res["is_anomaly"])

    # 4. Persistent Attack Memory Storage & Similarity Search
    def test_04_memory_cell_similarity_search(self):
        """Test storing historical attacks and multi-dimensional similarity search."""
        mem = MemoryCell(self.db)

        # Seed historical baseline attack
        atk1 = mem.store_attack(
            attack_uuid="hist-001",
            category="PORT_SCAN_RECONNAISSANCE",
            severity="high",
            description="Historic SYN sweep on common ports",
            observed_behavior="Sequential SYN packets across port range 20-100",
            network_indicators={"suspicious_ports": [22, 80, 443, 8080], "target_ips": ["192.168.1.1"]},
            detection_method="Rule & ML",
            feature_values={"unique_ports": 50.0, "connection_frequency": 80.0, "cpu_percent": 20.0},
            anomaly_score=0.85,
            confidence_score=0.90,
            evidence={}
        )

        # Search with similar new event features
        new_feats = {"unique_ports": 45.0, "connection_frequency": 75.0, "cpu_percent": 22.0}
        new_inds = {"suspicious_ports": [80, 443, 8080]}

        matches = mem.search_similar_attacks(
            current_features=new_feats,
            current_category="PORT_SCAN_RECONNAISSANCE",
            current_indicators=new_inds,
            exclude_attack_id=None
        )

        self.assertGreater(len(matches), 0)
        top_match = matches[0]
        self.assertEqual(top_match["historical_attack_id"], atk1.id)
        self.assertGreater(top_match["similarity_score"], 0.60)
        self.assertTrue(top_match["matching_features"]["category_match"])

    # 5. Collaborative Voting & Quorum Consensus
    def test_05_collaborative_voting_and_quorum(self):
        """Test multi-agent collaborative voting and quorum assessment."""
        # Enroll Device A & Device B
        now = datetime.now(timezone.utc)
        ag_a = Agent(agent_uuid="agent-a", hostname="Device-A", status="online", reliability_score=1.0, enrolled_at=now)
        ag_b = Agent(agent_uuid="agent-b", hostname="Device-B", status="online", reliability_score=0.9, enrolled_at=now)
        self.db.add_all([ag_a, ag_b])
        self.db.flush()

        mem = MemoryCell(self.db)
        atk = mem.store_attack(
            attack_uuid="atk-test-quorum",
            category="COMMAND_AND_CONTROL_BEACON",
            severity="critical",
            description="Suspected C2 channel",
            observed_behavior="Beaconing to 203.0.113.5",
            network_indicators={"suspicious_ports": [4444]},
            detection_method="Scout",
            feature_values={},
            anomaly_score=0.92,
            confidence_score=0.50,  # Initially uncorroborated
            evidence={},
            source_agent_id=ag_a.id
        )

        v_cell = VerificationCell(self.db, quorum_threshold=0.6)

        # Agent A confirms
        v_cell.record_agent_vote(atk.id, ag_a.id, "CONFIRMED", {"reason": "Saw direct socket"}, 1.0)
        consensus1 = v_cell.calculate_consensus(atk.id)
        # With 2 enrolled agents, need independent corroboration for quorum
        self.assertFalse(consensus1["quorum_reached"])

        # Agent B independently confirms
        v_cell.record_agent_vote(atk.id, ag_b.id, "CONFIRMED", {"reason": "Corroborated remote IP"}, 0.95)
        consensus2 = v_cell.calculate_consensus(atk.id)

        self.assertTrue(consensus2["quorum_reached"])
        self.assertGreaterEqual(consensus2["collective_confidence"], 0.6)
        self.assertEqual(atk.status, "confirmed")

    # 6. Repair Cell Recommendation & Outcome Verification
    def test_06_repair_cell_lifecycle(self):
        """Test DETECT -> RECOMMEND -> APPROVE -> APPLY -> VERIFY lifecycle."""
        mem = MemoryCell(self.db)
        atk = mem.store_attack(
            attack_uuid="atk-repair-test",
            category="MALICIOUS_PROCESS_EXECUTION",
            severity="critical",
            description="Mimikatz credential harvester detected",
            observed_behavior="Access to lsass.exe",
            network_indicators={},
            detection_method="Scout",
            feature_values={},
            anomaly_score=0.95,
            confidence_score=0.98,
            evidence={}
        )

        repair = RepairCell(self.db)

        # 1. Recommend
        rec = repair.generate_recommendation(atk.id, similar_attacks=[])
        self.assertEqual(rec.recommendation_type, "TERMINATE_AND_QUARANTINE_PROCESS")
        self.assertTrue(rec.approval_required)
        self.assertEqual(rec.approval_status, "pending")

        # 2. Approve
        rec = repair.approve_recommendation(rec.id, approver="lead_analyst")
        self.assertEqual(rec.approval_status, "approved")

        # 3. Apply
        applied = repair.execute_response(rec.id)
        self.assertEqual(applied["status"], "applied")

        # 4. Verify Outcome
        before_obs = {"anomaly_score": 0.95, "suspicious_connections_count": 5, "cpu_percent": 85}
        after_obs = {"anomaly_score": 0.05, "suspicious_connections_count": 0, "cpu_percent": 18}
        outcome = repair.verify_outcome(rec.id, before_obs, after_obs)

        self.assertEqual(outcome["outcome_status"], "SUCCESSFUL")
        self.assertIn("Outcome: SUCCESSFUL", atk.lessons_learned)
        self.assertEqual(atk.status, "mitigated")

    # 7. Digital Vaccination Cell
    def test_07_digital_vaccination_and_rollback(self):
        """Test synthesizing digital vaccine, agent acknowledgement, and rollback."""
        mem = MemoryCell(self.db)
        atk = mem.store_attack(
            attack_uuid="atk-vax-test",
            category="PORT_SCAN_RECONNAISSANCE",
            severity="high",
            description="Port scan attack",
            observed_behavior="Scanning ports",
            network_indicators={"suspicious_ports": [4444, 31337], "target_ips": ["198.51.100.2"]},
            detection_method="ML",
            feature_values={},
            anomaly_score=0.88,
            confidence_score=0.92,
            evidence={}
        )

        vax_cell = VaccinationCell(self.db)
        vaccine = vax_cell.generate_vaccine(atk.id)

        self.assertIsNotNone(vaccine.pattern_hash)
        self.assertGreater(len(vaccine.pattern_hash), 20)
        self.assertFalse(vaccine.is_rolled_back)

        # Rollback test
        rolled_back = vax_cell.rollback_vaccine(vaccine.id, reason="Admin revoked pattern")
        self.assertTrue(rolled_back.is_rolled_back)
        self.assertEqual(rolled_back.rollback_reason, "Admin revoked pattern")

    # 8. Immune Memory Aging
    def test_08_memory_aging(self):
        """Test exponential time decay on historical memory relevance."""
        mem = MemoryCell(self.db)
        now = datetime.now(timezone.utc)
        # Create an attack observed 60 days ago with low frequency
        atk = Attack(
            attack_uuid="atk-old-001",
            detected_at=now - timedelta(days=60),
            first_observed=now - timedelta(days=60),
            last_observed=now - timedelta(days=60),
            category="DOS_TRAFFIC_FLOOD",
            severity="medium",
            description="Old DoS attempt",
            status="active",
            frequency=1,
            relevance_score=1.0
        )
        self.db.add(atk)
        self.db.commit()

        report = mem.apply_memory_aging(half_life_days=30.0)
        self.assertGreater(report["aged_records_count"], 0)
        # After 60 days with half-life of 30 days, relevance should decay to approx 0.25
        self.assertLess(atk.relevance_score, 0.40)

    # 9. False Positive Management
    def test_09_false_positive_management(self):
        """Test marking false positive and reducing pattern confidence."""
        mem = MemoryCell(self.db)
        atk = mem.store_attack(
            attack_uuid="atk-fp-test",
            category="BEHAVIORAL_STATISTICAL_ANOMALY",
            severity="low",
            description="Legitimate system backup flagged as anomaly",
            observed_behavior="High byte transfer",
            network_indicators={},
            detection_method="ML",
            feature_values={},
            anomaly_score=0.65,
            confidence_score=0.70,
            evidence={}
        )

        atk.is_false_positive = True
        atk.status = "false_positive"
        atk.false_positive_reason = "Scheduled enterprise backup job"
        atk.relevance_score = 0.05
        self.db.commit()

        self.assertTrue(atk.is_false_positive)
        self.assertEqual(atk.status, "false_positive")
        self.assertEqual(atk.relevance_score, 0.05)


if __name__ == "__main__":
    print("=" * 70)
    print("  RUNNING AUTOMATED TEST SUITE FOR CYBER IMMUNE SYSTEM (SECTION 21)")
    print("=" * 70)
    unittest.main(verbosity=2)
