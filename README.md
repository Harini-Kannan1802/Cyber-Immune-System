# Cyber Immune System (CIS)
## A Self-Learning, Collaborative, Real-Time Network Security Framework

Inspired by the vertebrate biological immune system, this framework provides distributed autonomous threat detection, collaborative peer verification, persistent attack memory, intelligent response recommendations, outcome effectiveness learning, and digital fleet vaccination.

---

## Key Features

1. **Biological Immune System Architecture**: 7 specialized cellular modules:
   - **Scout Cell**: Real-time host telemetry surveillance and IOC detection via `psutil`.
   - **Analysis Cell**: Multi-model ML anomaly detection (Isolation Forest, Z-score/IQR statistical thresholds, rule heuristics).
   - **Memory Cell**: Permanent attack memory database with multi-dimensional cosine/Jaccard similarity search and memory aging ($R(t) = R_0 e^{-\lambda t} \log_2(1+f)$).
   - **Communication Cell**: Secure WebSocket distribution and real-time event broadcasting.
   - **Verification Cell**: Democratic multi-agent collaborative voting and quorum calculation ($\ge 60\%$).
   - **Repair Cell**: Defensive response recommendation, authorization gates, and before-and-after outcome verification (`SUCCESSFUL`, `PARTIALLY_SUCCESSFUL`, `FAILED`).
   - **Vaccination Cell**: Synthesizes cryptographic digital vaccines (antibodies) with fleet-wide delivery tracking and rollback capability.
2. **Real Device Agents**: Genuine endpoints collecting actual OS processes, CPU, memory, network socket metadata, and health heartbeats.
3. **No Fake Data**: 100% authentic data pipeline. Disconnected devices report actual offline status.
4. **Dark Cybersecurity SOC Dashboard**: Real-time web console with live event stream, attack memory explorer, solution approval center, and digital vaccination status.
5. **Separation of Concerns**: Offline dataset evaluation (CICIDS2017/UNSW-NB15) is rigorously separated from live agent telemetry.

---

## Project Structure

```
CyberImmuneSystem/
├── backend/
│   ├── cells/                      # Biological Immune Architecture
│   │   ├── __init__.py
│   │   ├── scout_cell.py          # Scout Cell (Surveillance & IOCs)
│   │   ├── analysis_cell.py       # Analysis Cell (ML & Taxonomy)
│   │   ├── memory_cell.py         # Memory Cell (Similarity & Aging)
│   │   ├── communication_cell.py  # Communication Cell (WebSockets)
│   │   ├── verification_cell.py   # Verification Cell (Quorum Voting)
│   │   ├── repair_cell.py         # Repair Cell (Solutions & Verification)
│   │   └── vaccination_cell.py    # Vaccination Cell (Digital Vaccines)
│   ├── auth.py                    # RFC 7519 HS256 JWT Authentication
│   ├── config.py                  # Pydantic Configuration Settings
│   ├── schemas.py                 # Request/Response Validation Models
│   ├── websocket_manager.py       # WebSocket Connection Management
│   └── main.py                    # Central Coordinator FastAPI Application
├── agent/
│   ├── agent_service.py           # Device Agent Runtime Service
│   ├── config.py                  # Agent JSON Config Loader
│   ├── local_detector.py          # On-Device Rule Detector
│   ├── monitor.py                 # psutil Host Telemetry & Connection Collector
│   └── main.py                    # Agent CLI Entry Point
├── database/
│   ├── db.py                      # SQLAlchemy Engine & Session Factory
│   ├── models.py                  # Full ORM Models for CIS
│   ├── schema.sql                 # Pure SQL Schema Reference
│   └── patch.py                   # Pure-Python SQLAlchemy AppLocker Fallback Hook
├── ml/
│   ├── detector.py                # Multi-Method Anomaly Detection Engine
│   └── offline_evaluator.py       # Benchmark Evaluation (CICIDS2017 / UNSW-NB15)
├── frontend/
│   └── index.html                 # Modern Dark-Themed SOC Dashboard (Tailwind/Lucide)
├── data/
│   ├── cyberimmune.db             # Permanent SQLite Database
│   └── offline_benchmark_results.json
├── tests/
│   └── test_cyber_immune_system.py # Automated Test Suite (Unittest)
├── requirements.txt               # Dependencies
├── ARCHITECTURE.md                # System Architecture & Math Formulations
├── run_coordinator.py             # Launch Central Coordinator Server
└── run_full_demo.py               # Complete 23-Step Demonstration Workflow
```

---

## Installation & Setup

### 1. Requirements
- Python 3.10+
- Windows, macOS, or Linux

Install the dependencies:
```bash
pip install -r requirements.txt
```

---

## Quickstart Guide

### Step 1: Start Central Coordinator Server
```bash
python run_coordinator.py
```
The Coordinator will start on `http://localhost:8000`.
Open `http://localhost:8000` in your browser to access the SOC Dashboard.

### Step 2: Run Automated Tests
```bash
python tests/test_cyber_immune_system.py
```
Validates all 9 core subsystems (auth, registration, ML scoring, similarity matching, voting, solution repair, vaccines, memory aging, false positives).

### Step 3: Run the Complete 23-Step Demonstration Workflow
```bash
python run_full_demo.py
```
This script executes every step of Section 20 programmatically:
1. Installs Agent on Device A
2. Installs Agent on Device B
3. Enrolls both devices with the Coordinator
4. Verifies live heartbeats
5. Starts real monitoring
6. Detects suspicious activity on Device A
7. Generates threat report
8. Sends report to coordinator
9. Device B independently evaluates telemetry
10. Both agents submit collaborative votes
11. Coordinator calculates quorum consensus
12. Searches historical attack memory
13. Displays similar previous attacks
14. Analyzes historical solution outcomes
15. Recommends defensive response
16. Obtains authorization
17. Applies response safely
18. Monitors post-mitigation telemetry
19. Records outcome (`SUCCESSFUL`)
20. Updates persistent attack memory with lessons learned
21. Synthesizes digital vaccine
22. Confirms fleet-wide vaccination acknowledgement
23. Visualizes live on the SOC Dashboard!

### Step 4: Run a Real Device Agent Manually
On any computer in your network:
```bash
python -m agent.main --name Device-A --server http://<coordinator-ip>:8000
```

---

## Core Learning Loop

$$\text{MONITOR} \longrightarrow \text{DETECT} \longrightarrow \text{ANALYZE} \longrightarrow \text{COLLABORATE} \longrightarrow \text{SEARCH MEMORY}$$
$$\longrightarrow \text{RECOMMEND} \longrightarrow \text{APPROVE} \longrightarrow \text{RESPOND} \longrightarrow \text{VERIFY} \longrightarrow \text{LEARN} \longrightarrow \text{VACCINATE}$$
