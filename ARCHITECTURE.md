# Cyber Immune System — Architecture & Theoretical Foundations

A collaborative, self-learning network security framework designed around the biological vertebrate immune system.

---

## 1. Biological Immune System Architecture

The framework organizes defensive operations into seven decoupled biological cells:

```
+-----------------------------------------------------------------------------------+
|                           CENTRAL COORDINATOR NODE                                |
|                                                                                   |
|  +-------------------+    +--------------------+    +--------------------------+  |
|  |    Scout Cell     |--->|   Analysis Cell    |--->|       Memory Cell        |  |
|  | (Surveillance/IOC)|    | (IsolationForest/Z)|    | (Similarity Search/Aging)|  |
|  +-------------------+    +--------------------+    +--------------------------+  |
|            ^                        |                            |                |
|            |                        v                            v                |
|  +-------------------+    +--------------------+    +--------------------------+  |
|  |Communication Cell |<---|  Verification Cell |    |       Repair Cell        |  |
|  |  (WebSockets/TLS) |    | (Quorum Consensus) |    | (Recommend/Verify/Learn) |  |
|  +-------------------+    +--------------------+    +--------------------------+  |
|            |                                                     |                |
|            v                                                     v                |
|  +-------------------+                             +--------------------------+  |
|  | Vaccination Cell  |<----------------------------| Continuous Feedback Loop |  |
|  | (Digital Antibody)|                             |    (Before vs After)     |  |
|  +-------------------+                             +--------------------------+  |
+-----------------------------------------------------------------------------------+
       ^                                  ^                                  ^
       | Encrypted WebSocket & REST       | Authenticated Telemetry          | Live Updates
+--------------+                   +--------------+                   +----------------+
| Device Agent |                   | Device Agent |                   | SOC Dashboard  |
|   (Host A)   |                   |   (Host B)   |                   |   (Web UI)     |
+--------------+                   +--------------+                   +----------------+
```

### 1.1 Scout Cell (Surveillance & Pattern Flagging)
- Collects continuous host telemetry passively using `psutil`.
- Evaluates TCP/UDP connection frequency, destination diversity, port diversity, protocol distributions, and suspicious process executions.
- Flags immediate Indicators of Compromise (IOCs) such as reverse shells on port 4444 or credential harvesters.

### 1.2 Analysis Cell (Multi-Model ML & Statistical Scoring)
- Normalizes telemetry into an 11-dimensional feature vector:
  `[conn_freq, bytes_sent, bytes_recv, unique_dest, unique_ports, proto_div, flow_dur, cpu, mem, procs, conns]`
- Multi-layer Anomaly Detector:
  - **Isolation Forest (50% weight)**: Detects high-dimensional behavioral non-linearities.
  - **Statistical Z-Score & IQR (30% weight)**: Flags extreme variance against baseline distributions.
  - **Rule-Based Heuristic (20% weight)**: Catches known port scans, exfiltration bursts, and CPU miners.
- Categorizes threats into standard taxonomy (PORT_SCAN, COMMAND_AND_CONTROL, MALICIOUS_PROCESS, DOS_FLOOD, BEHAVIORAL_ANOMALY).

### 1.3 Memory Cell (Persistent Attack Memory & Similarity)
- Permanent SQLite storage with indexed feature vectors, IOCs, and solutions.
- **Multi-Dimensional Similarity Engine**:
  $$\text{Sim}(A_1, A_2) = 0.45 \cdot \text{Cosine}(\vec{f}_1, \vec{f}_2) + 0.25 \cdot \delta(\text{cat}_1, \text{cat}_2) + 0.20 \cdot \text{Jaccard}(\text{IOC}_1, \text{IOC}_2) + 0.10 \cdot \text{SeverityAlign}$$
- **Immune Memory Aging**:
  Relevance decays exponentially over time unless reinforced by recurrence:
  $$R(t) = R_0 \cdot e^{-\lambda \Delta t} \cdot \log_2(1 + f)$$
  where $\lambda = \frac{\ln(2)}{T_{1/2}}$ ($T_{1/2} = 30$ days) and $f$ is observation frequency.

### 1.4 Communication Cell (Secure Network Distribution)
- Authenticated JWT bearer tokens (RFC 7519 HS256).
- Bi-directional WebSockets (`/ws/agent/{agent_id}`) for zero-delay threat dispatch, collaborative votes, and vaccine delivery.
- Broadcast channel (`/ws/dashboard`) for real-time SOC console updates.

### 1.5 Verification Cell (Collaborative Quorum Consensus)
- Independent agent peer voting: `CONFIRMED (+1.0)`, `SUSPICIOUS (+0.5)`, `NO_MATCH (-0.6)`, `UNABLE_TO_EVALUATE (0.0)`.
- Calculates collective confidence weighted by agent reliability scores:
  $$\text{Confidence} = \frac{\sum w_i \cdot c_i \cdot r_i}{\sum r_i} \cdot \text{CorroborationFactor}$$
- Enforces quorum threshold ($\ge 60\%$) to prevent unverified false positives from triggering network-wide blocking.

### 1.6 Repair Cell (Defensive Solutions & Outcome Learning)
- Enforces the strict operational lifecycle:
  **DETECT &rarr; ANALYZE &rarr; RECOMMEND &rarr; APPROVE &rarr; APPLY &rarr; VERIFY**
- Prioritizes previously `SUCCESSFUL` tactics and filters out previously `FAILED` tactics.
- Evaluates post-defense telemetry (Before vs After) to substantiate recovery:
  - `SUCCESSFUL`: Anomaly score drops to baseline, suspicious sockets cease.
  - `PARTIALLY_SUCCESSFUL`: Moderate anomaly reduction with residual activity.
  - `FAILED`: Threat behavior continues unabated.
  - `UNVERIFIED`: Insufficient post-mitigation data.
- Stores lessons learned back into Attack Memory.

### 1.7 Vaccination Cell (Digital Antibodies & Rollback)
- Forges cryptographic digital vaccines (SHA-256 pattern hash) from confirmed attacks.
- Distributes defensive rules (blocked ports, IP indicators, behavioral limits) to all enrolled agents.
- Tracks per-device delivery and acknowledgement status.
- Supports fleet-wide rollback if a rule causes operational issues.

---

## 2. Core Learning Loop

$$\text{MONITOR} \longrightarrow \text{DETECT} \longrightarrow \text{ANALYZE} \longrightarrow \text{COLLABORATE} \longrightarrow \text{SEARCH MEMORY}$$
$$\longrightarrow \text{RECOMMEND} \longrightarrow \text{APPROVE} \longrightarrow \text{RESPOND} \longrightarrow \text{VERIFY} \longrightarrow \text{LEARN} \longrightarrow \text{VACCINATE}$$
