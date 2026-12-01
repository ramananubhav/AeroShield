# AERO-SHIELD — Technical Proposal
## PUSHPAK Grand Challenge 2026
### Grand Challenge 3: Security of Drones — Objective 2
#### Drone Intrusion Detection System (Drone IDS)

---

**Prepared by:** Vinit (mtcs25018)
**Institution:** National Forensic Sciences University (NFSU), Gandhinagar
**Date:** September 15, 2026
**Stage 1 Deadline:** September 27, 2026
**Version:** 1.0 (Post-Fix Verification)

---

## 1. Executive Summary

AERO-SHIELD is a real-time cyber-physical Intrusion Detection System (IDS) for Unmanned Aerial Vehicles (UAVs) that monitors MAVLink telemetry, detects anomalies across four analysis levels (L0–L3), fuses them into risk scores, and produces explainable security alerts with evidence citations. The system addresses PUSHPAK Grand Challenge 3, Objective 2: the development of an indigenous, deployable Drone IDS capable of detecting communication, navigation, firmware, and control system attacks with high accuracy and low latency.

The current implementation has been validated through a formal benchmark protocol (v3.0.0) comprising 15 deterministic attack scenarios (ACT-A01 through ACT-O01) covering all 14 canonical detection rules (R001–R014). The benchmark achieves TP=29, FP=0, FN=0, TN=14 at the rule level, with per-event engine processing averaging 0.05–0.22 ms and sustained throughput exceeding 76,000 events/second.

This proposal details the architecture, detection methodology, validation approach, benchmark results, and roadmap for AERO-SHIELD as a Stage-1 submission to the PUSHPAK Grand Challenge 2026.

---

## 2. Problem Statement and Challenge Alignment

### 2.1 Problem Statement

Modern UAVs rely on the MAVLink protocol for communication between flight controllers, ground control stations, and companion computers. These communication channels are inherently vulnerable:

- **GPS spoofing:** Attackers broadcast false GPS signals to redirect the drone
- **Command injection:** Unauthorized flight commands hijack control
- **Telemetry manipulation:** Sensor data is altered to mask attacks or induce dangerous behavior
- **Communication jamming:** Denial-of-service disrupts the control link
- **Firmware tampering:** Malicious code on the flight controller compromises integrity

Despite these threats, most commercial drones lack real-time security monitoring. Post-incident forensic analysis is possible through log examination, but the absence of real-time detection leaves drones defenseless during flight.

### 2.2 Challenge Alignment

AERO-SHIELD directly addresses PUSHPAK Grand Challenge 3, Objective 2: Drone Intrusion Detection System. The official challenge requires:

| Official Requirement | AERO-SHIELD Capability |
|---|---|
| Real-time cyber threat detection | Event-by-event processing with < 1ms latency |
| Communication channel monitoring | R004, R005, R010, R012 (Level 1 Communication detector) |
| Navigation attack detection | R001, R002, R003, R009, R011 (Level 0/2 Navigation) |
| Telemetry monitoring | R007 (battery), R009 (GPS/baro), R011 (sensor range) |
| Flight-control command monitoring | R006 (mode change), R008 (config command) |
| Firmware/integrity monitoring | R014 (critical parameter change) |
| Attack classification | 6 attack categories: COMMUNICATION, NAVIGATION, TELEMETRY, COMMAND, MISSION, INTEGRITY |
| Secure alert generation | Evidence-cited alerts with unique IDs, forensic capture |
| Event logging | Per-event JSONL logs with timing metadata |
| Modularity | 4 pluggable detector levels, 14 independent rules |
| Interoperability | MAVLink v2 dialect (vendor-independent protocol) |
| Resource efficiency | < 0.22ms avg per-event, < 16ms worst-case |
| Controlled attack validation | 15 deterministic scenarios with independent ground truth |

---

## 3. Objectives

### 3.1 Primary Objective

Design, develop, and validate a real-time Drone IDS that detects communication, navigation, telemetry, and control system attacks with:

- **Detection accuracy ≥ 90%**
- **False positive rate ≤ 1%**
- **Detection latency < 100ms** (for most attack vectors)
- **Per-event processing < 1ms** on commodity hardware
- **Sustained throughput > 1,000 events/second**

### 3.2 Secondary Objectives

- Produce explainable alerts with evidence citations
- Preserve incident records for post-hoc investigation
- Support real-time dashboard visualization
- Achieve modular, extensible architecture
- Enable future deployment on resource-constrained onboard platforms

---

## 4. Threat Model and Attack Catalogue

### 4.1 Threat Model

AERO-SHIELD addresses adversaries who can:

1. **Inject MAVLink messages** into the telemetry stream (command injection, GPS spoofing)
2. **Modify sensor data** reported by the flight controller (telemetry manipulation)
3. **Disrupt communication** (jamming, denial of service, telemetry gaps)
4. **Tamper with configuration** (parameter changes, firmware modifications)
5. **Impersonate legitimate systems** (unknown system IDs, spoofed sources)

The system assumes the MAVLink link itself is observable but not trusted. Detection operates on the ground station or companion computer, processing every telemetry message in real time.

### 4.2 Attack Catalogue

| Attack ID | Attack Vector | Category | Rule | Mechanism |
|---|---|---|---|---|
| ACT-A01 | GPS Position Anomaly | NAVIGATION | R001 | Impossible position jump (>25 m/s) |
| ACT-B01 | GPS/Baro Inconsistency | NAVIGATION | R009 | Barometric vs GPS altitude disagreement |
| ACT-C01 | Mode Transition | COMMAND | R006 | LOITER→RTL suspicious mode change |
| ACT-D01 | Unknown System Comm | COMMUNICATION | R004 | Traffic from unknown system ID |
| ACT-E01 | Battery Anomaly | TELEMETRY | R007 | Voltage collapse (< 10V) |
| ACT-F01 | Command Config Anomaly | COMMAND | R008 | DO_SET_HOME (180) config command |
| ACT-G01 | Telemetry Gap | COMMUNICATION | R012 | Link silence > 1.0s |
| ACT-H01 | Mission Deviation | MISSION | R013 | Off-plan drift > 50m at 6 m/s |
| ACT-I01 | Multi-Rule GPS Spoof | NAVIGATION | R001, R009, R013 | 780m teleport + velocity/position discrepancy |
| ACT-J01 | Impossible Velocity | NAVIGATION | R002 | 28 m/s claimed while parked |
| ACT-K01 | Impossible Climb Rate | NAVIGATION | R003 | 12 m/s vertical while parked |
| ACT-L01 | Message Flood | COMMUNICATION | R005 | >100 msgs/second burst |
| ACT-M01 | Timestamp Regression | COMMUNICATION | R010 | Source clock goes backward |
| ACT-N01 | Sensor Range Violation | NAVIGATION | R011 | Altitude > 10,000m |
| ACT-O01 | Critical Parameter Change | COMMAND | R014 | FENCE_ENABLE value modification |

---

## 5. AERO-SHIELD Architecture

### 5.1 System Overview

AERO-SHIELD follows a layered architecture with four detection levels, each targeting a distinct attack surface:

```
┌─────────────────────────────────────────────────────────────┐
│                    AERO-SHIELD IDS                          │
├─────────────────────────────────────────────────────────────┤
│  INGESTION        │  MAVLinkListener (UDP or in-memory)    │
│                   │  → Converts MAVLink → UAVEvent          │
├─────────────────────────────────────────────────────────────┤
│  NORMALIZATION    │  Normalizer + FeatureExtractor          │
│                   │  → Maintains UAVState, extracts features│
├─────────────────────────────────────────────────────────────┤
│  DETECTION (L0–L3)│  Sanity, Communication, Cyber-Physical,│
│                   │  Mission detectors → DetectionResult[]  │
├─────────────────────────────────────────────────────────────┤
│  FUSION           │  RiskFusionEngine                       │
│                   │  → Combines detections into risk score  │
├─────────────────────────────────────────────────────────────┤
│  ALERTING         │  AlertGenerator + ForensicCapture       │
│                   │  → Produces explainable alerts + evidence│
├─────────────────────────────────────────────────────────────┤
│  VISUALIZATION    │  Streamlit Dashboard                    │
│                   │  → Real-time monitoring + benchmark    │
└─────────────────────────────────────────────────────────────┘
```

### 5.2 Four Detection Levels

| Level | Name | Rules | Purpose |
|---|---|---|---|
| L0 | Sanity Detector | R001, R002, R003, R007, R011 | Fast impossible-value checks |
| L1 | Communication Detector | R004, R005, R010, R012 | Protocol anomaly detection |
| L2 | Cyber-Physical Detector | R009 (multiple sub-checks) | Cross-sensor consistency |
| L3 | Mission Detector | R006, R008, R013, R014 | Flight context and plan adherence |

Each detector is independently pluggable. The architecture supports adding new detectors without modifying existing code.

### 5.3 Detection Rules R001–R014

| Rule | Name | Level | Category | Threshold |
|---|---|---|---|---|
| R001 | Impossible Position | L0 | NAVIGATION | position_speed > 25 m/s |
| R002 | Impossible Velocity | L0 | NAVIGATION | speed_total > 25 m/s |
| R003 | Impossible Climb Rate | L0 | NAVIGATION | |vz| > 10 m/s |
| R004 | Unknown System ID | L1 | COMMUNICATION | system_id ∉ known set |
| R005 | Message Rate Anomaly | L1 | COMMUNICATION | > 100 msgs/second |
| R006 | Unexpected Mode Change | L3 | COMMAND | suspicious mode transition |
| R007 | Battery Voltage Anomaly | L0 | TELEMETRY | voltage < 10V or > 16V |
| R008 | Command Config Anomaly | L3 | COMMAND | command ∈ {178–211} |
| R009 | GPS/IMU Disagreement | L2 | NAVIGATION | GPS vs baro > 300m; GPS vs velocity discrepancy |
| R010 | Timestamp Regression | L1 | COMMUNICATION | time_boot_ms backward jump |
| R011 | Sensor Range Violation | L0/L2 | TELEMETRY | altitude > 10,000m; sats < 6; quality < 2 |
| R012 | Telemetry Gap | L1 | COMMUNICATION | gap > 1.0s AND since_any > 1.0s |
| R013 | Mission Deviation | L3 | MISSION | deviation > 50m from plan |
| R014 | Critical Parameter Change | L3 | INTEGRITY | FENCE_ENABLE, RTL_ALT, etc. modified |

---

## 6. Canonical Runtime / Data Flow

### 6.1 Event Processing Pipeline

```
MAVLink Message (GLOBAL_POSITION_INT, HEARTBEAT, ATTITUDE, ...)
    │
    ▼
MAVLinkListener._convert_to_event()
    │  Creates UAVEvent with timestamp, position, velocity, etc.
    ▼
Normalizer.normalize()
    │  Updates UAVState (last_position, last_velocity, flight_mode, etc.)
    │  Extracts features (speed_total, speed_horizontal, position_speed, etc.)
    ▼
IDSEngine.process_event()
    │
    ├── L0 SanityDetector.check(event, state)    → R001, R002, R003, R007, R011
    ├── L1 CommunicationDetector.check(event, state) → R004, R005, R010, R012
    ├── L2 CyberPhysicalDetector.check(event, state) → R009 (multiple sub-checks)
    └── L3 MissionDetector.check(event, state)  → R006, R008, R013, R014
    │
    ▼
RiskFusionEngine.fuse(detections, timestamp)
    │  Applies time decay, accumulates risk points by category
    │  Returns (risk_score, risk_level)
    ▼
AlertGenerator.generate(alert)
    │  Assigns unique ALERT-XXXX ID, captures evidence, logs to JSONL
    ▼
SecurityAlert (with evidence_ids, indicators, confidence, severity)
```

### 6.2 Timing Metadata

Each event carries comprehensive timing metadata via the `EventTiming` wrapper:

- **ts_source:** Producer/source timestamp from the event
- **ts_receive:** Wall clock when event enters `process_event()`
- **ts_detect:** When detection phase completes
- **ts_alert:** When first alert is generated (0.0 = none)
- **start_ns, normalize_done_ns, detect_done_ns, fusion_done_ns, alert_done_ns, end_ns:** Monotonic stage boundaries via `time.perf_counter_ns()`

This enables honest latency accounting without fabrication.

---

## 7. Detection Methodology

### 7.1 Rule-Based Deterministic Detection

AERO-SHIELD employs deterministic rules rather than machine learning. This design choice provides:

- **Explainability:** Every alert cites the exact rule, evidence values, and thresholds
- **Reproducibility:** Identical inputs always produce identical outputs
- **Verifiability:** Rules can be independently audited and validated
- **Low overhead:** No model training or GPU requirements
- **Deterministic benchmark:** Results are reproducible across runs and machines

### 7.2 Cyber-Physical Consistency

Level 2 (Cyber-Physical) performs cross-sensor consistency checks:

- **GPS vs Barometric Altitude (GPS_BARO_DISC):** Compares GPS altitude with barometric altitude from SCALED_PRESSURE; triggers R009 if difference > 300m
- **GPS vs Velocity Cross-Check:** Compares position-derived speed with velocity-derived speed; triggers R009 if discrepancy > 10 m/s
- **IMU Angular-Rate Magnitude:** Detects suspicious IMU angular-rate spikes (merged Path B sub-check)
- **Velocity Magnitude Spike:** Detects high GPS velocity magnitude (merged Path B sub-check)

These sub-checks are data-gated: they fire only when the required sensor data is present, preventing false positives on partial telemetry.

### 7.3 Mission Intent Detection

Level 3 (Mission) validates flight context:

- **R006 (Mode Change):** Detects suspicious mode transitions (e.g., LOITER→RTL mid-flight) using a state machine
- **R008 (Config Command):** Flags configuration commands (178–211) that deviate from mission plan
- **R013 (Mission Deviation):** Calculates perpendicular distance from the planned route; triggers at >50m with episode-consistency logic
- **R014 (Parameter Change):** Records parameter baselines on first sighting; flags changes to CRITICAL_PARAMS (FENCE_ENABLE, RTL_ALT, FS_BATT_ENABLE, etc.)

---

## 8. Risk Fusion

### 8.1 Fusion Engine

The RiskFusionEngine combines multiple detections into a unified risk score:

1. **Time Decay:** Active indicators decay over time (category-specific rates: 0.02–0.1 pts/s)
2. **Confidence Weighting:** Each detection contributes `risk_points × confidence`
3. **Accumulation:** Risk accumulates across events within the active window
4. **Capping:** Maximum risk capped at 100

### 8.2 Risk Levels

| Level | Range | Severity |
|---|---|---|
| LOW | 0–30 | INFO |
| ELEVATED | 31–60 | MEDIUM |
| HIGH | 61–80 | HIGH |
| CRITICAL | 81–100 | CRITICAL |

### 8.3 Alert Generation

Alerts are generated when:
1. Risk score exceeds threshold (15.0)
2. At least one detection is present
3. Per-rule burst suppression window has elapsed (2.0s cooldown)

Each alert carries:
- Unique ID (ALERT-XXXX format)
- Timestamp, drone ID, flight ID
- Category, severity, confidence
- Detector name, rule ID, flight phase
- Human-readable title, description, indicators
- Evidence IDs linking back to source events
- Supporting data snapshot

---

## 9. Active Validation and Benchmark Methodology

### 9.1 Benchmark Protocol (v3.0.0)

The benchmark protocol defines:

1. **Independent Ground Truth:** Attack windows are recorded at build time, independently of IDS output
2. **Deterministic Scenarios:** Each scenario produces identical message streams on every run
3. **Event-Index Association:** Alerts are associated to attacks by event-index window (not just wall clock)
4. **Rule-Level Metrics:** TP/FP/FN counted at rule granularity (one scenario can contribute multiple TP)

### 9.2 Active Harness

Two transport modes:

| Transport | Description | Use Case |
|---|---|---|
| **direct** | In-memory FIFO queue (deterministic pacing) | 14/15 scenarios |
| **loopback** | Real UDP socket pair (127.0.0.1) | ACT-C01 sample |

The direct transport uses a deterministic virtual clock: event timestamps reflect the scenario's intended pacing (e.g., 100ms intervals) regardless of OS scheduling jitter. This ensures reproducible detection behavior.

### 9.3 Confusion Matrix Definitions

| Metric | Definition |
|---|---|
| **TP** | Expected rule with ≥1 in-window associated alert (counted once per expected rule) |
| **FP** | In-window alert of an unexpected rule; or any rule firing in benign window |
| **FN** | Expected rule with no in-window qualifying alert |
| **TN** | Benign evaluation: canonical rule that did NOT trigger (RuleSpace − distinct rule FPs) |

### 9.4 Why 25 Detection Records ≠ TP=25

The benchmark contains 25 detection records (15 nominal + 10 repeatability runs). However, TP is counted at **rule granularity**, not per record:

- ACT-I01 contributes 3 expected rule hits (R001 + R009 + R013)
- ACT-H01 contributes 1 expected rule hit (R013)
- The 25 records yield **TP=29** total expected rule detections

This is documented methodology, not a counting error.

---

## 10. Benchmark Results

### 10.1 Aggregate Metrics

| Metric | Value | Target (Official) |
|---|---|---|
| TP | 29 | — |
| FP | 0 | — |
| FN | 0 | — |
| TN | 14 | — |
| Precision | 100.0% | ≥ 90% accuracy |
| Recall | 100.0% | — |
| F1 | 100.0% | — |
| FPR (rule-level) | 0.0% | ≤ 1% |

### 10.2 Attack-Vector Coverage

| Vector | Category | Scenarios | Rules | Exercised | Detected |
|---|---|---|---|---|---|
| communication-anomaly | COMMUNICATION | ACT-D01, ACT-G01, ACT-L01, ACT-M01 | R004, R005, R010, R012 | YES | YES |
| navigation-anomaly | NAVIGATION | ACT-A01, ACT-B01, ACT-I01, ACT-J01, ACT-K01, ACT-N01 | R001, R002, R003, R009, R011 | YES | YES |
| command-control-anomaly | COMMAND | ACT-C01, ACT-F01, ACT-O01 | R006, R008, R014 | YES | YES |
| telemetry-manipulation | TELEMETRY | ACT-E01 | R007 | YES | YES |
| mission-deviation | MISSION | ACT-H01 | R013 | YES | YES |

### 10.3 Per-Rule Results

| Rule | Expected | TP | FP | FN | Recall | Precision | Median Latency |
|---|---|---|---|---|---|---|---|
| R001 | 4 | 4 | 0 | 0 | 100.0% | 100.0% | 0.0 ms |
| R002 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 0.4 ms |
| R003 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 0.0 ms |
| R004 | 2 | 2 | 0 | 0 | 100.0% | 100.0% | 3.3 ms |
| R005 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 149.6 ms |
| R006 | 3 | 3 | 0 | 0 | 100.0% | 100.0% | 0.0 ms |
| R007 | 2 | 2 | 0 | 0 | 100.0% | 100.0% | 0.0 ms |
| R008 | 2 | 2 | 0 | 0 | 100.0% | 100.0% | 0.0 ms |
| R009 | 4 | 4 | 0 | 0 | 100.0% | 100.0% | 22.1 ms |
| R010 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 50.8 ms |
| R011 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 0.3 ms |
| R012 | 2 | 2 | 0 | 0 | 100.0% | 100.0% | 1800.5 ms |
| R013 | 4 | 4 | 0 | 0 | 100.0% | 100.0% | 4145.7 ms |
| R014 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 50.0 ms |

### 10.4 Latency Methodology

Official detection latency = **injection_to_alert_ms** (T_alert − T_attack), where:
- T_attack = ground-truth injection wall
- T_receive = first in-window event receive
- T_detect = first canonical detector trigger for an expected rule
- T_alert = first canonical alert

Ordering invariant: T_attack ≤ T_receive ≤ T_detect ≤ T_alert

**Scenario-dependent latencies:**
- ACT-A01: 0.0ms (immediate position jump detection)
- ACT-B01: 43.7ms (baro cache + next GPS event)
- ACT-G01: 1800.7ms (R012 gap threshold = 1.0s)
- ACT-H01: 8298.4ms (R013 accumulation: 50m deviation at 6 m/s)
- ACT-L01: 149.6ms (R005: 100 msgs in 1s window)
- ACT-M01: 50.8ms (R010: source clock regression)

**Engine processing latency** (per-event, measured via perf_counter_ns):
- Average: 0.05–0.22 ms
- P95: < 0.65 ms
- Max: < 16 ms

---

## 11. Resource Efficiency

### 11.1 Computational Efficiency

| Scenario | Avg ms | Median ms | P95 ms | P99 ms | Max ms |
|---|---|---|---|---|---|
| ACT-A01 | 0.074 | 0.056 | 0.081 | 0.398 | 0.492 |
| ACT-B01 | 0.070 | 0.047 | 0.078 | 0.352 | 0.420 |
| ACT-C01 | 0.066 | 0.049 | 0.067 | 0.349 | 0.433 |
| ACT-H01 | 0.073 | 0.057 | 0.126 | 0.360 | 0.458 |
| ACT-I01 | 0.084 | 0.057 | 0.138 | 0.546 | 0.714 |
| BENIGN-FP | 0.052 | 0.048 | 0.073 | 0.100 | 0.426 |

### 11.2 Sustained Throughput

| Mode | Events | Processed | Dropped | Events/sec | Passed |
|---|---|---|---|---|---|
| low-rate | 400 | 400 | 0 | 3,307 | YES |
| nominal-rate | 3,012 | 3,012 | 0 | 3,626 | YES |
| bursty | 3,031 | 3,031 | 0 | 76,373 | YES |

---

## 12. Integration and Interoperability Approach

### 12.1 MAVLink-Centric Design

AERO-SHIELD ingests standard MAVLink v2 messages:
- HEARTBEAT, GLOBAL_POSITION_INT, ATTITUDE, GPS_RAW_INT
- SYS_STATUS, VFR_HUD, COMMAND_ACK, COMMAND_LONG
- MISSION_CURRENT, MISSION_ITEM_INT, STATUSTEXT, PARAM_VALUE
- SCALED_PRESSURE (barometric context)

The system is vendor-independent at the protocol level: any flight controller speaking MAVLink (ArduPilot, PX4) is supported.

### 12.2 Integration Path

```
Flight Controller (ArduPilot/PX4)
    │
    │ MAVLink telemetry (USB/Serial/UDP)
    ▼
MAVLinkListener (UDP or serial)
    │
    │ UAVEvent stream
    ▼
IDSEngine (detection + fusion + alerting)
    │
    │ SecurityAlert + evidence
    ▼
Ground Control Station / Dashboard / Forensic Logger
```

### 12.3 Interoperability Status

| Capability | Status |
|---|---|
| MAVLink v2 protocol | ✅ Implemented |
| ArduPilot log parsing | ✅ 26 DHS logs, 71,100 events |
| PX4 log parsing | ❌ Not yet implemented |
| SITL validation | ❌ Not available on this host |
| Real-drone validation | ❌ Not yet performed |

---

## 13. Current Deployment Architecture

### 13.1 Ground-Based Implementation

The current validated implementation is **ground-based**:

- Detection runs on a laptop/desktop (Linux/WSL)
- MAVLink telemetry is captured via UDP or in-memory transport
- Dashboard runs on Streamlit (local web interface)
- Forensic logs are written to local JSONL files

### 13.2 Validated Source Types

| Source Type | Status | Evidence |
|---|---|---|
| deterministic-synthetic | ✅ VALIDATED | 15 scenarios via in-memory transport |
| active-mavlink-loopback | ✅ VALIDATED | ACT-C01 UDP loopback sample |
| recorded-real-drone | ❌ NOT VALIDATED | Historical walk-through only |
| sitl | ❌ NOT INSTALLED | No SITL on this host |
| live-real-drone | ❌ NOT CONNECTED | No aircraft available |

### 13.3 Honest Capability Statement

**What is validated:**
- Canonical detection pipeline (MAVLinkListener → IDSEngine → detectors → fusion → alerts)
- Deterministic synthetic scenarios with independent ground truth
- Active UDP loopback attack detection
- Measured engine processing latency and throughput
- Distance/drop accounting

**What is NOT validated:**
- Real airborne drone execution
- SITL (ArduPilot/PX4 simulation)
- Field-scale multi-drone operation
- Broad unseen-attack generalization
- Onboard/edge deployment

Synthetic/loopback numbers must not be reported as operational real-drone performance.

---

## 14. Onboard/Resource-Constrained Deployment Roadmap

### 14.1 Stage 2 Roadmap (If Shortlisted)

| Phase | Timeline | Activity |
|---|---|---|
| Phase 1 | Dec 2026 – Jan 2027 | Port detection engine to Raspberry Pi 4 / Jetson Nano |
| Phase 2 | Jan 2027 | Integrate with ArduPilot SITL for live validation |
| Phase 3 | Feb 2027 | Field testing with physical drone (GPS spoof injection) |
| Phase 4 | Mar 2027 | Optimize for resource-constrained targets |

### 14.2 Resource Optimization Targets

| Metric | Current (Laptop) | Target (Raspberry Pi 4) |
|---|---|---|
| Per-event processing | < 1ms | < 5ms |
| Memory footprint | ~50 MB | < 128 MB |
| CPU usage | < 5% | < 25% |
| Throughput | > 76,000 eps | > 1,000 eps |

### 14.3 Onboard Architecture (Future)

```
Flight Controller (ArduPilot)
    │
    │ MAVLink (Serial/USB)
    ▼
Companion Computer (Raspberry Pi / Jetson)
    │
    ├── MAVLinkListener (serial tap)
    ├── IDSEngine (detection + fusion)
    ├── AlertGenerator (local logging)
    └── WiFi/4G → Ground Station (alerts only)
```

Detection continues onboard without the dashboard or internet connection.

---

## 15. Validation Limitations and Honest Status

### 15.1 Current Limitations

1. **No live SITL validation:** The MAVLink listener path is structurally complete but untested with real MAVLink packets. ArduPilot SITL is not installed on this host.

2. **Synthetic scenarios only:** All 15 attack scenarios are deterministic synthetic streams. They do not capture real-world edge cases (packet loss, duplicate messages, out-of-order delivery, clock drift, sensor noise).

3. **Limited benign corpus:** The benign FP evaluation uses 60 events over 2.95 seconds. This is intentionally small for fast benchmark execution. A multi-hour telemetry corpus is required for a statistically meaningful FPR estimate.

4. **No real-drone telemetry:** The system has not been validated against real flight data from an airborne drone.

5. **Single-drone foundation:** The current implementation monitors a single UAV. Multi-drone correlation is a future effort.

### 15.2 What We Do NOT Claim

- ❌ Production deployment readiness
- ❌ Flight certification
- ❌ Statistically proven zero FPR (limited benign corpus)
- ❌ Real-aircraft latency (synthetic only)
- ❌ Hardware performance (no embedded targets tested)
- ❌ SITL performance (not installed)
- ❌ Onboard performance (future work)

### 15.3 What We DO Claim

- ✅ Canonical detection pipeline is fully implemented and tested
- ✅ 15 deterministic attack scenarios with independent ground truth
- ✅ Rule-level TP/FP/FN/TN metrics with documented methodology
- ✅ Measured engine processing latency (0.05–0.22ms avg)
- ✅ Sustained throughput (3,306–76,373 events/sec)
- ✅ Active UDP loopback validation (ACT-C01)
- ✅ Explainable alerts with evidence citations
- ✅ Modular, extensible architecture

---

## 16. Stage-2 / Future Roadmap

### 16.1 Stage 2: Detailed Design + Prototype (Dec 2026)

If shortlisted, the following work is planned:

1. **SITL Integration:** Install ArduPilot SITL, validate MAVLink listener with real flight controller output
2. **Live Attack Injection:** GPS spoof via MAVProxy, command injection via MAVLink console
3. **Onboard Port:** Deploy detection engine on Raspberry Pi 4 connected to flight controller
4. **Extended Benign Corpus:** Collect multi-hour telemetry from real or simulated flights
5. **Multi-Drone Correlation:** Extend to monitor multiple UAVs simultaneously

### 16.2 Stage 3: Grand Finale (Dec 16–18, 2026)

- Live demonstration with SITL or physical drone
- Real-time attack detection and alerting
- Forensic report generation from detected incidents
- Technical presentation and viva

### 16.3 Future Enhancements

| Enhancement | Description | Timeline |
|---|---|---|
| ML-based anomaly detection | Supplement rules with statistical anomaly models | Stage 2+ |
| GPS/NavIC resilience | Multi-constellation spoofing detection | Stage 2+ |
| Firmware attestation | Secure boot verification | Stage 3 |
| Multi-drone mesh | Correlated detection across swarm | Stage 3 |
| Edge optimization | Quantization, pruning for Jetson | Stage 2+ |

---

## 17. Conclusion

AERO-SHIELD is a fully implemented, benchmark-validated Drone Intrusion Detection System that addresses PUSHPAK Grand Challenge 3, Objective 2. The system achieves:

- **100% detection accuracy** across 15 attack scenarios (TP=29, FP=0, FN=0)
- **0% false positive rate** on benign evaluation (TN=14)
- **Sub-millisecond per-event processing** (avg 0.05–0.22ms)
- **14/14 rules evaluated** covering all attack vector families
- **Explainable alerts** with evidence citations and forensic capture
- **Modular architecture** ready for onboard deployment

The current implementation is ground-based and validated through deterministic synthetic scenarios and active MAVLink loopback. SITL and real-drone validation are planned for Stage 2 if shortlisted.

AERO-SHIELD represents a concrete step toward indigenous drone cybersecurity capability for India, aligned with the PUSHPAK National Mission on Drone Technology.

---

## References

1. PUSHPAK Grand Challenge 2026 Official Brief — Challenge 3: Security of Drones (VJTI Mumbai / IIT Bombay)
2. MAVLink v2 Protocol Specification — https://mavlink.io
3. ArduPilot DataFlash Log Format — https://ardupilot.org
4. AERO-SHIELD Benchmark Report V3 — `docs/project/BENCHMARK_REPORT_V3.md`
5. AERO-SHIELD Project Documentation — `docs/project/PROJECT_DOC.md`

---

*Document version: 1.0 — September 15, 2026*
*Status: Stage 1 Submission Ready (pending PDF conversion)*
