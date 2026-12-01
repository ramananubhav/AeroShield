# AERO-SHIELD — Unified Master Plan & Implementation Roadmap
## PUSHPAK Grand Challenge 2026 — Challenge 3: Security of Drones
### Objective 2: Drone Intrusion Detection System (Drone IDS)

---

**Document Version:** 3.0 (Unified — Architecture Frozen)
**Date:** September 11, 2026
**Stage 1 Deadline:** September 27, 2026 (16 days)
**Grand Finale:** December 16-18, 2026, IIT Bombay Techfest
**Status:** ARCHITECTURE FROZEN — READY FOR IMPLEMENTATION

---

# TABLE OF CONTENTS

1. Executive Summary
2. Official Competition Analysis
3. Product Definition
4. Deployment Architecture (Phase 1 → 2 → 3)
5. System Architecture
6. Data Architecture
7. Threat Model & Attack Catalogue
8. Detection Architecture
9. Risk Fusion Engine
10. Alert Model
11. Dataset Strategy
12. Benchmark Framework
13. Stage 1 Implementation Plan (September 11-27)
14. Stage 2 Plan (October 3 — December 2)
15. Finale Plan (December 16-18)
16. Viva Preparation
17. Risk Register
18. Definition of Done
19. P0/P1/P2 Backlog
20. Repository Structure
21. Open Decisions

---

# 1. EXECUTIVE SUMMARY

## 1.1 What We're Building

**AERO-SHIELD** is a standalone, platform-independent, cyber-physical Drone Intrusion Detection System that continuously monitors UAV communication, telemetry, navigation, commands, mission state, and system integrity to detect malicious or anomalous behavior in real time.

## 1.2 Core Value Proposition

Traditional drone IDS solutions only check network packets. AERO-SHIELD is different:

```
Traditional IDS:    Packets → ML → "Attack: 94%"
AERO-SHIELD:        Packets + Physics + Mission → "GPS says moved 80m in 0.2s,
                                              IMU says no motion,
                                              Mission says wrong direction →
                                              NAVIGATION ANOMALY (Confidence: HIGH)"
```

## 1.3 Key Differentiators

| # | Differentiator | Description | Competition Impact |
|---|----------------|-------------|-------------------|
| 1 | **Cyber-Physical Consistency** | Cross-checks communication against physical sensor data | GPS spoofing detection |
| 2 | **Mission-Aware Detection** | Compares actual behavior against planned mission | Command injection detection |
| 3 | **Flight-Phase Adaptive** | Different thresholds per flight phase | FPR reduction (20% weight) |
| 4 | **Explainable Alerts** | Every alert includes human-readable evidence | Viva defense |

## 1.4 Competition Scoring Alignment

| Criterion | Weight | Our Target | How We Achieve |
|-----------|--------|------------|----------------|
| Detection accuracy | 20% | ≥90% | Multi-layer detection with cyber-physical fusion |
| False Positive Rate | 20% | ≤1% | Flight-phase adaptive thresholds + temporal persistence |
| Distance Covered | 10% | >5km | Instrumented in all flight phases |
| Detection latency | 10% | <100ms | Hierarchical detection (cheap checks first) |
| Multiple attack vectors | 15% | 6/6 families | All official scenarios covered |
| Computational efficiency | 10% | <20% CPU | Hierarchical architecture |
| Ease of integration | 5% | Reproducible | Docker, config files, documentation |
| Documentation/validation | 5% | Complete | Ground truth harness, automated benchmark |
| Future deployment potential | 5% | Edge-ready | Modular architecture |

**Total: 100%**

## 1.5 Timeline Overview

```
September 2026                    October-December 2026
├─ Stage 1: Sep 11-27 ──────────┤  ├─ Stage 2: Oct 3-Dec 2 ──────────┤
│ Foundation (2 days)            │  │ Real UAV integration             │
│ Core build (5 days)            │  │ Attack validation                │
│ Integration (3 days)           │  │ Dataset expansion                │
│ Benchmark (3 days)             │  │ Optimization                     │
│ Documentation (3 days)         │  │ Edge-ready extraction            │
│ SUBMIT: Sep 27                 │  │ SUBMIT: Dec 2                    │
                                │  │                                  │
                                │  ├─ Finale: Dec 16-18 ─────────────┤
                                │  │ Live demo + viva                 │
```

---

# 2. OFFICIAL COMPETITION ANALYSIS

## 2.1 Objective Statement (Official)

"Design, develop, and validate an indigenous Drone Intrusion Detection System (Drone IDS) capable of continuously monitoring UAV systems and detecting cyber threats in real time. The Drone IDS should operate autonomously with minimal computational and power overhead, making it suitable for deployment on resource-constrained UAV platforms."

## 2.2 Expected Monitoring Areas

| Area | Data Sources | Our Support |
|------|--------------|-------------|
| Communication channels | MAVLink messages | ✅ Full support |
| Onboard sensors | GPS, IMU, barometer, magnetometer | ✅ Full support |
| Navigation data | Position, velocity, heading, altitude | ✅ Full support |
| Telemetry | Battery, system status, sensor health | ✅ Full support |
| Flight-control commands | Commands, mode changes, setpoints | ✅ Full support |
| Firmware integrity | Version, configuration, parameters | ✅ Design in |

## 2.3 Representative Attack Scenarios

| # | Attack Family | Our Detection Approach | Stage |
|---|---------------|------------------------|-------|
| 1 | GPS spoofing | GPS/IMU inconsistency + position jump | 1 |
| 2 | MAVLink communication anomalies | Protocol validation + source verification | 1 |
| 3 | Command injection | Command context analysis + mission deviation | 1 |
| 4 | Telemetry manipulation | Cross-source correlation + range checks | 1 |
| 5 | Denial of service | Telemetry health monitoring + rate analysis | 1 |
| 6 | Firmware integrity violations | Configuration hash + parameter monitoring | 2 |

## 2.4 Stage 1 Submission Requirements

| Requirement | Status | Location |
|-------------|--------|----------|
| 6-8 page technical proposal | ⬜ Planned | `docs/proposal.md` |
| Software architecture document | ⬜ Planned | `docs/architecture.md` |
| Working proof-of-concept simulation | ⬜ Planned | `src/` directory |
| Source code | ⬜ Planned | GitHub repository |
| Installation instructions | ⬜ Planned | `docs/setup_guide.md` |
| Demonstration video | ⬜ Planned | `demo/` folder |

## 2.5 Stage 2 Expectations

- Functional IDS with full monitoring capabilities
- Validation against all representative attack scenarios
- Measured performance metrics
- Real UAV integration

## 2.6 Final Evaluation Expectations

- Live demonstration at IIT Bombay Techfest
- Technical viva defense
- Measured performance against all criteria
- Future deployment roadmap

---

# 3. PRODUCT DEFINITION

## 3.1 Product Name

**AERO-SHIELD**

*Adaptive, Explainable, Resilient Observance System for Heterogeneous Intelligent Lift Devices*

## 3.2 Product Description

A standalone, platform-independent, cyber-physical Drone Intrusion Detection System that:

1. **Continuously monitors** UAV communication, telemetry, navigation, commands, mission state, and system integrity
2. **Detects malicious or anomalous behavior** in real time with high accuracy and low false-positive rate
3. **Explains the basis of each alert** with evidence citations and human-readable descriptions
4. **Provides measurable detection performance** through automated benchmarking
5. **Supports multiple UAV platforms** through a universal data model
6. **Provides a clear migration path** toward lightweight onboard deployment

## 3.3 What AERO-SHIELD is NOT

| NOT | Reason |
|-----|--------|
| Forensic toolkit | Objective 1 scope, separate project |
| DFL integration | Separate product, no dependency |
| Log-analysis-only system | Real-time + replay capabilities |
| Firewall | Detection, not prevention |
| Generic SIEM | UAV-specific detection |
| Chatbot | No unnecessary AI features |
| Dashboard with fake alerts | Real detection with real data |

---

# 4. DEPLOYMENT ARCHITECTURE (Phase 1 → 2 → 3)

## 4.1 Deployment Evolution

```
                   AERO-SHIELD
                         │
                         ▼
               ┌──────────────────┐
               │ PHASE 1           │
               │ Ground IDS        │
               │                   │
               │ Telemetry         │
               │ MAVLink            │
               │ Rules             │
               │ Detection         │
               │ Benchmark         │
               └────────┬─────────┘
                        │
                        ▼
               ┌──────────────────┐
               │ PHASE 2           │
               │ FC-Aware IDS      │
               │                   │
               │ UAV state         │
               │ sensors           │
               │ mission           │
               │ cyber-physical    │
               └────────┬─────────┘
                        │
                        ▼
               ┌──────────────────┐
               │ PHASE 3           │
               │ Hybrid IDS        │
               │                   │
               │ Edge detection   │
               │ Ground analytics  │
               └────────┬─────────┘
                        │
                        ▼
               ┌──────────────────┐
               │ FUTURE            │
               │ Deep FC           │
               │ integration       │
               └──────────────────┘
```

## 4.2 Phase 1: Ground-Based IDS

### Physical Architecture

```
                     ┌─────────────────┐
                     │      DRONE      │
                     │                 │
                     │ Flight          │
                     │ Controller      │
                     │ GPS / IMU       │
                     │ Sensors         │
                     └────────┬────────┘
                              │
                       MAVLink/
                       Telemetry
                              │
                              ▼
                     ┌─────────────────┐
                     │ Radio / Wi-Fi   │
                     │ Telemetry Link  │
                     └────────┬────────┘
                              │
                              ▼
                     ┌─────────────────┐
                     │ GCS / Receiver  │
                     └────────┬────────┘
                              │
                              ▼
                  ┌────────────────────────┐
                  │   AERO-SHIELD IDS      │
                  │     GROUND NODE        │
                  │                        │
                  │ Ingestion              │
                  │ Normalization          │
                  │ Detection              │
                  │ Fusion                 │
                  │ Alerting               │
                  └───────────┬────────────┘
                              │
                              ▼
                         OPERATOR
```

### Advantages of Ground-First

- Easy to develop
- No modification to the flight controller
- Low risk to the aircraft
- Easy access to telemetry
- Easy debugging
- Easy replay/testing
- Powerful CPU available
- Easy benchmark collection

### What the Ground IDS Actually Does

```
RAW UAV DATA
     ↓
INGESTION
     ↓
NORMALIZATION
     ↓
FEATURE EXTRACTION
     ↓
DETECTION
     ↓
CORRELATION
     ↓
RISK FUSION
     ↓
ALERT
```

### Phase 1 Replay Mode

```
Real Drone
    ↓
Telemetry recording
    ↓
Dataset
    ↓
AERO-SHIELD Replay
    ↓
IDS
```

This enables:
```
IDS v0.1 → FPR 4.2%
IDS v0.2 → FPR 2.1%
IDS v0.3 → FPR 0.8%
```

## 4.3 Phase 2: Ground IDS + Flight Controller Awareness

### Architecture

```
                         DRONE
        ┌────────────────────────────────┐
        │                                │
        │  Sensors ─────┐                │
        │               ▼                │
        │        ┌──────────────┐        │
        │        │    FLIGHT    │        │
        │        │  CONTROLLER  │        │
        │        └──────┬───────┘        │
        │               │                │
        └───────────────┼────────────────┘
                        │
                  telemetry/state
                        │
                        ▼
                ┌───────────────┐
                │  GROUND IDS   │
                └───────────────┘
```

### Key Difference from Phase 1

| Phase 1 | Phase 2 |
|---------|---------|
| Observe traffic/data | Understand flight-controller state |

Phase 2 knows:
- Current mode
- Current mission state
- Arming state
- Navigation state
- Estimated position
- Velocity
- Attitude
- Sensor health
- Failsafe state

### Why Flight Controller State Matters

Example: `CHANGE_MODE → RTL`

Basic network IDS sees: "valid MAVLink message"

AERO-SHIELD Phase 2 knows:
```
Current mode: AUTO
Mission: Waypoint 7
Command source: unexpected
Expected: continue mission
Observed: RTL
→ Suspicious Control Event
```

### Phase 2 Cyber-Physical Engine

```
GPS: 80 m position change
IMU: no corresponding motion
Velocity: 3 m/s
Mission: straight north
Actual: large eastward deviation
→ CYBER-PHYSICAL INCONSISTENCY
```

## 4.4 Phase 3: Hybrid / Edge IDS

### Architecture

```
                 DRONE
      ┌──────────────────────────┐
      │                          │
      │     Flight Controller    │
      │        PX4/ArduPilot     │
      │             │            │
      │             │ MAVLink    │
      │             ▼            │
      │     Companion Computer   │
      │             │            │
      │          EDGE IDS        │
      └─────────────┼────────────┘
                    │
                    │ telemetry / alerts
                    ▼
              Ground Station
                    │
                    ▼
            Ground AERO-SHIELD
```

### What Goes on the Edge

```
EDGE IDS
├── Level 0: sanity checks
├── Level 1: communication rules
├── Critical navigation checks
├── Critical command checks
├── Integrity checks
└── Fast risk assessment
```

Requirements: small, fast, deterministic, low CPU, low RAM, low latency

### What Stays on the Ground

- Advanced correlation
- Historical analysis
- ML models
- Cross-flight analysis
- Cross-drone analysis
- Visualization
- Long-term behavioural modelling
- Benchmarking

### Hybrid Split

```
                    AERO-SHIELD
                         │
             ┌───────────┴───────────┐
             ▼                       ▼
          EDGE IDS              GROUND IDS
             │                       │
         FAST CHECKS             DEEP ANALYSIS
         LOW LATENCY             HEAVY MODELS
             │                       │
             └───────────┬───────────┘
                         ▼
                    OPERATOR
```

## 4.5 Future: Deep Flight-Controller Integration

```
             Flight Controller
          ┌──────────────────────┐
          │                      │
          │ AERO-SHIELD security │
          │ primitives           │
          │                      │
          └──────────┬───────────┘
                     │
                  internal
                   state
```

This is future research, not part of the immediate plan. Only after:
- Ground IDS validated
- Edge IDS validated
- Resource measurements complete
- Safety validation done

## 4.6 Capability Evolution

| Capability | Phase 1 | Phase 2 | Phase 3 |
|------------|---------|---------|---------|
| Location | Ground | Ground | Ground + UAV |
| Telemetry | ✓ | ✓ | ✓ |
| MAVLink | ✓ | ✓ | ✓ |
| Flight-controller state | Basic/indirect | **Deep** | **Deep** |
| Mission awareness | ✓ | ✓✓ | ✓✓ |
| Sensor correlation | Basic | **Strong** | **Strong** |
| Cyber-physical detection | Basic | **Core** | **Core** |
| ML | Ground | Ground | Ground |
| Fast rules | Ground | Ground | **Edge** |
| Advanced analytics | Ground | Ground | Ground |
| Fleet analytics | Ground | Ground | Ground |
| Operator UI | Ground | Ground | Ground |
| Flight-critical modification | No | No | No initially |

## 4.7 The Core Architecture Rule

**The detection core should not care where it is running.**

```python
result = detector.evaluate(uav_state)
```

That same function should eventually be callable from:
- Laptop
- Server
- Raspberry Pi
- Jetson
- Companion computer

```
                    SAME CORE
                       │
             ┌─────────┴─────────┐
             ▼                   ▼
         Ground                Edge
```

We're changing **deployment**, not rewriting the IDS.

---

# 5. SYSTEM ARCHITECTURE

## 5.1 High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              AERO-SHIELD                                     │
│                                                                              │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │                         DATA SOURCES                                  │   │
│  │                                                                       │   │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐ │   │
│  │  │   MAVLink   │  │    PCAP     │  │  Log Files  │  │   Sensors   │ │   │
│  │  │   Live      │  │   Files     │  │ (TLOG/BIN)  │  │   Direct    │ │   │
│  │  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘ │   │
│  │         └────────────────┴────────────────┴────────────────┘        │   │
│  │                          │                                           │   │
│  └──────────────────────────┼───────────────────────────────────────────┘   │
│                             │                                                │
│                             ▼                                                │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │                      INGESTION LAYER                                 │   │
│  │                                                                       │   │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                │   │
│  │  │   MAVLink   │  │    PCAP     │  │    Log      │                │   │
│  │  │   Listener  │  │   Reader    │  │  Replayer   │                │   │
│  │  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘                │   │
│  │         └────────────────┴────────────────┘                         │   │
│  │                          │                                           │   │
│  │                          ▼                                           │   │
│  │  ┌─────────────────────────────────────────────────────────────┐    │   │
│  │  │              MESSAGE NORMALIZER                             │    │   │
│  │  │  Converts all formats to unified UAVEvent                   │    │   │
│  │  └─────────────────────────────────────────────────────────────┘    │   │
│  │                                                                       │   │
│  └──────────────────────────────────────────────────────────────────────┘   │
│                                                                              │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │                      DETECTION ENGINE                                │   │
│  │                                                                       │   │
│  │  ┌─────────────────────────────────────────────────────────────┐    │   │
│  │  │  LEVEL 0: SANITY CHECKS (Always Active)                     │    │   │
│  │  │  • Impossible values                                         │    │   │
│  │  │  • Impossible transitions                                    │    │   │
│  │  │  • Missing critical data                                     │    │   │
│  │  └─────────────────────────────────────────────────────────────┘    │   │
│  │                          │                                           │   │
│  │                          ▼                                           │   │
│  │  ┌─────────────────────────────────────────────────────────────┐    │   │
│  │  │  LEVEL 1: COMMUNICATION IDS                                 │    │   │
│  │  │  • Unexpected source/component                               │    │   │
│  │  │  • Message rate anomaly                                      │    │   │
│  │  │  • Timing anomalies                                          │    │   │
│  │  └─────────────────────────────────────────────────────────────┘    │   │
│  │                          │                                           │   │
│  │                          ▼                                           │   │
│  │  ┌─────────────────────────────────────────────────────────────┐    │   │
│  │  │  LEVEL 2: CYBER-PHYSICAL CONSISTENCY                        │    │   │
│  │  │  • GPS vs IMU cross-check                                    │    │   │
│  │  │  • GPS vs velocity cross-check                               │    │   │
│  │  │  • Navigation state consistency                              │    │   │
│  │  └─────────────────────────────────────────────────────────────┘    │   │
│  │                          │                                           │   │
│  │                          ▼                                           │   │
│  │  ┌─────────────────────────────────────────────────────────────┐    │   │
│  │  │  LEVEL 3: MISSION/CONTROL IDS                               │    │   │
│  │  │  • Mission deviation detection                               │    │   │
│  │  │  • Command context analysis                                  │    │   │
│  │  │  • Flight-phase awareness                                    │    │   │
│  │  └─────────────────────────────────────────────────────────────┘    │   │
│  │                          │                                           │   │
│  │                          ▼                                           │   │
│  │  ┌─────────────────────────────────────────────────────────────┐    │   │
│  │  │  LEVEL 4: BEHAVIOURAL ANOMALY (Optional)                    │    │   │
│  │  │  • Isolation Forest                                          │    │   │
│  │  │  • Statistical baseline                                      │    │   │
│  │  └─────────────────────────────────────────────────────────────┘    │   │
│  │                                                                       │   │
│  └──────────────────────────────────────────────────────────────────────┘   │
│                                                                              │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │                      FUSION & ALERTING                               │   │
│  │                                                                       │   │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                │   │
│  │  │    Risk     │  │   Alert     │  │  Forensic   │                │   │
│  │  │    Fusion   │──▶│   Generator │──▶│   Capture   │                │   │
│  │  └─────────────┘  └─────────────┘  └─────────────┘                │   │
│  │                                                                       │   │
│  └──────────────────────────────────────────────────────────────────────┘   │
│                                                                              │
│  ┌──────────────────────────────────────────────────────────────────────┐   │
│  │                      PRESENTATION LAYER                              │   │
│  │                                                                       │   │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                │   │
│  │  │   Real-time │  │   Alert     │  │  Benchmark  │                │   │
│  │  │   Dashboard │  │   Console   │  │   Report    │                │   │
│  │  └─────────────┘  └─────────────┘  └─────────────┘                │   │
│  │                                                                       │   │
│  └──────────────────────────────────────────────────────────────────────┘   │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## 5.2 Component Descriptions

### 5.2.1 Data Sources

| Source | Description | Protocol |
|--------|-------------|----------|
| MAVLink Live | Real-time telemetry from drone | UDP/TCP/Serial |
| PCAP Files | Network capture files | PCAP/PCAPNG |
| Log Files | Recorded flight logs | TLOG/BIN/ULog |
| Sensor Direct | Direct sensor readings | I2C/SPI/UART |

### 5.2.2 Ingestion Layer

| Component | Purpose | Output |
|-----------|---------|--------|
| MAVLink Listener | Connect to live MAVLink stream | Raw MAVLink messages |
| PCAP Reader | Read network capture files | Raw network packets |
| Log Replayer | Replay recorded flight logs | Raw log entries |
| Normalizer | Convert all formats to unified model | UAVEvent objects |

### 5.2.3 Detection Engine

| Level | Name | Latency | Purpose |
|-------|------|---------|---------|
| 0 | Sanity Checks | <1ms | Impossible values, missing data |
| 1 | Communication IDS | <5ms | Protocol anomalies, source verification |
| 2 | Cyber-Physical | <20ms | Cross-sensor consistency |
| 3 | Mission/Control | <20ms | Mission deviation, command context |
| 4 | Behavioural | <100ms | ML anomaly detection |

### 5.2.4 Fusion & Alerting

| Component | Purpose | Output |
|-----------|---------|--------|
| Risk Fusion | Combine detector outputs | Risk score (0-100) |
| Alert Generator | Create explainable alerts | Alert objects |
| Forensic Capture | Save evidence for investigation | JSONL files |

### 5.2.5 Presentation Layer

| Component | Purpose | Technology |
|-----------|---------|------------|
| Dashboard | Real-time flight monitoring | Streamlit |
| Alert Console | Alert display and management | Streamlit |
| Benchmark Report | Performance metrics | Markdown/PDF |

## 5.3 Technology Stack

| Layer | Technology | Rationale |
|-------|-----------|-----------|
| **IDS Core** | Python 3.10+ | pymavlink, rapid development, ML libraries |
| **MAVLink Parsing** | pymavlink | Industry standard, well-documented |
| **API Server** | FastAPI | Async, auto-docs, WebSocket support |
| **Database** | SQLite (local) + PostgreSQL (optional) | Lightweight, no server needed |
| **Frontend** | Streamlit | Rapid dashboard development |
| **Message Queue** | Redis (optional) | Real-time event streaming |
| **Packaging** | Docker + requirements.txt | Reproducible deployment |
| **Testing** | pytest | Unit + integration tests |
| **CI/CD** | GitHub Actions | Automated testing |

---

# 6. DATA ARCHITECTURE

## 6.1 Universal UAV Event Model

All platform-specific data is normalized into this unified model:

```python
@dataclass
class UAVEvent:
    """Universal event model for all drone telemetry."""
    
    # Identification
    event_id: str
    timestamp: float
    drone_id: str
    flight_id: str
    source: str                    # "MAVLink", "PCAP", "LOG_REPLAY"
    
    # Event Classification
    event_type: str                # "GPS_POSITION", "ATTITUDE", "COMMAND", etc.
    severity: str                  # "INFO", "WARNING", "CRITICAL"
    
    # Navigation
    position: Optional[dict]       # {"lat": float, "lon": float, "alt": float}
    velocity: Optional[dict]       # {"vx": float, "vy": float, "vz": float}
    acceleration: Optional[dict]   # {"ax": float, "ay": float, "az": float}
    attitude: Optional[dict]       # {"roll": float, "pitch": float, "yaw": float}
    heading: Optional[float]       # degrees
    
    # System State
    flight_mode: str
    armed: bool
    mission_state: str
    
    # Communication
    system_id: int
    component_id: int
    message_type: str
    
    # Sensors
    gps_quality: Optional[dict]    # {"fix_type": int, "satellites": int, "hdop": float}
    battery: Optional[dict]        # {"voltage": float, "current": float, "remaining": float}
    
    # Command
    command: Optional[dict]        # {"command": int, "param1": float, ...}
    
    # Integrity
    firmware_version: Optional[str]
    configuration: Optional[dict]
    
    # Raw Data
    raw_payload: Optional[dict]
    evidence_id: str
```

## 6.2 UAV State Model

Maintains current state for cyber-physical consistency checks:

```python
@dataclass
class UAVState:
    """Current state of the drone for consistency checks."""
    
    # Position
    last_position: Optional[dict]
    last_position_time: float
    last_velocity: Optional[dict]
    last_velocity_time: float
    
    # Attitude
    last_attitude: Optional[dict]
    last_attitude_time: float
    last_heading: Optional[float]
    last_heading_time: float
    
    # Sensors
    last_gps_quality: Optional[dict]
    last_gps_time: float
    last_battery: Optional[dict]
    last_battery_time: float
    
    # Flight State
    flight_mode: str
    armed: bool
    mission_state: float
    
    # Communication
    last_heartbeat_time: float
    known_system_ids: Set[int]
    known_component_ids: Set[int]
    
    # Integrity
    firmware_version: str
    configuration_hash: str
```

## 6.3 Alert Model

```python
@dataclass
class SecurityAlert:
    """IDS Alert with evidence."""
    
    # Identification
    alert_id: str
    timestamp: float
    drone_id: str
    flight_id: str
    
    # Classification
    category: str                  # "COMMUNICATION", "NAVIGATION", "COMMAND", etc.
    severity: str                  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    confidence: float              # 0.0 - 1.0
    
    # Detection
    detector: str                  # Which detector triggered
    rule_id: str                   # Specific rule (e.g., "R001")
    flight_phase: str              # Flight phase when detected
    
    # Evidence
    title: str
    description: str
    indicators: List[str]          # What triggered the alert
    evidence_ids: List[str]        # References to raw data
    supporting_data: dict          # Additional context
    
    # Performance
    detection_latency_ms: float    # Time from event to alert
    
    # Response
    recommended_action: str
```

---

# 7. THREAT MODEL & ATTACK CATALOGUE

## 7.1 Threat Categories

| ID | Category | Attack Surface | Severity |
|----|----------|----------------|----------|
| T1 | Communication | MAVLink, telemetry link | HIGH |
| T2 | Navigation | GPS, IMU, barometer | CRITICAL |
| T3 | Command/Control | Flight commands, mode changes | CRITICAL |
| T4 | Telemetry | Sensor data, system status | MEDIUM |
| T5 | Availability | Communication link, DoS | HIGH |
| T6 | Integrity | Firmware, configuration | CRITICAL |
| T7 | Mission | Waypoints, mission plan | HIGH |
| T8 | Sensor | Individual sensor spoofing | MEDIUM |
| T9 | Cross-layer | Multi-vector attacks | CRITICAL |

## 7.2 Attack-to-Detector Matrix

| Attack | Detector | Rule | Stage |
|--------|----------|------|-------|
| GPS spoofing (abrupt) | Navigation | R001 | 1 |
| GPS spoofing (gradual) | Navigation | R001 | 1 |
| GPS degradation | Navigation | R011 | 2 |
| MAVLink source spoofing | Communication | R004 | 1 |
| MAVLink flood | Communication | R005 | 1 |
| MAVLink replay | Communication | R010 | 2 |
| Command injection (alt) | Command | R008 | 1 |
| Command injection (mode) | Command | R006 | 1 |
| Telemetry manipulation | Telemetry | R011 | 1 |
| DoS (communication loss) | Communication | R012 | 1 |
| DoS (message flood) | Communication | R005 | 1 |
| Firmware tampering | Integrity | R014 | 2 |
| Mission deviation | Mission | R013 | 1 |
| Sensor inconsistency | Cyber-Physical | R009 | 1 |

## 7.3 Attack Scenarios

### 7.3.1 Stage 1 Scenarios (4 attacks)

| ID | Name | Category | Description | Ground Truth |
|----|------|----------|-------------|--------------|
| S01 | GPS Spoofing (Abrupt) | Navigation | Sudden 200m position jump | Timestamp + location |
| S02 | Command Injection (Mode) | Command | Unauthorized mode change to RTL | Timestamp + command |
| S03 | MAVLink Anomaly | Communication | Unknown system ID appears | Timestamp + source |
| S04 | Telemetry Manipulation | Telemetry | Voltage reading offset by 5V | Timestamp + sensor |

### 7.3.2 Stage 2 Scenarios (8 additional attacks)

| ID | Name | Category | Description |
|----|------|----------|-------------|
| S05 | GPS Spoofing (Gradual) | Navigation | Slow 5m/s position drift |
| S06 | Command Injection (Alt) | Command | Unauthorized altitude change |
| S07 | DoS (Communication Loss) | Availability | 5-second communication gap |
| S08 | DoS (Message Flood) | Availability | 1000 messages/second |
| S09 | Firmware Tampering | Integrity | Firmware version mismatch |
| S10 | Config Tampering | Integrity | Geofence disabled |
| S11 | Mission Manipulation | Mission | Waypoint modified |
| S12 | Sensor Inconsistency | Cross-layer | GPS/IMU disagreement |

---

# 8. DETECTION ARCHITECTURE

## 8.1 Hierarchical Detection

```
LEVEL 0: SANITY CHECKS (<1ms)
├── Impossible values (altitude > 10000m)
├── Impossible transitions (armed → disarmed in flight)
├── Missing critical data (no GPS fix)
└── Invalid state combinations

LEVEL 1: COMMUNICATION IDS (<5ms)
├── Unexpected source (unknown system ID)
├── Unexpected component
├── Message rate anomaly (>100 Hz)
├── Timing anomalies (replay detection)
└── Communication gaps (>1 second)

LEVEL 2: CYBER-PHYSICAL CONSISTENCY (<20ms)
├── GPS vs IMU cross-check
├── GPS vs velocity cross-check
├── Position vs mission cross-check
└── Sensor agreement validation

LEVEL 3: MISSION/CONTROL IDS (<20ms)
├── Mission deviation detection
├── Command context analysis
├── Flight-phase awareness
└── State transition validation

LEVEL 4: BEHAVIOURAL ANOMALY (<100ms)
├── Isolation Forest
├── Statistical baseline
└── Temporal patterns

FUSION ENGINE
├── Risk scoring
├── Confidence calculation
└── Alert generation
```

## 8.2 Detection Rules

| Rule ID | Name | Level | Category | Description |
|---------|------|-------|----------|-------------|
| R001 | impossible_position | 0 | NAVIGATION | Position change > 25 m/s |
| R002 | impossible_velocity | 0 | NAVIGATION | Velocity > 25 m/s |
| R003 | impossible_altitude | 0 | NAVIGATION | Altitude change > 10 m/s |
| R004 | unknown_system | 1 | COMMUNICATION | MAVLink from unknown system ID |
| R005 | message_rate_anomaly | 1 | COMMUNICATION | Message rate > 100 Hz |
| R006 | unexpected_mode_change | 3 | COMMAND | Flight mode changed unexpectedly |
| R007 | low_battery | 0 | TELEMETRY | Battery voltage < 10V |
| R008 | command_outside_mission | 3 | COMMAND | Command deviates from mission |
| R009 | gps_imu_disagreement | 2 | NAVIGATION | GPS and IMU data inconsistent |
| R010 | timestamp_inconsistency | 1 | COMMUNICATION | Timestamp goes backward |
| R011 | sensor_range_violation | 0 | TELEMETRY | Sensor value out of range |
| R012 | telemetry_gap | 1 | COMMUNICATION | Missing telemetry > 1s |
| R013 | mission_deviation | 3 | MISSION | Actual path deviates from planned |
| R014 | parameter_change | 6 | INTEGRITY | Critical parameter changed |

---

# 9. RISK FUSION ENGINE

## 9.1 Fusion Architecture

```
                    DETECTOR OUTPUTS
                          │
                          ▼
              ┌───────────────────────┐
              │   RISK FUSION ENGINE  │
              │                       │
              │  Communication: +1    │
              │  Navigation:    +2    │
              │  Command:       +2    │
              │  Telemetry:     +1    │
              │  Mission:       +2    │
              │  Integrity:     +3    │
              │  Cyber-Physical: +3   │
              │                       │
              │  Temporal persistence │
              │  Cross-layer corr.    │
              │  Confidence decay     │
              └───────────┬───────────┘
                          │
                          ▼
                    RISK SCORE (0-100)
                          │
             ┌────────────┴────────────┐
             ▼                         ▼
        NORMAL (0-30)            THREAT (31-100)
             │                         │
             ▼                         ▼
        No action              Alert generated
```

## 9.2 Risk Scoring

| Evidence | Points | Decay Rate |
|----------|--------|------------|
| Communication anomaly | +1 | 0.1/s |
| Navigation anomaly | +2 | 0.05/s |
| Command anomaly | +2 | 0.05/s |
| Telemetry anomaly | +1 | 0.1/s |
| Mission deviation | +2 | 0.05/s |
| Integrity violation | +3 | 0.02/s |
| Cyber-physical inconsistency | +3 | 0.02/s |

## 9.3 Risk Levels

| Level | Range | Color | Action |
|-------|-------|-------|--------|
| LOW | 0-30 | 🟢 GREEN | Normal operation |
| ELEVATED | 31-60 | 🟡 YELLOW | Monitor closely |
| HIGH | 61-80 | 🟠 ORANGE | Investigate |
| CRITICAL | 81-100 | 🔴 RED | Immediate action |

---

# 10. ALERT MODEL

## 10.1 Alert Schema

```python
@dataclass
class SecurityAlert:
    """IDS Alert with evidence."""
    
    # Identification
    alert_id: str
    timestamp: float
    drone_id: str
    flight_id: str
    
    # Classification
    category: str                  # "COMMUNICATION", "NAVIGATION", "COMMAND", etc.
    severity: str                  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    confidence: float              # 0.0 - 1.0
    
    # Detection
    detector: str                  # Which detector triggered
    rule_id: str                   # Specific rule (e.g., "R001")
    flight_phase: str              # Flight phase when detected
    
    # Evidence
    title: str
    description: str
    indicators: List[str]          # What triggered the alert
    evidence_ids: List[str]        # References to raw data
    supporting_data: dict          # Additional context
    
    # Performance
    detection_latency_ms: float    # Time from event to alert
    
    # Response
    recommended_action: str
```

## 10.2 Alert Example

```
──────────────────────────────────────

🔴 HIGH-RISK EVENT

Drone: UAV-03
Time: 14:27:43.821

Category:
Navigation anomaly

Confidence:
HIGH (95%)

Indicators:
• GPS position inconsistency
• IMU disagreement
• Mission trajectory divergence
• Abnormal navigation state transition

Detection latency:
23 ms

Recommended action:
Verify GPS signal quality
Check IMU calibration
Consider manual override

──────────────────────────────────────
```

---

# 11. DATASET STRATEGY

## 11.1 Dataset Structure

```
aero-uavsec/
├── flights/
│   ├── drone_a/
│   │   ├── normal/
│   │   │   ├── flight_001.tlog
│   │   │   ├── flight_002.tlog
│   │   │   └── ...
│   │   ├── scenarios/
│   │   │   ├── gps_spoof_001.tlog
│   │   │   ├── command_inject_001.tlog
│   │   │   └── ...
│   │   └── metadata/
│   │       ├── drone_a.yaml
│   │       └── flights.yaml
│   │
│   ├── drone_b/
│   └── drone_c/
│
├── labels/
│   ├── ground_truth.jsonl
│   └── scenario_catalog.json
│
└── benchmark/
    ├── train/
    ├── validation/
    ├── test/
    └── blind_test/
```

## 11.2 Data Split Strategy

| Set | Flights | Purpose |
|-----|---------|---------|
| Train | 60% | Train ML models, establish baselines |
| Validation | 20% | Tune thresholds, prevent overfitting |
| Test | 10% | Measure final performance |
| Blind Test | 10% | Final evaluation, never used in development |

**Important:** Split by flight, not by random rows. Also evaluate cross-drone generalization.

## 11.3 Ground Truth Format

```json
{
  "scenario_id": "S03",
  "flight_id": "flight_042",
  "drone_id": "UAV-01",
  "is_attack": true,
  "attack_type": "gps_spoofing",
  "attack_start": 1631700120.5,
  "attack_end": 1631700180.0,
  "affected_layer": "navigation",
  "expected_detectors": ["R001", "R009"],
  "severity": "critical",
  "description": "GPS position spoofed 200m north"
}
```

---

# 12. BENCHMARK FRAMEWORK

## 12.1 Metrics

| Metric | Formula | Target |
|--------|---------|--------|
| Accuracy | (TP + TN) / (TP + TN + FP + FN) | ≥90% |
| False Positive Rate | FP / (FP + TN) | ≤1% |
| False Negative Rate | FN / (FN + TP) | ≤5% |
| Precision | TP / (TP + FP) | ≥90% |
| Recall | TP / (TP + FN) | ≥95% |
| F1 Score | 2 × (Precision × Recall) / (Precision + Recall) | ≥90% |
| Median Latency | Median detection time | <100ms |
| 95th Percentile Latency | 95th percentile detection time | <500ms |

## 12.2 Benchmark Protocol

1. **Collect Baselines:** 10+ normal flights per drone
2. **Run Scenarios:** Execute all scenarios with ground truth
3. **Record Detections:** Record all alerts with timestamps
4. **Calculate Metrics:** Compute accuracy, FPR, FNR, latency
5. **Generate Report:** Automated benchmark report

## 12.3 Benchmark Report Format

```
┌─────────────────────────────────────────────────────────┐
│ AERO-SHIELD BENCHMARK REPORT                            │
├─────────────────────────────────────────────────────────┤
│ Run ID: BENCH-2026-001                                  │
│ Date: 2026-09-25                                        │
│ Drone: UAV-01 (Pixhawk 6C, ArduPilot 4.3)              │
│                                                         │
│ OVERALL METRICS                                         │
│ ─────────────────────────────────────────────────────── │
│ Accuracy:          94.2%                                │
│ False Positive Rate: 0.8%                               │
│ False Negative Rate: 3.1%                               │
│ F1 Score:          95.4%                                │
│ Median Latency:    23 ms                                │
│ 95th Percentile:   67 ms                                │
│                                                         │
│ ATTACK COVERAGE                                         │
│ ─────────────────────────────────────────────────────── │
│ GPS Spoofing:         94% (16/17 detected)              │
│ Command Injection:    97% (28/29 detected)              │
│ Telemetry Manipulation: 91% (10/11 detected)            │
│ Denial of Service:    99% (10/10 detected)              │
│ Config Tampering:    100% (9/9 detected)                │
│ MAVLink Anomaly:      95% (19/20 detected)              │
│                                                         │
│ RESOURCE USAGE                                          │
│ ─────────────────────────────────────────────────────── │
│ CPU (avg):        12.3%                                 │
│ CPU (peak):       28.7%                                 │
│ RAM (avg):        42 MB                                 │
│ RAM (peak):       58 MB                                 │
│ Distance:         12.4 km                               │
│ Flight Duration:   47 minutes                           │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

---

# 13. STAGE 1 IMPLEMENTATION PLAN (September 11-27)

## 13.1 Timeline Overview

```
Sep 11: Architecture freeze + data models
Sep 12: Ingestion layer (MAVLink listener + log replayer)
Sep 13: Normalizer + feature extraction
Sep 14: Level 0 detectors (sanity checks)
Sep 15: Level 1 detectors (communication)
Sep 16: Level 2 detectors (cyber-physical)
Sep 17: Level 3 detectors (mission/control)
Sep 18: Fusion engine + alert generator
Sep 19: Replay engine + scenario system
Sep 20: Benchmark framework
Sep 21: Dashboard (Streamlit)
Sep 22: Integration testing
Sep 23: Bug fixes + optimization
Sep 24: FPR reduction + threshold tuning
Sep 25: Documentation + proposal writing
Sep 26: Demo video + final testing
Sep 27: SUBMISSION
```

## 13.2 Day-by-Day Plan

### Day 1: September 11 (Today) — Architecture Freeze

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Create project structure | Directory tree |
| Morning | Create data models | `src/models/` package |
| Afternoon | Create requirements.txt | Dependency file |
| Afternoon | Set up GitHub repository | Remote repo |
| Evening | Create config files | `config/default.yaml` |

**Exit Criteria:**
- [ ] Project structure created
- [ ] Data models implemented
- [ ] requirements.txt created
- [ ] GitHub repo created

### Day 2: September 12 — Ingestion Layer

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Implement MAVLink listener | `src/ingestion/mavlink_listener.py` |
| Afternoon | Implement log replayer | `src/ingestion/log_replayer.py` |
| Evening | Test with sample data | Working ingestion |

**Exit Criteria:**
- [ ] MAVLink listener captures messages
- [ ] Log replayer replays TLOG files
- [ ] Both produce UAVEvent objects

### Day 3: September 13 — Normalizer + Features

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Implement normalizer | `src/ingestion/normalizer.py` |
| Afternoon | Implement feature extractor | `src/features/extractor.py` |
| Evening | Test end-to-end | Working pipeline |

**Exit Criteria:**
- [ ] Normalizer converts all formats to UAVEvent
- [ ] Feature extractor produces feature vectors
- [ ] Pipeline works with sample data

### Day 4: September 14 — Level 0 Detectors

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Implement sanity detector | `src/detectors/level0/sanity.py` |
| Afternoon | Implement threshold config | `config/thresholds.yaml` |
| Evening | Test with sample data | Working detection |

**Exit Criteria:**
- [ ] Sanity detector catches impossible values
- [ ] Thresholds are configurable
- [ ] Unit tests pass

### Day 5: September 15 — Level 1 Detectors

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Implement communication detector | `src/detectors/level1/communication.py` |
| Afternoon | Implement MAVLink-specific rules | `src/detectors/level1/mavlink.py` |
| Evening | Test with sample data | Working detection |

**Exit Criteria:**
- [ ] Communication detector catches anomalies
- [ ] MAVLink rules work correctly
- [ ] Unit tests pass

### Day 6: September 16 — Level 2 Detectors

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Implement cyber-physical detector | `src/detectors/level2/cyber_physical.py` |
| Afternoon | Implement GPS/IMU cross-check | `src/detectors/level2/gps_imu.py` |
| Evening | Test with attack scenarios | Working detection |

**Exit Criteria:**
- [ ] Cyber-physical detector catches inconsistencies
- [ ] GPS/IMU cross-check works
- [ ] Unit tests pass

### Day 7: September 17 — Level 3 Detectors

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Implement mission detector | `src/detectors/level3/mission.py` |
| Afternoon | Implement flight-phase awareness | `src/detectors/level3/flight_phase.py` |
| Evening | Test with sample data | Working detection |

**Exit Criteria:**
- [ ] Mission detector catches deviations
- [ ] Flight-phase awareness works
- [ ] Unit tests pass

### Day 8: September 18 — Fusion + Alerting

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Implement risk fusion engine | `src/fusion/risk_fusion.py` |
| Afternoon | Implement alert generator | `src/alerting/alert_generator.py` |
| Evening | Test end-to-end | Working alerts |

**Exit Criteria:**
- [ ] Risk fusion combines detector outputs
- [ ] Alert generator produces explainable alerts
- [ ] Unit tests pass

### Day 9: September 19 — Replay + Scenarios

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Implement replay engine | `src/replay/replay_engine.py` |
| Afternoon | Create attack scenarios | `src/scenarios/` |
| Evening | Test with scenarios | Working replay |

**Exit Criteria:**
- [ ] Replay engine replays flights
- [ ] Attack scenarios generate events
- [ ] Unit tests pass

### Day 10: September 20 — Benchmark Framework

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Implement benchmark runner | `src/benchmark/benchmark.py` |
| Afternoon | Implement metric calculator | `src/benchmark/metrics.py` |
| Evening | Run initial benchmark | Benchmark results |

**Exit Criteria:**
- [ ] Benchmark runner executes scenarios
- [ ] Metric calculator computes all metrics
- [ ] Initial results available

### Day 11: September 21 — Dashboard

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Create Streamlit dashboard | `dashboard/app.py` |
| Afternoon | Add real-time monitoring | Dashboard features |
| Evening | Test dashboard | Working dashboard |

**Exit Criteria:**
- [ ] Dashboard shows flight data
- [ ] Real-time alerts display
- [ ] Benchmark results show

### Day 12: September 22 — Integration Testing

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | End-to-end testing | Test results |
| Afternoon | Bug fixes | Fixed issues |
| Evening | Performance optimization | Optimized system |

**Exit Criteria:**
- [ ] Full pipeline works end-to-end
- [ ] All bugs fixed
- [ ] Performance meets targets

### Day 13: September 23 — FPR Reduction

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Analyze false positives | FPR analysis |
| Afternoon | Tune thresholds | Updated thresholds |
| Evening | Validate FPR reduction | Improved FPR |

**Exit Criteria:**
- [ ] FPR ≤ 1%
- [ ] Thresholds optimized
- [ ] No false positives in normal flight

### Day 14: September 24 — Documentation

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Write technical proposal | `docs/proposal.md` |
| Afternoon | Write architecture document | `docs/architecture.md` |
| Evening | Write setup guide | `docs/setup_guide.md` |

**Exit Criteria:**
- [ ] Technical proposal (6-8 pages)
- [ ] Architecture document
- [ ] Setup guide

### Day 15: September 25 — Demo + Final Testing

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Record demo video | `demo/video.mp4` |
| Afternoon | Final testing | Test results |
| Evening | Fix any issues | Stable system |

**Exit Criteria:**
- [ ] Demo video recorded
- [ ] All tests pass
- [ ] System stable

### Day 16: September 26 — Submission Prep

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Prepare submission package | Package |
| Afternoon | Upload to GitHub | GitHub repo |
| Evening | Final review | Ready to submit |

**Exit Criteria:**
- [ ] Submission package ready
- [ ] GitHub repo updated
- [ ] All files included

### Day 17: September 27 — SUBMISSION

| Time | Task | Deliverable |
|------|------|-------------|
| Morning | Send submission email | ✅ SUBMITTED |
| Afternoon | Request acknowledgment | Confirmation |
| Evening | Celebrate! | 🎉 |

---

# 14. STAGE 2 PLAN (October 3 — December 2)

## 14.1 Timeline Overview

```
October 2026
├─ Week 1 (Oct 3-9): Real UAV integration
├─ Week 2 (Oct 10-16): Multi-platform support
├─ Week 3 (Oct 17-23): Attack scenario expansion
└─ Week 4 (Oct 24-30): Dataset generation

November 2026
├─ Week 5 (Oct 31-Nov 6): FPR optimization
├─ Week 6 (Nov 7-13): Latency optimization
├─ Week 7 (Nov 14-20): Resource optimization
└─ Week 8 (Nov 21-27): ML evaluation

December 2026
├─ Week 9 (Nov 28-Dec 1): Edge-ready extraction
└─ Dec 2: STAGE 2 SUBMISSION
```

## 14.2 Key Deliverables

| Week | Focus | Deliverable |
|------|-------|-------------|
| 1 | Real UAV integration | Live drone testing |
| 2 | Multi-platform | PX4 + ArduPilot support |
| 3 | Attack expansion | All 12 scenarios |
| 4 | Dataset | AERO-UAVSEC dataset |
| 5 | FPR optimization | FPR ≤ 0.5% |
| 6 | Latency optimization | Latency < 50ms |
| 7 | Resource optimization | CPU < 15%, RAM < 50MB |
| 8 | ML evaluation | ML model comparison |
| 9 | Edge extraction | Edge-ready modules |

---

# 15. FINALE PLAN (December 16-18)

## 15.1 Demo Script

```
1. Introduction (30s)
   - Problem statement
   - AERO-SHIELD overview

2. Normal Flight (2min)
   - Show drone flying normally
   - Show GREEN security state
   - Show real-time telemetry

3. Attack Scenario (3min)
   - Inject GPS spoofing attack
   - Show detection in real-time
   - Show alert with explanation
   - Show detection latency

4. Benchmark Results (2min)
   - Show accuracy, FPR, latency
   - Show resource usage
   - Show cross-drone generalization

5. Future Roadmap (1min)
   - Edge deployment path
   - Fleet correlation
   - Advanced ML

6. Conclusion (30s)
   - Key differentiators
   - Thank you
```

## 15.2 Backup Plans

| Scenario | Backup |
|----------|--------|
| Live drone fails | Use recorded flight data |
| Attack injection fails | Use pre-recorded attack scenario |
| Dashboard crashes | Use CLI output |
| Internet fails | Use offline mode |

---

# 16. VIVA PREPARATION

## 16.1 Expected Questions

| Question | Answer |
|----------|--------|
| Why ground IDS first? | Simpler deployment, no flight safety risk |
| Why not packet-only IDS? | Misses valid-looking but harmful commands |
| Why cyber-physical? | Cross-layer detection improves accuracy |
| How do you reduce FPR? | Flight-phase awareness + temporal persistence |
| How do you measure latency? | Instrumented timestamps at each stage |
| How do you establish ground truth? | Controlled scenarios with known timestamps |
| What is genuinely innovative? | Cyber-physical consistency + mission-aware detection |

---

# 17. RISK REGISTER

| ID | Risk | Probability | Impact | Mitigation |
|----|------|-------------|--------|------------|
| R01 | MAVLink parsing fails | MEDIUM | HIGH | Use CSV/GPX fallback |
| R02 | FPR too high | MEDIUM | HIGH | Flight-phase awareness |
| R03 | Latency too high | LOW | MEDIUM | Optimize rule engine |
| R04 | Real drone unavailable | MEDIUM | MEDIUM | Use SITL simulation |
| R05 | Scope creep | HIGH | HIGH | Strict P0/P1/P2 priority |
| R06 | Integration failures | MEDIUM | HIGH | Daily integration tests |
| R07 | Demo failure | LOW | HIGH | Multiple backup plans |

---

# 18. DEFINITION OF DONE

## 18.1 Stage 1 (September 27)

- [ ] Telemetry/replay ingestion works
- [ ] Common UAV state works
- [ ] Communication detector works
- [ ] Navigation detector works
- [ ] Command/mission detector works
- [ ] Cyber-physical consistency works
- [ ] Fusion works
- [ ] Alert schema works
- [ ] Replay works
- [ ] Benchmark engine works
- [ ] Accuracy measurable
- [ ] FPR measurable
- [ ] Latency measurable
- [ ] CPU/RAM measurable
- [ ] Basic dashboard works
- [ ] Tests exist
- [ ] Installation works
- [ ] Demo is reproducible
- [ ] Source code is clean
- [ ] Documentation exists

## 18.2 Stage 2 (December 2)

- [ ] All 6 attack families covered
- [ ] ML anomaly detection implemented
- [ ] Edge deployment on Raspberry Pi
- [ ] Real drone validation completed
- [ ] Full benchmark report generated

---

# 19. P0/P1/P2 BACKLOG

## 19.1 P0 (Must Have for Stage 1)

| ID | Feature | Stage |
|----|---------|-------|
| P0.1 | MAVLink listener | 1 |
| P0.2 | Log replayer (TLOG) | 1 |
| P0.3 | Message normalizer | 1 |
| P0.4 | Level 0 detectors (sanity) | 1 |
| P0.5 | Level 1 detectors (communication) | 1 |
| P0.6 | Level 2 detectors (cyber-physical) | 1 |
| P0.7 | Level 3 detectors (mission) | 1 |
| P0.8 | Risk fusion engine | 1 |
| P0.9 | Alert generator | 1 |
| P0.10 | Replay engine | 1 |
| P0.11 | Benchmark framework | 1 |
| P0.12 | Streamlit dashboard | 1 |

## 19.2 P1 (Important, add if time permits)

| ID | Feature | Stage |
|----|---------|-------|
| P1.1 | PCAP reader | 1-2 |
| P1.2 | BIN/ULog replayer | 1-2 |
| P1.3 | WebSocket support | 1-2 |
| P1.4 | React dashboard | 2 |
| P1.5 | Additional scenarios | 2 |

## 19.3 P2 (Future)

| ID | Feature | Stage |
|----|---------|-------|
| P2.1 | ML anomaly detection | 2 |
| P2.2 | Behavioral twin | 2 |
| P2.3 | Edge deployment | 2-3 |
| P2.4 | Fleet correlation | 3 |
| P2.5 | Counterfactual analysis | 3 |

---

# 20. REPOSITORY STRUCTURE

```
aero-shield/
├── src/
│   ├── models/          # Data models (UAVEvent, Alert, etc.)
│   ├── ingestion/       # MAVLink listener, log replayer, normalizer
│   ├── features/        # Feature extraction
│   ├── detectors/       # Level 0-3 detectors
│   │   ├── level0/
│   │   ├── level1/
│   │   ├── level2/
│   │   └── level3/
│   ├── fusion/          # Risk fusion engine
│   ├── alerting/        # Alert generator, forensic capture
│   ├── scenarios/       # Attack scenarios
│   ├── benchmark/       # Benchmark framework
│   ├── api/             # FastAPI server
│   └── dashboard/       # Streamlit dashboard
├── tests/               # Unit + integration tests
├── data/
│   ├── samples/         # Sample telemetry files
│   └── scenarios/       # Scenario definitions
├── config/              # Configuration files
├── docs/                # Documentation
├── scripts/             # Utility scripts
└── deployment/          # Docker, systemd, etc.
```

---

# 21. OPEN DECISIONS

| ID | Decision | Options | Recommended |
|----|----------|---------|-------------|
| D01 | Dashboard technology | Streamlit vs React | Streamlit for Stage 1 |
| D02 | Database | SQLite vs PostgreSQL | SQLite for Stage 1 |
| D03 | ML framework | scikit-learn vs PyTorch | scikit-learn for Stage 1 |
| D04 | Edge platform | Raspberry Pi vs Jetson | Raspberry Pi for Stage 2 |
| D05 | Simulation | PX4 SITL vs ArduPilot SITL | Both, primary: ArduPilot |

---

*This document is the authoritative master plan for AERO-SHIELD development.*
*All team members should refer to this document for project scope, architecture, and timeline.*

*Last updated: September 11, 2026*
*Status: ARCHITECTURE FROZEN — READY FOR IMPLEMENTATION*
*Next milestone: Stage 1 completion (September 27, 2026)*
