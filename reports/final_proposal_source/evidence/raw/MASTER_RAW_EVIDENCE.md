# AERO-SHIELD — Master Raw Evidence Report

PUSHPAK Grand Challenge 2026 — Grand Challenge 3 (Security of Drones), Objective 2 (Drone IDS), Stage 1.

Internal raw evidence package. This is not the submission proposal. It collects every measurement, definition and limitation needed to write the 6–8 page proposal without re-deriving anything. Machine-readable tables are next to this file (see §18).

- Generated: 2026-09-26 (IST), from the live WSL project `~/DroneIDS/AERO-SHIELD-FULL-PORTABLE-20260925/aero-shield`.
- **Evidence freeze (2026-09-26 ~02:45 IST):** every live number below comes from **finalized** runs only.
  - `run_1790366357` was closed with a clean IDS shutdown (SIGINT → `metadata.json`), with final listener counters recorded in `live_evidence/ids_final_status_run_1790366357.json`.
  - Earlier runs are closed (writer stopped; no `metadata.json` because those IDS processes were terminated).
  - The IDS restarted after the freeze writes `run_1790370638`, which is excluded as active.
  - See `evidence_freeze.json`.
- Canonical benchmark: `runs/benchmark/v3/BENCH-V3-FULL.jsonl`, SHA-256 `009bb35afd3cc9f3f7f6c09292896f1f5a139145705f8c877e9c2cd17473b247` (verified before and after generation; not modified).
- Evidence levels used throughout:
  - **LIVE SITL / CONTROLLED**: observed on real MAVLink from ArduCopter SITL on this machine, with a deliberate test action.
  - **LIVE SITL (observed)**: observed on real SITL MAVLink during normal operation, not a scripted attack.
  - **BENCHMARK / REPLAY**: deterministic synthetic streams (and one UDP loopback) through the canonical pipeline.
  - **DESIGN ONLY**: documented or planned, not implemented or not validated.
- No physical drone, no onboard/companion-computer deployment and no PX4 vehicle have been used.

---

## 1. Project identity

| Item | Value | Source |
|---|---|---|
| Project name | AERO-SHIELD | `config/default.yaml` (`system.name`) |
| Proposed design | Multi-level (L0–L3) rule-based MAVLink intrusion detection with cyber-physical consistency checks, mission/intent checks and risk fusion; ground-based passive monitor | source tree |
| Objective | PUSHPAK 2026 GC3 Objective 2 — Drone IDS | `docs/project/TECHNICAL_PROPOSAL.md` |
| Software version | `0.1.0` (config), FastAPI app `1.0.0` | `config/default.yaml`, `src/main.py` |
| Benchmark revision | benchmark `3.0.0`, software revision `14a4178fea8947af`, configuration revision `9f06e059866f9e76` | protocol record of `BENCH-V3-FULL.jsonl` |
| Version control | This portable copy has no git history (`.git` absent in `aero-shield/`); ArduPilot tree is git `6784e2f` | inspected |
| Host OS | Windows 11 Home Single Language + WSL2 Ubuntu 22.04.5 LTS, kernel `6.18.33.2-microsoft-standard-WSL2`, NAT networking | measured |
| CPU | 12th Gen Intel Core i5-12450H, 12 logical CPUs | `/proc/cpuinfo` |
| RAM | Host 15.7 GB; WSL guest 7.6 GB visible (`free -m` total 7794 MiB) | measured |
| GPU | NVIDIA GeForce MX550 + Intel UHD Graphics (host) — **not used by AERO-SHIELD** | `Win32_VideoController` |
| Python | 3.11.16 in `aero-shield/.venv` | measured |
| Autopilot | ArduCopter V4.8.0-dev (6784e2ff) SITL, quad `+` frame, home `AERO_SHIELD=23.1001687,72.6021409,60,0` | SITL STATUSTEXT, `ardupilot/ArduCopter/version.h` |
| GCS | Mission Planner 1.3.83 (build 1.3.9384.38258) on Windows | executable version |
| Key packages | pymavlink 2.4.49, fastapi 0.141.1, uvicorn 0.53.0, pydantic 2.13.5, streamlit 1.63.0, streamlit-folium 0.27.4, folium 0.20.0, numpy 2.4.6, pandas 3.0.5, scikit-learn 1.9.1, SQLAlchemy 2.0.53, PyYAML 6.0.3, httpx 0.28.1, plotly 7.0.0, pytest 9.1.1 (MAVProxy 1.8.75 installed, not used) | `pip list` |
| Declared dependencies | 21 lines in `requirements.txt` (20 distinct packages; PyYAML listed twice) | `requirements.txt` |
| Tests | 20 test modules; final run 392 passed, 5 skipped (skips need external DataFlash sample logs) | `reports/raw/pytest_final_20260926.txt` |

Repository structure (`aero-shield/`):

```
main.py                     CLI: demo | benchmark | live | replay | status | dashboard | live-api
config/default.yaml         detection thresholds, fusion scores/decay, alerting paths
scripts/mavlink_router.py   SITL TCP 5760 <-> UDP fan-out (GCS bidirectional, IDS downlink-only)
src/ingestion/              mavlink_listener.py (live), ardupilot_parser.py (DataFlash .bin), log_replayer.py, normalizer.py
src/models/                 UAVEvent, UAVState, DetectionResult, SecurityAlert (canonical, frozen)
src/features/extractor.py   Normalizer + FeatureExtractor (state, speeds)
src/detectors/level0..3/    canonical detectors (Path A)
src/detection/              specs.py (authoritative R001–R014 registry); legacy Path B modules
src/fusion/risk_fusion.py   RiskFusionEngine
src/alerting/               AlertGenerator, ForensicCapture (+ legacy risk_score.py)
src/engine.py               IDSEngine (canonical pipeline + per-event timing)
src/core/ids_service.py     API-facing service: listener lifecycle, telemetry tracker, alert store
src/api/routes.py, src/main.py   FastAPI (:5000)
src/dashboard/app.py        Streamlit operator console (:8501)
src/benchmark/v3/           benchmark protocol, latency, distance, association, report
src/harness/                active harness (ACT-* scenarios, UDP loopback)
src/scenarios/              legacy S00–S11 synthetic scenarios
tests/                      20 modules
runs/                       benchmark/, run_<epoch>/ forensic logs, alerts.jsonl
portable/ (parent dir)      RESTORE/START_SITL/START_ROUTER/START_IDS/START_DASHBOARD scripts
```

## 2. Problem definition

**Official requirement (Objective 2).** Provide a Drone IDS for real-time cyber-threat detection and monitoring for UAVs. It must address communication, navigation, firmware and control attacks with high accuracy, low latency and minimal resource overhead. It must be interoperable, monitor continuously, and provide event logging, attack classification, secure alerts and reporting. The representative attacks are GPS spoofing, MAVLink communication anomalies, command injection, telemetry manipulation, denial of service and firmware integrity violations.

Evaluation weights: accuracy 20%, FPR 20%, distance covered 10%, detection latency 10%, attack-vector coverage 15%, computational efficiency 10%, ease of integration 5%, documentation & validation 5%, future deployment 5%.

Stage-1 deliverables: 6–8 page technical proposal, software architecture, working PoC simulation, source code, installation instructions, demonstration video.

**Technical problem as addressed by AERO-SHIELD (implementation scope).**

| Surface | What must be monitored | AERO-SHIELD implementation |
|---|---|---|
| Communication | Source identity, message rate, timing, link liveness on the MAVLink stream | L1 rules R004, R005, R010, R012 on every MAVLink-derived event |
| Navigation | Physical plausibility of position/velocity/altitude; consistency between GPS, attitude, velocity and barometer | L0 R001–R003, R011; L2 R009 |
| Telemetry | Plausible battery/sensor ranges | L0 R007, R011 |
| Flight-control commands | Mode transitions, configuration commands | L3 R006 (HEARTBEAT mode), R008 (COMMAND_LONG/ACK ids) |
| Mission/intent | Adherence to the uploaded plan | L3 R013 |
| Integrity | Changes to safety-critical parameters | L3 R014 (parameter integrity; firmware image attestation is **not** implemented) |
| Alerting | Explainable, classified alerts | RiskFusionEngine + AlertGenerator; categories and severities per alert |
| Resource efficiency | Low CPU/memory | measured in §11 |
| Interoperability | Standard MAVLink v2, coexistence with a GCS | passive tap via `scripts/mavlink_router.py`, Mission Planner remains GCS (§12) |

The IDS is a **ground-based passive monitor** of the vehicle's MAVLink downlink. It does not modify flight-controller firmware and does not send commands to the vehicle.

## 3. Architecture (as implemented)

```
ArduCopter SITL (serial0 TCP 5760)
   │  real MAVLink v2
   ▼
scripts/mavlink_router.py ──UDP◄►── Mission Planner (Windows :14551, bidirectional)
   │  vehicle downlink only (stream-rate negotiation incl. HOME_POSITION)
   ▼ UDP 127.0.0.1:14552
MAVLinkListener (src/ingestion/mavlink_listener.py, background thread)
   │  one conversion path -> canonical UAVEvent (non-decreasing receive timestamp)
   ▼
IDSService._process_event (src/core/ids_service.py)
   │  telemetry tracker, event buffer, forensic capture
   ▼
IDSEngine.process_event (src/engine.py)  — canonical "Path A"
   Normalizer/state update
   → L0 SanityDetector        R001 R002 R003 R007 R011(alt)
   → L1 CommunicationDetector R004 R005 R010 R012
   → L2 CyberPhysicalDetector R009 (+R011 GPS fix/sats)
   → L3 MissionDetector       R006 R008 R013 R014 (+FlightStateMachine)
   → RiskFusionEngine (points × confidence, per-category decay)
   → AlertGenerator (per-rule best detection, 2 s same-rule suppression)
   ▼
FastAPI :5000 (/api/ids/status|telemetry|alerts|events|risk_score|mission|rules|threats|acknowledge)
   ▼
Streamlit dashboard :8501 (1 Hz fragment polling)
```

Component notes:

- **MAVLinkListener.** Receives the listener vocabulary: HEARTBEAT, GLOBAL_POSITION_INT, ATTITUDE, GPS_RAW_INT, SYS_STATUS, VFR_HUD, COMMAND_ACK, COMMAND_LONG, MISSION_CURRENT, MISSION_ITEM_INT, STATUSTEXT, PARAM_VALUE, SCALED_PRESSURE, HOME_POSITION.
  - SCALED_PRESSURE and HOME_POSITION are cached (baro altitude for R009; home for display) and produce no event.
  - Timestamps are local receive time from a non-decreasing wall clock. This guards against WSL host clock steps (§16).
  - Bounded queue is used only for generator consumers; the counters are exposed through `/api/ids/status`.
- **UAVEvent.** Canonical event model (frozen), shared by live ingestion, the DataFlash parser, the log replayer, synthetic scenarios and the REST ingest endpoint.
- **Normalizer / FeatureExtractor** (`src/features/extractor.py`). Maintain UAVState: last position, speeds, flight state.
- **L0–L3 detectors.** See §4. There is **no L4**.
- **Cyber-physical consistency (L2 R009).** Sub-checks: GPS speed vs attitude pitch; GPS position speed vs velocity; GPS altitude vs barometric altitude; IMU and velocity magnitude.
- **Mission/intent (L3).** FlightStateMachine transition table (R006), config-command set (R008), plan deviation (R013), critical parameters (R014).
- **RiskFusionEngine.**
  - Risk points per category: communication 70, navigation 95, command 95, telemetry 60, mission 80, integrity 85, cyber_physical 85. Each detection adds points × confidence, capped at 100.
  - Per-category decay per second, applied from the time since the category was last seen.
  - Levels: LOW 0–30, ELEVATED 31–60, HIGH 61–80, CRITICAL 81–100.
  - An alert is emitted when risk ≥ 15 (`alert_threshold`).
- **AlertGenerator.** Best detection per rule per event, 2 s burst suppression per rule. Appends to `runs/alerts.jsonl`.
- **Canonical Path A vs legacy Path B.**
  - All runtime detection (live, REST, benchmark, dashboard replay) goes through `IDSEngine` (Path A).
  - Legacy Path B modules still exist in the tree but are **not constructed or executed** by the service: `src/detection/rule_engine.py`, `src/detection/consistency.py`, `src/alerting/risk_score.py` (see `src/core/ids_service.py` docstring). They are kept for traceability only.
- **Detection latency field.** `SecurityAlert.detection_latency_ms` is always written as `0.0` by the engine. Latency is measured separately (§9).

## 4. Detection rule catalogue (R001–R014)

Full table: `RULE_CATALOGUE.csv`. Benchmark per-rule numbers: `BENCHMARK_PER_RULE.csv`. Definitions come from the authoritative registry `src/detection/specs.py`.

| Rule | Name | Cat. | Lvl | Principle (threshold) | Benchmark scenarios (TP/FN) | Live SITL evidence | Status |
|---|---|---|---|---|---|---|---|
| R001 | impossible_position | NAV | L0 | GPS position speed > 25 m/s | A01, I01 (4/0) | none | BENCHMARK |
| R002 | impossible_velocity | NAV | L0 | \|v\| > 25 m/s | J01 (1/0) | none | BENCHMARK |
| R003 | impossible_altitude | NAV | L0 | \|vz\| > 10 m/s | K01 (1/0) | 4 alerts: real free fall after in-flight disarm | BENCHMARK + LIVE (observed, genuine) |
| R004 | unknown_system | COMM | L1 | sysid ∉ {1}; compid ∉ {1,200} | D01 (2/0) | 11 alerts when a foreign MAVLink node (MAVProxy, sysid 255) attached to SITL | BENCHMARK + LIVE (incidental) |
| R005 | message_rate_anomaly | COMM | L1 | > 100 msgs in 1 s window | L01 (1/0) | none | BENCHMARK |
| R006 | unexpected_mode_change | CMD | L3 | suspicious map, FSM table, cumulative counter > 3 | C01 synth + loopback (3/0) | 11 alerts on legitimate Mission Planner mode commands | BENCHMARK + LIVE (operator-triggered) |
| R007 | low_battery | TEL | L0 | V < 10 or > 16 | E01 (2/0) | none | BENCHMARK |
| R008 | command_outside_mission | CMD | L3 | cmd ∈ {178,179,180,201–211} | F01 (2/0) | none | BENCHMARK |
| R009 | gps_imu_disagreement | NAV | L2 | cyber-physical sub-checks | B01, I01 (4/0) | 2 suspected FP (normal deceleration) | BENCHMARK + LIVE (suspected FP) |
| R010 | timestamp_inconsistency | COMM | L1 | receive/source clock regression | M01 (1/0) | 159 host-clock artifacts before fix; 0 after | BENCHMARK |
| R011 | sensor_range_violation | NAV | L0/L2 | alt > 10 km; fix < 3; sats < 6 | N01 (1/0) | none | BENCHMARK |
| R012 | telemetry_gap | COMM | L1 | gap > 1 s with silent link | G01 (2/0) | 0 on fixed stack (3.24 h) | BENCHMARK |
| R013 | mission_deviation | MIS | L3 | > 50 m from plan segment | H01, I01 (4/0) | 0 on fixed stack | BENCHMARK |
| R014 | parameter_change | INT | L3 | critical param ≠ first-seen value | O01 (1/0) | controlled PARAM_SET detected, 3.7 ms | BENCHMARK + LIVE SITL / CONTROLLED |

Every rule except R010 therefore has benchmark evidence and a stated threshold. Only R014 has a deliberate live attack test. R003, R004 and R006 have live observations that are not attack tests. R009 has live suspected false positives.

## 5. Official attack-vector mapping

Machine-readable: `ATTACK_VECTOR_MATRIX.csv`.

| Official class | Rules | Scenarios | Benchmark | Live SITL | Latency evidence | FPR evidence | Honest status |
|---|---|---|---|---|---|---|---|
| GPS spoofing | R001, R009, R013 (+R002, R011) | A01, B01, H01, I01 | all detected | **none** | A01 0.0 ms; B01 49.2/50.3 ms; I01 3.3/0.0 ms; H01 8.30 s (drift to 50 m) | live R009 2 suspected FP / 11.2 km | BENCHMARK only |
| MAVLink communication anomalies | R004, R005, R010, R012 | D01, L01, M01, G01 | all detected | R004 on a real foreign node (incidental) | D01 0.0; L01 149.0; M01 1.1; G01 1801 ms | 0 on fixed stack without a foreign node | BENCHMARK + incidental live R004 |
| Command injection | R006, R008 (+R014) | C01, F01 | all detected (incl. UDP loopback C01) | R006 fires on legitimate operator mode commands | C01 0.0 / 0.3 ms (loopback); F01 0.0 ms | 11 operator-triggered R006 in 2 flights | BENCHMARK; live R006 is not an attack test |
| Telemetry manipulation | R007, R011, R002, R003 | E01, N01, J01, K01 | all detected | R003 on a real free fall (not manipulation) | E01 0.5/0.0; N01 0.3; J01 0.0; K01 0.4 ms | none observed | BENCHMARK only |
| Denial of service | R005, R012 | L01, G01 | all detected | none | L01 149.0 ms; G01 ≈1.80 s | 0 on fixed stack | BENCHMARK only |
| Firmware integrity | R014 | O01 (+ legacy S09 synthetic) | detected | **parameter tamper live: detected and recovered** | live 3.7 ms to alert | no unexpected R014 | **Parameter integrity only.** Firmware image/hash/version attestation is **not implemented**. `FIRMWARE_VERSION` is not a real ArduPilot parameter. |

## 6. Data sources and telemetry field lineage

MAVLink → listener → `UAVEvent` → `IDSService.telemetry` → `/api/ids/telemetry` → dashboard.

| Displayed field | MAVLink source | Field(s) | Notes |
|---|---|---|---|
| ARM | HEARTBEAT (sysid 1) | `base_mode & SAFETY_ARMED` | "—" until the first HEARTBEAT |
| MODE | HEARTBEAT | `custom_mode` → ArduCopter mode name | ArduCopter mapping only (PX4 not mapped) |
| LAT / LON | GLOBAL_POSITION_INT | `lat`, `lon` (1e-7 deg) | only GLOBAL_POSITION_INT sets the vehicle position |
| ALT (REL HOME) | GLOBAL_POSITION_INT | `relative_alt` (mm → m) | same quantity as Mission Planner "Altitude"; AMSL `alt` kept separately |
| GND SPEED | VFR_HUD | `groundspeed` | as displayed by Mission Planner |
| HDG | VFR_HUD / GLOBAL_POSITION_INT | `heading` / `hdg` | |
| GPS fix / SAT | GPS_RAW_INT | `fix_type`, `satellites_visible` | SITL simulated GPS reports fix 6 (RTK FIXED); this does not indicate RTK hardware |
| BATTERY | SYS_STATUS | `voltage_battery`, `current_battery`, `battery_remaining` | SITL reports 0% remaining at 12.3 V |
| HOME distance | HOME_POSITION + GLOBAL_POSITION_INT | haversine(position, home) | router requests HOME_POSITION every 5 s |
| MISSION state / WP | MISSION_CURRENT | `seq` → `WP<seq>` | |
| Plan | MISSION_ITEM_INT | `x`, `y`, `z` (z in metres) | visible only when the GCS reads the plan back (downlink-only IDS) |
| Parameters | PARAM_VALUE | `param_id`, `param_value` | R014 baseline; PARAM_SET (uplink) is not visible, its PARAM_VALUE echo is |
| Commands | COMMAND_ACK (downlink), COMMAND_LONG (only if present on the downlink) | `command`, `result` | uplink not mirrored to the IDS |
| Baro altitude | SCALED_PRESSURE | `press_abs` → ISA altitude | R009 sub-check context |
| Attitude | ATTITUDE | roll/pitch/yaw (deg) | R009 |

Stream rates requested by the router (SET_MESSAGE_INTERVAL):
- GLOBAL_POSITION_INT, GPS_RAW_INT, VFR_HUD, ATTITUDE at 5 Hz;
- SYS_STATUS at 2 Hz;
- MISSION_CURRENT at 1 Hz;
- HOME_POSITION at 0.2 Hz.

## 7. Benchmark V3 (canonical, read-only)

Machine-readable: `BENCHMARK_SUMMARY.csv` (per record), `BENCHMARK_PER_RULE.csv`, `benchmark_aggregates.json`.

| Quantity | Value |
|---|---|
| SHA-256 | `009bb35afd3cc9f3f7f6c09292896f1f5a139145705f8c877e9c2cd17473b247` ✔ |
| Records | 30 = 1 protocol + 25 detection + 1 benign + 3 sustained |
| Unique attack scenarios | 16 (ACT-A01 … ACT-O01 deterministic-synthetic, plus ACT-C01 active-MAVLink-UDP-loopback) |
| Re-run detection records | 9 (ACT-A01 … ACT-I01 appear twice) |
| Source types used | deterministic-synthetic, active-mavlink-loopback (`sitl_validated: false`, `real_drone_validated: false` in the protocol record) |
| TP / FP / FN / TN | 29 / 0 / 0 / 14 (rule-level; TN only from the benign record) |
| Recall | 100% (29/29) |
| Precision | 100% (29/29) |
| FPR | 0% (0/14) |
| Accuracy (TP+TN)/all | 100% (43/43) |
| Benign corpus | 1 record `BENIGN-FP`: 60 events, 2.95 s, 11.4 m, 0 alerts |
| Per-scenario checks | 14 boolean checks per attack record (e.g. no alerts before injection, no unexpected rules, alerts while stream active); all true |

Per-rule (all 14 rules detected; FN 0; FP 0):

| Rule | TP | Official latency ms (min / median / max) |
|---|---|---|
| R001 | 4 | 0.0 / 0.0 / 3.3 |
| R002 | 1 | 0.0 |
| R003 | 1 | 0.4 |
| R004 | 2 | 0.0 |
| R005 | 1 | 149.0 |
| R006 | 3 | 0.0 / 0.0 / 0.3 |
| R007 | 2 | 0.0 / 0.2 / 0.5 |
| R008 | 2 | 0.0 |
| R009 | 4 | 1.1 / 26.3 / 50.3 |
| R010 | 1 | 1.1 |
| R011 | 1 | 0.3 |
| R012 | 2 | 1801.0 / 1801.1 / 1801.3 |
| R013 | 4 | 1.1 / 4152.5 / 8300.7 |
| R014 | 1 | 0.0 |

Distance per benchmark record: 3.0 m typical; 3.6 m (B01); 57.0 m (H01); 202.8 m (A01, includes the spoofed jump); 1020.5 m (I01, spoof-implied); benign 11.4 m. The code documents this as distance implied by the reported positions, **not physical flight distance**.

**Limitations (must accompany any benchmark claim):**
1. The benign corpus is 60 events / 2.95 s. The 0% FPR is 0 of 14 rule-level negatives and is **not** a production FPR.
2. 16 unique scenarios, not 25. The 29 TP include 11 from re-runs; unique TP is 18.
3. Synthetic streams are paced on a virtual clock. The "official" latency is event-time and is 0.0 ms for single-event detections. It is not wall-clock network latency.
4. One scenario type per rule. No adversarial or evasive variants. No real flight data in V3.
5. The proposal draft (`docs/project/TECHNICAL_PROPOSAL.md`) contains tables that **do not match** this file. Examples: throughput 3,307/3,626/76,373 events/s vs canonical 1,679/2,332/115,448; R014 latency 50.0 ms vs canonical 0.0 ms. Regenerate from this file.

## 8. Live SITL evidence

Machine-readable: `LIVE_RUN_SUMMARY.csv`, `LIVE_ALERTS.csv` (every alert, classified). Source: `runs/run_<epoch>/events.jsonl` and `alerts.jsonl`.

- **Fixed stack** = runs started after the transport/listener repair (from 2026-09-25 23:23 IST).
- **Pre-fix** runs are listed for completeness but are **not** used as evidence:
  - the stale router dropped Mission Planner's uplink;
  - host clock steps caused R010;
  - GCS traffic was mirrored to the IDS.

| Run | Window (IST) | Duration | Stack | Events | Distance (armed) | Modes | Alerts by rule | Classification |
|---|---|---|---|---|---|---|---|---|
| run_1790354416 | 09-25 22:10–23:23 | 4331 s | pre-fix | 102,888 | 1 m | many | R004 45, R006 15, R010 139 | artifacts; excluded |
| run_1790358806 | 23:23–00:00 | 2212 s | fixed | 39,648 | 1 m (hover) | STABILIZE > GUIDED | R014 1, R004 11, R006 11 | R014 = controlled attack test; R004/R006 = test-induced foreign-node artifacts (MAVProxy check) |
| run_1790361075 | 00:01–00:28 | 1651 s | fixed | 29,708 | 360 m | STABILIZE > AUTO > GUIDED > AUTO | none | clean |
| run_1790362733 | 00:28–00:29 | 56 s | fixed | 998 | 0 m | AUTO | none | clean |
| run_1790362796 | 00:29–00:48 | 1096 s | fixed | 21,769 | 1 m | AUTO | none | clean |
| run_1790363950 | 00:49–01:28 | 2357 s | fixed | 42,195 | **3,987 m** | STABILIZE > AUTO > LOITER > GUIDED > AUTO … | R006 6 | all operator-triggered (accepted GCS mode commands) |
| run_1790366357 | 01:29–02:40 (finalized) | 4280 s | fixed | 75,947 | **11,167 m** (11,166 m armed) | STABILIZE > AUTO > CIRCLE > SMART_RTL > AUTO > GUIDED > AUTO | R006 5, R003 4, R009 2 | R006 operator; R003 genuine (in-flight disarm free fall); **R009 suspected false positives**; final listener counters: 0 dropped, 0 errors, 0 callback errors |

Fixed-stack totals (finalized): **6 runs, 11,652 s (3.24 h), 210,265 events, 15,516 m flown (15,515 m while armed)**.

Alerts on the fixed stack, 40 in total:

| Count | Alert | Nature |
|---|---|---|
| 1 | R014 | controlled attack |
| 22 | R004/R006 | test-induced foreign-node artifacts (run_1790358806) |
| 11 | R006 | operator mode commands |
| 4 | R003 | genuine physical anomaly |
| 2 | R009 | **suspected false positives** |

**Live R014 (controlled).** `live_evidence/r014_evidence_run_1790358806.json`, `r014_phase_run_1790358806.csv`.
1. Baseline: the vehicle's PARAM_VALUE FENCE_ENABLE = 0.
2. A temporary client (sysid 66) sent PARAM_SET FENCE_ENABLE = 1 to SITL through the router's uplink port.
3. The vehicle echoed PARAM_VALUE = 1. The IDS received it 3.5 ms after send, and ALERT-0001 R014 HIGH ("Critical parameter FENCE_ENABLE changed from 0.0 to 1.0") was created 3.7 ms after send. It was API-visible at 22.1 ms (20 ms polling).
4. Risk went from 0 to 80.8 (HIGH).
5. Restored to 0 with no second alert.
6. Risk path: HIGH until ~10.6 s, ELEVATED 11.6–16.6 s, LOW from 17.6 s, 0.0 at 22.6 s.

The IDS saw only vehicle-emitted MAVLink. No REST injection was used. The temporary client script is not part of the project.

**Operator-triggered R006.** Every R006 on the fixed stack follows an accepted GCS mode command: DO_SET_MODE (176), or NAV_LOITER_UNLIM (17) etc., within ±3 s. Two mechanisms, both consistent with R006's current definition:
- R006's FlightStateMachine transition table rejects some transitions, e.g. AUTO→CIRCLE ("MISSION→MANEUVER") and CIRCLE→SMART_RTL ("MANEUVER→RTL").
- R006's mode-change counter is session-cumulative, so every change after the 3rd is flagged ("Rapid mode changes detected: N changes"). This includes the Mission Planner Resume Mission action (GUIDED→AUTO).

These are **not attacks**. Whether they count as false positives depends on the evaluator's definition; both counts are given in §8 and §10.

**R003 (genuine).** Mission Planner disarmed the motors at 100 m AGL ("Disarming motors"). The vehicle fell at up to 16.7 m/s. R003 fired 4 times. This is a real physical anomaly, not a false positive, but it is a safety event, not a security attack.

**R009 (suspected FP).** Two alerts during normal AUTO deceleration toward a waypoint: GPS speed 5.1/5.2 m/s while pitch was 0.0°/0.1° (expected ~2.9°). This is the L2 attitude heuristic misfiring on benign flight.

**Live false-positive rates, fixed stack (finalized), excluding test-induced artifacts:**
- Security FP (R009 only): 2 in 3.24 h = **0.62 per hour**; 2 in 15.5 km = **0.13 per km**.
- If operator-triggered R006 is counted as FP: 13 in 3.24 h = 4.0 per hour; 0.84 per km.
- Durations include ground idle time.

## 9. Detection latency

Definitions (`src/benchmark/v3/latency.py`):

| Symbol | Meaning |
|---|---|
| T0 = T_attack | ground-truth injection time |
| T1 = T_receive | first attack-window event received by the IDS |
| T2 = T_detect | first detector trigger of an expected rule |
| T3 = T_alert | first canonical alert of an expected rule |
| T4 (live only) | alert visible via `/api/ids/alerts` |

- Official detection latency = T3 − T0 (`injection_to_alert_ms`). Components reported separately: T1−T0, T2−T1, T3−T1.
- For accumulating rules (R012 gap, R013 drift), T2−T0 is the time to cross the threshold, not computation time.
- Engine processing (per event: normalise → detectors → fusion → alert, `perf_counter_ns`) is reported separately and **never** presented as detection latency.

Three layers, never combined:

| Layer | Measurement | Values | Source |
|---|---|---|---|
| Benchmark detection latency (event time, virtual clock) | T3−T0 per attack record (n = 25) | median 0.3 ms; 0.0 ms for single-event rules; R005 149.0 ms; R009 up to 50.3 ms; R012 ≈1.80 s (1 s threshold); R013 ≈8.30 s (drift to 50 m at 6 m/s) | `LATENCY_SUMMARY.csv`, `BENCHMARK_PER_RULE.csv` |
| Engine processing latency | per-event compute | benchmark p95 0.16–0.65 ms per scenario; sustained p95 0.70–0.87 ms, p99 ≤ 1.05 ms, max 7.29 ms | `BENCHMARK_SUMMARY.csv` |
| Live wall-clock (SITL) | PARAM_SET send → IDS event → alert → API | 3.5 ms → **3.7 ms** → 22.1 ms (20 ms polling) | `live_evidence/r014_evidence_run_1790358806.json` |

Only one live wall-clock latency (R014) exists.

## 10. Distance covered

The official document gives no precise definition. The defensible definition in this project: **distance flown by the monitored vehicle while the IDS was continuously operating**. It is computed from the vehicle's GLOBAL_POSITION_INT (sysid 1) by summing haversine segments. Segments implying more than 50 m/s are excluded as discontinuities; none were found. Machine-readable: `DISTANCE_SUMMARY.csv`.

| Run | Duration | Distance | Events | Dropped | Alerts | Suspected FP | Alerts/km | Suspected FP/km |
|---|---|---|---|---|---|---|---|---|
| run_1790366357 | 4280 s | 11,167 m (11,166 m armed) | 75,947 | **0** (final listener counters) | 11 | 2 | 0.99 | 0.18 |
| run_1790363950 | 2357 s | 3,987 m | 42,195 | not recorded | 6 | 0 | 1.50 | 0 |
| run_1790361075 | 1651 s | 360 m | 29,708 | not recorded | 0 | 0 | 0 | 0 |
| hover/idle runs (3) | 3364 s | ~2 m | 62,415 | not recorded (0 at every API sample) | 23 (test-induced + R014) | 0 | — | — |
| **Fixed-stack total** | **11,652 s (3.24 h)** | **15,516 m** | 210,265 | | 40 | 2 | | |

- **Drops:** the forensic event logs do not store listener drop counters.
  - For `run_1790366357` the final counters were captured before the clean shutdown: 0 dropped, 0 errors, 0 callback errors (`live_evidence/ids_final_status_run_1790366357.json`).
  - For the other runs, drops were 0 at every API sample taken: 252 s hover baseline, R014 run, 120.8 s and 630.3 s resource measurements. Per-run totals are not stored.
- **Benchmark `distance_m`** (§7) is stream-implied distance and must not be presented as flown distance.
- **Not yet available:** a single scripted long flight with attacks injected along the route. Attack detection vs distance is not demonstrated.

## 11. Computational efficiency

Machine-readable: `RESOURCE_SUMMARY.csv`, `resource_live_1790369834.json` (630 s profile), `resource_live_1790369050.json` (120 s), `stress_inmemory_1790370892.json`.
Tools: `tools/measure_live_resources.py`, `tools/stress_inmemory.py`.

**Live SITL profile (primary).** 630.3 s continuous, `/proc` sampled every 1 s, API every 10 s (64 samples). The vehicle was landed/disarmed in AUTO; stream rates are fixed, so the event rate equals the in-flight rate, but this is not an in-flight profile.

| Process | CPU (% of one core) mean / max | CPU s | RSS mean / max | Other |
|---|---|---|---|---|
| **IDS** (`main.py live-api`, incl. FastAPI serving two dashboards) | **1.15% / 15.6%** | 6.72 | **89.2 / 89.8 MB** | 11,102 events = **17.6 events/s**; dropped 0, queue 0, errors 0, callback errors 0 at all 64 samples |
| MAVLink router | 0.09% / 5.2% | 0.56 | 33.7 MB | |
| ArduCopter SITL (reference, not IDS) | 12.9% / 98.6% | 73.9 | 8.8 MB | |

An earlier 120.8 s measurement (IDS 0.95% mean, 87.1 MB, 0 drops) is consistent.

**Paced in-memory stress.**
- Setup: 60 s per run; real `MAVLinkListener` on an in-memory connection; HEARTBEAT / GLOBAL_POSITION_INT / SYS_STATUS messages from the harness `Drone`.
- Paths:
  - **service** = the full live service path without the socket (telemetry tracker, event buffer, per-event forensic JSONL write, engine);
  - **engine** = the Benchmark V3 sustained path.
- Isolation: logs went to a temporary directory; the benchmark SHA was unchanged before and after.
- CPU is the listener/consumer thread only (the producer thread excluded).
- RSS is process-wide; the four runs ran sequentially in one process, so later runs start from a higher baseline.

| Run | Offered → processed events/s | Events | Dropped / errors / cb errors | Backlog max | Consumer CPU (% one core) | RSS max | Processing p50 / p95 / p99 / max (ms) |
|---|---|---|---|---|---|---|---|
| service @ 1,000 | 1,000.0 → 1,000.0 | 60,040 | 0 / 0 / 0 | 10 | 11.7% | 85.6 MB (start 71.5) | 0.021 / 0.052 / 0.075 / 0.99 |
| service @ 5,000 | 4,999.9 → 5,000.1 | 300,300 | 0 / 0 / 0 | 156 | 43.0% | 128.5 MB | 0.017 / 0.040 / 0.055 / 1.13 |
| engine @ 1,000 | 1,000.0 → 1,000.0 | 60,050 | 0 / 0 / 0 | 0 | 5.4% | 123.3 MB | 0.019 / 0.059 / 0.079 / 0.78 |
| engine @ 5,000 | 5,000.0 → 5,000.2 | 300,300 | 0 / 0 / 0 | 0 | 16.4% | 130.1 MB | 0.014 / 0.035 / 0.057 / 1.51 |

- Processing time here is the engine's per-event EventTiming total. It is lower than the benchmark scenario p95 (0.16–0.65 ms) because this stream is simple and repetitive. Use the benchmark values for per-scenario claims.
- **Stress-stream alerts (not live behaviour):** each run raised R005 ×1 (expected: >100 msgs/s is a flood), R001 ×30 and R009 ×30. The stream carries GPS positions at 333–1,667 Hz, delivered in 10 ms batches, so consecutive positions have receive timestamps microseconds apart. Tiny displacements divided by microsecond gaps give "impossible" speeds (≈128–139 m/s); 30 = the 2 s per-rule suppression over 60 s. Real ArduPilot telemetry has GPS at 5 Hz, and no such alert occurred in 3.24 h live. This shows R001 depends on receive-time spacing when GPS arrives in unrealistically fast bursts. Not changed (frozen semantics).

**Benchmark (canonical).**

| Measurement | Values |
|---|---|
| Sustained, in-memory, as fast as possible | 400 / 3,017 / 3,037 events in 0.24 / 1.29 / 0.026 s → 1,679 / 2,332 / 115,448 events/s; 0 dropped; CPU 0.22 / 1.27 / 0.02 s; p95 0.87 / 0.70 / 0.70 ms |
| Per-scenario engine processing | p95 0.16–0.65 ms; CPU 0.0–0.64 s per scenario |

**Still missing:**
- a live profile while airborne (the profile was taken on the ground; same event rate);
- embedded / ARM / companion-computer measurement;
- the dashboard's own resource use;
- `bytes_processed_peak` / `queue_size_max` in the benchmark reflect earlier queue semantics and are not memory measurements.

## 12. Integration

**Working topology (this machine).**

| Component | Endpoint |
|---|---|
| ArduCopter SITL | TCP 5760 (serial0, single client), 5762/5763 unused, UDP 5501 simulator |
| MAVLink router | TCP client to 5760; UDP to Windows host (WSL gateway, auto-detected, e.g. 172.29.32.1):14551, bidirectional (Mission Planner); UDP 127.0.0.1:14552 downlink only (IDS); UDP 0.0.0.0:14551 input to vehicle |
| Mission Planner | Windows, UDP listen 14551 (firewall "Allow" rule, Public profile) |
| AERO-SHIELD IDS + API | UDP 127.0.0.1:14552; HTTP 0.0.0.0:5000 |
| Dashboard | HTTP :8501 |

**Startup** (`portable/`):
1. `RESTORE_AERO_SHIELD.sh` (once: creates `.venv`, installs `requirements.txt`, restores `~/.config/ardupilot/locations.txt`).
2. `START_SITL.sh [-w]` (sim_vehicle.py, `-L AERO_SHIELD`, `--no-mavproxy`).
3. `START_ROUTER.sh`.
4. `START_IDS.sh` (`main.py live-api -c udp:127.0.0.1:14552`).
5. `START_DASHBOARD.sh`.
6. Mission Planner: UDP, port 14551.

Start the IDS before Mission Planner connects if R014 needs a full parameter baseline, because Mission Planner uses a parameter cache.

**Dependencies:** Python 3.11 + 20 packages (`requirements.txt`); ArduPilot SITL build (for the PoC); Mission Planner (Windows). No database server. No GPU.

**Flight controller:** no flight-controller code changes are required. The IDS reads standard MAVLink v2 from a router tap. It needs a vehicle link and one UDP port. Vehicle-specific parts are the ArduCopter mode mapping in the listener and the parameter names in R014.

## 13. Logging and alerting

| Item | Implementation |
|---|---|
| Event log | `runs/run_<epoch>/events.jsonl`: every canonical event (append, JSON per line). A 72-minute run wrote 102,888 events (62 MB). **No rotation.** |
| Alert log | `runs/run_<epoch>/alerts.jsonl` (per run) and `runs/alerts.jsonl` (AlertGenerator, cumulative, 12.9 MB) |
| Alert content | id, timestamp, rule, category, severity (risk band), confidence, detector, flight phase, title, description, indicators, supporting data (risk score/level at alert), recommended action |
| Risk state | RiskFusionEngine current risk (0–100) and level; `/api/ids/risk_score/{id}` |
| Lifecycle | detection → fusion → alert (risk ≥ 15; per-rule 2 s suppression) → stored in memory for the IDS session → `/api/ids/alerts`; acknowledge via `POST /api/ids/acknowledge/{id}`; `/api/ids/threats` = unacknowledged; risk decays per category; no explicit "closed/recovered" state |
| Dashboard | Header **ACTIVE n \| HISTORY m (k unack)**. ACTIVE = unacknowledged alerts while risk > LOW. Banner SYSTEM SECURE / SECURITY EVENT DETECTED. ALERT HISTORY feed newest first with inline incident details; failed API polls keep last data and show a warning. |
| Security of alerts | HTTP without authentication, TLS or signing; CORS `*`; API bound to 0.0.0.0:5000 inside WSL. **Secure alert transport is not implemented.** |

Observed during the live session: the browser probe of the dashboard (moving vehicle ~10 m/s, 25 s) showed the marker moving ~55 m per 5 s, the trail growing 20→48 points, and the heading vector consistent with HDG 217°, with 0 map iframe reloads. This was an interactive check and is not stored as a file.

## 14. Validation methodology

- **Environment:** §1 host; WSL2 Ubuntu 22.04; ArduCopter V4.8.0-dev SITL (quad +, home 23.1001687, 72.6021409, 60 m AMSL); Mission Planner 1.3.83 as GCS; UAV platform = simulated multicopter only.
- **Ground truth (benchmark):**
  - Each ACT scenario declares the attack window (start/end index, injection wall time) and the expected rules independently of the detector output (check `ground_truth_independent_of_alerts`).
  - A record passes only if every expected rule fires, no unexpected rule fires, no alert precedes the injection, and timing metadata is valid.
- **Ground truth (live):**
  - Operator actions are identified from the vehicle's COMMAND_ACK and STATUSTEXT in the same log.
  - The controlled attack is identified from the test client's timing record.
  - Classifications are in `LIVE_ALERTS.csv`, with the rule used for each classification.
- **Metrics:** rule-level TP/FP/FN/TN, recall, precision, FPR, accuracy; the latency layers of §9; distance (§10); resources (§11).
- **Repeatability:** synthetic scenarios are deterministic (fixed seeds, virtual pacing). The benchmark contains re-runs of A01–I01 with identical verdicts. Live runs are single trials.
- **Failure handling verified:**
  - listener survives malformed packets and callback errors (counted);
  - router reconnects when SITL restarts;
  - dashboard keeps last data on API failure;
  - no drops at ~17.6 events/s.

Evaluator table: `VALIDATION_TESTS.csv`.

| Test | Scenario | Result | Evidence |
|---|---|---|---|
| V-BENCH-01 | 16 attack scenarios (25 records) | PASS (TP 29, FN 0, FP 0) | BENCH-V3-FULL.jsonl |
| V-BENCH-02 | Benign 60 events | PASS (0 alerts; small corpus) | BENCH-V3-FULL.jsonl |
| V-BENCH-03 | Sustained 400–3,037 events | PASS (0 dropped; short runs) | BENCH-V3-FULL.jsonl |
| V-LIVE-01 | Live ingestion of all telemetry types | PASS | baseline_hover_run_1790358806.csv |
| V-LIVE-02 | Clean hover baseline 252 s | PASS (0 alerts, risk 0) | baseline_hover_run_1790358806.csv |
| V-LIVE-03 | Controlled R014 tamper + recovery | PASS (3.7 ms, risk 80.8 → 0 in 22.6 s) | r014_evidence_run_1790358806.json |
| V-LIVE-04 | Mission Planner interoperability | PASS | run_1790363950 / run_1790366357 logs |
| V-LIVE-05 | Monitored flight 3,987 m | PASS with note (6 operator R006) | LIVE_RUN_SUMMARY.csv |
| V-LIVE-06 | Monitored flight 11,167 m (4,280 s, finalized) | PARTIAL (2 suspected R009 FP; 0 dropped) | LIVE_ALERTS.csv; ids_final_status_run_1790366357.json |
| V-LIVE-07 | Live resource profile 630.3 s | PASS (1.15% core mean, 89.8 MB max, 17.6 events/s, 0 drops/errors) | resource_live_1790369834.json |
| V-STRESS-01..04 | Paced in-memory stress 60 s @ 1k / 5k events/s (service + engine paths) | PASS (100% processed, 0 dropped/errors; stress-stream R001/R009 artifacts documented) | stress_inmemory_1790370892.json |
| V-LIVE-08 | Moving-vehicle live map | PASS (interactive probe; no stored file) | this report §13 |
| V-TEST-01 | pytest (4 commands, final) | PASS: 43 / 30 / 23 passed; full suite 392 passed, 5 skipped; benchmark SHA unchanged | pytest_final_20260926.txt |

## 15. Portability and installation (current state; inconsistencies reported, not fixed)

**Working portable path:** `portable/RESTORE_AERO_SHIELD.sh` then the four `portable/START_*.sh` scripts (all use `aero-shield/.venv`), plus `windows/WINDOWS_SETUP.md` (updated for the current topology, firewall and WSL clock note).

**Inconsistencies still present:**

| Location | Issue |
|---|---|
| `aero-shield/README.md` | Windows-only instructions (`python -m venv venv`, `venv\Scripts\activate`, working dir `D:\DroneIDS\aero-shield`); "Expected: 335+ tests" (actual 392 passed, 5 skipped) |
| `aero-shield/scripts/setup.sh` | Creates `venv/`, not `.venv/` (the portable START scripts use `.venv`); creates `evidence`, `data/samples`, `data/scenarios` |
| `aero-shield/start_all.sh` | Hard-coded `/home/vinit/DroneIDS/aero-shield-handoff` and `/tmp/continuous_hb.py` (both absent) |
| `docs/project/DEMO_RUNBOOK.md` (live section) | Old path `~/DroneIDS/aero-shield-handoff`; SITL started with `--serial0=udpclient:127.0.0.1:14550` (different topology); R014 demo injects PARAM_VALUE directly into IDS port 14552, bypassing SITL; states Mission Planner integration not completed; "335 passed, 5 skipped" |
| `docs/project/LIVE_TEST_RESULTS.md` | Windows host 172.18.0.1 (old machine); "335 passed"; says Mission Planner not installed |
| `README_PORTABLE.md`, `environment/PACKAGE_MANIFEST.txt` | "356 passed" (current 392 / 5 skipped) |
| `docs/project/TECHNICAL_PROPOSAL.md` | "SITL not installed on this host", "MAVLink listener untested with real packets" (both now false); results tables inconsistent with the canonical benchmark (§7) |
| `config/default.yaml` | `ingestion.mavlink.connection: udp:127.0.0.1:14550` while the start script passes `udp:127.0.0.1:14552` (CLI override works; default is misleading) |
| Windows copy `D:\PROJECTS\DroneIDS\DroneIDS\AERO-SHIELD-FULL-PORTABLE-20260925` | Stale relative to the WSL copy (the WSL copy is authoritative) |
| Runtime | Two dashboard instances were running at the time of writing (:8501 and :8502), doubling API polling |

## 16. Limitations (explicit)

1. **Physical drone:** not validated. All live evidence is ArduCopter SITL.
2. **Onboard / companion-computer deployment:** not validated. The ground-based laptop/WSL deployment is the only one tested. No ARM or embedded measurements.
3. **Firmware image integrity:** not implemented. Only parameter integrity (R014). No firmware hash, signature or version attestation. `FIRMWARE_VERSION` is not a real ArduPilot parameter, and three other R014 names do not exist in ArduCopter 4.8 (`FS_BATT_ENABLE`, `GPS_GLITCH_ENABLE`, `BARO_GLITCH_ENABLE`).
4. **PX4:** not validated. The mode mapping is ArduCopter-only.
5. **Multiple drones:** not validated. Single-UAV design (known system id {1}).
6. **Live attack coverage:** only R014 has a deliberate live attack test. GPS spoofing, DoS, telemetry manipulation and command injection are benchmark/replay only. Live R004 was incidental.
7. **FPR:**
   - the benchmark benign corpus is 60 events / 2.95 s;
   - live R009 produced 2 suspected FPs in 15.5 km / 3.24 h;
   - R006 flags legitimate operator mode changes (session-cumulative counter; transition table rejects some normal transitions);
   - the benchmark 0% FPR must not be presented as a production FPR.
8. **Resource evidence:**
   - one 630 s live profile, taken on the ground (not airborne) with the vehicle landed;
   - 60 s paced in-memory stress at 1k and 5k events/s on this laptop only;
   - benchmark sustained runs ≤ 1.3 s;
   - no embedded measurement.
9. **Alert security:** no authentication, TLS or signing on the API or dashboard; CORS `*`. MAVLink signing is not used.
10. **Downlink-only visibility:** GCS→vehicle commands (COMMAND_LONG, PARAM_SET, MISSION_ITEM uploads) are not seen by the IDS in the current topology. Only the vehicle's echoes/acks are.
11. **Mission plan dependency:** R013 needs the plan to be read back from the vehicle; repeated HOME reads are appended to the plan list.
12. **Host clock:** this WSL guest's clock runs ~4% fast and is stepped back ~1.3 s every ~32 s. The listener uses a non-decreasing receive clock; receive timestamps can therefore lead wall time by up to ~1.3 s.
13. **Canonical velocity from VFR_HUD** uses airspeed × heading. During vertical motion (free fall) this produced a non-physical horizontal velocity. It feeds detectors; not changed (frozen semantics).
14. **Network dependencies:** the dashboard map loads OpenStreetMap tiles and the Leaflet assets over the internet. MAVLink/IDS traffic itself is local only.
15. **Logging:** no rotation; forensic logs grow ~0.85 MB per minute of live telemetry.
16. **Detection latency field:** alerts carry `detection_latency_ms = 0.0`. Real latency is only available from the benchmark and live timing records.

## 17. Evidence index

Machine-readable: `EVIDENCE_INDEX.csv`. Every artifact listed exists at the stated path (relative to `aero-shield/`).

## 18. Machine-readable artifacts (this directory)

| File | Content |
|---|---|
| `MASTER_RAW_EVIDENCE.md` | this report |
| `RULE_CATALOGUE.csv` | R001–R014 with inputs, thresholds, evidence status, limitations |
| `ATTACK_VECTOR_MATRIX.csv` | 6 official classes → rules, scenarios, evidence, limitations |
| `BENCHMARK_SUMMARY.csv` | 29 non-protocol benchmark records (read from the canonical file) |
| `BENCHMARK_PER_RULE.csv` | per-rule TP/FP/FN and latency |
| `benchmark_aggregates.json` | totals, unique scenarios, protocol record, SHA before/after |
| `LIVE_RUN_SUMMARY.csv` | live runs since migration (duration, events, distance, modes, alerts by rule/class) |
| `LIVE_ALERTS.csv` | every live alert with classification and reason |
| `DISTANCE_SUMMARY.csv` | per-run distance, alerts per km, suspected FP per km/hour |
| `LATENCY_SUMMARY.csv` | benchmark per-record latencies + live R014 timing |
| `RESOURCE_SUMMARY.csv` | benchmark sustained + live CPU/RSS |
| `VALIDATION_TESTS.csv` | evaluator-friendly validation table |
| `EVIDENCE_INDEX.csv` | claim → artifact index |
| `resource_live_1790369834.json` | 630.3 s live resource profile (primary) |
| `resource_live_1790369050.json` | 120.8 s live resource measurement (earlier, consistent) |
| `stress_inmemory_1790370892.json` | paced 60 s stress runs (service/engine × 1k/5k events/s) incl. per-second samples |
| `evidence_freeze.json` | finalized vs excluded runs, benchmark SHA before/after |
| `pytest_final_20260926.txt` | complete output of the four final pytest commands |
| `pytest_quick_20260926.txt` | earlier quick subset run (superseded by pytest_final) |
| `live_evidence/ids_final_status_run_1790366357.json` | IDS listener counters captured just before the clean stop of run_1790366357 |
| `tools/stress_inmemory.py` | repeats the paced stress test |
| `live_evidence/` | preserved R014 evidence, R014-phase recording, hover baseline recording (run_1790358806) |
| `tools/build_raw_evidence.py` | regenerates the CSV/JSON tables (read-only on project data) |
| `tools/measure_live_resources.py` | repeats the live CPU/RSS measurement |

Regenerate the tables with `.venv/bin/python reports/raw/tools/build_raw_evidence.py`. The builder includes only finalized runs: `metadata.json` present, or event log idle for more than 120 s. Runs still being written are listed as excluded in `evidence_freeze.json`.

**Temporary files outside the deliverable tree:**
- `/tmp/aero_stress_*` (4 directories, ~207 MB): synthetic forensic output of the stress runs; results are summarised in `stress_inmemory_1790370892.json`.
- `/tmp/aero-restore/` (restoration-session logs, file backups, eeprom backup).

**Test-suite side effect (pre-existing behaviour):** running pytest appends to `runs/alerts.jsonl` and creates `runs/run_*` / `runs/benchmark/report_*.txt` files.

## 19. Summary for the proposal author

**Safe to claim (with the stated scope):**
- Canonical multi-level pipeline (L0–L3, 14 rules) with risk fusion and explainable alerts, implemented and covered by 392 passing tests.
- Benchmark V3 (16 unique synthetic/loopback attack scenarios covering all 14 rules): TP 29, FN 0, FP 0, recall 100% — with the §7 limitations stated next to it.
- Engine processing p95 below 1 ms per event; synthetic throughput 1.7k–115k events/s (short runs).
- Live ArduCopter SITL integration alongside Mission Planner, with no flight-controller changes.
- Live controlled parameter-tamper detection: 3.7 ms to alert, recovery to LOW in 17.6 s and 0 in 22.6 s.
- 15.5 km / 3.24 h of monitored SITL operation (finalized runs), with the alert composition of §8; 0 dropped in the longest flight's final counters and at every API sample.
- Live IDS overhead of 1.15% of one core (mean) and ≤ 90 MB RSS at 17.6 events/s over 630 s.
- Paced stress: 1,000 and 5,000 events/s sustained 60 s with 100% processed, 0 dropped/errors; service-path consumer CPU 11.7% / 43.0% of one core.

**Must not claim:**
- Production or field readiness.
- Physical-drone or onboard validation.
- Firmware image integrity.
- 0% production FPR.
- Live GPS-spoofing, DoS, telemetry or command-injection detection.
- Secure (authenticated/encrypted) alerts.
- PX4 or multi-drone support.
- Wall-clock latency derived from benchmark 0.0 ms values.
- The stale proposal numbers.
