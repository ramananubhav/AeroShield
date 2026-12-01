# AERO-SHIELD: final proposal source pack

PUSHPAK Grand Challenge 2026, Grand Challenge 3 (Security of Drones), **Objective 2: Drone Intrusion Detection System**, Stage 1.

**This is the single consolidated raw source for the writer of the 6–8 page proposal. It is not the proposal.**

**Rules for the writer:**
1. Use only numbers listed in §22. Each has a source artifact.
2. Keep the evidence-level label next to each result:
   - IMPLEMENTED
   - BENCHMARK VALIDATED
   - LIVE SITL VALIDATED
   - LIVE SITL OBSERVED
   - DESIGN / FUTURE ONLY
   - NOT IMPLEMENTED
3. Never use the prohibited claims in §23.
4. Paths below are relative to `aero-shield/`. `raw/` = `reports/raw/`. `pkg/` = `reports/final_proposal_source/`.

**Package metadata:**
- Package generated 2026-09-26 from the authoritative copy `~/DroneIDS/AERO-SHIELD-FULL-PORTABLE-20260925/aero-shield`.
- Frozen evidence: `raw/`, freeze 2026-09-26 02:58 IST.
- Benchmark SHA-256 `009bb35afd3cc9f3f7f6c09292896f1f5a139145705f8c877e9c2cd17473b247`, re-verified.

---

## 1. Submission requirements

**Official Stage-1 deliverables** (source: the official PUSHPAK document, `C:\Users\vinit\Downloads\Pushpak Security of drones .pdf`):
1. 6–8 page technical proposal
2. software architecture
3. working proof-of-concept simulation
4. source code
5. installation instructions
6. demonstration video

- **Deadline:** 27 Sep 2026.
- **Submission:** by email to `pushpak_gc2026@aero.iitb.ac.in` (from the official document; re-check before sending).
- **Evaluation weights:** detection accuracy 20%, false positive rate 20%, distance covered 10%, detection latency 10%, attack-vector coverage 15%, computational efficiency 10%, ease of integration 5%, documentation & validation 5%, future deployment potential 5%.

**Status of the deliverables today:**

| # | Deliverable | Status | Where |
|---|---|---|---|
| 1 | 6–8 page technical proposal | **MISSING**. `D:\DRONEIDS_TESTING\Dry_Run.pdf` is a dry-run instruction transcript, not a proposal; `docs/project/TECHNICAL_PROPOSAL.md` is stale | to be written from this pack |
| 2 | Software architecture | implemented; **diagram to be produced** | §6, `pkg/FINAL_ARCHITECTURE_DESCRIPTION.md` |
| 3 | Working PoC simulation | LIVE SITL VALIDATED | §18 |
| 4 | Source code | complete; zip must be cleaned | `pkg/FINAL_INTEGRATION_REPORT.md` §7 |
| 5 | Installation instructions | working scripts exist; docs contradict each other | §19 |
| 6 | Demonstration video | draft recordings exist (`Dry_Run_v1/v2.mp4`) | `pkg/FINAL_DEMO_SUMMARY.md` |

Full mapping: `pkg/OBJECTIVE2_REQUIREMENT_MAPPING.csv`.

**Template note:**
- The provided `Report Template - Grand challenge 3.pdf` is written for **Objective 1 (drone forensics)**.
- Its structure can be adapted: team table, executive summary, problem understanding, proposed architecture, analysis/reporting, development plan, validation with a TC table.
- Test-case rows for the adapted TC table are ready in `pkg/FINAL_TEST_CASE_MATRIX.csv` (TC-01…TC-09).

## 2. Team / submission placeholders (to be filled by the team; nothing here is invented)

| Field | Value |
|---|---|
| Team name | `[TEAM NAME]` |
| Institution / organisation | `[INSTITUTION]` |
| Team lead + contact | `[NAME, EMAIL, PHONE]` |
| Members | `[NAMES / ROLES]` |
| Objective | GC3 Objective 2: Drone IDS |
| Project name | AERO-SHIELD (`config/default.yaml` system.name) |
| Software version | config 0.1.0; API app 1.0.0 |
| Source-code link / zip name | `[LINK]` |
| Video link | `[LINK]` |
| Date | `[DATE]` |

## 3. Executive summary facts (safe, scoped)

- AERO-SHIELD is a **ground-based, passive, rule-based MAVLink intrusion detection system**:
  - 14 detection rules at four levels (L0 sanity, L1 communication, L2 cyber-physical consistency, L3 mission/intent);
  - risk fusion into a 0–100 score with explainable, classified alerts;
  - a REST API and an operator dashboard.
- It needs **no flight-controller changes**. It taps the vehicle downlink through a MAVLink router, next to an unmodified GCS (Mission Planner).
- **Benchmark V3** (15 attack scenarios / 16 variants, 25 attack records, all 14 rules): TP 29, FN 0, FP 0, TN 14. Recall and precision 100% **on the synthetic benchmark**.
- **Live ArduCopter SITL:**
  - 15.5 km / 3.24 h monitored with Mission Planner;
  - a controlled parameter-tamper attack was detected **3.7 ms** after the malicious write, with recovery to LOW risk in 17.6 s.
- **Efficiency:** ~1.2% of one CPU core and < 90 MB RAM at the live telemetry rate; 5,000 events/s sustained in a 60 s in-memory test with no drops.
- **Honest scope:**
  - SITL only; ground laptop only;
  - one deliberate live attack (parameter integrity);
  - other attack classes benchmark-validated only;
  - firmware image attestation and secure alert transport are future work;
  - live false alarms: 2 suspected (R009), plus 11 operator-triggered R006.

## 4. Problem facts

- The official requirement is a Drone IDS for real-time detection and monitoring of cyber threats to UAVs. It must address communication, navigation, firmware and control attacks with high accuracy, low latency and minimal resource overhead. It must be interoperable, monitor continuously, and provide event logging, attack classification, secure alerts and reporting.
- The representative attacks are GPS spoofing, MAVLink communication anomalies, command injection, telemetry manipulation, denial of service and firmware integrity violations. (Paraphrase; MASTER §2.)
- MAVLink v1/v2 as used here is unauthenticated by default (MAVLink signing is not used in this setup). The vehicle trusts GCS commands and parameters.

Surfaces addressed:

| Surface | Rules |
|---|---|
| Communication | R004, R005, R010, R012 |
| Navigation | R001–R003, R009, R011 |
| Telemetry plausibility | R007, R011 |
| Control / commands | R006, R008 |
| Mission / intent | R013 |
| Integrity | R014, parameter level only |

## 5. Threat model

- **Assets:** vehicle control (modes, commands), navigation integrity (GPS, position), telemetry integrity, safety configuration (critical parameters), link availability.
- **Adversary positions considered:**
  - a rogue MAVLink node or GCS on the link (injects messages or commands, spoofs sysid);
  - a GPS spoofer (falsified position);
  - a telemetry manipulator (falsified values);
  - a flooder or jammer (DoS, silence);
  - a configuration tamperer (PARAM_SET of safety parameters).
- **Out of scope / not modelled:**
  - RF-layer attacks;
  - firmware image replacement;
  - physical capture;
  - insider with valid signing keys;
  - multi-vehicle swarms;
  - evasive / low-and-slow variants.
- **Assumptions:**
  - the IDS host is trusted;
  - the vehicle is sysid 1;
  - the IDS sees the vehicle downlink (not the uplink);
  - the IDS is started before the GCS parameter download.

Mapping of the six official classes to rules, scenarios and evidence: §10 and `pkg/FINAL_ATTACK_VECTOR_MATRIX.csv`.

## 6. Architecture (current, IMPLEMENTED)

```
ArduCopter SITL (TCP 5760) → mavlink_router ─┬─◄► Mission Planner (UDP 14551, bidirectional)
                                             └─► IDS UDP 14552 (downlink only)
IDS: MAVLinkListener → UAVEvent → IDSService → IDSEngine
     [Normalizer/FeatureExtractor → L0 → L1 → L2 → L3 → RiskFusionEngine → AlertGenerator]
     → FastAPI :5000 → Streamlit dashboard :8501 ; JSONL logs per run
```

- Ground-based passive monitor. It never transmits to the vehicle.
- Legacy "Path B" modules exist but are not executed.
- No L4, no ML in the runtime path.

**FUTURE / DESIGN ONLY:**
- onboard / companion-computer or hybrid deployment;
- uplink mirroring;
- TLS/auth + signed alerts + MAVLink signing;
- firmware attestation;
- multi-UAV; PX4;
- response actions.

Details: `pkg/FINAL_ARCHITECTURE_DESCRIPTION.md`.

## 7. Detection methodology

**Levels:**
- **L0 sanity:** physically impossible position speed, velocity or vertical speed; out-of-range battery or altitude.
- **L1 communication:** unknown sysid/compid; message rate; timestamp regression; silent-link gap.
- **L2 cyber-physical consistency (R009):** GPS vs attitude, GPS vs velocity, GPS altitude vs baro, IMU rate magnitude, velocity magnitude. Also GPS fix and satellite checks (R011).
- **L3 mission / intent:**
  - suspicious mode changes (map + FlightStateMachine + counter);
  - configuration commands;
  - deviation > 50 m from the uploaded plan (point-to-segment, episode gating);
  - critical-parameter change against the first-seen baseline.

**Fusion:**
- Risk += category points × confidence. Points: communication 70, navigation 95, command 95, telemetry 60, mission 80, integrity 85, cyber_physical 85. Capped at 100.
- Per-category time decay.
- Levels: LOW ≤ 30, ELEVATED ≤ 60, HIGH ≤ 80, CRITICAL > 80.
- An alert is emitted when risk ≥ 15. Same-rule suppression is 2 s.

**Alert contents:** rule, category (attack classification), severity (risk band), confidence, detector, flight phase, indicators, recommended action. Logged to JSONL.

**Deterministic:** the same input gives the same alerts (verified by benchmark re-runs).

Sources: `src/detection/specs.py`, `config/default.yaml`, `src/fusion/risk_fusion.py`, `src/engine.py`.

## 8. R001–R014 rule summary

| Rule | Name | Lvl | Category | Threshold | Bench TP | Live | Status |
|---|---|---|---|---|---|---|---|
| R001 | impossible_position | L0 | NAV | pos. speed > 25 m/s | 4 | – | BENCH |
| R002 | impossible_velocity | L0 | NAV | \|v\| > 25 m/s (phase caps) | 1 | – | BENCH |
| R003 | impossible_altitude | L0 | NAV | \|vz\| > 10 m/s | 1 | 4 genuine free-fall | BENCH + LIVE OBSERVED |
| R004 | unknown_system | L1 | COMM | sysid ∉ {1}; compid ∉ {1,200} | 2 | 11 incidental (foreign node) | BENCH + LIVE OBSERVED |
| R005 | message_rate_anomaly | L1 | COMM | > 100 msg/s | 1 | – | BENCH |
| R006 | unexpected_mode_change | L3 | CMD | suspicious map; FSM; counter > 3 | 3 | 11 operator + 11 test-induced | BENCH + LIVE OBSERVED |
| R007 | low_battery | L0 | TEL | < 10 V or > 16 V | 2 | – | BENCH |
| R008 | command_outside_mission | L3 | CMD | cmd ∈ {178–180, 201–211} | 2 | – | BENCH |
| R009 | gps_imu_disagreement | L2 | NAV | 5 sub-checks (5 / 10 m/s; 300 m; 50 deg/s; 30 m/s) | 4 | 2 suspected FP | BENCH + LIVE OBSERVED |
| R010 | timestamp_inconsistency | L1 | COMM | any regression | 1 | 0 (fixed stack) | BENCH |
| R011 | sensor_range_violation | L0/L2 | TEL | alt > 10 km; fix < 3; sats < 6 | 1 | – | BENCH |
| R012 | telemetry_gap | L1 | COMM | gap > 1 s, silent link | 2 | 0 | BENCH |
| R013 | mission_deviation | L3 | MIS | > 50 m from plan | 4 | 0 in 15.5 km | BENCH |
| R014 | parameter_change | L3 | INT | critical param ≠ baseline | 1 | controlled attack, 3.7 ms | BENCH + LIVE VALIDATED |

Full detail: `pkg/FINAL_RULE_CATALOGUE.md`.

## 9. Data sources and features

- **Input:** MAVLink messages emitted by the vehicle.
  - Converted to events: HEARTBEAT, GLOBAL_POSITION_INT, ATTITUDE, GPS_RAW_INT, SYS_STATUS, VFR_HUD, COMMAND_ACK, COMMAND_LONG, MISSION_CURRENT, MISSION_ITEM_INT, STATUSTEXT, PARAM_VALUE.
  - Cached: SCALED_PRESSURE, HOME_POSITION.
- **Stream rates:** 5 Hz position/GPS/VFR/attitude; 2 Hz SYS_STATUS; 1 Hz mission; 0.2 Hz home. Live ≈ 17.6 events/s.
- **Features:** position speed (haversine/dt), horizontal / vertical / total speed, distance from previous, message rate, flight-state phase, mode-change count, parameter baseline, mission deviation, telemetry gap.
- **Timestamps:** receive time from a non-decreasing wall clock.
- **Not available:** raw onboard sensors, uplink commands.
- **Dataset:** deterministic synthetic benchmark + UDP loopback + 210,265 live SITL events. No real-drone data in the frozen evidence. No ML.

Details: `pkg/FINAL_DATA_FEATURE_REPORT.md`.

## 10. Attack-vector coverage

| Official class | Rules | Benchmark | Live SITL | Status |
|---|---|---|---|---|
| GPS spoofing | R001, R009, R013 (+R002, R011) | A01, B01, H01, I01, all detected | none | BENCHMARK only |
| MAVLink comm anomalies | R004, R005, R010, R012 | D01, L01, M01, G01, all detected | incidental R004 on a real foreign node | BENCHMARK + incidental |
| Command injection | R006, R008 | C01 (incl. real UDP loopback), F01 | R006 on operator commands (not attacks) | BENCHMARK |
| Telemetry manipulation | R007, R011, R002, R003 | E01, N01, J01, K01 | R003 on a genuine free fall (not manipulation) | BENCHMARK |
| Denial of service | R005, R012 | L01, G01 | none | BENCHMARK |
| Firmware integrity | R014 | O01 | **controlled parameter tamper detected, 3.7 ms** | **parameter integrity only**: BENCH + LIVE; **firmware image attestation NOT IMPLEMENTED** |

Coverage at benchmark level: 6 of 6 classes mapped and detected. Live deliberate: 1 of 6 (parameter integrity).

## 11. Benchmark results (canonical V3, BENCHMARK SCOPE)

| Item | Value |
|---|---|
| Records | 30 (1 protocol + 25 detection + 1 benign + 3 sustained) |
| Attack scenarios | 15 distinct IDs (ACT-A01…O01); 16 variants (ACT-C01 also over real UDP MAVLink loopback) |
| Re-runs | 9 records (A01–I01) |
| TP / FP / FN / TN | 29 / 0 / 0 / 14 (unique TP 18) |
| Precision / Recall / F1 / Accuracy | 100% / 100% / 100% / 100% (43/43) |
| Benchmark FPR | 0% (0/14) on **one 60-event / 2.95 s benign stream**, not a production FPR |
| Latency (event time, virtual clock) | median 0.3 ms; R005 149 ms; R009 up to 50.3 ms; R012 ≈ 1.80 s; R013 ≈ 8.30 s |
| Engine processing | p95 0.16–0.65 ms per scenario |
| Sustained (short runs) | 1,679 / 2,332 / 115,448 events/s, 0 dropped |

Per-rule table: `pkg/FINAL_BENCHMARK_REPORT.md` §4.

## 12. Live SITL results

- ArduCopter V4.8.0-dev SITL + Mission Planner 1.3.83.
- Six finalized fixed-stack runs:
  - **11,652 s (3.24 h)**, **210,265 events**, **15,516 m**;
  - 0 dropped in the longest run's final counters (75,947 events, 0 errors).
- **Deliberate live attack: R014.**
  - PARAM_SET FENCE_ENABLE 0→1 via the router (real SITL).
  - Alert at **3.7 ms**; API **22.1 ms**.
  - Risk 0 → **80.8** HIGH.
  - Restore silent. **LOW at 17.6 s**, **0.0 at 22.6 s**.
- **Live alert composition (40):**
  - 1 R014 controlled;
  - 22 test-induced (R004/R006, foreign MAVProxy node);
  - 11 R006 operator mode commands;
  - 4 R003 genuine free fall;
  - 2 R009 suspected FP.
- **Live FP:** 2 suspected security FP → **0.62/h, 0.13/km**. 13 (incl. operator R006) → 4.0/h, 0.84/km.
- **Clean baseline:** 252 s hover, 0 alerts, risk 0.0.

Details: `pkg/FINAL_LIVE_VALIDATION_REPORT.md`.

## 13. Distance

- **Definition** (project; the official one is undefined): distance flown by the monitored vehicle while the IDS was continuously operating.
- **Computation:** haversine over GLOBAL_POSITION_INT. No discontinuities.
- **Result:** **15,516 m** (15,515 m armed) over 3.24 h.
  - Flights: 11,167 m (4,280 s), 3,987 m (2,357 s), 360 m (1,651 s).
- **Scope:** SITL distance, not physical. No attacks were injected along the flights.

Details: `pkg/FINAL_DISTANCE_REPORT.md`.

## 14. Latency (three layers, never merged)

| Layer | Value | Scope |
|---|---|---|
| Live wall clock (SITL, R014) | 3.5 ms to IDS event; **3.7 ms to alert**; 22.1 ms API-visible | 1 frozen controlled trial |
| Benchmark detection latency | median 0.3 ms (event time, virtual clock); accumulating rules 149 ms / 1.80 s / 8.30 s | synthetic |
| Engine processing per event | p95 0.16–0.65 ms (benchmark); p95 ≤ 0.059 ms (stress) | compute only |

## 15. Computational efficiency

- **Live (630.3 s, 17.6 events/s, vehicle landed; same stream rate as flight):**
  - IDS **1.15%** of one core mean (15.6% max);
  - RSS **89.2 / 89.8 MB**;
  - 0 drops / errors at 64 samples.
- **Stress (60 s, in-memory, synthetic):**
  - 1,000 and 5,000 events/s, 100% processed, 0 drops / errors;
  - consumer CPU 11.7% / 43.0% (service path), 5.4% / 16.4% (engine path);
  - p95 ≤ 0.059 ms.
- **Platform:** i5-12450H laptop, WSL2. No GPU. **No embedded measurement.**

Details: `pkg/FINAL_PERFORMANCE_REPORT.md`.

## 16. Integration

- Passive router tap. Standard MAVLink v2. No flight-controller change.
- The IDS needs one UDP port. Mission Planner remains the GCS.
- REST API (14 `/api/ids/*` routes + `/health`) and dashboard.
- Configurable endpoints (environment variables).
- Vehicle-specific parts: ArduCopter mode map, R014 parameter names, sysid whitelist.

Details: `pkg/FINAL_INTEGRATION_REPORT.md`.

## 17. Validation and tests

- **pytest:** 392 passed, 5 skipped (need external DataFlash sample logs), 20 modules. Targeted runs: 43 / 30 / 23 passed.
- **Benchmark SHA** unchanged before and after the tests.
- **Test cases TC-01…TC-09** (benchmark GPS / comm+DoS / command / telemetry / benign; live R014; live monitoring; efficiency; regression): `pkg/FINAL_TEST_CASE_MATRIX.csv`.
- **Ground truth:**
  - benchmark: declared independently of the detector;
  - live: vehicle COMMAND_ACK / STATUSTEXT + client timing record.

Details: `pkg/FINAL_VALIDATION_REPORT.md`.

## 18. Proof of concept

**Running PoC:** SITL → router → IDS → API → dashboard, with Mission Planner. Started by the `portable/START_*.sh` scripts.

**Demonstration sequence:**
1. clean baseline (secure, risk 0);
2. arm/takeoff via Mission Planner;
3. controlled PARAM_SET via the validated client script;
4. R014 alert + incident details;
5. risk decay to LOW.

**Recordings:**
- `Dry_Run_v2.mp4` (177.5 s): complete baseline → attack → alert → acknowledge → recovery.
- `Dry_Run_v1.mp4` (165.4 s): additionally shows that FENCE_ENABLE = 1 at 100 m caused a fence breach → RTL → R006, risk 99.9 CRITICAL. **Not frozen**; values visible only in frames.

Details: `pkg/FINAL_DEMO_SUMMARY.md`.

## 19. Installation facts

- **Platform:** Windows 10/11 + WSL2 Ubuntu 22.04. Python 3.11. ArduPilot SITL build prerequisites. Mission Planner on Windows.
- **Setup:** `portable/RESTORE_AERO_SHIELD.sh` creates `.venv` from `requirements.txt` (20 packages) and restores the AERO_SHIELD SITL home location.
- **Start order:**
  1. `START_SITL.sh`
  2. `START_ROUTER.sh`
  3. (wait for GPS fix ≥ 3) `START_IDS.sh`
  4. `START_DASHBOARD.sh`
  5. Mission Planner UDP 14551
- **Addresses:** dashboard `http://localhost:8501`; API `http://localhost:5000/docs`.
- **Tests:** `.venv/bin/python -m pytest tests/ -q` gives 392 passed, 5 skipped.
- **Warning:** README.md, setup.sh, start_all.sh, DEMO_RUNBOOK.md, LIVE_TEST_RESULTS.md and ARCHITECTURE.md are stale. List in `pkg/FINAL_INTEGRATION_REPORT.md` §6.

## 20. Limitations (condensed; full list `pkg/FINAL_LIMITATIONS.md`)

- SITL only (no physical drone); ground laptop only (no onboard / embedded); ArduCopter only (no PX4); single UAV.
- One deliberate live attack (R014). GPS spoofing / DoS / telemetry / command injection are benchmark/replay only.
- Firmware image integrity not implemented (parameter integrity only; 4 of 6 critical-parameter names are not ArduCopter 4.8 parameters).
- No secure alert transport (no auth / TLS / signing; CORS *). Logs not tamper-evident, no rotation. Detection only, no response.
- Benchmark benign corpus 60 events. The 0% benchmark FPR is not a production FPR.
- Live: 2 suspected R009 FP; R006 flags operator mode changes (cumulative counter, strict FSM).
- The IDS is downlink-only.
- Benchmark latency is virtual-clock. Only one frozen live latency.
- Resource profile taken on the ground; stress test in-memory and synthetic.
- The map needs internet. WSL clock quirk.
- Stale docs in the repo. Minor inconsistencies inside the frozen evidence (§24).

## 21. Future deployment (DESIGN / FUTURE ONLY)

- Companion-computer or hybrid onboard/ground deployment, with ARM resource profiling.
- Uplink mirroring for direct command visibility.
- MAVLink 2 signing checks.
- TLS / auth API and signed alerts.
- Firmware attestation (AUTOPILOT_VERSION / hash / signed images).
- Corrected ArduCopter critical-parameter set.
- Live SITL campaigns for GPS spoofing (SIM_GPS_* injection), flood / link cut, foreign node, telemetry falsification.
- Larger labelled benign corpus (multi-hour SITL / real logs) for statistically meaningful FPR.
- R006 windowed counter and GCS-authorised command correlation; R009 deceleration tuning.
- Multi-UAV, PX4 support.
- Response integration with the GCS.
- Log rotation and integrity.

Each of these is a plan, not a result.

## 22. Exact numerical claims (with source)

| # | Claim | Value | Source artifact | Level |
|---|---|---|---|---|
| N01 | Benchmark SHA-256 | 009bb35afd3cc9f3f7f6c09292896f1f5a139145705f8c877e9c2cd17473b247 | raw/evidence_freeze.json; raw/benchmark_aggregates.json | VERIFIED |
| N02 | Benchmark records | 30 (1/25/1/3) | raw/benchmark_aggregates.json | BENCHMARK |
| N03 | Attack scenarios | 15 IDs / 16 variants | raw/benchmark_aggregates.json `unique_attack_scenarios` | BENCHMARK |
| N04 | Re-run records | 9 | raw/benchmark_aggregates.json | BENCHMARK |
| N05 | TP / FP / FN / TN | 29 / 0 / 0 / 14 | raw/benchmark_aggregates.json | BENCHMARK |
| N06 | Unique TP | 18 | derived from raw/BENCHMARK_SUMMARY.csv (first occurrences) | BENCHMARK |
| N07 | Precision / recall / accuracy | 1.0 / 1.0 / 1.0 (43/43) | raw/benchmark_aggregates.json | BENCHMARK |
| N08 | Benchmark FPR | 0.0 (0/14) | raw/benchmark_aggregates.json | BENCHMARK ONLY |
| N09 | Benign corpus | 60 events, 2.952 s, 11.4 m | raw/benchmark_aggregates.json `benign_records` | BENCHMARK |
| N10 | Benchmark latency median | 0.325 ms (25 records) | raw/benchmark_aggregates.json `official_latency_ms_detection` | BENCHMARK (virtual clock) |
| N11 | R005 / R012 / R013 latency | 149.009 ms / 1,800.976–1,801.287 ms / 8,299.713–8,300.692 ms | raw/BENCHMARK_PER_RULE.csv; raw/LATENCY_SUMMARY.csv | BENCHMARK |
| N12 | R009 latency | 1.143 / 26.267 / 50.334 ms (min/median/max) | raw/BENCHMARK_PER_RULE.csv | BENCHMARK |
| N13 | Engine p95 per scenario | 0.16–0.65 ms | raw/BENCHMARK_SUMMARY.csv `processing_p95_ms` (0.163–0.648) | BENCHMARK |
| N14 | Sustained throughput | 1,678.974 / 2,332.404 / 115,448.069 events/s | raw/RESOURCE_SUMMARY.csv | BENCHMARK (short runs) |
| N15 | Sustained p99 / max | ≤ 1.046 ms / 7.294 ms | raw/RESOURCE_SUMMARY.csv | BENCHMARK |
| N16 | Live R014 IDS event | 3.5 ms | raw/live_evidence/r014_evidence_run_1790358806.json (0.0535758 − 0.050097 s) | LIVE SITL |
| N17 | Live R014 alert | 3.7 ms | same, `attack_to_alert_created_ms` | LIVE SITL |
| N18 | Live R014 API-visible | 22.1 ms | same, `attack_to_api_visible_ms` | LIVE SITL |
| N19 | Live R014 risk | 80.8 HIGH (alert record 80.75) | same | LIVE SITL |
| N20 | Recovery | LOW at 17.6 s; 0.0 at 22.6 s | same, `risk_series_after_attack_s` | LIVE SITL |
| N21 | Live monitored duration | 11,652 s (3.24 h) | raw/DISTANCE_SUMMARY.csv (sum of 6 fixed runs) | LIVE SITL |
| N22 | Live events | 210,265 | raw/LIVE_RUN_SUMMARY.csv | LIVE SITL |
| N23 | Distance | 15,516 m (15,515 armed); flights 11,167 / 3,987 / 360 m | raw/DISTANCE_SUMMARY.csv | LIVE SITL |
| N24 | Longest run final counters | 75,947 events (75,940 emitted at capture), 0 dropped, 0 errors | raw/live_evidence/ids_final_status_run_1790366357.json | LIVE SITL |
| N25 | Live alerts | 40 = 1 + 22 + 11 + 4 + 2 | raw/LIVE_ALERTS.csv; raw/LIVE_RUN_SUMMARY.csv | LIVE SITL |
| N26 | Live suspected FP rate | 0.62/h; 0.13/km (2 R009) | raw/DISTANCE_SUMMARY.csv; MASTER §8 | LIVE SITL |
| N27 | Incl. operator R006 | 4.0/h; 0.84/km (13) | MASTER §8 | LIVE SITL |
| N28 | Clean hover baseline | 252 s, 0 alerts, risk 0.0 | raw/live_evidence/baseline_hover_run_1790358806.csv | LIVE SITL |
| N29 | Live CPU | 1.15% mean / 15.6% max of one core | raw/resource_live_1790369834.json | LIVE SITL (ground) |
| N30 | Live RSS | 89.2 mean / 89.8 max MB | raw/resource_live_1790369834.json | LIVE SITL (ground) |
| N31 | Live event rate | 17.6 events/s (11,102 events / 630.3 s) | raw/RESOURCE_SUMMARY.csv | LIVE SITL |
| N32 | Stress processed | 60,040 / 300,300 / 60,050 / 300,300 events, 100%, 0 dropped | raw/stress_inmemory_1790370892.json | IN-MEMORY |
| N33 | Stress consumer CPU | 11.7 / 43.0 / 5.4 / 16.4 % | raw/RESOURCE_SUMMARY.csv | IN-MEMORY |
| N34 | Stress p95 | 0.052 / 0.040 / 0.059 / 0.035 ms | raw/RESOURCE_SUMMARY.csv | IN-MEMORY |
| N35 | Stress backlog max | 10 / 156 / 0 / 0 | raw/RESOURCE_SUMMARY.csv | IN-MEMORY |
| N36 | Tests | 392 passed, 5 skipped; 43 / 30 / 23 targeted | raw/pytest_final_20260926.txt | VERIFIED |
| N37 | Rules | 14 (R001–R014), 4 levels | src/detection/specs.py | IMPLEMENTED |
| N38 | Fusion alert threshold / levels | 15; LOW 0–30, ELEVATED 31–60, HIGH 61–80, CRITICAL 81–100 | config/default.yaml | IMPLEMENTED |
| N39 | Source size | 68 Python files, 14,827 lines in src/; 20 test modules | package build count | IMPLEMENTED |
| N40 | Dependencies | 20 packages | requirements.txt | IMPLEMENTED |

Non-frozen supplementary numbers may be used only if labelled "demo run, not frozen":
- R014 repeats: alert 13.1 / 3.0 / 4.1 ms; API 22.6 / 23.6 / 23.1 ms.
- v1 cascade: peak 99.9 CRITICAL.

Sources: `pkg/supplementary_nonfrozen/`, video frames.

## 23. Prohibited claims

Do **not** write any of these, in any wording:
1. Production-ready, field-ready, deployment-ready or "operational" IDS.
2. Validated on a physical / real drone, in flight tests, or on real flight data.
3. Onboard, companion-computer, embedded, Raspberry Pi or Jetson performance.
4. PX4 support or validation; multi-drone / swarm support.
5. **Firmware integrity verification / firmware tamper detection / secure boot**. Only "parameter integrity".
6. **0% false-positive rate** as an operational or production figure; "no false alarms".
7. Live detection of GPS spoofing, DoS, telemetry manipulation or command injection.
8. Secure / authenticated / encrypted alerts or API.
9. Benchmark 0.0 ms (or "0 ms latency" as shown on the dashboard card) as wall-clock or real-time detection latency.
10. "100% detection" without "on the synthetic benchmark".
11. "25 unique attack scenarios"; "16 different attacks" (say 15 scenarios / 16 variants).
12. Stale numbers:
    - throughput **3,306 / 3,307 / 3,626 / 76,373 events/s** or "> 76,000 events/s";
    - **R014 50.0 ms**; **ACT-B01 43.7 ms**; **R013 4,145.7 ms / 8,298.4 ms**;
    - **~50 MB / < 5% CPU**; "max < 16 ms";
    - **335+ / 335 / 356 tests**; "75 tests";
    - "SITL not installed"; "listener untested with real packets"; "Mission Planner not integrated"; "Windows-only validation".
13. "Stress test detected attacks" (the R001/R009 in stress are artefacts).
14. Calling operator-generated R006 alerts "attacks", or the genuine R003 free fall an "attack".
15. Distance as physical or field distance, or "attacks detected over 15.5 km".
16. ML / AI-based detection (the system is rule-based).
17. Response / prevention / blocking capability.
18. Tamper-proof or signed logs.
19. "All six attack classes validated live."
20. Any number not in §22.

## 24. Evidence references

**Frozen evidence (`reports/raw/`, copied to `pkg/evidence/raw/`):**
- `MASTER_RAW_EVIDENCE.md`
- `RULE_CATALOGUE.csv`, `ATTACK_VECTOR_MATRIX.csv`
- `BENCHMARK_SUMMARY.csv`, `BENCHMARK_PER_RULE.csv`, `benchmark_aggregates.json`
- `LIVE_RUN_SUMMARY.csv`, `LIVE_ALERTS.csv`, `DISTANCE_SUMMARY.csv`
- `LATENCY_SUMMARY.csv`, `RESOURCE_SUMMARY.csv`
- `VALIDATION_TESTS.csv`, `EVIDENCE_INDEX.csv`
- `evidence_freeze.json`
- `pytest_final_20260926.txt`, `pytest_quick_20260926.txt` (superseded)
- `resource_live_1790369834.json`, `resource_live_1790369050.json`
- `stress_inmemory_1790370892.json`
- `live_evidence/r014_evidence_run_1790358806.json`, `r014_phase_run_1790358806.csv`, `baseline_hover_run_1790358806.csv`, `ids_final_status_run_1790366357.json`
- `tools/build_raw_evidence.py`, `measure_live_resources.py`, `stress_inmemory.py`

**Canonical benchmark:** `runs/benchmark/v3/BENCH-V3-FULL.jsonl`. Not copied because of its size; referenced by SHA.

**Live logs:** `runs/run_<epoch>/events.jsonl`, `alerts.jsonl`. Referenced, not copied.

**Source:** `src/detection/specs.py` (rule registry), `config/default.yaml`, `src/engine.py`, `src/detectors/level0..3/`, `src/fusion/risk_fusion.py`, `src/alerting/alert_generator.py`, `src/ingestion/mavlink_listener.py`, `src/features/extractor.py`, `src/core/ids_service.py`, `src/api/routes.py`, `src/main.py`, `src/dashboard/app.py`, `scripts/mavlink_router.py`, `src/benchmark/v3/`, `src/harness/`.

**Supplementary (non-frozen) in `pkg/supplementary_nonfrozen/`:**
- R014 dry-run / demo JSON from `/tmp/aero-restore/`
- video contact sheets

**Inconsistencies found inside frozen evidence (reported, not repaired):**
1. `EVIDENCE_INDEX.csv` "15515 m over 10220 s" vs 11,652 s.
2. R011 category NAVIGATION (RULE_CATALOGUE.csv, MASTER §4) vs emitted TELEMETRY.
3. MASTER §4 "Every rule except R010 … has benchmark evidence" (R010 does; it lacks only a threshold).
4. MASTER §7 "16 unique attack scenarios" = 15 IDs + 1 loopback variant.
5. Benchmark scenario labels ACT-N01 = NAVIGATION and ACT-O01 = COMMAND vs emitted categories TELEMETRY / INTEGRITY.
6. Benchmark `software_revision 14a4178fea8947af` predates later listener and dashboard fixes (detector semantics were not changed).
