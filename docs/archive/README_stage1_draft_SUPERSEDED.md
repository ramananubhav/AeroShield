# AERO-SHIELD

**Cyber-Physical Real-Time Drone Intrusion Detection System**

PUSHPAK Grand Challenge 2026 — Grand Challenge 3 — Objective 2

---

## Problem Statement

Unmanned Aerial Vehicles (UAVs) are increasingly targeted by cyber-physical attacks that manipulate telemetry, spoof GPS coordinates, inject unauthorized commands, flood communication channels, and tamper with flight-critical parameters. A successful attack can compromise vehicle safety, violate restricted airspace, steal sensitive data, or cause physical damage. Existing drone security solutions either focus only on cyber-layer anomalies or only on physical-layer inconsistencies — rarely both, and rarely in real time.

AERO-SHIELD addresses this gap as a real-time intrusion detection system (IDS) for single-drone MAVLink-based platforms. It monitors every inbound telemetry message, evaluates it against 14 deterministic detection rules organized across 4 analysis levels, fuses the results into a risk score, and produces explainable security alerts with evidence citations — all with sub-millisecond per-event processing latency.

---

## Architecture

```
MAVLink Stream (UDP / .bin log / synthetic generator)
  │
  ▼
MAVLinkListener  ──►  UAVEvent (canonical event model)
  │
  ▼
IDSEngine
  │
  ├──► Normalizer / UAVState tracker
  │
  ├──► Level 0 — Sanity Detector   (R001, R002, R003, R007, R011)
  │       Impossible position, velocity, climb rate, battery, sensor range
  │
  ├──► Level 1 — Communication Detector  (R004, R005, R010, R012)
  │       Unknown systems, message flood, timestamp regression, telemetry gaps
  │
  ├──► Level 2 — Cyber-Physical Detector  (R009, R011)
  │       GPS/IMU disagreement, GPS vs baro altitude, IMU angular-rate spikes,
  │       velocity magnitude anomalies, GPS fix quality
  │
  ├──► Level 3 — Mission Detector  (R006, R008, R013, R014)
  │       Suspicious mode changes, configuration commands, mission deviation,
  │       critical parameter tampering
  │
  ├──► RiskFusionEngine  ──►  Risk score (0–100) + level (LOW/MEDIUM/HIGH/CRITICAL)
  │
  └──► AlertGenerator  ──►  SecurityAlert (with evidence citations, reason codes,
                                 supporting features, detection latency)
```

### Four Detection Levels

| Level | Name | Rules | Focus |
|-------|------|-------|-------|
| L0 | Sanity | R001, R002, R003, R007, R011 | Impossible values — physics-boundary checks on position, velocity, climb rate, battery, altitude |
| L1 | Communication | R004, R005, R010, R012 | Protocol anomalies — unknown systems, message floods, timestamp regression, telemetry gaps |
| L2 | Cyber-Physical | R009, R011 | Cross-modal consistency — GPS vs IMU, GPS vs baro altitude, IMU angular rates, GPS fix quality |
| L3 | Mission/Control | R006, R008, R013, R014 | Intent and command context — suspicious mode transitions, config commands, mission deviation, parameter tampering |

### Cyber-Physical Consistency

AERO-SHIELD cross-checks telemetry channels against each other rather than evaluating each in isolation. GPS-derived position is compared with IMU-derived motion; GPS altitude is compared with barometric altitude; reported velocity is compared with position-derived speed. Discrepancies across physically coupled channels indicate spoofing or sensor manipulation that single-channel checks would miss.

### Mission/Control Intent Monitoring

Beyond signal-level checks, AERO-SHIELD interprets commands and flight mode transitions against expected operational context. Unauthorized mode changes (e.g., AUTO → RTL mid-mission), configuration-setting commands, deviation from planned waypoints, and changes to flight-critical parameters (FENCE_ENABLE, RTL_ALT, FS_BATT_ENABLE, GPS_GLITCH_ENABLE, BARO_GLITCH_ENABLE, FIRMWARE_VERSION) are flagged with evidence.

---

## 14 Detection Rules (R001–R014)

| Rule | Name | Level | Category | What It Detects |
|------|------|-------|----------|-----------------|
| R001 | Impossible Position | L0 | NAVIGATION | Position jump exceeding 25 m/s between consecutive GPS fixes |
| R002 | Impossible Velocity | L0 | NAVIGATION | Reported speed exceeding 25 m/s |
| R003 | Impossible Climb Rate | L0 | NAVIGATION | Vertical speed exceeding 10 m/s |
| R004 | Unknown System | L1 | COMMUNICATION | Traffic from unrecognized system/component IDs |
| R005 | Message Flood | L1 | COMMUNICATION | Message rate exceeding 100 Hz in a 1-second window |
| R006 | Suspicious Mode Change | L3 | COMMAND | Unauthorized flight mode transitions (e.g., AUTO→RTL, LOITER→RTL) |
| R007 | Battery Anomaly | L0 | TELEMETRY | Voltage below 10V or above 16V (excluding sentinel "no data" 99.9V) |
| R008 | Config Command | L3 | COMMAND | Configuration-setting MAVLink commands (DO_SET_HOME, etc.) |
| R009 | GPS/IMU Disagreement | L2 | NAVIGATION | GPS vs IMU motion mismatch; GPS vs baro altitude discrepancy; IMU angular-rate spikes; velocity magnitude anomalies |
| R010 | Timestamp Regression | L1 | COMMUNICATION | Backward jump in message timestamp or MAVLink source clock (time_boot_ms) |
| R011 | Sensor Range Violation | L0/L2 | NAVIGATION/TELEMETRY | Altitude exceeding 10,000 m; poor GPS fix type; low satellite count |
| R012 | Telemetry Gap | L1 | COMMUNICATION | Silence exceeding 1.0 s on heartbeat/GPS/battery channels |
| R013 | Mission Deviation | L3 | MISSION | Position deviating more than 50 m from planned waypoint route |
| R014 | Critical Parameter Change | L3 | INTEGRITY | Change to FENCE_ENABLE, RTL_ALT, FS_BATT_ENABLE, GPS_GLITCH_ENABLE, BARO_GLITCH_ENABLE, or FIRMWARE_VERSION |

---

## Active/Live Processing Pipeline

AERO-SHIELD processes telemetry in a real-time streaming pipeline:

1. **Ingestion** — MAVLinkListener captures UDP MAVLink traffic (or events are replayed from .bin logs or synthetic generators). Each message is converted to a canonical `UAVEvent`.
2. **Normalization** — Events are normalized and state is updated (last position, velocity, attitude, battery, GPS quality, flight mode, known system IDs).
3. **Detection** — All 4 detector levels evaluate the event against their rules in a single pass.
4. **Fusion** — RiskFusionEngine consolidates detections into a 0–100 risk score with severity band.
5. **Alerting** — When risk warrants, AlertGenerator produces `SecurityAlert` objects with rule ID, category, confidence, reason codes, supporting features, evidence IDs, and detection latency.
6. **Output** — Alerts are delivered to callback, stored to JSONL, and/or surfaced on the dashboard.

The pipeline is deterministic: the same input events produce the same alerts every time.

---

## Supported Modes

| Mode | Command | Description |
|------|---------|-------------|
| Demo | `python main.py demo` | Runs 4 synthetic scenarios (normal flight, GPS spoof, command injection, MAVLink anomaly) with console output |
| Benchmark | `python main.py benchmark` | Runs the full V3 benchmark suite (15 scenarios, repeatability, benign FP, sustained throughput) |
| Live | `python main.py live -c <connection>` | Connects to a live MAVLink source (e.g., `udp:127.0.0.1:14550`) and monitors in real time |
| Replay | `python main.py replay <file.bin>` | Parses an ArduPilot DataFlash .bin file and feeds events through the IDS |
| Dashboard | `python main.py dashboard` | Launches the Streamlit dashboard ( Live Monitor + Benchmark Results pages) |
| Status | `python main.py status` | Prints system version, drone ID, and enabled detection levels |

---

## Benchmark Summary

### Canonical V3 Benchmark (authoritative)

- **Source:** `runs/benchmark/v3/BENCH-V3-FULL.jsonl`
- **Report:** `docs/project/BENCHMARK_REPORT_V3.md`
- **Software revision:** `14a4178fea8947af`
- **Configuration revision:** `9f06e059866f9e76`

### Scenarios

15 attack scenarios (ACT-A01 through ACT-O01) covering all 14 rules, plus 1 benign false-positive validation stream and 3 sustained throughput runs.

### Aggregate Results

| Metric | Detection (attack) | Benign (FP) |
|--------|--------------------|-------------|
| True Positives | 29 | 0 |
| False Positives | 0 | 0 |
| False Negatives | 0 | 0 |
| True Negatives | — | 14 |
| Precision | 100.0% | — |
| Recall | 100.0% | — |
| F1 Score | 100.0% | — |
| False Positive Rate | — | 0.0% |
| False Negative Rate | 0.0% | — |

### Attack-Vector Coverage (8 families)

| Vector | Category | Scenarios | Rules Exercised | Detected |
|--------|----------|-----------|-----------------|----------|
| Communication anomaly | COMMUNICATION | ACT-D01, ACT-G01, ACT-L01, ACT-M01 | R004, R012, R005, R010 | Yes |
| Navigation anomaly | NAVIGATION | ACT-A01, ACT-B01, ACT-I01, ACT-J01, ACT-K01, ACT-N01 | R001, R002, R003, R009, R011, R013 | Yes |
| Command/control anomaly | COMMAND | ACT-C01, ACT-F01, ACT-O01 | R006, R008, R014 | Yes |
| Telemetry manipulation | TELEMETRY | ACT-E01 | R007 | Yes |
| Mission deviation | MISSION | ACT-H01 | R013 | Yes |
| Battery system anomaly | TELEMETRY | ACT-E01 | R007 | Yes |
| Cyber-physical inconsistency | NAVIGATION | ACT-A01, ACT-B01, ACT-I01 | R001, R009, R013 | Yes |
| Configuration parameter anomaly | COMMAND | ACT-C01, ACT-F01, ACT-O01 | R006, R008, R014 | Yes |

### Detection Latency (injection_to_alert_ms)

- Min: 0.0 ms
- Median: 0.0 ms
- Max: 8298.4 ms (ACT-H01 R013 accumulation — expected for a deviation-threshold rule)

### Computational Efficiency (per-event processing)

- Average: 0.05–0.22 ms per event
- P95: < 0.65 ms
- Max: < 16 ms
- Sustained throughput: 3,306–76,373 events/sec (0 dropped events)

---

## Current Validation Status

### VALIDATED ✅

1. **Deterministic synthetic validation** — 15 attack scenarios (ACT-A01 through ACT-O01) plus 1 benign FP stream. All 14 rules evaluated. TP=29, FP=0, FN=0. Reproducible: repeated scenarios produce identical results.

2. **Active MAVLink loopback validation** — ACT-C01 (mode transition LOITER→RTL) validated over a real UDP socket pair on 127.0.0.1. R006 detected with TP=1, FP=0, FN=0.

3. **Dashboard** — 3/3 dashboard unit tests passing. Live Monitor page replays scenarios with real-time risk gauge, alert feed, rule triage, and GPS flight map. Benchmark Results page loads V3 JSONL and displays per-scenario metrics.

4. **DHS ArduPilot log parser** — Parses all 26 DHS .bin files successfully (71,100 events total).

5. **Deterministic replay** — Verified: same input events produce identical alerts.

### NOT YET VALIDATED ❌

- **SITL (ArduPilot/PX4 software-in-the-loop):** Not installed on this host. The MAVLink listener code is complete and structurally ready, but has not been validated with a live MAVLink source generated by SITL.
- **Real drone / live airborne telemetry:** No real drone or GCS connected. No real-world flight data has been processed end-to-end.
- **Field deployment:** No onboard/edge deployment measurement performed.

These are documented as future work. Synthetic and loopback numbers are NOT claimed as operational real-drone performance.

---

## Installation

### Prerequisites

- Python 3.11
- Windows 10/11 (primary development platform; cross-platform compatibility assumed)

### Setup

```bash
cd D:\DroneIDS\aero-shield

# Create and activate virtual environment
python -m venv venv
venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### Dependencies

See `requirements.txt`. Core dependencies include:

- **MAVLink:** pymavlink>=2.4.0
- **API:** fastapi>=0.104.0, uvicorn>=0.24.0, pydantic>=2.5.0, python-multipart>=0.0.6
- **Data:** PyYAML>=6.0.1, numpy>=1.24.0, pandas>=2.1.0, scikit-learn>=1.3.0
- **Dashboard:** streamlit>=1.28.0, folium>=0.20.0, streamlit-folium>=0.27.4, plotly>=5.18.0
- **Database:** sqlalchemy>=2.0.0, aiosqlite>=0.19.0
- **Utilities:** python-dotenv>=1.0.0, httpx>=0.25.0, websockets>=12.0
- **Testing:** pytest>=7.4.0, pytest-asyncio>=0.21.0

---

## Run Commands

All commands assume the virtual environment is activated (`venv\Scripts\activate`) and the working directory is `D:\DroneIDS\aero-shield`.

### Run the demo

```bash
python main.py demo
```

Runs 4 synthetic scenarios: normal flight, GPS spoofing (abrupt), command injection (mode change), and MAVLink anomaly. Console output shows alerts with rule IDs, descriptions, confidence, and indicators.

### Run the test suite

```bash
python -m pytest tests/ -q
```

Runs all tests. Expected: 335+ tests passing. (Streamlit import test may be skipped if streamlit is not installed in the active venv.)

Individual test files:
```bash
python -m pytest tests/test_dashboard.py -q
python -m pytest tests/test_step10b_scenarios.py -q
python -m pytest tests/test_benchmark_v3.py -q
```

### Launch the dashboard

```bash
python main.py dashboard
```

Opens the Streamlit dashboard in a browser. Two pages:
- **Live Monitor** — scenario replay with risk gauge, alert feed, rule triage, GPS flight map
- **Benchmark Results** — loads V3 JSONL, shows per-scenario and per-rule metrics

Alternatively, launch Streamlit directly:
```bash
python -m streamlit run src/dashboard/app.py --server.headless true --server.port 8501
```

### Run the benchmark

```bash
python main.py benchmark
```

Runs the full V3 benchmark suite. Regenerates `runs/benchmark/v3/BENCH-V3-FULL.jsonl` with 30 records: 1 protocol header, 15 detection scenarios (9 nominal + 6 Step-10B), 1 loopback sample, 1 benign FP, 3 sustained throughput, and 9 repeatability runs.

### Parse a DHS log

```bash
python -c "from src.ingestion.ardupilot_parser import parse_dataflash_log; \
  r = parse_dataflash_log('../data/raw/ArduPilot_Drone/df058_ArduPilot_Drone/Mission_Planner_Logs/2018-06-05 16-58-30.bin'); \
  print(f'{len(r.events)} events, firmware={r.firmware_version}')"
```

### Live mode (requires MAVLink source)

```bash
python main.py live --connection udp:127.0.0.1:14550
```

Requires a running MAVLink source (e.g., ArduPilot SITL). Not validated without SITL.

---

## Project Structure

```
aero-shield/
├── main.py                          CLI entry point (demo/benchmark/live/replay/dashboard/status)
├── requirements.txt                 Python dependencies
├── verify_v3.py                     V3 benchmark verification script
├── check_rule_ids.py                Rule ID consistency checker
├── check_records.py                 Benchmark record checker
├── update_scenarios.py              Scenario update helper
├── verify_scenarios.py              Scenario verification script
│
├── src/
│   ├── engine.py                    IDSEngine — main IDS pipeline orchestrator
│   ├── config.py                    YAML configuration loader
│   ├── models/__init__.py           UAVEvent, UAVState, SecurityAlert, DetectionResult (FROZEN)
│   │
│   ├── detection/
│   │   ├── specs.py                 AUTHORITATIVE rule registry R001–R014 (FROZEN)
│   │   └── rule_engine.py           Path B legacy rule engine (compatibility only)
│   │
│   ├── detectors/
│   │   ├── level0/sanity.py         L0: R001, R002, R003, R007, R011
│   │   ├── level1/communication.py  L1: R004, R005, R010, R012
│   │   ├── level2/cyber_physical.py L2: R009, R011
│   │   └── level3/mission.py        L3: R006, R008, R013, R014
│   │
│   ├── ingestion/
│   │   ├── ardupilot_parser.py      ArduPilot DataFlash .bin → UAVEvent
│   │   └── mavlink_listener.py      Live MAVLink UDP → UAVEvent (pending SITL validation)
│   │
│   ├── features/extractor.py        Normalizer + FeatureExtractor
│   ├── fusion/risk_fusion.py        RiskFusionEngine (0–100 risk score)
│   ├── alerting/
│   │   ├── alert_generator.py       AlertGenerator + ForensicCapture
│   │   └── forensic_capture.py      Forensic evidence capture
│   │
│   ├── scenarios/                   Scenario generators (S00–S11, benign + attack)
│   │   ├── benign_scenarios.py
│   │   ├── gps_spoofing.py
│   │   ├── command_injection.py
│   │   ├── communication.py
│   │   ├── telemetry.py
│   │   ├── denail_of_service.py
│   │   ├── integrity.py
│   │   └── mission_deviation.py
│   │
│   ├── benchmark/v3/                Benchmark V3 framework
│   │   ├── runner.py                BenchmarkV3Suite — main runner
│   │   ├── cases.py                 AUTHORITATIVE Step-10B scenario source
│   │   ├── manifest.py              Schema + metadata
│   │   ├── metrics.py               Confusion matrix + metrics
│   │   ├── association.py           Alert-to-ground-truth association
│   │   ├── latency.py               Latency computation
│   │   ├── distance.py              Distance computation
│   │   ├── stats.py                 Processing statistics
│   │   └── __init__.py
│   │
│   ├── api/
│   │   ├── routes.py                FastAPI REST routes
│   │   └── schemas.py               REST request schemas + UAVEvent adapter
│   │
│   ├── core/
│   │   └── ids_service.py           IDSService — API-facing wrapper around IDSEngine
│   │
│   ├── harness/
│   │   ├── harness.py               ActiveHarness — deterministic scenario runner
│   │   ├── scenarios.py             Harness scenario definitions
│   │   ├── flight.py                Drone flight model
│   │   └── ground_truth.py          ActiveGroundTruth
│   │
│   └── dashboard/
│       └── app.py                   Streamlit dashboard
│
├── tests/
│   ├── test_dashboard.py            Dashboard unit tests (3 tests)
│   ├── test_step10b_scenarios.py    Step-10B scenario tests (22 tests)
│   ├── test_benchmark_v3.py         Benchmark V3 tests (23 tests)
│   ├── test_active_harness.py       Active harness tests (30 tests)
│   ├── test_api_canonical.py        API canonicalization tests
│   ├── test_detector_evaluation.py  Detector evaluation tests
│   ├── test_rule_mapping.py         Rule mapping tests
│   ├── test_specs.py                Specs tests
│   ├── test_cyber_physical_merge.py Cyber-physical merge tests
│   ├── test_timing.py               Timing tests
│   └── test_live_ingestion.py       Live ingestion tests
│
├── docs/
│   ├── INDEX.md                     Documentation index
│   ├── ARCHITECTURE.md              Architecture documentation
│   ├── ROADMAP.md                   Future roadmap
│   ├── DATAFLASH_PARSER.md          DataFlash parser documentation
│   ├── FUSION_AND_CONFIG_FIXES.md  Fusion and config fix notes
│   ├── demo_script.md               Demo script notes
│   ├── SESSION_LOG.md               Session log
│   └── project/
│       ├── PROJECT_DOC.md           Full project documentation
│       ├── BENCHMARK_REPORT_V3.md   Authoritative V3 benchmark report
│       ├── BENCHMARK_REPORT.md      HISTORICAL V2 report (legacy — not current)
│       ├── LIVE_TEST_RESULTS.md     Live pipeline validation results
│       ├── SUBMISSION_CHECKLIST.md  Submission checklist
│       ├── DECISIONS.md             Decision log
│       ├── IMPLEMENTATION_HISTORY.md Implementation history
│       └── AI_AGENT_PROMPTS.md      AI agent delegation prompts
│
├── runs/
│   ├── alerts.jsonl                 Alert log
│   ├── benchmark/
│   │   ├── results.jsonl            HISTORICAL V2 results (legacy — not current)
│   │   └── v3/
│   │       ├── BENCH-V3-FULL.jsonl AUTHORITATIVE V3 benchmark results
│   │       └── BENCH-V3-RUN-*.jsonl Individual run records
│   └── test_run/                   Test run output
│
└── venv/                           Python virtual environment (not committed)
```

---

## Limitations

1. **Single-drone scope.** AERO-SHIELD is designed and validated for a single UAV. Multi-drone fleet monitoring is documented as future work.

2. **Synthetic and loopback validation only.** The IDS has been validated with deterministic synthetic scenarios and one active MAVLink loopback sample (ACT-C01 over UDP 127.0.0.1). SITL and real drone validation have NOT been performed. Synthetic/loopback results are not claimed as operational real-world performance.

3. **Benign FP corpus is small.** The false-positive validation used 60 benign events over 2.952 seconds. A longer benign corpus (multi-hour telemetry) is required for a statistically meaningful FPR estimate. The measured 0.0% FPR is reported honestly with this caveat.

4. **Windows-only validation.** All tests and runs were performed on Windows 10. Cross-platform compatibility (Linux companion computer) is assumed but not tested.

5. **No real drone telemetry.** Dashboard map coordinates use scenario-generated GPS values for demonstration. No real flight logs have been processed end-to-end through the live pipeline.

6. **CPU/memory measurement is best-effort.** `psutil` is not installed on this host. CPU% and resident-set-size are not measured precisely; the benchmark reports `cpu_seconds` (time.process_time) and `bytes_processed_peak` (tracemalloc) where available.

7. **Detection latency for accumulation rules.** R013 (mission deviation) requires sustained off-plan drift before firing. The measured 8298.4 ms latency for ACT-H01 reflects the time to accumulate 50 m of deviation at 6 m/s, not engine processing delay. Per-event engine processing remains under 1 ms throughout.

8. **MAVLink listener pending SITL.** The live MAVLink ingestion path (MAVLinkListener → UAVEvent → IDSEngine) is code-complete but has not been validated with a live MAVLink source.

---

## Future Deployment Direction

1. **SITL validation** — Install ArduPilot SITL, connect MAVLinkListener, validate live detection of all 14 rules with real MAVLink packets.

2. **Real drone validation** — Process real DHS forensic logs through the live pipeline end-to-end; validate detection on actual flight data.

3. **Multi-drone fleet monitoring** — Extend source identity tracking to support concurrent monitoring of multiple UAVs with per-drone risk scores and alert routing.

4. **Onboard/edge deployment** — Package the IDS for companion-computer deployment (e.g., Raspberry Pi, Jetson) with resource-constrained profiling and real-time scheduling guarantees.

5. **Extended benign corpus** — Build a multi-hour benign telemetry corpus for statistically meaningful FPR estimation.

6. **ML augmentation (optional)** — The architecture supports an optional ML pathway (IDSConfig.enable_ml); currently disabled. Any ML component would be additive to — not a replacement for — the deterministic rule-based core.

7. **Response integration** — Integrate alerts with GCS software and MAVLink command acknowledgment for automated countermeasures (geofence enforcement, safe-mode transition).

---

## Validation & Compliance

- All 14 detection rules (R001–R014) are benchmarked and passing.
- Benchmark V3 JSONL is reproducible and versioned (software_revision + configuration_revision).
- Frozen contracts (`CONTRACT.md`, `src/models/__init__.py`, `src/detection/specs.py`) are unchanged.
- No detection rules have been added, removed, or semantically modified since the validated benchmark.
- The deterministic replay property is verified: identical input produces identical output.

---

*Document version: 1.0 — Submission package*
*Status: STAGE 1 SUBMISSION READY (pending demo video + PDF proposal export)*
