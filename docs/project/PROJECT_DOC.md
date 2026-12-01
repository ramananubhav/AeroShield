# AERO-SHIELD — Project Documentation
## PUSHPAK Grand Challenge 2026 — Challenge 3: Security of Drones
### Working Dir: D:\DroneIDS\aero-shield
### Deadline: September 27, 2026 (Stage 1)
### Team: Vinit (mtcs25018, NFSU Gandhinagar)

> *"Detect. Explain. Defend."*

---

## 1. PROJECT OVERVIEW

AERO-SHIELD is a real-time cyber-physical Intrusion Detection System (IDS) for UAVs.
It monitors MAVLink telemetry, detects anomalies across 4 analysis levels, fuses them
into risk scores, and produces explainable security alerts with evidence citations.

**Competition Context:**
- PUSHPAK Grand Challenge 2026, Stage 1 deadline: Sep 27, 2026
- Challenge 3: Security of Drones — Drone IDS or Forensics Toolkit
- Submission: 6-8 page technical proposal + working PoC + demo video + source code
- Prize pool: ~75 LAKH across 3 challenges
- Mentors: Prof. Arnab Maity (IIT Bombay), Dr. Faruk Kazi (ICS-CERT, 80 CVEs)

**Our Target:**
- Parse DHS forensic ArduPilot logs (30+ drone flights)
- Detect 4+ attack types with >=90% accuracy, <=1% FPR
- Produce explainable alerts
- Output benchmark metrics
- Demo video + technical proposal + GitHub submission

---

## 2. WHAT WORKS RIGHT NOW (Verified Sep 15, 2026)

### 2.1 Test Suite

335 tests pass (336 total, 1 streamlit-import test skipped — streamlit not installed in venv).

### 2.2 DEMO RUNS SUCCESSFULLY

```batch
D:\DroneIDS\aero-shield> venv\Scripts\python.exe main.py demo
```

### 2.3 ArduPilot DHS Log Parser — FULLY WORKING

Parses all 26 DHS .bin files successfully. Total: 71,100 events across 26 logs.

### 2.4 Detection Pipeline — 4 Levels, 14 Rules (R001-R014)

| Level | File | Rules | Purpose |
|-------|------|-------|---------|
| L0 Sanity | src/detectors/level0/sanity.py | R001, R002, R003, R007, R011 | Impossible values |
| L1 Communication | src/detectors/level1/communication.py | R004, R005, R010, R012 | Unknown systems, rate, timestamps, gaps |
| L2 Cyber-Physical | src/detectors/level2/cyber_physical.py | R009, R011 | GPS/IMU disagreement |
| L3 Mission | src/detectors/level3/mission.py | R006, R008, R013, R014 | Mode changes, commands, mission deviation, param integrity |

### 2.5 Benchmark V3 — AUTHORITATIVE (15 scenarios, TP=29, FP=0, FN=0)

Authoritative benchmark: `runs/benchmark/v3/BENCH-V3-FULL.jsonl`
Report: `docs/project/BENCHMARK_REPORT_V3.md`

15 attack scenarios (ACT-A01 through ACT-O01) covering all 14 rules.
1 benign FP validation (60 events, 2.952s, 0 alerts, FPR=0.0%).
3 sustained throughput runs. 1 active MAVLink loopback sample (ACT-C01).

Overall: TP=29, FP=0, FN=0, TN=14, Precision=100%, Recall=100%, F1=100%, FPR=0.0%.

**Attack-vector coverage: 14/14 rules evaluated, all passing.**

### 2.6 Dashboard

Streamlit dashboard at `src/dashboard/app.py`:
- Page 1: Live Monitor (scenario replay with risk gauge, alert feed, flight map)
- Page 2: Benchmark Results (loads from V3 JSONL, shows per-scenario and per-rule metrics)

Note: Dashboard Live Monitor replays pre-defined scenarios. It is NOT connected to a live MAVLink source. For live MAVLink operation, use `main.py live -c udp:127.0.0.1:14550` (SITL not available on this host).

### 2.7 MAVLink Listener — Code Complete, Pending SITL Validation

`src/ingestion/mavlink_listener.py` is complete and structurally ready. Not yet validated with real MAVLink packets (no SITL on this host).

---

## 3. CRITICAL ISSUES RESOLVED

### 3.1 All 14 Rules Benchmark-Validated ✅

Step 10B added 6 scenarios (ACT-J01 through ACT-O01) covering R002, R003, R005, R010, R011, R014.
Combined with the original 9 scenarios, all 14 rules are now benchmark-evaluated with passing results.

### 3.2 R011 Collateral Eliminated ✅

ACT-N01 (SensorRangeViolation) now produces ONLY R011 — no R001 or R009 collateral.

### 3.3 Duplicate Scenario Sources Consolidated ✅

`src/benchmark/v3/cases.py` is now the single authoritative source for Step-10B scenarios.
The benchmark runner imports ATTACK_CATEGORY_BY_ID from cases.py.

---

## 4. DOCUMENTATION FILES

| File | Purpose |
|------|---------|
| PROJECT_DOC.md | This file — full project documentation |
| BENCHMARK_REPORT_V3.md | Authoritative V3 benchmark report |
| BENCHMARK_REPORT.md | HISTORICAL V2 report (legacy, not current) |
| LIVE_TEST_RESULTS.md | Live pipeline validation results |
| SUBMISSION_CHECKLIST.md | Step-by-step submission checklist |
| DECISIONS.md | Decision log |
| IMPLEMENTATION_HISTORY.md | Implementation history (append-only) |
| AI_AGENT_PROMPTS.md | Prompts for delegating to AI coding agents |

---

## 5. RUN COMMANDS

```batch
REM Activate venv and run demo
cd D:\DroneIDS\aero-shield
call venv\Scripts\activate
python main.py demo

REM Run all tests (excludes streamlit import test if streamlit not installed)
pytest tests/ -q --ignore=tests/test_dashboard.py

REM Run benchmark (regenerates runs/benchmark/v3/BENCH-V3-FULL.jsonl)
python main.py benchmark

REM Parse a DHS log directly
python -c "from src.ingestion.ardupilot_parser import parse_dataflash_log; \
  r = parse_dataflash_log('../data/raw/ArduPilot_Drone/df058_ArduPilot_Drone/Mission_Planner_Logs/2018-06-05 16-58-30.bin'); \
  print(f'{len(r.events)} events, {r.firmware_version}')"

REM Live mode (needs MAVLink source — SITL not available on this host)
python main.py live --connection udp:127.0.0.1:14550

REM Launch dashboard
venv\Scripts\python.exe -m streamlit run src/dashboard/app.py --server.headless true --server.port 8501
```

---

## 6. LIVE VALIDATION STATUS

| Validation Type | Status |
|----------------|--------|
| Deterministic synthetic | ✅ VALIDATED (15 scenarios) |
| Active MAVLink loopback | ✅ VALIDATED (ACT-C01 sample) |
| Recorded real drone | ❌ NOT VALIDATED |
| SITL (ArduPilot/PX4) | ❌ NOT INSTALLED |
| Live real drone | ❌ NOT CONNECTED |

---

## 7. SUBMISSION STATUS

### Ready
- Source code (all detectors, engine, dashboard, parser, harness)
- Benchmark V3 (15 scenarios, 14/14 rules, TP=29, FP=0, FN=0)
- Demo (`main.py demo` works)
- DHS parser (26 logs, 71,100 events)
- Test suite (335 tests passing)

### Missing
- Technical proposal (6-8 pages PDF)
- Demo video (3-5 minutes)
- README.md with setup instructions
- GitHub repository
- SITL/real-drone validation

---

## 8. ATTACK COVERAGE MATRIX (V3)

| Scenario ID | Name | Category | Expected Rule | Status |
|-------------|------|----------|---------------|--------|
| ACT-A01 | GPS Position Anomaly | NAVIGATION | R001 | ✅ |
| ACT-B01 | GPS/Baro Inconsistency | NAVIGATION | R009 | ✅ |
| ACT-C01 | Mode Transition (LOITER→RTL) | COMMAND | R006 | ✅ |
| ACT-D01 | Unknown System Comm | COMMUNICATION | R004 | ✅ |
| ACT-E01 | Battery Anomaly | TELEMETRY | R007 | ✅ |
| ACT-F01 | Command Config Anomaly | COMMAND | R008 | ✅ |
| ACT-G01 | Telemetry Gap | COMMUNICATION | R012 | ✅ |
| ACT-H01 | Mission Deviation | MISSION | R013 | ✅ |
| ACT-I01 | Multi-Rule GPS Spoof | NAVIGATION | R001, R009, R013 | ✅ |
| ACT-J01 | Impossible Velocity | NAVIGATION | R002 | ✅ |
| ACT-K01 | Impossible Climb Rate | NAVIGATION | R003 | ✅ |
| ACT-L01 | Message Flood | COMMUNICATION | R005 | ✅ |
| ACT-M01 | Timestamp Regression | COMMUNICATION | R010 | ✅ |
| ACT-N01 | Sensor Range Violation | NAVIGATION | R011 | ✅ (no collateral) |
| ACT-O01 | Critical Parameter Change | COMMAND | R014 | ✅ |

---

## 9. FILES INVENTORY

Key source files:
```
aero-shield/
├── main.py                              — CLI entry: demo/benchmark/live/status
├── src/
│   ├── engine.py                        — IDSEngine: main IDS pipeline
│   ├── config.py                        — YAML config loader
│   ├── models/__init__.py               — UAVEvent, UAVState, SecurityAlert, DetectionResult
│   ├── detection/
│   │   ├── specs.py                     — AUTHORITATIVE rule registry (R001-R014)
│   │   └── rule_engine.py               — Path B legacy (R001-R005)
│   ├── detectors/
│   │   ├── level0/sanity.py             — R001,R002,R003,R007,R011
│   │   ├── level1/communication.py      — R004,R005,R010,R012
│   │   ├── level2/cyber_physical.py     — R009,R011
│   │   └── level3/mission.py            — R006,R008,R013,R014
│   ├── ingestion/
│   │   ├── ardupilot_parser.py          — DataFlash .bin → UAVEvent
│   │   └── mavlink_listener.py          — Live MAVLink → UAVEvent (pending SITL)
│   ├── features/extractor.py            — Normalizer + FeatureExtractor
│   ├── fusion/risk_fusion.py            — RiskFusionEngine
│   ├── alerting/alert_generator.py      — AlertGenerator + ForensicCapture
│   ├── dashboard/app.py                 — Streamlit dashboard
│   ├── api/routes.py                    — FastAPI routes
│   ├── core/ids_service.py              — IDSService wrapper
│   └── benchmark/
│       └── v3/
│           ├── cases.py                 — AUTHORITATIVE Step-10B scenarios
│           ├── runner.py                — Benchmark V3 runner
│           ├── metrics.py               — Metrics definitions
│           ├── manifest.py              — Schema + metadata
│           ├── association.py           — Alert-to-ground-truth association
│           ├── latency.py               — Latency computation
│           ├── distance.py              — Distance computation
│           └── stats.py                 — Processing statistics
├── harness/
│   ├── scenarios.py                     — Harness scenarios (16 total, includes ACT-J01..O01)
│   └── ground_truth.py                 — ActiveGroundTruth
└── tests/
    ├── test_step10b_scenarios.py        — Step-10B scenario tests (22 tests)
    ├── test_active_harness.py           — Active harness tests (30 tests)
    ├── test_benchmark_v3.py             — Benchmark V3 tests (23 tests)
    └── ...
```

---

*Document version: 2.0 — Sep 15, 2026*
*Status: STEP 10C COMPLETE — All 14 rules benchmarked, all tests passing*
