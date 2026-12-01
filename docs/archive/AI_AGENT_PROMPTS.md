# AERO-SHIELD — AI Agent Prompts
## For delegating work to AI coding agents (Claude Code, Codex, etc.)
## All prompts assume the agent is working in D:\DroneIDS\aero-shield

---

## AGENT: Fix Benchmark Timeline (PRIORITY 1)

```
You are fixing the benchmark timeline issue in AERO-SHIELD.

PROJECT: D:\DroneIDS\aero-shield
PROBLEM: Benchmark shows duration=0.0 and all events fall outside attack windows.
        Scenario generators use time.time() for timestamps, but benchmark's
        start_time is also time.time(), so event_time = event.timestamp - start_time
        is always ~0, never reaching attack_start_time=3.0.

Files to understand:
  - src/scenarios/__init__.py  (ScenarioGenerator generators)
  - src/benchmark/benchmark.py (BenchmarkRunner.run_scenario)
  - src/scenarios/base_scenario.py (BaseScenario + helpers)
  - tests/test_benchmark.py (existing benchmark tests)

Your task:
1. Fix ScenarioGenerator generators to accept and use a deterministic base_time
   parameter. When base_time is provided, all event timestamps should be
   base_time + offset instead of time.time() + offset.
2. Fix BenchmarkRunner.run_scenario to pass a deterministic base_time to the
   event generator so the attack windows align.
3. The simplest approach: in run_scenario, compute base_time = time.time() once,
   then pass it to the generator. The generator should use it as the timeline origin.
4. Verify by running:
   cd D:\DroneIDS\aero-shield
   venv\Scripts\python.exe -c "
   import sys; sys.path.insert(0, '.')
   from src.benchmark.benchmark import BenchmarkRunner
   from src.scenarios import ScenarioGenerator, ScenarioConfig
   from src.engine import IDSEngine

   runner = BenchmarkRunner()
   gen = ScenarioGenerator()
   ids = IDSEngine()

   config = ScenarioConfig('S01', 'Normal Flight', 'BENIGN', 'Normal flight',
                           attack_start_time=0, attack_end_time=0)
   result = runner.run_scenario(config, lambda: gen.generate_normal_flight(duration=5.0), ids.process_event)
   print(f'Duration: {result.duration:.3f}s')
   print(f'Total events: {result.total_events}')
   print(f'Accuracy: {result.accuracy:.2%}')
   "
5. Duration should be > 0 and events should have spread-out timestamps.

RULES:
- Type hints, Google-style docstrings
- No print() — use logging
- Use pathlib
- Don't break existing tests (run: pytest tests/test_benchmark.py -v)
```

---

## AGENT: Add Missing Scenarios S07-S10 (PRIORITY 2)

```
You are adding missing attack scenarios to AERO-SHIELD.

PROJECT: D:\DroneIDS\aero-shield
REFERENCE: D:\DroneIDS\CONTRACT.md (scenarios S01-S10 section)
EXISTING: src/scenarios/base_scenario.py, gps_spoofing.py, command_injection.py,
          benign_scenarios.py, scenarios/__init__.py

Create these scenario classes in appropriate files:

1. DoS_Gap Scenario (S07):
   File: src/scenarios/denial_of_service.py (new file)
   Class: DOSGap(BaseScenario) with scenario_id="S07"
   - Normal flight for 10s with GPS_POSITION events every 1s
   - At t=10s, stop generating events for 5 seconds (communication gap)
   - Resume normal flight after gap
   - ground_truth: is_attack=True, attack_type="denial_of_service",
     attack_start=10.0, attack_end=15.0, expected_alerts=["R012"]

2. DoS Flood Scenario (S08):
   Class: DOSFlood(BaseScenario) with scenario_id="S08"
   - Normal flight for 5s
   - At t=5s, flood with 1000 messages in 1 second (rapid-fire events)
   - Use various message types to simulate flood
   - ground_truth: is_attack=True, attack_type="denial_of_service",
     attack_start=5.0, attack_end=6.0, expected_alerts=["R005"]

3. Config Tamper Scenario (S09):
   Class: ConfigTamper(BaseScenario) with scenario_id="S09"
   - Normal flight for 10s
   - At t=10s, inject PARAM_VALUE events that change critical params:
     FENCE_ENABLE from 0 to 1, or RTL_ALT from 1500 to 50
   - ground_truth: is_attack=True, attack_type="config_tamper",
     attack_start=10.0, attack_end=10.1, expected_alerts=["R014"]

4. Mission Deviation Scenario (S10):
   Class: MissionDeviation(BaseScenario) with scenario_id="S10"
   - Define a mission with waypoints (list of lat,lon,alt tuples)
   - Generate GPS events following the planned path for 10s
   - At t=10s, deviate significantly from planned path (>50m)
   - ground_truth: is_attack=True, attack_type="mission_deviation",
     attack_start=10.0, attack_end=15.0, expected_alerts=["R013"]

Each scenario MUST:
- Inherit from BaseScenario
- Implement generate_events() -> List[UAVEvent]
- Implement get_ground_truth() -> GroundTruthRecord
- Implement get_expected_alerts() -> List[str]
- Use make_gps_event, make_heartbeat_event, make_command_event from base_scenario.py
- Use UAVEvent from src.models

Update src/scenarios/__init__.py to export new classes.

Write tests in tests/test_scenarios.py following existing pattern:
  class TestDOSGap::test_create_scenario, test_generate_events, test_ground_truth, test_expected_alerts
  (same for DOSFlood, ConfigTamper, MissionDeviation)

Run: pytest tests/test_scenarios.py -v  (all must pass)
```

---

## AGENT: Fix GPS Spoof FPR (PRIORITY 3)

```
You are fixing the high FPR in GPS spoof detection.

PROJECT: D:\DroneIDS\aero-shield
PROBLEM: GPS spoof benchmark shows FPR ~55% because R001 fires on EVERY event
         during the spoof period, not just once. The benchmark counts each
         alerting event as TP during attack window, but events right at the
         boundary are false positives.

Files to understand:
  - src/detectors/level0/sanity.py (R001 implementation)
  - src/detection/rule_engine.py (R001 implementation)
  - src/engine.py (IDSEngine with alert_suppression)
  - src/benchmark/benchmark.py (how TP/FP are counted)
  - tests/test_benchmark.py

Your task:
1. Understand how the benchmark counts TP/FP:
   - For each event, if alerts are generated AND event_time is in attack window -> TP
   - If alerts generated AND event_time NOT in attack window -> FP
   - The problem: during GPS spoof, every event AFTER the jump triggers R001
     because each event's position is far from the previous one.

2. Fix approach (choose one):
   a) In SanityDetector.check(), add a cooldown: if R001 already fired within
      the last N seconds, don't fire again for the same type of anomaly.
   b) In the benchmark, count only the FIRST alert per attack window as TP,
      subsequent alerts in same window as FP (or don't count them).
   c) Make R001 only fire when the position jump exceeds threshold AND the
      previous position was NOT already spoofed (detect the moment of spoof,
      not the sustained spoof state).

3. Recommended: approach (c) — track whether we're already in a "spoofed" state.
   When R001 fires, set a flag. Don't fire again until the position returns
   to normal and then jumps again. This way only the initial spoof moment
   triggers the alert.

4. Implement in BOTH sanity.py and rule_engine.py (they both have R001).

5. Test by running benchmark on S03 (GPS spoof abrupt):
   - FPR should drop from ~55% to <1%
   - Recall should stay at 100% (attack still detected)
   - Accuracy should improve significantly

6. Run existing tests to ensure no regression:
   pytest tests/ -v

RULES:
- Type hints, Google-style docstrings
- No print() — use logging
- Don't break existing tests
```

---

## AGENT: Register R006-R014 in Rule Engine (PRIORITY 4)

```
You are registering missing rules R006-R014 in the rule engine.

PROJECT: D:\DroneIDS\aero-shield
REFERENCE: D:\DroneIDS\CONTRACT.md (rules R001-R014)
EXISTING: src/detection/rule_engine.py (has R001-R005)

The following rules are ALREADY implemented in detector classes but NOT
registered in rule_engine.py:

- R006: unexpected_mode_change — in src/detectors/level3/mission.py
- R007: low_battery — in src/detectors/level0/sanity.py
- R008: command_outside_mission — in src/detectors/level3/mission.py
- R009: gps_imu_disagreement — in src/detectors/level2/cyber_physical.py
- R010: timestamp_inconsistency — in src/detectors/level1/communication.py
- R011: sensor_range_violation — in src/detectors/level0/sanity.py + level2
- R012: telemetry_gap — in src/detectors/level1/communication.py
- R013: mission_deviation — in src/detectors/level3/mission.py
- R014: parameter_change — MISSING (need to implement)

Your task:
1. Read each detector file to understand how the rule is currently implemented.
2. For R006-R013: create Rule objects in rule_engine.py's _register_default_rules()
   that call the existing detector logic. The simplest approach:
   - Add a reference to the detector instance in RuleEngine.__init__
   - Create check_fn wrappers that delegate to detector methods
   OR
   - Copy the rule logic into standalone check_fn methods in rule_engine.py

3. For R014 (parameter_change): implement a new check.
   - Monitor PARAM_VALUE events
   - Track critical parameter values over time
   - Flag when critical params change (FENCE_ENABLE, RTL_ALT, FS_BATT_ENABLE,
     GPSGLITCH_ENABLE, BAROGLTCH_ENABLE, etc.)
   - Severity: HIGH, Category: INTEGRITY

4. Ensure all 14 rules are registered:
   self.rules should have 14 Rule objects after _register_default_rules()

5. Run tests:
   pytest tests/test_detection.py -v
   (test_evaluate_normal_event, test_evaluate_impossible_position, etc.)

6. Run full demo:
   python main.py demo
   (should still work, all alerts firing)

RULES:
- Type hints, Google-style docstrings
- No print() — use logging
- Keep existing R001-R005 behavior unchanged
```

---

## AGENT: Build Streamlit Dashboard (PRIORITY 5)

```
You are building the AERO-SHIELD Streamlit dashboard.

PROJECT: D:\DroneIDS\aero-shield
REFERENCE: D:\DroneIDS\README.md, D:\DroneIDS\aero-shield\docs\demo_script.md
EXISTING: src/engine.py (IDSEngine), src/models/ (UAVEvent, SecurityAlert),
          src/scenarios/ (ScenarioGenerator)

Create: D:\DroneIDS\aero-shield\src\dashboard\app.py

Requirements:
1. Streamlit app with 3 pages (use st.sidebar.selectbox for navigation):

   PAGE 1: Real-Time Monitoring
   - Title: "AERO-SHIELD — Drone IDS Monitor"
   - Flight info card: Drone ID, Flight Mode, Armed Status, Risk Score
   - Risk gauge: colored gauge 0-100 (green 0-30, yellow 31-60, orange 61-80, red 81-100)
   - Alert console: table of recent alerts with severity coloring
   - Start/Stop button for live monitoring
   - Use IDSEngine from src.engine

   PAGE 2: Flight Map
   - If GPS data available, show folium map with drone track
   - Plot position points from UAVEvent history
   - Mark alert locations with red markers
   - Use st_folium or plotly

   PAGE 3: Benchmark Results
   - Load runs/benchmark/results.jsonl
   - Display metrics table (accuracy, FPR, F1, latency per scenario)
   - Bar chart: accuracy per scenario (plotly or st.bar_chart)
   - Bar chart: FPR per scenario
   - Overall summary metrics

2. For demo purposes, include a "Run Demo" button that:
   - Creates IDSEngine
   - Runs through normal flight + GPS spoof + command injection scenarios
   - Displays alerts in real-time on the dashboard

3. Professional, clean UI:
   - Use st.header, st.subheader, st.metric for metrics
   - Color coding: green/yellow/orange/red for risk levels
   - Responsive layout with columns where appropriate

4. Testing:
   - streamlit run src/dashboard/app.py --server.port 8501
   - App should load without errors
   - All 3 pages should work

Write tests in tests/test_dashboard.py (basic import + rendering tests).

DEPENDENCIES: streamlit, plotly, folium (all in requirements.txt)
INSTALL: venv\Scripts\pip install streamlit plotly folium
```

---

## AGENT: Write Technical Proposal (PRIORITY 6)

```
You are writing the AERO-SHIELD technical proposal for PUSHPAK Stage 1.

PROJECT: D:\DroneIDS\aero-shield
REFERENCE FILES:
  - D:\DroneIDS\CONTRACT.md (data models, rules, scenarios)
  - D:\DroneIDS\aero-shield\docs\project\PROJECT_DOC.md (full project doc)
  - D:\DroneIDS\aero-shield\docs\project\BENCHMARK_REPORT.md (template)
  - D:\DroneIDS\aero-shield\runs\benchmark\results.jsonl (benchmark data)
  - D:\DroneIDS\aero-shield\docs\demo_script.md (video script)

Create: D:\DroneIDS\aero-shield\docs\project\TECHNICAL_PROPOSAL.md

Write a 6-8 page technical proposal with these sections:

1. TITLE PAGE
   - "AERO-SHIELD: Cyber-Physical Intrusion Detection System for UAVs"
   - PUSHPAK Grand Challenge 2026 — Challenge 3: Security of Drones
   - Team: Vinit (mtcs25018), NFSU Gandhinagar
   - Date: September 2026

2. ABSTRACT (1/2 page)
   - Problem: UAVs vulnerable to GPS spoofing, command injection, telemetry manipulation
   - Solution: Multi-level IDS with 14 detection rules, risk fusion, explainable alerts
   - Results: Parsed 26 DHS forensic logs (71,100 events), detected attacks with
     high accuracy and low FPR
   - Impact: Real-time drone security for law enforcement and defense

3. INTRODUCTION (1 page)
   - UAV security landscape
   - PUSHPAK Grand Challenge context
   - Our approach: detect, explain, defend
   - System architecture overview

4. SYSTEM ARCHITECTURE (1-2 pages)
   - 4-level detection pipeline diagram (describe in text):
     Level 0: Sanity checks (R001-R003, R007, R011)
     Level 1: Communication IDS (R004-R005, R010, R012)
     Level 2: Cyber-Physical consistency (R009, R011)
     Level 3: Mission/Control IDS (R006, R008, R013)
   - Risk fusion engine with time decay
   - Alert generator with evidence citations
   - ArduPilot DataFlash parser for DHS logs
   - Data flow: .bin log → UAVEvent → Detectors → Fusion → Alert

5. DETECTION METHODOLOGY (1 page)
   - Table of all 14 rules (R001-R014) with ID, name, category, severity, description
   - Rule implementation details for key rules
   - Flight state machine (15 states, normal transitions)
   - Risk scoring: category weights + confidence weighting + time decay

6. DHS DATA ANALYSIS (1/2 page)
   - 26 ArduPilot .bin files from DHS forensic logs
   - 71,100 total events extracted
   - 306 parameters per log
   - Event types: GPS_POSITION, ATTITUDE, HEARTBEAT, COMMAND, PARAM_VALUE, etc.
   - Cross-validated against Mission Planner .log sidecars
   - GPS wall-clock extraction verified

7. BENCHMARK RESULTS (1 page)
   - Fill from actual benchmark results in runs/benchmark/results.jsonl
   - Table: per-scenario accuracy, FPR, F1, latency
   - Overall metrics
   - Attack coverage matrix (6/6 families)
   - Include both synthetic scenario results and DHS data analysis

8. ATTACK COVERAGE (1/2 page)
   - S01-S10 scenario descriptions
   - Which rules detect which attacks
   - Coverage: Navigation, Command, Telemetry, Communication, Integrity, Mission

9. FUTURE WORK (1/2 page)
   - Phase 2: FC-Aware IDS (direct flight controller integration)
   - Phase 3: Hybrid Edge IDS (on-drone + ground-based)
   - ML enhancement for anomaly detection
   - Real-time MAVLink streaming

10. CONCLUSION (1/4 page)
    - Summary of achievements
    - Key differentiators: multi-level, explainable, DHS-validated

11. REFERENCES
    - PUSHPAK Grand Challenge 2026 documentation
    - ArduPilot DataFlash format
    - MAVLink protocol specification

FORMAT:
- Markdown (convert to PDF later)
- Professional tone
- Include tables for rules, scenarios, metrics
- ~3000-4000 words total (6-8 pages when rendered)
```

---

*Prompt version: 1.0 — Sep 12, 2026*
