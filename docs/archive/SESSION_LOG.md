# AERO-SHIELD — Session Log (Work Record)

> **Rule for this file:** every time we change the project, append a new entry
> at the BOTTOM under "Session log entries" with: date, what was done, what was
> verified, and any decisions/notes for the next session. This is the file to
> read (or show) to understand "what did we do so far".

---

## Summary of where we are

- **Objective (this repo):** `aero-shield` = Drone IDS for PUSHPAK Grand
  Challenge 2026 (Stage 1 deadline Sep 27, 2026; finale Dec 16-18, IIT Bombay).
- **State:** Detection core complete; 4-level detectors; risk fusion; alerting;
  benchmark framework; S00-S11 scenario registry; **93 tests pass**; full
  **benchmark clean: Accuracy 100%, FPR 0%, Recall 100%**; **replay** CLI +
  **Streamlit dashboard** shipped; ArduPilot DataFlash `.bin` parser
  cross-validated against Mission Planner sidecars.
- **Next big items:** Stage-1 proposal/setup docs + demo video; pin
  requirements; GitHub packaging. See `ROADMAP.md`.

---

## Session log entries

### Session — Unify models on CONTRACT (completed earlier)
- Unified the codebase on the canonical `src/models/__init__.py` model
  (`UAVEvent`, `UAVState`, `SecurityAlert`, `DetectionResult`). Deprecated
  shims `src/models/drone_event.py` and `src/models/alert.py` are kept but
  must not be deleted; `src/models/__init__.py` must not be modified.
- Verified imports and passed the full test suite with the unified models.

### Session — Fix model-unification regressions & benchmark/UTF-8 issues
- `tests/test_integration.py` was broken (unimportable). Rewrote it to the
  `BenchmarkRunner` API: `run_scenario(scenario_config, generator, ids_processor)`
  and `run_all_scenarios(scenarios, ids_processor)`, asserting
  `run_id.startswith("BENCH-S01")` and `total_events > 0`.
- `src/benchmark/benchmark.py`: fixed report writing to use
  `open(..., 'w', encoding='utf-8')` (box-drawing chars crashed under Windows
  cp1252 default).
- `main.py`: `main()` now reconfigures `sys.stdout`/`sys.stderr` to UTF-8
  (emoji in alert printout crashed on Windows consoles).
- Installed into the venv: `pytest`, `fastapi`, `uvicorn`.
- Result: **66 tests passing** before the parser work below.

### Session — Fix risk-fusion severity bug (config never loaded) + detector lifecycle
Root causes found and fixed:
1. **Config path bug** (`src/config.py`): the fusion config path
   `src/../../config/default.yaml` resolved to the non-existent
   `D:\DroneIDS\config\default.yaml`. Now it prefers the project config
   `src/../config/default.yaml` and falls back to the legacy path
   `../config/default.yaml` (repo root `config/`).
2. **Risk-score key mismatch** (`src/fusion/risk_fusion.py`): detectors raise
   categories like `NAVIGATION` but the config keys were `navigation_anomaly`,
   so every detection fell back to the default 10 points and `alert_threshold`
   was effectively uncapped — deriving correct-ish severities by luck. Fixed by
   using bare category keys (`communication`, `navigation`, `command`,
   `telemetry`, `mission`, `integrity`, `cyber_physical`) with a legacy-suffix
   fallback (`_anomaly`, `_deviation`, `_violation`, `_inconsistency`).
3. **Config now drives fusion:** `alert_threshold: 15.0`, `min_confidence: 0.3`.
   Risk scores / decay rates now come from `config/default.yaml`:
   - risk_scores: communication 70, navigation 95, command 95, telemetry 60,
     mission 80, integrity 85, cyber_physical 85
   - decay_rates: communication 0.1, navigation/command 0.02, mission 0.02,
     telemetry 0.05, integrity 0.02, cyber_physical 0.02
4. **Risk level boundary fix:** `_get_risk_level` now sorts band lower bounds
   and takes the highest satisfied band (band-edge correctness).
5. **Detector lifecycle** (`reset()` added/improved): `SanityDetector`,
   `CommunicationDetector`, `CyberPhysicalDetector`, `MissionDetector`
   (`flight_state.reset()`, `last_mode="UNKNOWN"`, cleared counters) and
   `FlightStateMachine.reset()`. `IDSEngine.reset()` now resets level0→level3 +
   fusion + alert generator + forensic capture + suppression state, so each
   synthetic scenario starts clean.
6. **Flight-state seeding:** `FlightStateMachine.is_normal_transition` returns
   `True` for current `UNKNOWN` state (baseline "UNKNOWN → CRUISE" no longer
   fires a false R006). Fixed an f-string bug in `mission.py`
   (`f"Current mode: {current_mode}"`).

**Demo verification (after fixes)** — `python main.py demo`:
- Normal flight: 51 events, 0 alerts, risk LOW.
- GPS spoofing (abrupt 200 m jump): 101 events → ALERT **CRITICAL** NAVIGATION
  "Impossible position change: 1486.4 m/s", risk ends 98.4 CRITICAL.
- Command injection (AUTO → RTL): → ALERT **HIGH** COMMAND
  "Suspicious mode change: AUTO → RTL", risk ends 99.6 CRITICAL.
- MAVLink anomaly (unknown system ID): → ALERT **HIGH** COMMUNICATION
  "Unknown system ID: 99", risk ends 91.8 CRITICAL.
- No more spurious "timestamp inconsistency" alerts on synthetic replays.

### Session — ArduPilot DataFlash (BIN) parser (September 12, 2026)
- **Goal:** the DHS forensic dataset is ArduPilot DataFlash `.bin` logs. The
  IDS needed a parser to ingest them and produce canonical `UAVEvent`s.
- **Research done:** inspected a real `.bin` hex dump (sync bytes `0xA3 0x95`,
  msg-type byte, FMT records), read the Mission Planner `.log` sidecars (FMT
  line + data), and ported the reference decoder from the ArduPilot
  UAVLogViewer JSDataFlashParser.
- **Implemented:** `src/ingestion/ardupilot_parser.py`:
  - `DataFlashFile` — low-level FMT-driven decoder (little-endian, `c/C/e/E`
    ÷100 scaling, `L` lat/lng ÷1e7, string fields `n/N/Z`, 64-bit `Q/q`,
    garbage/truncated-tail tolerance, resync on corrupted bytes).
  - `ArduPilotLogParser` — converts records to `UAVEvent` following
    CONTRACT.md event types; map details in `DATAFLASH_PARSER.md`.
  - Absolute GPS epoch (week + time-of-week, leap-second corrected) when a 3D
    fix exists; otherwise a deterministic monotonic TimeMS-relative timeline.
  - Exported from `src/ingestion/__init__.py`.
- **Validation:** added `tests/test_ardupilot_parser.py` (9 tests):
  - Synthetic-buffer decode: scaling, garbage resync, declared-type skip,
    truncated-tail tolerance, GPS wall-clock exactness.
  - Bench fixture `3 12-31-1969 17-00.bin`: per-type message counts equal the
    Mission Planner `.log` sidecar; firmware `ArduCopter V3.2 (c8e0f3e1)`,
    frame QUAD, mode STABILIZE, 306 unique parameters.
  - Real flight `2018-06-05 16-58-30.bin`: FMT table + per-type counts equal
    the sidecar (3931/3931 rows, zero diffs); first 3D-fix position equals the
    sidecar `39.9197446, -105.112762`; wall-clock resolves to
    `2018-06-03T00:02:59.258Z`.
- **Result:** full suite **75 passed**. Exposed from the ingestion package.
- **Run it:**
  ```python
  from src.ingestion import ArduPilotLogParser
  parsed = ArduPilotLogParser(flight_id="flight_001").parse_file("log.bin")
  # parsed.events -> List[UAVEvent]; parsed.messages; parsed.parameters; parsed.start_time ...
  ```

### Session — Documentation folder (September 12, 2026)
- Created `docs/` (this folder) so all project work is recorded and shareable.

### Session — Contract compliance: S00-S11 scenarios, R001-R014 rules, benchmark gates (September 12, 2026)
- **Renumbered classes to contract IDs:** `NormalFlight`→S00, `GPSSpoofAbrupt`→S01,
  `GPSSpoofGradual`→S05, `CommandInjectionMode`→S02, `CommandInjectionAlt`→S06.
- **New scenario classes:** `communication.py` (MAVLinkAnomaly S03),
  `telemetry.py` (TelemetryManipulation S04), `denial_of_service.py` (DOSGap S07,
  DOSFlood S08), `integrity.py` (Firmware/ConfigTamper S09/S10),
  `mission_deviation.py` (MissionDeviation S11). `base_scenario.py` gained
  `make_param_event`/`make_status_event`. Engine generator registry now S00-S11.
- **Rules:** `rule_engine.py` registers R006-R014 (14 rules total); mission
  detector implements R008 (COMMAND/COMMAND_ACK), R013 (plan-based deviation),
  R014 (critical parameter integrity); communication detector reworked R005
  (event-time 1s window + single-alarm-per-burst) and R012 (silent-link guard),
  killing the earlier post-flood and gap FPs. `flight_state.py` allows RTL→MISSION.
- **R013 redesign (key decision):** the old self-referential "trusted trail"
  could never catch smooth drift (S11 max deviation 0.00). Replaced with an
  uploaded mission plan: generators emit `MISSION_ITEM` waypoints sampled from
  the honest pre-attack path; R013 measures point-to-segment deviation (>50 m,
  episode-gated, fires once). Generators S01/S05/S11 upload plans pre-attack;
  S05/S11 drift laterally (east) so they leave the plan.
- **Engine alerting:** replaced single-primary-alert with per-rule alerts
  (best detection per rule) + 2s same-rule burst suppression — fixes masked
  rules (R013 under R001) and 61-alert spam simultaneously. R009 got a
  "meaningful GPS motion" guard (position-speed ≥5 m/s) so stale-velocity
  artifacts at gap/attack boundaries (S06/S07) no longer false-positive.
- **Benchmark framework:** `run_scenario` rewritten to scene-level rule-presence
  metrics (expected_alerts vs rule_hits), haversine distance, per-rule recall.
- **Verified:** `venv\Scripts\python.exe -m pytest tests/ -q` → **91 passed**;
  `venv\Scripts\python.exe main.py benchmark` → **Accuracy 100%, FPR 0%, recall
  100%** across S00-S11 (stable over 3 consecutive runs; every expected rule hit:
  R001, R004, R005, R006, R007, R008, R009, R012, R013, R014).

### Session — Replay command + Streamlit dashboard (September 12, 2026)
- **`main.py replay <file.bin>`:** new CLI subcommand that streams a parsed
  DataFlash log through the full IDS pipeline (`IDSEngine`) and reports events,
  alerts, rules fired and final risk. Verified against
  `df058_ArduPilot_Drone/Mission_Planner_Logs/3 12-31-1969 17-00.bin` (real
  boot log) → 349 events, 3 alerts (R004 sysid-0 boot chatter, R005 PARM
  download burst, R007 battery-voltage-not-yet-reported), Risk 100 CRITICAL.
- **Streamlit dashboard** (`src/dashboard/app.py`):
  - Monitor page: replay any contract scenario (S00-S11) or a `.bin` file with
    live event/alert/risk metrics, alert feed, per-rule triage and an optional
    risk chart (charts degrade gracefully when pandas is unavailable).
  - Benchmark page: loads `runs/benchmark/results.jsonl` into an accuracy/FPR
    scoreboard + per-scenario expected-vs-hit table.
  - Installed `streamlit` (1.63.0) into `venv`. Run:
    `venv\Scripts\python.exe -m streamlit run src/dashboard/app.py`.
  - Verified headless via `streamlit.testing.v1.AppTest`: default, Benchmark,
    and Monitor (S00 replay → 151 events, 0 alerts) pages all run exception-free.
- **Tests:** `tests/test_dashboard.py` added (module import + benchmark schema).
  Suite: **93 passed**.

---

## How to verify the current state (one command each)

```powershell
# from aero-shield/
venv\Scripts\python.exe -m pytest tests/ -q   # expect: 93 passed
venv\Scripts\python.exe main.py demo          # expect 0-alert normal + CRITICAL/HIGH attack alerts
venv\Scripts\python.exe main.py benchmark     # expect: Accuracy 100%, FPR 0%, recall 100%
venv\Scripts\python.exe main.py replay "D:\DroneIDS\data\raw\ArduPilot_Drone\df058_ArduPilot_Drone\Mission_Planner_Logs\3 12-31-1969 17-00.bin"
venv\Scripts\python.exe -m streamlit run src/dashboard/app.py   # dashboard
venv\Scripts\python.exe -c "from src.ingestion import ArduPilotLogParser; print('parser ok')"
```