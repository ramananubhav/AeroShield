# AERO-SHIELD — System Architecture

This is a plain-English + technical map of the `aero-shield/` codebase. The
authoritative spec for the data models is `../../CONTRACT.md`; the roadmap is
`../MASTER_PLAN.md`.

## 1. Big picture

```
RAW UAV DATA ──► INGESTION ──► NORMALIZATION ──► DETECTION ──► FUSION ──► ALERT
  MAVLink        listeners       UAVState         4 levels      risk score /   evidence,
  DataFlash      + parsers       + features       (L0-L3)      decay           alerts.jsonl
  .bin / .tlog                    (canonical      detectors
  synthetic                       UAVEvent)
```

The core idea: **convert every source (live MAVLink, log replay, DataFlash
`.bin`, synthetic scenarios) into one canonical event model, then run the same
detectors and fusion on all of them.**

## 2. Repository layout (`src/`)

| Folder | Purpose | Key files |
|--------|---------|-----------|
| `models/` | Canonical data models — **do not modify `__init__.py`** | `UAVEvent`, `UAVState`, `SecurityAlert`, `DetectionResult` |
| `ingestion/` | Turn raw inputs into `UAVEvent` | `mavlink_listener.py`, `log_replayer.py`, `normalizer.py`, **`ardupilot_parser.py`** (new) |
| `features/` | Maintain `UAVState` + extract feature vectors | `extractor.py` (`Normalizer`, `FeatureExtractor`) |
| `detectors/` | The detection rules (L0-L3) + flight-state machine | `level0/sanity.py`, `level1/communication.py`, `level2/cyber_physical.py`, `level3/mission.py`, `flight_state.py` |
| `detection/` | Legacy/parallel rule engine | `rule_engine.py` (R001-R005), `consistency.py` |
| `fusion/` | Combine detector outputs | `risk_fusion.py` (risk score 0-100, decay, levels) |
| `alerting/` | Alerts + evidence | `alert_generator.py`, `forensic_capture.py`, `risk_score.py` |
| `scenarios/` | Synthetic benign/attack streams | `base_scenario.py`, `gps_spoofing.py`, `command_injection.py`, `benign_scenarios.py`, `__init__.py` (ScenarioGenerator) |
| `benchmark/` | Automated benchmarks + reports | `benchmark.py` (BenchmarkRunner, ScenarioConfig) |
| `core/` | Service facade + REST API glue | `ids_service.py` |
| `api/` | FastAPI routes | `routes.py` |
| `dashboard/` | Streamlit UI (not yet built) | — |
| `utils/` | Helpers | — |

Top level: `engine.py` (`IDSEngine` orchestrator), `config.py` (config loader),
`main.py` (CLI: `demo` `benchmark` `live` `status`).

## 3. Processing pipeline (how an event becomes an alert)

`IDSEngine.process_event(event)` in `src/engine.py`:

1. **Normalize** (`src/features/extractor.py::Normalizer`) — updates `UAVState`
   (last position/velocity/attitude/battery/mode, known IDs, message counts).
2. **Level 0 — Sanity** (`level0/sanity.py`): impossible values / transitions.
3. **Level 1 — Communication** (`level1/communication.py`): unknown source,
   rate anomalies, heartbeat/timestamp checks.
4. **Level 2 — Cyber-physical** (`level2/cyber_physical.py`): GPS vs IMU /
   velocity cross-checks, sensor range checks.
5. **Level 3 — Mission/Control** (`level3/mission.py`): suspicious mode changes
   (R006), config/command checks (R008), mission deviation (R013), flight-phase
   speed checks (R002).
6. **Fusion** (`fusion/risk_fusion.py`): accumulates risk points per category,
   decays over time, derives `risk_level` (LOW 0-30 / ELEVATED 31-60 /
   HIGH 61-80 / CRITICAL 81-100) and emits `SecurityAlert`s at
   `alert_threshold`.
7. **Alerting** (`alerting/alert_generator.py`, `forensic_capture.py`):
   writes alerts to `runs/alerts.jsonl` and evidence to `runs/evidence/`.

Config: `config/default.yaml` — loaded by `src/config.py`; the fusion section
(thresholds, risk scores, decay rates) now genuinely drives fusion (see
`FUSION_AND_CONFIG_FIXES.md`).

## 4. Canonical model quick reference (CONTRACT §1)

- `UAVEvent` — the core object: `event_id`, `timestamp`, `drone_id`,
  `flight_id`, `source`, `event_type`, `severity`, `position`, `velocity`,
  `attitude`, `heading`, `flight_mode`, `armed`, `mission_state`,
  `system_id`, `component_id`, `message_type`, `gps_quality`, `battery`,
  `command`, `firmware_version`, `configuration`, `raw_payload`,
  `evidence_id`.
- `SecurityAlert` — detector output: `category`, `severity`, `confidence`,
  `detector`, `rule_id`, `flight_phase`, `title`, `description`,
  `indicators`, `evidence_ids`, `supporting_data`, `detection_latency_ms`,
  `recommended_action`.

## 5. Scenario & benchmark layer

`ScenarioGenerator` (synthetic stream generators) + `BenchmarkRunner`:

**Note — two scenario-ID schemes exist in the code today (be careful):**

| Context | IDs | Meaning |
|---------|-----|---------|
| `main.py demo` | [1..4] | run order: normal, GPS spoof, command injection, MAVLink anomaly |
| `main.py benchmark` | S01-S04 | GPS spoof (abrupt), command injection (mode), MAVLink anomaly, telemetry manipulation |
| `src/core/ids_service.py` `run_simulation` / scenario modules | S01, S03, S04, S05, S06 | NormalFlight, GPSSpoofAbrupt, GPSSpoofGradual, CommandInjectionAlt, CommandInjectionMode |

`BenchmarkRunner` (`src/benchmark/benchmark.py`): runs a scenario's events
through the engine, counts alerts/detections, computes latency, and writes a
UTF-8 benchmark report to `runs/benchmark/`.

Rules overlap (rules exist in multiple places; `ROADMAP.md` lists the gap):
`rule_engine.py` currently implements baseline rules R001-R005; the detector
classes implement R002, R006, R008, R009-R013 across levels; **R014
(parameter change → INTEGRITY) is not implemented yet.**

## 6. What feeds the system (test/data sources)

- `tests/` — 75 tests (models, detection, alerting, scenarios, integration,
  and the new `ardupilot_parser`).
- `data/` (repo-level, outside `aero-shield/`) — ArduPilot DataFlash corpus
  under `data/raw/ArduPilot_Drone/.../Mission_Planner_Logs/`.
- Synthetic scenarios — the demo/benchmark path.

## 7. Known inconsistencies to keep in mind

- Two scenario-ID schemes (see table above) — align them (task in `ROADMAP.md`).
- `rule_engine.py` vs detector classes duplicate rules — unify.
- Dashboard not built yet.