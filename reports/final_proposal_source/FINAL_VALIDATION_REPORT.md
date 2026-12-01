# AERO-SHIELD: final validation report

Raw source material.

**Sources:**
- `reports/raw/pytest_final_20260926.txt`
- `VALIDATION_TESTS.csv`
- MASTER §14
- `tests/`
- the live and stress evidence files named below

The test-case table for the proposal is in `FINAL_TEST_CASE_MATRIX.csv`.

## 1. Automated test suites (final run 2026-09-26 02:45 IST)

Environment: WSL2 kernel 6.18.33.2, Python 3.11.16, pytest 9.1.1, cwd `aero-shield/`.

| Command | Result | Duration |
|---|---|---|
| `pytest tests/test_dashboard.py tests/test_live_ingestion.py tests/test_api_canonical.py -q` | **43 passed** | 2.42 s |
| `pytest tests/test_active_harness.py -q` | **30 passed** | 168.51 s |
| `pytest tests/test_benchmark_v3.py -q` | **23 passed** | 195.90 s |
| `pytest tests/ -q` (full suite) | **392 passed, 5 skipped**, 28 warnings | 370.57 s |

**Other run facts:**
- Benchmark SHA before and after the run: `009bb35a…b247` (unchanged).
- The full suite collected 397 tests (392 + 5) from **20 modules**.

**The 5 skips** are all in `tests/test_ardupilot_parser.py`. They need external ArduPilot DataFlash sample logs that are not shipped in the portable package:

| Line | Reason |
|---|---|
| :244 | bench `.log` sidecar missing |
| :259 | bench `.bin` missing |
| :275 | bench `.bin` missing |
| :291 | flight `.log` sidecar missing |
| :313 | flight `.log` sidecar missing |

**The 28 warnings** are one DeprecationWarning (invalid escape sequence `\S` in the `src/dashboard/app.py` docstring), repeated. It is cosmetic.

**Test side effect:** running pytest appends to `runs/alerts.jsonl` and creates `runs/run_*` and `runs/benchmark/report_*.txt`. This is pre-existing behaviour.

### Test modules

Static count = number of `def test_` functions. Some are parametrised, so the collected count is higher.

| Module | Static test functions | Area |
|---|---|---|
| test_models.py | 17 | canonical data models (UAVEvent, SecurityAlert…) |
| test_specs.py | 20 | R001–R014 registry integrity (thresholds, categories, reconciliation) |
| test_rule_mapping.py | 22 | rule ↔ detector mapping |
| test_detection.py | 21 | detector behaviour |
| test_detector_evaluation.py | 20 | detector evaluation cases |
| test_cyber_physical_merge.py | 16 | R009 merged sub-checks (baro/IMU/velocity) |
| test_baseline_fixes.py | 12 | regression fixes (baseline behaviour) |
| test_timing.py | 20 | per-event timing / latency fields |
| test_alerting.py | 14 | fusion, alert generation, suppression |
| test_scenarios.py | 24 | legacy synthetic scenarios S00–S11 |
| test_step10b_scenarios.py | 12 | step-10b scenario set |
| test_integration.py | 10 | end-to-end engine integration |
| test_active_harness.py | 23 (30 collected) | active ACT-* harness incl. UDP MAVLink loopback |
| test_benchmark_v3.py | 23 | Benchmark V3 protocol, latency, association, report |
| test_live_ingestion.py | 23 | MAVLinkListener conversion, clock, counters, malformed packets |
| test_api_canonical.py | 13 | FastAPI endpoints |
| test_dashboard.py | 7 | dashboard import / helpers |
| test_live_dashboard_runtime.py | 21 | Streamlit AppTest runtime with stub API clients |
| test_live_ui_consistency.py | 15 | live telemetry ↔ UI consistency (ALT, speed, link, alerts) |
| test_ardupilot_parser.py | 9 (5 skipped) | DataFlash `.bin` parser |

## 2. Validation layers

| Layer | What it proves | Evidence | Status |
|---|---|---|---|
| Unit / integration tests | rules, fusion, alerting, listener, API and dashboard behave as specified | pytest_final_20260926.txt | PASS (392/5 skipped) |
| Benchmark V3 | every rule fires on its attack model; no unexpected rules; no alert before injection; 0 FP on benign stream | BENCH-V3-FULL.jsonl | PASS (benchmark scope) |
| Active harness | ACT scenarios generated as real MAVLink; ACT-C01 over a real UDP socket pair on 127.0.0.1 | test_active_harness.py; BENCH-V3 loopback record | PASS |
| Live SITL ingestion | real ArduCopter MAVLink converted and processed with 0 drops | baseline_hover_run_1790358806.csv; ids_final_status_run_1790366357.json | PASS |
| Live clean baseline | no alerts during a 252 s benign hover | baseline_hover_run_1790358806.csv | PASS |
| Live controlled attack | R014 end-to-end: detect, alert, API, risk, recovery | r014_evidence_run_1790358806.json | PASS (single frozen trial) |
| Live monitored operation | 15.5 km / 3.24 h with classified alerts | LIVE_RUN_SUMMARY.csv, LIVE_ALERTS.csv | PASS with notes (2 suspected R009 FP; 11 operator R006) |
| Resource profile | overhead at the live event rate | resource_live_1790369834.json | PASS (ground, laptop) |
| Stress | 1k / 5k events/s for 60 s without loss | stress_inmemory_1790370892.json | PASS (in-memory, synthetic) |
| Dashboard live | map/telemetry update without remount | interactive probe (no file); video frames | OBSERVED |

## 3. Ground truth

**Benchmark:**
- Each ACT scenario declares its attack window (start/end index, injection wall time) and expected rules independently of detector output (`ground_truth_independent_of_alerts`).
- A record passes only if every expected rule fires, no unexpected rule fires, no alert precedes injection, and timing metadata is valid.

**Live:**
- Operator actions are identified from the vehicle's COMMAND_ACK / STATUSTEXT in the same log.
- The controlled attack is identified from the client's timing record.
- The classification of every live alert (with its reason) is in `LIVE_ALERTS.csv`, produced by `reports/raw/tools/build_raw_evidence.py`.

## 4. Reproducibility

- Synthetic scenarios are deterministic: fixed seeds and virtual pacing. The A01–I01 re-runs are identical.
- Tables regenerate from the logs with `.venv/bin/python reports/raw/tools/build_raw_evidence.py` (read-only on project data; includes only finalized runs).
- Live resources are repeatable with `reports/raw/tools/measure_live_resources.py`; stress with `reports/raw/tools/stress_inmemory.py`.
- The live R014 procedure is repeatable with the validated client script (`~/aero_demo/r014_live_test_validated.py`, SHA-256 `0c41997f…8163`). It was repeated 3 more times on 2026-09-26 (not frozen): alert at 13.1, 3.0 and 4.1 ms; API at 22.6, 23.6 and 23.1 ms.
- **Live runs are single trials.** There is no statistical campaign.

## 5. Failure handling verified

- The listener survives malformed packets and callback errors (counted; tests in `test_live_ingestion.py`).
- The router reconnects when SITL restarts and re-requests streams until position arrives.
- The dashboard keeps the last good data on API failure and shows a warning (`test_live_dashboard_runtime.py`).
- 0 drops at ~17.6 events/s live; 0 drops at 5,000 events/s in-memory.
- A clean IDS shutdown (SIGINT) writes `metadata.json` (run_1790366357).

## 6. Evidence references

`reports/raw/`:
- `pytest_final_20260926.txt`, `VALIDATION_TESTS.csv`
- `BENCHMARK_SUMMARY.csv`, `BENCHMARK_PER_RULE.csv`, `benchmark_aggregates.json`, `LATENCY_SUMMARY.csv`
- `LIVE_RUN_SUMMARY.csv`, `LIVE_ALERTS.csv`, `DISTANCE_SUMMARY.csv`, `RESOURCE_SUMMARY.csv`
- `resource_live_*.json`, `stress_inmemory_1790370892.json`
- `live_evidence/*`, `evidence_freeze.json`

## 7. Validation gaps

- No live attack for 5 of the 6 official classes.
- No physical drone, no PX4, no multi-UAV.
- Benign benchmark corpus of 60 events.
- No repeated live campaign.
- The DataFlash replay tests need external logs (5 skips).
- No independent / third-party test set.
