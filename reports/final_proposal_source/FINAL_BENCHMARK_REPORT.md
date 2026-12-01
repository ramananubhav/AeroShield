# AERO-SHIELD: final benchmark report (canonical Benchmark V3 only)

Raw source material. Every number comes from the canonical file:

- **File:** `runs/benchmark/v3/BENCH-V3-FULL.jsonl`
- **SHA-256:** `009bb35afd3cc9f3f7f6c09292896f1f5a139145705f8c877e9c2cd17473b247`
  - Verified in `evidence_freeze.json` before and after freeze.
  - Verified in `pytest_final_20260926.txt` before and after tests.
  - Re-verified again while building this package.
- **Machine-readable copies:** `reports/raw/BENCHMARK_SUMMARY.csv`, `BENCHMARK_PER_RULE.csv`, `benchmark_aggregates.json`, `LATENCY_SUMMARY.csv`.
- **Protocol record:**
  - benchmark_version `3.0.0`, run_id `BENCH-V3-FULL`;
  - software_revision `14a4178fea8947af`, configuration_revision `9f06e059866f9e76`;
  - source types used: `deterministic-synthetic`, `active-mavlink-loopback`;
  - `sitl_validated: false`, `real_drone_validated: false`;
  - note: "development/validation benchmark (Step 8 corpus); not an independent real-world generalization claim."

**Do NOT use `docs/project/BENCHMARK_REPORT_V3.md`.** Its per-record rows do not match the canonical JSONL:
- ACT-B01 latency 43.7 / 59.2 ms vs canonical 49.2 / 50.3 ms;
- ACT-O01 50.0 ms vs 0.0 ms;
- ACT-M01 50.8 ms vs 1.1 ms;
- event counts differ (L01 180 vs 198, N01 16 vs 26, O01 12 vs 25).

It was generated from a different run. README.md, SUBMISSION_CHECKLIST.md, PUSHPAK_OBJECTIVE2_COMPLIANCE.md and TECHNICAL_PROPOSAL.md repeat these stale values.

## 1. Corpus composition

| Quantity | Value | Source |
|---|---|---|
| Total records | **30** | benchmark_aggregates.json `records_total` |
| Protocol / detection / benign / sustained | 1 / **25** / 1 / 3 | `records_by_type` |
| Distinct attack scenario IDs | **15** (ACT-A01 … ACT-O01) | derived from `unique_attack_scenarios` |
| Unique (scenario, source-type) variants | **16** (ACT-C01 exists as both deterministic-synthetic and active-mavlink-loopback) | `unique_attack_scenario_count` = 16 |
| Re-run detection records | **9** (ACT-A01 … ACT-I01 run twice) | `rerun_detection_records` |
| Rules covered | 14 / 14 | BENCHMARK_PER_RULE.csv |
| Benign corpus | **1 record** `BENIGN-FP`: 60 events, 2.952 s, 11.4 m, 0 alerts | `benign_records` |

**Wording.** "15 attack scenarios (16 variants including one real-UDP MAVLink loopback run), 25 attack-detection records."

The MASTER file's "16 unique attack scenarios" is correct only in the variant sense. Do not say "25 unique scenarios".

## 2. Attack scenarios (attack models)

Sources: `src/harness/scenarios.py` (A01–I01) and `src/benchmark/v3/cases.py` (J01–O01).

| ID | Attack model | Expected rule(s) | Official class | Events | Stream-implied distance |
|---|---|---|---|---|---|
| ACT-A01 | impossible GPS position jump | R001 | GPS spoofing | 24 | 202.8 m (includes spoofed jump) |
| ACT-B01 | barometric clamp disagrees with GPS altitude | R009 | GPS spoofing / sensor | 21 | 3.6 m |
| ACT-C01 | LOITER → RTL mid-flight (synthetic, and over real UDP 127.0.0.1 loopback) | R006 | command injection | 24 | 3.0 m |
| ACT-D01 | traffic from unknown system id 99 | R004 | MAVLink comm anomaly | 30 | 3.0 m |
| ACT-E01 | battery voltage collapses to 8.5 V | R007 | telemetry manipulation | 22 | 3.0 m |
| ACT-F01 | DO_SET_HOME (180) configuration command | R008 | command injection | 24 | 3.0 m |
| ACT-G01 | link silent ~1.3 s | R012 | DoS / comm | 18 | 3.0 m |
| ACT-H01 | off-plan drift at 6 m/s | R013 | GPS spoofing / mission | 107 | 57.0 m |
| ACT-I01 | S01-equivalent GPS spoof | R001 + R009 + R013 | GPS spoofing | 31 | 1,020.5 m (spoof-implied) |
| ACT-J01 | 28 m/s claimed while parked | R002 | telemetry manipulation | 24 | 3.0 m |
| ACT-K01 | 12 m/s vertical claimed while parked | R003 | telemetry manipulation | 24 | 3.0 m |
| ACT-L01 | message flood > 100 Hz | R005 | DoS / comm | 198 | 3.0 m |
| ACT-M01 | backward timestamp regression | R010 | comm (replay) | 27 | 3.0 m |
| ACT-N01 | altitude 10,100 m | R011 | telemetry manipulation | 26 | 3.0 m |
| ACT-O01 | critical parameter change FENCE_ENABLE | R014 | firmware / parameter integrity | 25 | 3.0 m |

Each detection record is checked by **14 boolean per-record checks**, all true. Examples:
- no alert before injection;
- no unexpected rules;
- alerts while the stream is active;
- ground truth independent of alerts;
- valid timing metadata.

## 3. Confusion matrix (rule level)

| Metric | Value | Note |
|---|---|---|
| TP | **29** | 18 unique + 11 from re-run records |
| FN | **0** | |
| FP | **0** | |
| TN | **14** | only from BENIGN-FP (14 rules × 1 benign stream) |
| Precision | **100%** (29/29) | |
| Recall | **100%** (29/29) | |
| F1 | **100%** | derived (P = R = 1) |
| Accuracy | **100%** (43/43) | (TP+TN)/all |
| Benchmark FPR | **0%** (0/14) | **BENCHMARK SCOPE ONLY. Not a production or operational FPR.** |

## 4. Per-rule results

Official latency is T3 − T0 on the event-time virtual clock, in ms.

| Rule | Expected | TP | FP | FN | Recall | Latency min / median / max (ms) |
|---|---|---|---|---|---|---|
| R001 | 4 | 4 | 0 | 0 | 1.0 | 0.0 / 0.0 / 3.321 |
| R002 | 1 | 1 | 0 | 0 | 1.0 | 0.0 |
| R003 | 1 | 1 | 0 | 0 | 1.0 | 0.356 |
| R004 | 2 | 2 | 0 | 0 | 1.0 | 0.0 |
| R005 | 1 | 1 | 0 | 0 | 1.0 | 149.009 |
| R006 | 3 | 3 | 0 | 0 | 1.0 | 0.0 / 0.0 / 0.343 |
| R007 | 2 | 2 | 0 | 0 | 1.0 | 0.0 / 0.247 / 0.493 |
| R008 | 2 | 2 | 0 | 0 | 1.0 | 0.0 |
| R009 | 4 | 4 | 0 | 0 | 1.0 | 1.143 / 26.267 / 50.334 |
| R010 | 1 | 1 | 0 | 0 | 1.0 | 1.144 |
| R011 | 1 | 1 | 0 | 0 | 1.0 | 0.325 |
| R012 | 2 | 2 | 0 | 0 | 1.0 | 1,800.976 / 1,801.132 / 1,801.287 |
| R013 | 4 | 4 | 0 | 0 | 1.0 | 1.143 / 4,152.538 / 8,300.692 |
| R014 | 1 | 1 | 0 | 0 | 1.0 | 0.0 |

## 5. Latency

Definitions (`src/benchmark/v3/latency.py`):

| Symbol | Meaning |
|---|---|
| T0 | ground-truth injection time |
| T1 | first attack-window event received |
| T2 | first detector trigger of an expected rule |
| T3 | first canonical alert of an expected rule |

- **Official detection latency = T3 − T0.**
- Across the 25 detection records: **median 0.325 ms**, min 0.0, max 8,300.692 ms. 12 of 25 records are exactly 0.0 ms.
- Sorted values: 0.0 ×12, 0.325, 0.343, 0.356, 0.493, 1.144, 3.321, 49.212, 50.334, 149.009, 1,800.976, 1,801.287, 8,299.713, 8,300.692.
- Accumulating rules: R012's value is the time to cross the 1 s gap threshold; R013's is the time to drift 50 m at 6 m/s. **Threshold-crossing time, not computation time.**
- Streams are paced on a **virtual clock**. 0.0 ms means "the first attack event itself triggered the alert". It is **not** wall-clock or network latency.
- The only wall-clock latency measurement is the live SITL R014 test: 3.7 ms. See FINAL_LIVE_VALIDATION_REPORT.md.

**Engine processing** (per event, `perf_counter_ns`; reported separately, never as detection latency):
- per-scenario p95 **0.16–0.65 ms**;
- per-scenario max 1.1–3.4 ms;
- sustained runs: p95 0.70–0.87 ms, p99 ≤ 1.05 ms, max 7.29 ms.

## 6. Sustained throughput (in-memory, as fast as possible)

| Record | Events | Duration | Events/s | Dropped | CPU s | p95 / p99 / max ms |
|---|---|---|---|---|---|---|
| SUSTAINED-low-rate | 400 | 0.238 s | 1,679.0 | 0 | 0.219 | 0.874 / 1.046 / 7.294 |
| SUSTAINED-nominal-rate | 3,017 | 1.294 s | 2,332.4 | 0 | 1.266 | 0.702 / 0.941 / 7.294 |
| SUSTAINED-bursty | 3,037 | 0.026 s | 115,448.1 | 0 | 0.016 | 0.705 / 0.943 / 7.294 |

- These runs last 0.03–1.3 s. Do not headline the bursty figure.
- The 60 s paced stress (FINAL_PERFORMANCE_REPORT.md) is the better sustained-rate evidence.
- `bytes_processed_peak` reflects earlier queue semantics and is **not** a memory measurement.

## 7. Benchmark distance definition

- `distance_m` per record = the haversine sum over the positions **reported in the synthetic stream** (`src/benchmark/v3/distance.py`).
- It is **stream-implied distance, not flown distance**. It includes spoofed jumps: A01 202.8 m and I01 1,020.5 m come from the spoof.
- Benign stream: 11.4 m.
- Do not add benchmark distance to the live monitored distance.

## 8. Reproducibility

- Synthetic scenarios are deterministic (fixed seeds, virtual pacing).
- A01–I01 re-runs produced identical verdicts.
- `tests/test_benchmark_v3.py`: 23 tests passed. The SHA was unchanged after the test run.
- Regeneration commands (these write new files; they must not overwrite the canonical file):
  - `.venv/bin/python main.py benchmark`
  - `src/benchmark/v3/runner.py`

## 9. Limitations (must accompany any benchmark claim)

1. The benign corpus is 60 events / 2.95 s. The 0% FPR is 0 of 14 rule-level negatives, not a production FPR.
2. There are 15 distinct scenario IDs (16 variants). 11 of the 29 TP come from re-runs; unique TP is 18.
3. There is one attack model per rule, with no adversarial, evasive or gradual variants. Gross, obvious attacks only.
4. Only synthetic data plus one UDP loopback. **No SITL or real-drone data in V3** (`sitl_validated: false`).
5. The latency is on a virtual clock (event time), not wall-clock.
6. Per-record distance is stream-implied.
7. Some legacy benchmark reports in `docs/` are stale (see top of file).
