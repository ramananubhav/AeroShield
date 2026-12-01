# AERO-SHIELD — Stage-1 validation summary

Evidence-only summary. Authoritative sources: `reports/raw/` (CSVs, JSONs,
pytest record, live evidence), `reports/final_proposal_source/` (validation,
live, benchmark, and limitation reports), and the SHA-pinned benchmark file.
Keep these four validation layers distinct:

| Layer | Claim it supports | Claim it does NOT support |
|-------|-------------------|---------------------------|
| Deterministic synthetic benchmark | Each rule fires on its attack model | Real-world performance |
| Active MAVLink loopback (UDP) | Detection works over a real socket | SITL or real-drone behaviour |
| ArduCopter SITL + Mission Planner live | End-to-end integration on simulated telemetry | Physical UAV or production behaviour |
| Physical UAV / production | — (no evidence in this repository) | — |

## 1. Automated tests

- Full suite (`pytest tests/ -q`, 2026-09-26, WSL2, Python 3.11.16, pytest
  9.1.1): **392 passed, 5 skipped**, 28 cosmetic warnings. Frozen record:
  `reports/raw/pytest_final_20260926.txt`.
- Subsets: dashboard+ingestion+API 43 passed; active harness 30 passed;
  benchmark V3 23 passed. 20 test modules.
- The 5 skips are all in `tests/test_ardupilot_parser.py` — external
  ArduPilot DataFlash sample logs are not shipped here.
- Benchmark SHA was identical before and after the test campaign.

## 2. Benchmark V3 (synthetic + loopback)

- File: `runs/benchmark/v3/BENCH-V3-FULL.jsonl`
  (documented copy: `benchmark/BENCH-V3-FULL.jsonl`).
- **SHA-256:** `009bb35afd3cc9f3f7f6c09292896f1f5a139145705f8c877e9c2cd17473b247`
  (software `14a4178fea8947af`, config `9f06e059866f9e76`).
- 30 records: 1 protocol + 25 detection + 1 benign + 3 sustained.
  16 unique attack scenarios (ACT-A01…ACT-O01 synthetic + ACT-C01 loopback)
  + 9 repeatability re-runs. All 14 rules exercised with TP on every
  occurrence (per-rule table: `reports/raw/BENCHMARK_PER_RULE.csv`).
- **TP 29 / FP 0 / FN 0 / TN 14**; precision 100%, recall 100%.
- Latency is event-time on a virtual clock (0.0 ms = the triggering event).
  Engine per-event cost sub-millisecond; R012 ≈ 1.8 s by design (silent gap
  is visible on the next event); R013 up to ≈ 8.3 s (accumulating 50 m of
  deviation at 6 m/s).
- **Limitations:** benign corpus 60 events / 2.95 s ⇒ the 0% figure is 0 of
  14 rule-level negatives — **benchmark FPR is not production FPR**. One
  attack variant per rule; no adversarial/gradual-evasion variants; 11 of 29
  TP from re-runs (18 unique). Sustained runs are 0.03–1.3 s in-memory
  bursts. The protocol record declares `real_drone_validated: false`.

## 3. Live SITL (ArduCopter V4.8.0-dev + Mission Planner 1.3.83)

- 6 fixed-stack runs: **11,652 s (3.24 h), 210,265 events, 15,516 m**;
  max ≈100 m rel-alt, ≈10 m/s; zero position discontinuities; zero dropped
  events at every measured sample
  (`reports/raw/LIVE_RUN_SUMMARY.csv`, `LIVE_ALERTS.csv`,
  `DISTANCE_SUMMARY.csv`, `live_evidence/`).
- **Clean baseline:** 252 s GUIDED hover at 10 m — 0 alerts, risk 0.0 LOW.
- **Controlled R014 attack (only deliberate live attack):** PARAM_SET
  FENCE_ENABLE 0→1 via the router's GCS input. Echo 3.5 ms → ALERT-0001
  (R014, INTEGRITY, HIGH, 0.95) at **3.7 ms** → API-visible 22.1 ms. Risk
  0 → 80.8 HIGH → LOW at 17.6 s → 0.0 at 22.6 s. Restore raised no second
  alert. Three non-frozen repeats (13.1 / 3.0 / 4.1 ms) are supplementary.
- **40 live alerts, 39 not deliberate attacks:** 22 foreign-MAVProxy
  connectivity-check artefacts (R004/R006); 11 legitimate operator mode
  changes flagged by R006 (session-cumulative counter never resets; FSM
  rejects normal AUTO→CIRCLE and CIRCLE→SMART_RTL); 4 R003 on a genuine free
  fall (operator disarm at ~100 m — rule cannot separate real falls from
  falsified telemetry); **2 suspected R009 false positives** on normal AUTO
  deceleration (0.62/h, 0.13/km).
- **Resources (ground laptop):** ≈1.15% of one core mean, RSS ≈ 89–90 MB at
  17.6 events/s; stress 1k/5k events/s × 60 s in-memory with 0 drops. No
  ARM/embedded data. Dashboard process not profiled.
- Single trials throughout: no repeated campaign, no confidence intervals,
  no attacks during the long distance flights.

## 4. Not validated

- **Physical UAV: NOT VALIDATED.** No physical drone, flight controller,
  radio link, GPS receiver, field test, or real flight log exists anywhere in
  this repository (`reports/raw/EVIDENCE_INDEX.csv`: "none, none, none,
  NOT VALIDATED").
- **Production: NOT VALIDATED.** No deployment, hardening, or operational
  evidence.
- No PX4, no multi-UAV, no firmware-image attestation, no authenticated
  alerts. Live GPS-spoofing / DoS / telemetry-manipulation /
  command-injection attacks were never performed (benchmark/replay only).

## 5. Where to look

- Test record: `reports/raw/pytest_final_20260926.txt`,
  `reports/raw/VALIDATION_TESTS.csv`
- Benchmark: `reports/raw/BENCHMARK_SUMMARY.csv`,
  `BENCHMARK_PER_RULE.csv`, `benchmark_aggregates.json`,
  `LATENCY_SUMMARY.csv`
- Live: `reports/raw/LIVE_RUN_SUMMARY.csv`, `LIVE_ALERTS.csv`,
  `DISTANCE_SUMMARY.csv`, `RESOURCE_SUMMARY.csv`, `live_evidence/*`,
  `evidence_freeze.json`, resource/stress JSONs
- Honest limits: `reports/final_proposal_source/FINAL_LIMITATIONS.md`
  (authoritative — accompanies every headline number above)
