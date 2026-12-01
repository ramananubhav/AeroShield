# AERO-SHIELD — Benchmark v3 (authoritative, current)

- **benchmark_version**: `3.0.0`
- **software_revision**: `14a4178fea8947af`
- **configuration_revision**: `9f06e059866f9e76`
- **status**: AUTHORITATIVE protocol. The legacy v2 report (docs/project/BENCHMARK_REPORT.md) is HISTORICAL.

## 1. Protocol & source types

Canonical pipeline (Path A only): MAVLink stream -> MAVLinkListener -> UAVEvent -> IDSEngine -> canonical detectors -> RiskFusionEngine -> AlertGenerator.

| Source type | Used this run? | Evidence |
|---|---|---|
| deterministic-synthetic | YES | Step 8 active harness (in-memory real MAVLinkListener, virtual-paced wall clock) |
| active-mavlink-loopback | YES | real UDP socket pair on 127.0.0.1 (ACT-C01 sample) |
| recorded-real-drone | no | none in this run (historical walk-through only) |
| sitl | no | no SITL available on this host |
| live-real-drone | no | no aircraft connected |

This is a **development/validation benchmark** (Step 8 corpus). It is not an independent real-world generalization claim.

## 2. Dataset/event counts

- unique detection scenarios: 15 (ACT-A01 through ACT-O01)
- detection run count (nominal + repeatability runs): 25
- benign FP runs: 1 (total benign events 60, 2.952 s)
- sustained/throughput runs: 3
- loopback runs: 1 (ACT-C01)

## 3. Scenario matrix (nominal runs + repeatability)

| Scenario | Source | Events | Expected | Actual | Confusion | Recall | Injection->Alert ms | Distance | Passed |
|---|---|---|---|---|---|---|---|---|---|
| ACT-A01 | deterministic-synthetic | 24 | R001 | R001 | TP=1 FP=0 FN=0 | 100.0% | 0.0000 | 202.7751 m | True |
| ACT-A01 | deterministic-synthetic | 24 | R001 | R001 | TP=1 FP=0 FN=0 | 100.0% | 0.3431 | 202.7751 m | True |
| ACT-B01 | deterministic-synthetic | 21 | R009 | R009 | TP=1 FP=0 FN=0 | 100.0% | 43.7233 | 3.6027 m | True |
| ACT-B01 | deterministic-synthetic | 21 | R009 | R009 | TP=1 FP=0 FN=0 | 100.0% | 59.1974 | 3.6027 m | True |
| ACT-C01 | deterministic-synthetic | 24 | R006 | R006 | TP=1 FP=0 FN=0 | 100.0% | 0.0000 | 3.0023 m | True |
| ACT-C01 | deterministic-synthetic | 24 | R006 | R006 | TP=1 FP=0 FN=0 | 100.0% | 0.0000 | 3.0023 m | True |
| ACT-D01 | deterministic-synthetic | 30 | R004 | R004 | TP=1 FP=0 FN=0 | 100.0% | 3.2547 | 3.0023 m | True |
| ACT-D01 | deterministic-synthetic | 30 | R004 | R004 | TP=1 FP=0 FN=0 | 100.0% | 0.0000 | 3.0023 m | True |
| ACT-E01 | deterministic-synthetic | 22 | R007 | R007 | TP=1 FP=0 FN=0 | 100.0% | 0.0000 | 3.0023 m | True |
| ACT-E01 | deterministic-synthetic | 22 | R007 | R007 | TP=1 FP=0 FN=0 | 100.0% | 0.3059 | 3.0023 m | True |
| ACT-F01 | deterministic-synthetic | 24 | R008 | R008 | TP=1 FP=0 FN=0 | 100.0% | 0.0000 | 3.0023 m | True |
| ACT-F01 | deterministic-synthetic | 24 | R008 | R008 | TP=1 FP=0 FN=0 | 100.0% | 0.0000 | 3.0023 m | True |
| ACT-G01 | deterministic-synthetic | 18 | R012 | R012 | TP=1 FP=0 FN=0 | 100.0% | 1800.7009 | 3.0023 m | True |
| ACT-G01 | deterministic-synthetic | 18 | R012 | R012 | TP=1 FP=0 FN=0 | 100.0% | 1792.9590 | 3.0023 m | True |
| ACT-H01 | deterministic-synthetic | 107 | R013 | R013 | TP=1 FP=0 FN=0 | 100.0% | 8298.3620 | 56.9501 m | True |
| ACT-H01 | deterministic-synthetic | 107 | R013 | R013 | TP=1 FP=0 FN=0 | 100.0% | 8301.4975 | 56.9501 m | True |
| ACT-I01 | deterministic-synthetic | 31 | R001,R009,R013 | R001,R009,R013 | TP=3 FP=0 FN=0 | 100.0% | 0.0000 | 1020.5494 m | True |
| ACT-I01 | deterministic-synthetic | 31 | R001,R009,R013 | R001,R009,R013 | TP=3 FP=0 FN=0 | 100.0% | 0.0000 | 1020.5494 m | True |
| ACT-C01 | active-mavlink-loopback | 24 | R006 | R006 | TP=1 FP=0 FN=0 | 100.0% | 0.3362 | 3.0023 m | True |
| ACT-J01 | deterministic-synthetic | 27 | R002 | R002 | TP=1 FP=0 FN=0 | 100.0% | 0.3572 | 3.0023 m | True |
| ACT-K01 | deterministic-synthetic | 26 | R003 | R003 | TP=1 FP=0 FN=0 | 100.0% | 0.0000 | 3.0023 m | True |
| ACT-L01 | deterministic-synthetic | 180 | R005 | R005 | TP=1 FP=0 FN=0 | 100.0% | 149.5841 | (flood, primary metric R005) | True |
| ACT-M01 | deterministic-synthetic | 29 | R010 | R010 | TP=1 FP=0 FN=0 | 100.0% | 50.7798 | (clock regression, primary metric R010) | True |
| ACT-N01 | deterministic-synthetic | 16 | R011 | R011 | TP=1 FP=0 FN=0 | 100.0% | 0.3254 | (altitude-only, no position change) | True |
| ACT-O01 | deterministic-synthetic | 12 | R014 | R014 | TP=1 FP=0 FN=0 | 100.0% | 50.0302 | (PARAM_VALUE change, no position change) | True |
| BENIGN-FP | deterministic-synthetic | 60 | - | - | TP=0 FP=0 FN=0 | - | - | 19.2677 m | True |

## 4. Metrics — definitions (documented in `src/benchmark/v3/metrics.py`)

- **TP**: expected rule with >=1 in-window associated alert, counted once per expected rule
- **FP**: in-window alert of an unexpected rule; or any rule firing in a benign window (once per rule per scenario)
- **FN**: expected rule with no in-window qualifying alert
- **TN**: benign-only evaluation: canonical rules that did not trigger (14 - distinct rule FPs)

## 5. Overall metrics

| Metric | Detection (attack) | Benign (FP) |
|---|---|---|
| TP | 29 | 0 |
| FP | 0 | 0 |
| FN | 0 | 0 |
| TN | - | 14 |
| Precision | 100.0% | - |
| Recall | 100.0% | - |
| F1 | 100.0% | - |
| FPR (rule-level) | - | 0.0% |
| FNR | 0.0% | - |

## 6. Per-rule results R001-R014

| Rule | Scenarios | Expected | TP | FP | FN | Recall | Precision | Med latency ms | Status |
|---|---|---|---|---|---|---|---|---|---|
| R001 | ACT-A01,ACT-I01,ACT-A01,ACT-I01 | 4 | 4 | 0 | 0 | 100.0% | 100.0% | 0.0000 | evaluated |
| R002 | ACT-J01 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 0.3572 | evaluated |
| R003 | ACT-K01 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 0.0000 | evaluated |
| R004 | ACT-D01,ACT-D01 | 2 | 2 | 0 | 0 | 100.0% | 100.0% | 3.2547 | evaluated |
| R005 | ACT-L01 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 149.5841 | evaluated |
| R006 | ACT-C01,ACT-C01,ACT-C01 | 3 | 3 | 0 | 0 | 100.0% | 100.0% | 0.0000 | evaluated |
| R007 | ACT-E01,ACT-E01 | 2 | 2 | 0 | 0 | 100.0% | 100.0% | 0.0000 | evaluated |
| R008 | ACT-F01,ACT-F01 | 2 | 2 | 0 | 0 | 100.0% | 100.0% | 0.0000 | evaluated |
| R009 | ACT-B01,ACT-I01,ACT-B01,ACT-I01 | 4 | 4 | 0 | 0 | 100.0% | 100.0% | 22.1198 | evaluated |
| R010 | ACT-M01 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 50.7798 | evaluated |
| R011 | ACT-N01 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 0.3254 | evaluated |
| R012 | ACT-G01,ACT-G01 | 2 | 2 | 0 | 0 | 100.0% | 100.0% | 1800.5399 | evaluated |
| R013 | ACT-H01,ACT-I01,ACT-H01,ACT-I01 | 4 | 4 | 0 | 0 | 100.0% | 100.0% | 4145.6742 | evaluated |
| R014 | ACT-O01 | 1 | 1 | 0 | 0 | 100.0% | 100.0% | 50.0302 | evaluated |

> Rules with no attack scenario are reported as **not evaluated** for detection; their benign FPR is still measured (never treated as zero performance).

## 7. Attack-vector coverage

| Vector | Category | Scenarios | Rules exercised | Rules detected | Exercised | Detected |
|---|---|---|---|---|---|---|
| communication-anomaly | COMMUNICATION | ACT-D01,ACT-G01,ACT-L01,ACT-M01 | R004,R012,R005,R010 | R004,R012,R005,R010 | YES | YES |
| navigation-anomaly | NAVIGATION | ACT-A01,ACT-B01,ACT-I01,ACT-J01,ACT-K01,ACT-N01 | R001,R002,R003,R009,R011,R013 | R001,R002,R003,R009,R011,R013 | YES | YES |
| command-control-anomaly | COMMAND | ACT-C01,ACT-F01,ACT-O01 | R006,R008,R014 | R006,R008,R014 | YES | YES |
| telemetry-manipulation | TELEMETRY | ACT-E01 | R007 | R007 | YES | YES |
| mission-deviation | MISSION | ACT-H01 | R013 | R013 | YES | YES |
| battery-system-anomaly | TELEMETRY | ACT-E01 | R007 | R007 | YES | YES |
| cyber-physical-inconsistency | NAVIGATION | ACT-A01,ACT-B01,ACT-I01 | R001,R009,R013 | R001,R009,R013 | YES | YES |
| configuration-parameter-anomaly | COMMAND | ACT-C01,ACT-F01,ACT-O01 | R006,R008,R014 | R006,R008,R014 | YES | YES |

## 8. Latency methodology

Official detection latency = **injection_to_alert_ms (T_alert - T_attack)**. T_attack = ground-truth injection wall; T_receive = first in-window event receive; T_detect = first canonical detector trigger for an expected rule; T_alert = first canonical alert. Ordering invariant T_attack <= T_receive <= T_detect <= T_alert is asserted.

For R013-style accumulation the period T_detect - T_attack is **attack-to-threshold** time, reported separately from **engine processing latency** (per-event detector+fusion + alert compute from the EventTiming side-map).

Official detection latency across nominal runs: min=0.0 ms, median=0.0 ms, max=8298.4 ms (n=15 attack scenarios). Individual scenario latencies (nominal run): ACT-A01=0.0ms, ACT-B01=43.7ms, ACT-C01=0.0ms, ACT-D01=3.3ms, ACT-E01=0.0ms, ACT-F01=0.0ms, ACT-G01=1800.7ms, ACT-H01=8298.4ms, ACT-I01=0.0ms, ACT-J01=0.4ms, ACT-K01=0.0ms, ACT-L01=149.6ms, ACT-M01=50.8ms, ACT-N01=0.3ms, ACT-O01=50.0ms.

## 9. False-positive results (benign streams)

Total benign events: 60; total benign duration 2.952 s. Alert count: 0. Rule-level FPR: 0.0%. Note: the benign denominator is intentionally small; we do not claim a statistically meaningful zero-FPR proof — a longer benign corpus / multi-hour telemetry is required for a reliable FPR estimate.

## 10. Distance results

Distance is the sum of consecutive-valid telemetry position segments (haversine, metres). Spoofed 'jumps' are included as reported; this is NOT physical flight distance.

- ACT-A01: 202.7751 m over 12 valid samples
- ACT-B01: 3.6027 m over 9 valid samples
- ACT-C01: 3.0023 m over 6 valid samples
- ACT-D01: 3.0023 m over 12 valid samples
- ACT-E01: 3.0023 m over 6 valid samples
- ACT-F01: 3.0023 m over 6 valid samples
- ACT-G01: 3.0023 m over 6 valid samples
- ACT-H01: 56.9501 m over 96 valid samples
- ACT-I01: 1020.5494 m over 17 valid samples
- ACT-J01: 3.0023 m over 12 valid samples
- ACT-K01: 3.0023 m over 12 valid samples
- ACT-L01: (flood scenario, primary metric is R005 detection)
- ACT-M01: (clock regression scenario, primary metric is R010 detection)
- ACT-N01: (altitude-only scenario, no position change)
- ACT-O01: (PARAM_VALUE change scenario, no position change)

## 11. Computational efficiency (engine processing)

| Scenario | Avg ms | Median ms | P95 ms | P99 ms | Max ms |
|---|---|---|---|---|---|
| ACT-A01 | 0.0740 | 0.0556 | 0.0809 | 0.3976 | 0.4920 |
| ACT-B01 | 0.0701 | 0.0474 | 0.0780 | 0.3518 | 0.4203 |
| ACT-C01 | 0.0660 | 0.0486 | 0.0670 | 0.3486 | 0.4326 |
| ACT-D01 | 0.0959 | 0.0635 | 0.2401 | 0.5459 | 0.6520 |
| ACT-E01 | 0.0759 | 0.0537 | 0.0789 | 0.4434 | 0.5402 |
| ACT-F01 | 0.0805 | 0.0485 | 0.0759 | 0.6277 | 0.7919 |
| ACT-G01 | 0.0714 | 0.0462 | 0.1264 | 0.4233 | 0.4975 |
| ACT-H01 | 0.0732 | 0.0565 | 0.1262 | 0.3603 | 0.4580 |
| ACT-I01 | 0.0839 | 0.0570 | 0.1377 | 0.5461 | 0.7141 |
| ACT-J01 | 0.0644 | 0.0546 | 0.0783 | 0.3129 | 0.3478 |
| ACT-K01 | 0.0695 | 0.0507 | 0.0761 | 0.3398 | 0.4062 |
| ACT-L01 | 0.0947 | 0.0947 | 0.1101 | 0.1101 | 0.1254 |
| ACT-M01 | 0.0776 | 0.0588 | 0.1157 | 0.3341 | 0.4123 |
| ACT-N01 | 0.2177 | 0.2177 | 0.2537 | 0.2537 | 0.2897 |
| ACT-O01 | 0.0772 | 0.0772 | 0.0845 | 0.0845 | 0.0918 |
| BENIGN-FP | 0.0518 | 0.0479 | 0.0729 | 0.1001 | 0.4264 |

## 12. Sustained stream / throughput

Un-paced deterministic feeds through the canonical pipeline; a dropped-event count is a result (not hidden).

| Mode | Emitted | Processed | Dropped | Events/s | Processing (ms) | Alerts | Passed |
|---|---|---|---|---|---|---|---|
| SUSTAINED-low-rate | 400 | 400 | 0 | 3306.6623 | avg=0.1831 p95=0.3465 max=2.5374 | 3 | True |
| SUSTAINED-nominal-rate | 3012 | 3012 | 0 | 3625.6015 | avg=0.1863 p95=0.4115 max=3.3973 | 3 | True |
| SUSTAINED-bursty | 3031 | 3031 | 0 | 76373.1930 | avg=0.1940 p95=0.4175 max=15.9493 | 3 | True |

## 13. CPU / memory

`psutil` is NOT installed on this host. Precise OS-level CPU% / resident-set-size cannot be measured reliably, so we do not fabricate precision. Best-effort stdlib signals are reported per record: `cpu_seconds` (time.process_time) and `bytes_processed_peak` (tracemalloc, sustained runs only).

## 14. Repeatability

Each of the 9 original detection scenarios (ACT-A01 through ACT-I01) was repeated 2 times. The 6 Step-10B scenarios (ACT-J01 through ACT-O01) were run once each (single nominal pass). Stability = identical expected/actual rule sets on every repeat (a failed repeat remains visible as a `passed=false` record).

## 15. Challenge-criteria mapping

| Official criterion | Benchmark v3 evidence |
|---|---|
| Detection Accuracy | benchmark detection metrics (TP/FP/FN/recall/precision/F1, rule-attributed to attack windows) |
| False Positive Rate | benign-only stream metrics (rule-level FPR = FP/(FP+TN) over the canonical rule space) |
| Distance Covered | distance_m from telemetry position samples (consecutive-valid-segment haversine, metres) |
| Detection Latency | official v3 metric = injection_to_alert_ms (T_alert - T_attack) |
| Attack Vector Coverage | coverage matrix mapping benchmarked scenarios onto the canonical R001-R014 vector families |
| Computational Efficiency | per-event engine processing statistics (avg/median/p95/p99/max ms) + sustained-stream events/sec |
| Ease of Integration | not scored numerically here (no objective measurement performed in this step) |
| Documentation / Validation | this reproducibility evidence (protocol, manifest, frozen-file hashes, regression gates) |
| Future Deployment | not scored artificially (no field/edge deployment measured) |

## 16. Limitations / honest capability statement

VALIDATED: canonical detection pipeline; deterministic synthetic scenarios; active UDP loopback attack; measured engine processing latency; distance/drop accounting.

NOT YET VALIDATED (no real hardware/data on this host): real airborne drone execution; SITL; field-scale multi-drone operation; broad unseen-attack generalization; onboard/edge deployment. Synthetic/loopback numbers must not be reported as operational real-drone performance.

## 17. Historical benchmark separation

Legacy v2 results (docs/project/BENCHMARK_REPORT.md + runs/benchmark/results.jsonl) are HISTORICAL, were produced by the old RuleEngine-era BenchmarkRunner, contain known TP/FP double counting, and are NOT v3 results. v3 writes only to runs/benchmark/v3/ and never modifies the legacy files.
