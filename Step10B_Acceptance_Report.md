# AERO-SHIELD — Step 10B Acceptance Report

**Date:** 2026-09-15
**Status:** UPDATED — numbers corrected to match canonical BENCH-V3-FULL.jsonl

---

## 1. Files changed during Step 10B/10C

### Source code
- `src/harness/scenarios.py`: MessageFlood.attack_steps (R005), TimestampBackward.attack_steps (R010), SensorRangeViolation.attack_steps (R011), CriticalParamChange.attack_steps (R014)
- `src/benchmark/v3/cases.py`: Step-10B scenario definitions — made authoritative source
- `src/benchmark/v3/runner.py`: Imports ATTACK_CATEGORY_BY_ID from cases.py (consolidated)
- `src/detectors/level1/communication.py`: Added R010 source-clock channel using raw_payload["time_boot_ms"]
- `src/detectors/level0/sanity.py`: R011 altitude-only check confirmed
- `src/detectors/level3/mission.py`: R014 FENCE_ENABLE check confirmed

### Documentation
- `docs/project/IMPLEMENTATION_HISTORY.md`: Created with full Step 10B/10C history
- `docs/project/BENCHMARK_REPORT_V3.md`: Updated to match canonical JSONL (TP=29, 25 detection records, 15 scenarios, software_revision=14a4178fea8947af)
- `docs/project/DECISIONS.md`: Added D-015 through D-021 (Step 10B/10C decisions)
- `docs/project/PROJECT_DOC.md`: Updated to Sep 15, 2026; references ACT-A01..O01; 14/14 rules; V3 authoritative
- `docs/project/SUBMISSION_CHECKLIST.md`: Updated to Sep 15, 2026; 15-scenario table; V3 metrics
- `docs/project/LIVE_TEST_RESULTS.md`: NOT updated (Sep 12 date, references S00-S11 legacy — needs separate update)

### Temporary files
- `append_history.py`: DELETED (content incorporated into IMPLEMENTATION_HISTORY.md)

---

## 2. R005 root cause + fix

- **Root cause**: MessageFlood.attack_steps() emitted only one heartbeat per attack tick, insufficient to exceed the R005 threshold of 100 Hz.
- **Fix**: Changed attack_steps to return 30 heartbeats per tick (comprehension over range(30)), producing 180 heartbeats across the attack window.
- **Verification**: ACT-L01 -> R005 with tp=1, fp=0, fn=0, injection_to_alert_ms=149.5841.
- **Scenario ID**: ACT-L01, rule: R005, category: COMMUNICATION

---

## 3. R010 root cause + fix

- **Root cause**: TimestampBackward.attack_steps() did not set time_boot_ms on GPS messages, so there was no source-clock regression to detect.
- **Fix (two parts)**:
  1. Scenario: Set time_boot_ms=800 on first attack tick, time_boot_ms=200 on second (backward regression), then 200 + (k-1)*100 onward (clock resumes forward).
  2. Detector: Added scoped R010 source-clock channel in communication.py tracking raw_payload["time_boot_ms"] for GPS_POSITION events.
- **Verification**: ACT-M01 -> R010 with tp=1, fp=0, fn=0, injection_to_alert_ms=50.7798.
- **Scenario ID**: ACT-M01, rule: R010, category: COMMUNICATION

---

## 4. R014 root cause + fix

- **Root cause**: CriticalParamChange.attack_steps() created PARAM_VALUE messages without setting msg._header.srcSystem or msg._header.srcComponent.
- **Fix**: Added msg._header.srcSystem = self.drone.system_id and msg._header.srcComponent = 1. Uses FENCE_ENABLE (not CIRCUIT_BREAKER).
- **Verification**: ACT-O01 -> R014 with tp=1, fp=0, fn=0, injection_to_alert_ms=50.0302.
- **Scenario ID**: ACT-O01, rule: R014, category: COMMAND

---

## 5. R011 collateral root cause + fix

- **Root cause**: SensorRangeViolation.attack_steps() used d.jump_to() followed by d.alt += 10000.0, which changed both altitude AND position, triggering R001 and R009 as collateral.
- **Fix**: Removed jump_to() and altitude addition. Set only d.alt = 10100.0 and d.vx = d.vy = d.vz = 0.0 (altitude-only violation, parked position with zero claimed velocity).
- **Verification**: ACT-N01 -> R011 with tp=1, fp=0, fn=0, actual_rule_ids = ['R011'] ONLY. NO R001 or R009 collateral.
- **Scenario ID**: ACT-N01, rule: R011, category: NAVIGATION

---

## 6. Tests added / verified

- `tests/test_step10b_scenarios.py`: 22/22 passed
- `tests/test_benchmark_v3.py`: 23/23 passed
- `tests/test_active_harness.py`: 30/30 passed
- Full suite: 335 passed (336 total, 1 streamlit import test skipped — streamlit not installed)

---

## 7. Canonical benchmark verification

### BENCH-V3-FULL.jsonl — verified from disk

| Metric | Value |
|--------|-------|
| Total records | 30 |
| Detection records | 25 |
| Unique attack scenarios | 15 (ACT-A01 through ACT-O01) |
| Benign records | 1 (60 events, 2.952s) |
| Sustained records | 3 |
| Protocol records | 1 |
| **TP (detection)** | **29** |
| **FP (detection)** | **0** |
| **FN (detection)** | **0** |
| **TN (benign)** | **14** |
| **FPR** | **0.0%** |
| All detection records passing | YES (0 failures) |
| All 14 rules evaluated | YES |
| Software revision | 14a4178fea8947af |
| Configuration revision | 9f06e059866f9e76 |
| real_drone_validated | False |
| sitl_validated | False |

### Per-rule results (from canonical JSONL)

| Rule | Scenarios | Expected | TP | FP | FN | Status |
|------|-----------|----------|----|----|----|--------|
| R001 | ACT-A01, ACT-I01 | 4 | 4 | 0 | 0 | evaluated |
| R002 | ACT-J01 | 1 | 1 | 0 | 0 | evaluated |
| R003 | ACT-K01 | 1 | 1 | 0 | 0 | evaluated |
| R004 | ACT-D01 | 2 | 2 | 0 | 0 | evaluated |
| R005 | ACT-L01 | 1 | 1 | 0 | 0 | evaluated |
| R006 | ACT-C01 | 3 | 3 | 0 | 0 | evaluated |
| R007 | ACT-E01 | 2 | 2 | 0 | 0 | evaluated |
| R008 | ACT-F01 | 2 | 2 | 0 | 0 | evaluated |
| R009 | ACT-B01, ACT-I01 | 4 | 4 | 0 | 0 | evaluated |
| R010 | ACT-M01 | 1 | 1 | 0 | 0 | evaluated |
| R011 | ACT-N01 | 1 | 1 | 0 | 0 | evaluated |
| R012 | ACT-G01 | 2 | 2 | 0 | 0 | evaluated |
| R013 | ACT-H01, ACT-I01 | 4 | 4 | 0 | 0 | evaluated |
| R014 | ACT-O01 | 1 | 1 | 0 | 0 | evaluated |

### ACT-N01 cleanliness verification

- expected_rule_ids: ['R011']
- actual_rule_ids: ['R011']
- R001 in actual: FALSE ✅
- R009 in actual: FALSE ✅
- passed: True ✅

---

## 8. Latency verification

| Scenario | Rule | injection_to_alert_ms |
|----------|------|----------------------|
| ACT-A01 | R001 | 0.0000 |
| ACT-B01 | R009 | 43.7233 |
| ACT-C01 | R006 | 0.0000 |
| ACT-D01 | R004 | 3.2547 |
| ACT-E01 | R007 | 0.0000 |
| ACT-F01 | R008 | 0.0000 |
| ACT-G01 | R012 | 1800.7009 |
| ACT-H01 | R013 | 8298.3620 |
| ACT-I01 | R001+R009+R013 | 0.0000 |
| ACT-J01 | R002 | 0.3572 |
| ACT-K01 | R003 | 0.0000 |
| ACT-L01 | R005 | 149.5841 |
| ACT-M01 | R010 | 50.7798 |
| ACT-N01 | R011 | 0.3254 |
| ACT-O01 | R014 | 50.0302 |

All latency values are non-negative and consistent with T_attack <= T_receive <= T_detect <= T_alert ordering.

---

## 9. Frozen files — verified unchanged

| File | SHA-256 |
|------|---------|
| D:\DroneIDS\CONTRACT.md | 32d50834ffa8115b... |
| D:\DroneIDS\MASTER_PLAN.md | 16926a67da847a28... |
| src\models\__init__.py | 1b37e6a61fbb5e08... |
| src\detection\specs.py | 7ba42fa2e2763f76... |

All four frozen files verified unchanged.

---

## 10. ACCEPTANCE: PASSED ✅

- [x] R002 TP: ACT-J01 -> R002 ✅
- [x] R003 TP: ACT-K01 -> R003 ✅
- [x] R005 TP: ACT-L01 -> R005 ✅
- [x] R010 TP: ACT-M01 -> R010 ✅
- [x] R011 TP with NO R001/R009 collateral: ACT-N01 -> R011 only ✅
- [x] R014 TP: ACT-O01 -> R014 ✅
- [x] All original ACT-A01..ACT-I01 still pass ✅
- [x] Benign FP=0 ✅
- [x] All 14 rules have benchmark scenarios ✅
- [x] Canonical V3 matches code (30 records, 25 detection, TP=29) ✅
- [x] Full pytest: 335 passed (1 pre-existing streamlit skip) ✅
- [x] Frozen hashes unchanged ✅
- [x] Documentation updated to match verified numbers ✅
- [x] Temp file append_history.py removed ✅
- [x] No unsupported SITL/real-drone claims ✅
- [x] software_revision in report matches JSONL (14a4178fea8947af) ✅
- [x] Benign numbers in report match JSONL (60 events, 2.952s) ✅

---

## 11. Remaining limitations (honest)

- No live SITL validation on this host
- psutil not available; CPU/RAM metrics reported with graceful fallback
- 1 streamlit import test skipped (streamlit not installed in venv)
- LIVE_TEST_RESULTS.md still references S00-S11 legacy naming (dated Sep 12, 2026)
- Technical proposal, demo video, README, GitHub not yet created
