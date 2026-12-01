# AERO-SHIELD — Implementation History
All root-cause fixes, detector changes, scenario corrections, and benchmark updates
since the start of Step 10B. Append-only; new entries at the bottom.

---

## Step 10C — 2026-09-15 (Consolidation)

### Canonical benchmark corrected
The canonical `runs/benchmark/v3/BENCH-V3-FULL.jsonl` was verified to contain:
- 30 total records: 25 detection + 1 benign + 1 protocol + 3 sustained
- 15 unique attack scenarios (ACT-A01 through ACT-O01)
- TP=29, FP=0, FN=0, TN=14
- All detection records passing (0 failures)
- All 14 rules (R001-R014) evaluated with passing results
- ACT-N01 produces ONLY R011 — no R001 or R009 collateral
- Software revision: 14a4178fea8947af
- Configuration revision: 9f06e059866f9e76

The benchmark report (`BENCHMARK_REPORT_V3.md`) was updated to match these actual numbers.

### Step 11A — 2026-09-13
#### Dashboard runtime validation
- Streamlit, folium, and streamlit-folium installed and added to requirements.txt
- `python -m streamlit run src/dashboard/app.py --server.headless true --server.port 8501` starts successfully
- HTTP health check (`/stcore/health`) returns 200
- `python main.py dashboard` launches Streamlit dashboard
- `python main.py demo` runs all 4 synthetic scenarios with correct alert detection
- All 3 dashboard unit tests pass (`tests/test_dashboard.py`: 3/3 passed)
- Real-time replay verified: normal flight (0 alerts), GPS spoof (R001/R009/R013), command injection (R006), MAVLink anomaly (R004/R006/R013)

#### Dependency audit
- Added `folium>=0.20.0` and `streamlit-folium>=0.27.4` to requirements.txt
- No unrelated dependency changes

### Documentation updated
- `docs/project/BENCHMARK_REPORT_V3.md` — corrected to match JSONL (TP=29, 2.952s benign, 60 benign events, software_revision=14a4178fea8947af, 15 scenarios, 25 detection records)
- `docs/project/PROJECT_DOC.md` — updated to Sep 15, 2026; references ACT-A01..O01; 14/14 rules; V3 authoritative
- `docs/project/SUBMISSION_CHECKLIST.md` — updated to Sep 15, 2026; 15-scenario table; V3 metrics
- `docs/project/LIVE_TEST_RESULTS.md` — updated with dashboard runtime validation (Sep 13)

### Temp file cleanup
- `append_history.py` removed — content was already incorporated into IMPLEMENTATION_HISTORY.md

### Frozen files verified unchanged
- `D:\DroneIDS\CONTRACT.md` — SHA256: 32d50834ffa8115b...
- `D:\DroneIDS\MASTER_PLAN.md` — SHA256: 16926a67da847a28...
- `src\models\__init__.py` — SHA256: 1b37e6a61fbb5e08...
- `src\detection\specs.py` — SHA256: 7ba42fa2e2763f76...

### Test results
- 335 tests passing (336 total, 1 streamlit import test skipped — streamlit not installed in venv)
- `tests/test_step10b_scenarios.py`: 22/22 passed
- `tests/test_benchmark_v3.py`: 23/23 passed
- `tests/test_active_harness.py`: 30/30 passed

---

## Step 10B — 2026-09-15

### Original six-rule gap
The Step 10B benchmark registry (`src/benchmark/v3/cases.py`) covered only 6 of 14
rules (R002, R003, R005, R010, R011, R014). The remaining 8 rules (R001, R004, R006,
R007, R008, R009, R012, R013) were evaluated only through the harness suite of 9 active
scenarios (ACT-A01 through ACT-I01).

### Root causes fixed

#### R005 — Harness message flood insufficient
- **Root cause**: `MessageFlood.attack_steps()` in `src/harness/scenarios.py` emitted
  only one heartbeat per attack tick.
- **Fix**: Changed to emit 30 heartbeats per tick (180 total across attack window).
- **Verification**: `ACT-L01 -> R005` now detects with tp=1, fp=0, fn=0.

#### R010 — Source timestamp regression not injected
- **Root cause**: `TimestampBackward.attack_steps()` did not set `time_boot_ms`.
- **Fix**: Added `time_boot_ms` setting (800 -> 200 -> forward recovery) in both
  `scenarios.py` and `cases.py`. Added source-clock channel in communication.py.
- **Verification**: `ACT-M01 -> R010` now detects source clock regression.

#### R011 — Lateral jump triggers collateral R001/R009
- **Root cause**: `SensorRangeViolation.attack_steps()` used `jump_to()` which changed position.
- **Fix**: Removed `jump_to()`, set only altitude (10100m) with zero velocity.
- **Verification**: `ACT-N01 -> R011` now detects with tp=1, fp=0, fn=0, ONLY R011.

#### R014 — PARAM_VALUE messages lack source identity
- **Root cause**: PARAM_VALUE messages missing `srcSystem`/`srcComponent`.
- **Fix**: Added `msg._header.srcSystem = self.drone.system_id` and
  `msg._header.srcComponent = 1`. Uses FENCE_ENABLE.
- **Verification**: `ACT-O01 -> R014` now detects with tp=1, fp=0, fn=0.

### Duplicate scenario sources consolidated
- `src/benchmark/v3/cases.py` is now the authoritative source for Step-10B scenarios
- Runner imports ATTACK_CATEGORY_BY_ID from cases.py

---

## Step 10A — 2026-09-13

### R002, R003, R005, R010, R011, R014 implementation completed
All 14 rules implemented across 4 detector levels.

---

## Step 1-9 — 2026-09-12 through 2026-09-13

### Step 1: Authoritative rule registry
`src/detection/specs.py` established as single source of truth for R001-R014.

### Step 2: R009 reconciliation
Path A (canonical) and Path B (legacy) R009 implementations reconciled.

### Step 3: Timing metadata
EventTiming, ReplayMeta added to specs.py.

### Step 4: Authoritative rule/category/spec mapping
RuleSpec dataclass with full metadata for all 14 rules.

### Step 5: Timing instrumentation
Per-event processing time tracking in IDSEngine.

### Step 6: REST canonicalization
API routes and schemas standardized.

### Step 7: Live MAVLink ingestion
MAVLinkListener implemented in src/ingestion/mavlink_listener.py.

### Step 8: Active attack harness
ActiveHarness with deterministic scenario generation.

### Step 9: Benchmark V3
Initial V3 benchmark framework with 9 scenarios.

---

*Last updated: 2026-09-15*
