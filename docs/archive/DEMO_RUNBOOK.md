# AERO-SHIELD — Stage 1 Demo Runbook

**PUSHPAK Grand Challenge 2026 — Grand Challenge 3 — Objective 2**

This runbook describes the exact Stage-1 demo sequence. Every step uses
functionality that exists in the codebase today. No fictional features are
shown.

---

## Before the Demo

### Environment

```bash
cd D:\DroneIDS\aero-shield
venv\Scripts\activate
```

### Verify the system is ready

```bash
python main.py status
```

Expected output:
```
AERO-SHIELD Status
  Version: 0.1.0
  Drone ID: UAV-01
  Detection levels: L0-L3 enabled
  Fusion engine: Active
```

### Verify the demo runs

```bash
python main.py demo
```

This runs 4 synthetic scenarios and shows alerts on the console. Confirm you
see:
- Normal flight: 0 alerts
- GPS spoofing: R001, R009, R013 alerts
- Command injection: R006 alert
- MAVLink anomaly: R004, R006, R013 alerts

### Launch the dashboard (in a separate terminal)

```bash
python main.py dashboard
```

This opens the Streamlit dashboard in your browser. Leave it running.

---

## Demo Sequence

### Step 1 — Project Startup (30 seconds)

**Action:** Show the terminal with `main.py status` output and the dashboard
open on the Live Monitor page.

**Say:**
> "AERO-SHIELD is a real-time intrusion detection system for drones. It
> monitors MAVLink telemetry, evaluates every message against 14 detection
> rules across 4 analysis levels, fuses the results into a risk score, and
> produces explainable security alerts — all with sub-millisecond processing
> latency per event."

**Show:**
- Terminal: `main.py status` — version, drone ID, detection levels
- Dashboard: Live Monitor page, idle state, scenario dropdown with all 15
  registered scenarios

---

### Step 2 — Normal Flight (2 minutes)

**Action:**
1. In the dashboard, select **"Normal Flight"** from the scenario dropdown.
2. Set replay speed to **1×**.
3. Set event budget to **500**.
4. Press **▶ Start replay**.

**Watch:**
- Risk gauge stays at 0 (LOW, green).
- Events processed counter climbs.
- Alerts generated stays at 0.
- GPS flight map shows a smooth drone path.
- Alert feed shows "No alerts fired during this replay."
- Rule triage table is empty.

**Say:**
> "In normal operation, the IDS sees nothing suspicious. The drone follows
> its expected flight profile, all telemetry channels are consistent, and no
> detection rules are triggered."

**Stop:** Press **■ Stop** after the replay completes.

---

### Step 3 — GPS Spoofing Attack (3 minutes)

**Action:**
1. Select **"GPS Spoofing (Abrupt)"** from the scenario dropdown.
2. Set replay speed to **1×**.
3. Set event budget to **500**.
4. Press **▶ Start replay**.

**Watch (timeline):**
- **0–3s:** Risk stays at 0. Normal flight baseline.
- **~3s:** Risk climbs rapidly from 0 to 50+.
- **~3.1s:** First alert appears in the alert feed:
  - Rule: **R001** — "Impossible position change"
  - Confidence: ~50%+
  - Indicators: position speed, distance
- **Shortly after:** Additional alerts appear:
  - **R009** — "GPS/IMU disagreement" (cyber-physical inconsistency)
  - **R013** — "Mission deviation" (off planned path)
- **Peak:** Risk hits 98 (CRITICAL). Gauge turns red.
- **Rule triage:** Shows R001, R009, R013 all fired, with first detection times.
- **Flight map:** Drone path shows a sudden position jump (teleport).

**Say:**
> "At 3 seconds, a GPS spoofing attack begins — the attacker sends a falsified
> GPS position 200 meters away from the drone's actual location. Within
> milliseconds, AERO-SHIELD detects three independent anomalies:
>
> 1. **R001** — the position jump is physically impossible (over 25 m/s).
> 2. **R009** — the GPS position disagrees with IMU-derived motion
>    (cyber-physical consistency check).
> 3. **R013** — the drone is now far from its planned mission path.
>
> The risk score climbs to CRITICAL, and the operator sees exactly which rules
> fired, with evidence — position speed, distance, IMU pitch, deviation from
> the plan."

**Stop:** Press **■ Stop** after the attack sequence completes.

---

### Step 4 — Command Injection (2 minutes)

**Action:**
1. Select **"Command Injection (Mode Change)"** from the scenario dropdown.
2. Press **▶ Start replay**.

**Watch:**
- Risk climbs when the mode change occurs.
- Alert feed shows:
  - **R006** — "Suspicious mode change: LOITER → RTL"
  - Confidence: ~85%
  - Indicators: previous mode, current mode, reason

**Say:**
> "The attacker injects a command to change the drone's flight mode from LOITER
> to RTL (Return-to-Launch). This is a suspicious mode transition — a drone in
> LOITER mode should not normally switch to RTL mid-flight. AERO-SHIELD flags
> this as a command anomaly with rule R006."

**Stop:** Press **■ Stop** after completion.

---

### Step 5 — MAVLink Anomaly (2 minutes)

**Action:**
1. Select **"MAVLink Anomaly"** from the scenario dropdown.
2. Press **▶ Start replay**.

**Watch:**
- Multiple alert types appear:
  - **R004** — "Unknown system ID" (traffic from unrecognized source)
  - **R006** — mode change anomaly
  - **R013** — mission deviation

**Say:**
> "This scenario simulates a MAVLink-level anomaly where an unknown system
> starts sending traffic, mode changes occur, and the drone deviates from its
> mission. AERO-SHIELD catches all three axes: communication (unknown system),
> command (mode change), and mission (deviation)."

**Stop:** Press **■ Stop** after completion.

---

### Step 6 — Dashboard Visualization Walkthrough (1 minute)

**Action:** While on the Live Monitor page, walk through each dashboard element.

**Show and explain:**

1. **Risk gauge** — Real-time risk score (0–100) with color bands:
   - GREEN (0–33): LOW
   - YELLOW (33–66): MEDIUM
   - ORANGE (66–90): HIGH
   - RED (90–100): CRITICAL

2. **Events processed** — Total events fed through the IDS.

3. **Alerts generated** — Total alerts raised.

4. **Detection rate** — Alerts per event percentage.

5. **Alert feed** — Scrollable table, newest first, showing:
   - Severity (CRITICAL/HIGH/MEDIUM/LOW)
   - Rule ID (R001–R014)
   - Category (NAVIGATION/COMMUNICATION/COMMAND/etc.)
   - Title/description
   - Confidence percentage
   - Time since replay start

6. **Rule triage** — Which rules fired, how many times, first detection time.

7. **Flight path map** — GPS trail with start (green) and end (colored by risk)
   markers.

8. **Replay speed control** — 0.5×, 1×, 2×, 4×, Real-time.

9. **Scenario dropdown** — All 15 registered scenarios.

---

### Step 7 — Benchmark Results (2 minutes)

**Action:**
1. Switch to the **Benchmark Results** page (top of the dashboard).
2. Show the aggregate metrics table.

**Show:**
- **Benchmark V3 (authoritative)** label
- Overall accuracy: **100.0%**
- Overall FPR: **0.00%**
- Total TP: **29**, FP: **0**, FN: **0**, TN: **14**
- Precision/Recall/F1: **100%**

**Walk through the per-scenario table:**
- 15 attack scenarios (ACT-A01 through ACT-O01), all passing
- Each scenario shows: expected rules, rules hit, accuracy, FPR, TP/FP/FN,
  recall, detection latency
- BENIGN-FP row: 0 alerts, 0.00% FPR

**Show the per-rule coverage:**
- All 14 rules (R001–R014) evaluated
- Each rule: scenarios tested, expected count, TP, FP, FN, recall, precision,
  median latency, status = "evaluated"

**Say:**
> "These are the measured benchmark results. 15 attack scenarios covering all
> 14 detection rules. 29 true positives, zero false positives, zero false
> negatives. 100% detection accuracy with zero false alarms on benign traffic.
> The benchmark is deterministic — running it again produces identical results."

**Add context (honest caveats):**
> "Two important notes: First, the benchmark uses synthetic and loopback
> scenarios — it validates the detection pipeline, not real-world drone
> performance. Second, the benign false-positive stream is 60 events over
> 3 seconds — a longer benign corpus would be needed for a statistically
> robust FPR estimate."

---

### Step 8 — Architecture Explanation (1 minute)

**Action:** Switch back to the Live Monitor page or use a whiteboard/slide.

**Explain the pipeline:**

```
MAVLink Stream
  │
  ▼
MAVLinkListener  ──►  UAVEvent (canonical event model)
  │
  ▼
IDSEngine
  │
  ├──► Normalizer / State tracker
  │
  ├──► Level 0 — Sanity (R001, R002, R003, R007, R011)
  │       Physics-boundary checks
  │
  ├──► Level 1 — Communication (R004, R005, R010, R012)
  │       Protocol anomaly detection
  │
  ├──► Level 2 — Cyber-Physical (R009, R011)
  │       Cross-modal consistency: GPS vs IMU, GPS vs baro, IMU rates
  │
  ├──► Level 3 — Mission/Control (R006, R008, R013, R014)
  │       Intent and command context
  │
  ├──► RiskFusionEngine ──► Risk score 0–100
  │
  └──► AlertGenerator ──► SecurityAlert with evidence
```

**Key points:**
- 4 levels, 14 rules, 6 alert categories
- Every alert has: rule ID, category, severity, confidence, reason codes,
  supporting features, evidence IDs, detection latency
- Deterministic: same input = same output
- Per-event processing: average under 0.2 ms, P95 under 0.65 ms

---

### Step 9 — Limitations (30 seconds)

**Say:**

> "AERO-SHIELD is a Stage-1 submission. Here is what is validated and what is
> not:

**Validated:**
- 15 deterministic synthetic attack scenarios — all 14 rules pass
- 1 active MAVLink loopback sample (ACT-C01) over real UDP
- Dashboard with real-time progressive replay
- DHS ArduPilot log parser (26 logs, 71,100 events)
- 335+ unit tests passing

**Not yet validated:**
- SITL (ArduPilot software-in-the-loop) — not installed on this host
- Real drone / live airborne telemetry — no drone connected
- Multi-drone fleet monitoring — single-drone foundation only
- Field deployment — no onboard/edge measurement performed

> The detection pipeline is proven. The MAVLink tap is code-complete and ready
> for SITL validation. Expansion to real hardware and fleet operation is the
> next phase."

---

## Post-Demo

### Shut down

1. Close the dashboard browser tab.
2. Stop the Streamlit server (Ctrl+C in the dashboard terminal).
3. Deactivate the virtual environment if desired.

### Files to reference

| File | Purpose |
|------|---------|
| `main.py` | CLI entry point |
| `src/dashboard/app.py` | Streamlit dashboard |
| `src/engine.py` | IDSEngine — main pipeline |
| `src/detection/specs.py` | Rule registry R001–R014 (frozen) |
| `src/models/__init__.py` | Data models (frozen) |
| `runs/benchmark/v3/BENCH-V3-FULL.jsonl` | Authoritative benchmark results |
| `docs/project/BENCHMARK_REPORT_V3.md` | Benchmark report |
| `docs/project/PROJECT_DOC.md` | Full project documentation |

---

*Runbook version: 1.0 — Stage 1 submission*

---

## 2026-09-22 Update — Live SITL + MAVLink Attack Test

### Live SITL Setup

```bash
# Terminal 1: Start SITL
cd ~/ardupilot
./build/sitl/bin/arducopter --model + --speedup 1 --slave 0 \
  --sim-address=127.0.0.1 -I0 --serial0=udpclient:127.0.0.1:14550

# Terminal 2: Start MAVLink Router
cd ~/DroneIDS/aero-shield-handoff
.venv/bin/python scripts/mavlink_router.py

# Terminal 3: Start AERO-SHIELD (on router output port)
cd ~/DroneIDS/aero-shield-handoff
.venv/bin/python main.py live-api -c udp:127.0.0.1:14552

# Terminal 4: Start Dashboard
cd ~/DroneIDS/aero-shield-handoff
.venv/bin/python main.py dashboard
```

### R014 Attack via Real MAVLink (2026-09-22 Verified)

Send PARAM_VALUE changing FENCE_ENABLE from baseline to 99.0:

```bash
cd ~/DroneIDS/aero-shield-handoff
.venv/bin/python -c "
import time
from pymavlink import mavutil
from pymavlink.dialects.v20 import common as mavlink_common
from pymavlink.mavutil import mavlink as _mav

conn = mavutil.mavlink_connection('udpout:127.0.0.1:14552')
conn.mav.srcSystem = 1
conn.mav.srcComponent = 1

msg = _mav.MAVLink_param_value_message(
    b'FENCE_ENABLE\x00', 99.0, _mav.MAV_PARAM_TYPE_REAL32, 0, 0
)
msg._header.srcSystem = 1
msg._header.srcComponent = 1
conn.mav.send(msg)
print('R014 attack sent')
"
```

Expected result:
- R014 alert fires: "Critical parameter FENCE_ENABLE changed from 42.0 to 99.0"
- Severity: HIGH
- Confidence: 0.95
- Risk: 71.3 (HIGH)
- Alert ID: ALERT-0005

### Recovery

Send PARAM_VALUE restoring FENCE_ENABLE to 0.0. Risk decays to 0.0.

### Current Validation Status (2026-09-22)

| Status | Description |
|--------|-------------|
| Synthetic validation | Validated |
| Active MAVLink loopback | Validated |
| Live ArduCopter SITL MAVLink ingestion | Validated |
| Live API → dashboard | Validated |
| Clean SITL baseline | Validated (0 R012 alerts) |
| R014 live controlled detection | Validated (MAVLink PARAM_VALUE) |
| Real physical drone | NOT validated |
| GCS/Mission Planner integration | NOT yet completed |
| Onboard deployment | FUTURE |

### Test Suite

**335 passed, 5 skipped** (verified 2026-09-22 after R012 fix and dashboard rebuild)
