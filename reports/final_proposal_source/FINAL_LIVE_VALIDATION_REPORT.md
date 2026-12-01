# AERO-SHIELD: final live SITL validation report

Raw source material.

**Sources:**
- `reports/raw/MASTER_RAW_EVIDENCE.md` §8, §12, §13
- `LIVE_RUN_SUMMARY.csv`, `LIVE_ALERTS.csv`, `DISTANCE_SUMMARY.csv`
- `live_evidence/*`
- `evidence_freeze.json` (freeze generated 2026-09-26 02:58 IST)

**Scope:**
- Every number is **ArduCopter SITL** (software-in-the-loop) on one Windows 11 + WSL2 laptop.
- No physical drone. No onboard deployment. No PX4.

## 1. Environment

| Item | Value |
|---|---|
| Autopilot | ArduCopter **V4.8.0-dev (6784e2ff)** SITL, quad `+`, `sim_vehicle.py --no-mavproxy`, speedup 1 |
| Home | `AERO_SHIELD` = 23.1001687, 72.6021409, 60 m AMSL |
| GCS | **Mission Planner 1.3.83** (build 1.3.9384.38258), Windows, UDP 14551 |
| Host | Intel Core i5-12450H (12 logical CPUs), Windows 11 Home + WSL2 Ubuntu 22.04.5, kernel 6.18.33.2-microsoft-standard-WSL2, NAT networking |
| Python / key libraries | 3.11.16; pymavlink 2.4.49, fastapi 0.141.1, streamlit 1.63.0 |
| Host clock | the WSL guest runs ~4% fast and is stepped back ~1.3 s every ~32 s; the listener uses a non-decreasing receive clock |

## 2. Router topology and telemetry path

```
ArduCopter SITL  (serial0 TCP 5760, single client)
      │ real MAVLink v2
      ▼
scripts/mavlink_router.py  (TCP client; stream-rate negotiation via SET_MESSAGE_INTERVAL)
      ├──UDP◄►── Mission Planner  <Windows host>:14551   (bidirectional: telemetry out, GCS commands in)
      └──UDP──►  AERO-SHIELD IDS  127.0.0.1:14552        (vehicle downlink only, passive)
                    │ MAVLinkListener → UAVEvent → IDSService → IDSEngine (L0–L3) → RiskFusion → AlertGenerator
                    ├── FastAPI :5000  (/api/ids/*)
                    └── Streamlit dashboard :8501 (1 Hz polling)
```

**Requested stream rates:**
- GLOBAL_POSITION_INT, GPS_RAW_INT, VFR_HUD, ATTITUDE: 5 Hz
- SYS_STATUS: 2 Hz
- MISSION_CURRENT: 1 Hz
- HOME_POSITION: 0.2 Hz

**Router behaviour:**
- Waits for a HEARTBEAT and re-requests streams until GLOBAL_POSITION_INT arrives.
- Reconnects if SITL restarts.

**IDS visibility:**
- The IDS sees **only vehicle-emitted MAVLink**.
- GCS→vehicle uplink (COMMAND_LONG, PARAM_SET, MISSION uploads) is not mirrored to it. The IDS sees the vehicle's COMMAND_ACK / PARAM_VALUE / MISSION_ITEM_INT responses.

## 3. Monitored operation (finalized, fixed stack)

"Fixed stack" means runs started after the transport/listener repair, from 2026-09-25 23:23 IST. Earlier pre-fix runs are excluded from evidence:
- the stale router dropped the Mission Planner uplink;
- host-clock R010 artefacts;
- GCS traffic was mirrored to the IDS.

| Run | Window (IST) | Duration | Events | Distance | Modes seen | Alerts | Classification |
|---|---|---|---|---|---|---|---|
| run_1790358806 | 09-25 23:23–00:00 | 2,212 s | 39,648 | 1 m (hover) | STABILIZE > GUIDED | 23: R014 1, R004 11, R006 11 | R014 controlled attack; 22 test-induced artefacts (foreign MAVProxy node) |
| run_1790361075 | 00:01–00:28 | 1,651 s | 29,708 | 360 m | STABILIZE > AUTO > GUIDED > AUTO | 0 | clean |
| run_1790362733 | 00:28–00:29 | 56 s | 998 | 0 m | AUTO | 0 | clean |
| run_1790362796 | 00:29–00:48 | 1,096 s | 21,769 | 1 m | AUTO | 0 | clean |
| run_1790363950 | 00:49–01:28 | 2,357 s | 42,195 | 3,987 m | STABILIZE > AUTO > LOITER > GUIDED > AUTO … | 6: R006 | operator mode commands |
| run_1790366357 | 01:29–02:40 | 4,280 s | 75,947 | 11,167 m (11,166 armed) | STABILIZE > AUTO > CIRCLE > SMART_RTL > AUTO > GUIDED > AUTO | 11: R006 5, R003 4, R009 2 | R006 operator; R003 genuine; R009 suspected FP |
| **Total** | | **11,652 s (3.24 h)** | **210,265** | **15,516 m (15,515 armed)** | | **40** | |

**Other run facts:**
- Maximum relative altitude ~100 m. Maximum groundspeed ~10.05 m/s (runs 1790363950 and 1790366357).
- Position discontinuities (> 50 m/s segments): 0 in all runs.

**Dropped events:**
- run_1790366357 has final listener counters captured just before its clean SIGINT shutdown (`ids_final_status_run_1790366357.json`):
  - `messages_received` 85,618; `events_emitted` 75,940;
  - **`events_dropped` 0, `errors` 0, `callback_errors` 0**; `queue_size` 0 / 10,000;
  - `heartbeat_count` 4,402; listener uptime 4,279.5 s.
- For the other runs, the forensic logs do not store drop counters. Drops were 0 at every API sample taken:
  - 252 s hover baseline;
  - the R014 run;
  - 120.8 s and 630.3 s resource profiles.

## 4. Live alert composition (40 alerts, fixed stack)

### 4.1 Deliberate live attack

| Count | Rule | Nature |
|---|---|---|
| 1 | **R014** | **controlled parameter-integrity attack** (the only deliberate live attack) |

### 4.2 Incidental / observed live alerts (NOT deliberate attacks)

| Count | Rule | Nature | Classification |
|---|---|---|---|
| 11 | R004 | a MAVProxy instance (sysid 255) attached to SITL during a connectivity check; its heartbeats reached the IDS | test-induced artefact (incidental; shows R004 reacting to a real foreign node) |
| 11 | R006 | same foreign-node episode, run_1790358806 | test-induced artefact |
| 11 | R006 | legitimate Mission Planner mode commands (each follows an accepted DO_SET_MODE / NAV command ±3 s); mechanisms: FSM transition table (e.g. AUTO→CIRCLE, CIRCLE→SMART_RTL) and session-cumulative counter > 3 (incl. Resume Mission GUIDED→AUTO) | **operator-triggered, not attacks** (FP if the evaluator counts benign operator actions) |
| 4 | R003 | Mission Planner disarmed motors at ~100 m AGL; real free fall up to 16.7 m/s | genuine physical anomaly (safety event), not an attack, not a FP |
| 2 | R009 | normal AUTO deceleration toward a waypoint: GPS speed 5.1/5.2 m/s, pitch 0.0°/0.1° (expected ~2.9°) | **suspected false positives** |

**Live false-positive figures** (durations include ground idle time):

| Definition | Count | Per hour (3.24 h) | Per km (15.5 km) |
|---|---|---|---|
| Security FP (R009 only) | 2 | **0.62** | **0.13** |
| R009 + operator R006 | 13 | 4.0 | 0.84 |
| Longest flight only (run_1790366357: R009) | 2 | 1.68 | 0.18 |

## 5. Controlled R014 evidence (frozen)

**Files:**
- `reports/raw/live_evidence/r014_evidence_run_1790358806.json`
- `r014_phase_run_1790358806.csv`
- The validated client script is outside the project: `~/aero_demo/r014_live_test_validated.py`, SHA-256 `0c41997f8fe8dc9a50041551ee824abc6a4a44736732204ac1eadb3355898163`.

**Procedure:**
1. The IDS observed the baseline PARAM_VALUE FENCE_ENABLE = 0.0 (risk 0.0 LOW, 0 alerts).
2. A temporary MAVLink client (sysid 66) sent PARAM_SET FENCE_ENABLE = 1 to SITL through the router's GCS input (`udp:127.0.0.1:14551`). This is the same path Mission Planner uses. No REST injection. No packet was sent to the IDS port.
3. SITL applied the change and broadcast PARAM_VALUE = 1.0.

**Detection:**
- The IDS received the echo **3.5 ms** after send.
- **ALERT-0001** (R014, category INTEGRITY, severity HIGH, confidence 0.95, detector `mission`) "Critical parameter FENCE_ENABLE changed from 0.0 to 1.0" was created **3.7 ms** after send.
- It was visible via `/api/ids/alerts` at **22.1 ms** (20 ms polling).
- The `detection_latency_ms` field in the alert is 0.0 (the engine always writes 0.0).

**Risk:**
- 0 → **80.8 HIGH** (peak 80.8).
- The alert record carries risk_score 80.75.

**Restore:**
- The client restored FENCE_ENABLE = 0.0. The IDS saw the echo, which matches the baseline, so **no second alert** was raised (`r014_alerts_total` 1).

**Recovery (risk vs seconds after the attack):**

| t (s) | Risk | Level |
|---|---|---|
| 4.6 | 77.1 | HIGH |
| 10.6 | 61.5 | HIGH |
| 11.6 | 57.8 | ELEVATED |
| 16.6 | 34.1 | ELEVATED |
| 17.6 | 28.4 | **LOW** |
| 21.6 | 0.8 | LOW |
| 22.6 | **0.0** | LOW |

Decay mechanism (`src/fusion/risk_fusion.py` `_apply_decay`):
- On every processed event, risk is reduced by Σ(category decay rate × seconds since that category was last seen).
- The integrity rate is 0.02 (`config/default.yaml`).
- Decay therefore accelerates with time and depends on the event rate. The observed curve above is the evidence; do not restate it as a simple linear rate.

- **Lifecycle:** the alert remains in the session history. The dashboard shows it as ACTIVE while it is unacknowledged and risk > LOW. There is no explicit "closed/recovered" state.
- **Non-frozen repeats of the same procedure** (identical script, same parameter): see FINAL_DEMO_SUMMARY.md. Alert 13.1 ms / 3.0 ms / 4.1 ms, API 22.6 / 23.6 / 23.1 ms. These are supplementary and must be labelled non-frozen if used.

## 6. Clean baseline

`live_evidence/baseline_hover_run_1790358806.csv`:
- GUIDED hover, 10 m AGL, 252 s.
- **0 alerts, risk 0.0 LOW**.
- All telemetry types received. 0 dropped, 0 errors.
- Heartbeat and position age ≤ ~1 s.

## 7. Dashboard behaviour (live)

Source: `src/dashboard/app.py`; tests `test_live_dashboard_runtime.py`, `test_live_ui_consistency.py`; video frames.

**Header and telemetry:**
- Header: `LIVE — ArduCopter`, `MAVLINK CONNECTED`, `ACTIVE n | HISTORY m (k unack)`.
- Telemetry strip: ARM, MODE, GPS fix, SAT, LAT, LON, ALT (rel. home), GND SPEED, HDG, BATTERY, HOME distance, LINK age.

**Security tab:**
- Banner: `SYSTEM SECURE` / `SECURITY EVENT DETECTED` with `RISK n — LEVEL`.
- Active threats, then the live map (OpenStreetMap tiles; heights 250–800 px; Follow UAV).
- Alert history with inline incident details and Acknowledge.
- Telemetry/security timeline and per-rule detection activity (CLEAR / FIRED ×n).

**Mission tab:**
- MISSION_CURRENT state and waypoint, IDS flight phase.
- Planned waypoints (distinct / received), R013 deviation and episode, mission map.

**Resilience:** failed API polls keep the last good data and show a warning.

**Interactive probe** (not stored as a file), with the vehicle moving at ~10 m/s:
- the marker moved ~55 m per 5 s;
- the trail grew 20→48 points;
- the heading was consistent with HDG 217°;
- 0 map iframe reloads.

**Observed in video frames:**
- The dashboard R014 card shows "Latency 0 ms". That is the engine's `detection_latency_ms` field, **not** measured latency.
- Risk shown at the time of the screenshot (e.g. 70 HIGH) is lower than the risk at the alert (80.8) because of decay.

## 8. Mission Planner interoperability

Mission Planner 1.3.83 connected over UDP 14551 via the router:
- It received full telemetry and a parameter download.
- It flew AUTO missions, including CIRCLE, SMART_RTL, LOITER and GUIDED changes.

The IDS saw the vehicle's COMMAND_ACKs for ARM, DO_SET_MODE, TAKEOFF and MISSION commands issued by Mission Planner (runs 1790363950 and 1790366357). No flight-controller modification was needed.

## 9. Live limitations

1. SITL only: simulated sensors and physics. No RF link, no real GPS.
2. Only **one deliberate live attack** (R014, parameter integrity). GPS spoofing, DoS, telemetry manipulation and command injection were not attacked live.
3. The live runs are single trials, not repeated campaigns. No attacks were injected during the long distance flights.
4. Operator mode changes trigger R006. R009 produced 2 suspected FPs.
5. The IDS is downlink-only. It does not see uplink commands.
6. The R014 baseline needs the IDS running before the GCS parameter download.
7. Drop counters were stored at shutdown only for run_1790366357.
8. The R011 start-up alerts seen when the IDS started before GPS 3D fix (demo preparation, not frozen) require the start order "SITL fix ≥ 3 → IDS".
9. The dashboard map needs internet for OpenStreetMap tiles. The MAVLink path is local only.
10. The alert API has no authentication or TLS.
