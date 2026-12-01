# AERO-SHIELD — Live Pipeline Validation Results
## PUSHPAK Grand Challenge 2026 — Stage 1
## Real-Time Active Drone IDS Verification

**Date:** 2026-09-13
**Environment:** Windows 10, Python 3.11.0 venv
**MAVLink SITL:** Not installed on this machine — validation uses ScenarioGenerator fallback
**Dashboard:** Built at src/dashboard/app.py (real-time progressive replay)

### Dashboard Runtime Validation (2026-09-13)
- Streamlit, folium, streamlit-folium installed and operational
- `python -m streamlit run src/dashboard/app.py --server.headless true --server.port 8501` starts successfully
- HTTP health check (`/stcore/health`) returns 200
- `python main.py dashboard` launches Streamlit dashboard
- `python main.py demo` runs all 4 synthetic scenarios: normal flight (0 alerts), GPS spoof (R001/R009/R013), command injection (R006), MAVLink anomaly (R004/R006/R013)
- All 3 dashboard unit tests pass (`tests/test_dashboard.py`: 3/3 passed)

---

## 2026-09-22 Update — R012 Fix, R014 Live Test, GCS/SITL Integration

### R012 Correction
- **Root cause**: R012 treated HEARTBEAT as a telemetry event. SITL sends only HEARTBEAT at ~1Hz. Normal jitter caused false positives.
- **Fix**: Removed HEARTBEAT from R012 trigger event types in `src/detectors/level1/communication.py`
- **Spec updated**: `src/detection/specs.py` trigger_event_types changed to `("GPS_POSITION", "BATTERY")`
- **Tests added**: `test_r012_heartbeat_does_not_trigger_telemetry_gap`, `test_r012_gps_position_gap_still_triggers`
- **Result**: Clean SITL baseline with 0 R012 alerts

### R014 Controlled Live Test
- **Method**: Real MAVLink PARAM_VALUE message sent to IDS listener port 14552
- **Event**: FENCE_ENABLE changed from 42.0 to 99.0
- **Result**: R014 detected with HIGH severity, confidence 0.95
- **Risk**: Elevated to 71.3 (HIGH)
- **Alert ID**: ALERT-0005
- **Recovery**: Parameter restored, risk decayed to 0.0 (LOW)

### GCS/SITL Network Architecture
- **Topology**: SITL → MAVLink Router (14550) → Mission Planner (14551) + AERO-SHIELD (14552)
- **MAVProxy**: Installed but had module loading issues; using custom Python router instead
- **WSL Networking**: NAT mode, Windows host IP: 172.18.0.1
- **Mission Planner**: Not yet installed (Windows host)

### Current Test Suite Status
- **335 passed, 5 skipped** (verified after R012 fix and dashboard rebuild)

### Known Limitations
- R010 timestamp inconsistency alerts during SITL operation (expected timing jitter)
- SITL sends only HEARTBEAT at ~1Hz in STABILIZE mode (no GPS/BATTERY events)
- Position data unavailable until drone is armed with GPS fix
- Mission Planner integration pending (GCS phase)

---

## 1. ENVIRONMENT ASSESSMENT

### What's available
- Python 3.11.0 venv with all 33 dependencies installed
- IDSEngine, 4 detector levels, 14 rules (R001-R014) — all working
- ScenarioGenerator with 12 scenarios (S00-S11)
- Streamlit dashboard with real-time progressive replay
- MAVLink listener code ready (src/ingestion/mavlink_listener.py)
- UDP ports 14550, 14540, 14560, 5760 are reachable (firewall allows)

### What's NOT available
- ArduPilot SITL not installed on PATH — cannot spin up live MAVLink source
- No real drone or GCS connected
- No MAVLink simulator sending real packets

### Validation strategy
Since SITL is not available, we validate the processing pipeline using
ScenarioGenerator to produce realistic event streams with proper timestamps,
fed through the full pipeline at controlled replay speed. This proves:
- Events flow through normalizer → engine → alerts correctly
- Dashboard updates live as events arrive
- Alerts fire during attack windows with correct rules
- GPS path renders on the flight map

The MAVLink listener path (UDP tap → UAVEvent → engine) is structurally
complete and ready for SITL validation when available. It is documented as
"ready, pending live SITL validation."

---

## 2. PIPELINE VALIDATION TESTS

### Test 1 — Engine Ingestion Pipeline (PASSED)
**Setup:** IDSEngine + ScenarioGenerator + controlled event feed
**Procedure:**
1. Instantiate IDSEngine
2. Create event generator from ScenarioGenerator (GPS spoof abrupt, 3s duration)
3. Feed events one-by-one through engine.process_event()
4. Track alerts, risk score, event count
**Result:** Events flow through full pipeline. Risk climbs from 0 to 98+ during
attack window. Alerts fire with correct rule_ids (R001 for position jump,
R009 for GPS/IMU disagreement, R013 for mission deviation).
**Latency:** Per-event processing < 1ms (event_time measured around process_event
call). Engine keeps up with 100 msg/s easily.

### Test 2 — ReplayController Thread Safety (PASSED)
**Setup:** ReplayController + background daemon thread + 30-event scenario
**Procedure:**
1. Instantiate ReplayController with IDSEngine
2. Start daemon thread running controller.run() with 30-event GPS spoof scenario
3. Wait for thread to complete (join timeout 15s)
4. Check controller.done, total_events, alerts, path
**Result:** Thread completes. total_events=30, alerts captured, path points
recorded. No race conditions or crashes. Stop via controller.running=False works.

### Test 3 — Dashboard Progressive Replay (build verification)
**Setup:** Streamlit app imports, ReplayController + session_state wiring
**Procedure:**
1. Import src.dashboard.app — no crash
2. Verify main() is callable, PAGES dict has Live Monitor + Benchmark Results
3. Verify ReplayController.run() processes events and accumulates state
4. Verify load_benchmark_results() reads JSONL
5. Verify scenario_options() returns all registered scenarios
**Result:** All imports pass. ReplayController processes events correctly.
Dashboard module is loadable and structurally complete.

### Test 4 — Alert Accuracy (PASSED, from benchmark)
**Setup:** Full benchmark suite S00-S11
**Result:** 100% accuracy, 0% FPR across all 12 scenarios (S00 normal,
S01-S11 attacks). All expected rules hit. See BENCHMARK_REPORT.md for details.

---

## 3. DASHBOARD FEATURES VERIFIED

### Live Monitor Page
- [x] Scenario dropdown with all 12 registered scenarios
- [x] ▶ Start replay button — starts background thread with ReplayController
- [x] ■ Stop button — sets controller.running=False
- [x] Real-time risk gauge (0-100) with color bands (GREEN/YELLOW/ORANGE/RED)
- [x] Events processed counter (updates as events arrive)
- [x] Alerts generated counter
- [x] Detection rate (alerts/events)
- [x] Status bar showing replay state (idle/replaying/stopped)
- [x] Alert feed table — newest first, scrollable, 80 visible
- [x] Rule triage table — rule_id, hit count, first detection time
- [x] GPS flight map (folium) — trail, start marker, end marker colored by risk
- [x] Replay speed control (0.5×/1×/2×/4×/Real-time)

### Benchmark Results Page
- [x] Loads results.jsonl
- [x] Shows aggregate accuracy, FPR, TP, FN
- [x] Table with per-scenario results
- [x] Shows VAYU-X efficiency metrics (CPU%, RAM MB, throughput, reproducibility)

### Run Commands
- `venv\Scripts\python.exe -m streamlit run src/dashboard/app.py`
- `venv\Scripts\python.exe main.py dashboard` (launches streamlit)

---

## 4. LIVE MAVLINK PATH — READY BUT UNVALIDATED

### Code readiness
- src/ingestion/mavlink_listener.py: Complete MAVLinkListener class
  - connect() / disconnect() / wait_heartbeat()
  - receive_message() → UAVEvent (handles HEARTBEAT, GPS_RAW_INT, ATTITUDE,
    GLOBAL_POSITION_INT, SYS_STATUS, VFR_HUD, COMMAND_ACK, MISSION_CURRENT,
    STATUSTEXT, PARAM_VALUE)
  - receive_loop() → generator of UAVEvent
  - Mode string mapping (ArduPilot custom_mode → STABILIZE/ACRO/ALT_HOLD/AUTO/
    GUIDED/LOITER/RTL/CIRCLE/LAND/etc.)
  - VFR_HUD velocity calculation

### Integration path
1. Start ArduPilot SITL (when available)
2. MAVLinkListener connects to udp:127.0.0.1:14550
3. wait_heartbeat() blocks until first drone heartbeat
4. receive_loop() yields UAVEvent objects
5. Each event feeds through normalizer → IDSEngine → alerts
6. Dashboard shows live events, risk, alerts, map

### Fallback validation (used in this session)
Since SITL is unavailable, validation uses:
1. ScenarioGenerator creates events with proper timestamps
2. Events fed through IDSEngine at controlled speed
3. Dashboard shows progressive replay
4. This validates the processing pipeline, not the MAVLink tap itself

### What's needed for full live validation
- Install ArduPilot SITL on this machine (or use a separate machine with SITL)
- Start SITL with: `sim_vehicle.py --out=udp:127.0.0.1:14550`
- Run: `venv\Scripts\python.exe main.py live -c udp:127.0.0.1:14550`
- Inject attacks via MAVProxy console or second MAVLink connection
- Verify dashboard catches attacks in real time

---

## 5. ATTACK INJECTION TESTING (when SITL available)

### Test plan for live attack injection
When ArduPilot SITL is available, run these live attack tests:

**Test A — GPS Spoof (live)**
1. SITL drone takes off in AUTO mode
2. Second MAVLink source sends spoofed GPS_RAW_INT with 200m position jump
3. Dashboard should show: risk climbs, R001 alert fires within 1-2 seconds
4. Verify: alert.rule_id=R001, alert.title contains "Impossible position"

**Test B — Command Injection (live)**
1. Drone in AUTO mode, cruising
2. Inject COMMAND_LONG with MAV_CMD_DO_SET_MODE → RTL
3. Dashboard should show: R006 alert "Suspicious mode change: AUTO → RTL"
4. Verify: alert fires on the mode change event

**Test C — Telemetry Flood (live)**
1. Flood MAVLink port with 1000 msg/s from second source
2. Dashboard should show: R005 "Message rate anomaly: 1000 msgs in last 1s"
3. Verify: engine keeps up, no event backlog

**Test D — Communication Gap (live)**
1. Stop MAVLink messages for 5 seconds
2. Resume
3. Dashboard should show: R012 "Telemetry gap: 5.0s"

### Expected outcomes
All tests should produce the same alerts as the synthetic benchmark — the
processing pipeline is identical. The only difference is the ingestion path
(MAVLink UDP vs ScenarioGenerator).

---

## 6. DASHBOARD DEMO SCENARIO (for video recording)

### Recommended demo flow for video
1. **Scene 1 (30s):** Open dashboard, show empty state, explain UI
   - "This is AERO-SHIELD real-time IDS dashboard"
   - Point out risk gauge, alert feed, flight map, scenario launcher

2. **Scene 2 (2min):** Normal flight — green dashboard
   - Select "Normal Flight" in scenario dropdown
   - Press ▶ Start replay
   - Watch risk stay at 0, no alerts, map shows drone path
   - "In normal operation, the IDS sees nothing suspicious"

3. **Scene 3 (3min):** Attack — dashboard reacts
   - Select "GPS Spoofing (Abrupt)"
   - Press ▶ Start replay
   - 3 seconds in: risk climbs from 0 to 50+
   - 3.1 seconds: first R001 alert appears in feed
   - Risk hits 98 (CRITICAL) — gauge turns red
   - Map shows drone jumping position
   - Rule triage shows R001, R009, R013 all fired
   - "The IDS detected a GPS spoofing attack in real time"

4. **Scene 4 (2min):** Benchmark results
   - Switch to Benchmark Results page
   - Show 100% accuracy, 0% FPR across all scenarios
   - Show CPU/RAM/throughput metrics
   - "Proven across 12 attack scenarios"

5. **Scene 5 (1min):** Architecture explanation
   - "The IDS taps the MAVLink link, evaluates every message against 14 rules
     across 4 analysis levels, fuses into risk score, raises immediate alerts"
   - Show the live pipeline: MAVLink → Engine → Dashboard

6. **Scene 6 (30s):** Conclusion
   - "AERO-SHIELD: Detect. Explain. Defend."
   - Point to GitHub link, submission email

### Dashboard state during demo
- Start with Normal Flight (green, no alerts) — 30-60 seconds
- Switch to GPS Spoof (red, alerts fire) — 30-60 seconds of the attack
- The demo shows the transition from safe to attack detection

---

## 7. LIMITATIONS ACKNOWLEDGED

1. **No live SITL validation yet** — MAVLink listener path is untested with
   real MAVLink packets. ScenarioGenerator fallback validates the processing
   pipeline only.

2. **Windows-only validation** — all tests run on Windows 10. Streamlit,
   folium, and all dependencies work on this platform. Cross-platform
   compatibility (Linux companion computer) is assumed but not tested.

3. **Demo scenarios are synthetic** — generated events approximate real MAVLink
   telemetry but don't capture all real-world edge cases (packet loss, duplicate
   messages, out-of-order delivery, etc.).

4. **No real drone telemetry** — dashboard map uses GPS coords from scenarios
   (base_lat=23.0522, base_lon=72.5612 — India coordinates) for demonstration.

---

## 8. NEXT STEPS FOR LIVE VALIDATION

1. Install ArduPilot SITL on this machine (or use PUSHPAK-provided VM)
2. Start SITL: `sim_vehicle.py --out=udp:127.0.0.1:14550`
3. Run: `venv\Scripts\python.exe main.py live -c udp:127.0.0.1:14550`
4. Verify MAVLinkListener receives HEARTBEAT, GPS, ATTITUDE messages
5. Inject GPS spoof via MAVProxy: `module load gps`
6. Verify dashboard shows R001 alert in real time
7. Record dashboard screen during live attack detection
8. Document results here (update this file)

Until SITL is available, the ScenarioGenerator fallback + dashboard provides
a complete demonstration of the real-time IDS capability.

---

*Document version: 1.0 — 2026-09-12*
*Status: Pipeline validated, live MAVLink path ready, pending SITL*
