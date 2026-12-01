# AERO-SHIELD: final rule catalogue (R001–R014)

Raw source material for the proposal writer. It is not the proposal.

**Sources (extracted, not invented):**
- Rule definitions and thresholds: `src/detection/specs.py` (`RULE_SPECS`, the authoritative registry).
- Live threshold values: `config/default.yaml`.
- Emitted category: the `DetectionResult(category=…)` in `src/detectors/level0..3/*.py`.
- Benchmark results: `reports/raw/BENCHMARK_PER_RULE.csv`.
- Live evidence: `reports/raw/LIVE_ALERTS.csv`, `LIVE_RUN_SUMMARY.csv` and `live_evidence/`.

**Conventions:**
- Nominal severity is the registered severity. The severity shown on an alert comes from the fused risk level: LOW 0–30, ELEVATED 31–60, HIGH 61–80, CRITICAL 81–100.
- An alert is emitted when fused risk ≥ 15.
- Alerts for the same rule are suppressed for 2 s after an alert.
- "Benchmark TP" includes re-run records.

**Validation-status vocabulary:**
- IMPLEMENTED: code exists and is covered by tests.
- BENCHMARK VALIDATED: detected in canonical V3.
- LIVE SITL VALIDATED: deliberate live test on ArduCopter SITL.
- LIVE SITL OBSERVED: fired live without a deliberate attack.
- NOT IMPLEMENTED.

---

## Summary table

| Rule | Name | Level | Emitted category | Nominal severity | Base conf. | Threshold (source) | Benchmark TP/FN/FP | Live evidence | Validation status |
|---|---|---|---|---|---|---|---|---|---|
| R001 | impossible_position | L0 | NAVIGATION | CRITICAL | 0.5 | position speed > 25.0 m/s | 4/0/0 (A01×2, I01×2) | none | IMPLEMENTED + BENCHMARK VALIDATED |
| R002 | impossible_velocity | L0 (+L3 phase overrides) | NAVIGATION | CRITICAL | 0.5 | \|v\| > 25.0 m/s (or phase max_speed) | 1/0/0 (J01) | none | IMPLEMENTED + BENCHMARK VALIDATED |
| R003 | impossible_altitude | L0 | NAVIGATION | HIGH | 0.5 | \|vz\| > 10.0 m/s | 1/0/0 (K01) | 4 alerts, genuine free fall (run_1790366357) | BENCHMARK VALIDATED + LIVE SITL OBSERVED (genuine safety event) |
| R004 | unknown_system | L1 | COMMUNICATION | MEDIUM | 0.9 / 0.7 | sysid ∉ {1}; compid ∉ {1, 200} | 2/0/0 (D01×2) | 11 alerts, foreign MAVProxy node (incidental, run_1790358806) | BENCHMARK VALIDATED + LIVE SITL OBSERVED (incidental) |
| R005 | message_rate_anomaly | L1 | COMMUNICATION | LOW | 0.3 | > 100 msgs in 1 s event-time window (latched per burst) | 1/0/0 (L01) | none | IMPLEMENTED + BENCHMARK VALIDATED |
| R006 | unexpected_mode_change | L3 | COMMAND | HIGH | 0.85 heuristic / 0.75 FSM | suspicious-mode map; FSM table; cumulative counter > 3; in-flight disarm | 3/0/0 (C01×2 synthetic, C01 UDP loopback) | 11 operator-triggered + 11 test-induced; demo v1: fence-breach RTL after the R014 tamper | BENCHMARK VALIDATED + LIVE SITL OBSERVED (not attacks) |
| R007 | low_battery | L0 | TELEMETRY | LOW | 0.7 | V < 10.0 or V > 16.0 (≥ 99 V = no data, skipped) | 2/0/0 (E01×2) | none | IMPLEMENTED + BENCHMARK VALIDATED |
| R008 | command_outside_mission | L3 | COMMAND | HIGH | 0.6 | command ∈ {178, 179, 180, 201–211} | 2/0/0 (F01×2) | none | IMPLEMENTED + BENCHMARK VALIDATED |
| R009 | gps_imu_disagreement | L2 | NAVIGATION | HIGH | 0.85 | sub-checks (a)–(e), see below | 4/0/0 (B01×2, I01×2) | 2 suspected FP (run_1790366357) | BENCHMARK VALIDATED + LIVE SITL OBSERVED (suspected FP) |
| R010 | timestamp_inconsistency | L1 | COMMUNICATION | MEDIUM | 0.6 | timestamp < last_timestamp (no numeric threshold) | 1/0/0 (M01) | 0 on fixed stack; 159 host-clock artefacts pre-fix (excluded) | IMPLEMENTED + BENCHMARK VALIDATED |
| R011 | sensor_range_violation | L0 (alt) + L2 (GPS) | TELEMETRY | MEDIUM | 0.8 alt / 0.5 fix / 0.4 sats | alt > 10,000 m; fix_type < 3; satellites < 6 | 1/0/0 (N01) | none on the frozen fixed stack | IMPLEMENTED + BENCHMARK VALIDATED |
| R012 | telemetry_gap | L1 | COMMUNICATION | MEDIUM | 0.2 (scaled, max 0.8) | gap > 1.0 s AND no other traffic > 1.0 s | 2/0/0 (G01×2) | 0 in 3.24 h fixed stack | IMPLEMENTED + BENCHMARK VALIDATED |
| R013 | mission_deviation | L3 | MISSION | HIGH | 0.4 + dev/100·0.55 (max 0.95) | point-to-segment deviation > 50.0 m; episode closes after 3.0 s on-plan | 4/0/0 (H01×2, I01×2) | 0 in 15.5 km fixed stack | IMPLEMENTED + BENCHMARK VALIDATED |
| R014 | parameter_change | L3 | INTEGRITY | HIGH | 0.95 | critical param ≠ first-seen baseline | 1/0/0 (O01) | controlled live tamper detected (3.7 ms) | BENCHMARK + LIVE SITL VALIDATED (parameter integrity only) |

**Category inconsistency (report as-is, do not fix):**
- R011's registered and emitted category is **TELEMETRY** (`specs.py`, `sanity.py:115`, `cyber_physical.py:193/207`).
- `reports/raw/RULE_CATALOGUE.csv` and MASTER §4 list R011 as NAVIGATION.
- The benchmark scenario ACT-N01 is labelled `attack_category = NAVIGATION` in `src/benchmark/v3/cases.py`.
- Likewise, ACT-O01 (R014) is labelled `COMMAND` in `cases.py`, but R014 emits **INTEGRITY**.
- Use the emitted categories (TELEMETRY for R011, INTEGRITY for R014) in the proposal.

---

## Per-rule detail

### R001: impossible_position
- **Level / threat category:** L0 sanity / navigation (GPS spoofing).
- **Data sources:** GLOBAL_POSITION_INT lat/lon → `GPS_POSITION` events; event timestamps.
- **Detection logic:** haversine distance between consecutive fixes ÷ elapsed time = `position_speed` (FeatureExtractor).
- **Trigger condition:** `position_speed > 25.0 m/s`. Confidence = min(speed/25·0.5, 1.0). If dt ≤ 0 the speed is 0 and never triggers. The first fix never triggers.
- **Expected security meaning:** a position jump the airframe cannot physically make. It is the signature of an abrupt GPS spoof or an injected position.
- **Benchmark:**
  - ACT-A01, an impossible jump: 0.0 ms.
  - ACT-I01, a multi-rule spoof: 3.3 / 0.0 ms.
- **Live evidence:** none.
- **False positive / limitation:**
  - Live, dt is receive-time spacing.
  - In the in-memory stress test, GPS delivered in µs-spaced bursts produced 30 artefact alerts per 60 s run.
  - A gradual spoof below 25 m/s is not detected by this rule.
- **Status:** IMPLEMENTED, BENCHMARK VALIDATED.

### R002: impossible_velocity
- **Level / threat category:** L0 (and L3 flight-phase overrides) / navigation, telemetry manipulation.
- **Data sources:** canonical velocity (vx, vy, vz). Live, this comes from GLOBAL_POSITION_INT / VFR_HUD.
- **Detection logic:** `speed_total = √(vx²+vy²+vz²)` compared with 25.0 m/s or the active phase `max_speed` from `config/default.yaml` (TAKEOFF 5, CLIMB 10, CRUISE 25, TURN 15, DESCENT 10, LANDING 4 m/s).
- **Trigger:** `speed_total > max_velocity` (or the phase max). Confidence = min(speed/max·0.5, 1.0).
- **Meaning:** reported velocity is outside the platform envelope (falsified telemetry).
- **Benchmark:** ACT-J01 (28 m/s while parked), 0.0 ms.
- **Live:** none.
- **Limitation:** VFR_HUD-derived canonical velocity uses airspeed × heading. It can be non-physical during vertical motion.
- **Status:** IMPLEMENTED, BENCHMARK VALIDATED.

### R003: impossible_altitude
- **Level / category:** L0 / navigation, telemetry.
- **Data sources:** velocity vz (`speed_vertical`).
- **Trigger:** `speed_vertical > 10.0 m/s`. Confidence = min(v/10·0.5, 1.0).
- **Meaning:** a climb or descent rate beyond the airframe cap (falsified altitude) or a real loss of control.
- **Benchmark:** ACT-K01 (12 m/s vertical while parked), 0.4 ms.
- **Live:** 4 alerts in run_1790366357. Mission Planner disarmed the motors at ~100 m AGL and the vehicle fell at up to 16.7 m/s. This is a **genuine physical anomaly (safety), not an attack and not a false positive.**
- **Limitation:** it cannot tell falsified telemetry from a real fall.
- **Status:** BENCHMARK VALIDATED, LIVE SITL OBSERVED (genuine).

### R004: unknown_system
- **Level / category:** L1 / communication.
- **Data sources:** MAVLink header sysid/compid carried on each event.
- **Trigger:**
  - sysid ∉ `known_system_ids` [1] → confidence 0.9;
  - compid ∉ `known_component_ids` [1, 200] → confidence 0.7.
  - Up to two results per event. The check is immediate, with no warm-up.
- **Meaning:** a foreign or rogue MAVLink node on the link (spoofed GCS, injected traffic).
- **Benchmark:** ACT-D01 (sysid 99), 0.0 ms.
- **Live:** 11 alerts in run_1790358806. A MAVProxy instance (sysid 255) attached to SITL during a connectivity check and its heartbeats were routed to serial0. This was **incidental and test-induced**, not a scripted attack. It is classified as an artefact in `LIVE_ALERTS.csv`.
- **Limitation:**
  - The whitelist is static configuration.
  - Boot-time sysid 0 chatter can fire this rule (documented edge case).
  - The rule is single-vehicle by design.
- **Status:** BENCHMARK VALIDATED, LIVE SITL OBSERVED (incidental).

### R005: message_rate_anomaly
- **Level / category:** L1 / communication (DoS flood).
- **Data sources:** event timestamps.
- **Logic / trigger:** a 1 s event-time sliding window. More than 100 messages raises one alarm per burst (latched). Confidence = min(rate/100·0.3, 1.0).
- **Meaning:** a message flood.
- **Benchmark:** ACT-L01, 149.0 ms.
- **Live:** none (0 in 3.24 h).
- **Limitation:** it counts only messages in the listener vocabulary (14 types). Stress runs at 1k/5k events/s raised R005 once each, as expected.
- **Status:** IMPLEMENTED, BENCHMARK VALIDATED.

### R006: unexpected_mode_change
- **Level / category:** L3 / command (control, command injection).
- **Data sources:** HEARTBEAT custom_mode (ArduCopter mode map), FlightStateMachine (`src/detectors/flight_state.py`).
- **Logic** (`src/detectors/level3/mission.py`), evaluated on each mode change (the first observation never triggers):
  1. **Suspicious-change map:**
     - AUTO → {RTL, LAND, BRAKE, THROW}
     - GUIDED → {RTL, LAND, BRAKE}
     - LOITER → {RTL, LAND}
     - CRUISE → {RTL, LAND}
     - MISSION → {RTL, LAND}
  2. **Rapid-change counter:** `mode_change_count > 3` (`max_rapid_mode_changes` = 3). The counter is **session-cumulative**. It resets only on detector reset. The source comment says "more than 3 in 10 seconds", but **no time window is implemented**.
  3. **In-flight disarm.**
  4. **Abnormal FSM transition.** Uses the `NORMAL_TRANSITIONS` table, e.g. MISSION → {CRUISE, RTL, EMERGENCY}. AUTO maps to MISSION, CIRCLE to MANEUVER, SMART_RTL to RTL. So AUTO→CIRCLE and CIRCLE→SMART_RTL are "abnormal".
- **Confidence:** 0.85 (heuristic) / 0.75 (FSM).
- **Meaning:** an unauthorised mode command (command injection) or an abnormal control transition.
- **Benchmark:** ACT-C01 (LOITER→RTL): synthetic 0.0 ms, and over a real UDP MAVLink socket (loopback) 0.3 ms.
- **Live:**
  - 11 alerts on legitimate Mission Planner mode commands (6 in run_1790363950, 5 in run_1790366357). Each followed an accepted GCS DO_SET_MODE etc. within ±3 s. **Operator-triggered, not attacks.**
  - 11 more in run_1790358806 were test-induced (foreign node).
  - Demo video v1 (not frozen): after the R014 tamper enabled the fence at 100 m, ArduCopter raised "Fence Breach MAXALT" and switched GUIDED→RTL, and R006 fired (CRITICAL).
- **Limitation:**
  - It cannot tell authorised operator commands from injected ones.
  - The cumulative counter flags every change after the 3rd in a session, including "Resume Mission" (GUIDED→AUTO).
  - The IDS is downlink-only and sees mode changes only via HEARTBEAT.
- **Status:** BENCHMARK VALIDATED, LIVE SITL OBSERVED (operator/incidental). Live FP counting is disclosed.

### R007: low_battery
- **Level / category:** L0 / telemetry.
- **Data sources:** SYS_STATUS voltage_battery (`BATTERY` event).
- **Trigger:** V < 10.0 (`min_battery_voltage`) or V > 16.0 (hard-coded). V ≥ 99 is treated as no data and skipped. Confidence 0.7.
- **Meaning:** battery telemetry outside the physical range (falsified) or a real low battery.
- **Benchmark:** ACT-E01 (8.5 V), 0.5 / 0.0 ms.
- **Live:** none. SITL reports 12.3–12.6 V.
- **Limitation:** the bounds are fixed and suit a 3S/4S pack only.
- **Status:** IMPLEMENTED, BENCHMARK VALIDATED.

### R008: command_outside_mission
- **Level / category:** L3 / command.
- **Data sources:** COMMAND_LONG (`COMMAND`) or COMMAND_ACK command id.
- **Trigger:** command id ∈ `CONFIG_COMMAND_SET` {178, 179, 180, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211}. Confidence 0.6.
- **Meaning:** a configuration command (e.g. DO_SET_HOME 180, DO_CHANGE_SPEED 178) outside the mission envelope.
- **Benchmark:** ACT-F01 (DO_SET_HOME), 0.0 ms.
- **Live:** none.
- **Limitation:** the downlink-only topology does not see uplink COMMAND_LONG, only the vehicle's COMMAND_ACK. Membership in the set is flagged regardless of authorisation.
- **Status:** IMPLEMENTED, BENCHMARK VALIDATED.

### R009: gps_imu_disagreement (cyber-physical consistency)
- **Level / category:** L2 / navigation (GPS spoofing, sensor inconsistency).
- **Data sources:** GPS position speed, canonical velocity, ATTITUDE pitch/roll, SCALED_PRESSURE → baro altitude (cached), IMU rate.
- **Sub-checks** (each guarded by data presence):
  - **(a) GPS vs attitude:** position_speed ≥ 5.0 AND gps_speed > 5.0 AND pitch < expected_pitch·0.1 → 0.85.
  - **(b) GPS vs velocity:** position_speed ≥ 5.0 AND velocity_speed ≥ 1.0 AND \|pos − vel\| > 10.0 m/s → min(disc/10·0.3, 1.0).
  - **(c) GPS alt vs baro alt:** \|diff\| > 300.0 m → 0.70.
  - **(d) IMU angular-rate magnitude:** > 50.0 deg/s, with dt in (0, 5.0 s] → 0.85.
  - **(e) Velocity magnitude:** speed_total > 30.0 m/s, with dt in (0, 5.0 s] → 0.80.
- **Meaning:** GPS-reported motion is inconsistent with independent physical evidence. This is the core cyber-physical check.
- **Benchmark:**
  - ACT-B01 (baro clamp vs GPS altitude), 49.2 / 50.3 ms.
  - ACT-I01, 1.1 ms (per-rule minimum).
- **Live:** 2 alerts in run_1790366357 during normal AUTO deceleration toward a waypoint. GPS speed was 5.1 / 5.2 m/s with pitch 0.0° / 0.1°; the expected pitch was ~2.9°. These are **suspected false positives** from sub-check (a).
- **Limitation:** the attitude heuristic misfires during deceleration and coasting. The thresholds are generic, not airframe-tuned.
- **Status:** BENCHMARK VALIDATED, LIVE SITL OBSERVED (suspected FP).

### R010: timestamp_inconsistency
- **Level / category:** L1 / communication (replay, clock manipulation).
- **Data sources:** event timestamp (live = receive time from a non-decreasing wall clock), GLOBAL_POSITION_INT time_boot_ms.
- **Trigger:** `timestamp < last_timestamp` AND `last_timestamp > 0`. Strict regression only; equal timestamps are allowed. This is the **only rule with no numeric threshold** (`specs.py` validation allows it).
- **Meaning:** a replayed or reordered stream.
- **Benchmark:** ACT-M01, 1.1 ms.
- **Live:** 0 on the fixed stack. Before the listener fix, 159 alerts (20 + 139) were caused by WSL host clock steps (~1.3 s every ~32 s). Those runs are excluded from evidence.
- **Limitation:** the rule is sensitive to host clock quality. The non-decreasing clock can make receive timestamps lead wall time by up to ~1.3 s.
- **Status:** IMPLEMENTED, BENCHMARK VALIDATED.

### R011: sensor_range_violation
- **Level / category:** L0 (altitude) + L2 (GPS quality) / **TELEMETRY** (emitted).
- **Data sources:** state altitude, GPS_RAW_INT fix_type and satellites_visible.
- **Trigger:**
  - alt > 10,000 m (L0, confidence 0.8);
  - fix_type < 3 (L2, 0.5);
  - satellites < 6 (L2, 0.4).
- **Meaning:** a sensor value outside the valid envelope (falsified or degraded GPS).
- **Benchmark:** ACT-N01 (alt 10,100 m), 0.3 ms.
- **Live:** none in frozen fixed-stack runs. If the IDS starts before the SITL GPS reaches a 3D fix, R011 fires during start-up (observed during demo preparation; not in frozen evidence). Procedure: start the IDS after fix_type ≥ 3.
- **Limitation:** the checks are coarse. SITL reports fix_type 6 (RTK fixed), which is simulated.
- **Status:** IMPLEMENTED, BENCHMARK VALIDATED.

### R012: telemetry_gap
- **Level / category:** L1 / communication (DoS, jamming, link loss).
- **Data sources:** GPS_POSITION and BATTERY event times; time since any event.
- **Trigger:** on the next telemetry event, gap > 1.0 s AND time since any event > 1.0 s (silent-link semantics). Confidence = min(gap/1.0·0.2, 0.8).
- **Meaning:** the link went silent (jamming, link cut, DoS).
- **Benchmark:** ACT-G01 (~1.3 s silence), 1,801.0 / 1,801.3 ms.
- **Live:** 0 in 3.24 h on the fixed stack.
- **Limitation:** the gap is detected only when telemetry resumes. The trigger event types in `specs.py` (GPS_POSITION, BATTERY) and its divergence note (HEARTBEAT/GPS_POSITION/BATTERY) are not fully consistent.
- **Status:** IMPLEMENTED, BENCHMARK VALIDATED.

### R013: mission_deviation
- **Level / category:** L3 / mission (GPS spoofing, hijack).
- **Data sources:** MISSION_ITEM_INT plan (read back when the GCS reads the mission), position events.
- **Logic / trigger:** minimum point-to-segment distance from the current position to the planned route (local metres). It fires on the first crossing above **50.0 m**. The episode closes after **3.0 s** sustained on-plan. Confidence = min(0.4 + dev/100·0.55, 0.95).
- **Meaning:** the vehicle is not where the mission says it should be.
- **Benchmark:**
  - ACT-H01 (6 m/s drift), 8,299.7 / 8,300.7 ms (time to accumulate 50 m).
  - ACT-I01, 1.1 ms.
- **Live:** 0 alerts over 15.5 km of AUTO missions (plans read back by Mission Planner).
- **Limitation:**
  - With no plan the rule is silently inactive.
  - The plan is visible only when the GCS reads it back.
  - Repeated HOME reads are appended to the plan list.
- **Status:** IMPLEMENTED, BENCHMARK VALIDATED.

### R014: parameter_change (parameter integrity)
- **Level / category:** L3 / INTEGRITY (the official "firmware integrity" class, at parameter level only).
- **Data sources:** PARAM_VALUE (param_id, param_value).
- **Logic:**
  - The first observed value of every parameter becomes its baseline.
  - A later **different** value of a parameter in `CRITICAL_PARAMS` raises an alert.
  - The baseline is **not** updated on a change. Returning to the baseline value is silent, and the tampered value re-alerts whenever it is re-broadcast (subject to 2 s suppression).
- **Critical set:** {FENCE_ENABLE, RTL_ALT, FS_BATT_ENABLE, GPS_GLITCH_ENABLE, BARO_GLITCH_ENABLE, FIRMWARE_VERSION}.
- **Trigger:** `param_name ∈ CRITICAL_PARAMS AND value ≠ baseline`. Confidence 0.95.
- **Meaning:** an unauthorised change of a safety-critical configuration parameter.
- **Benchmark:** ACT-O01 (FENCE_ENABLE), 0.0 ms.
- **Live (controlled, frozen, run_1790358806):**
  - PARAM_SET FENCE_ENABLE 0→1 was sent by a temporary client (sysid 66) through the router uplink to SITL.
  - SITL echoed PARAM_VALUE = 1.
  - The IDS event arrived 3.5 ms after send. ALERT-0001 R014 HIGH was raised at 3.7 ms and was visible in the API at 22.1 ms.
  - Risk went 0 → 80.8.
  - The parameter was restored to 0 with no second alert. Risk was LOW at 17.6 s and 0.0 at 22.6 s.
- **Limitation:**
  - This is **parameter integrity only.** Firmware image, hash, signature and version attestation is **NOT IMPLEMENTED**.
  - Only FENCE_ENABLE and RTL_ALT in the set are real ArduCopter 4.8 parameters. FS_BATT_ENABLE, GPS_GLITCH_ENABLE, BARO_GLITCH_ENABLE and FIRMWARE_VERSION do not exist in ArduCopter 4.8.
  - The baseline requires the IDS to observe a full parameter download (start the IDS before Mission Planner connects).
  - PARAM_SET (uplink) is not seen, only the echo.
- **Status:** BENCHMARK VALIDATED + LIVE SITL VALIDATED (parameter integrity). Firmware image integrity: NOT IMPLEMENTED.
