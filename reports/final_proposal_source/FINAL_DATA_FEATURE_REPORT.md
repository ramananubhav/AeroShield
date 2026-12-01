# AERO-SHIELD: final data, feature and sensor report

Raw source material.

**Sources:**
- `src/ingestion/mavlink_listener.py`
- `src/features/extractor.py`
- `src/core/ids_service.py`
- `scripts/mavlink_router.py`
- MASTER §6

**Principle:**
- AERO-SHIELD sees **only MAVLink messages emitted by the vehicle** (downlink) in the current topology.
- It has **no direct access to physical onboard sensors** (IMU, barometer, GNSS receiver).
- "Sensor" values are the autopilot's own reports of them. In SITL they are simulated.

## 1. MAVLink telemetry sources

| Data item | MAVLink source | Fields | Canonical event | Used by |
|---|---|---|---|---|
| Heartbeat / armed / mode | HEARTBEAT (sysid 1) | `base_mode & SAFETY_ARMED`, `custom_mode` → ArduCopter mode name | HEARTBEAT | R006 (mode), FSM, R004 (ids), UI ARM/MODE, link age |
| GPS position | GLOBAL_POSITION_INT | `lat`, `lon` (1e-7°), `alt` AMSL (mm), `relative_alt` (mm), `vx/vy/vz` (cm/s), `hdg`, `time_boot_ms` | GPS_POSITION | R001, R009, R013, R012, R010; UI LAT/LON/ALT; distance |
| GPS quality | GPS_RAW_INT | `fix_type`, `satellites_visible`, `eph` (HDOP) | GPS_QUALITY | R011 (fix < 3, sats < 6); UI |
| Altitude (relative) | GLOBAL_POSITION_INT | `relative_alt` → m | (field) | UI "ALT (REL HOME)" (same as Mission Planner "Altitude") |
| Altitude (baro) | SCALED_PRESSURE | `press_abs` → ISA altitude | cached, no event | R009 sub-check (c) |
| Velocity / speed | VFR_HUD; GLOBAL_POSITION_INT | `groundspeed`, `airspeed`, `climb`, `heading`; vx/vy/vz | VFR_HUD | R002, R003, R009; UI GND SPEED |
| Heading | VFR_HUD / GLOBAL_POSITION_INT | `heading` / `hdg` | (field) | UI HDG, map heading vector |
| Attitude | ATTITUDE | roll, pitch, yaw (deg); rates | ATTITUDE | R009 (a), (d) |
| Battery | SYS_STATUS | `voltage_battery`, `current_battery`, `battery_remaining` | BATTERY | R007; R012 (telemetry event); UI |
| Parameters | PARAM_VALUE | `param_id`, `param_value` | PARAM_VALUE | R014 baseline and change |
| Commands | COMMAND_ACK (downlink); COMMAND_LONG (only if present on the downlink) | `command`, `result` | COMMAND_ACK / COMMAND | R008; operator-action attribution |
| Mission state | MISSION_CURRENT | `seq` → `WP<seq>` | MISSION_STATE | UI mission tab |
| Mission plan | MISSION_ITEM_INT | `x`, `y` (1e-7°), `z` (m) | MISSION_ITEM | R013 plan (only when the GCS reads the plan back) |
| Home | HOME_POSITION | lat, lon, alt | cached, no event | UI home distance |
| Text | STATUSTEXT | `text` | STATUSTEXT | operator/vehicle event attribution (e.g. "Disarming motors") |
| Source identity | MAVLink header | sysid, compid | all events | R004 |

**Router-requested stream rates** (SET_MESSAGE_INTERVAL):

| Messages | Rate |
|---|---|
| GLOBAL_POSITION_INT, GPS_RAW_INT, VFR_HUD, ATTITUDE | 5 Hz |
| SYS_STATUS | 2 Hz |
| MISSION_CURRENT | 1 Hz |
| HOME_POSITION | 0.2 Hz |

Observed aggregate event rate: **17.6 events/s** (live profile).

**SITL-specific values:**
- GPS fix_type 6 (RTK FIXED, simulated) with 10 satellites and HDOP ~1.2.
- Battery ~12.3–12.6 V with `battery_remaining` 0%.
- These are simulator artefacts, not hardware capability.

## 2. Timestamps and event quality

- **Event timestamp (live)** = local receive time from a **non-decreasing wall clock** (`_MonotonicWallClock`).
  - Guards against WSL host clock steps (~1.3 s every ~32 s).
  - Receive timestamps can lead true wall time by up to ~1.3 s.
- **Source timestamps:** `time_boot_ms` in GLOBAL_POSITION_INT is carried in the payload.
- **Canonical event model:** `UAVEvent` (frozen) has `event_id`, `timestamp`, `drone_id`, `flight_id`, `source`, `event_type`, `severity`, `position`, `velocity`, `attitude`, `heading`, `flight_mode`, `armed`, `mission_state`, `system_id`, `component_id`, `message_type`, `gps_quality`, `battery`, `command`, `firmware_version`, `configuration`, `raw_payload`, `evidence_id`.
- **Quality / age / confidence available to the UI and API:**
  - listener `last_receive_time`, `last_heartbeat_time`, `heartbeat_age_s`;
  - listener counters: messages_received, events_emitted, events_dropped, errors, callback_errors, queue_size;
  - telemetry `last_position_time`, `last_event_time`.
- **Detection confidence** is per rule (base confidence or a scaled formula; see FINAL_RULE_CATALOGUE.md). It feeds fusion as risk points × confidence.

## 3. Feature extraction and normalization

- **`Normalizer.normalize(event)`** updates `UAVState`: last and previous position, velocity, attitude, battery, mode, armed, known ids, message-rate counters.
- **`FeatureExtractor.extract(state)`:**
  - `position_speed` = haversine(prev, current) / dt, where dt ≤ 0 gives 0;
  - `distance_from_prev`;
  - `speed_horizontal` = √(vx²+vy²);
  - `speed_vertical` = |vz|;
  - `speed_total` = √(vx²+vy²+vz²).
- **Message rate:** a 1 s event-time window (R005).
- **State tracking:**
  - FlightStateMachine: 15 phases, from DISARMED through EMERGENCY, with `NORMAL_TRANSITIONS`;
  - mode-change counter; parameter baseline dictionary; mission waypoint list and deviation episode;
  - last telemetry time and last any-event time (R012).
- **Service-level telemetry tracker** (`IDSService`, for API/UI only, not detection):
  - position only from GPS_POSITION;
  - relative_alt, groundspeed, airspeed, climb_rate, current_waypoint, home;
  - mission_state only from MISSION_STATE.
- **Known quirk (frozen, not changed):** canonical velocity derived from VFR_HUD uses airspeed × heading. It is non-physical during vertical motion (free fall).

## 4. Dataset / benchmark strategy (current)

| Data | Type | Size | Labels | Use |
|---|---|---|---|---|
| Benchmark V3 attack streams | deterministic synthetic (+1 UDP loopback) | 25 records, 18–198 events each | ground-truth window + expected rules | detection accuracy, latency |
| Benchmark V3 benign | deterministic synthetic | 60 events / 2.95 s | benign | benchmark FPR |
| Benchmark V3 sustained | synthetic | 400 / 3,017 / 3,037 events | none | throughput |
| Legacy scenarios S00–S11 | synthetic (`src/scenarios/`) | — | per scenario | regression tests |
| Live SITL recordings | real MAVLink from ArduCopter SITL | 210,265 events, 3.24 h, 15.5 km (fixed stack) | alerts classified post-hoc (`LIVE_ALERTS.csv`) | live FP, distance, resources |
| Paced stress stream | synthetic, in-memory | 60,040–300,300 events per run | none | efficiency |
| ArduPilot DataFlash logs (DHS corpus) | recorded real logs, external | README states 26 `.bin` files / 71,100 events (**not re-verified in this freeze**; files outside the package → 5 skipped tests) | none | replay path |

**No real-drone data is part of the frozen evidence. No ML training dataset exists.** The detector is rule-based.

## 5. Replay mode and active harness

- **Replay:**
  - `main.py replay <file.bin>` runs `ArduPilotLogParser` (DataFlash FMT/GPS/ATT/BARO…, GPS week → Unix time), then UAVEvents, then IDSEngine.
  - `LogReplayer` (tlog via pymavlink) and `CSVReplayer` also exist.
  - Replay is not part of the frozen evidence.
- **Active harness** (`src/harness/`):
  - deterministic BASELINE → ATTACK → RECOVERY MAVLink-level streams;
  - attack introduced only after the baseline is flowing;
  - ground truth recorded independently of IDS output;
  - optional real UDP loopback transport (ACT-C01 in V3);
  - 30 tests passed.

## 6. Limits

- MAVLink downlink only. No raw sensors, no RF-layer data, no uplink.
- ArduCopter mode mapping only.
- Thresholds are generic, not per-airframe tuned.
- No labelled live attack corpus beyond the single R014 trial.
