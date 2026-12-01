# AERO-SHIELD: final architecture description

Raw source material. Current implementation (sections A–C) is kept separate from **FUTURE / DESIGN ONLY** (section D).

`docs/ARCHITECTURE.md` in the repo is **stale**. It says R014 and the dashboard are "not implemented yet", lists "75 tests" and gives a 4-command CLI. Do not use it as a source.

## A. Canonical runtime pipeline (IMPLEMENTED, LIVE SITL VALIDATED)

```
                ┌──────────────────────── Ground station (laptop, WSL2 Ubuntu 22.04) ───────────────────────┐
ArduCopter SITL │  scripts/mavlink_router.py                                                                  │
 (TCP 5760) ────┼─► TCP client ─┬─UDP◄►─ Mission Planner (Windows :14551, bidirectional GCS)                 │
                │               └─UDP──► 127.0.0.1:14552 (vehicle downlink only, passive tap)                 │
                │                          │                                                                  │
                │   ① MAVLinkListener  (src/ingestion/mavlink_listener.py, background thread)                │
                │        14 message types → one conversion path → canonical UAVEvent                         │
                │        non-decreasing receive clock; counters (received/emitted/dropped/errors)            │
                │                          ▼                                                                  │
                │   ② IDSService._process_event  (src/core/ids_service.py)                                    │
                │        telemetry tracker (for API/UI) · event buffer · per-run forensic JSONL               │
                │                          ▼                                                                  │
                │   ③ IDSEngine.process_event  (src/engine.py) — canonical "Path A", per-event timing          │
                │        Normalizer → UAVState ; FeatureExtractor → features (src/features/extractor.py)      │
                │        L0 SanityDetector        R001 R002 R003 R007 R011(alt)                                │
                │        L1 CommunicationDetector R004 R005 R010 R012                                          │
                │        L2 CyberPhysicalDetector R009 (5 sub-checks) + R011(GPS fix/sats)                     │
                │        L3 MissionDetector       R006 (+FlightStateMachine) R008 R013 R014 (+R002 phase)     │
                │        RiskFusionEngine  (src/fusion/risk_fusion.py)                                         │
                │        AlertGenerator    (src/alerting/alert_generator.py) → runs/alerts.jsonl              │
                │                          ▼                                                                  │
                │   ④ FastAPI :5000  (src/main.py, src/api/routes.py)                                          │
                │        /api/ids/status · telemetry · alerts · events · risk_score/{id} · mission · rules ·   │
                │        threats · acknowledge/{id} · start · stop · simulate · event · scenarios ; /health    │
                │                          ▼                                                                  │
                │   ⑤ Streamlit operator dashboard :8501 (src/dashboard/app.py, 1 Hz fragment polling)        │
                └─────────────────────────────────────────────────────────────────────────────────────────────┘
```

### Component notes

**MAVLinkListener**

Message types handled:

| MAVLink message | Canonical event / use |
|---|---|
| HEARTBEAT | HEARTBEAT |
| GLOBAL_POSITION_INT | GPS_POSITION |
| ATTITUDE | ATTITUDE |
| GPS_RAW_INT | GPS_QUALITY |
| SYS_STATUS | BATTERY |
| VFR_HUD | VFR_HUD |
| COMMAND_ACK | COMMAND_ACK |
| COMMAND_LONG | COMMAND |
| MISSION_CURRENT | MISSION_STATE |
| MISSION_ITEM_INT | MISSION_ITEM (z in metres) |
| STATUSTEXT | STATUSTEXT |
| PARAM_VALUE | PARAM_VALUE |
| SCALED_PRESSURE | cached baro altitude, no event |
| HOME_POSITION | cached home, no event |

Other behaviour:
- State machine: STOPPED → CONNECTING → CONNECTED → LISTENING → STOPPING.
- Bounded queue (10,000), used only by generator consumers. The live path calls back directly.

**UAVEvent / UAVState** (`src/models/__init__.py`, frozen canonical contract)
- One event model is shared by live MAVLink, the DataFlash parser, the log replayer, synthetic scenarios, the active harness and the REST ingest endpoint.

**Normalizer / FeatureExtractor**
- Maintains UAVState: last position, velocity, attitude, battery, mode, known ids, message counts.
- Features: position_speed (haversine / dt), distance_from_prev, speed_horizontal, speed_vertical, speed_total.

**Detectors**
- 4 levels, 14 rules. There is **no L4**.

**Cyber-physical consistency (L2 R009)**
- GPS vs attitude.
- GPS position speed vs reported velocity.
- GPS altitude vs barometric altitude.
- IMU angular-rate magnitude.
- Velocity magnitude.

**Mission / intent (L3)**
- FlightStateMachine transition table.
- Suspicious-mode map.
- Config-command set.
- Plan deviation (point-to-segment, episode gating).
- Critical-parameter baseline.

**RiskFusionEngine**
- Risk points per category: communication 70, navigation 95, command 95, telemetry 60, mission 80, integrity 85, cyber_physical 85.
- Each detection adds points × confidence. The total is capped at 100.
- Per-category decay: communication 0.1; telemetry 0.05; others 0.02. It is multiplied by the time since the category was last seen and applied on each event.
- Levels: LOW 0–30, ELEVATED 31–60, HIGH 61–80, CRITICAL 81–100.
- An alert is emitted when risk ≥ 15.

**AlertGenerator**
- Keeps the best detection per rule per event.
- Same-rule 2 s burst suppression.
- Alert fields: id, timestamp, rule, category, severity (risk band), confidence, detector, flight phase, title, description, indicators, supporting data, recommended action.

**Legacy Path B**
- `src/detection/rule_engine.py`, `consistency.py` and `src/alerting/risk_score.py` remain in the tree for traceability.
- They are **not constructed or executed** at runtime. `src/detection/specs.py` documents the reconciliation.

## B. Deployment as implemented (ground-based, CURRENT)

- **Placement:** passive monitor on the ground station, next to the GCS. It reads the vehicle downlink via a UDP tap from the MAVLink router.
- **What it does not do:**
  - it does not transmit to the vehicle;
  - it does not modify flight-controller firmware;
  - it does not block traffic (detection and alerting only).
- **Router** (`scripts/mavlink_router.py`):
  - single TCP client to SITL serial0 (5760);
  - UDP fan-out: GCS bidirectional, IDS downlink-only;
  - stream-rate negotiation via SET_MESSAGE_INTERVAL;
  - HEARTBEAT wait and stream re-request;
  - reconnect loop;
  - endpoints configurable via environment: `AERO_MAVLINK_SOURCE`, `AERO_ROUTER_GCS_IN`, `AERO_ROUTER_GCS_OUT`, `AERO_ROUTER_IDS_OUT`, `AERO_GCS_HOST`, `AERO_GCS_PORT`.
- **Mission Planner interoperability:**
  - Mission Planner 1.3.83 remains the GCS: arm, modes, mission upload/read, parameter read/write.
  - The IDS observes the vehicle's responses (COMMAND_ACK, PARAM_VALUE, MISSION_ITEM_INT).
  - Validated over 3.24 h / 15.5 km of SITL operation.
- **Current SITL setup:**
  - ArduCopter V4.8.0-dev (6784e2ff), quad `+`.
  - `sim_vehicle.py -v ArduCopter -L AERO_SHIELD --speedup 1 --no-mavproxy`.
  - Home 23.1001687, 72.6021409, 60 m.
- **Visibility constraint:** downlink-only. Uplink commands are inferred from vehicle echoes and acks.
- **Other runtime modes** (`main.py`): `demo | benchmark | live | replay | status | dashboard | live-api`.
  - Replay parses ArduPilot DataFlash `.bin` via `src/ingestion/ardupilot_parser.py`.
  - The REST `/api/ids/event` ingests UAVEvents (not used for any live evidence).

## C. Validation/benchmark architecture (IMPLEMENTED)

- Benchmark V3 (`src/benchmark/v3/`):
  - `cases.py` (J01–O01 generators);
  - `runner.py`;
  - `latency.py` (T0–T4 layers);
  - `association.py` (alert ↔ ground truth);
  - `distance.py` (stream-implied distance);
  - `metrics.py`, `stats.py`, `manifest.py`, `report.py`.
- Active harness (`src/harness/`):
  - deterministic BASELINE → ATTACK → RECOVERY MAVLink-level streams (A01–I01);
  - optional real UDP loopback transport.

## D. Future architecture (DESIGN / FUTURE ONLY: not implemented, not validated)

| Item | Description | Status |
|---|---|---|
| Onboard / companion-computer IDS | same IDSEngine on a companion computer (e.g. Raspberry Pi / Jetson class) connected to the flight-controller serial port; would see the full link including uplink | FUTURE (no ARM measurement exists) |
| Hybrid onboard + ground | lightweight L0/L1 onboard; L2/L3 + fusion + dashboard on the ground; alert sync | FUTURE |
| Uplink visibility | mirror GCS→vehicle traffic to the IDS (router change) so R008/R006/R014 see commands directly | FUTURE |
| Secure alerting | TLS + authentication on the API; signed alerts; MAVLink 2 message signing | FUTURE (current: HTTP, no auth, CORS *) |
| Firmware integrity | AUTOPILOT_VERSION / firmware hash attestation, signed images | FUTURE (current: parameter integrity only) |
| Multi-vehicle | per-sysid state and risk | FUTURE (current: single UAV, known sysid {1}) |
| PX4 support | PX4 mode mapping and parameter names | FUTURE |
| Response actions | GCS integration for automated countermeasures | FUTURE |
| Log management | rotation, tamper-evident logs | FUTURE |
