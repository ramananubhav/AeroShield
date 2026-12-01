# AERO-SHIELD — Architecture (Stage-1 release)

Stage-1 deployment: ground-based, single-UAV, passive MAVLink IDS on a
laptop. No onboard component exists in this release.

## 1. Runtime topology

```
ArduCopter SITL ──MAVLink v2 (TCP 5760, serial0, single client)──► ┌─────────────────────┐
(simulated vehicle, │                                              │ scripts/            │
 simulated sensors, │  SET_MESSAGE_INTERVAL stream negotiation,   │ mavlink_router.py   │
 GPS, physics)      │  reconnect + re-request until               │                     │
                    │  GLOBAL_POSITION_INT arrives                └────────┬────────────┘
                    │                                                     │
                    │                              ┌──────────────────────┼──────────────────────┐
                    │                              │ bidirectional        │ passive downlink only│
                    │                              ▼                      ▼                      │
                    │                    Mission Planner          AERO-SHIELD IDS                │
                    │                    Windows host             127.0.0.1:14552                │
                    │                    UDP 14551                │                              │
                    │                    (telemetry out,          │ MAVLinkListener → UAVEvent   │
                    │                     commands in)           │ → IDSService → IDSEngine      │
                    │                                            │                              │
                    │                                     Normalizer / UAVState tracker         │
                    │                                            │                              │
                    │                                     L0 sanity (R001,R002,R003,R007,R011)  │
                    │                                            │                              │
                    │                                     L1 communication                      │
                    │                                            │ (R004,R005,R010,R012)        │
                    │                                            │                              │
                    │                                     L2 cyber-physical (R009,R011)         │
                    │                                            │                              │
                    │                                     L3 mission/control                    │
                    │                                            │ (R006,R008,R013,R014)        │
                    │                                            ▼                              │
                    │                                     RiskFusionEngine (0–100 +             │
                    │                                      LOW/ELEVATED/HIGH/CRITICAL)          │
                    │                                            ▼                              │
                    │                                     AlertGenerator (+ForensicCapture      │
                    │                                      → JSONL per-run logs)                │
                    │                                            │                              │
                    │                                     ┌──────┴──────┐                       │
                    │                                     ▼             ▼                       │
                    │                               FastAPI :5000   Streamlit :8501              │
                    │                               (/api/ids/*)   (Security + Mission tabs)    │
```

## 2. Pipeline stages

1. **Ingestion** — `src/ingestion/mavlink_listener.py` converts live MAVLink
   (or `.bin` replay / synthetic generators) into the canonical `UAVEvent`
   (`src/models/__init__.py`, frozen).
2. **Normalization / state** — `src/features/extractor.py` updates `UAVState`
   (position, velocity, attitude, battery, GPS quality, mode, known system
   IDs) and derives features (position speed, climb rate, gaps, rates).
3. **Detection** — one pass through L0 → L1 → L2 → L3. Rule semantics,
   thresholds, and reason codes are frozen in `src/detection/specs.py`
   (R001–R014) and `config/default.yaml`.
4. **Fusion** — `src/fusion/risk_fusion.py` scores 0–100 with per-category
   decay; alert threshold 15.0.
5. **Alerting** — `src/alerting/alert_generator.py` emits `SecurityAlert`
   (rule ID, category, severity, confidence, reason codes, supporting
   features, evidence IDs). `detection_latency_ms` is always 0.0 in Stage-1 —
   it is not a measurement.
6. **Presentation** — FastAPI serves status/alerts/risk; Streamlit polls at
   1 Hz and renders telemetry, risk, map, and alert history.

The pipeline is deterministic: identical input events produce identical
alerts.

## 3. Visibility boundaries (Stage-1, frozen)

- The IDS sees **only vehicle-emitted MAVLink** (downlink). GCS→vehicle
  uplink (COMMAND_LONG, PARAM_SET, mission uploads) is **not** mirrored to
  it; only the vehicle's COMMAND_ACK / PARAM_VALUE / MISSION_ITEM_INT
  responses are visible.
- Mode mapping is ArduCopter-only. R014 tracks six parameter names, of which
  only FENCE_ENABLE and RTL_ALT are effective on ArduCopter 4.8; there is no
  firmware image attestation.
- Single-UAV design (known system ID {1}). No fleet logic.
- Detection only: no blocking, no mitigation, no closed/recovered alert
  state. API has no authentication or TLS (local use only). Logs are not
  tamper-evident and have no rotation.

## 4. FUTURE (not in this release)

- Onboard / companion-computer deployment (e.g. Raspberry Pi / Jetson class)
  reusing the same `IDSEngine` core; lightweight L0/L1 on edge with L2/L3 +
  fusion on ground (hybrid).
- PX4 mode/parameter mapping; multi-UAV monitoring; TLS/authenticated/signed
  alerts with MAVLink signing; tamper-evident log rotation; response
  integration with GCS software.

Any onboard/edge/hybrid wording elsewhere in historical docs refers to this
future work, not to Stage-1.
