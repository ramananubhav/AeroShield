# AeroShield — UAV Vulnerability Assessment, Intrusion Detection & Digital Forensics Platform

AeroShield is a unified ground-based UAV cybersecurity platform built around **Damn Vulnerable Drone (DVD)** as its controlled, isolated lab environment. It combines:

- **Live passive MAVLink & wire monitoring** via `tshark` + `mavlink_2_common.lua` on DVD's Docker bridge (`br-*`, `10.13.0.0/24`).
- **Four-level deterministic intrusion detection (`L0–L3`, `R001–R014`)** preserved from the validated Stage-1 core engine.
- **Structured UAV vulnerability assessment** (`VA-*` findings, CVSS v3.1 scores, `CONFIRMED` / `POTENTIAL` / `INFORMATIONAL` classes, live read-only checks against DVD endpoints and ArduCopter safety parameters).
- **Explainable, anti-double-counting Risk Fusion Engine v2** (severity weight, confidence, burst deduplication, cross-category correlation bonus, asset criticality, time decay).
- **Persistent SQLite incident management** (`DETECTED → CORRELATED → INVESTIGATING → RESOLVED` / `FALSE_POSITIVE`) linked to findings and forensic evidence.
- **Digital forensics evidence vault** (`runs/aeroshield.db` + `runs/forensics_vault/` read-only `0444` files) with SHA-256 hash chaining, HMAC-SHA256 manifest signatures, integrity verification, export, and a chain-of-custody audit log.
- **MITRE ATT&CK for ICS mapping** (`src/security/mitre_ics.py`) with justified mappings only (no forced mappings; e.g., `R007`, `VA-SIM-005`, `VA-NET-008`, and `VA-API-009` are explicitly marked `Unmapped`).
- **Automated research-grade evaluation & reporting** (`src/evaluation/evaluator.py`, `src/assessment/posture.py`, `src/reports/pdf_report.py`) separating synthetic multi-variant testing from live DVD benign wire baselines, computing a transparent 0–100 Security Posture Score, and generating downloadable PDF 1.4 assessment and incident reports with zero external PDF dependencies.
- **Event-driven DVD Flight Lifecycle & Post-Flight Log Analysis** (`src/flight/`) tracking real confirmed FC transitions (`IDLE → ARMED → TAKING_OFF → AIRBORNE → AUTOPILOT → RETURNING_HOME → LANDING → COMPLETED`), suppressing routine idle flight telemetry (`idle_suppressed_count`) while keeping security IDS 100% active during idle (`session_id=NULL` idle alerts), and generating 13-section read-only post-flight security reports (filling DVD's empty `post-flight-analysis.py`).
- **Aswasth-based Mission Planner & Fly Console** capable of loading saved DVD missions (`waypoints_circle.txt`), pulling/uploading missions directly on the DVD ArduCopter FC, and executing `AUTOPILOT_FLY`.
- **Professional dark SOC React + TypeScript dashboard** served alongside FastAPI on `http://localhost:5001`.

> **Safety & Validation Scope:** All live validation in this repository was executed against the isolated **Damn Vulnerable Drone (DVD)** Docker lab (`10.13.0.0/24`). No physical UAV, field deployment, or production TLS/KMS infrastructure is claimed. Historical Stage-1 benchmark artifacts remain frozen under `reports/` and `runs/benchmark/v3/BENCH-V3-FULL.jsonl`.

---

## Architecture Overview

See [docs/security/PLATFORM_ARCHITECTURE.md](docs/security/PLATFORM_ARCHITECTURE.md) for the full diagram and module breakdown.

```
Damn Vulnerable Drone (isolated Docker bridge 10.13.0.0/24)
  ├── simulator              (10.13.0.5 — :8000 Flask console, :8080 gzweb)
  ├── flight-controller      (10.13.0.2 — ArduCopter SITL :5762->5760)
  ├── companion-computer     (10.13.0.3 — mavlink-routerd :5760, Web :3000, SSH :2223, RTSP :554)
  └── ground-control-station (10.13.0.4 — MAVProxy :14551, QGC :14555)
              │
              │ passive AF_PACKET + PACKET_MR_PROMISC (ephemeral capture sidecar)
              ▼
AeroShield FastAPI + React Platform (:5001)
  ├── src/ingestion/         tshark_stream.py, dvd_service_client.py, mavproxy_tap.py
  ├── src/detectors/         L0 Sanity · L1 Communication · L2 Cyber-Physical · L3 Mission/Control
  ├── src/fusion/            risk_fusion.py (v2 explainable, burst-dedup, correlation bonus)
  ├── src/assessment/        scanner.py (read-only DVD probes + CVSS v3.1), posture.py (0-100 score)
  ├── src/evaluation/        evaluator.py (Dataset A synthetic corpus + Dataset B live baseline)
  ├── src/reports/           pdf_report.py (dependency-free PDF 1.4 assessment & incident reports)
  ├── src/flight/            lifecycle_manager.py, state_detector.py, session_manager.py, telemetry_collector.py, log_analyzer.py
  ├── src/incidents/         manager.py (persistent SQLite lifecycle & artifact links)
  ├── src/forensics/         evidence_store.py (SHA-256 chain + HMAC manifest + custody log)
  ├── src/security/          auth.py (API key RBAC: viewer/analyst/admin + CORS), mitre_ics.py
  ├── src/core/              ids_service.py, aswasth_gcs.py, wireshark_inspector.py, db.py
  └── frontend/              React 18 + TypeScript + Tailwind + Leaflet + Plotly
```

---

## Detection Evaluation (Controlled Lab Results)

Dataset A (controlled multi-variant synthetic corpus: 3 benign multi-phase runs / 60s / 1,020 events + 25 attack variants across `R001–R014`) and Dataset B (live idle DVD Docker-bridge wire capture) are reported separately. See [reports/evaluation/DETECTION_EVALUATION.md](reports/evaluation/DETECTION_EVALUATION.md) for the per-rule table and reproduce via `python scripts/evaluate_detection.py`.

| Evaluation | Dataset | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Before detector fixes | Dataset A (synthetic) | 22 | 3 | 3 | 39 | 0.8800 | 0.8800 | 0.8800 | 0.0714 |
| After detector fixes | Dataset A (synthetic) | 25 | 3 | 0 | 39 | 0.8929 | 1.0000 | 0.9434 | 0.0714 |
| Live DVD idle baseline (30s) | Dataset B (406 live events) | — | 0 | — | — | — | — | — | 0.0 FP/min (0.0 FP/1k) |

Fixes verified by evaluation and live capture:
- `R005` flood-latch bug fixed (`communication.py`): minimum alert confidence raised from `0.303` to `0.55` when rate exceeds threshold so `alerting.min_confidence=0.5` no longer drops active 130 Hz floods.
- `R006` in-flight disarm dead code fixed (`mission.py`): tracks `last_armed` transitions in active flight modes instead of checking nonexistent `DISARMED` mode string.
- `R009` IMU rate unit mismatch fixed (`cyber_physical.py`, `tshark_stream.py`): converts MAVLink `rad/s` rates to `deg/s` when tagged `imu_rates_unit="rad/s"`.
- Live wire sentinel/clock-sync filtering (`tshark_stream.py`): filters passive `SYSTEM_TIME` (`2`) and `TIMESYNC` (`111`) from `sysid=1, compid=191`, EKF Null-Island `(0,0)` `GLOBAL_POSITION_INT`, and uninitialized `SYS_STATUS` voltage (`0`/`65535 mV`) from IDS evaluation while keeping them logged in Telemetry Logs.
- Verified live `R004` detection post-filter: `POST /api/ids/dvd/attack/dvd-rogue-node` still triggers `R004` (`HIGH`) with real DVD source IPs (`10.13.0.1` TCP proxy, `10.13.0.4` GCS container UDP) and `0.268 ms` rule latency.

> The remaining `FP=3` on Dataset A is solely `R006` (`AUTO -> RTL`), preserved intentionally because Stage-1 compatibility test `tests/test_detection.py` pins `AUTO -> RTL` as suspicious.

---

## Dashboard Pages

| Section | Page | Capabilities |
|---|---|---|
| MONITOR | **Security Overview** | Live risk score, active incidents, UAV link/mode, GPS track, **Attack Surface Topology (DVD)**, **Security Posture Score**, PDF download |
| MONITOR | **Telemetry Logs** | Real-time `tshark` wire stream, `Alerts Only` view, Wireshark JSON, CSV/JSONL/PCAP export |
| MONITOR | **Flight Sensor Plots** | Live MAVProxy sensor telemetry waveforms |
| MONITOR | **Drone Simulator (8000)** | Embedded DVD simulator console on port `8000` |
| MONITOR | **Network Sources** | Observed container/IP traffic, flagged sources, pivot to Arkime query |
| SECURITY | **Vuln Assessment** | Live DVD scan, CVSS v3.1 findings, MITRE ATT&CK (ICS) mapping, `PDF Report` export, Confirmed/Potential/Informational filters, scan history |
| SECURITY | **Threat Detection** | Live detections (L0–L3), rule matrix (`R001–R014`), mission deviation |
| SECURITY | **Incident Investigation** | Persistent lifecycle (`DETECTED → CORRELATED → INVESTIGATING → RESOLVED`), **Attack-to-Evidence Correlation Flow**, `Incident PDF`, notes, `tshark`/PCAP inspection |
| SECURITY | **Digital Forensics** | Evidence browser, immutable snapshots (`0444`), SHA-256/HMAC integrity verification, custody log, JSON/JSONL export |
| FLIGHT OPS | **Flight Lifecycle & Logs** | Event-driven state machine (`IDLE → ARMED → TAKEOFF → AUTOPILOT → RTH → LANDING → COMPLETED`), idle telemetry suppression, idle security alert feed, `Analyze Logs` 13-section report, `R001–R014` compatibility matrix |
| FLIGHT OPS | **Mission Planner** | Waypoint editor, DTO lifecycle, GeoJSON geofences, `Pull DVD FC`, `DVD Circle`, `Autopilot Fly` |
| FLIGHT OPS | **Fly Console** | Six-pack Primary Flight Display, live `MissionProgressOverlay`, two-step confirmation actions |
| LAB & SYSTEM | **Attack Simulator** | Authorized DVD test scenarios (`R001–R014`) mapped to DVD YAML walkthroughs |
| LAB & SYSTEM | **Live Traffic Search** | Arkime query compiler over `tshark` + Lua dissection |
| LAB & SYSTEM | **Replay & Benchmark** | **Detection Accuracy & False-Positive Evaluation** (Dataset A vs Dataset B + MITRE ICS), historical replay and benchmark inspection |
| LAB & SYSTEM | **Services & Controls** | Live container/port discovery and DVD stage controls |
| LAB & SYSTEM | **System Config** | Full health checks, runtime threshold overrides, RBAC session keys, Risk Engine v2 breakdown |

### Verified Screenshots

- [Security Overview](docs/screenshots/overview_1280.png)
- [Attack Surface Topology & Security Posture](docs/screenshots/attack_surface_1280.png)
- [Detection Accuracy & False-Positive Evaluation](docs/screenshots/evaluation_1280.png)
- [Vulnerability Assessment](docs/screenshots/assessment_1280.png)
- [Vulnerability Finding w/ MITRE ATT&CK (ICS)](docs/screenshots/assessment_mitre_1280.png)
- [Threat Detection](docs/screenshots/threat_detection_1280.png)
- [Incident Investigation](docs/screenshots/incidents_1280.png)
- [Incident Attack-to-Evidence Correlation Flow](docs/screenshots/incident_correlation_1280.png)
- [Overview w/ Event-Driven Flight Lifecycle Strip (IDLE)](docs/screenshots/overview_lifecycle_idle_1280.png)
- [Flight Lifecycle — IDLE Suppression & Idle Alerts](docs/screenshots/flight_lifecycle_idle_1280.png)
- [Flight Lifecycle — AIRBORNE (Stage 2)](docs/screenshots/flight_lifecycle_airborne_1280.png)
- [Flight Lifecycle — AUTOPILOT (Stage 3)](docs/screenshots/flight_lifecycle_autopilot_1280.png)
- [Flight Lifecycle — RETURN TO HOME (Stage 4)](docs/screenshots/flight_lifecycle_rth_1280.png)
- [Flight Lifecycle — Analyze Logs Report (Stage 5)](docs/screenshots/flight_lifecycle_analyze_1280.png)
- [Flight Lifecycle — R001–R014 Compatibility Matrix](docs/screenshots/flight_lifecycle_matrix_1280.png)
- [Digital Forensics](docs/screenshots/forensics_1280.png)
- [System Configuration](docs/screenshots/system_config_1280.png)

---

## Installation

```bash
# 1. Python environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. Frontend build
cd frontend
npm install
npm run build
cd ..

# 3. Optional environment configuration (never commit .env)
cp .env.example .env
```

System requirements: Python 3.11+ (tested on 3.14.2), Node.js 18+, Docker (for DVD and the ephemeral `tshark` bridge capture sidecar), `tshark` (Wireshark CLI).

---

## Startup & Shutdown

Single-command reproducible startup (starts DVD containers if stopped, waits via HTTP poll for `:8000` and `:3000`, auto-triggers Stage 1 SITL/`mavlink-routerd` if `arducopter` is not running, builds `frontend/dist` if missing, and launches FastAPI + React + passive `tshark` IDS on `http://localhost:5001`):

```bash
./scripts/start_aeroshield.sh
```

Clean shutdown (stops AeroShield and its ephemeral `tshark` sidecar, leaving DVD running):

```bash
./scripts/stop_aeroshield.sh

# Or also stop DVD containers:
./scripts/stop_aeroshield.sh --with-dvd
```

See [docs/security/DEMO_RUNBOOK.md](docs/security/DEMO_RUNBOOK.md) for the step-by-step reproducible demonstration.

---

## Configuration & Security

Copy `.env.example` to `.env`:

- `AEROSHIELD_AUTH_MODE`: `optional` (default single-operator loopback lab) or `enforced` (requires API key on protected routes; auto-enforces if any key env var is set).
- `AEROSHIELD_VIEWER_KEY` / `AEROSHIELD_ANALYST_KEY` / `AEROSHIELD_ADMIN_KEY`: constant-time checked (`X-API-Key` or `Authorization: Bearer`).
- `AEROSHIELD_CORS_ORIGINS`: explicit comma-separated origins (replaces insecure `*` with credentials).
- `AEROSHIELD_FORENSICS_HMAC_KEY`: signing key for forensic manifest HMAC-SHA256 (auto-generated into `runs/.forensics_key` mode `0600` if unset).
- `AEROSHIELD_DB_PATH`: SQLite path (default `runs/aeroshield.db`).

---

## Known Limitations

1. **Simulated Lab Only:** Live testing uses DVD Docker containers and ArduCopter SITL — not a physical drone.
2. **MAVROS `compid=191` & `R006` `AUTO -> RTL` Trade-off:** `COMPANION_HEARTBEAT` (`hb_type=18, sysid=1`) and passive clock-sync frames (`SYSTEM_TIME=2`, `TIMESYNC=111` from `sysid=1, compid=191`) are filtered from IDS rule evaluation while remaining logged in Telemetry Logs, achieving `0.0 FP/min` in a 30s idle live DVD capture. Command/control frames from `compid=191` and unknown `sysid` values still trigger `R004`. On the synthetic corpus, `R006` intentionally flags `AUTO -> RTL` (`FP=3`) to preserve Stage-1 test compatibility (`tests/test_detection.py`).
3. **Forensics Trust Boundary:** SHA-256 + local HMAC detects accidental edits and out-of-band tampering, but cannot stop an attacker who compromises both `runs/aeroshield.db` and the local signing key. External KMS/HSM key custody and WORM replication are required for legal non-repudiation.
4. **Loopback TLS:** FastAPI serves HTTP on `:5001`; terminate TLS via a reverse proxy (nginx/Caddy) if exposed beyond loopback.
5. **Runtime Auth Mode:** Default `optional` mode allows frictionless single-operator lab usage; set `AEROSHIELD_AUTH_MODE=enforced` with strong keys before sharing on a LAN.
6. **Legacy Benchmark Scope:** Frozen Stage-1 benchmark files under `runs/benchmark/v3/` measure synthetic scenarios (`real_drone_validated: false`); they are not production FPR/recall figures.

---

## Documentation Index

- [Platform Architecture](docs/security/PLATFORM_ARCHITECTURE.md)
- [End-to-End Demonstration Runbook](docs/security/DEMO_RUNBOOK.md)
- [Stage-1 Validation (Archived Reference)](docs/validation/STAGE1_VALIDATION.md)
- [API Interactive Docs](http://localhost:5001/docs) (when running)
