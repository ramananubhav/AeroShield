# AERO-SHIELD

**Cyber-Physical Drone Intrusion Detection System**

PUSHPAK Grand Challenge 2026 — Grand Challenge 3 (Security of Drones), Objective 2: Drone Intrusion Detection System (Drone IDS).

> **Stage-1 validation was performed using ArduCopter SITL and Mission Planner.**
>
> SITL (software-in-the-loop) is simulation: a simulated vehicle, simulated
> sensors, simulated GPS and simulated physics running on a laptop. SITL is
> **not** physical UAV validation. This repository makes no claim of physical
> drone, real-UAV, production, field, onboard, PX4, or multi-drone validation,
> and no claim of live GPS-spoofing, live DoS, live telemetry-manipulation, or
> live command-injection validation. See [Current limitations](#15-current-limitations)
> and `docs/validation/STAGE1_VALIDATION.md`.

---

## 1. Overview

AERO-SHIELD is a ground-based, single-UAV, MAVLink intrusion detection system.
It passively monitors a drone's downlink telemetry, evaluates every event
against 14 deterministic detection rules (R001–R014) organised in four levels
(L0–L3), fuses detections into a 0–100 risk score, and emits explainable
security alerts with evidence citations. Operators view live state, risk, and
alerts through a FastAPI service and a Streamlit dashboard.

Stage-1 scope: ground laptop deployment, one ArduCopter vehicle at a time,
vehicle-emitted MAVLink only (downlink). Detection only — the IDS takes no
response or mitigation actions.

## 2. Problem

UAVs face cyber-physical attacks: GPS spoofing, MAVLink anomalies, command
injection, telemetry manipulation, denial of service, and parameter/integrity
tampering. Single-layer defences miss cross-channel inconsistencies (e.g. GPS
claims motion the IMU never felt). AERO-SHIELD checks communication,
navigation, command, telemetry, mission, and integrity channels together and
in real time.

## 3. Key capabilities

- MAVLink ingestion (live UDP) plus DataFlash `.bin` replay and deterministic
  synthetic scenario generators.
- 14 deterministic rules across 4 levels with frozen thresholds
  (`src/detection/specs.py`, `config/default.yaml`).
- Risk fusion (0–100, LOW / ELEVATED / HIGH / CRITICAL) with per-category
  decay, and explainable alerts (rule ID, category, confidence, reason codes,
  supporting features, evidence IDs).
- FastAPI service (`:5000`) and Streamlit dashboard (`:8501`).
- Automated V3 benchmark with independent ground truth and a frozen,
  SHA-pinned result file.
- Live integration with ArduCopter SITL and Mission Planner via a passive
  MAVLink router tap (no flight-controller modification).

## 4. Architecture

```
ArduCopter SITL (TCP 5760, serial0, single client)
        │  real MAVLink v2 (simulated vehicle/sensors/GPS/physics)
        ▼
scripts/mavlink_router.py  (stream-rate negotiation, reconnect)
        ├──UDP──►  Mission Planner (Windows host, UDP 14551, bidirectional)
        └──UDP──►  AERO-SHIELD IDS (127.0.0.1:14552, vehicle downlink only, passive)
                        │  MAVLinkListener → UAVEvent → IDSService → IDSEngine
                        ▼
                   Normalizer / UAVState tracker
                        ▼
                   L0 sanity → L1 communication → L2 cyber-physical → L3 mission/control
                        ▼
                   RiskFusionEngine (0–100 + level)
                        ▼
                   AlertGenerator (+ ForensicCapture → JSONL)
                        ├──►  FastAPI :5000 (/api/ids/*)
                        └──►  Streamlit dashboard :8501
```

Full description: `docs/architecture/ARCHITECTURE.md`. Install/startup:
`docs/deployment/INSTALL.md`. Windows/GCS side: `windows/WINDOWS_SETUP.md`.

## 5. Detection architecture

| Level | Name | Rules | Focus |
|-------|------|-------|-------|
| L0 | Sanity | R001, R002, R003, R007, R011 (altitude part) | Impossible values — physics-boundary checks |
| L1 | Communication | R004, R005, R010, R012 | Protocol anomalies — unknown systems, floods, clock regression, gaps |
| L2 | Cyber-physical | R009, R011 (GPS-fix part) | Cross-modal consistency — GPS vs IMU/velocity/baro, fix quality |
| L3 | Mission/control | R006, R008, R013, R014 | Intent and command context — modes, config commands, plan deviation, parameters |

Implementation: `src/detectors/level0/sanity.py`,
`src/detectors/level1/communication.py`,
`src/detectors/level2/cyber_physical.py`,
`src/detectors/level3/mission.py`. Authoritative rule registry with
thresholds and reason codes: `src/detection/specs.py`.

## 6. R001–R014 overview

| Rule | Name | Level | Threshold / trigger |
|------|------|-------|---------------------|
| R001 | Impossible position | L0 | Position speed > 25 m/s (Haversine / source-time) |
| R002 | Impossible velocity | L0 | Reported speed > 25 m/s (phase-aware) |
| R003 | Impossible climb rate | L0 | Vertical speed > 10 m/s |
| R004 | Unknown system | L1 | System ID ∉ {1} or component ∉ {1, 200} |
| R005 | Message flood | L1 | > 100 messages in 1 s window (latched per burst) |
| R006 | Suspicious mode change | L3 | Suspicious map + FSM + rapid-change counter (> 3) + in-flight disarm |
| R007 | Battery anomaly | L0 | Voltage < 10 V or > 16 V (≥ 99 V "no data" sentinel skipped) |
| R008 | Config command | L3 | Command ID in {178, 179, 180, 201–211} |
| R009 | GPS/IMU disagreement | L2 | 5 sub-checks (attitude / velocity / baro-alt > 300 m / IMU rate > 50 °/s / speed > 30 m/s, 5 s freshness) |
| R010 | Timestamp regression | L1 | Source timestamp moves backward (strict) |
| R011 | Sensor range violation | L0+L2 | Altitude > 10,000 m; GPS fix < 3; satellites < 6 |
| R012 | Telemetry gap | L1 | Silent gap > 1 s (visible on next event) |
| R013 | Mission deviation | L3 | > 50 m point-to-segment off plan (episode-gated) |
| R014 | Critical parameter change | L3 | Change vs first-observed baseline in {FENCE_ENABLE, RTL_ALT, FS_BATT_ENABLE, GPS_GLITCH_ENABLE, BARO_GLITCH_ENABLE, FIRMWARE_VERSION} |

Rule catalogue with reason codes: `reports/final_proposal_source/FINAL_RULE_CATALOGUE.md`.

## 7. Supported validation modes

| Mode | What it proves | Evidence level |
|------|----------------|----------------|
| Deterministic synthetic benchmark | Every rule fires on its attack model; no pre-injection alerts | Benchmark (see §11) |
| Active MAVLink loopback (UDP 127.0.0.1) | Real-socket detection (ACT-C01/R006) | Benchmark record |
| ArduCopter SITL + Mission Planner live | End-to-end ingestion, alerting, API, dashboard, R014 event | Live SITL (see §12) |
| DataFlash `.bin` replay | Parser path (external logs; 5 tests skip without them) | Unit tests |
| Physical UAV / production | **Not validated — no evidence in this repository** | — |

## 8. SITL setup

Requires an external ArduPilot checkout (not vendored here — see
`third_party/ARDUPILOT.md`). Validated against ArduPilot commit `6784e2ff`
(ArduCopter V4.8.0-dev SITL).

```bash
# 1. SITL (from your ArduPilot checkout)
Tools/autotest/sim_vehicle.py -v ArduCopter -L AERO_SHIELD --speedup 1 --no-mavproxy
# 2. Router  3. IDS  4. Mission Planner (connect UDP 14551) — in this order
```

`portable/START_SITL.sh` documents the exact SITL invocation. Start the IDS
only after SITL reports GPS 3D fix, otherwise R011 fires at start-up. Full
procedure: `docs/deployment/INSTALL.md`.

## 9. Mission Planner integration

Mission Planner 1.3.83 (Windows) connects over UDP 14551 through the router.
It receives full telemetry and a parameter download and can fly AUTO missions
(CIRCLE, SMART_RTL, LOITER, GUIDED changes demonstrated). The IDS observes the
vehicle's COMMAND_ACKs (ARM, DO_SET_MODE, TAKEOFF, MISSION commands). No
flight-controller modification is needed. The IDS sees vehicle downlink only —
GCS→vehicle uplink commands are not visible to it.

## 10. Dashboard and API

- **FastAPI `:5000`** — `/api/ids/*`: status, alerts, risk. No
  authentication or TLS in Stage-1 (local use only).
- **Streamlit `:8501`** — Security tab (risk banner, active threats, live
  map, alert history, timelines, per-rule activity) and Mission tab
  (waypoints, deviation, mission map). Failed API polls keep last-good data
  with a warning. The map needs internet for tiles; the MAVLink path is local.

## 11. Benchmark validation

Canonical file: `runs/benchmark/v3/BENCH-V3-FULL.jsonl`
(documented copy: `benchmark/BENCH-V3-FULL.jsonl`)

- **SHA-256:** `009bb35afd3cc9f3f7f6c09292896f1f5a139145705f8c877e9c2cd17473b247`
- **Records:** 30 = 1 protocol + 25 detection + 1 benign + 3 sustained.
- **Scenarios:** 16 unique attack scenarios (ACT-A01…ACT-O01
  deterministic-synthetic + ACT-C01 active-MAVLink-loopback) plus 9
  repeatability re-runs. All 14 rules exercised.
- **Results:** TP **29** / FP **0** / FN **0** / TN **14**; precision 100%,
  recall 100%. Per-rule TP in `reports/raw/BENCHMARK_PER_RULE.csv`.
- **Latency:** event-time on a virtual clock (0.0 ms = the triggering event).
  Per-event engine cost stays sub-millisecond (p95 ≤ 0.87 ms sustained);
  accumulation rules are legitimately slower (R012 ≈ 1.8 s by design —
  visible on next event; R013 up to ≈ 8.3 s to accumulate 50 m at 6 m/s).
- **Scope (must accompany these numbers):** benign corpus is 60 events /
  2.95 s, so the 0% figure is 0 of 14 rule-level negatives — **benchmark FPR
  is not production FPR**. One attack variant per rule; no adversarial or
  gradual-evasion variants. 11 of the 29 TP come from re-runs (18 unique).
  The protocol record itself states `real_drone_validated: false` and
  `sitl_validated: false` for this corpus.

## 12. Live validation

ArduCopter V4.8.0-dev SITL + Mission Planner 1.3.83, one laptop
(WSL2 Ubuntu 22.04, Python 3.11). Frozen evidence in `reports/raw/` and
`reports/final_proposal_source/evidence/raw/`.

- **Monitored operation:** 6 fixed-stack runs, **11,652 s (3.24 h), 210,265
  events, 15,516 m**. Zero position discontinuities; zero dropped events at
  every measured sample (shutdown counters on the long run: received 85,618 /
  emitted 75,940 / dropped 0 / errors 0).
- **Clean baseline:** 252 s GUIDED hover at 10 m — 0 alerts, risk 0.0 LOW.
- **Controlled R014 attack (the only deliberate live attack):** PARAM_SET
  FENCE_ENABLE 0→1 via the router's GCS input. IDS echo at 3.5 ms,
  ALERT-0001 (R014, INTEGRITY, HIGH, 0.95) at **3.7 ms**, API-visible at
  22.1 ms. Risk 0 → 80.8 HIGH, decayed to LOW at 17.6 s and 0.0 at 22.6 s.
  Restore to baseline raised no second alert. (3 non-frozen repeats: alert at
  13.1 / 3.0 / 4.1 ms.)
- **Other live alerts (40 total, not deliberate attacks):** 22 test-artefact
  alerts from a foreign MAVProxy node during a connectivity check (R004/R006);
  11 legitimate operator mode changes flagged by R006; 4 R003 alerts on a
  genuine free fall (operator disarmed at ~100 m — a real safety event the
  rule cannot distinguish from falsified telemetry); 2 suspected R009 false
  positives on normal AUTO deceleration (0.62/h, 0.13/km).
- **Resources (ground laptop, vehicle landed, live stream rate):** ≈1.15% of
  one core mean, RSS ≈ 89–90 MB at 17.6 events/s; in-memory stress 1,000 and
  5,000 events/s for 60 s with 0 drops. No ARM/embedded measurement exists.

## 13. Installation

```bash
# Restore (creates .venv, installs requirements)
bash portable/RESTORE_AERO_SHIELD.sh
cd aero-shield && source .venv/bin/activate
# Tests / benchmark
python -m pytest tests/ -q            # expected: 392 passed, 5 skipped
python main.py benchmark              # regenerates benchmark (see note below)
# Live stack (separate terminals, in order)
bash portable/START_SITL.sh           # ArduPilot checkout required
bash portable/START_ROUTER.sh
bash portable/START_IDS.sh            # live-api on 127.0.0.1:14552
bash portable/START_DASHBOARD.sh      # :8501 (API on :5000)
```

Details, ports, and troubleshooting: `docs/deployment/INSTALL.md`.
Note: `python main.py benchmark` re-runs the suite and rewrites the output
file; the authoritative frozen result is the SHA-pinned JSONL above.

## 14. Repository structure

```
.
├── README.md                  this file (Stage-1 release notes)
├── MASTER_PLAN.md             original planning document (history)
├── main.py                    CLI: demo / benchmark / live / replay / status / dashboard / live-api
├── requirements.txt
├── verify_v3.py / verify_scenarios.py / check_rule_ids.py / check_records.py
├── config/default.yaml        frozen thresholds
├── src/                       engine, detectors L0–L3, specs registry, ingestion,
│                              fusion, alerting, scenarios, benchmark v3, harness, api, dashboard
├── tests/                     20 modules (392 passed, 5 skipped — see §12/validation doc)
├── scripts/mavlink_router.py  passive SITL→MP/IDS fan-out
├── portable/                  RESTORE + START_* scripts
├── windows/WINDOWS_SETUP.md   Mission Planner setup
├── environment/               host manifests + benchmark SHA record
├── docs/
│   ├── architecture/          Stage-1 architecture (this release)
│   ├── deployment/            INSTALL (this release)
│   ├── validation/            STAGE1_VALIDATION (this release)
│   └── archive/               superseded historical docs (labelled, read-only history)
├── benchmark/                 documented copy of canonical V3 JSONL
├── evidence/                  small frozen evidence excerpts (no event logs)
├── reports/                   frozen Stage-1 evidence package (authoritative, unchanged)
│   ├── raw/                   CSVs, JSONs, pytest record, live evidence
│   └── final_proposal_source/ proposal source + limitations + live/validation reports
├── runs/benchmark/v3/BENCH-V3-FULL.jsonl   canonical benchmark (SHA-pinned)
└── third_party/ARDUPILOT.md   external ArduPilot pin (tree NOT vendored)
```

`ui-reference/`, full `ardupilot/` source, `.venv/`, and `runs/` event logs
are intentionally not part of this repository.

## 15. Current limitations

Condensed from `reports/final_proposal_source/FINAL_LIMITATIONS.md`, which is
authoritative:

1. **No physical drone.** All live evidence is ArduCopter SITL on one laptop.
2. **No onboard/companion-computer deployment** (no ARM measurements).
3. No PX4 validation (ArduCopter mode map and ArduPilot parameter names only).
4. Single-UAV design (known system ID {1}); no multi-drone validation.
5. Only one deliberate live attack (R014, single frozen trial + 3 repeats).
6. GPS spoofing, DoS, telemetry manipulation, command injection are
   benchmark/replay evidence only — not live-validated.
7. **Parameter integrity only (R014). Firmware image integrity is NOT
   implemented** (no hash/signature/attestation); four of the six tracked
   names are not real ArduCopter 4.8 parameters.
8. Alerts are unauthenticated HTTP (no TLS/signing; CORS `*`); logs are not
   tamper-evident and have no rotation; detection only, no mitigation.
9. Benchmark benign corpus is tiny (60 events) — benchmark FPR is not
   production FPR. R009 showed 2 suspected live FPs; R006 flags legitimate
   operator mode changes and cannot distinguish authorised from injected
   commands (uplink is invisible to the IDS).
10. Benchmark latency is virtual-clock event-time; the alert field
    `detection_latency_ms` is always 0.0 (dashboard "Latency 0 ms" is not a
    measurement). Only one frozen live wall-clock latency exists (R014).
11. Downlink-only: GCS→vehicle commands and mission uploads are unseen (only
    vehicle acks/echoes). R013 needs the plan read back by the GCS; R014
    needs the IDS running before the GCS parameter download.

## 16. Stage-2 roadmap (future, not in this release)

Labelled SITL attack corpus, real-flight-log replay, companion-computer
profiling, PX4 mapping, multi-UAV design, TLS/authenticated alerts, firmware
attestation, larger benign corpus, repeat live campaigns. `docs/ROADMAP.md`
retained as history; treat it as superseded where it conflicts with the
frozen evidence.

## 17. Testing

```bash
python -m pytest tests/ -q
# 392 passed, 5 skipped (skips: tests/test_ardupilot_parser.py needs external
# ArduPilot DataFlash sample logs not shipped here), ~6 min
```

Frozen record: `reports/raw/pytest_final_20260926.txt` (benchmark SHA
identical before and after the run). Running pytest appends to
`runs/alerts.jsonl` and creates `runs/run_*` / `runs/benchmark/report_*.txt`
— all git-ignored by design.

## 18. License / intellectual property

**No license is granted by this repository.** It is intentionally shared
privately pending PUSHPAK competition / institutional IP clearance. Do not
treat any file here as MIT, Apache, GPL, or otherwise licensed unless a
license file is added with explicit approval. ArduPilot itself is GPLv3 and
is referenced only as an external dependency (see `third_party/ARDUPILOT.md`).

## 19. Citation / contact

Stage-1 release baseline `stage1-frozen`. For the evidence behind any number
above, start at `docs/validation/STAGE1_VALIDATION.md` and
`reports/final_proposal_source/FINAL_LIMITATIONS.md`. No maintainer contact is
published in this tree pending IP clearance.

---

*Stage-1 release candidate. Superseded draft EXPUNGED from this file; the
pre-release draft is preserved in `docs/archive/README_stage1_draft_SUPERSEDED.md`.
Detector logic, thresholds, benchmark data, and frozen evidence are unchanged
from the validated baseline.*
