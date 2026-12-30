# AeroShield Platform Architecture & Security Methodology

## 1. System Architecture

```mermaid
flowchart LR
    subgraph DVD["Damn Vulnerable Drone Lab (Docker bridge 10.13.0.0/24)"]
        SIM["simulator (10.13.0.5)\n:8000 / :8080"]
        FC["flight-controller (10.13.0.2)\nArduCopter SITL :5762->5760"]
        CC["companion-computer (10.13.0.3)\nmavlink-routerd :5760, Web :3000, SSH :2223, RTSP :554"]
        GCS["ground-control-station (10.13.0.4)\nMAVProxy :14551, QGC :14555"]
        FC --- CC
        CC --- GCS
        SIM --- FC
    end

    CAP["Passive TShark Capture\nAF_PACKET + PACKET_MR_PROMISC\nmavlink_2_common.lua"]
    DVD -.->|read-only mirror| CAP

    subgraph CORE["AeroShield Core (FastAPI :5001)"]
        IDS["IDSEngine (L0-L3)\nR001-R014"]
        RISK["RiskFusionEngine v2\nDedup + Correlation"]
        VA["VulnerabilityAssessmentService\nCVSS v3.1 + Posture + MITRE ICS"]
        EVAL["Evaluation Harness\nDataset A (Synth) / B (Live)"]
        PDF["PDF 1.4 Report Builder\nAssessment & Incident PDFs"]
        INC["IncidentManager\nDETECTED->CORRELATED->INVESTIGATING->RESOLVED"]
        FOR["ForensicEvidenceStore\nSHA-256 Chain + HMAC + Custody"]
        AUTH["RBAC Auth Guard\nviewer / analyst / admin"]
        DB[("SQLite WAL\nruns/aeroshield.db")]
        VAULT[("Read-Only Vault\nruns/forensics_vault/ (0444)")]
    end

    CAP --> IDS
    IDS --> RISK
    RISK --> INC
    IDS --> FOR
    VA --> DB
    VA --> FOR
    EVAL --> PDF
    VA --> PDF
    INC --> PDF
    INC --> DB
    FOR --> DB
    FOR --> VAULT
    AUTH --> CORE
    CORE --> UI["React 18 + TS SOC Dashboard\n(http://localhost:5001)"]
```

## 2. Detection Architecture (L0–L3)

Authoritative thresholds live in `config/default.yaml` and `src/detection/specs.py`:

- **L0 Sanity (`src/detectors/level0/sanity.py`)**: `R001` position speed (>25 m/s), `R002` velocity (>25 m/s), `R003` climb rate (>10 m/s), `R007` battery voltage (<10 V or >16 V), `R011` altitude (>10,000 m).
- **L1 Communication (`src/detectors/level1/communication.py`)**: `R004` unknown `sysid`/`compid`, `R005` message flood (>100 Hz), `R010` source timestamp regression, `R012` telemetry gap (>1.0 s).
- **L2 Cyber-Physical (`src/detectors/level2/cyber_physical.py`)**: `R009` GPS vs IMU/velocity/baro disagreement, `R011` GPS fix < 3 or satellites < 6.
- **L3 Mission & Control (`src/detectors/level3/mission.py`)**: `R006` suspicious mode transition / rapid flip / in-flight disarm, `R008` config commands, `R013` mission deviation (>50 m), `R014` critical parameter change.

Runtime tuning via `PATCH /api/system/thresholds` writes overrides to `runs/runtime_overrides.json` without modifying the frozen `config/default.yaml` baseline.

## 3. Vulnerability Assessment Methodology (`src/assessment/scanner.py`)

Every automated check is read-only and classifies findings explicitly:

- `CONFIRMED`: directly observed weakness on the live DVD target (e.g., open unencrypted/unsigned MAVLink links `VA-MAV-001` CVSS `8.8`, unauthenticated companion web UI `VA-COMP-002` CVSS `8.1`, disabled FC safety params `VA-FC-006` CVSS `7.5`).
- `POTENTIAL`: reachable attack surface requiring further exploitation verification (e.g., SSH `:2223` `VA-SSH-003` CVSS `6.5`, RTSP `:554` `VA-RTSP-004` CVSS `5.3`, optional local API auth `VA-API-009` CVSS `6.5`).
- `INFORMATIONAL`: lab posture or containment checks (`VA-SIM-005`, `VA-NET-008` Docker bridge isolation).

## 4. Risk Scoring Methodology (`src/fusion/risk_fusion.py`, v2.0)

```text
score = min(100, decayed_prior + sum(base * confidence * severity_weight * asset_criticality * impact * dedup_factor) + correlation_bonus)
```

- **Severity weights**: `LOW=0.65`, `MEDIUM=0.85`, `HIGH=1.0`, `CRITICAL=1.15`.
- **Anti-double-counting burst dedup** (`dedup_window_s=10.0`): first hit in window uses `1.0x`; repeat hits for the same `rule_id` saturate smoothly via `1.0 / (1.0 + 1.6 * (repeat - 1))`.
- **Temporal cross-category correlation bonus** (`correlation_window_s=30.0`): `+5.0` per additional distinct active category, capped at `+15.0`.
- **Levels**: `LOW [0–30]`, `ELEVATED [31–60]`, `HIGH [61–80]`, `CRITICAL [81–100]`.
- Every call is auditable via `GET /api/risk/explain`.

## 5. Digital Forensics & Chain of Custody (`src/forensics/evidence_store.py`)

- Every evidence item records canonical JSON payload, `payload_sha256`, UTC timestamp, provenance (`src_ip`, `src_port`, `src_host`, `collector`, `drone_id`), linked `finding_ids`, and linked `incident_ids`.
- Records link sequentially: `entry_hash = sha256(prev_hash | evidence_id | payload_sha256 | timestamp_iso)`.
- Each entry is signed via `manifest_hmac = HMAC-SHA256(key, entry_hash | file_sha256)`.
- Snapshot artifact files under `runs/forensics_vault/` are set read-only (`0444`).
- `POST /api/forensics/verify` checks payload digests, chain continuity, HMAC signatures, and disk file digests, appending a `VERIFIED` or `TAMPER_DETECTED` record to `custody_log`.
- **Honest trust limitation:** SHA-256 + local HMAC does not defeat an adversary with full control of both SQLite and `runs/.forensics_key`. Move `AEROSHIELD_FORENSICS_HMAC_KEY` to KMS/HSM and ship manifests to WORM storage for production legal non-repudiation.

## 7. Security Posture Score (`src/assessment/posture.py`)

Computes a transparent 0–100 score (`A–F`) from four weighted pillars:

- **Vulnerability Hygiene (35 pts)**: deducts open `CONFIRMED`/`POTENTIAL` findings weighted by severity/CVSS.
- **Attack Surface Exposure (25 pts)**: deducts exposed sensitive DVD endpoints (`554`, `2223`, `3000`, `5760`, `5762`, `14550`, `14551`, `14555`).
- **Configuration Hardening (20 pts)**: deducts disabled ArduCopter safety flags (e.g., `FENCE_ENABLE=0`) and optional API auth mode.
- **Detection & Forensics Readiness (20 pts)**: credits active passive capture, verified forensic chain, and latest Dataset A F1-score.

## 8. MITRE ATT&CK for ICS Mapping (`src/security/mitre_ics.py`)

Maps only defensible rule/finding relationships (`R001–R003`, `R009–R010` → `T0856`; `R004`, `R008` → `T0855`; `R005`, `R011` → `T0814`; `R006` → `T0858`; `R012` → `T0826`; `R013–R014` → `T0836`; `VA-MAV-001` → `T0830`). Items without a clean ICS technique match (`R007`, `VA-SIM-005`, `VA-NET-008`, `VA-API-009`) are explicitly marked `Unmapped` with rationale.

## 9. Evaluation & Validation Separation (`src/evaluation/evaluator.py`)

Dataset A (controlled multi-variant synthetic corpus: 3 benign runs / 60s / 1,020 events + 25 attack variants across `R001–R014`) and Dataset B (live idle DVD bridge wire baseline) are measured and reported separately. No physical UAV accuracy is claimed. See `reports/evaluation/DETECTION_EVALUATION.md`.

## 10. Key Platform API Endpoints

| Method | Path | Min Role | Purpose |
|---|---|---|---|
| GET | `/api/system/health` | public | FastAPI, SQLite, `tshark`, DVD ports, UAV link, auth status |
| GET | `/api/system/config` | viewer | Sanitized runtime config (no secrets) |
| PATCH | `/api/system/thresholds` | admin | Validated runtime detection/risk overrides |
| GET | `/api/auth/whoami` | viewer | Caller actor, role, auth mode |
| GET | `/api/risk/explain` | viewer | Full Risk Engine v2 contributor breakdown |
| GET | `/api/assessment/findings` | viewer | Filterable findings + summary + scan history |
| POST | `/api/assessment/scan` | analyst | Execute live read-only DVD vulnerability scan |
| POST | `/api/assessment/findings` | analyst | Create manual finding |
| PATCH | `/api/assessment/findings/{id}` | analyst | Verify/mitigate/annotate finding |
| GET | `/api/incidents` | viewer | Persistent incidents + counts |
| POST | `/api/incidents/{id}/transition` | analyst | Transition lifecycle state + notes |
| POST | `/api/incidents/{id}/link` | analyst | Link finding/evidence ID to incident |
| GET | `/api/forensics/evidence` | viewer | Searchable evidence browser |
| POST | `/api/forensics/snapshot` | analyst | Capture immutable snapshot (`0444`) |
| POST | `/api/forensics/verify` | viewer | Verify SHA-256 chain + HMAC manifest |
| GET | `/api/forensics/custody` | viewer | Chain-of-custody log |
| GET | `/api/forensics/export?format=json\|jsonl` | analyst | Export signed forensic bundle |
| GET | `/api/mitre/ics` | viewer | Justified MITRE ATT&CK (ICS) rule & finding mappings |
| GET | `/api/posture` | viewer | Weighted 0–100 Security Posture Score (4 pillars, grade A–F) |
| GET | `/api/evaluation/latest` | viewer | Latest saved Dataset A + Dataset B evaluation report |
| POST | `/api/evaluation/run` | analyst | Run multi-variant evaluation & persist JSON/MD report |
| GET | `/api/ids/investigation/chain` | public | Unified telemetry → packet → alert → incident → evidence chain (`include_packets=false` fast mode, SQLite restart history) |
| GET | `/api/ids/investigation/campaigns` | public | Multi-stage kill-chain grouping by `flight_session_id` or 60s idle source-IP window |
| GET | `/api/reports/security-assessment.pdf` | viewer | Download PDF 1.4 assessment, posture, findings & mitigations |
| GET | `/api/reports/incident/{id}.pdf` | viewer | Download PDF 1.4 incident investigation & custody report |
| GET | `/api/reports/incident/{id}/bundle.zip` | analyst | Verifiable Forensic Case Bundle (`.zip`: `incident.json`, `evidence.jsonl`, `custody_log.jsonl`, `incident_report.pdf`, `packets.pcap`, `manifest.sha256`, `README.txt`) |
| GET | `/api/flight/state` | viewer | Live event-driven flight state, milestones, idle suppression & active telemetry |
| GET | `/api/flight/rules-matrix` | viewer | `R001–R014` lifecycle state compatibility matrix for DVD |
| GET | `/api/flight/idle-alerts` | viewer | Security alerts detected while `IDLE` (`session_id=NULL`) |
| GET | `/api/flight/sessions` | viewer | Persisted isolated flight sessions (`COMPLETED`, `INCOMPLETE`, active) |
| GET | `/api/flight/sessions/{id}` | viewer | Single flight session detail & latest analysis report |
| GET | `/api/flight/sessions/{id}/telemetry` | viewer | Session-scoped telemetry samples |
| GET | `/api/flight/sessions/{id}/events` | viewer | Session-scoped state transitions & security events |
| POST | `/api/flight/sessions/{id}/analyze` | analyst | Generate read-only 13-section post-flight security report |
| GET | `/api/flight/sessions/{id}/report` | viewer | Retrieve latest persisted analysis report for session |
| POST | `/api/ids/dvd/attack/{id}` | admin | Run authorized DVD test scenario |
