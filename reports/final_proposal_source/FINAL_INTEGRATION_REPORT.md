# AERO-SHIELD: final integration and installation report

Raw source material. This file describes the **currently reproducible** environment that produced the frozen evidence. It lists stale or contradictory documentation **without fixing it**.

## 1. Environment

| Item | Value | Source |
|---|---|---|
| Host OS | Windows 11 Home Single Language + WSL2 | MASTER §1 |
| Linux | Ubuntu 22.04.5 LTS, kernel 6.18.33.2-microsoft-standard-WSL2, NAT networking (Windows host = WSL gateway, e.g. 172.29.32.1) | `environment/os-release.txt`, `uname.txt` |
| CPU / RAM | Intel Core i5-12450H (12 logical); host 15.7 GB, WSL 7.6 GB | MASTER §1 |
| GPU | not used | |
| Python | 3.11.16 in `aero-shield/.venv` | `environment/python-version.txt` |
| Declared dependencies | `requirements.txt`: 21 lines / 20 distinct packages (PyYAML listed twice): pymavlink, fastapi, uvicorn, pydantic, python-multipart, PyYAML, sqlalchemy, aiosqlite, numpy, pandas, scikit-learn, streamlit, folium, streamlit-folium, plotly, python-dotenv, httpx, websockets, pytest, pytest-asyncio | `requirements.txt` |
| Installed key versions | pymavlink 2.4.49, fastapi 0.141.1, uvicorn 0.53.0, pydantic 2.13.5, streamlit 1.63.0, streamlit-folium 0.27.4, folium 0.20.0, numpy 2.4.6, pandas 3.0.5, scikit-learn 1.9.1, SQLAlchemy 2.0.53, httpx 0.28.1, plotly 7.0.0, pytest 9.1.1 (full list `environment/pip-freeze.txt`) | MASTER §1 |
| SITL | ArduPilot source tree in the package (`../ardupilot`, git 6784e2f); ArduCopter V4.8.0-dev | |
| GCS | Mission Planner 1.3.83 (build 1.3.9384.38258), Windows | |
| Database / GPU / cloud | none | |
| Internet | only for dashboard map tiles (OpenStreetMap) and Leaflet assets; MAVLink/IDS traffic is local | |

## 2. Project structure (authoritative copy)

```
~/DroneIDS/AERO-SHIELD-FULL-PORTABLE-20260925/
├── aero-shield/            project (authoritative; no .git in this copy)
│   ├── main.py             CLI: demo | benchmark | live | replay | status | dashboard | live-api
│   ├── config/default.yaml thresholds, fusion, alerting
│   ├── scripts/mavlink_router.py, scripts/setup.sh (stale)
│   ├── src/                68 .py files (14,827 lines)
│   ├── tests/              20 modules
│   ├── reports/raw/        frozen evidence
│   ├── reports/final_proposal_source/   this package
│   └── runs/               benchmark/v3/BENCH-V3-FULL.jsonl, run_<epoch>/ logs (894 MB total)
├── ardupilot/              ArduPilot source for SITL
├── portable/               RESTORE_AERO_SHIELD.sh, START_SITL.sh, START_ROUTER.sh, START_IDS.sh, START_DASHBOARD.sh
├── windows/WINDOWS_SETUP.md
├── environment/            os/python/pip/network manifests, benchmark-sha256.txt, ardupilot-locations.txt
└── README_PORTABLE.md
```

## 3. Ports

| Component | Endpoint |
|---|---|
| ArduCopter SITL | TCP 5760 (serial0, single client); 5762/5763 unused; UDP 5501 simulator |
| MAVLink router | TCP client → 5760; UDP → Windows host:14551 (GCS, bidirectional); UDP → 127.0.0.1:14552 (IDS, downlink only); UDP listen 0.0.0.0:14551 (GCS input to vehicle) |
| Mission Planner | Windows UDP listen 14551 (firewall Allow rule on the Public profile) |
| IDS + API | UDP 127.0.0.1:14552 in; HTTP 0.0.0.0:5000 (`/docs` Swagger) |
| Dashboard | HTTP :8501 |

## 4. Installation and start-up (current working path)

```
# once
bash portable/RESTORE_AERO_SHIELD.sh      # creates aero-shield/.venv, pip install -r requirements.txt,
                                          # restores ~/.config/ardupilot/locations.txt (AERO_SHIELD home)
# ArduPilot SITL build prerequisites must already be installed (not scripted by the package)

# each session (separate terminals, in this order)
bash portable/START_SITL.sh [-w]          # sim_vehicle.py -v ArduCopter -L AERO_SHIELD --speedup 1 --no-mavproxy
                                          # -w wipes parameters to defaults
bash portable/START_ROUTER.sh             # scripts/mavlink_router.py
#   wait until SITL GPS fix_type >= 3 (otherwise R011/R001 start-up alerts)
bash portable/START_IDS.sh                # main.py live-api -c udp:127.0.0.1:14552
bash portable/START_DASHBOARD.sh          # main.py dashboard  -> http://localhost:8501
# Windows: Mission Planner -> UDP -> Connect -> port 14551
```

**Start-order notes:**
- Start the IDS **before** Mission Planner connects, so the IDS sees the full parameter download (R014 baseline).
- If Mission Planner was connected before the router started, disconnect and reconnect.
- Run exactly one dashboard instance. A duplicate instance doubles API polling; one was observed on :8502 during evidence generation.
- Verification:
  - `curl localhost:5000/api/ids/status` should show `receiving=True`, `events_dropped=0`.
  - `/api/ids/risk_score/UAV-01` should show 0.0 LOW on a clean start.

**PoC execution** (the controlled R014 demonstration):
1. With the stack above running and the vehicle hovering in GUIDED, run `.venv/bin/python ~/aero_demo/r014_live_test_validated.py FENCE_ENABLE <evidence.json>`.
2. The script sends via the router's GCS input, UDP 127.0.0.1:14551, as sysid 66:
   - PARAM_REQUEST_READ;
   - PARAM_SET to the opposite value;
   - restore to the baseline.
3. It writes a JSON timing record.
4. It never sends to the IDS port.

Caveats:
- The script lives **outside the project tree**. It is not part of the submitted source.
- **Safety note observed in demo v1:** setting FENCE_ENABLE = 1 while hovering at ~100 m triggered ArduCopter's altitude fence (FENCE_ALT_MAX default 100 m). The vehicle switched to RTL, which raised R006. Run the demo below the fence altitude, or expect this cascade.

**Tests:** `.venv/bin/python -m pytest tests/ -q` → expected 392 passed, 5 skipped (~6 min).

**Benchmark (read-only use):** `sha256sum runs/benchmark/v3/BENCH-V3-FULL.jsonl` must equal `009bb35a…b247`.

## 5. Integration properties

- No flight-controller code changes. The IDS uses standard MAVLink v2 from a router tap and needs one UDP port.
- The router is configurable through environment variables: `AERO_MAVLINK_SOURCE`, `AERO_ROUTER_GCS_IN`, `AERO_ROUTER_GCS_OUT`, `AERO_ROUTER_IDS_OUT`, `AERO_GCS_HOST`, `AERO_GCS_PORT`.
- Vehicle-specific parts:
  - ArduCopter custom_mode → name mapping (listener);
  - R014 critical parameter names;
  - known sysid {1} / compid {1, 200} whitelist (`config/default.yaml`).
- REST API for integration with other tools. It is unauthenticated, see limitations.

## 6. Stale or contradictory documentation (identified, NOT fixed)

| Location | Issue | Correct current fact |
|---|---|---|
| `aero-shield/README.md` | Windows-only setup (`python -m venv venv`, `venv\Scripts\activate`, `D:\DroneIDS\aero-shield`); "Expected: 335+ tests"; live example `udp:127.0.0.1:14550`; "SITL not installed"; "Windows-only validation on Windows 10"; "psutil not installed"; throughput 3,306–76,373 events/s; latency median 0.0 / max 8,298.4 ms; "15 scenarios"; 8 overlapping "attack families"; "Status: STAGE 1 SUBMISSION READY"; `IDSConfig.enable_ml` (not found in src) | WSL2 + `.venv`; 392/5; `udp:127.0.0.1:14552`; SITL validated; canonical numbers in FINAL_BENCHMARK_REPORT.md |
| `docs/ARCHITECTURE.md` | R014 "not implemented yet"; dashboard "not yet built"; "75 tests"; CLI `demo benchmark live status` | R014 implemented + live; dashboard built; 397 collected tests; 7 CLI commands |
| `docs/project/TECHNICAL_PROPOSAL.md` | "SITL not installed", "listener untested with real packets"; throughput 3,307/3,626/76,373; R014 latency 50.0 ms; ACT-B01 43.7 ms; R013 4,145.7 ms; memory ~50 MB, CPU < 5%; roadmap "Phase 2 Jan 2027: integrate SITL" | all superseded (see source pack §22) |
| `docs/project/BENCHMARK_REPORT_V3.md` | per-record latencies and event counts from a different run (B01 43.7/59.2 ms, O01 50.0 ms, M01 50.8 ms, L01 180 events…) | canonical `BENCH-V3-FULL.jsonl` values |
| `docs/project/SUBMISSION_CHECKLIST.md`, `PUSHPAK_OBJECTIVE2_COMPLIANCE.md` | "FENCE_ENABLE change detection at 50ms latency"; throughput 3,306–76,373; "max < 16 ms"; "15 scenarios" | benchmark R014 0.0 ms (virtual); live 3.7 ms; 1,679–115,448 events/s |
| `docs/project/DEMO_RUNBOOK.md` | old path `~/DroneIDS/aero-shield-handoff`; SITL `--serial0=udpclient:127.0.0.1:14550`; R014 demo injects a forged PARAM_VALUE **directly into IDS port 14552** (bypasses SITL - must not be used); "Mission Planner integration not completed"; "335 passed" | router topology; real PARAM_SET via SITL; MP validated; 392/5 |
| `docs/project/LIVE_TEST_RESULTS.md` | Windows host 172.18.0.1 (old machine); "335 passed"; "Mission Planner not installed" | 172.29.32.1 (auto-detected); MP 1.3.83 |
| `README_PORTABLE.md`, `environment/PACKAGE_MANIFEST.txt` | "356 passed" | 392 passed, 5 skipped |
| `scripts/setup.sh` | creates `venv/` (not `.venv`); creates `evidence`, `data/samples`, `data/scenarios` | portable scripts use `.venv` |
| `start_all.sh` | hard-coded `/home/vinit/DroneIDS/aero-shield-handoff` and `/tmp/continuous_hb.py` (both absent) | use `portable/START_*.sh` |
| `config/default.yaml` | `ingestion.mavlink.connection: udp:127.0.0.1:14550` | START_IDS.sh passes `-c udp:127.0.0.1:14552` (CLI override) |
| `D:\PROJECTS\DroneIDS\DroneIDS\AERO-SHIELD-FULL-PORTABLE-20260925` (Windows copy) | stale relative to the WSL copy | WSL copy is authoritative |
| `D:\DRONEIDS_TESTING\Dry_Run.pdf/.docx` | a chat transcript of dry-run instructions (not a proposal); references `~/aero_demo/r014_live_test.py` (deleted; correct name `r014_live_test_validated.py`); screenshots show `alerts= 5` start-up alerts | not a submission artifact |
| `reports/raw/EVIDENCE_INDEX.csv` (frozen) | "15515 m over 10220 s" | 11,652 s (DISTANCE_SUMMARY) |
| `reports/raw/RULE_CATALOGUE.csv` and MASTER §4 (frozen) | R011 category NAVIGATION | emitted category TELEMETRY |
| MASTER §4 (frozen) | "Every rule except R010 therefore has benchmark evidence and a stated threshold" | R010 has benchmark evidence (M01); it lacks only a numeric threshold |
| `src/detectors/level3/mission.py:181` comment | "more than 3 in 10 seconds" | counter is session-cumulative (no window) |

## 7. Packaging hygiene for the source-code deliverable (not changed)

Exclude from a submission zip:
- `.venv/` (1.9 GB) and `runs/` (894 MB; keep only `runs/benchmark/v3/BENCH-V3-FULL.jsonl`);
- `__pycache__/`, `.pytest_cache/`;
- `eeprom.bin`, `mav.tlog.raw`;
- `.claude/`, `.agents/`;
- ad-hoc root scripts `check_records.py`, `check_rule_ids.py`, `verify_scenarios.py`, `verify_v3.py`, `update_scenarios.py`;
- `start_all.sh`;
- internal planning files `MASTER_PLAN.md`, `Step10B_Acceptance_Report.md`, `docs/SESSION_LOG.md`, `docs/project/AI_AGENT_PROMPTS.md`, `docs/project/HANDOFF_*.md` (reviewer's choice).

Secrets scan (read-only, 2026-09-26): no API keys, tokens, passwords, private keys or `.env` files in src/scripts/docs/config/tests/reports/portable/windows. Local paths `/home/vinit` and the hostname appear in reports and the videos.
