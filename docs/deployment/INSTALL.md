# AERO-SHIELD — Installation (Stage-1, fresh Linux/WSL)

This is the clean installation path for the Stage-1 release. It supersedes
`scripts/setup.sh`, `start_all.sh`, `docs/DEMO_RUNBOOK.md`, and
`docs/project/LIVE_TEST_RESULTS.md` (archived under `docs/archive/`).

## 1. Prerequisites

| Item | Expected |
|------|----------|
| OS | Ubuntu 22.04 (native) or WSL2 Ubuntu 22.04 on Windows 11 |
| Python | 3.11 (`python3 --version`) |
| Git | any recent version |
| Network | Localhost UDP only for MAVLink/IDS; internet needed for pip + dashboard map tiles |
| ArduPilot checkout | External, **not** in this repo (see `third_party/ARDUPILOT.md`); needed only for SITL runs |
| Mission Planner | Windows host application, needed only for GCS-in-the-loop runs (see `windows/WINDOWS_SETUP.md`) |

This repository does **not** contain the ~3 GB ArduPilot source tree, any
`.venv`, or any `runs/` event logs. All three are recreated or excluded by
design.

## 2. Python environment

```bash
git clone <repo-url> AeroShield   # private repo; URL provided after IP clearance
cd AeroShield
bash portable/RESTORE_AERO_SHIELD.sh
# ^ creates .venv, installs requirements.txt, restores ArduPilot locations config
source .venv/bin/activate         # WSL/Linux layout used below
```

The restore script performs: Python check → `python3 -m venv .venv` →
`pip install -r requirements.txt` → ArduPilot locations config. Core
dependencies: `pymavlink`, `fastapi`/`uvicorn`, `pydantic`, `numpy`,
`pandas`, `scikit-learn`, `streamlit`, `sqlalchemy`, `pytest`.

## 3. Verify without SITL (no simulator needed)

```bash
source .venv/bin/activate
python -m pytest tests/ -q
# Expected: 392 passed, 5 skipped
# (skips: tests/test_ardupilot_parser.py needs external DataFlash sample logs)

python main.py demo        # 4 synthetic scenarios, console alerts
python main.py status      # version / drone ID / enabled levels
python main.py benchmark   # full V3 suite; REWRITES runs/benchmark/v3 output
sha256sum runs/benchmark/v3/BENCH-V3-FULL.jsonl
# Must print: 009bb35afd3cc9f3f7f6c09292896f1f5a139145705f8c877e9c2cd17473b247
```

Rule-registry self-check (no regeneration):

```bash
.venv/bin/python -c "from src.detection.specs import validate_spec_registry; print(validate_spec_registry())"
# Expected: [] (empty = all R001–R014 invariants hold)
```

## 4. SITL live stack (needs ArduPilot checkout + optional Mission Planner)

**Startup order matters.** Start each in its own terminal and wait for
readiness before the next step:

```bash
# Terminal 1 — SITL (from your ArduPilot checkout, NOT from this repo)
Tools/autotest/sim_vehicle.py -v ArduCopter -L AERO_SHIELD --speedup 1 --no-mavproxy
# (portable/START_SITL.sh documents this exact invocation)
# WAIT FOR: GPS 3D fix (fix type >= 3). Starting the IDS earlier causes R011
# start-up alerts.

# Terminal 2 — router (MAVLink fan-out SITL → Mission Planner + IDS)
bash portable/START_ROUTER.sh
# = python scripts/mavlink_router.py
# WAIT FOR: GLOBAL_POSITION_INT arriving (router re-requests streams until then)

# Terminal 3 — IDS live API
bash portable/START_IDS.sh
# = python main.py live-api -c udp:127.0.0.1:14552

# Terminal 4 — dashboard (optional)
bash portable/START_DASHBOARD.sh
# = python main.py dashboard  →  Streamlit :8501 (API on :5000)

# Terminal 5 (Windows host) — Mission Planner: select UDP, Connect, port 14551.
# If it was connected before the router started, disconnect and reconnect so it
# downloads parameters. The IDS must already run before the GCS parameter
# download for the R014 baseline to be complete.
```

## 5. Expected ports and endpoints

| Component | Address |
|-----------|---------|
| SITL serial0 | TCP 5760 (single client: the router) |
| Mission Planner | UDP 14551 (Windows host via WSL gateway; bidirectional) |
| IDS ingestion | UDP 127.0.0.1:14552 (vehicle downlink only, passive) |
| FastAPI | `:5000` (`/api/ids/*`, no auth/TLS in Stage-1 — local use only) |
| Streamlit | `:8501` |

## 6. Replay a DataFlash log (no SITL needed)

```bash
python main.py replay <file.bin>
```

Parses an ArduPilot DataFlash `.bin` through the IDS. The parser unit tests
that need external sample logs skip cleanly when the logs are absent.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| R011 alerts immediately at IDS start | IDS started before GPS 3D fix — start order is SITL fix ≥ 3 → IDS |
| Router waits, no position | SITL not publishing yet — wait; router re-requests streams automatically |
| Mission Planner silent | Connect it after the router starts (disconnect/reconnect); check Windows firewall UDP rule for MissionPlanner.exe (Public profile) |
| R010 alerts on WSL | Should not happen — the listener uses a non-decreasing receive clock to absorb WSL clock steps (~4% fast, ~1.3 s step per ~32 s) |
| Dashboard map blank | Map tiles need internet; IDS/MAVLink path itself is local-only |
| pytest creates `runs/run_*`, `runs/benchmark/report_*.txt` | Pre-existing behaviour; all git-ignored — do not commit |
| `python main.py benchmark` changed the JSONL SHA | Expected if software/config changed (revisions are recorded per run). The frozen SHA above belongs to software `14a4178fea8947af` + config `9f06e059866f9e76` only |

## 8. What is intentionally excluded

`.venv/`, `__pycache__/`, `.pytest_cache/`, `runs/` event and alert logs,
`ardupilot/` source/build/logs/terrain, `eeprom.bin`, `*.tlog*`, demo videos.
All are covered by `.gitignore`. The canonical benchmark JSONL
(`runs/benchmark/v3/BENCH-V3-FULL.jsonl`) is the single tracked exception.
