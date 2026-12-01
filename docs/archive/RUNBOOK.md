# AERO-SHIELD — Runbook

How to run, test, and try the system. **All commands from `aero-shield/`**
(`D:\DroneIDS\aero-shield`).

Environment: a Python 3.11 **venv** lives at `aero-shield/venv/`. Its python is
`venv\Scripts\python.exe`. Installed packages already include `pymavlink`,
`pytest`, `fastapi`, `uvicorn`, `streamlit`-ready deps as listed in
`requirements.txt`.

**Windows console tip:** the CLI works best with UTF-8 output. The code already
forces UTF-8 for its own prints; if you ever see mojibake, run
`$env:PYTHONIOENCODING="utf-8"` first.

## 1. Run the tests

```powershell
venv\Scripts\python.exe -m pytest tests/ -q
```

Expected: **75 passed** (parser tests take ~0.2 s total).

Run one file:

```powershell
venv\Scripts\python.exe -m pytest tests/test_ardupilot_parser.py -v
```

## 2. Run the end-to-end demo

```powershell
venv\Scripts\python.exe main.py demo
```

Runs four synthetic scenarios through `IDSEngine` and prints alerts:

1. Normal flight → 0 alerts (risk LOW)
2. GPS spoofing (200 m jump) → CRITICAL navigation alert
3. Command injection (AUTO→RTL) → HIGH command alert
4. MAVLink anomaly (unknown system ID 99) → HIGH communication alert

## 3. Run the benchmark

```powershell
venv\Scripts\python.exe main.py benchmark
```

Runs S01-S04 (GPS spoof, command injection, MAVLink anomaly, telemetry
manipulation) and writes a report under `runs/benchmark/`.

## 4. Parse an ArduPilot DataFlash .bin

Quick one-liner:

```powershell
venv\Scripts\python.exe -c "from src.ingestion import ArduPilotLogParser; r = ArduPilotLogParser(flight_id='demo').parse_file(r'D:\DroneIDS\data\raw\ArduPilot_Drone\df058_ArduPilot_Drone\Mission_Planner_Logs\3 12-31-1969 17-00.bin'); print(len(r.events), r.firmware_version, r.frame, len(r.parameters))"
```

Or in a script:

```python
from src.ingestion import ArduPilotLogParser, parse_dataflash_log

parsed = parse_dataflash_log("flight.bin")
for ev in parsed.events[:5]:
    print(ev.timestamp, ev.event_type, ev.message_type)

# Feed events to the IDS engine:
from src.engine import IDSEngine
ids = IDSEngine()
for ev in parsed.events:
    for alert in ids.process_event(ev):
        print("[ALERT]", alert.severity, alert.category, alert.title)
```

## 5. Live MAVLink mode

```powershell
venv\Scripts\python.exe main.py live -c udp:127.0.0.1:14550
```

## 6. Where outputs go

- Alerts: `runs/alerts.jsonl`
- Evidence excerpts: `runs/evidence/`
- Benchmark reports: `runs/benchmark/`

## 7. Reference docs

- `MASTER_PLAN.md` — competition plan & backlog
- `docs/INDEX.md` — documentation hub
- `docs/ARCHITECTURE.md` — how the code fits together
- `docs/DATAFLASH_PARSER.md` — `.bin` parser details
- `docs/FUSION_AND_CONFIG_FIXES.md` — why risk/scoring works as it does now