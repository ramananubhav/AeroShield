# AERO-SHIELD Full Portable Workspace

Release:
2026-09-25

## Included

- AERO-SHIELD source
- tests
- configuration
- documentation
- benchmark artifacts
- Git development history bundle
- ArduPilot source for SITL
- UI reference
- environment manifests
- Windows/WSL setup documentation

## Not Included

The following are intentionally NOT copied because they are machine-specific:

- Python virtual environment (.venv)
- ArduPilot build/ compiled artifacts
- WSL distribution
- Docker installation
- Mission Planner installation

These must be recreated on the destination system.

## Current architecture

ArduCopter SITL
    |
    v
MAVLink Router
    |------------------> Mission Planner / Windows UDP 14551
    |
    +-------------------> AERO-SHIELD UDP 14552
                              |
                              +--> FastAPI :5000
                              |
                              +--> Streamlit :8501

## Current validation state

- Synthetic benchmark: validated
- Active MAVLink loopback: validated
- ArduCopter SITL MAVLink ingestion: validated
- Live API: validated
- Live dashboard: validated
- Mission Planner integration: validated
- Controlled R014 security event: validated
- Real physical drone: not validated

## Known latest automated baseline

356 passed
5 skipped

Benchmark SHA256:

009bb35afd3cc9f3f7f6c09292896f1f5a139145705f8c877e9c2cd17473b247

## Destination system

Install:

- Ubuntu/WSL2
- Python 3.11
- Git
- ArduPilot build dependencies

Then recreate the Python virtual environment from requirements.txt.

Mission Planner remains a Windows-host application.
