# AERO-SHIELD Project Documentation

Everything about the **Drone Intrusion Detection System (Drone IDS)** —
**PUSHPAK Grand Challenge 2026, Challenge 3: Security of Drones (Objective 2)**.

This folder is the **single source of truth for project work**. Every change
we make is recorded here so that anyone (team members, mentors, judges) can
understand what the system does, what has been done, and what is next.

## How to use this folder

| File | What it is | Read this when... |
|------|------------|-------------------|
| `INDEX.md` | You are here — navigation guide | You open the folder |
| `ARCHITECTURE.md` | System design, modules, data flow, models | You want to understand the codebase |
| `SESSION_LOG.md` | Chronological work history ("what did we do") | You want to know what has happened so far |
| `FUSION_AND_CONFIG_FIXES.md` | Risk-fusion bug + the fixes made | You wonder how alerts/severity work now |
| `DATAFLASH_PARSER.md` | ArduPilot `.bin` log parser (format + API + validation) | You work with drone log files |
| `RUNBOOK.md` | Commands: tests, demo, benchmark, parser | You want to run the system |
| `ROADMAP.md` | What is done, missing, and planned | You want to know what to do next |
| `demo_script.md` | Demo-video narration script (existing) | You record the submission video |

## Quick orientation (30 seconds)

- **What it is:** A Python IDS that watches UAV telemetry (MAVLink / log files /
  DataFlash `.bin`) and flags GPS spoofing, command injection, MAVLink anomaliies,
  telemetry manipulation, and similar attacks — with human-readable, evidenced alerts.
- **Canonical spec:** `../../CONTRACT.md` (DATA MODELS & INTERFACES — ALL agents MUST follow).
- **Authoritative plan:** `../MASTER_PLAN.md` (architecture, deadlines, backlog).
- **Status today:** Detection core, 4-level detectors, fusion, alerting, benchmark
  framework and scenarios are implemented. **75 tests pass.** An ArduPilot DataFlash
  `.bin` parser was added and cross-validated against Mission Planner logs.
- **How to run right now (from `aero-shield/`):**
  - `venv\Scripts\python.exe -m pytest tests/ -q` → 75 passed
  - `venv\Scripts\python.exe main.py demo` → end-to-end demo (4 scenarios)

## Data assets referenced by the project

- `../../data/raw/ArduPilot_Drone/df058_ArduPilot_Drone/Mission_Planner_Logs/`
  — 30 flight logs (`.bin` + Mission Planner `.log` / `.gpx` / `.param` sidecars);
  ArduCopter V3.2 / V3.2.1 (QUAD frame). Used to validate the DataFlash parser.

---

*Created September 12, 2026. Keep this folder updated whenever the project changes.*