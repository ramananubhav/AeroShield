# AERO-SHIELD — Roadmap / Next Steps

Stage 1 deadline: **Sep 27, 2026**. Finale: **Dec 16-18, 2026** (IIT Bombay).

> Source of truth for scope & deadlines: `../MASTER_PLAN.md`. This file is the
> living "what still needs to be done" checklist. Update it when items change.

## ✅ Done

- Canonical models (`CONTRACT.md`) in force across the codebase.
- 4-level detection core (sanity, communication, cyber-physical, mission) +
  flight-state machine.
- Risk fusion now config-driven (see `FUSION_AND_CONFIG_FIXES.md`).
- Alert generator + forensic capture (`runs/alerts.jsonl`, `runs/evidence/`).
- Benchmark framework (`BenchmarkRunner`) with UTF-8 report output.
- CLI (`demo | benchmark | live | status`) with UTF-8 console support.
- ArduPilot DataFlash `.bin` parser, cross-validated against Mission Planner
  sidecars (added this session).
- Scenario registry aligned to contract IDs **S00-S11** (renumbered classes +
  new generator/class files), `ids_service.scenario_map` + `list_scenarios`
  updated.
- Rules **R001-R014** registered (`rule_engine.py`); R008+R013+R014 in mission
  detector; R005/R012 single-alert + silent-link rework in communication
  detector.
- R013 plan-based mission-deviation detector (MISSION_ITEM plan upload, >50 m
  point-to-segment, episode-gated) — catches abrupt jump, gradual drift, and
  mission drift.
- Engine emits **per-rule alerts** with 2 s burst suppression (no masked rules,
  no alert spam); R009 guarded against stale-velocity artifacts.
- Full **benchmark sweep clean**: **Accuracy 100%, FPR 0%, Recall 100%** across
  S00-S11 (stable over 3 consecutive runs).
- 91 tests passing.

## ⚠️ Known gaps / inconsistencies (fix next)

| # | Item | Detail |
|---|------|--------|
| G1 | Scenario-ID alignment | **RESOLVED** — S00-S11 contract IDs in generator registry, scenario classes, and `ids_service`. Verify once more end-to-end when the dashboard lands. |
| G2 | Missing scenario generators | **RESOLVED** — S02 (cmd injection mode), S07/S08 (DoS), S09/S10 (integrity), S11 (mission deviation) generators + classes exist. |
| G3 | Rule duplication | `detection/rule_engine.py` registers R001-R014; detectors implement a subset separately. Acceptable for now (engine path vs rule-engine path); final unification pending. |
| G4 | R014 missing | **RESOLVED** — `_check_parameter_integrity` (FENCE_ENABLE, RTL_ALT, FIRMWARE_VERSION, etc.) in mission detector + rule_engine R014. |
| G5 | Full benchmark sweep | **RESOLVED** — Accuracy 100%, FPR 0%, recall 100% across S00-S11, 3/3 stable runs. |
| G6 | Dashboard | **BUILT** — `src/dashboard/app.py` (Monitor + Benchmark pages), tested headless. |
| G7 | Proposal/docs artifacts | `docs/proposal.md`, `docs/architecture.md`, `docs/setup_guide.md` (Stage-1 submission). |
| G8 | Replayer command | **RESOLVED** — `main.py replay <file.bin>` verified on a real DHS `.bin`. |

## 🔜 Planned (Stage 1, before Sep 27)

1. Produce the Stage-1 proposal + setup guide + demo script (G7) with the
   100% benchmark numbers.
2. Shoot the demo video (replay S01 GPS spoof + a real `.bin` + benchmark page).
3. Pin `requirements.txt` (add `streamlit`, confirm `pandas` import on target
   machine) and finish the GitHub/packaging checklist.

## 🔭 Stage 2+ (Oct-Dec)

- Real UAV integration (Phase 2: flight-controller-aware ground IDS).
- ML / behavioural anomaly (P2.1), edge-lit extraction (Phase 3), fleet
  correlation, PCAP reader, Docker packaging, CI.

## How to contribute a change

1. Read `CONTRACT.md` (schemas) and `docs/ARCHITECTURE.md` (modules).
2. Implement; add/adjust tests; run `venv\Scripts\python.exe -m pytest tests/ -q`.
3. Append a session entry to `docs/SESSION_LOG.md` and update `ROADMAP.md`.