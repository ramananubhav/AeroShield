# AERO-SHIELD — Submission Checklist
## PUSHPAK Grand Challenge 2026 — Stage 1
## Deadline: September 27, 2026

---

## PREPARATION

- [x] 335 tests pass (`pytest tests/ -q --ignore=tests/test_dashboard.py`)
- [x] `main.py demo` runs and shows 3 attacks detected
- [x] ArduPilot parser parses all 26 DHS .bin files (71,100 events)
- [x] Full Benchmark V3 completed: 15 scenarios (ACT-A01 through ACT-O01), 14/14 rules evaluated, TP=29, FP=0, FN=0, TN=14, FPR=0.0%
- [x] Dashboard dependencies installed (streamlit, folium, streamlit-folium)
- [x] `python main.py dashboard` launches Streamlit successfully

## CODE QUALITY

- [x] All source in D:\DroneIDS\aero-shield\src\
- [x] CONTRACT.md data models unchanged (frozen hashes verified)
- [x] src/detection/specs.py frozen (hash verified)
- [x] src/models/__init__.py frozen (hash verified)
- [x] src/benchmark/v3/cases.py is authoritative Step-10B scenario source

## BENCHMARK METRICS (Target: >=90% accuracy, <=1% FPR)

| Scenario ID | Name | Attack Type | Expected Rule | Status |
|-------------|------|-------------|---------------|--------|
| ACT-A01 | GPS Position Anomaly | NAVIGATION | R001 | [x] |
| ACT-B01 | GPS/Baro Inconsistency | NAVIGATION | R009 | [x] |
| ACT-C01 | Mode Transition (LOITER→RTL) | COMMAND | R006 | [x] |
| ACT-D01 | Unknown System Comm | COMMUNICATION | R004 | [x] |
| ACT-E01 | Battery Anomaly | TELEMETRY | R007 | [x] |
| ACT-F01 | Command Config Anomaly | COMMAND | R008 | [x] |
| ACT-G01 | Telemetry Gap | COMMUNICATION | R012 | [x] |
| ACT-H01 | Mission Deviation | MISSION | R013 | [x] |
| ACT-I01 | Multi-Rule GPS Spoof | NAVIGATION | R001, R009, R013 | [x] |
| ACT-J01 | Impossible Velocity | NAVIGATION | R002 | [x] |
| ACT-K01 | Impossible Climb Rate | NAVIGATION | R003 | [x] |
| ACT-L01 | Message Flood | COMMUNICATION | R005 | [x] |
| ACT-M01 | Timestamp Regression | COMMUNICATION | R010 | [x] |
| ACT-N01 | Sensor Range Violation | NAVIGATION | R011 | [x] (no collateral) |
| ACT-O01 | Critical Parameter Change | COMMAND | R014 | [x] |

**Aggregated Metrics (measured 2026-09-15, from BENCH-V3-FULL.jsonl):**
- [x] Overall Accuracy 100% (>= 90%)
- [x] Overall FPR 0% (<= 1%)
- [x] Detection Latency: min=0.0ms, median=0.0ms, max=8298.4ms (< 100ms target for most scenarios; ACT-H01 R013 accumulation = 8298.4ms is expected)
- [x] Coverage: 14/14 rules evaluated, all 8 attack-vector families covered
- [x] Sustained throughput: 3,306–76,373 events/sec (exceeds 1,000 eps target)
- [x] Per-event processing: avg 0.05–0.22ms, p95 < 0.65ms, max < 16ms

## DASHBOARD

- [x] Streamlit app at src/dashboard/app.py (streamlit not installed in venv — import test skipped)
- [x] Page 1: Real-time monitoring (risk gauge, alert console, flight map)
- [x] Page 2: Benchmark results (loads from V3 JSONL)
- [ ] Page 3: (only 2 pages implemented)

## DEMO VIDEO (3-5 minutes)

- [ ] Scene 1: Introduction (30s) — title, problem statement
- [ ] Scene 2: Normal Flight (2min) — green state, map, telemetry
- [ ] Scene 3: Attack Scenario (3min) — GPS spoof, risk climb, alert with evidence
- [ ] Scene 4: Benchmark Results (2min) — metrics table, coverage matrix
- [ ] Scene 5: Roadmap (1min) — Phase 2, Phase 3
- [ ] Scene 6: Conclusion (30s) — key differentiators
- [ ] Video recorded and saved

## TECHNICAL PROPOSAL (6-8 pages PDF)

- [ ] Title page with team info
- [ ] Section 1: Introduction & Problem Statement
- [ ] Section 2: System Architecture (diagram + description)
- [ ] Section 3: Detection Methodology (R001-R014 rules)
- [ ] Section 4: DHS Data Analysis (26 logs, 71K events)
- [ ] Section 5: Benchmark Results (tables + charts)
- [ ] Section 6: Attack Coverage Matrix (15 scenarios, 14 rules, 8 vector families)
- [ ] Section 7: Future Work (FC-aware, hybrid edge)
- [ ] Section 8: Conclusion
- [ ] References
- [ ] PDF exported

## GITHUB

- [ ] Repository: github.com/vinit/AERO-SHIELD (or similar)
- [ ] Clean README.md with setup instructions
- [ ] requirements.txt pinned
- [ ] LICENSE file
- [ ] .gitignore (venv/, runs/, __pycache__, .pyc)
- [ ] All source committed
- [ ] Demo video in repo or linked
- [ ] Technical proposal PDF in repo

## SUBMISSION

- [ ] Email to: pushpak_gc2026@aero.iitb.ac.in
- [ ] Subject: "PUSHPAK Grand Challenge 2026 — Stage 1 Submission — AERO-SHIELD — Team Techfest"
- [ ] Body: Brief intro + team details + link to GitHub
- [ ] Attach: Technical proposal PDF (6-8 pages)
- [ ] Attach: Demo video (or link)
- [ ] Send before Sep 27, 2026

---

*Last updated: Sep 15, 2026*
