# AERO-SHIELD — Decision Log
**Append-only. Never erase. New entries at the bottom.**

Format: `ID | Date | Decision | Rationale | Status`

---

## Open Decisions (awaiting action)

|| ID | Decision | Status |
||----|----------|--------|
|| D-001 | Align scenario IDs with CONTRACT.md (S02=spoof_abrupt, S03=spoof_gradual, S04=cmd_mode, S05=cmd_alt, S06=telemetry) | PENDING |
|| D-002 | Register R006-R014 in rule_engine.py for contract compliance | PENDING |
|| D-003 | Build Streamlit dashboard at src/dashboard/app.py | IMPLEMENTED ✓ |
|| D-004 | Add S07 (DoS Gap), S08 (DoS Flood), S09 (Config Tamper), S10 (Mission Deviation) scenarios | RESOLVED — Step 10B/10C added ACT-G01, ACT-L01, ACT-O01, ACT-H01 |
|| D-005 | Record demo video (3-5 min) per demo_script.md | PENDING |
|| D-006 | Write technical proposal (6-8 pages) | PENDING |
|| D-007 | Push to GitHub and submit to pushpak_gc2026@aero.iitb.ac.in | PENDING |

---

## Logged Decisions

|| ID | Date | Decision | Rationale | Status |
||----|------|----------|-----------|--------|
|| D-008 | 2026-09-12 | Fixed benchmark timeline alignment — scenario generators now accept `start_time` parameter | Before fix: all events at t=0 relative to start_time, attack windows never matched | IMPLEMENTED ✓ |
|| D-009 | 2026-09-12 | Added `throttle_disabled` flag to IDSEngine + per-rule alert cooldown reduced from 1.0s to 0.05s | Wall-clock cooldown was bypassing scenario-time attack windows | IMPLEMENTED ✓ |
|| D-010 | 2026-09-12 | Reduced battery voltage false positive — R007 skips sentinel "no data" value (99.9V default) | Default battery_voltage=99.9V exceeded 16V threshold | IMPLEMENTED ✓ |
|| D-011 | 2026-09-12 | Suppressed flight state machine R006 on initial UNKNOWN→AUTO transition | First mode transition at startup was triggering false alert | IMPLEMENTED ✓ |
|| D-012 | 2026-09-12 | Adopted VAYU-X 6-category attack taxonomy in PROJECT_DOC.md | Shows PUSHPAK reviewers multi-vector understanding | DOCUMENTED ✓ |
|| D-013 | 2026-09-12 | Added 4 efficiency metrics to benchmark (CPU%, RAM MB, throughput eps, reproducibility) | Addresses PUSHPAK deployment potential axis | IMPLEMENTED ✓ |
|| D-014 | 2026-09-12 | Created this decision log | Good engineering practice | CREATED ✓ |
|| D-015 | 2026-09-15 | Fixed R005 harness flood — MessageFlood.attack_steps() now emits 30 heartbeats per tick | Restored real high-density R005 flood in ACT-L01 | IMPLEMENTED ✓ |
|| D-016 | 2026-09-15 | Fixed R010 source-clock regression — TimestampBackward sets time_boot_ms 800->200->forward | Source timestamp monotonicity check per R010 spec | IMPLEMENTED ✓ |
|| D-017 | 2026-09-15 | Fixed R011 lateral jump removal — SensorRangeViolation uses altitude-only violation | Altitude-only produces R011 only, no R001/R009 collateral | IMPLEMENTED ✓ |
|| D-018 | 2026-09-15 | Fixed R014 PARAM_VALUE source identity — sets srcSystem/srcComponent on PARAM_VALUE | Source identity matches ground truth (system_id=1, component_id=1) | IMPLEMENTED ✓ |
|| D-019 | 2026-09-15 | Step 10C: Consolidated duplicate scenario sources — cases.py is authoritative | Runner imports ATTACK_CATEGORY_BY_ID from cases.py | IMPLEMENTED ✓ |
|| D-020 | 2026-09-15 | Step 10C: Updated all documentation to match verified benchmark (TP=29, 15 scenarios, 14/14 rules) | BENCHMARK_REPORT_V3.md, PROJECT_DOC.md, SUBMISSION_CHECKLIST.md all updated | IMPLEMENTED ✓ |
|| D-021 | 2026-09-15 | Step 10C: Removed append_history.py temp file | Content incorporated into IMPLEMENTATION_HISTORY.md | IMPLEMENTED ✓ |

---

*Last updated: 2026-09-15*
