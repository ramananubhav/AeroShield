# AERO-SHIELD: final limitations and honest status

Raw source material. Every item comes from the frozen evidence or from source inspection. The proposal must carry these (condensed) in a limitations section. Items marked ★ must accompany the related headline number wherever it appears.

## A. Validation scope

1. ★ **No physical drone.** All live evidence is ArduCopter SITL (simulated vehicle, sensors, GPS, physics) on one laptop.
2. ★ **No onboard / companion-computer deployment.** The only tested deployment is a ground laptop (WSL2). There are no ARM or embedded measurements.
3. **No PX4 validation.** The mode mapping is ArduCopter-only. The R014 parameter names are ArduPilot-oriented.
4. **No multi-drone validation.** Single-UAV design (known sysid {1}).
5. **Only one GCS tested:** Mission Planner 1.3.83.
6. ★ **Only one deliberate live attack: R014** (parameter tamper FENCE_ENABLE, single frozen trial; 3 non-frozen repeats).
7. ★ **GPS spoofing, DoS, telemetry manipulation and command injection are benchmark/replay only.** Live R004 was incidental (a foreign MAVProxy node). Live R006 was operator-triggered. Live R003 was a genuine free fall.
8. **Live runs are single trials.** No repeated campaign, no confidence intervals.
9. **No attacks were injected during the long distance flights.** Detection vs distance is not demonstrated.

## B. Integrity and security of the IDS itself

10. ★ **Firmware image integrity is NOT implemented.** Only parameter integrity (R014) exists. There is no firmware hash, signature or version attestation.
    - `FIRMWARE_VERSION` in CRITICAL_PARAMS is not a real ArduPilot parameter.
    - Nor are `FS_BATT_ENABLE`, `GPS_GLITCH_ENABLE` or `BARO_GLITCH_ENABLE` (ArduCopter 4.8). Only FENCE_ENABLE and RTL_ALT are effective.
11. ★ **Secure / authenticated alerts are NOT implemented.** HTTP with no authentication, TLS or signing; CORS `*`; API bound to 0.0.0.0:5000 inside WSL. MAVLink 2 signing is not used.
12. **Logs are not tamper-evident** and have **no rotation** (~0.85 MB/min live; `runs/` is 894 MB).
13. **Detection only.** There are no response or mitigation actions. The IDS cannot block traffic.

## C. Detection quality

14. ★ **Benchmark benign corpus is tiny.** 60 events / 2.95 s. The benchmark FPR of 0% is 0 of 14 rule-level negatives. It is **not a production FPR**.
15. ★ **R009 suspected false positives live:** 2 in 3.24 h / 15.5 km. Normal AUTO deceleration (GPS 5.1–5.2 m/s, pitch ~0°) tripped the attitude heuristic. That is 0.62/h, 0.13/km. Durations include idle time.
16. ★ **R006 flags legitimate operator mode changes.** 11 live, from a session-cumulative counter (> 3; never resets; the code comment claims a 10 s window that does not exist) and FSM transitions that reject normal ArduCopter sequences (AUTO→CIRCLE, CIRCLE→SMART_RTL). With these counted as FP: 13 → 4.0/h, 0.84/km.
17. **R006 cannot distinguish authorised from injected commands.**
18. **One attack model per rule in the benchmark.** No adversarial, evasive or gradual variants (e.g. slow GPS drift < 25 m/s and < 50 m from the plan).
19. **Only 15 distinct scenario IDs.** 11 of the 29 TP come from re-runs (unique TP 18).
20. **R001 depends on receive-time spacing.** Burst-delivered GPS produced artefact alerts in the in-memory stress test.
21. **R003 cannot separate falsified telemetry from a real fall.** It fired on a genuine free fall.
22. **Canonical velocity from VFR_HUD** uses airspeed × heading, which is non-physical in vertical motion. It feeds detectors (frozen).
23. **R011 fires at start-up** if the IDS starts before the GPS 3D fix (operational procedure required).

## D. Visibility and data

24. **Downlink-only IDS.** GCS→vehicle COMMAND_LONG, PARAM_SET and mission uploads are not seen. Only the vehicle's acks and echoes are.
25. **R013 needs the mission plan to be read back** by the GCS. Repeated HOME reads are appended to the plan list.
26. **R014 baseline needs the IDS to observe a full parameter download.** The IDS must start before the GCS connects.
27. **No raw sensor access.** Only autopilot-reported values.
28. **No real-drone dataset in the frozen evidence.** The DataFlash corpus is external (5 tests skipped).

## E. Latency and performance evidence

29. ★ **Benchmark latency is event-time on a virtual clock.** 0.0 ms means the triggering event itself. It is not wall-clock.
30. ★ **Only one frozen live wall-clock latency** (R014: 3.7 ms to alert).
31. **The alert field `detection_latency_ms` is always 0.0** and is shown as "Latency 0 ms" on the dashboard card. It is not a measurement.
32. ★ **Ground-only resource profile.** 630 s with the vehicle landed (same event rate as flight). Laptop only. Dashboard process not profiled.
33. **Stress test is synthetic and in-memory.** No socket. Consumer-thread CPU only. Sequential RSS baseline.
34. **Benchmark sustained runs are 0.03–1.3 s long.** The 115k events/s figure comes from a 26 ms run.

## F. Environment

35. **Host clock:** the WSL guest is ~4% fast and stepped ~1.3 s every ~32 s. The listener compensates with a non-decreasing clock, so receive timestamps can lead wall time by up to 1.3 s.
36. **Map internet dependency:** OpenStreetMap tiles and the Leaflet assets need internet. MAVLink/IDS traffic is local.
37. **SITL artefacts:** GPS fix 6 "RTK" and 0% battery remaining are simulator values.

## G. Evidence and documentation

38. **Stale documents in the repo** (README, ARCHITECTURE, TECHNICAL_PROPOSAL, BENCHMARK_REPORT_V3, SUBMISSION_CHECKLIST, COMPLIANCE, DEMO_RUNBOOK, LIVE_TEST_RESULTS, README_PORTABLE, PACKAGE_MANIFEST) contradict the frozen evidence. See FINAL_INTEGRATION_REPORT.md §6.
39. **Minor inconsistencies inside the frozen evidence** (not changed):
    - EVIDENCE_INDEX "10220 s";
    - R011 category NAVIGATION vs emitted TELEMETRY;
    - MASTER §4 sentence on R010;
    - benchmark scenario labels ACT-N01 = NAVIGATION and ACT-O01 = COMMAND vs emitted TELEMETRY / INTEGRITY.
40. **Drop counters are stored at shutdown only for run_1790366357.** Other runs rely on API samples.
41. **Dashboard live-map probe is not stored as a file.** It is described in MASTER §13 and visible in the video frames.
42. **This portable copy has no git history.** There is no commit hash for the evaluated software beyond the benchmark `software_revision 14a4178fea8947af`, which predates the later listener/dashboard fixes.
43. **Non-frozen demo evidence** (dry-run and demo JSON) lives in `/tmp` and is volatile. The v1 demo JSON was overwritten by the v2 run; its values survive only in the video frames. Copies of what remains are in `supplementary_nonfrozen/`.
44. **Demonstration video** is a draft: file names `Dry_Run_v1/v2`, 341/366 MB, no results or architecture scene, visible hostname, a typo note ("Now Attck time") on screen in v2. Audio not inspected.
