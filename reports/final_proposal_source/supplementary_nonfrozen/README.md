# Supplementary (NOT frozen) material

- `r014_evidence_dryrun.json`: R014 dry run, 2026-09-26 ~11:03 IST. Copied from `/tmp/aero-restore/`. Alert 13.1 ms, API 22.6 ms, peak 80.8, 0.0 LOW at 22.6 s.
- `r014_evidence_demo.json`: R014 run recorded in `Dry_Run_v2.mp4`, 2026-09-26 ~11:49 IST. Alert 3.0 ms, API 23.6 ms, peak 80.7, 0.0 LOW at 22.6 s. This file overwrote the v1 run's JSON, which had the same path. v1 values (4.1 ms, 23.1 ms, peak 99.9 CRITICAL with R006 after a fence breach) survive only in the video frames.
- `video_frames/`: 2x2 contact sheets of frames sampled every 10 s from `D:\DRONEIDS_TESTING\Dry_Run_v1.mp4` and `Dry_Run_v2.mp4`, extracted with OpenCV for FINAL_DEMO_SUMMARY.md.

Use these only with the label "demo run, not frozen". The frozen R014 evidence is `evidence/raw/live_evidence/r014_evidence_run_1790358806.json`.
