# AERO-SHIELD: demonstration video summary

Raw source material. The findings below come from **actual inspection**.

**How the videos were inspected:**
- Container metadata was read with the Windows Shell and the MP4 `ftyp` header.
- Frames were decoded with OpenCV (from the project `.venv`) every 10 s, starting at t = 2 s. Contact sheets are in `supplementary_nonfrozen/video_frames/`.
- **Audio was not inspected.** An AAC track is present; whether it contains narration is unknown.
- Content between the 10 s samples was not seen.

## 1. Files

| File | Location | Size | Duration | Resolution | FPS | Video bitrate | Audio | Recorded (file time) |
|---|---|---|---|---|---|---|---|---|
| Dry_Run_v1.mp4 | `D:\DRONEIDS_TESTING\` (copy of `C:\Users\vinit\Videos\Screen Recordings\Screen Recording 2026-09-26 113538.mp4`) | 357,818,165 B (341 MB) | **165.4 s** (4,961 frames) | 2560×1600 | 30 | ~17.2 Mb/s | AAC track present | 2026-09-26 11:35:38 |
| Dry_Run_v2.mp4 | `D:\DRONEIDS_TESTING\` (copy of `…\Screen Recording 2026-09-26 114940.mp4`) | 383,758,520 B (366 MB) | **177.5 s** (5,324 frames) | 2560×1600 | 30 | ~17.1 Mb/s | AAC track present | 2026-09-26 11:49:40 |

- Both files are valid MP4 (`ftypmp42`) and decode end to end in OpenCV.
- They were not played in a media player.
- Both are too large for email attachment. Use a link.

## 2. Dry_Run_v2.mp4: scenes (sampled every 10 s)

| t (s) | Scene | Observed |
|---|---|---|
| 2–22 | Dashboard, Security tab | `LIVE — ArduCopter`, `MAVLINK CONNECTED`, ACTIVE 0 / HISTORY 0; DISARMED, mode RTL, RTK FIXED, 10 sats, 12.6 V; **SYSTEM SECURE, RISK 0 — LOW**; "No alerts raised in this IDS session"; map height buttons; timeline of message types; detection activity R001–R014 all CLEAR |
| 32 | Dashboard, Mission tab | WP0; flight phase RTL; 6 distinct waypoints (6 items received); deviation 0.0 m; not in deviation episode |
| 42–62 | Mission Planner 1.3.83 (ArduCopter V4.8.0-dev) | mission plan on satellite map; DISARMED; HUD message **"Arm: RTL mode not armable"** (t=52, an arming attempt in RTL was rejected); then ARMED, GUIDED, climbing (5.78 m) |
| 72 | Dashboard (Mission) + Mission Planner side by side | ARMED, GUIDED, 27.0 m; phase CRUISE; 8 distinct waypoints (23 items received); mission map with route |
| 82–112 | Dashboard + Mission Planner | GUIDED hover at 44.9–45.0 m; SYSTEM SECURE; 0 alerts. At t=92 a **Notepad window shows the attack command and the note "Now Attck time"** (typo) |
| 122 | VS Code | integrated WSL terminal with `cd ~/DroneIDS/AERO-SHIELD-FULL-PORTABLE-20260925/aero-shield` and `.venv/bin/python ~/aero_demo/r014_live_test_validated.py FENCE_ENABLE /tmp/aero-restore/r014_evidence_demo.json`; editor shows `src/harness/scenarios.py`; the "Problems" badge shows 1; prompt shows `vinit@LAPTOP-0L1CRR77` |
| 132 | Dashboard + MP | detection activity list; still 0 alerts at that instant |
| 142 | Dashboard, Security | **SECURITY EVENT DETECTED — RISK 70 — HIGH**; ACTIVE 1; card "R014 — INTEGRITY Anomaly Detected", confidence 95%, severity HIGH, **"Latency 0 ms"** (engine field, not measured); verified "Parameter: FENCE_ENABLE, Change: 0.0 → 1.0" |
| 152 | Incident details | **INCIDENT ALERT-0001 — R014 HIGH**: description "Critical parameter FENCE_ENABLE changed from 0.0 to 1.0"; category INTEGRITY; detector mission; detected 11:48:55; phase CRUISE; confidence 95%; **risk at alert 80.8 (HIGH)**; status UNACKNOWLEDGED; MAVLink CONNECTED; action "Check for unauthorized configuration changes"; R014 row "FIRED ×1" |
| 162 | Incident acknowledged | "Acknowledged; status updates on the next poll" |
| 172 (end ~177) | Recovery | **SYSTEM SECURE, RISK 0 — LOW**; "1 alert(s) in this session's history, none active"; vehicle still GUIDED 45 m |

**Matching evidence file:** `/tmp/aero-restore/r014_evidence_demo.json` (written 11:49; copy in `supplementary_nonfrozen/`).
- Alert **3.0 ms** after PARAM_SET; API-visible **23.6 ms**.
- Risk 80.7 HIGH; restored silently; 0.0 LOW at 22.6 s.
- This is **not frozen evidence**. The frozen value is 3.7 ms / 22.1 ms / 80.8.

## 3. Dry_Run_v1.mp4: scenes (sampled every 10 s)

| t (s) | Scene | Observed |
|---|---|---|
| 2–22 | Dashboard | DISARMED, STABILIZE, RTK FIXED, 10 sats, 12.6 V; SYSTEM SECURE RISK 0 — LOW; no alerts; map height changed to 800 px; Mission tab: WP0, 6 distinct waypoints, mission route on map |
| 32 | Mission Planner | DISARMED, Ready to Arm, mission plan |
| 42 | Mission Planner | ARMED, STABILIZE; HUD **"Mode change to Auto failed: init failed"** |
| 52 | Mission Planner | ARMED, GUIDED; HUD shows a mission-item protocol message ("got MISSION_ITEM … GCS should send MISSION_ITEM_INT", partially legible) |
| 62–72 | Dashboard | ARMED GUIDED 20.5 m → 43 m; SYSTEM SECURE; 0 alerts |
| 82–102 | Dashboard + MP | climb to **100.0 m** GUIDED hover; Follow UAV enabled (20 m scale map) |
| 112 | Windows task switcher | open windows: Mission Planner, AERO-SHIELD (Chrome), "Drone IDS" (Chrome), VS Code `scenarios.py`, Notepad, "Recording toolbar" |
| 122–142 | PowerShell → WSL terminal | `cd ~/DroneIDS/AERO-SHIELD-FULL-PORTABLE-20260925/aero-shield`; runs `r014_live_test_validated.py FENCE_ENABLE /tmp/aero-restore/r014_evidence_demo.json`; pre-baseline / baseline-observed JSON lines, risk 0 LOW |
| 152 | Dashboard + MP + terminal | **SECURITY EVENT DETECTED — RISK 93 — CRITICAL**; ACTIVE 2 / HISTORY 2; cards **R014 — INTEGRITY** and **R006 — COMMAND**; MODE now **RTL**; Mission Planner HUD **"Fence Breach MAXALT"** |
| 162 (end ~165) | Terminal + dashboard history | JSON: tamper-detected `attack_to_alert_created_ms` **4.1**, `attack_to_api_visible_ms` **23.1**, risk 80.8 HIGH; **risk-peak 100.0 / [99.9, CRITICAL], total_alerts 2**; restored, risk 93.2 CRITICAL. Alert history: "11:35:20 CRITICAL R006 Suspicious mode change: GUIDED → …" and "11:35:20 HIGH R014 Critical parameter FENCE_ENABLE chan…". The recording ends with the task switcher and terminal on screen |

**Interpretation (observed, not frozen):**
- Setting FENCE_ENABLE = 1 while the vehicle hovered at 100 m activated ArduCopter's geofence. The default FENCE_ALT_MAX is 100 m, so the vehicle breached MAXALT and **autonomously switched GUIDED → RTL**.
- R006 flagged that mode change via the suspicious-mode map (GUIDED → RTL).
- Risk therefore reached 99.9 CRITICAL, compared with 80.8 for R014 alone.
- This shows the **physical effect of the tampered parameter** and a second, correlated alert.
- The v1 JSON file was **overwritten** by the v2 run (same output path). These values survive **only in the video frames**.

## 4. Scene checklist

| Required scene | v1 | v2 |
|---|---|---|
| Live baseline (secure, risk 0, no alerts) | yes | yes |
| Mission / Mission Planner interoperability | yes (plan, arm, GUIDED climb; AUTO attempt failed) | yes (plan, arm, GUIDED climb) |
| Autonomous mission flight (AUTO) | no (AUTO init failed; stayed GUIDED) | no (GUIDED hover) |
| R014 attack executed | yes (terminal) | yes (VS Code terminal) |
| Dashboard alert | yes (R014 + R006, CRITICAL) | yes (R014, HIGH) |
| Incident details | partially (history list) | yes (full incident card) |
| Acknowledge | not seen | yes |
| Recovery to LOW | **not seen** (ends at risk 93.2 CRITICAL) | **yes** (RISK 0 LOW) |
| Results scene (benchmark / tests / metrics) | **no** | **no** |
| Architecture scene | **no** | **no** |
| Title / team / narration | not seen in frames (audio not inspected) | not seen in frames |

## 5. Issues visible in the recordings

1. Draft file names (`Dry_Run_v1/v2`). Size 341/366 MB at 2560×1600 and ~17 Mb/s.
2. Hostname and user (`vinit@LAPTOP-0L1CRR77`), local paths, a browser profile badge and an "Ask Gemini" browser button are visible.
3. v2 t=92: a Notepad window with the command and **"Now Attck time"** (typo) is on screen.
4. v2 t=52 "Arm: RTL mode not armable" and v1 t=42 "Mode change to Auto failed: init failed". Operator errors are visible in the Mission Planner HUD.
5. The dashboard R014 card shows **"Latency 0 ms"**. That is the engine's placeholder field, and the voice-over or caption must not present it as measured latency. The measured value was 3.0 ms (v2) / 4.1 ms (v1).
6. v1 ends without recovery (CRITICAL) and on the Windows task switcher. v2 ends cleanly at risk 0 LOW.
7. v1 includes the R006 fence-breach cascade. It is a legitimate observation, but it must be explained (the attack's physical consequence), not hidden.
8. Neither video shows benchmark results, test results, the architecture or the limitations. These must come from the proposal, or from an added results segment.
9. Mission Planner shows the vehicle in GUIDED hover; no AUTO mission flight is shown during the attack.

## 6. Recommendation to the writer / editor (no content invented)

- **v2** is the cleaner R014 demonstration: baseline → attack → alert → incident → acknowledge → recovery.
- **v1** additionally shows the cascade.
- Either way, rename the file, trim or blur the Notepad/typo and host details, and add a title card and captions citing the frozen numbers (3.7 ms / 80.8 / LOW at 17.6 s) with the demo run's own numbers labelled as that run.
