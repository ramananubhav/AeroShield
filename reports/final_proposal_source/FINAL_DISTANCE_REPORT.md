# AERO-SHIELD: final distance report

Raw source material.

**Sources:** `reports/raw/DISTANCE_SUMMARY.csv`, `LIVE_RUN_SUMMARY.csv`, `evidence_freeze.json`, MASTER §10.

## Definition

The official Objective-2 document weights "Distance Covered" at 10% but does not define it. The project's documented definition is:

> **Distance flown by the monitored vehicle while the IDS was continuously operating.**

**Computation:**
- Source: the vehicle's own GLOBAL_POSITION_INT (sysid 1) in each run's `events.jsonl`.
- Method: sum of haversine segments.
- Segments implying > 50 m/s are excluded as discontinuities. **None were found.**
- "Armed" distance counts only segments while the vehicle was armed.

**Scope:**
- This is **SITL monitored distance, not physical-drone distance.** The vehicle is simulated ArduCopter.
- It is **not** benchmark `distance_m`. That is stream-implied distance and includes spoofed jumps.

## Finalized fixed-stack runs

| Run | Duration | Distance | Armed distance | Events | Dropped | Alerts | Suspected FP | Alerts/km | Suspected FP/km | Suspected FP/h |
|---|---|---|---|---|---|---|---|---|---|---|
| run_1790366357 (AUTO mission flight, finalized by clean shutdown) | 4,280 s | **11,167 m** | 11,166 m | 75,947 | **0** (final counters) | 11 (R006 5, R003 4, R009 2) | 2 | 0.985 | 0.179 | 1.68 |
| run_1790363950 (AUTO mission flight) | 2,357 s | **3,987 m** | 3,987 m | 42,195 | not recorded | 6 (R006) | 0 | 1.505 | 0 | 0 |
| run_1790361075 (AUTO mission flight) | 1,651 s | **360 m** | 360 m | 29,708 | not recorded | 0 | 0 | 0 | 0 | 0 |
| run_1790358806 (hover + R014 test) | 2,212 s | 1 m | 1 m | 39,648 | not recorded (0 at API samples) | 23 (R014 1 + 22 test-induced) | 0 | — | — | 0 |
| run_1790362796 (AUTO, landed) | 1,096 s | 1 m | 1 m | 21,769 | not recorded | 0 | 0 | — | — | 0 |
| run_1790362733 | 56 s | 0 m | 0 m | 998 | not recorded | 0 | 0 | — | — | 0 |
| **Total (6 runs)** | **11,652 s = 3.24 h** | **15,516 m** | **15,515 m** | **210,265** | | **40** | **2** | | **0.13** | **0.62** |

**Alert totals:**
- Alerts per km over the whole fixed stack: 40 / 15.516 = 2.58/km, of which 22 are test-induced.
- Excluding test-induced alerts: 18 / 15.516 = 1.16/km (R014 1, R006 operator 11, R003 4, R009 2).

**Excluded pre-fix runs** (listed for completeness, not evidence):

| Run | Duration | Distance | Alerts | Nature |
|---|---|---|---|---|
| run_1790352243 | 108 s | 0 m | 2 | R004 artefacts |
| run_1790353514 | 618 s | 0 m | 20 | R010 host-clock artefacts |
| run_1790354416 | 4,331 s | 1 m | 199 | artefacts + operator R006 |

**Excluded active run:** run_1790370638 (started after the freeze; active at freeze time).

## Limitations

1. SITL only. Simulated GPS and physics. Not a physical flight distance.
2. **No attacks were injected along the long flights.** Detection-versus-distance is not demonstrated. The R014 test was done during hover in run_1790358806 (1 m).
3. The 15.5 km consists of three flights (11,167 + 3,987 + 360 m) plus hover/idle runs. Durations include ground and idle time.
4. Drop counters are stored only for run_1790366357.
5. `EVIDENCE_INDEX.csv` states "15515 m over 10220 s". **10,220 s does not match** the per-run durations, which sum to 11,652 s (fixed stack), or 8,288 s for the three flights only. **Use 11,652 s / 3.24 h (MASTER, DISTANCE_SUMMARY).** The 10,220 s figure is unexplained and should not be quoted.
6. The official metric definition is unknown. State the project definition explicitly in the proposal.
