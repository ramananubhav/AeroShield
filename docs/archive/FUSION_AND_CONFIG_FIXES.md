# Risk Fusion & Config Fixes

A record of the **most confusing bug** in this project: why attack severity was
computed "by luck" and how it was fixed so `config/default.yaml` genuinely
drives fusion.

## 1. The symptom

Attack scenarios produced alerts with *correct-looking* severities, but the
numbers behind them were wrong. Two bugs combined to hide the problem:

1. The fusion config file was never actually loaded, and
2. even when scores existed, the category keys never matched the config.

## 2. Root causes and fixes

### Bug A — config path resolved to a file that did not exist

`src/config.py` built the path as `src/../../config/default.yaml`, which
resolved to `D:\DroneIDS\config\default.yaml` — **not present**. Fusion ran
with hard-coded fallback defaults.

**Fix:** prefer the project-local config `src/../config/default.yaml`
(→ `aero-shield/config/default.yaml`), falling back to the legacy repo-root
variants. Now `config/default.yaml` is the real configuration source.

### Bug B — detector category keys never matched config keys

Detectors raise categories such as `NAVIGATION`, `COMMAND`, `COMMUNICATION`
(all caps). The config keys used suffixed lowercase names like
`navigation_anomaly`. Every lookup missed, so each detection fell back to the
default **10 points** per event, and the alert threshold effectively never
kicked in correctly.

**Fix (`src/fusion/risk_fusion.py`):**
- Risk scores / decay are now read via bare category tokens.
- Added fallback helpers `_risk_points(category)` and `_decay_rate_for(category)`
  that accept a category (e.g. `NAVIGATION`) and also try legacy suffixes
  `_anomaly`, `_deviation`, `_violation`, `_inconsistency` for backwards
  compatibility.
- `alert_threshold` and `min_confidence` are config-driven (15.0 and 0.3).

### Bug C — risk-level boundary off-by-one

`_get_risk_level` now sorts the level lower-bounds and takes the highest band
that the current score satisfies (no more boundary misses).

### Bug D — engine/detector reset was incomplete

- `reset()` added to `SanityDetector`, `CommunicationDetector`,
  `CyberPhysicalDetector`, `MissionDetector`, `FlightStateMachine`.
- `IDSEngine.reset()` now resets L0→L3 + fusion + alert generator + forensic
  capture (+ suppression state) so each benchmark/demo scenario starts clean.

### Bug E — baseline seeding caused a false first alert

`FlightStateMachine` started in `UNKNOWN`; the first mode record (STABILIZE)
was an "UNKNOWN → CRUISE" transition that tripped R006. **Fix:**
`is_normal_transition` returns `True` when the current state is `UNKNOWN`, so
the baseline seeds silently.

## 3. Current fusion config (`config/default.yaml`)

| Parameter | Value |
|-----------|-------|
| `alert_threshold` | 15.0 |
| `min_confidence` | 0.3 |

Risk scores per category:

| Category | Points |
|----------|--------|
| communication | 70 |
| navigation | 95 |
| command | 95 |
| telemetry | 60 |
| mission | 80 |
| integrity | 85 |
| cyber_physical | 85 |

Decay rates (points/second):

| Category | Decay |
|----------|-------|
| communication | 0.1 |
| navigation | 0.02 |
| command | 0.02 |
| telemetry | 0.05 |
| mission | 0.02 |
| integrity | 0.02 |
| cyber_physical | 0.02 |

Risk levels: LOW 0-30 · ELEVATED 31-60 · HIGH 61-80 · CRITICAL 81-100.

## 4. Proof it works (demo output after the fix)

| Scenario | Alerts | Top alert | End risk |
|----------|--------|-----------|----------|
| Normal flight (51 ev) | 0 | — | LOW |
| GPS spoof, abrupt 200 m (101 ev) | CRITICAL `NAVIGATION` "Impossible position change: 1486.4 m/s" | risk 98.4 CRITICAL |
| Command injection AUTO→RTL (101 ev) | HIGH `COMMAND` "Suspicious mode change: AUTO → RTL" | risk 99.6 CRITICAL |
| MAVLink anomaly, unknown ID (101 ev) | HIGH `COMMUNICATION` "Unknown system ID: 99" | risk 91.8 CRITICAL |

No more spurious "timestamp inconsistency" alerts on synthetic replays.

## 5. Files touched

- `src/config.py` — path fix.
- `src/fusion/risk_fusion.py` — config-driven fusion, key matching, levels.
- `config/default.yaml` — bare-key scores/decay + thresholds.
- `src/engine.py` — `reset()` completeness.
- `src/detectors/*` — `reset()` methods; `flight_state.py` default; `mission.py` f-string.
- `src/benchmark/benchmark.py` — UTF-8 report writing.
- `main.py` — UTF-8 console output.