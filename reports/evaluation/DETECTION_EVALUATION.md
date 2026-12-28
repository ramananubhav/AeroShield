# AeroShield Detection Accuracy Evaluation Report

Generated: `2026-12-27T16:39:05.270981+00:00`

> Dataset A (synthetic multi-variant corpus) and Dataset B (live DVD benign wire baseline) are reported separately. Results represent controlled lab evaluation, NOT physical UAV field accuracy.

## 1. Controlled Multi-Variant Synthetic Corpus (Dataset A)

- Benign multi-phase runs: **3** (60.0 s, 1020 events)
- Attack variants tested: **25** across R001–R014
- **TP:** 25 | **FP:** 3 | **FN:** 0 | **TN:** 39
- **Precision:** 0.8929 | **Recall:** 1.0000 | **F1-score:** 0.9434 | **FPR:** 0.0714

| Rule | Variants | TP | FP | FN | TN | Precision | Recall | F1 | FPR | MITRE ATT&CK (ICS) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| R001 | 2 | 2 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0856 (Spoof Reporting Message) |
| R002 | 2 | 2 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0856 (Spoof Reporting Message) |
| R003 | 2 | 2 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0856 (Spoof Reporting Message) |
| R004 | 3 | 3 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0855 (Unauthorized Command Message) |
| R005 | 1 | 1 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0814 (Denial of Service) |
| R006 | 2 | 2 | 3 | 0 | 0 | 0.40 | 1.00 | 0.57 | 1.00 | T0858 (Change Operating Mode) |
| R007 | 2 | 2 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | Unmapped |
| R008 | 2 | 2 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0855 (Unauthorized Command Message) |
| R009 | 2 | 2 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0856 (Spoof Reporting Message) |
| R010 | 1 | 1 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0856 (Spoof Reporting Message) |
| R011 | 2 | 2 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0814 (Denial of Service) |
| R012 | 1 | 1 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0826 (Loss of Availability) |
| R013 | 1 | 1 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0836 (Modify Parameter) |
| R014 | 2 | 2 | 0 | 0 | 3 | 1.00 | 1.00 | 1.00 | 0.00 | T0836 (Modify Parameter) |

## 2. Live DVD Benign Wire Baseline (Dataset B)

- Window: **30.0 s** (406 events, docker-bridge)
- Total alerts observed during benign window: **0**
- False-positive alerts / min: **0.0**
- False-positive alerts / 1,000 events: **0.0**
- Alerts by rule: `{}`
- Notes: Live idle/benign DVD capture with no attack injections during the window.
