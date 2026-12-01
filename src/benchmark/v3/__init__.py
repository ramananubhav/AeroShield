"""AERO-SHIELD Benchmark v3 — authoritative measurement protocol.

Measurement layer only. It runs the canonical detection pipeline through the
Step 8 active harness and records rule-attributed TP/TN/FP/FN, official
latency, distance, processing statistics, throughput and coverage. It does
NOT modify detector semantics or tune thresholds.
"""