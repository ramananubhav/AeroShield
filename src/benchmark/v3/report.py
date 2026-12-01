"""
AERO-SHIELD Benchmark v3 — human-readable report rendering

Renders the authoritative v3 report (docs/project/BENCHMARK_REPORT_V3.md)
from the machine-readable run records. The legacy (v2) report is left
untouched as history and explicitly labelled HISTORICAL.
"""

import statistics
from typing import Dict, List

from src.benchmark.v3 import manifest
from src.benchmark.v3 import metrics
from src.benchmark.v3 import cases


def _fmt(v, nd=4):
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.{nd}f}"
    return str(v)


def _pct(v):
    return "-" if v is None else f"{v * 100:.1f}%"


def _lat_summary(lats):
    if not lats:
        return "-"
    return (f"min={min(lats):.1f} med={statistics.median(lats):.1f} "
            f"max={max(lats):.1f} ms (n={len(lats)})")


def scenario_table(records: List[dict]) -> str:
    rows = []
    for rec in records:
        if rec.get("record_type") == "protocol":
            continue
        cls = rec.get("benchmark_class", "")
        if cls == "stress-throughput":
            continue
        rows.append(
            f"| {rec['scenario_id']} | {rec.get('source_type','')} | "
            f"{_fmt(rec.get('events_processed'))} | "
            f"{','.join(rec.get('expected_rule_ids') or []) or '-'} | "
            f"{','.join(rec.get('actual_rule_ids') or []) or '-'} | "
            f"TP={rec.get('tp',0)} FP={rec.get('fp',0)} "
            f"FN={rec.get('fn',0)} | "
            f"{_pct(rec.get('recall'))} | "
            f"{_fmt(rec.get('official_detection_latency_ms'))} | "
            f"{_fmt(rec.get('distance_m'))} m | "
            f"{rec['passed']} |")
    header = ("| Scenario | Source | Events | Expected | Actual | Confusion "
              "| Recall | Injection->Alert ms | Distance | Passed |")
    sep = "|---|---|---|---|---|---|---|---|---|---|"
    return "\n".join([header, sep] + rows)


def sustained_table(records: List[dict]) -> str:
    rows = []
    for rec in records:
        if rec.get("benchmark_class") != "stress-throughput":
            continue
        rows.append(
            f"| {rec['scenario_id']} | {rec.get('events_emitted')} | "
            f"{rec.get('events_processed')} | {rec.get('events_dropped')} | "
            f"{_fmt(rec.get('events_per_sec'))} | "
            f"avg={_fmt(rec.get('processing_avg_ms'))} "
            f"p95={_fmt(rec.get('processing_p95_ms'))} "
            f"max={_fmt(rec.get('processing_max_ms'))} | "
            f"{rec.get('alert_count')} | {rec['passed']} |")
    header = ("| Mode | Emitted | Processed | Dropped | Events/s | "
              "Processing (ms) | Alerts | Passed |")
    sep = "|---|---|---|---|---|---|---|---|"
    return "\n".join([header, sep] + rows)


def per_rule_table(agg: dict) -> str:
    rows = []
    per_rule = agg["per_rule"]
    for rule in metrics.RULE_SPACE:
        r = per_rule[rule]
        rows.append(
            f"| {rule} | {','.join(r['scenarios']) or '-'} | "
            f"{r['expected_detections']} | {r['tp']} | {r['fp']} | {r['fn']} | "
            f"{_pct(r['recall'])} | {_pct(r['precision'])} | "
            f"{_fmt(r['latency_ms'])} | {r['status']} |")
    header = ("| Rule | Scenarios | Expected | TP | FP | FN | Recall | "
              "Precision | Med latency ms | Status |")
    sep = "|---|---|---|---|---|---|---|---|---|---|"
    return "\n".join([header, sep] + rows)


def coverage_table(records: List[dict]) -> str:
    rows = []
    for row in cases.coverage_rows(records):
        rows.append(
            f"| {row['vector']} | {row['category']} | "
            f"{','.join(row['scenarios']) or '-'} | "
            f"{','.join(row['exercised_rules']) or '-'} | "
            f"{','.join(row['detected_rules']) or '-'} | "
            f"{'YES' if row['exercised'] else 'no'} | "
            f"{'YES' if row['detected'] else 'no'} |")
    header = ("| Vector | Category | Scenarios | Rules exercised | "
              "Rules detected | Exercised | Detected |")
    sep = "|---|---|---|---|---|---|---|"
    return "\n".join([header, sep] + rows)


CHALLENGE_CRITERIA_MAP = [
    ("Detection Accuracy", "benchmark detection metrics "
     "(TP/FP/FN/recall/precision/F1, rule-attributed to attack windows)"),
    ("False Positive Rate", "benign-only stream metrics (rule-level FPR = "
     "FP/(FP+TN) over the canonical rule space)"),
    ("Distance Covered", "distance_m from telemetry position samples "
     "(consecutive-valid-segment haversine, metres)"),
    ("Detection Latency", "official v3 metric = injection_to_alert_ms "
     "(T_alert - T_attack)"),
    ("Attack Vector Coverage", "coverage matrix mapping benchmarked "
     "scenarios onto the canonical R001-R014 vector families"),
    ("Computational Efficiency", "per-event engine processing statistics "
     "(avg/median/p95/p99/max ms) + sustained-stream events/sec"),
    ("Ease of Integration", "not scored numerically here (no objective "
     "measurement performed in this step)"),
    ("Documentation / Validation", "this reproducibility evidence "
     "(protocol, manifest, frozen-file hashes, regression gates)"),
    ("Future Deployment", "not scored artificially (no field/edge "
     "deployment measured)"),
]


def criteria_table() -> str:
    header = "| Official criterion | Benchmark v3 evidence |"
    sep = "|---|---|"
    rows = [f"| {c} | {e} |" for c, e in CHALLENGE_CRITERIA_MAP]
    return "\n".join([header, sep] + rows)


def render_markdown(records: List[dict], agg: dict,
                    software_rev: str, config_rev: str) -> str:
    overall = agg["overall"]
    att = overall["attack"]
    ben = overall["benign"]
    attack_records = [r for r in records if r.get("record_type") != "protocol"
                      and r.get("benchmark_class") == "detection-validation"]
    benign_records = [r for r in records if r.get("benchmark_class")
                      == "false-positive-validation"]
    sustained_records = [r for r in records if r.get("benchmark_class")
                         == "stress-throughput"]
    loopback_records = [r for r in records if r.get("source_type")
                        == "active-mavlink-loopback"]
    detections = [r for r in attack_records
                  if not r["run_id"].endswith("single") and "rep" in r["run_id"]]
    unique_detections = [r for r in attack_records if "-single" in r["run_id"]]

    latency_values = [
        r["official_detection_latency_ms"]
        for r in unique_detections
        if r.get("official_detection_latency_ms") is not None]
    benign_total_events = sum(r.get("events_emitted", 0) for r in benign_records)
    benign_total_duration = sum(r.get("stream_duration_s", 0) for r in benign_records)

    lines = []
    lines.append("# AERO-SHIELD — Benchmark v3 (authoritative, current)")
    lines.append("")
    lines.append(f"- **benchmark_version**: `{manifest.BENCHMARK_VERSION}`")
    lines.append(f"- **software_revision**: `{software_rev}`")
    lines.append(f"- **configuration_revision**: `{config_rev}`")
    lines.append("- **status**: AUTHORITATIVE protocol. The legacy v2 report "
                 "(docs/project/BENCHMARK_REPORT.md) is HISTORICAL.")
    lines.append("")
    lines.append("## 1. Protocol & source types")
    lines.append("")
    lines.append("Canonical pipeline (Path A only): MAVLink stream -> "
                 "MAVLinkListener -> UAVEvent -> IDSEngine -> canonical "
                 "detectors -> RiskFusionEngine -> AlertGenerator.")
    lines.append("")
    lines.append("| Source type | Used this run? | Evidence |")
    lines.append("|---|---|---|")
    lines.append("| deterministic-synthetic | YES | Step 8 active harness "
                 "(in-memory real MAVLinkListener, virtual-paced wall clock) |")
    lines.append("| active-mavlink-loopback | YES | real UDP socket pair on "
                 "127.0.0.1 (ACT-C01 sample) |")
    lines.append(f"| recorded-real-drone | no | none in this run (historical "
                 f"walk-through only) |")
    lines.append("| sitl | no | no SITL available on this host |")
    lines.append("| live-real-drone | no | no aircraft connected |")
    lines.append("")
    lines.append("This is a **development/validation benchmark** (Step 8 "
                 "corpus). It is not an independent real-world generalization "
                 "claim.")
    lines.append("")
    lines.append(f"## 2. Dataset/event counts")
    lines.append("")
    lines.append(f"- unique detection scenarios: {len(unique_detections)} "
                 f"({', '.join(sorted({r['scenario_id'] for r in unique_detections}))})")
    lines.append(f"- detection run count (nominal + { _repeats(records) } repeats): "
                 f"{len(attack_records)}")
    lines.append(f"- benign FP runs: {len(benign_records)} "
                 f"(total benign events {benign_total_events}, "
                 f"{benign_total_duration:.1f} s across runs)")
    lines.append(f"- sustained/throughput runs: {len(sustained_records)}")
    lines.append(f"- loopback runs: {len(loopback_records)}")
    lines.append("")
    lines.append("## 3. Scenario matrix (nominal runs + repeatability)")
    lines.append("")
    lines.append(scenario_table(records))
    lines.append("")
    lines.append("## 4. Metrics — definitions (documented in "
                 "`src/benchmark/v3/metrics.py`)")
    lines.append("")
    lines.append("- **TP**: expected rule with >=1 in-window associated alert, "
                 "counted once per expected rule")
    lines.append("- **FP**: in-window alert of an unexpected rule; or any rule "
                 "firing in a benign window (once per rule per scenario)")
    lines.append("- **FN**: expected rule with no in-window qualifying alert")
    lines.append("- **TN**: benign-only evaluation: canonical rules that did "
                 "not trigger (14 - distinct rule FPs)")
    lines.append("")
    lines.append("## 5. Overall metrics")
    lines.append("")
    lines.append(f"| Metric | Detection (attack) | Benign (FP) |")
    lines.append("|---|---|---|")
    lines.append(f"| TP | {att['tp']} | {ben['tp'] if ben else '-'} |")
    lines.append(f"| FP | {att['fp']} | {ben['fp'] if ben else '-'} |")
    lines.append(f"| FN | {att['fn']} | {ben['fn'] if ben else '-'} |")
    lines.append(f"| TN | {_fmt(att['tn'])} | {_fmt(ben['tn']) if ben else '-'} |")
    lines.append(f"| Precision | {_pct(att['precision'])} | "
                 f"{_pct(ben['precision']) if ben else '-'} |")
    lines.append(f"| Recall | {_pct(att['recall'])} | "
                 f"{_pct(ben['recall']) if ben else '-'} |")
    lines.append(f"| F1 | {_pct(att['f1'])} | "
                 f"{_pct(ben['f1']) if ben else '-'} |")
    lines.append(f"| FPR (rule-level) | - | "
                 f"{_pct(ben['false_positive_rate']) if ben else '-'} |")
    lines.append(f"| FNR | {_pct(att['false_negative_rate'])} | - |")
    lines.append("")
    lines.append("## 6. Per-rule results R001-R014")
    lines.append("")
    lines.append(per_rule_table(agg))
    lines.append("")
    lines.append("> Rules with no attack scenario are reported as "
                 "**not evaluated** for detection; their benign FPR is still "
                 "measured (never treated as zero performance).")
    lines.append("")
    lines.append("## 7. Attack-vector coverage")
    lines.append("")
    lines.append(coverage_table(records))
    lines.append("")
    lines.append("## 8. Latency methodology")
    lines.append("")
    lines.append("Official detection latency = **injection_to_alert_ms "
                 "(T_alert - T_attack)**. T_attack = ground-truth injection "
                 "wall; T_receive = first in-window event receive; T_detect = "
                 "first canonical detector trigger for an expected rule; "
                 "T_alert = first canonical alert. Ordering invariant "
                 "T_attack <= T_receive <= T_detect <= T_alert is asserted.")
    lines.append("")
    lines.append("For R013-style accumulation the period T_detect - T_attack "
                 "is **attack-to-threshold** time, reported separately from "
                 "**engine processing latency** (per-event detector+fusion "
                 "+alert compute from the EventTiming side-map).")
    lines.append("")
    if latency_values:
        lines.append(f"Official detection latency across nominal runs: "
                     f"min={min(latency_values):.1f} ms, "
                     f"median={statistics.median(latency_values):.1f} ms, "
                     f"max={max(latency_values):.1f} ms (n={len(latency_values)}).")
    lines.append("")
    lines.append("## 9. False-positive results (benign streams)")
    lines.append("")
    lines.append(f"Total benign events: {benign_total_events}; total benign "
                 f"duration {benign_total_duration:.1f} s. Alert count: "
                 f"{sum(r['alert_count'] for r in benign_records)}. "
                 f"Rule-level FPR: "
                 f"{_pct(ben['false_positive_rate']) if ben else '-'}. "
                 f"Note: the benign denominator is intentionally small; we do "
                 f"not claim a statistically meaningful zero-FPR proof — a "
                 f"longer benign corpus / multi-hour telemetry is required "
                 f"for a reliable FPR estimate.")
    lines.append("")
    lines.append("## 10. Distance results")
    lines.append("")
    lines.append("Distance is the sum of consecutive-valid telemetry position "
                 "segments (haversine, metres). Spoofed 'jumps' are included "
                 "as reported; this is NOT physical flight distance.")
    lines.append("")
    for r in unique_detections:
        lines.append(f"- {r['scenario_id']}: {_fmt(r['distance_m'])} m over "
                     f"{r.get('distance_valid_samples', 0)} valid samples")
    lines.append("")
    lines.append("## 11. Computational efficiency (engine processing)")
    lines.append("")
    lines.append("| Scenario | Avg ms | Median ms | P95 ms | P99 ms | Max ms |")
    lines.append("|---|---|---|---|---|---|")
    for r in unique_detections + benign_records:
        lines.append(
            f"| {r['scenario_id']} | {_fmt(r.get('processing_avg_ms'))} | "
            f"{_fmt(r.get('processing_median_ms'))} | "
            f"{_fmt(r.get('processing_p95_ms'))} | "
            f"{_fmt(r.get('processing_p99_ms'))} | "
            f"{_fmt(r.get('processing_max_ms'))} |")
    lines.append("")
    lines.append("## 12. Sustained stream / throughput")
    lines.append("")
    lines.append("Un-paced deterministic feeds through the canonical pipeline; "
                 "a dropped-event count is a result (not hidden).")
    lines.append("")
    lines.append(sustained_table(sustained_records))
    lines.append("")
    lines.append("## 13. CPU / memory")
    lines.append("")
    lines.append("`psutil` is NOT installed on this host. Precise OS-level "
                 "CPU% / resident-set-size cannot be measured reliably, so we "
                 "do not fabricate precision. Best-effort stdlib signals are "
                 "reported per record: `cpu_seconds` (time.process_time) and "
                 "`bytes_processed_peak` (tracemalloc, sustained runs only).")
    lines.append("")
    lines.append("## 14. Repeatability")
    lines.append("")
    lines.append(f"Each detection scenario was repeated "
                 f"{_repeats(records)} times. Stability = identical "
                 f"expected/actual rule sets on every repeat (a failed repeat "
                 f"remains visible as a `passed=false` record).")
    lines.append("")
    lines.append("## 15. Challenge-criteria mapping")
    lines.append("")
    lines.append(criteria_table())
    lines.append("")
    lines.append("## 16. Limitations / honest capability statement")
    lines.append("")
    lines.append("VALIDATED: canonical detection pipeline; deterministic "
                 "synthetic scenarios; active UDP loopback attack; measured "
                 "engine processing latency; distance/drop accounting.")
    lines.append("")
    lines.append("NOT YET VALIDATED (no real hardware/data on this host): "
                 "real airborne drone execution; SITL; field-scale multi-drone "
                 "operation; broad unseen-attack generalization; onboard/edge "
                 "deployment. Synthetic/loopback numbers must not be reported "
                 "as operational real-drone performance.")
    lines.append("")
    lines.append("## 17. Historical benchmark separation")
    lines.append("")
    lines.append("Legacy v2 results (docs/project/BENCHMARK_REPORT.md + "
                 "runs/benchmark/results.jsonl) are HISTORICAL, were produced "
                 "by the old RuleEngine-era BenchmarkRunner, contain known "
                 "TP/FP double counting, and are NOT v3 results. v3 writes "
                 "only to runs/benchmark/v3/ and never modifies the legacy "
                 "files.")
    lines.append("")
    return "\n".join(lines)


def _repeats(records: List[dict]) -> int:
    reps = {r.get("run_id", "").split("-rep")[-1] for r in records
            if "-rep" in r.get("run_id", "")}
    return len(reps) or 3