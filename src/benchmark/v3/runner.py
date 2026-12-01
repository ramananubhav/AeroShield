"""
AERO-SHIELD Benchmark v3 — formal measurement runner

Runs every benchmark case through the PRODUCTION canonical pipeline
(MAVLinkListener -> IDSEngine -> canonical detectors -> RiskFusionEngine ->
AlertGenerator) via the Step 8 active harness, and emits versioned,
machine-readable per-run records (§16 schema). Detector semantics are NOT
modified here; a poor result is recorded as a finding, never tuned away.
"""

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from src.harness import ActiveHarness
from src.harness.scenarios import build_active_scenario

from src.benchmark.v3 import manifest
from src.benchmark.v3 import metrics
from src.benchmark.v3 import association
from src.benchmark.v3 import latency as latmod
from src.benchmark.v3 import distance as distmod
from src.benchmark.v3 import stats as statsmod
from src.benchmark.v3 import cases

from src.benchmark.v3 import cases as v3_cases

ATTACK_CATEGORY_BY_ID = v3_cases.ATTACK_CATEGORY_BY_ID

BENIGN_SCENARIO_ID = "BENIGN-FP"


@dataclass
class BenchmarkConfig:
    runs_dir: Optional[Path] = None
    benign_seconds: float = cases.BENIGN_FORMAL_SECONDS
    repeat_detection: int = 3
    repeated_scenarios: tuple = (
        "ACT-A01", "ACT-B01", "ACT-C01", "ACT-D01", "ACT-E01",
        "ACT-F01", "ACT-G01", "ACT-H01", "ACT-I01",
    )


def _proc(stats_model):
    d = stats_model.to_dict()
    return {
        "processing_avg_ms": d["processing_avg_ms"],
        "processing_median_ms": d["processing_median_ms"],
        "processing_p95_ms": d["processing_p95_ms"],
        "processing_p99_ms": d["processing_p99_ms"],
        "processing_max_ms": d["processing_max_ms"],
        "processing_min_ms": d["processing_min_ms"],
        "processing_sample_count": d["processing_sample_count"],
    }


def _build_per_rule(result, gt, assoc, cm, lat_rpt) -> dict:
    per_rule: Dict[str, dict] = {}
    expected = set(gt.expected_rule_ids)
    window_rules = set(cm.tp_rules) | set(cm.fp_rules)
    for rule in sorted(expected | window_rules):
        is_expected = rule in expected
        per_rule[rule] = {
            "expected": is_expected,
            "actual": rule in window_rules,
            "tp": 1 if rule in set(cm.tp_rules) else 0,
            "fp": 1 if rule in set(cm.fp_rules) else 0,
            "fn": 1 if rule in set(cm.fn_rules) else 0,
            "alert_count": assoc.alert_count_by_rule.get(rule, 0),
            "t_detect": (result.first_detection_by_rule.get(rule)),
            "t_alert": assoc.first_alert_ts_by_rule.get(rule),
            "injection_to_alert_ms": (lat_rpt.per_rule.get(rule, {})
                                      .get("injection_to_alert_ms")),
        }
    return per_rule


class BenchmarkV3Suite:
    """One authoritative v3 measurement pass."""

    def __init__(self, config: BenchmarkConfig = None):
        self.config = config or BenchmarkConfig()
        self.runs_dir = self.config.runs_dir or (
            Path(__file__).resolve().parents[3] / "runs" / "benchmark" / "v3")
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.harness = ActiveHarness("direct")

    # -- single-case measurement -----------------------------------------
    def measure_attack(self, scenario_id: str, source_type: str = "deterministic-synthetic",
                       engine=None, reset_engine=True):
        steps, gt_def = build_active_scenario(scenario_id).build()
        c0 = time.process_time()
        t0 = time.time()
        result = self.harness.run(build_active_scenario(scenario_id),
                                  engine=engine, reset_engine=reset_engine)
        cpu_s = time.process_time() - c0
        wall_s = time.time() - t0

        gt = result.ground_truth          # harness-filled ground truth (walls)
        assoc = association.associate_alerts(result.alert_rows, gt)
        cm = metrics.classify_attack_scenario(set(gt.expected_rule_ids),
                                              set(assoc.in_window_rules))
        lat_rpt = latmod.compute_latency(gt, result, assoc)
        proc = statsmod.describe_ms(result.processing_ms_per_event)
        dist = distmod.compute_distance(
            distmod.extract_positions(steps),
            duration_s=max(gt.stream_event_count * 0.05, wall_s))

        meta = manifest.base_metadata(
            scenario_id, source_type, "detection-validation",
            scenario_type="active-attack")
        meta.update({
            "attack_id": gt.attack_id,
            "attack_category": ATTACK_CATEGORY_BY_ID.get(scenario_id, gt.attack_category),
            "expected_rule_ids": list(gt.expected_rule_ids),
            "system_id": gt.system_id,
            "attack_system_id": gt.attack_system_id,
            "events_emitted": result.listener_stats["events_emitted"],
            "events_received": result.listener_stats["messages_received"],
            "events_processed": result.engine_status["event_count"],
            "events_dropped": result.listener_stats["events_dropped"],
            "stream_event_count": gt.stream_event_count,
            "stream_duration_s": round(result.stream_duration_s, 3),
            "distance_m": dist.distance_m,
            "distance_valid_samples": dist.valid_samples,
            "distance_missing_samples": dist.invalid_samples,
            "average_ground_speed_mps": dist.average_ground_speed_mps,
            "queue_size_max": result.listener_stats["queue_size"],
            "bytes_processed_peak": None,   # harness does not track alloca
            "cpu_seconds": round(cpu_s, 6),
            "alert_count": len(result.alert_rows),
            "passed": all(result.validate().values()),
            "checks": result.validate(),
            "attack_start_index": gt.attack_start_index,
            "attack_end_index": gt.attack_end_index,
        })
        full = _merge_full_record(meta, cm, lat_rpt, assoc, proc)
        full["per_rule"] = _build_per_rule(result, gt, assoc, cm, lat_rpt)
        full["actual_rule_ids"] = assoc.actual_rule_ids
        full["first_detection_time"] = lat_rpt.t_detect
        full["first_alert_time"] = lat_rpt.t_alert
        return full, result

    def measure_benign(self, duration_s: Optional[float] = None):
        duration_s = duration_s or self.config.benign_seconds
        scenario = cases.build_benign_scenario(duration_s)
        steps, gt = scenario.build()
        c0 = time.process_time()
        result = self.harness.run(scenario)
        cpu_s = time.process_time() - c0

        triggered = {r.rule_id for r in result.alert_rows}
        cm = metrics.classify_benign_stream(triggered)
        proc = statsmod.describe_ms(result.processing_ms_per_event)
        dist = distmod.compute_distance(
            distmod.extract_positions(steps),
            duration_s=gt.stream_event_count * 0.05)

        meta = manifest.base_metadata(
            BENIGN_SCENARIO_ID, "deterministic-synthetic",
            "false-positive-validation", scenario_type="benign-only")
        meta.update({
            "attack_id": "",
            "attack_category": "",
            "expected_rule_ids": [],
            "system_id": gt.system_id,
            "attack_system_id": 0,
            "events_emitted": result.listener_stats["events_emitted"],
            "events_received": result.listener_stats["messages_received"],
            "events_processed": result.engine_status["event_count"],
            "events_dropped": result.listener_stats["events_dropped"],
            "stream_event_count": gt.stream_event_count,
            "stream_duration_s": round(result.stream_duration_s, 3),
            "distance_m": dist.distance_m,
            "distance_valid_samples": dist.valid_samples,
            "distance_missing_samples": dist.invalid_samples,
            "average_ground_speed_mps": dist.average_ground_speed_mps,
            "queue_size_max": result.listener_stats["queue_size"],
            "bytes_processed_peak": None,
            "cpu_seconds": round(cpu_s, 6),
            "alert_count": len(result.alert_rows),
            "passed": len(result.alert_rows) == 0,
        })
        full = _merge_full_record(meta, cm, None, None, proc,
                               record_type="benign")
        per_rule = {}
        for rule in metrics.RULE_SPACE:
            per_rule[rule] = {
                "expected": False,
                "actual": rule in triggered,
                "tp": 0,
                "fp": 1 if rule in triggered else 0,
                "fn": 0,
                "tn": 0 if rule in triggered else 1,
                "alert_count": sum(1 for r in result.alert_rows
                                   if r.rule_id == rule),
                "t_detect": None, "t_alert": None, "injection_to_alert_ms": None,
            }
        full["per_rule"] = per_rule
        full["actual_rule_ids"] = sorted(triggered)
        full["first_detection_time"] = None
        full["first_alert_time"] = None
        return full, result

    def measure_sustained(self):
        streams = cases.build_sustained_streams()
        runner = cases.SustainedRunner()
        try:
            results = runner.run_modes(streams)
        finally:
            runner.close()
        records = []
        for res in results:
            proc = statsmod.describe_ms(res.event_ms)
            rec = manifest.base_metadata(
                f"SUSTAINED-{res.mode}", "deterministic-synthetic",
                "stress-throughput", scenario_type="sustained-stream")
            rec.update({
                "attack_id": "", "attack_category": "",
                "expected_rule_ids": [], "system_id": 1, "attack_system_id": 0,
                "events_emitted": res.events_emitted,
                "events_received": res.events_received,
                "events_processed": res.events_processed,
                "events_dropped": res.events_dropped,
                "stream_event_count": res.messages,
                "stream_duration_s": round(res.wall_seconds, 3),
                "distance_m": None, "distance_valid_samples": 0,
                "distance_missing_samples": 0, "average_ground_speed_mps": None,
                "queue_size_max": res.queue_size_max,
                "bytes_processed_peak": res.peak_bytes,
                "cpu_seconds": round(res.cpu_seconds, 6),
                "alert_count": res.alert_count,
                "passed": res.events_dropped == 0,
                "events_per_sec": res.events_per_sec,
                "timing_mode": "as-fast-as-possible",
            })
            full = _merge_full_record(rec, None, None, None, proc,
                               record_type="sustained")
            full["per_rule"] = {}
            records.append(full)
        return records

    # -- orchestration -----------------------------------------------------
    def run_all(self, run_id: Optional[str] = None) -> list:
        run_id = run_id or f"BENCH-V3-RUN-{int(time.time())}"
        out_path = self.runs_dir / f"{run_id}.jsonl"
        records: List[dict] = []

        # protocol header record
        records.append(protocol_header(run_id))

        # A. detection validation — all 9 active scenarios (nominal runs)
        for sid in sorted(ATTACK_CATEGORY_BY_ID):
            rec, _ = self.measure_attack(sid)
            rec["run_id"] = f"{rec['run_id']}-single"
            records.append(rec)

        # B. active-MAVLink loopback source-type sample (ACT-C01)
        try:
            records.append(self._loopback_record("ACT-C01", ActiveHarness("loopback")))
        except Exception as exc:
            rec = manifest.base_metadata(
                "ACT-C01", "active-mavlink-loopback", "detection-validation",
                scenario_type="active-attack")
            rec.update({"passed": False, "error": str(exc)})
            records.append(rec)

        # C. false-positive validation — benign-only stream
        records.append(self.measure_benign()[0])

        # D. stress / throughput — sustained streams
        records.extend(self.measure_sustained())

        # E. repeatability — K repeats of the detection scenarios
        k = self.config.repeat_detection
        for sid in self.config.repeated_scenarios:
            for i in range(k):
                rec, _ = self.measure_attack(sid)
                rec["run_id"] = f"{rec['run_id']}-rep{i + 1}-of-{k}"
                records.append(rec)

        self._write(records, out_path)
        return records

    def _loopback_record(self, scenario_id, harness) -> dict:
        result = harness.run(build_active_scenario(scenario_id))
        steps, gt_def = build_active_scenario(scenario_id).build()
        gt = result.ground_truth
        assoc = association.associate_alerts(result.alert_rows, gt)
        cm = metrics.classify_attack_scenario(set(gt.expected_rule_ids),
                                              set(assoc.in_window_rules))
        lat_rpt = latmod.compute_latency(gt, result, assoc)
        proc = statsmod.describe_ms(result.processing_ms_per_event)
        dist = distmod.compute_distance(distmod.extract_positions(steps),
                                        duration_s=gt.stream_event_count * 0.05)
        rec = manifest.base_metadata(
            scenario_id, "active-mavlink-loopback", "detection-validation",
            scenario_type="active-attack")
        rec.update({
            "attack_id": gt.attack_id,
            "attack_category": ATTACK_CATEGORY_BY_ID.get(scenario_id),
            "expected_rule_ids": list(gt.expected_rule_ids),
            "system_id": gt.system_id, "attack_system_id": gt.attack_system_id,
            "events_emitted": result.listener_stats["events_emitted"],
            "events_received": result.listener_stats["messages_received"],
            "events_processed": result.engine_status["event_count"],
            "events_dropped": result.listener_stats["events_dropped"],
            "stream_event_count": gt.stream_event_count,
            "stream_duration_s": round(result.stream_duration_s, 3),
            "distance_m": dist.distance_m,
            "distance_valid_samples": dist.valid_samples,
            "distance_missing_samples": dist.invalid_samples,
            "average_ground_speed_mps": dist.average_ground_speed_mps,
            "queue_size_max": result.listener_stats["queue_size"],
            "bytes_processed_peak": None,
            "cpu_seconds": None, "alert_count": len(result.alert_rows),
            "passed": all(result.validate().values()),
            "checks": result.validate(),
            "attack_start_index": gt.attack_start_index,
            "attack_end_index": gt.attack_end_index,
        })
        full = _merge_full_record(rec, cm, lat_rpt, assoc, proc)
        full["per_rule"] = _build_per_rule(result, gt, assoc, cm, lat_rpt)
        full["actual_rule_ids"] = assoc.actual_rule_ids
        full["first_detection_time"] = lat_rpt.t_detect
        full["first_alert_time"] = lat_rpt.t_alert
        return full

    def aggregate(self, records: List[dict]) -> dict:
        """Per-rule aggregation + overall confusion matrix."""
        attack_cms, benign_cms = [], []
        per_rule_totals: Dict[str, dict] = {}
        for rule in metrics.RULE_SPACE:
            per_rule_totals[rule] = {
                "scenarios": [], "expected": 0, "tp": 0, "fp": 0, "fn": 0,
                "latency_ms": [], "alert_count": 0, "evaluated_detection": False,
            }
        for rec in records:
            if rec.get("benchmark_class") == "detection-validation":
                cm = ConfusionMatrixShell(rec)
                attack_cms.append(cm)
                for rule, sub in rec.get("per_rule", {}).items():
                    if not sub.get("expected"):
                        continue
                    row = per_rule_totals[rule]
                    row["scenarios"].append(rec["scenario_id"])
                    row["expected"] += 1
                    row["tp"] += sub["tp"]
                    row["fp"] += sub["fp"]
                    row["fn"] += sub["fn"]
                    row["alert_count"] += sub.get("alert_count", 0)
                    if sub.get("injection_to_alert_ms") is not None:
                        row["latency_ms"].append(sub["injection_to_alert_ms"])
                    row["evaluated_detection"] = True
            elif rec.get("benchmark_class") == "false-positive-validation":
                benign_cms.append(ConfusionMatrixShell(rec))
                for rule, sub in rec.get("per_rule", {}).items():
                    per_rule_totals[rule]["fp"] += sub["fp"]
                    per_rule_totals[rule]["alert_count"] += sub["alert_count"]

        attack_total = metrics.merge([c.matrix for c in attack_cms])
        benign_total = metrics.merge([c.matrix for c in benign_cms]) \
            if benign_cms else None

        per_rule_out = {}
        for rule in metrics.RULE_SPACE:
            row = per_rule_totals[rule]
            tp, fn, fp = row["tp"], row["fn"], row["fp"]
            recall = tp / (tp + fn) if (tp + fn) else None
            precision = tp / (tp + fp) if (tp + fp) else None
            lats = sorted(v for v in row["latency_ms"] if v is not None)
            per_rule_out[rule] = {
                "scenarios": row["scenarios"],
                "expected_detections": row["expected"],
                "tp": tp, "fp": fp, "fn": fn,
                "recall": recall, "precision": precision,
                "latency_ms": statsmod.percentile(lats, 50.0),
                "latency_samples": len(lats),
                "alert_count": row["alert_count"],
                "status": ("evaluated" if row["evaluated_detection"]
                           else "not evaluated (no attack scenario)"),
            }

        overall = {
            "benchmark_version": manifest.BENCHMARK_VERSION,
            "attack": attack_total.to_dict(),
            "benign": benign_total.to_dict() if benign_total else None,
        }
        return {"overall": overall, "per_rule": per_rule_out}

    def _write(self, records: List[dict], out_path: Path):
        with open(out_path, "w", encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec, default=str) + "\n")
        print(f"[benchmark-v3] wrote {len(records)} records -> {out_path}")


class ConfusionMatrixShell:
    def __init__(self, rec: dict):
        self.matrix = metrics.ConfusionMatrix(
            tp=rec["tp"], fp=rec["fp"], tn=rec["tn"], fn=rec["fn"])


def _detection_scenario_ids():
    return sorted(cases.ATTACK_CATEGORY_BY_ID)


def protocol_header(run_id: str) -> dict:
    return {
        "benchmark_version": manifest.BENCHMARK_VERSION,
        "run_id": run_id,
        "record_type": "protocol",
        "timestamp": time.time(),
        "software_revision": manifest.software_revision(),
        "configuration_revision": manifest.configuration_revision(),
        "source_types_supported": sorted(manifest.SOURCE_TYPES),
        "source_types_used_in_this_run": [
            "deterministic-synthetic", "active-mavlink-loopback",
        ],
        "real_drone_validated": False,
        "sitl_validated": False,
        "note": "development/validation benchmark (Step 8 corpus); "
                "not an independent real-world generalization claim.",
    }


def _merge_full_record(meta: dict, cm, lat_rpt, assoc, proc,
                       record_type: str = "detection") -> dict:
    """Merge metrics/latency/processing into the §16 schema record."""
    rec = dict(meta)
    rec["record_type"] = record_type
    if cm is not None:
        rec["tp"], rec["tn"], rec["fp"], rec["fn"] = (
            cm.tp, cm.tn, cm.fp, cm.fn)
        rec["precision"] = cm.precision
        rec["recall"] = cm.recall
        rec["f1"] = cm.f1
        rec["false_positive_rate"] = cm.false_positive_rate
        rec["false_negative_rate"] = cm.false_negative_rate
    else:
        rec.update({"tp": 0, "tn": None, "fp": 0, "fn": 0,
                    "precision": None, "recall": None, "f1": None,
                    "false_positive_rate": None, "false_negative_rate": None})
    if lat_rpt is not None:
        lt = lat_rpt.to_dict()
        rec.update({
            "first_detection_time": lt["t_detect"],
            "first_alert_time": lt["t_alert"],
            "t_attack": lt["t_attack"],
            "t_receive": lt["t_receive"],
            "t_detect": lt["t_detect"],
            "t_alert": lt["t_alert"],
            "injection_to_receive_ms": lt["injection_to_receive_ms"],
            "receive_to_detection_ms": lt["receive_to_detection_ms"],
            "receive_to_alert_ms": lt["receive_to_alert_ms"],
            "injection_to_alert_ms": lt["injection_to_alert_ms"],
            "official_detection_latency_ms": lt["official_detection_latency_ms"],
            "attack_to_threshold_ms": lt["attack_to_threshold_ms"],
            "engine_processing_latency_ms": lt["engine_processing_latency_ms"],
        })
    else:
        rec.update({
            "first_detection_time": None, "first_alert_time": None,
            "t_attack": None, "t_receive": None, "t_detect": None,
            "t_alert": None, "injection_to_receive_ms": None,
            "receive_to_detection_ms": None, "receive_to_alert_ms": None,
            "injection_to_alert_ms": None,
            "official_detection_latency_ms": None,
            "attack_to_threshold_ms": None,
            "engine_processing_latency_ms": None,
        })
    rec.update(_proc(proc))
    # Guarantee schema completeness (benign/sustained records that lack
    # attack-window or actual-rule concepts still carry the key, empty).
    for _key in manifest.RUN_RECORD_SCHEMA:
        if _key not in rec:
            rec[_key] = [] if _key == "actual_rule_ids" else None
    return rec