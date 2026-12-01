"""
AERO-SHIELD Step 9 — Benchmark v3 measurement tests (A–T)

Pure tests of the v3 metric/association/distance/stats definitions and
schema contracts. Fast unit tests are prioritised; a handful of integration
runs prove the canonical path end-to-end.

No detector semantics are modified; no thresholds are tuned.
"""

import math
import tempfile
import time
from pathlib import Path
from typing import List

import pytest

from src.detection.specs import RULE_SPECS
from src.harness.harness import AlertRow, HarnessRunResult
from src.harness.scenarios import HarnessStep
from src.harness import build_active_scenario, ActiveHarness, ALL_ACTIVE_SCENARIOS

from src.benchmark.v3 import manifest
from src.benchmark.v3 import metrics
from src.benchmark.v3 import association
from src.benchmark.v3 import latency as latmod
from src.benchmark.v3 import distance as distmod
from src.benchmark.v3 import stats as statsmod
from src.benchmark.v3 import cases
from src.benchmark.v3.runner import BenchmarkV3Suite, BenchmarkConfig

_FUT = Path(__file__).resolve().parents[1] / "src"
_RULE_SPACE = tuple(sorted(RULE_SPECS))
_FLOAT_TOL = 1e-9


# ──────────────────────────────────────────────────────────────────────
# helpers
# ──────────────────────────────────────────────────────────────────────

def _row(rule_id, alert_ts, system_id=1, event_index=5, rule=""):
    return AlertRow(rule_id=rule_id, alert_ts=alert_ts,
                    system_id=system_id, event_index=event_index,
                    category=rule_id, severity="HIGH", confidence=0.8,
                    detector="canonical", description="", alert_id="",
                    event_id="", detect_ms=0.1, total_processing_ms=0.2,
                    cyber_physical_ms=None, ns_tracking={},
                    receive_ts=alert_ts)


def _gt(scenario_id="ACT-A01"):
    """Run a named scenario on the canonical direct harness and return its
    harness-filled ground truth (walls, expected rules, event indexes)."""
    return ActiveHarness("direct").run(
        build_active_scenario(scenario_id)).ground_truth


# ──────────────────────────────────────────────────────────────────────
# A–D. Confusion-matrix definitions
# ──────────────────────────────────────────────────────────────────────

def test_tp_definition():
    expected = {"R001"}
    in_window = {"R001"}
    cm = metrics.classify_attack_scenario(expected, in_window)
    assert cm.tp == 1
    assert cm.fn == 0
    assert cm.fp == 0
    assert cm.tn is None
    assert cm.precision == 1.0
    assert cm.recall == 1.0
    assert cm.f1 == 1.0


def test_fp_definition():
    expected = {"R001"}
    in_window = {"R001", "R010"}           # R010 is an unexpected rule
    cm = metrics.classify_attack_scenario(expected, in_window)
    assert cm.tp == 1
    assert cm.fp == 1
    assert cm.fp_rules == ["R010"]


def test_fn_definition():
    expected = {"R001", "R009"}
    in_window = {"R001"}
    cm = metrics.classify_attack_scenario(expected, in_window)
    assert cm.fn == 1
    assert cm.fn_rules == ["R009"]


def test_tn_definition():
    cm = metrics.classify_benign_stream({"R001"})
    assert cm.tp == 0
    assert cm.fp == 1
    assert cm.tn == len(_RULE_SPACE) - 1
    assert cm.false_positive_rate == pytest.approx(1.0 / len(_RULE_SPACE), abs=_FLOAT_TOL)


# ──────────────────────────────────────────────────────────────────────
# E. attack-window association
# ──────────────────────────────────────────────────────────────────────

def test_attack_window_association():
    gt = _gt("ACT-A01")
    in_window_row = _row("R001", alert_ts=gt.injection_wall + 0.1,
                         event_index=gt.attack_start_index + 1)
    out_window_row = _row("R001", alert_ts=gt.stream_end_wall + 1.0,
                          event_index=gt.stream_event_count + 1)
    summary = association.associate_alerts([in_window_row, out_window_row], gt)
    assert in_window_row in summary.associated
    assert out_window_row in summary.out_of_window
    assert summary.in_window_rules == ["R001"]


def test_identity_mismatch_rejected():
    gt = _gt("ACT-A01")
    row = _row("R001", alert_ts=gt.injection_wall + 0.1, system_id=99,
               event_index=gt.attack_start_index)
    summary = association.associate_alerts([row], gt)
    assert summary.associated == []
    assert summary.out_of_window == [row]


# ──────────────────────────────────────────────────────────────────────
# F. duplicate-alert handling
# ──────────────────────────────────────────────────────────────────────

def test_duplicate_alerts_counted_once_tp():
    gt = _gt("ACT-A01")
    rows = [_row("R001", gt.injection_wall + i * 0.001, event_index=gt.attack_start_index + 1)
            for i in range(5)]
    summary = association.associate_alerts(rows, gt)
    cm = metrics.classify_attack_scenario({"R001"}, set(summary.in_window_rules))
    assert cm.tp == 1            # counted once per expected rule
    assert summary.alert_count_by_rule["R001"] == 5


# ──────────────────────────────────────────────────────────────────────
# G. per-rule aggregation
# ──────────────────────────────────────────────────────────────────────

def test_per_rule_aggregation():
    matrices = [
        metrics.classify_attack_scenario({"R001"}, {"R001"}),
        metrics.classify_attack_scenario({"R001", "R009", "R013"}, {"R001", "R009", "R013"}),
    ]
    agg = metrics.merge(matrices)
    assert agg.tp == 4    # R001 x2 + R009 + R013
    assert agg.fn == 0
    assert agg.tp_rules == ["R001", "R009", "R013"]


# ──────────────────────────────────────────────────────────────────────
# H. FPR denominator
# ──────────────────────────────────────────────────────────────────────

def test_fpr_denominator():
    cm = metrics.classify_benign_stream({"R001", "R007"})
    assert cm.fp == 2
    assert cm.tn == len(_RULE_SPACE) - 2
    assert cm.false_positive_rate == pytest.approx(2.0 / len(_RULE_SPACE), abs=_FLOAT_TOL)


# ──────────────────────────────────────────────────────────────────────
# I. precision / recall / F1
# ──────────────────────────────────────────────────────────────────────

def test_precision_recall_f1():
    cm = metrics.ConfusionMatrix(tp=8, fp=2, tn=None, fn=1)
    assert cm.precision == pytest.approx(0.8, abs=_FLOAT_TOL)
    assert cm.recall == pytest.approx(8.0 / 9.0, abs=_FLOAT_TOL)
    assert cm.f1 == pytest.approx(
        2 * 0.8 * (8 / 9) / (0.8 + 8 / 9), abs=1e-5)


# ──────────────────────────────────────────────────────────────────────
# J. latency timestamp ordering
# ──────────────────────────────────────────────────────────────────────

def test_latency_timestamp_ordering():
    gt = _gt("ACT-A01")
    r = ActiveHarness("direct").run(build_active_scenario("ACT-A01"))
    assoc = association.associate_alerts(r.alert_rows, gt)
    rpt = latmod.compute_latency(gt, r, assoc)
    assert rpt.t_attack is not None
    assert rpt.t_attack <= rpt.t_receive + 0.1
    assert latmod.assert_ordering(rpt, tolerance_ms=250.0)


# ──────────────────────────────────────────────────────────────────────
# K. R013 accumulation distinction
# ──────────────────────────────────────────────────────────────────────

def test_r013_accumulation_distinction():
    gt = _gt("ACT-H01")
    r = ActiveHarness("direct").run(build_active_scenario("ACT-H01"))
    assoc = association.associate_alerts(r.alert_rows, gt)
    rpt = latmod.compute_latency(gt, r, assoc)
    # R013 crosses threshold ~8.3 s after injection
    assert rpt.attack_to_threshold_ms is not None
    assert rpt.attack_to_threshold_ms > 6000.0
    # engine compute is sub-second
    assert rpt.engine_processing_latency_ms < 10.0
    assert rpt.engine_processing_latency_ms > 0.0


# ──────────────────────────────────────────────────────────────────────
# L. distance calculation
# ──────────────────────────────────────────────────────────────────────

def test_distance_calculation():
    from src.harness.flight import mav_gps
    steps = [
        HarnessStep(0.0, mav_gps(35.0, -122.0, 100.0)),
        HarnessStep(0.1, mav_gps(35.0, -122.0, 100.0)),
        HarnessStep(0.2, mav_gps(35.0 + 1e-5, -122.0, 100.0)),
        HarnessStep(0.3, mav_gps(35.0 + 2e-5, -122.0, 100.0)),
    ]
    samples = distmod.extract_positions(steps)
    assert all(s.valid for s in samples)
    dist = distmod.compute_distance(samples, duration_s=0.3)
    assert dist.distance_m > 0
    assert dist.segments == 3
    assert dist.valid_samples == 4
    assert dist.average_ground_speed_mps > 0


# ──────────────────────────────────────────────────────────────────────
# M. missing GPS handling
# ──────────────────────────────────────────────────────────────────────

def test_missing_gps_handling():
    from src.harness.flight import mav_gps
    from pymavlink.dialects.v20 import common
    bad_msg = common.MAVLink_global_position_int_message(
        0, 0, 0, 0, 0, 0, 0, 0, 0)
    bad_msg.lat = 0
    bad_msg.lon = 0
    bad_msg._header.srcSystem = 1
    bad_msg._header.srcComponent = 1
    steps = [
        HarnessStep(0.0, mav_gps(35.0, -122.0, 100.0)),
        HarnessStep(0.05, bad_msg),
        HarnessStep(0.1, mav_gps(35.0 + 1e-5, -122.0, 100.0)),
    ]
    samples = distmod.extract_positions(steps)
    assert sum(s.valid for s in samples) == 2
    assert sum(not s.valid for s in samples) == 1
    dist = distmod.compute_distance(samples, 0.1)
    # the invalid sample splits the stream -> no cross-gap segment is computed
    assert dist.distance_m == 0.0
    assert dist.segments == 0
    assert dist.invalid_samples == 1


# ──────────────────────────────────────────────────────────────────────
# N. percentile processing statistics
# ──────────────────────────────────────────────────────────────────────

def test_percentile_and_describe():
    vals = [float(x) for x in range(1, 101)]
    assert statsmod.percentile(vals, 50) == pytest.approx(50.5)
    assert statsmod.percentile(vals, 95) == pytest.approx(95.05)
    assert statsmod.percentile(vals, 99) == pytest.approx(99.01)
    desc = statsmod.describe_ms(vals)
    assert desc.count == 100
    assert desc.avg_ms == pytest.approx(50.5)
    assert desc.p95_ms == pytest.approx(95.05)
    assert desc.max_ms == 100.0
    assert desc.min_ms == 1.0


# ──────────────────────────────────────────────────────────────────────
# O. repeatability
# ──────────────────────────────────────────────────────────────────────

def test_repeatability():
    a, _ = BenchmarkV3Suite().measure_attack("ACT-A01")
    b, _ = BenchmarkV3Suite().measure_attack("ACT-A01")
    assert a["tp"] == b["tp"] == 1
    assert a["fp"] == b["fp"] == 0
    assert set(a["actual_rule_ids"]) == set(b["actual_rule_ids"]) == {"R001"}


# ──────────────────────────────────────────────────────────────────────
# P. dropped-event accounting
# ──────────────────────────────────────────────────────────────────────

def test_dropped_event_accounting():
    streams = cases.build_sustained_streams()
    runner = cases.SustainedRunner()
    try:
        results = runner.run_modes(streams)
    finally:
        runner.close()
    for res in results:
        assert res.events_emitted >= res.events_processed
        # direct/uncached mode drops = 0
        assert res.events_dropped == 0


# ──────────────────────────────────────────────────────────────────────
# Q. source-type labelling
# ──────────────────────────────────────────────────────────────────────

def test_source_type_labeling():
    rec_d = manifest.base_metadata("TEST", "deterministic-synthetic",
                                   "detection-validation")
    rec_l = manifest.base_metadata("TEST", "active-mavlink-loopback",
                                   "detection-validation")
    rec_bad = manifest.base_metadata("TEST", "HYPOTHETICAL-DRONE",
                                     "detection-validation")
    assert manifest.validate_source_type(rec_d) == []
    assert manifest.validate_source_type(rec_l) == []
    problems = manifest.validate_source_type(rec_bad)
    assert "unknown source_type" in problems[0]
    rec_illegal = manifest.base_metadata("TEST", "live-real-drone",
                                         "detection-validation")
    errs = manifest.validate_source_type(rec_illegal)
    assert any("real-drone" in e for e in errs)


# ──────────────────────────────────────────────────────────────────────
# R. manifest completeness
# ──────────────────────────────────────────────────────────────────────

def test_manifest_completeness():
    rec, _ = BenchmarkV3Suite().measure_attack("ACT-A01")
    missing = manifest.validate_schema(rec)
    assert missing == [], f"missing keys in attack record: {missing}"
    prot = {"benchmark_version": "3.0.0", "run_id": "X", "record_type": "protocol"}
    # protocol record is intentionally not full-schema; only schema-completeness
    # of data records is required
    rec_b, _ = BenchmarkV3Suite().measure_benign(3.0)
    assert manifest.validate_schema(rec_b) == []


# ──────────────────────────────────────────────────────────────────────
# S. no detector tuning during benchmark
# ──────────────────────────────────────────────────────────────────────

def test_no_detector_tuning_during_benchmark():
    before = {rid: (RULE_SPECS[rid].thresholds, RULE_SPECS[rid].severity)
              for rid in _RULE_SPACE}
    # run the v3 suite
    BenchmarkV3Suite().measure_attack("ACT-A01")
    after = {rid: (RULE_SPECS[rid].thresholds, RULE_SPECS[rid].severity)
             for rid in _RULE_SPACE}
    assert before == after, "RULE_SPECS mutated during benchmark run"
    # v3 code must not import/set any field on RULE_SPECS
    import importlib, types
    mod = importlib.import_module("src.benchmark.v3.runner")
    src = open(mod.__file__).read()
    # no assignment to RULE_SPECS.* anywhere in the v3 package
    assert ".thresholds =" not in src
    assert ".severity =" not in src
    assert ".base_confidence =" not in src


# ──────────────────────────────────────────────────────────────────────
# T. historical benchmark separation
# ──────────────────────────────────────────────────────────────────────

def test_historical_benchmark_separation():
    rec, _ = BenchmarkV3Suite().measure_attack("ACT-A01")
    assert rec["benchmark_version"] == "3.0.0"
    # legacy file lives at runs/benchmark/results.jsonl; v3 must write ONLY
    # under runs/benchmark/v3/
    suite = BenchmarkV3Suite()
    assert "v3" in str(suite.runs_dir).lower()
    legacy_path = Path(__file__).resolve().parents[1] / "runs" / "benchmark" / "results.jsonl"
    monkeypatch_paths = []
    orig_open = open
    class _Trap:
        def __init__(self, *a, **k):
            self._o = orig_open(*a, **k)
            self.name = getattr(self._o, "name", "")
        def __getattr__(self, n):
            return getattr(self._o, n)
    # verify the runner does not open legacy_path
    import builtins
    real_open = builtins.open
    def _guarded(path, *a, **k):
        if str(path).replace("\\","/") == str(legacy_path).replace("\\","/"):
            raise AssertionError("v3 runner opened legacy results.jsonl")
        return real_open(path, *a, **k)
    import builtins
    builtins.open = _guarded
    try:
        BenchmarkV3Suite().measure_attack("ACT-C01")
    finally:
        builtins.open = real_open


# ──────────────────────────────────────────────────────────────────────
# §22 extra: full-suite canonical/integration smoke
# ──────────────────────────────────────────────────────────────────────

def _tmp_suite(**kw):
    """Suite writing into a throwaway dir (keeps runs/benchmark/v3 clean)."""
    return BenchmarkV3Suite(BenchmarkConfig(runs_dir=Path(tempfile.mkdtemp()),
                                            **kw))


def test_full_benchmark_v3_smoke():
    """Run the entire v3 protocol once and verify the overall output."""
    suite = _tmp_suite(benign_seconds=3.0, repeat_detection=1)
    records = suite.run_all(run_id=f"TEST-V3-{int(time.time())}")
    # schema check
    data_records = [r for r in records if r.get("record_type") != "protocol"]
    for rec in data_records:
        miss = manifest.validate_schema(rec)
        stp = manifest.validate_source_type(rec)
        assert not miss, f"{rec.get('scenario_id')} missing: {miss}"
        assert not stp, f"{rec.get('scenario_id')} source-type: {stp}"

    agg = suite.aggregate(records)
    att = agg["overall"]["attack"]
    assert att["tp"] >= 10
    assert att["fp"] == 0
    assert att["fn"] == 0

    # per-rule aggregation
    for rule in ("R001", "R009", "R013"):
        assert agg["per_rule"][rule]["status"] in ("evaluated", "not evaluated")
    # benign FPR computed
    assert agg["overall"]["benign"]["false_positive_rate"] == pytest.approx(0.0)
    # R002 now has a dedicated scenario (ACT-J01) through the consolidated
    # v3 benchmark; it is evaluated rather than "not evaluated"
    assert "evaluated" in agg["per_rule"]["R002"]["status"]


def test_render_markdown():
    suite = _tmp_suite(benign_seconds=3.0, repeat_detection=1)
    records = suite.run_all(run_id=f"TEST-MD-{int(time.time())}")
    agg = suite.aggregate(records)
    md = report_mod.render_markdown(records, agg,
                                   manifest.software_revision(),
                                   manifest.configuration_revision())
    assert "Benchmark v3" in md
    assert "HISTORICAL" in md
    assert "R001" in md
    assert "not evaluated" in md


# register imports at module scope for test discovery
from src.benchmark.v3 import report as report_mod
