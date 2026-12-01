# ============================================
# FILE: tests/test_timing.py
# DESCRIPTION: Step 5 - end-to-end timing instrumentation
# ============================================

import time
import dataclasses

import pytest

from src.models import UAVEvent, DetectionResult, SecurityAlert
from src.detection.specs import EventTiming, DetectorEvaluation
from src.engine import IDSEngine


def gps_event(timestamp, lat=1.0, lon=1.0, alt=100.0):
    return UAVEvent(
        timestamp=timestamp,
        source="MAVLink",
        drone_id="UAV-01",
        event_type="GPS_POSITION",
        position={"lat": lat, "lon": lon, "alt": alt},
        system_id=1,
        component_id=1,
    )


def fresh_engine(timing_on=True):
    ids = IDSEngine()
    ids.throttle_disabled = True
    ids.timing_enabled = timing_on
    return ids


# ---------------------------------------------------------------------------
# (A) EventTiming starts/ends correctly
# ---------------------------------------------------------------------------

def test_event_timing_fresh_instance_is_not_timed():
    t = EventTiming(event_id="e1")
    assert t.is_timed() is False
    assert t.start_ns is None and t.end_ns is None
    assert t.total_processing_ns() is None
    assert t.total_processing_ms() is None
    assert t.alert_ns() is None  # no alert stage yet


def test_event_timing_stage_boundaries_and_total():
    t = EventTiming(
        event_id="e1",
        start_ns=10_000,
        normalize_done_ns=11_000,
        detect_done_ns=13_000,
        fusion_done_ns=14_000,
        alert_done_ns=15_000,
        end_ns=15_000,  # alert stage present => end == alert_done is valid
    )
    assert t.is_timed() is True
    assert t.normalize_ns() == 1_000
    assert t.detect_ns() == 2_000
    assert t.fusion_ns() == 1_000
    assert t.alert_ns() == 1_000
    assert t.total_processing_ns() == 5_000
    assert t.total_processing_ms() == pytest.approx(0.005)
    assert t.normalize_ms() == pytest.approx(0.001)


def test_event_timing_partial_boundaries_are_explicit():
    # Alert stage not applicable: alert_done_ns stays None, never 0.
    t = EventTiming(event_id="e1", start_ns=100, normalize_done_ns=200,
                    detect_done_ns=300, fusion_done_ns=400, end_ns=410)
    assert t.alert_ns() is None
    assert t.fusion_ns() == 100
    assert t.total_processing_ns() == 310


# ---------------------------------------------------------------------------
# (B)(C) Engine-produced timings: total and stage durations non-negative
# ---------------------------------------------------------------------------

def _benign_and_alert_events():
    e_benign = gps_event(1000.0, lat=12.9716, lon=77.5946)
    e_jump = gps_event(1000.1, lat=12.9734, lon=77.5946)  # ~200m in 0.1s
    return e_benign, e_jump


def test_engine_total_latency_non_negative_zero_alert():
    ids = fresh_engine()
    e_benign, _ = _benign_and_alert_events()
    alerts = ids.process_event(e_benign)
    assert alerts == []
    t = ids.last_timing
    assert t is not None and t.is_timed()
    assert t.total_processing_ns() is not None
    assert t.total_processing_ns() >= 0
    assert t.total_processing_ms() is not None
    assert t.total_processing_ms() >= 0


def test_engine_all_stage_durations_non_negative():
    ids = fresh_engine()
    e_benign, e_jump = _benign_and_alert_events()
    ids.process_event(e_benign)
    t = ids.last_timing
    for stage in (t.normalize_ns, t.detect_ns, t.fusion_ns):
        assert stage() is not None and stage() >= 0
    ids.process_event(e_jump)
    t = ids.last_timing
    for stage in (t.normalize_ns, t.detect_ns, t.fusion_ns, t.alert_ns,
                  t.total_processing_ns):
        assert stage() is not None and stage() >= 0


def test_engine_boundaries_are_monotonic():
    ids = fresh_engine()
    e_benign, e_jump = _benign_and_alert_events()
    ids.process_event(e_benign)
    ids.process_event(e_jump)
    t = ids.last_timing
    stamps = [s for s in (t.start_ns, t.normalize_done_ns, t.detect_done_ns,
                          t.fusion_done_ns, t.alert_done_ns, t.end_ns)
              if s is not None]
    assert stamps == sorted(stamps)
    assert t.alert_done_ns == t.end_ns  # alert stage covers post-fusion tail


# ---------------------------------------------------------------------------
# (D) Total consistent with captured stage boundaries
# ---------------------------------------------------------------------------

def test_total_equals_sum_of_stages_when_alert_stage_present():
    ids = fresh_engine()
    e_benign, e_jump = _benign_and_alert_events()
    ids.process_event(e_benign)
    alerts = ids.process_event(e_jump)
    assert alerts  # alert-producing event
    t = ids.last_timing
    expected = (t.normalize_ns() + t.detect_ns() + t.fusion_ns() + t.alert_ns())
    assert t.total_processing_ns() == expected


def test_total_is_at_least_measured_stages_when_alert_not_applicable():
    ids = fresh_engine()
    e_benign, _ = _benign_and_alert_events()
    ids.process_event(e_benign)
    t = ids.last_timing
    assert t.alert_ns() is None
    measured = t.normalize_ns() + t.detect_ns() + t.fusion_ns()
    assert measured <= t.total_processing_ns()


# ---------------------------------------------------------------------------
# (E) DetectorEvaluation populated from real timing
# ---------------------------------------------------------------------------

def test_detector_evaluation_timing_is_real():
    ids = fresh_engine()
    ids.process_event(gps_event(1000.0))
    ids.process_event(gps_event(1000.1, lat=12.9734, lon=77.5946))
    assert ids.last_evaluations
    for ev in ids.last_evaluations:
        assert isinstance(ev, DetectorEvaluation)
        assert ev.processing_time_ns > 0
        assert ev.processing_time_ms is not None
        assert ev.processing_time_ms == pytest.approx(ev.processing_time_ns / 1e6)
    assert ids.last_timing.detector_times_ns
    for name in ("level0", "level1", "level2", "level3"):
        assert name in ids.last_timing.detector_times_ns
        assert ids.last_timing.detector_times_ns[name] >= 0


def test_cyber_physical_stage_is_exposed_separately():
    ids = fresh_engine()
    ids.process_event(gps_event(1000.0))
    ids.process_event(gps_event(1000.1, lat=12.9734, lon=77.5946))
    t = ids.last_timing
    assert t.cyber_physical_ns() is not None
    assert t.cyber_physical_ns() >= 0
    assert t.cyber_physical_ms() is not None
    # Level-2 window is a sub-part of the whole detector stage window.
    assert t.cyber_physical_ns() <= t.detect_ns()


# ---------------------------------------------------------------------------
# (F) No negative or impossible durations
# ---------------------------------------------------------------------------

def test_no_negative_stage_durations_across_repeat_events():
    ids = fresh_engine()
    for i in range(30):
        ids.process_event(gps_event(1000.0 + i * 1.0))
        t = ids.last_timing
        assert t.total_processing_ns() >= 0
        for stage in (t.normalize_ns, t.detect_ns, t.fusion_ns):
            assert stage() is None or stage() >= 0
        assert t.alert_ns() is None or t.alert_ns() >= 0


# ---------------------------------------------------------------------------
# (G)(H) Instrumentation does not alter contents
# ---------------------------------------------------------------------------

def _run_and_capture(timing_on):
    ids = fresh_engine(timing_on=timing_on)
    detections = []
    alerts_seen = []
    ids.on_detection = detections.append
    ids.on_alert = alerts_seen.append
    vals = {"det": [], "alert": []}
    for e in (gps_event(1000.0), gps_event(1000.1, lat=12.9734, lon=77.5946)):
        ids.process_event(e)
    for d in detections:
        vals["det"].append((d.rule_id, d.detector, d.category, d.confidence,
                            d.description, tuple(d.indicators or ()),
                            dict(d.evidence or {})))
    for a in alerts_seen:
        vals["alert"].append((a.rule_id, a.severity, a.confidence, a.title,
                              a.category))
    return vals


def test_timing_does_not_alter_detection_result_contents():
    on = _run_and_capture(True)
    off = _run_and_capture(False)
    assert on["det"] == off["det"]


def test_timing_does_not_alter_security_alert_contents():
    on = _run_and_capture(True)
    off = _run_and_capture(False)
    assert on["alert"] == off["alert"]


# ---------------------------------------------------------------------------
# (I) Repeated identical events produce valid timing metadata
# ---------------------------------------------------------------------------

def test_repeated_identical_events_produce_valid_timing():
    ids = fresh_engine()
    e = gps_event(2000.0)
    for _ in range(20):
        ids.process_event(e)
        t = ids.last_timing
        assert t.is_timed()
        assert t.total_processing_ns() >= 0
        assert t.total_processing_ms() >= 0
    assert ids.event_count == 20
    assert len(ids.event_timings) == 1  # identical event_id overwrites side-map


# ---------------------------------------------------------------------------
# (J) Zero-alert events still get valid processing timing
# ---------------------------------------------------------------------------

def test_zero_alert_event_gets_valid_timing():
    ids = fresh_engine()
    alerts = ids.process_event(gps_event(1000.0))
    assert alerts == []
    t = ids.last_timing
    assert t.is_timed()
    assert t.total_processing_ms() is not None
    assert t.alert_ns() is None  # not applicable, not fabricated as zero
    assert t.ts_alert == 0.0     # wall semantics unchanged


# ---------------------------------------------------------------------------
# (K) Alert-producing events get alert-stage timing
# ---------------------------------------------------------------------------

def test_alert_event_gets_alert_stage_timing():
    ids = fresh_engine()
    ids.process_event(gps_event(1000.0))
    alerts = ids.process_event(gps_event(1000.1, lat=12.9734, lon=77.5946))
    assert alerts
    t = ids.last_timing
    assert t.alert_ns() is not None and t.alert_ns() >= 0
    assert t.alert_ms() is not None and t.alert_ms() >= 0
    assert t.ts_alert > 0.0


# ---------------------------------------------------------------------------
# (L) Timing metadata is non-frozen and leaves frozen models untouched
# ---------------------------------------------------------------------------

def test_timing_metadata_is_non_frozen():
    assert dataclasses.is_dataclass(EventTiming)
    t = EventTiming(event_id="e1")
    t.event_id = "mutated"      # mutable, unlike the frozen model contract
    t.start_ns = 5
    assert t.start_ns == 5


def test_timing_does_not_touch_frozen_model_definitions():
    assert dataclasses.is_dataclass(DetectionResult)
    assert dataclasses.is_dataclass(SecurityAlert)
    assert dataclasses.is_dataclass(UAVEvent)
    assert {"rule_id", "detector", "category", "confidence"}.issubset(
        DetectionResult.__dataclass_fields__)
    assert "event_id" in UAVEvent.__dataclass_fields__


def test_timing_disabled_engine_records_no_metadata():
    ids = fresh_engine(timing_on=False)
    e = gps_event(1000.0)
    alerts = ids.process_event(e)
    assert alerts == []
    assert ids.last_timing is None
    for ev in ids.last_evaluations:
        assert ev.processing_time_ns == 0
        assert ev.processing_time_ms == 0.0


# ---------------------------------------------------------------------------
# Overhead of instrumentation itself (micro-test, not a perf claim)
# ---------------------------------------------------------------------------

def test_timing_overhead_is_bounded_per_event():
    events = [gps_event(3000.0 + i * 1.0) for i in range(40)]

    def run(timing_on):
        ids = fresh_engine(timing_on=timing_on)
        t0 = time.perf_counter()
        for e in events:
            ids.process_event(e)
        return time.perf_counter() - t0

    run(True)  # warm-up / cache fill
    disabled = run(False)
    enabled = run(True)
    overhead_ms = (enabled - disabled) * 1000.0
    per_event_ms = overhead_ms / len(events)
    assert overhead_ms >= 0
    assert per_event_ms < 1.0  # generous bound; measured overhead is µs-scale