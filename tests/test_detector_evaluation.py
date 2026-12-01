"""
Step 3: non-frozen detector-result wrapper contract.

Pins:
  * DetectorEvaluation composes (never replaces) DetectionResult
  * reason_codes / supporting_features / processing_time_ms / detector_version
  * EventTiming and ReplayMeta as side/runtime metadata (no model mutation)
  * canonical model classes and their behavior are untouched
  * the engine carries wrapper metadata without altering detection semantics
"""

import dataclasses
import json

import pytest

from src.models import UAVEvent, DetectionResult, SecurityAlert
from src.detection import specs
from src.detection.specs import (
    DETECTOR_VERSION,
    DetectorEvaluation,
    EventTiming,
    ReplayMeta,
    reason_codes_for,
)


def canned_result(rule_id="R001", evidence=None):
    return DetectionResult(
        rule_id=rule_id,
        detector="level0",
        category="NAVIGATION",
        confidence=0.9,
        description="canned",
        indicators=["i1"],
        evidence=evidence or {},
    )


# ---------------------------------------------------------------------------
# Wrapper creation
# ---------------------------------------------------------------------------

def test_wrapper_created_from_detection_result():
    result = canned_result()
    evaluation = DetectorEvaluation(result=result)
    assert evaluation.result is result
    assert evaluation.reason_codes == ()
    assert evaluation.supporting_features == {}
    assert evaluation.processing_time_ms == 0.0
    assert evaluation.detector_version == DETECTOR_VERSION


def test_from_result_uses_rule_reason_codes_by_default():
    result = canned_result(rule_id="R001")
    evaluation = DetectorEvaluation.from_result(result)
    assert evaluation.reason_codes == reason_codes_for("R001")


def test_from_result_prefers_specific_reason_code_from_evidence():
    result = canned_result(rule_id="R009", evidence={"reason_code": "GPS_BARO_DISC"})
    evaluation = DetectorEvaluation.from_result(result)
    assert evaluation.reason_codes == ("GPS_BARO_DISC",)


def test_from_result_accepts_explicit_reason_codes():
    result = canned_result(rule_id="R009")
    evaluation = DetectorEvaluation.from_result(result, reason_codes=("A", "B"))
    assert evaluation.reason_codes == ("A", "B")


def test_supporting_features_populated():
    evaluation = DetectorEvaluation.from_result(
        canned_result(), supporting_features={"event_type": "GPS_POSITION", "armed": True}
    )
    assert evaluation.supporting_features == {"event_type": "GPS_POSITION", "armed": True}


def test_processing_time_ms_set_and_default():
    assert DetectorEvaluation.from_result(canned_result()).processing_time_ms == 0.0
    assert DetectorEvaluation.from_result(canned_result(), processing_time_ms=7.5).processing_time_ms == 7.5


def test_detector_version_default_and_override():
    assert DetectorEvaluation.from_result(canned_result()).detector_version == DETECTOR_VERSION
    assert DetectorEvaluation.from_result(canned_result(), detector_version="9.9.9").detector_version == "9.9.9"


def test_as_dict_is_json_serializable():
    evaluation = DetectorEvaluation.from_result(
        canned_result(rule_id="R009", evidence={"reason_code": "GPS_BARO_DISC"}),
        processing_time_ms=2.5,
        supporting_features={"event_type": "GPS_POSITION"},
    )
    payload = evaluation.as_dict()
    json.dumps(payload)
    assert payload["reason_codes"] == ["GPS_BARO_DISC"]
    assert payload["processing_time_ms"] == 2.5
    assert payload["detector_version"] == DETECTOR_VERSION


# ---------------------------------------------------------------------------
# Compatibility with existing DetectionResult consumers
# ---------------------------------------------------------------------------

def test_wrapper_does_not_subclass_or_duplicate_result():
    assert not issubclass(DetectorEvaluation, DetectionResult)
    result = canned_result()
    evaluation = DetectorEvaluation.from_result(result)
    # composition, not duplication: identity preserved
    assert evaluation.result is result
    assert isinstance(evaluation.result, DetectionResult)


def test_delegating_properties_match_result():
    result = canned_result(rule_id="R009", evidence={"reason_code": "IMU_ACCEL_DISC"})
    evaluation = DetectorEvaluation.from_result(result)
    assert evaluation.rule_id == result.rule_id == "R009"
    assert evaluation.category == result.category == "NAVIGATION"
    assert evaluation.confidence == result.confidence == 0.9
    assert evaluation.description == result.description
    assert evaluation.indicators == tuple(result.indicators)
    assert evaluation.evidence == result.evidence


def test_model_classes_and_behavior_untouched():
    import src.models as models_module

    field_names = {f.name for f in dataclasses.fields(DetectionResult)}
    assert field_names == {
        "rule_id", "detector", "category", "confidence", "description",
        "indicators", "evidence", "timestamp",
    }
    # models remain mutable @dataclasses with identical construction/signature
    result = DetectionResult(rule_id="R999", detector="x", category="TELEMETRY",
                             confidence=0.5, description="d")
    result.rule_id = "R001"  # mutability preserved exactly as before
    assert result.rule_id == "R001"
    event = UAVEvent(event_type="GPS_POSITION", timestamp=123.0)
    event.event_type = "ATTITUDE"  # unchanged semantics
    assert event.event_type == "ATTITUDE"
    assert isinstance(event.evidence_id, str)
    # the models module still exports exactly the canonical classes
    assert models_module.DetectionResult is DetectionResult
    assert dataclasses.is_dataclass(models_module.SecurityAlert)


def test_no_second_detection_result_system_in_specs():
    # The wrapper must not register its own rule set or reason-code store.
    assert len(specs.RULE_SPECS) == 14
    wrapper_fields = set(DetectorEvaluation.__dataclass_fields__)
    assert wrapper_fields == {  # carried metadata only, no rule payload
        "result", "reason_codes", "supporting_features",
        "processing_time_ms", "processing_time_ns", "detector_version",
    }


# ---------------------------------------------------------------------------
# EventTiming
# ---------------------------------------------------------------------------

def test_event_timing_for_event_does_not_modify_event():
    event = UAVEvent(timestamp=1000.0, event_type="GPS_POSITION")
    timing = EventTiming.for_event(event, ts_receive=1100.0)
    assert timing.event_id == event.event_id
    assert timing.ts_source == event.timestamp == 1000.0
    assert timing.ts_receive == 1100.0
    assert event.timestamp == 1000.0  # untouched
    assert not EventTiming.__dataclass_fields__.get("event_id") is None


def test_event_timing_latencies():
    timing = EventTiming(event_id="e1", ts_receive=1000.1, ts_source=1000.0,
                         ts_process=1000.125)
    assert timing.latency_source_ms() == pytest.approx(100.0)
    assert timing.latency_wallclock_ms() == pytest.approx(25.0)
    assert timing.has_timing() is True


def test_event_timing_defaults():
    timing = EventTiming()
    assert timing.latency_source_ms() == 0.0
    assert timing.latency_wallclock_ms() == 0.0
    assert timing.has_timing() is False


# ---------------------------------------------------------------------------
# ReplayMeta
# ---------------------------------------------------------------------------

def test_replay_meta_defaults():
    meta = ReplayMeta()
    assert meta.source == "file"
    assert meta.speed == 1.0
    assert meta.event_index == -1
    assert meta.pacing_enabled is True


def test_replay_meta_for_source():
    meta = ReplayMeta.for_source("live", scenario_id="S00", speed=2.0)
    assert meta.source == "live"
    assert meta.scenario_id == "S00"
    assert meta.speed == 2.0


def test_replay_meta_to_dict():
    meta = ReplayMeta.for_source("harness", replay_id="REP-1")
    payload = meta.to_dict()
    json.dumps(payload)
    assert payload["source"] == "harness"
    assert payload["replay_id"] == "REP-1"
    assert payload["pacing_enabled"] is True


# ---------------------------------------------------------------------------
# Engine integration (no semantics change)
# ---------------------------------------------------------------------------

def test_engine_carries_evaluations_and_timing():
    from src.engine import IDSEngine

    ids = IDSEngine()
    ids.throttle_disabled = True
    received_evaluations = []
    received_detections = []
    ids.on_evaluation = received_evaluations.append
    ids.on_detection = received_detections.append

    event = UAVEvent(timestamp=1000.0, event_type="GPS_POSITION",
                     position={"lat": 1.0, "lon": 1.0, "alt": 100.0},
                     raw_payload={"baro_alt": 900.0})
    alerts = ids.process_event(event)

    assert isinstance(alerts, list)
    assert all(isinstance(a, SecurityAlert) for a in alerts)
    assert any(a.rule_id == "R009" for a in alerts)

    assert ids.last_evaluations
    assert all(isinstance(ev, DetectorEvaluation) for ev in ids.last_evaluations)
    assert all(isinstance(ev.result, DetectionResult) for ev in ids.last_evaluations)
    assert all(ev.detector_version == DETECTOR_VERSION for ev in ids.last_evaluations)
    assert all(isinstance(ev.processing_time_ms, float) for ev in ids.last_evaluations)
    assert all(ev.supporting_features.get("event_type") is not None
               for ev in ids.last_evaluations)

    r009 = next(ev for ev in ids.last_evaluations if ev.rule_id == "R009")
    assert r009.reason_codes == ("GPS_BARO_DISC",)
    assert r009.evidence["difference"] == 800.0

    # on_evaluation fires with wrappers; on_detection still fires with raw results.
    assert received_evaluations and all(isinstance(e, DetectorEvaluation)
                                        for e in received_evaluations)
    assert received_detections and all(isinstance(d, DetectionResult)
                                       for d in received_detections)

    # Timing side-map keyed by event.id, populated without touching the event.
    assert ids.last_timing is not None
    assert ids.event_timings.get(event.event_id) is ids.last_timing
    assert ids.last_timing.ts_source == 1000.0
    assert ids.last_timing.ts_process > 0
    assert ids.last_timing.ts_alert > 0
    assert EventTiming is not None
    assert ids.replay_meta is None


def test_engine_reset_clears_wrapper_metadata():
    from src.engine import IDSEngine

    ids = IDSEngine()
    ids.throttle_disabled = True
    ids.process_event(UAVEvent(timestamp=1000.0, event_type="GPS_POSITION",
                               position={"lat": 1.0, "lon": 1.0, "alt": 100.0},
                               raw_payload={"baro_alt": 900.0}))
    assert ids.last_evaluations
    assert ids.event_timings
    ids.reset()
    assert ids.last_evaluations == []
    assert ids.event_timings == {}
    assert ids.last_timing is None