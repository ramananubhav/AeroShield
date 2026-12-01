# ============================================
# FILE: tests/test_api_canonical.py
# DESCRIPTION: Step 6 - REST/API migration to canonical Path A
# ============================================

import asyncio
from dataclasses import asdict

import pytest

from src.engine import IDSEngine
from src.models import UAVEvent
from src.detection.specs import RULE_SPECS
from src.api.schemas import EventIngestRequest, ValidationError
from src.api.routes import set_service
from src.core.ids_service import IDSService
import src.api.routes as routes
from src.scenarios import ScenarioGenerator


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def make_service():
    service = IDSService()
    set_service(service)
    return service


# ---------------------------------------------------------------------------
# Test fixtures: canonical payloads
# ---------------------------------------------------------------------------

def payload_gps(timestamp, lat=1.0, lon=1.0, alt=100.0, **extra):
    p = {
        "event_type": "GPS_POSITION",
        "timestamp": timestamp,
        "position": {"lat": lat, "lon": lon, "alt": alt},
        "system_id": 1,
        "component_id": 1,
    }
    p.update(extra)
    return p


def payload_r001_jump():
    """Baseline then >200 m/0.1s jump (impossible position)."""
    return [
        payload_gps(1000.0, lat=12.9716, lon=77.5946),
        payload_gps(1000.1, lat=12.9734, lon=77.5946),
    ]


# ---------------------------------------------------------------------------
# (A) REST event reaches IDSEngine.process_event()
# ---------------------------------------------------------------------------

def test_rest_event_reaches_idsegnine_process_event():
    service = make_service()
    calls = []
    original = service.engine.process_event

    def spy(event):
        calls.append(event)
        return original(event)

    service.engine.process_event = spy
    req = EventIngestRequest.model_validate(payload_gps(1000.0))
    _run(routes.submit_event(req))

    assert len(calls) == 1
    assert isinstance(calls[0], UAVEvent)
    assert calls[0].event_type == "GPS_POSITION"


# ---------------------------------------------------------------------------
# (B) R001 through REST
# ---------------------------------------------------------------------------

def test_known_r001_scenario_through_rest_produces_r001():
    make_service()
    base, jump = payload_r001_jump()
    out1 = _run(routes.submit_event(EventIngestRequest.model_validate(base)))
    out2 = _run(routes.submit_event(EventIngestRequest.model_validate(jump)))
    assert out1["alerts"] == []
    assert any(a["rule_id"] == "R001" for a in out2["alerts"])
    r001 = [a for a in out2["alerts"] if a["rule_id"] == "R001"][0]
    assert r001["category"] == RULE_SPECS["R001"].category
    assert r001["severity"] == RULE_SPECS["R001"].severity
    assert r001["confidence"] > 0
    assert r001["reason_codes"]  # non-empty canonical reason codes


# ---------------------------------------------------------------------------
# (C) R009 through REST
# ---------------------------------------------------------------------------

def test_known_r009_scenario_through_rest_produces_r009():
    make_service()
    payload = payload_gps(1000.0, alt=100.0, raw_payload={"baro_alt": 900.0})
    out = _run(routes.submit_event(EventIngestRequest.model_validate(payload)))
    assert any(a["rule_id"] == "R009" for a in out["alerts"])
    r009 = [a for a in out["alerts"] if a["rule_id"] == "R009"][0]
    assert r009["category"] == RULE_SPECS["R009"].category
    assert r009["severity"] == RULE_SPECS["R009"].severity


# ---------------------------------------------------------------------------
# (D) R013 through REST
# ---------------------------------------------------------------------------

def test_known_r013_scenario_through_rest_produces_r013():
    make_service()
    # Canonical S11 factory (waypoints + GPS drift) - same stream the
    # regression sweep runs through the engine.
    events = ScenarioGenerator().generate_mission_deviation(
        duration=8.0, attack_start=3.0)
    saw_r013 = False
    for event in events:
        out = _run(routes.submit_event(
            EventIngestRequest.model_validate(asdict(event))))
        if any(a["rule_id"] == "R013" for a in out["alerts"]):
            saw_r013 = True
            r013 = [a for a in out["alerts"] if a["rule_id"] == "R013"][0]
            assert r013["category"] == RULE_SPECS["R013"].category
            assert r013["severity"] == RULE_SPECS["R013"].severity
    assert saw_r013


# ---------------------------------------------------------------------------
# (E) Benign REST events produce no false alert
# ---------------------------------------------------------------------------

def test_benign_rest_event_produces_no_false_alert():
    make_service()
    for p in [payload_gps(1000.0), payload_gps(1001.0, lat=1.000001, lon=1.000001)]:
        out = _run(routes.submit_event(EventIngestRequest.model_validate(p)))
        assert out["alerts"] == []


# ---------------------------------------------------------------------------
# (F) REST result category/severity match RULE_SPECS (covered in B/C/D)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# (G) REST result does not depend on DynamicRiskScore
# ---------------------------------------------------------------------------

def test_rest_path_does_not_use_dynamic_risk_score(monkeypatch):
    import src.alerting.risk_score as risk_score

    def boom(*args, **kwargs):
        raise AssertionError("DynamicRiskScore must not be used by the API")

    monkeypatch.setattr(risk_score, "DynamicRiskScore", boom)
    service = make_service()
    assert not hasattr(service, "risk_scores")
    base, jump = payload_r001_jump()
    _run(routes.submit_event(EventIngestRequest.model_validate(base)))
    out = _run(routes.submit_event(EventIngestRequest.model_validate(jump)))
    assert any(a["rule_id"] == "R001" for a in out["alerts"])
    # the risk endpoint is canonical too
    data = service.get_risk_score("UAV-01")
    assert data["source"] == "RiskFusionEngine"


# ---------------------------------------------------------------------------
# (H) REST path does not independently invoke RuleEngine
# ---------------------------------------------------------------------------

def test_rest_path_does_not_invoke_rule_engine(monkeypatch):
    from src.detection.rule_engine import RuleEngine

    def boom(self, *args, **kwargs):
        raise AssertionError("RuleEngine.evaluate must not be called")

    monkeypatch.setattr(RuleEngine, "evaluate", boom)
    service = make_service()
    assert not hasattr(service, "rule_engine")
    base, jump = payload_r001_jump()
    _run(routes.submit_event(EventIngestRequest.model_validate(base)))
    out = _run(routes.submit_event(EventIngestRequest.model_validate(jump)))
    assert any(a["rule_id"] == "R001" for a in out["alerts"])


# ---------------------------------------------------------------------------
# (I) Path A timing metadata survives the API boundary
# ---------------------------------------------------------------------------

def test_timing_metadata_survives_api_boundary():
    service = make_service()
    out = _run(routes.submit_event(EventIngestRequest.model_validate(
        payload_gps(1000.0))))
    assert out["timing_ms"] is not None
    assert out["timing_ms"]["total_processing_ms"] is not None
    assert out["timing_ms"]["total_processing_ms"] >= 0
    engine_reported = service.engine.last_timing.total_processing_ms()
    assert out["timing_ms"]["total_processing_ms"] == pytest.approx(engine_reported)


# ---------------------------------------------------------------------------
# (J) Invalid input fails safely
# ---------------------------------------------------------------------------

def test_invalid_input_payloads_fail_safely():
    make_service()
    # unknown event type
    with pytest.raises(ValidationError):
        _run(routes.submit_event(EventIngestRequest.model_validate(
            {"event_type": "NOPE", "timestamp": 1000.0})))
    # non-positive timestamp
    with pytest.raises(ValidationError):
        _run(routes.submit_event(EventIngestRequest.model_validate(
            {"event_type": "GPS_POSITION", "timestamp": -5.0})))
    # GPS_POSITION without position.lat/lon
    with pytest.raises(ValueError):
        service = make_service()
        service.ingest_event({"event_type": "GPS_POSITION", "timestamp": 1000.0,
                              "position": {"alt": 100.0}})
    # unknown fields are rejected, nothing silently dropped
    with pytest.raises(ValidationError):
        _run(routes.submit_event(EventIngestRequest.model_validate(
            {"event_type": "GPS_POSITION", "timestamp": 1000.0, "bogus": 1})))


# ---------------------------------------------------------------------------
# (K) Existing endpoint compatibility
# ---------------------------------------------------------------------------

def test_existing_endpoints_keep_their_contracts():
    service = make_service()

    status = _run(routes.get_status())
    for key in ("is_running", "drone_id", "message_count", "alert_count",
                "flight_state", "listener_stats"):
        assert key in status

    alerts = _run(routes.get_alerts())
    assert alerts == {"alerts": [], "total": 0}

    risk = _run(routes.get_risk_score("UAV-01"))
    assert risk["drone_id"] == "UAV-01"
    assert risk["score"] == 0.0

    sim = _run(routes.run_simulation(
        routes.SimulateRequest(scenario="S00", drone_id="UAV-01")))
    assert sim["status"] == "completed"
    assert sim["scenario"] == "S00"
    assert sim["events_generated"] > 0

    scenarios = _run(routes.list_scenarios())
    assert len(scenarios["scenarios"]) == 12
    assert scenarios["scenarios"][0]["id"] == "S00"

    assert list(routes.router.routes)  # router still has registered routes


# ---------------------------------------------------------------------------
# Dual-path guard: authoritative path is REST -> IDSService -> IDSEngine
# ---------------------------------------------------------------------------

def test_authoritative_path_is_canonical_path_a():
    service = make_service()
    assert isinstance(service.engine, IDSEngine)
    # Path B engines/scoring are no longer part of the service boundary.
    assert not hasattr(service, "rule_engine")
    assert not hasattr(service, "cyber_physical")
    assert not hasattr(service, "flight_state")
    assert not hasattr(service, "risk_scores")


def test_rest_path_routes_through_canonical_components():
    import src.core.ids_service as svc_module
    service = make_service()
    # The service delegates to IDSEngine.process_event, which owns the
    # canonical components; it does not construct its own detectors.
    engine = service.engine
    assert hasattr(engine, "normalizer")
    assert hasattr(engine, "level0") and hasattr(engine, "level3")
    assert hasattr(engine, "fusion") and hasattr(engine, "alert_generator")
    # No independent rule registry: the service only references the single
    # authoritative specs.py registry (same object, not a duplicate).
    assert svc_module.RULE_SPECS is RULE_SPECS


# ---------------------------------------------------------------------------
# FIX 1 — Armed state matches last HEARTBEAT
# ---------------------------------------------------------------------------

def test_telemetry_armed_matches_last_heartbeat():
    """Verify the telemetry endpoint returns armed state from the last HEARTBEAT."""
    service = make_service()
    
    # HEARTBEAT armed=True
    hb_armed = UAVEvent(
        event_type="HEARTBEAT",
        timestamp=1000.0,
        flight_mode="AUTO",
        armed=True,
        system_id=1,
        component_id=1,
    )
    service.ingest_event(hb_armed.__dict__)
    telemetry = service.get_telemetry()
    assert telemetry["armed"] is True
    
    # Non-HEARTBEAT event (should not overwrite armed)
    gps = UAVEvent(
        event_type="GPS_POSITION",
        timestamp=1000.1,
        position={"lat": 35.0, "lon": -122.0, "alt": 100.0},
        system_id=1,
        component_id=1,
    )
    service.ingest_event(gps.__dict__)
    telemetry = service.get_telemetry()
    assert telemetry["armed"] is True, "non-HEARTBEAT must not overwrite armed"
    
    # HEARTBEAT armed=False (disarm)
    hb_disarmed = UAVEvent(
        event_type="HEARTBEAT",
        timestamp=1001.0,
        flight_mode="AUTO",
        armed=False,
        system_id=1,
        component_id=1,
    )
    service.ingest_event(hb_disarmed.__dict__)
    telemetry = service.get_telemetry()
    assert telemetry["armed"] is False
    
    # Another non-HEARTBEAT after disarm (should not overwrite)
    gps2 = UAVEvent(
        event_type="GPS_POSITION",
        timestamp=1001.1,
        position={"lat": 35.0, "lon": -122.0, "alt": 100.0},
        system_id=1,
        component_id=1,
    )
    service.ingest_event(gps2.__dict__)
    telemetry = service.get_telemetry()
    assert telemetry["armed"] is False, "non-HEARTBEAT must not overwrite armed after disarm"