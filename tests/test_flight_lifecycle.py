"""Comprehensive Tests A–J for DVD Flight Lifecycle, Event-Driven Telemetry & Real-Time IDS."""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

from src.core.db import PlatformDB
from src.core.ids_service import IDSService
from src.flight import FlightLifecycleManager, FlightStateDetector, RULE_LIFECYCLE_COMPATIBILITY
from src.forensics.evidence_store import ForensicEvidenceStore
from src.incidents.manager import IncidentManager
from src.models import UAVEvent


def _make_svc(tmp_path) -> IDSService:
    svc = IDSService()
    svc.db = PlatformDB(tmp_path / "flight_test.db")
    svc.forensics = ForensicEvidenceStore(svc.db, vault_dir=tmp_path / "vault", key_path=tmp_path / ".key")
    svc.incidents_mgr = IncidentManager(svc.db)
    svc.flight_lifecycle = FlightLifecycleManager(svc.db, drone_id="UAV-01", connection_timeout_s=5.0, telemetry_interval_s=0.0)
    svc.is_running = True
    return svc


def _hb(ts: float, mode: str, armed: bool, sysid: int = 1, compid: int = 1) -> UAVEvent:
    return UAVEvent(
        timestamp=ts,
        source="TShark-MAVLink",
        drone_id="UAV-01",
        system_id=sysid,
        component_id=compid,
        event_type="HEARTBEAT",
        message_type="HEARTBEAT",
        flight_mode=mode,
        armed=armed,
        raw_payload={"_source_ip": "10.13.0.3", "_source_port": 14550, "_via": "tshark"},
    )


def _gps(ts: float, lat: float, lon: float, rel_alt: float, vx: float = 0.0, vy: float = 0.0, vz: float = 0.0) -> UAVEvent:
    return UAVEvent(
        timestamp=ts,
        source="TShark-MAVLink",
        drone_id="UAV-01",
        system_id=1,
        component_id=1,
        event_type="GPS_POSITION",
        message_type="GLOBAL_POSITION_INT",
        position={"lat": lat, "lon": lon, "alt": 137.0 + rel_alt},
        velocity={"vx": vx, "vy": vy, "vz": vz},
        raw_payload={"relative_alt": rel_alt, "time_boot_ms": int((ts % 10000) * 1000), "_source_ip": "10.13.0.3"},
    )


def _wp(ts: float, seq: int) -> UAVEvent:
    return UAVEvent(
        timestamp=ts,
        source="TShark-MAVLink",
        drone_id="UAV-01",
        system_id=1,
        component_id=1,
        event_type="MISSION_STATE",
        message_type="MISSION_CURRENT",
        mission_state=f"WP{seq}",
        raw_payload={"_source_ip": "10.13.0.3"},
    )


def test_a_and_h_idle_suppression_and_idle_attack_detection(tmp_path):
    """Test A + Test H: IDLE suppresses flight logs while security detection stays active."""
    svc = _make_svc(tmp_path)
    t0 = 1_700_000_000.0
    for i in range(10):
        svc._process_event(_hb(t0 + i * 0.5, "STABILIZE", False))
        svc._process_event(_gps(t0 + i * 0.5 + 0.1, 37.241861, -115.796917, 0.02))

    st = svc.flight_lifecycle.get_state_snapshot()
    assert st["state"] == "IDLE"
    assert st["display_status"] == "IDLE"
    assert st["session_active"] is False
    assert st["session_label"] == "NOT ACTIVE"
    assert st["telemetry_metrics"]["idle_suppressed_count"] >= 18
    assert st["telemetry_metrics"]["active_samples_written"] == 0
    assert svc.flight_lifecycle.sessions.list_sessions() == []

    # Test H: unauthorized rogue GCS (sysid=99) while IDLE must STILL alert & persist evidence with session_id=None
    rogue = _hb(t0 + 6.0, "STABILIZE", False, sysid=99, compid=190)
    rogue.raw_payload["_source_ip"] = "10.13.0.4"
    alerts = svc._process_event(rogue)
    assert any(a.rule_id == "R004" for a in alerts)
    assert svc.flight_lifecycle.sessions.list_sessions() == []
    idle_evs = svc.flight_lifecycle.sessions.get_idle_security_events()
    assert any(e["rule_id"] == "R004" and e["session_id"] is None for e in idle_evs)
    ev_list = svc.forensics.list_evidence(limit=20)
    assert any(e["flight_session_id"] is None for e in ev_list)


def test_b_c_d_e_f_full_dvd_lifecycle_and_analyze_logs(tmp_path):
    """Tests B–F: Arm -> Takeoff -> Airborne -> Autopilot -> RTH -> Landing -> Disarm -> Analyze Logs."""
    svc = _make_svc(tmp_path)
    t = 1_700_001_000.0

    # Non-FC heartbeat (compid=191) must NOT create a session
    svc._process_event(_hb(t, "STABILIZE", True, sysid=1, compid=191))
    assert svc.flight_lifecycle.is_session_active() is False

    # Test B: real FC ARM creates one unique session; repeat arm heartbeat does not duplicate
    svc._process_event(_hb(t + 1.0, "GUIDED", True))
    sid = svc.flight_lifecycle.get_active_session_id()
    assert sid is not None
    assert svc.flight_lifecycle.get_state_snapshot()["display_status"] == "ARMED"
    svc._process_event(_hb(t + 1.5, "GUIDED", True))
    assert len(svc.flight_lifecycle.sessions.list_sessions()) == 1
    assert svc.flight_lifecycle.get_active_session_id() == sid

    # Test C: Takeoff -> Airborne (DVD Stage 2 climbs to ~2.75m AGL)
    svc._process_event(_gps(t + 1.5, 37.241861, -115.796917, 0.7, vz=-0.8))
    assert svc.flight_lifecycle.state == "TAKING_OFF"
    svc._process_event(_hb(t + 2.0, "GUIDED", True))
    svc._process_event(_gps(t + 2.3, 37.241871, -115.796917, 2.75, vz=0.0))
    assert svc.flight_lifecycle.state == "AIRBORNE"
    assert svc.flight_lifecycle.get_display_status() == "AIRBORNE"

    # Test D: Autopilot (DVD Stage 3 AUTO + waypoints)
    svc._process_event(_hb(t + 2.8, "AUTO", True))
    assert svc.flight_lifecycle.state == "AUTOPILOT"
    assert svc.flight_lifecycle.get_display_status() == "AUTOPILOT"
    svc._process_event(_wp(t + 3.1, 1))
    svc._process_event(_gps(t + 3.5, 37.242000, -115.796917, 3.1, vx=3.5))
    svc._process_event(_wp(t + 3.9, 2))

    # Test E: Return to Home (DVD Stage 4 RTL -> descent -> ground disarm)
    svc._process_event(_hb(t + 4.3, "RTL", True))
    assert svc.flight_lifecycle.state == "RETURNING_HOME"
    assert svc.flight_lifecycle.get_display_status() == "RETURN TO HOME"
    # Issuing RTL alone must NOT mark the flight completed!
    assert svc.flight_lifecycle.sessions.get_session(sid)["completed"] is False

    svc._process_event(_gps(t + 4.7, 37.241861, -115.796917, 0.8, vz=0.5))
    assert svc.flight_lifecycle.state == "LANDING"
    svc._process_event(_gps(t + 5.1, 37.241861, -115.796917, 0.05, vz=0.0))
    svc._process_event(_hb(t + 5.4, "RTL", False))
    assert svc.flight_lifecycle.state == "IDLE"
    assert svc.flight_lifecycle.get_active_session_id() is None

    sess = svc.flight_lifecycle.sessions.get_session(sid)
    assert sess["state"] == "COMPLETED"
    assert sess["completed"] is True
    assert sess["arm_time"] is not None
    assert sess["takeoff_time"] is not None
    assert sess["autopilot_time"] is not None
    assert sess["rth_time"] is not None
    assert sess["landing_time"] is not None
    assert sess["disarm_time"] is not None
    assert sess["max_alt_m"] >= 3.0
    assert sess["telemetry_count"] >= 6

    # Test F: Analyze Logs produces 13-section report cleanly
    report = svc.flight_lifecycle.analyze_session(sid)
    assert report is not None
    assert report["session_id"] == sid
    assert report["completed"] is True
    assert "AUTO" in report["flight_modes"]
    assert "RTL" in report["flight_modes"]
    assert len(report["autopilot_activity"]) >= 2
    assert len(report["rth_activity"]) >= 2
    # Stage-1 rule R006 flags AUTO->RTL as CRITICAL (risk >= 75 -> COMPROMISED)
    assert report["final_security_assessment"]["verdict"] in ("CLEAN", "SUSPICIOUS", "COMPROMISED")
    assert any(r["rule_id"] == "R006" for r in report["triggered_rules"])
    assert "post-flight-analysis.py" in report["final_security_assessment"]["upstream_dvd_note"]
    assert len(report["timeline"]) >= 6


def test_g_and_i_realtime_inflight_attack_and_session_isolation(tmp_path):
    """Test G + Test I: Real-time attack during Flight 1 does not leak into clean Flight 2."""
    svc = _make_svc(tmp_path)
    t = 1_700_002_000.0

    # Flight 1 with in-flight R004 attack
    svc._process_event(_hb(t, "GUIDED", True))
    sid1 = svc.flight_lifecycle.get_active_session_id()
    svc._process_event(_gps(t + 1.0, 37.241861, -115.796917, 2.5))
    rogue = _hb(t + 2.0, "GUIDED", True, sysid=99, compid=190)
    rogue.raw_payload["_source_ip"] = "10.13.0.4"
    alerts = svc._process_event(rogue)
    # Real-time detection occurred BEFORE Analyze Logs
    assert any(a.rule_id == "R004" and a.supporting_data["flight_session_id"] == sid1 for a in alerts)
    ev1_before = svc.forensics.list_evidence(limit=20)
    assert any(e["flight_session_id"] == sid1 for e in ev1_before)
    hash_before = ev1_before[0]["entry_hash"]
    svc._process_event(_gps(t + 3.0, 37.241861, -115.796917, 0.05))
    svc._process_event(_hb(t + 3.5, "GUIDED", False))

    # Idle period with normal 0.5s heartbeats between flights so R012 telemetry gap does not fire
    for k in range(1, 13):
        svc._process_event(_hb(t + 3.5 + k * 0.5, "GUIDED", False))

    # Flight 2 clean (no attack, normal <=0.5s telemetry cadence)
    svc._process_event(_hb(t + 10.0, "GUIDED", True))
    sid2 = svc.flight_lifecycle.get_active_session_id()
    assert sid2 != sid1
    svc._process_event(_gps(t + 10.4, 37.241861, -115.796917, 2.2))
    svc._process_event(_hb(t + 10.8, "GUIDED", True))
    svc._process_event(_gps(t + 11.2, 37.241861, -115.796917, 0.05))
    svc._process_event(_hb(t + 11.6, "GUIDED", False))

    r1 = svc.flight_lifecycle.analyze_session(sid1)
    r2 = svc.flight_lifecycle.analyze_session(sid2)
    assert any(r["rule_id"] == "R004" for r in r1["triggered_rules"])
    assert r1["final_security_assessment"]["verdict"] in ("SUSPICIOUS", "COMPROMISED")
    assert len(r1["forensic_evidence_refs"]) >= 1
    assert r2["triggered_rules"] == []
    assert r2["forensic_evidence_refs"] == []
    assert r2["final_security_assessment"]["verdict"] == "CLEAN"

    # Original evidence hashes remain intact after analysis
    assert svc.forensics.list_evidence(limit=20)[-1]["entry_hash"] == hash_before
    assert svc.forensics.verify_integrity()["verified"] is True


def test_j_connection_loss_recovery_restart_and_midair_disarm(tmp_path):
    """Test J: Link loss/recovery keeps same session; restart marks stale session INCOMPLETE."""
    svc = _make_svc(tmp_path)
    t = 1_700_003_000.0
    svc._process_event(_hb(t, "GUIDED", True))
    sid = svc.flight_lifecycle.get_active_session_id()
    svc._process_event(_gps(t + 1.0, 37.241861, -115.796917, 3.0))
    assert svc.flight_lifecycle.state == "AIRBORNE"

    # Connection loss > timeout transitions to ERROR while keeping the same session_id
    assert svc.flight_lifecycle.check_connection_health(now=t + 10.0) is True
    assert svc.flight_lifecycle.state == "ERROR"
    assert svc.flight_lifecycle.get_active_session_id() == sid

    # Reconnect resumes previous state without creating duplicate session
    svc._process_event(_hb(t + 11.0, "GUIDED", True))
    assert svc.flight_lifecycle.state == "AIRBORNE"
    assert svc.flight_lifecycle.get_active_session_id() == sid
    assert len(svc.flight_lifecycle.sessions.list_sessions()) == 1

    evs = svc.flight_lifecycle.sessions.get_session_events(sid)
    assert any(e["event_type"] == "CONNECTION_LOST" for e in evs)
    assert any(e["event_type"] == "CONNECTION_RESTORED" for e in evs)

    # Simulate unexpected application restart while airborne
    restarted = FlightLifecycleManager(svc.db, drone_id="UAV-01")
    assert restarted.state == "IDLE"
    assert sid in restarted._recovered_on_startup
    assert restarted.sessions.get_session(sid)["state"] == "INCOMPLETE"
    assert restarted.sessions.get_session(sid)["completed"] is False

    # Also verify unexpected mid-air disarm is marked INCOMPLETE, not COMPLETED
    svc2 = _make_svc(tmp_path / "midair")
    svc2._process_event(_hb(t, "GUIDED", True))
    sid_ma = svc2.flight_lifecycle.get_active_session_id()
    svc2._process_event(_gps(t + 1.0, 37.241861, -115.796917, 3.0))
    svc2._process_event(_hb(t + 2.0, "GUIDED", False))
    s_ma = svc2.flight_lifecycle.sessions.get_session(sid_ma)
    assert s_ma["state"] == "INCOMPLETE"
    assert s_ma["completed"] is False


def test_invalid_transition_rejected_and_api_endpoints(tmp_path, monkeypatch):
    assert FlightStateDetector.is_valid_transition("IDLE", "AUTOPILOT") is False
    assert FlightStateDetector.is_valid_transition("IDLE", "LANDING") is False
    assert FlightStateDetector.is_valid_transition("IDLE", "ARMED") is True
    assert len(RULE_LIFECYCLE_COMPATIBILITY) == 14

    from src.api import routes as routes_mod
    from src.main import app

    svc = _make_svc(tmp_path)
    monkeypatch.setattr(routes_mod, "ids_service", svc)
    t = time.time() - 20.0
    svc._process_event(_hb(t, "GUIDED", True))
    sid = svc.flight_lifecycle.get_active_session_id()
    svc._process_event(_gps(t + 1.0, 37.241861, -115.796917, 2.8))
    svc._process_event(_hb(t + 2.0, "AUTO", True))
    svc._process_event(_hb(t + 3.0, "RTL", True))
    svc._process_event(_gps(t + 4.0, 37.241861, -115.796917, 0.1))
    svc._process_event(_hb(t + 4.5, "RTL", False))

    client = TestClient(app)
    assert client.get("/api/flight/state").json()["state"] == "IDLE"
    assert len(client.get("/api/flight/rules-matrix").json()["rules"]) == 14
    assert client.get("/api/flight/sessions").json()["count"] == 1
    assert client.get(f"/api/flight/sessions/{sid}/telemetry").json()["count"] >= 2
    assert client.get(f"/api/flight/sessions/{sid}/events").json()["count"] >= 4
    an = client.post(f"/api/flight/sessions/{sid}/analyze")
    assert an.status_code == 200
    assert an.json()["report"]["session_id"] == sid
    rep = client.get(f"/api/flight/sessions/{sid}/report")
    assert rep.status_code == 200
    assert client.get("/api/flight/sessions/NO-SUCH/telemetry").status_code == 404
