"""Research-grade platform tests: MITRE ATT&CK ICS, Posture Score, Evaluation & PDF reports."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from src.api.routes import set_service
from src.assessment.posture import compute_security_posture
from src.assessment.scanner import VulnerabilityAssessmentService
from src.core.db import PlatformDB
from src.core.ids_service import IDSService
from src.evaluation.evaluator import run_controlled_evaluation
from src.forensics.evidence_store import ForensicEvidenceStore
from src.incidents.manager import IncidentManager
from src.main import app
from src.reports.pdf_report import build_incident_pdf, build_security_assessment_pdf
from src.security.mitre_ics import get_mitre_for_finding, get_mitre_for_rule


def test_mitre_ics_mappings_are_justified_and_not_forced():
    r006 = get_mitre_for_rule("R006")
    assert r006["mapped"] is True and r006["technique_id"] == "T0858"
    r007 = get_mitre_for_rule("R007")
    assert r007["mapped"] is False and r007["technique_id"] is None
    assert "ambiguity" in r007["justification"].lower() or "fault" in r007["justification"].lower()
    va = get_mitre_for_finding("VA-MAV-001")
    assert va["mapped"] is True and va["technique_id"] == "T0830"
    va_info = get_mitre_for_finding("VA-NET-008")
    assert va_info["mapped"] is False


def test_security_posture_reflects_vulns_ports_config_and_readiness():
    poor = compute_security_posture(
        findings=[
            {"finding_id": "VA-MAV-001", "severity": "HIGH", "classification": "CONFIRMED", "verification_status": "OPEN"},
            {"finding_id": "VA-FC-006", "severity": "HIGH", "classification": "CONFIRMED", "verification_status": "OPEN", "evidence": {"params": {"FENCE_ENABLE": 0.0, "ARMING_CHECK": 0.0}}},
        ],
        ports=[{"port": 5760, "reachable": True}, {"port": 5762, "reachable": True}, {"port": 3000, "reachable": True}],
        capture_running=False,
        auth_mode="optional",
        forensics_verified=False,
        eval_f1=0.5,
    )
    strong = compute_security_posture(
        findings=[],
        ports=[],
        capture_running=True,
        auth_mode="enforced",
        forensics_verified=True,
        eval_f1=0.94,
    )
    assert strong["score"] > poor["score"] + 40
    assert strong["grade"] == "A"
    assert len(poor["pillars"]) == 4


def test_controlled_evaluation_catches_all_25_attack_variants():
    report = run_controlled_evaluation()
    cs = report["controlled_synthetic"]
    assert cs["attack_cases_total"] == 25
    assert cs["tp"] == 25
    assert cs["fn"] == 0
    assert cs["recall"] == 1.0
    assert cs["f1_score"] >= 0.94
    assert report["live_dvd_benign_baseline"]["measured"] is False


def test_pdf_reports_and_endpoints(tmp_path: Path):
    svc = IDSService()
    db = PlatformDB(tmp_path / "r.db")
    svc.db = db
    svc.assessment = VulnerabilityAssessmentService(db)
    svc.incidents_mgr = IncidentManager(db)
    svc.forensics = ForensicEvidenceStore(db, vault_dir=tmp_path / "v", key_path=tmp_path / ".k")
    set_service(svc)
    client = TestClient(app)

    svc.assessment.create_finding({
        "finding_id": "VA-MAV-001",
        "title": "Unsigned MAVLink",
        "description": "Cleartext MAVLink endpoints exposed.",
        "severity": "HIGH",
        "classification": "CONFIRMED",
        "cvss_score": 8.8,
    })
    ev = svc.forensics.record_evidence("ALERT", "ids:R004", "Test alert", {"rule_id": "R004"})
    svc.incidents_mgr.sync_from_soc_incidents([{
        "incident_id": "INC-TEST-1",
        "drone_id": "UAV-01",
        "rule_id": "R004",
        "rule_name": "Unknown System",
        "category": "COMMUNICATION",
        "highest_severity": "HIGH",
        "count": 2,
        "first_seen": 100.0,
        "last_seen": 102.0,
        "source_ips": ["10.13.0.4"],
    }], risk_score=70.0)
    svc.incidents_mgr.link("INC-TEST-1", finding_id="VA-MAV-001", evidence_id=ev["evidence_id"])

    raw_pdf = build_security_assessment_pdf(
        posture=compute_security_posture([], [], True, "enforced", True, 0.94),
        findings=svc.assessment.list_findings(),
        incidents=svc.incidents_mgr.list_incidents(),
        risk_explanation=svc.engine.fusion.get_explanation(),
        forensics_verify=svc.forensics.verify_integrity(),
    )
    assert raw_pdf.startswith(b"%PDF-1.4") and b"%%EOF" in raw_pdf[-32:]

    r_assess = client.get("/api/reports/security-assessment.pdf")
    assert r_assess.status_code == 200 and r_assess.headers["content-type"] == "application/pdf"
    assert r_assess.content.startswith(b"%PDF-1.4")

    r_inc = client.get("/api/reports/incident/INC-TEST-1.pdf")
    assert r_inc.status_code == 200 and r_inc.content.startswith(b"%PDF-1.4")

    r_pos = client.get("/api/posture")
    assert r_pos.status_code == 200 and "pillars" in r_pos.json()["posture"]

    r_mitre = client.get("/api/mitre/ics")
    assert r_mitre.status_code == 200 and r_mitre.json()["rules"]["R007"]["mapped"] is False
    assert build_incident_pdf(
        svc.incidents_mgr.get_incident("INC-TEST-1"), [], [], svc.forensics.verify_integrity()
    ).startswith(b"%PDF-1.4")


def test_posture_retains_last_verification_past_50_collected_rows(tmp_path: Path):
    svc = IDSService()
    db = PlatformDB(tmp_path / "posture.db")
    svc.db = db
    svc.assessment = VulnerabilityAssessmentService(db)
    svc.incidents_mgr = IncidentManager(db)
    svc.forensics = ForensicEvidenceStore(db, vault_dir=tmp_path / "v", key_path=tmp_path / ".k")
    set_service(svc)

    svc.forensics.record_evidence("ALERT", "ids:R007", "Low battery", {"rule_id": "R007"})
    assert svc.forensics.verify_integrity()["verified"] is True
    for i in range(60):
        svc.forensics.record_evidence("ALERT", "ids:R007", "Low battery", {"rule_id": "R007", "seq": i})

    last = svc.forensics.get_last_verification()
    assert last is not None and last["action"] == "VERIFIED"

    client = TestClient(app)
    pillars = client.get("/api/posture").json()["posture"]["pillars"]
    readiness = next(p for p in pillars if "Detection & Forensics" in p["name"])
    assert "forensics=verified" in readiness["detail"]


def test_r007_emits_single_specific_reason_code():
    from src.detection.specs import DetectorEvaluation
    from src.detectors.level0.sanity import SanityDetector
    from src.models import UAVEvent, UAVState

    det = SanityDetector()
    st_low = UAVState()
    st_low.last_battery = {"voltage": 6.2, "current": 1.0, "remaining": 20}
    res_low = det.check(UAVEvent(drone_id="UAV-01", event_type="BATTERY"), st_low)
    r007_low = [DetectorEvaluation.from_result(r) for r in res_low if r.rule_id == "R007"]
    assert len(r007_low) == 1 and r007_low[0].reason_codes == ("BATT_UNDER_10",)

    st_high = UAVState()
    st_high.last_battery = {"voltage": 18.5, "current": 1.0, "remaining": 100}
    res_high = det.check(UAVEvent(drone_id="UAV-01", event_type="BATTERY"), st_high)
    r007_high = [DetectorEvaluation.from_result(r) for r in res_high if r.rule_id == "R007"]
    assert len(r007_high) == 1 and r007_high[0].reason_codes == ("BATT_OVER_16",)


def test_effective_flight_phase_returns_idle_when_disarmed_confirmed(tmp_path: Path):
    from src.flight.lifecycle_manager import FlightLifecycleManager
    from src.models import UAVEvent

    svc = IDSService()
    svc.db = PlatformDB(tmp_path / "phase.db")
    svc.flight_lifecycle = FlightLifecycleManager(svc.db, drone_id="UAV-01")
    svc.engine.level3.flight_state.update_from_mode("STABILIZE")
    assert svc.engine.level3.get_flight_phase() == "CRUISE"
    svc.flight_lifecycle.on_event(
        UAVEvent(drone_id="UAV-01", event_type="HEARTBEAT", flight_mode="STABILIZE", armed=False, component_id=1),
        {"flight_mode": "STABILIZE", "armed": False},
    )
    assert svc.get_status()["flight_state"] == "IDLE"
    assert svc.get_mission_state()["flight_phase"] == "IDLE"
