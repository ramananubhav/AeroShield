"""Tests for AeroShield's redesigned platform modules:
- API Key Auth, RBAC & explicit CORS origins
- Real DVD Vulnerability Assessment scanner & finding lifecycle
- Explainable Anti-Double-Counting Risk Fusion Engine v2
- Persistent SQLite Incident Manager (Detected -> Correlated -> Investigating -> Resolved)
- Hash-chained HMAC-signed Digital Forensics Vault & tamper detection
- System config, runtime thresholds & health endpoints
"""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src.api.routes import set_service
from src.assessment.scanner import VulnerabilityAssessmentService
from src.core.db import PlatformDB
from src.core.ids_service import IDSService
from src.forensics.evidence_store import ForensicEvidenceStore
from src.fusion.risk_fusion import RiskFusionEngine
from src.incidents.manager import IncidentManager
from src.main import app
from src.models import DetectionResult
from src.security.auth import get_auth_mode, get_cors_origins


def _make_isolated_service(tmp_path: Path) -> IDSService:
    svc = IDSService()
    db = PlatformDB(tmp_path / "aeroshield_test.db")
    svc.db = db
    svc.assessment = VulnerabilityAssessmentService(db)
    svc.incidents_mgr = IncidentManager(db)
    svc.forensics = ForensicEvidenceStore(db, vault_dir=tmp_path / "vault", key_path=tmp_path / ".fkey")
    set_service(svc)
    return svc


def test_risk_fusion_v2_prevents_double_counting_and_explains():
    fusion = RiskFusionEngine({"asset_criticality": 1.0, "dedup_window_s": 10.0})
    det = DetectionResult(
        detector="L1",
        rule_id="R004",
        category="COMMUNICATION",
        confidence=0.9,
        description="Unknown sysid 99",
    )
    s1, _ = fusion.fuse([det], timestamp=100.0)
    s2, _ = fusion.fuse([det], timestamp=100.5)
    s3, _ = fusion.fuse([det], timestamp=101.0)
    # Diminishing delta on repeated burst hits (no linear double counting)
    d1 = s1
    d2 = s2 - s1
    d3 = s3 - s2
    assert d1 > d2 > d3 > 0

    exp = fusion.get_explanation()
    assert exp["formula_version"] == "2.0"
    assert exp["contributors"][0]["repeat_in_window"] == 3
    assert exp["contributors"][0]["dedup_factor"] < 0.3

    # Distinct category inside correlation window triggers correlation bonus
    det_nav = DetectionResult(
        detector="L0",
        rule_id="R001",
        category="NAVIGATION",
        confidence=0.5,
        description="Jump",
    )
    fusion.fuse([det_nav], timestamp=102.0)
    assert fusion.get_explanation()["correlation_bonus"] >= 5.0


def test_forensics_chain_hmac_readonly_and_tamper_detection(tmp_path: Path):
    db = PlatformDB(tmp_path / "forensics.db")
    store = ForensicEvidenceStore(db, vault_dir=tmp_path / "vault", key_path=tmp_path / ".fkey")

    e1 = store.record_evidence(
        artifact_type="ALERT",
        source="ids:R004",
        summary="Rogue GCS sysid",
        payload={"rule_id": "R004", "sysid": 99},
        provenance={"src_ip": "10.13.0.4", "collector": "tshark"},
        actor="ids-engine",
        actor_role="system",
    )
    e2 = store.record_evidence(
        artifact_type="SNAPSHOT",
        source="operator",
        summary="Post-alert snapshot",
        payload={"alt": 6.0, "mode": "AUTO"},
        incident_ids=["INC-001"],
        actor="alice",
        actor_role="analyst",
    )
    assert e2["prev_hash"] == e1["entry_hash"]
    assert Path(e1["file_path"]).exists()
    mode = os.stat(e1["file_path"]).st_mode & 0o777
    assert mode == 0o444

    ok = store.verify_integrity(actor="bob", actor_role="viewer")
    assert ok["verified"] is True
    assert ok["checked_count"] == 2
    assert ok["issues"] == []

    # Export JSON and JSONL bundle and check custody entry
    body, media = store.export_bundle("json", actor="alice", actor_role="analyst")
    assert "chain_of_custody" in body
    assert media == "application/json"
    actions = [r["action"] for r in store.list_custody()]
    assert "EXPORTED" in actions and "VERIFIED" in actions and "COLLECTED" in actions

    # Simulate database tampering -> verify_integrity MUST detect payload mismatch!
    with db.connect() as conn:
        conn.execute(
            "UPDATE evidence_records SET payload_json = ? WHERE evidence_id = ?",
            ('{"rule_id":"R004","sysid":1}', e1["evidence_id"]),
        )
    bad = store.verify_integrity(actor="bob", actor_role="viewer")
    assert bad["verified"] is False
    assert any(i["reason"] == "payload_sha256_mismatch" for i in bad["issues"])


def test_incident_lifecycle_persistence_and_linking(tmp_path: Path):
    db = PlatformDB(tmp_path / "inc.db")
    mgr = IncidentManager(db)
    mgr.sync_from_soc_incidents(
        [{
            "incident_id": "INC-R004",
            "drone_id": "UAV-01",
            "rule_id": "R004",
            "rule_name": "Unknown System",
            "category": "COMMUNICATION",
            "tactic": "Initial Access",
            "technique": "T1078",
            "highest_severity": "HIGH",
            "count": 3,
            "first_seen": 100.0,
            "last_seen": 105.0,
            "latest_alert_id": "ALERT-0003",
            "latest_description": "Unknown sysid 99",
            "source_ips": ["10.13.0.4"],
        }],
        risk_score=65.0,
        risk_explanation={"formula_version": "2.0", "score": 65.0},
    )
    inc = mgr.get_incident("INC-R004")
    assert inc is not None
    assert inc["status"] == "CORRELATED"

    mgr.link("INC-R004", finding_id="VA-MAV-001", evidence_id="EVD-00001", actor="alice")
    mgr.transition("INC-R004", "INVESTIGATING", analyst="alice", note="Reviewing pcap")
    mgr.transition("INC-R004", "RESOLVED", analyst="alice", resolution_summary="Lab attack verified")

    # Reload via fresh IncidentManager instance -> persists in SQLite
    reloaded = IncidentManager(db).get_incident("INC-R004")
    assert reloaded is not None
    assert reloaded["status"] == "RESOLVED"
    assert reloaded["finding_ids"] == ["VA-MAV-001"]
    assert reloaded["evidence_ids"] == ["EVD-00001"]
    assert reloaded["resolution_summary"] == "Lab attack verified"
    assert len(reloaded["timeline"]) >= 5


def test_assessment_scanner_and_api_end_to_end(tmp_path: Path, monkeypatch):
    svc = _make_isolated_service(tmp_path)
    client = TestClient(app)

    with patch("src.assessment.scanner._tcp_open", return_value=True), \
         patch("src.assessment.scanner._probe_http", return_value={"reachable": True, "status_code": 200, "auth_required": False, "title": "DVD"}):
        res = svc.assessment.run_dvd_scan(
            dvd_network={"available": True, "network_name": "simulator", "bridge_interface": "br-test", "subnet": "10.13.0.0/24", "containers": [{"name": "fc"}]},
            dvd_ports=[{"port": 5760, "proto": "TCP", "service": "MAVLink", "reachable": True}],
            capture_status={"mode": "docker-bridge"},
            recent_logs=[{"magic": "0xfd", "fields": {}}],
            probe_params=True,
            param_reader=lambda: {"reachable": True, "params": {"FENCE_ENABLE": 0.0, "ARMING_CHECK": 0.0}},
            on_evidence=lambda p: svc.forensics.record_evidence("VULN_SCAN", "scanner", "scan", p)["evidence_id"],
            actor="alice",
        )
    assert res["confirmed_count"] >= 3  # VA-MAV-001, VA-COMP-002, VA-FC-006
    assert res["evidence_id"].startswith("EVD-")

    # REST verification
    f_list = client.get("/api/assessment/findings")
    assert f_list.status_code == 200
    assert any(f["finding_id"] == "VA-MAV-001" for f in f_list.json()["findings"])

    man = client.post("/api/assessment/findings", json={
        "title": "Weak Wi-Fi Passphrase",
        "description": "Default AP passphrase in lab config",
        "severity": "MEDIUM",
        "classification": "POTENTIAL",
        "cvss_score": 5.8,
    })
    assert man.status_code == 200
    mfid = man.json()["finding"]["finding_id"]

    upd = client.patch(f"/api/assessment/findings/{mfid}", json={"verification_status": "VERIFIED", "analyst_note": "Confirmed"})
    assert upd.status_code == 200
    assert upd.json()["finding"]["verification_status"] == "VERIFIED"

    snap = client.post("/api/forensics/snapshot", json={"summary": "Manual test snap", "finding_id": mfid})
    assert snap.status_code == 200

    ver = client.post("/api/forensics/verify")
    assert ver.status_code == 200
    assert ver.json()["verified"] is True

    cfg = client.get("/api/system/config")
    assert cfg.status_code == 200
    assert "auth" in cfg.json()

    health = client.get("/api/system/health")
    assert health.status_code == 200
    assert health.json()["database"]["ok"] is True

    risk_exp = client.get("/api/risk/explain")
    assert risk_exp.status_code == 200
    assert risk_exp.json()["formula_version"] == "2.0"

    # Bad threshold rejected with 422
    bad_thr = client.patch("/api/system/thresholds", json={"max_position_speed": 9999})
    assert bad_thr.status_code == 422


def test_rbac_auth_enforcement_and_cors(tmp_path: Path, monkeypatch):
    _make_isolated_service(tmp_path)
    client = TestClient(app)

    monkeypatch.setenv("AEROSHIELD_AUTH_MODE", "enforced")
    monkeypatch.setenv("AEROSHIELD_VIEWER_KEY", "view-secret-1")
    monkeypatch.setenv("AEROSHIELD_ANALYST_KEY", "analyst-secret-2")
    monkeypatch.setenv("AEROSHIELD_ADMIN_KEY", "admin-secret-3")
    monkeypatch.setenv("AEROSHIELD_CORS_ORIGINS", "http://localhost:5001")

    assert get_auth_mode() == "enforced"
    assert get_cors_origins() == ["http://localhost:5001"]

    # Missing key -> 401
    assert client.get("/api/assessment/findings").status_code == 401
    # Invalid key -> 401
    assert client.get("/api/assessment/findings", headers={"X-API-Key": "wrong"}).status_code == 401
    # Viewer can read findings and verify forensics, cannot run scan or patch thresholds
    assert client.get("/api/assessment/findings", headers={"X-API-Key": "view-secret-1"}).status_code == 200
    assert client.post("/api/forensics/verify", headers={"X-API-Key": "view-secret-1"}).status_code == 200
    assert client.post("/api/assessment/scan", headers={"X-API-Key": "view-secret-1"}).status_code == 403
    assert client.patch("/api/system/thresholds", json={"max_velocity": 30}, headers={"X-API-Key": "analyst-secret-2"}).status_code == 403
    # Analyst can create finding; Admin can patch thresholds
    assert client.post("/api/assessment/findings", json={"title": "Auth Test", "description": "Testing RBAC"}, headers={"X-API-Key": "analyst-secret-2"}).status_code == 200
    # Wait: use isolated runtime override target check
    with patch("src.api.platform_routes._RUNTIME_OVERRIDES_PATH", tmp_path / "overrides.json"):
        adm = client.patch("/api/system/thresholds", json={"alert_threshold": 20.0}, headers={"Authorization": "Bearer admin-secret-3"})
        assert adm.status_code == 200
        assert adm.json()["applied"]["alert_threshold"] == 20.0
