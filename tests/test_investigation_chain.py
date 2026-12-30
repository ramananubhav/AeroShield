"""Tests for unified investigation chain, persisted trigger_event snapshots, kill-chain campaigns, forensic zip bundles, and eval percentiles."""

import hashlib
import io
import time
import zipfile

from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api import platform_routes, routes
from src.assessment.scanner import VulnerabilityAssessmentService
from src.core.db import PlatformDB
from src.core.ids_service import IDSService
from src.evaluation.evaluator import run_controlled_evaluation
from src.flight import FlightLifecycleManager
from src.forensics.evidence_store import ForensicEvidenceStore
from src.incidents.manager import IncidentManager


def _make_isolated_svc(tmp_path):
    db_path = tmp_path / "test_chain.db"
    test_db = PlatformDB(db_path)
    svc = IDSService()
    svc.db = test_db
    svc.assessment = VulnerabilityAssessmentService(test_db)
    svc.incidents_mgr = IncidentManager(test_db)
    svc.forensics = ForensicEvidenceStore(test_db, vault_dir=tmp_path / "vault", key_path=tmp_path / ".key")
    svc.flight_lifecycle = FlightLifecycleManager(test_db, drone_id="UAV-01")
    svc.is_running = True
    svc.auto_forensics_on_live = True
    return svc


def test_investigation_chain_campaigns_bundle_and_restart_fidelity(tmp_path):
    svc = _make_isolated_svc(tmp_path)
    routes.set_service(svc)

    app = FastAPI()
    app.include_router(routes.router)
    app.include_router(platform_routes.platform_router)
    client = TestClient(app)

    now = time.time()
    ev1 = client.post(
        "/api/ids/event",
        json={
            "event_type": "GPS_POSITION",
            "message_type": "GLOBAL_POSITION_INT",
            "timestamp": now,
            "source": "udp:10.13.0.5:57294",
            "system_id": 1,
            "component_id": 1,
            "flight_mode": "GUIDED",
            "armed": True,
            "position": {"lat": 37.2420, "lon": -115.7967, "alt": 10.0},
            "velocity": {"vx": 1.0, "vy": 0.0, "vz": 0.0},
        },
    )
    assert ev1.status_code == 200

    ev2 = client.post(
        "/api/ids/event",
        json={
            "event_type": "GPS_POSITION",
            "message_type": "GLOBAL_POSITION_INT",
            "timestamp": now + 1.0,
            "source": "udp:10.13.0.5:57294",
            "system_id": 1,
            "component_id": 1,
            "flight_mode": "GUIDED",
            "armed": True,
            "position": {"lat": 37.2550, "lon": -115.7967, "alt": 12.0},
            "velocity": {"vx": 42.0, "vy": 0.0, "vz": 0.0},
        },
    )
    assert ev2.status_code == 200

    incs = client.get("/api/ids/soc/incidents").json()["incidents"]
    assert len(incs) >= 1
    first_inc = incs[0]
    assert first_inc["evidence_count"] >= 1
    assert first_inc["lifecycle_status"] in ("DETECTED", "CORRELATED")

    # Query the unified investigation chain endpoint for that incident
    chain_r = client.get(f"/api/ids/investigation/chain?incident_id={first_inc['incident_id']}")
    assert chain_r.status_code == 200
    chain = chain_r.json()
    assert len(chain["timeline_buckets"]) == 24
    assert chain["selected_incident"]["incident_id"] == first_inc["incident_id"]
    assert len(chain["alerts"]) >= 1
    assert len(chain["evidence"]) >= 1
    assert chain["evidence"][0]["hmac_present"] is True
    assert first_inc["incident_id"] in chain["evidence"][0]["incident_ids"]
    assert len(chain["correlation_chain"]) == 5
    ev_stage = next(s for s in chain["correlation_chain"] if s["stage"] == "Forensic Evidence")
    assert ev_stage["status"] == "ok"
    assert ev_stage["count"] >= 1

    # Sync to SQLite and verify kill-chain campaigns & bundle.zip export
    svc.incidents_mgr.sync_from_soc_incidents(incs, risk_score=63.5)
    camp_r = client.get("/api/ids/investigation/campaigns")
    assert camp_r.status_code == 200
    assert len(camp_r.json()["campaigns"]) >= 1

    zip_r = client.get(f"/api/reports/incident/{first_inc['incident_id']}/bundle.zip")
    assert zip_r.status_code == 200
    assert zip_r.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(zip_r.content)) as zf:
        names = set(zf.namelist())
        assert {"incident.json", "evidence.jsonl", "custody_log.jsonl", "incident_report.pdf", "manifest.sha256", "README.txt"}.issubset(names)
        manifest = zf.read("manifest.sha256").decode("utf-8").strip().splitlines()
        for line in manifest:
            digest, fname = line.split("  ", 1)
            assert hashlib.sha256(zf.read(fname)).hexdigest() == digest

    custody = svc.forensics.list_custody(limit=20)
    assert any(c["action"] == "EXPORTED" and first_inc["incident_id"] in c["detail"] for c in custody)

    # Verify fresh restarted IDSService preserves trigger_event cyber-physical fields
    svc_restarted = _make_isolated_svc(tmp_path)
    routes.set_service(svc_restarted)
    hist_chain = client.get("/api/ids/investigation/chain").json()
    assert len(hist_chain["incidents"]) == 0
    assert len(hist_chain["persisted_incidents"]) >= 1
    p_first = hist_chain["persisted_incidents"][0]
    p_detail = client.get(f"/api/ids/investigation/chain?incident_id={p_first['incident_id']}").json()
    assert p_detail["selected_incident"]["incident_id"] == p_first["incident_id"]
    assert len(p_detail["alerts"]) >= 1
    trig = p_detail["alerts"][0]["trigger_event"]
    assert trig["flight_mode"] == "GUIDED"
    assert trig["armed"] is True
    assert trig["position"] is not None
    assert p_detail["correlation_chain"][3]["count"] == 1


def test_evaluator_reports_latency_percentiles():
    report = run_controlled_evaluation()
    cs = report["controlled_synthetic"]
    assert cs["latency_p50_ms"] is not None
    assert cs["latency_p95_ms"] is not None
    assert cs["latency_p99_ms"] is not None
    assert cs["latency_p50_ms"] <= cs["latency_p95_ms"] <= cs["latency_p99_ms"]
