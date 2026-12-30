"""FastAPI routes for AeroShield's redesigned SOC platform subsystems.

Exposes:
  - ``/api/auth/whoami`` — current caller role & auth mode (zero secret leakage)
  - ``/api/risk/explain`` — auditable RiskFusionEngine v2 breakdown
  - ``/api/assessment/*`` — real DVD vulnerability assessment scanner & findings
  - ``/api/incidents/*`` — persistent SQLite incident lifecycle management
  - ``/api/forensics/*`` — hash-chained evidence vault, verification & custody
  - ``/api/system/*`` — sanitized config, runtime threshold tuning & full health
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field

from src.security.auth import Principal, get_auth_status, require_role

platform_router = APIRouter()

_RUNTIME_OVERRIDES_PATH = Path("runs/runtime_overrides.json")


def _svc():
    from src.api.routes import ids_service

    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    return ids_service


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    probe_params: bool = True


class FindingCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=5, max_length=4000)
    affected_component: str = "DVD UAV Lab"
    severity: str = "MEDIUM"
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: Optional[str] = None
    classification: str = "POTENTIAL"
    potential_impact: str = "See description."
    recommended_mitigation: str = "Apply defense-in-depth controls."
    evidence: Dict[str, Any] = Field(default_factory=dict)
    finding_id: Optional[str] = None


class FindingUpdateRequest(BaseModel):
    verification_status: Optional[str] = None
    analyst_note: Optional[str] = None
    evidence_id: Optional[str] = None


class IncidentTransitionRequest(BaseModel):
    status: str
    note: str = ""
    resolution_summary: str = ""


class IncidentLinkRequest(BaseModel):
    finding_id: Optional[str] = None
    evidence_id: Optional[str] = None


class SnapshotRequest(BaseModel):
    summary: str = "Operator live telemetry & alert snapshot"
    artifact_type: str = "SNAPSHOT"
    incident_id: Optional[str] = None
    finding_id: Optional[str] = None
    include_pcap_meta: bool = True


class ThresholdPatchRequest(BaseModel):
    max_position_speed: Optional[float] = Field(default=None, ge=1.0, le=200.0)
    max_velocity: Optional[float] = Field(default=None, ge=1.0, le=200.0)
    max_climb_rate: Optional[float] = Field(default=None, ge=1.0, le=100.0)
    max_message_rate: Optional[int] = Field(default=None, ge=10, le=10000)
    telemetry_gap_threshold: Optional[float] = Field(default=None, ge=0.2, le=60.0)
    asset_criticality: Optional[float] = Field(default=None, ge=0.2, le=2.0)
    alert_threshold: Optional[float] = Field(default=None, ge=1.0, le=100.0)


# ---------------------------------------------------------------------------
# Auth & Risk Explainability
# ---------------------------------------------------------------------------

@platform_router.get("/api/auth/whoami")
async def auth_whoami(principal: Principal = Depends(require_role("viewer"))):
    return {
        "actor": principal.actor,
        "role": principal.role,
        "authenticated": principal.authenticated,
        "auth": get_auth_status(),
    }


@platform_router.get("/api/risk/explain")
async def risk_explain(principal: Principal = Depends(require_role("viewer"))):
    svc = _svc()
    return svc.engine.fusion.get_explanation()


# ---------------------------------------------------------------------------
# Vulnerability Assessment
# ---------------------------------------------------------------------------

@platform_router.get("/api/assessment/findings")
async def list_assessment_findings(
    severity: str = "ALL",
    classification: str = "ALL",
    status: str = "ALL",
    q: str = "",
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    findings = svc.assessment.list_findings(
        severity=severity, classification=classification, status=status, q=q
    )
    from src.security.mitre_ics import get_mitre_for_finding
    enriched = [{**f, "mitre_ics": get_mitre_for_finding(f["finding_id"])} for f in findings]
    return {
        "findings": enriched,
        "summary": svc.assessment.get_summary(),
        "runs": svc.assessment.list_runs(limit=10),
    }


@platform_router.post("/api/assessment/scan")
async def run_assessment_scan(
    req: ScanRequest = ScanRequest(),
    principal: Principal = Depends(require_role("analyst")),
):
    svc = _svc()
    dvd_status = await asyncio.to_thread(svc.get_dvd_status)
    cap_status = svc.get_capture_status()
    recent_logs = svc.get_realtime_logs(limit=150)["logs"]

    def _save_scan_evidence(scan_payload: dict) -> str:
        rec = svc.forensics.record_evidence(
            artifact_type="VULN_SCAN",
            source="aeroshield-assessment-scanner",
            summary=f"DVD vulnerability assessment {scan_payload['run_id']} ({scan_payload['findings_count']} findings)",
            payload=scan_payload,
            provenance={
                "collector": "VulnerabilityAssessmentService",
                "actor": principal.actor,
                "network": (dvd_status.get("dvd_network") or {}).get("network_name", "simulator"),
            },
            actor=principal.actor,
            actor_role=principal.role,
        )
        return rec["evidence_id"]

    res = await asyncio.to_thread(
        svc.assessment.run_dvd_scan,
        dvd_status.get("dvd_network"),
        dvd_status.get("ports"),
        cap_status,
        recent_logs,
        req.probe_params,
        None,
        _save_scan_evidence,
        principal.actor,
    )
    return res


@platform_router.post("/api/assessment/findings")
async def create_assessment_finding(
    req: FindingCreateRequest,
    principal: Principal = Depends(require_role("analyst")),
):
    svc = _svc()
    try:
        finding = svc.assessment.create_finding(req.model_dump(), actor=principal.actor)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    ev = svc.forensics.record_evidence(
        artifact_type="VULN_SCAN",
        source="manual-assessment",
        summary=f"Manual finding {finding['finding_id']}: {finding['title']}",
        payload=finding,
        provenance={"actor": principal.actor, "role": principal.role},
        finding_ids=[finding["finding_id"]],
        actor=principal.actor,
        actor_role=principal.role,
    )
    updated = svc.assessment.update_finding(finding["finding_id"], evidence_id=ev["evidence_id"])
    return {"finding": updated, "evidence_id": ev["evidence_id"]}


@platform_router.patch("/api/assessment/findings/{finding_id}")
async def update_assessment_finding(
    finding_id: str,
    req: FindingUpdateRequest,
    principal: Principal = Depends(require_role("analyst")),
):
    svc = _svc()
    try:
        updated = svc.assessment.update_finding(
            finding_id,
            verification_status=req.verification_status,
            analyst_note=req.analyst_note,
            evidence_id=req.evidence_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if not updated:
        raise HTTPException(status_code=404, detail=f"Finding not found: {finding_id}")
    if req.evidence_id:
        svc.forensics.link_reference(
            req.evidence_id, finding_id=finding_id,
            actor=principal.actor, actor_role=principal.role,
        )
    return {"finding": updated, "summary": svc.assessment.get_summary()}


@platform_router.get("/api/assessment/history")
async def assessment_history(
    limit: int = 20,
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    return {"runs": svc.assessment.list_runs(limit=limit)}


# ---------------------------------------------------------------------------
# Persistent Incident Management
# ---------------------------------------------------------------------------

def _sync_incidents_now(svc) -> None:
    exp = svc.engine.fusion.get_explanation()
    soc_res = svc.get_soc_incidents()
    soc_incs = soc_res.get("incidents", []) if isinstance(soc_res, dict) else list(soc_res or [])
    svc.incidents_mgr.sync_from_soc_incidents(
        soc_incs,
        risk_score=float(exp.get("score") or 0.0),
        risk_explanation=exp,
    )


@platform_router.get("/api/incidents")
async def list_platform_incidents(
    status: str = "ALL",
    severity: str = "ALL",
    q: str = "",
    limit: int = 200,
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    _sync_incidents_now(svc)
    items = svc.incidents_mgr.list_incidents(status=status, severity=severity, q=q, limit=limit)
    return {
        "incidents": items,
        "counts": svc.incidents_mgr.summary_counts(),
    }


@platform_router.get("/api/incidents/{incident_id}")
async def get_platform_incident(
    incident_id: str,
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    _sync_incidents_now(svc)
    inc = svc.incidents_mgr.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")
    linked_findings = [
        f for fid in inc["finding_ids"] if (f := svc.assessment.get_finding(fid)) is not None
    ]
    linked_evidence = [
        e for eid in inc["evidence_ids"] if (e := svc.forensics.get_evidence(eid)) is not None
    ]
    if not linked_evidence and hasattr(svc, "_query_evidence_for_chain"):
        linked_evidence = svc._query_evidence_for_chain(
            rule_ids=list(inc.get("rule_ids") or [inc.get("primary_rule_id", "")]),
            incident_id=incident_id,
            limit=25,
        )
    from src.security.mitre_ics import get_mitre_for_rule
    mitre = get_mitre_for_rule(inc.get("primary_rule_id", ""))
    correlation_chain = [
        {"stage": "Network Observation", "status": "ok" if inc.get("source_ips") else "pending", "detail": f"Sources: {', '.join(inc.get('source_ips') or []) or 'unattributed'}"},
        {"stage": "Rule Detection", "status": "ok", "detail": f"{inc.get('primary_rule_id')} ({inc.get('alert_count', 0)} hit(s))" + (f" · MITRE {mitre['technique_id']}" if mitre.get("mapped") else "")},
        {"stage": "Risk Assessment", "status": "ok", "detail": f"Score {inc.get('risk_score', 0):.1f}/100 ({inc.get('highest_severity')})"},
        {"stage": "Incident Management", "status": "ok", "detail": f"{inc['incident_id']} [{inc['status']}]"},
        {"stage": "Forensic Evidence", "status": "ok" if linked_evidence else "pending", "detail": f"{len(linked_evidence)} linked SHA-256 record(s)"},
    ]
    return {
        "incident": inc,
        "mitre_ics": mitre,
        "correlation_chain": correlation_chain,
        "linked_findings": linked_findings,
        "linked_evidence": linked_evidence,
    }


@platform_router.post("/api/incidents/{incident_id}/transition")
async def transition_platform_incident(
    incident_id: str,
    req: IncidentTransitionRequest,
    principal: Principal = Depends(require_role("analyst")),
):
    svc = _svc()
    _sync_incidents_now(svc)
    try:
        updated = svc.incidents_mgr.transition(
            incident_id,
            status=req.status,
            analyst=principal.actor,
            note=req.note,
            resolution_summary=req.resolution_summary,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if not updated:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")
    # Also mirror status to in-memory alert_triage when applicable
    legacy_status = "OPEN" if updated["status"] in ("DETECTED", "CORRELATED") else updated["status"]
    for aid in updated.get("alert_ids", []):
        try:
            svc.triage_alert(aid, legacy_status, analyst=principal.actor, note=req.note)
        except Exception:
            pass
    svc._alert_version += 1
    svc._state_version += 1
    return {"incident": updated, "counts": svc.incidents_mgr.summary_counts()}


@platform_router.post("/api/incidents/{incident_id}/link")
async def link_incident_artifact(
    incident_id: str,
    req: IncidentLinkRequest,
    principal: Principal = Depends(require_role("analyst")),
):
    svc = _svc()
    _sync_incidents_now(svc)
    if not req.finding_id and not req.evidence_id:
        raise HTTPException(status_code=422, detail="Provide finding_id and/or evidence_id")
    updated = svc.incidents_mgr.link(
        incident_id,
        finding_id=req.finding_id,
        evidence_id=req.evidence_id,
        actor=principal.actor,
    )
    if not updated:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")
    if req.evidence_id:
        svc.forensics.link_reference(
            req.evidence_id, incident_id=incident_id, finding_id=req.finding_id,
            actor=principal.actor, actor_role=principal.role,
        )
    return {"incident": updated}


# ---------------------------------------------------------------------------
# Digital Forensics Vault
# ---------------------------------------------------------------------------

@platform_router.get("/api/forensics/evidence")
async def list_forensic_evidence(
    artifact_type: str = "ALL",
    incident_id: Optional[str] = None,
    finding_id: Optional[str] = None,
    q: str = "",
    limit: int = 200,
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    items = svc.forensics.list_evidence(
        artifact_type=artifact_type,
        incident_id=incident_id,
        finding_id=finding_id,
        q=q,
        limit=limit,
    )
    return {
        "evidence": items,
        "count": len(items),
        "custody_recent": svc.forensics.list_custody(limit=50),
    }


@platform_router.post("/api/forensics/snapshot")
async def capture_forensic_snapshot(
    req: SnapshotRequest = SnapshotRequest(),
    principal: Principal = Depends(require_role("analyst")),
):
    svc = _svc()
    cap = svc.get_capture_status()
    telem = svc.get_telemetry()
    alerts = svc.get_alerts(limit=25)
    logs = svc.get_realtime_logs(limit=40)["logs"]
    risk = svc.engine.fusion.get_explanation()
    payload = {
        "telemetry": telem,
        "risk": risk,
        "capture_status": {
            "mode": cap.get("mode"),
            "bridge_interface": cap.get("bridge_interface"),
            "packets_captured": cap.get("packets_captured"),
            "frames_dissected": cap.get("frames_dissected"),
        },
        "recent_alerts": alerts,
        "recent_logs": logs,
    }
    rec = svc.forensics.record_evidence(
        artifact_type=req.artifact_type,
        source=cap.get("active_source") or "aeroshield-live",
        summary=req.summary,
        payload=payload,
        provenance={
            "collector": "AeroShield-ForensicsVault",
            "actor": principal.actor,
            "src_ip": telem.get("last_source_ip"),
            "src_host": telem.get("last_source_host"),
            "capture_mode": cap.get("mode"),
            "drone_id": "UAV-01",
        },
        finding_ids=[req.finding_id] if req.finding_id else [],
        incident_ids=[req.incident_id] if req.incident_id else [],
        actor=principal.actor,
        actor_role=principal.role,
    )
    if req.incident_id:
        svc.incidents_mgr.link(req.incident_id, evidence_id=rec["evidence_id"], actor=principal.actor)
    if req.finding_id:
        svc.assessment.update_finding(req.finding_id, evidence_id=rec["evidence_id"])
    return {"evidence": rec}


@platform_router.post("/api/forensics/verify")
async def verify_forensics_integrity(
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    return svc.forensics.verify_integrity(actor=principal.actor, actor_role=principal.role)


@platform_router.get("/api/forensics/custody")
async def list_custody_log(
    evidence_id: Optional[str] = None,
    limit: int = 200,
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    return {"custody": svc.forensics.list_custody(evidence_id=evidence_id, limit=limit)}


@platform_router.get("/api/forensics/export")
async def export_forensics_bundle(
    format: str = "json",
    principal: Principal = Depends(require_role("analyst")),
):
    svc = _svc()
    body, media = svc.forensics.export_bundle(fmt=format, actor=principal.actor, actor_role=principal.role)
    ext = "jsonl" if format.lower() == "jsonl" else "json"
    return Response(
        content=body,
        media_type=media,
        headers={"Content-Disposition": f"attachment; filename=aeroshield-forensics-bundle.{ext}"},
    )


# ---------------------------------------------------------------------------
# System Configuration & Comprehensive Health
# ---------------------------------------------------------------------------

@platform_router.get("/api/system/config")
async def get_system_config(principal: Principal = Depends(require_role("viewer"))):
    from src.config import config as cfg
    svc = _svc()
    dvd_status = await asyncio.to_thread(svc.get_dvd_status)
    return {
        "system": {
            "name": cfg.system_name,
            "version": cfg.system_version,
            "drone_id": cfg.drone_id,
            "api_port": 5001,
        },
        "auth": get_auth_status(),
        "dvd": {
            "simulator_url": dvd_status.get("simulator_url"),
            "companion_url": dvd_status.get("companion_url"),
            "network": dvd_status.get("dvd_network"),
            "ports_online": sum(1 for p in dvd_status.get("ports", []) if p.get("reachable")),
            "ports_total": len(dvd_status.get("ports", [])),
        },
        "monitoring": svc.get_capture_status(),
        "detection_thresholds": {
            "max_position_speed": svc.engine.level0.max_position_speed,
            "max_velocity": svc.engine.level0.max_velocity,
            "max_climb_rate": svc.engine.level0.max_climb_rate,
            "max_message_rate": svc.engine.level1.max_message_rate,
            "telemetry_gap_threshold": svc.engine.level1.telemetry_gap_threshold,
            "known_system_ids": list(svc.engine.level1.known_system_ids),
            "known_component_ids": list(svc.engine.level1.known_component_ids),
        },
        "risk_model": svc.engine.fusion.get_explanation()["parameters"],
        "logging": {
            "alert_log": cfg.alerting.get("log_file", "runs/alerts.jsonl"),
            "evidence_dir": cfg.alerting.get("evidence_dir", "runs/evidence"),
            "sqlite_db": str(svc.db.db_path),
            "forensics_vault": str(svc.forensics.vault_dir),
        },
    }


@platform_router.patch("/api/system/thresholds")
async def update_runtime_thresholds(
    req: ThresholdPatchRequest,
    principal: Principal = Depends(require_role("admin")),
):
    """Apply validated runtime threshold overrides (never mutates frozen config/default.yaml)."""
    svc = _svc()
    applied: Dict[str, Any] = {}
    if req.max_position_speed is not None:
        svc.engine.level0.max_position_speed = float(req.max_position_speed)
        applied["max_position_speed"] = float(req.max_position_speed)
    if req.max_velocity is not None:
        svc.engine.level0.max_velocity = float(req.max_velocity)
        applied["max_velocity"] = float(req.max_velocity)
    if req.max_climb_rate is not None:
        svc.engine.level0.max_climb_rate = float(req.max_climb_rate)
        applied["max_climb_rate"] = float(req.max_climb_rate)
    if req.max_message_rate is not None:
        svc.engine.level1.max_message_rate = int(req.max_message_rate)
        applied["max_message_rate"] = int(req.max_message_rate)
    if req.telemetry_gap_threshold is not None:
        svc.engine.level1.telemetry_gap_threshold = float(req.telemetry_gap_threshold)
        applied["telemetry_gap_threshold"] = float(req.telemetry_gap_threshold)
    if req.asset_criticality is not None:
        svc.engine.fusion.asset_criticality = float(req.asset_criticality)
        applied["asset_criticality"] = float(req.asset_criticality)
    if req.alert_threshold is not None:
        svc.engine.fusion.alert_threshold = float(req.alert_threshold)
        applied["alert_threshold"] = float(req.alert_threshold)

    if applied:
        _RUNTIME_OVERRIDES_PATH.parent.mkdir(parents=True, exist_ok=True)
        existing: Dict[str, Any] = {}
        if _RUNTIME_OVERRIDES_PATH.exists():
            try:
                existing = json.loads(_RUNTIME_OVERRIDES_PATH.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                existing = {}
        existing.update(applied)
        _RUNTIME_OVERRIDES_PATH.write_text(json.dumps(existing, indent=2), encoding="utf-8")

    return {"applied": applied, "note": "Runtime override saved to runs/runtime_overrides.json (config/default.yaml unchanged)."}


@platform_router.get("/api/system/health")
async def get_system_health():
    svc = _svc()
    dvd_status = await asyncio.to_thread(svc.get_dvd_status)
    cap = svc.get_capture_status()
    db_health = svc.db.health()
    telem = svc.get_telemetry()
    import time
    hb_age = (time.time() - float(telem["last_heartbeat_time"])) if telem.get("last_heartbeat_time") else None
    return {
        "status": "healthy" if db_health.get("ok") else "degraded",
        "api": {"ok": True, "port": 5001},
        "database": db_health,
        "capture": {
            "running": bool(cap.get("is_running")),
            "mode": cap.get("mode"),
            "bridge_interface": cap.get("bridge_interface"),
            "dissect_rate_pps": cap.get("dissect_rate_pps", 0.0),
        },
        "dvd": {
            "network_available": bool((dvd_status.get("dvd_network") or {}).get("available")),
            "ports_online": sum(1 for p in dvd_status.get("ports", []) if p.get("reachable")),
            "ports_total": len(dvd_status.get("ports", [])),
        },
        "uav_link": {
            "connected": hb_age is not None and hb_age < 5.0,
            "heartbeat_age_s": round(hb_age, 2) if hb_age is not None else None,
            "flight_mode": telem.get("flight_mode"),
            "armed": bool(telem.get("armed", False)),
        },
        "auth": get_auth_status(),
    }


# ---------------------------------------------------------------------------
# Research-Grade: MITRE ATT&CK (ICS), Security Posture, Evaluation & PDFs
# ---------------------------------------------------------------------------

@platform_router.get("/api/mitre/ics")
async def get_mitre_ics_catalog(principal: Principal = Depends(require_role("viewer"))):
    from src.security.mitre_ics import get_mitre_catalog
    return get_mitre_catalog()


@platform_router.get("/api/posture")
async def get_security_posture(principal: Principal = Depends(require_role("viewer"))):
    from src.assessment.posture import compute_security_posture
    from src.evaluation.evaluator import load_latest_evaluation
    svc = _svc()
    dvd_status = await asyncio.to_thread(svc.get_dvd_status)
    cap = svc.get_capture_status()
    findings = svc.assessment.list_findings()
    eval_data = load_latest_evaluation()
    eval_f1 = ((eval_data or {}).get("controlled_synthetic") or {}).get("f1_score")
    last_ver = svc.forensics.get_last_verification()
    ver_ok = (last_ver["action"] == "VERIFIED") if last_ver else None
    posture = compute_security_posture(
        findings=findings,
        ports=dvd_status.get("ports") or [],
        capture_running=bool(cap.get("is_running")),
        auth_mode=get_auth_status()["mode"],
        forensics_verified=ver_ok,
        eval_f1=eval_f1,
    )
    return {
        "posture": posture,
        "topology": {
            "network": dvd_status.get("dvd_network"),
            "ports": dvd_status.get("ports") or [],
            "capture": {"running": bool(cap.get("is_running")), "mode": cap.get("mode"), "bridge": cap.get("bridge_interface"), "pps": cap.get("dissect_rate_pps", 0.0)},
        },
    }


@platform_router.get("/api/evaluation/latest")
async def get_latest_evaluation(principal: Principal = Depends(require_role("viewer"))):
    from src.evaluation.evaluator import load_latest_evaluation
    data = load_latest_evaluation()
    if data is None:
        return {"available": False, "report": None}
    return {"available": True, "report": data}


@platform_router.post("/api/evaluation/run")
async def run_evaluation_now(principal: Principal = Depends(require_role("analyst"))):
    from src.evaluation.evaluator import load_latest_evaluation, run_controlled_evaluation, save_evaluation_report
    prev = load_latest_evaluation() or {}
    live_baseline = prev.get("live_dvd_benign_baseline")
    report = await asyncio.to_thread(run_controlled_evaluation, live_baseline)
    save_evaluation_report(report)
    return {"available": True, "report": report}


@platform_router.get("/api/reports/security-assessment.pdf")
async def download_security_assessment_pdf(principal: Principal = Depends(require_role("viewer"))):
    from src.assessment.posture import compute_security_posture
    from src.evaluation.evaluator import load_latest_evaluation
    from src.reports.pdf_report import build_security_assessment_pdf
    svc = _svc()
    _sync_incidents_now(svc)
    dvd_status = await asyncio.to_thread(svc.get_dvd_status)
    cap = svc.get_capture_status()
    findings = svc.assessment.list_findings()
    incidents = svc.incidents_mgr.list_incidents(limit=50)
    risk = svc.engine.fusion.get_explanation()
    verify = svc.forensics.verify_integrity(actor=principal.actor, actor_role=principal.role)
    eval_data = load_latest_evaluation()
    eval_f1 = ((eval_data or {}).get("controlled_synthetic") or {}).get("f1_score")
    posture = compute_security_posture(
        findings=findings,
        ports=dvd_status.get("ports") or [],
        capture_running=bool(cap.get("is_running")),
        auth_mode=get_auth_status()["mode"],
        forensics_verified=verify["verified"],
        eval_f1=eval_f1,
    )
    pdf_bytes = build_security_assessment_pdf(
        posture=posture,
        findings=findings,
        incidents=incidents,
        risk_explanation=risk,
        forensics_verify=verify,
        evaluation=eval_data,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=aeroshield-security-assessment.pdf"},
    )


@platform_router.get("/api/reports/incident/{incident_id}.pdf")
async def download_incident_pdf(
    incident_id: str,
    principal: Principal = Depends(require_role("viewer")),
):
    from src.reports.pdf_report import build_incident_pdf
    svc = _svc()
    _sync_incidents_now(svc)
    inc = svc.incidents_mgr.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")
    linked_findings = [f for fid in inc["finding_ids"] if (f := svc.assessment.get_finding(fid)) is not None]
    linked_evidence = [e for eid in inc["evidence_ids"] if (e := svc.forensics.get_evidence(eid)) is not None]
    verify = svc.forensics.verify_integrity(actor=principal.actor, actor_role=principal.role)
    pdf_bytes = build_incident_pdf(inc, linked_findings, linked_evidence, verify)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=aeroshield-{incident_id}.pdf"},
    )


@platform_router.get("/api/reports/incident/{incident_id}/bundle.zip")
async def download_incident_bundle_zip(
    incident_id: str,
    principal: Principal = Depends(require_role("analyst")),
):
    """Export a self-contained verifiable Forensic Case Bundle (.zip) with SHA-256 manifest."""
    import hashlib
    import io as _io
    import json as _json
    import zipfile
    from src.reports.pdf_report import build_incident_pdf

    svc = _svc()
    _sync_incidents_now(svc)
    inc = svc.incidents_mgr.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident not found: {incident_id}")

    linked_findings = [f for fid in inc["finding_ids"] if (f := svc.assessment.get_finding(fid)) is not None]
    linked_evidence = [e for eid in inc["evidence_ids"] if (e := svc.forensics.get_evidence(eid)) is not None]
    if not linked_evidence and hasattr(svc, "_query_evidence_for_chain"):
        linked_evidence = svc._query_evidence_for_chain(
            rule_ids=list(inc.get("rule_ids") or [inc.get("primary_rule_id", "")]),
            incident_id=incident_id,
            limit=200,
        )
    verify = svc.forensics.verify_integrity(actor=principal.actor, actor_role=principal.role)
    pdf_bytes = build_incident_pdf(inc, linked_findings, linked_evidence, verify)
    pcap_bytes = b""
    try:
        pcap_bytes = svc.build_forensic_pcap(incident_id=incident_id, source="live", limit=300)
    except Exception:
        pcap_bytes = b""

    ev_ids = {e.get("evidence_id") for e in linked_evidence if e.get("evidence_id")}
    custody_rows = [
        c for c in svc.forensics.list_custody(limit=500)
        if not c.get("evidence_id") or c.get("evidence_id") in ev_ids
    ]

    readme = (
        f"AeroShield Forensic Case Bundle — {incident_id}\n"
        "================================================\n\n"
        "Contents:\n"
        "  - incident.json        Incident record, risk explanation, triage notes & timeline\n"
        "  - evidence.jsonl       Linked SHA-256/HMAC evidence chain records\n"
        "  - custody_log.jsonl    Relevant chain-of-custody audit log entries\n"
        "  - incident_report.pdf  Formatted PDF 1.4 investigation report\n"
        "  - packets.pcap         Windowed MAVLink packet capture (if available)\n"
        "  - manifest.sha256      SHA-256 digest of every file above\n\n"
        "Verification:\n"
        "  sha256sum -c manifest.sha256\n\n"
        "Trust Boundary Notice:\n"
        "  SHA-256 digests + local HMAC-SHA256 signing verify internal consistency against accidental\n"
        "  modification. They do NOT protect against an adversary controlling both SQLite and the local\n"
        "  HMAC key. Store AEROSHIELD_FORENSICS_HMAC_KEY in KMS/HSM for legal non-repudiation.\n"
    ).encode("utf-8")

    files: dict[str, bytes] = {
        "incident.json": _json.dumps(
            {"incident": inc, "findings": linked_findings, "integrity": verify},
            indent=2,
            default=str,
        ).encode("utf-8"),
        "evidence.jsonl": "\n".join(_json.dumps(e, sort_keys=True, default=str) for e in linked_evidence).encode("utf-8"),
        "custody_log.jsonl": "\n".join(_json.dumps(c, sort_keys=True, default=str) for c in custody_rows).encode("utf-8"),
        "incident_report.pdf": pdf_bytes,
        "README.txt": readme,
    }
    if pcap_bytes:
        files["packets.pcap"] = pcap_bytes

    manifest_lines = [
        f"{hashlib.sha256(data).hexdigest()}  {name}"
        for name, data in sorted(files.items())
    ]
    files["manifest.sha256"] = ("\n".join(manifest_lines) + "\n").encode("utf-8")

    buf = _io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(files.items()):
            zf.writestr(name, data)

    # Record bundle export in custody log
    try:
        with svc.db.connect() as conn:
            svc.forensics._append_custody(
                conn,
                None,
                "EXPORTED",
                principal.actor,
                principal.role,
                f"Exported forensic case bundle {incident_id}.zip ({len(linked_evidence)} evidence rows, {len(files)} files).",
            )
    except Exception:
        pass

    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename=aeroshield-{incident_id}-bundle.zip"},
    )


# ---------------------------------------------------------------------------
# Event-Driven Flight Lifecycle & Post-Flight Log Analysis
# ---------------------------------------------------------------------------

@platform_router.get("/api/flight/state")
async def get_flight_state(principal: Principal = Depends(require_role("viewer"))):
    svc = _svc()
    return svc.flight_lifecycle.get_state_snapshot(svc.telemetry)


@platform_router.get("/api/flight/rules-matrix")
async def get_flight_rules_matrix(principal: Principal = Depends(require_role("viewer"))):
    svc = _svc()
    return {"rules": svc.flight_lifecycle.get_rule_compatibility_matrix()}


@platform_router.get("/api/flight/idle-alerts")
async def get_idle_security_alerts(
    limit: int = 100,
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    items = svc.flight_lifecycle.sessions.get_idle_security_events(limit=limit)
    return {"events": items, "count": len(items)}


@platform_router.get("/api/flight/sessions")
async def list_flight_sessions(
    limit: int = 50,
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    sessions = svc.flight_lifecycle.sessions.list_sessions(limit=limit)
    return {
        "sessions": sessions,
        "count": len(sessions),
        "active_session_id": svc.flight_lifecycle.get_active_session_id(),
    }


@platform_router.get("/api/flight/sessions/{session_id}")
async def get_flight_session_detail(
    session_id: str,
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    sess = svc.flight_lifecycle.sessions.get_session(session_id)
    if not sess:
        raise HTTPException(status_code=404, detail=f"Flight session not found: {session_id}")
    report = svc.flight_lifecycle.sessions.get_latest_analysis_report(session_id)
    return {"session": sess, "latest_report": report}


@platform_router.get("/api/flight/sessions/{session_id}/telemetry")
async def get_flight_session_telemetry(
    session_id: str,
    limit: int = 1000,
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    sess = svc.flight_lifecycle.sessions.get_session(session_id)
    if not sess:
        raise HTTPException(status_code=404, detail=f"Flight session not found: {session_id}")
    samples = svc.flight_lifecycle.sessions.get_session_telemetry(session_id, limit=limit)
    return {"session_id": session_id, "samples": samples, "count": len(samples)}


@platform_router.get("/api/flight/sessions/{session_id}/events")
async def get_flight_session_events(
    session_id: str,
    limit: int = 500,
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    sess = svc.flight_lifecycle.sessions.get_session(session_id)
    if not sess:
        raise HTTPException(status_code=404, detail=f"Flight session not found: {session_id}")
    events = svc.flight_lifecycle.sessions.get_session_events(session_id, limit=limit)
    return {"session_id": session_id, "events": events, "count": len(events)}


@platform_router.post("/api/flight/sessions/{session_id}/analyze")
async def analyze_flight_session(
    session_id: str,
    principal: Principal = Depends(require_role("analyst")),
):
    svc = _svc()
    _sync_incidents_now(svc)
    report = await asyncio.to_thread(svc.flight_lifecycle.analyze_session, session_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Flight session not found: {session_id}")
    return {"report": report}


@platform_router.get("/api/flight/sessions/{session_id}/report")
async def get_flight_session_report(
    session_id: str,
    principal: Principal = Depends(require_role("viewer")),
):
    svc = _svc()
    sess = svc.flight_lifecycle.sessions.get_session(session_id)
    if not sess:
        raise HTTPException(status_code=404, detail=f"Flight session not found: {session_id}")
    report = svc.flight_lifecycle.sessions.get_latest_analysis_report(session_id)
    if not report:
        return {"report": None, "status": "not_generated"}
    return {"report": report}
