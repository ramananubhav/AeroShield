# ============================================
# FILE: src/api/routes.py
# DESCRIPTION: REST API routes
# ============================================

import asyncio
from fastapi import APIRouter, Depends, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from typing import List, Optional
from pydantic import BaseModel, ValidationError

from src.api.schemas import EventIngestRequest
from src.core.aswasth_gcs import compute_mission_metrics, export_geofences_geojson, validate_dto, validate_mission
from src.security.auth import Principal, require_role

router = APIRouter()


class StartRequest(BaseModel):
    connection_string: str
    drone_id: str = "UAV-01"
    restart: bool = False


class StopRequest(BaseModel):
    drone_id: str = "UAV-01"


class SimulateRequest(BaseModel):
    scenario: str
    drone_id: str = "UAV-01"


class TriageRequest(BaseModel):
    status: str
    analyst: str = "soc-analyst"
    note: str = ""


# Global state (would be a proper service in production)
ids_service = None


def set_service(service):
    """Set the IDS service."""
    global ids_service
    ids_service = service


@router.post("/api/ids/start")
async def start_monitoring(request: StartRequest):
    """Start monitoring a drone."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    result = ids_service.start_monitoring(request.connection_string, request.drone_id, restart=request.restart)
    return {"status": "started", "drone_id": request.drone_id, **result}


@router.post("/api/ids/switch_source")
async def switch_source(request: StartRequest):
    """Switch live MAVLink monitoring to a new sensor connection string."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    result = ids_service.start_monitoring(request.connection_string, request.drone_id, restart=True)
    return {"status": "switched", "drone_id": request.drone_id, **result}


@router.post("/api/ids/stop")
async def stop_monitoring(request: StopRequest):
    """Stop monitoring a drone."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    result = ids_service.stop_monitoring(request.drone_id)
    return {"status": "stopped", "drone_id": request.drone_id, **result}


@router.get("/api/ids/status")
async def get_status(drone_id: str = "UAV-01"):
    """Get monitoring status."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    return ids_service.get_status(drone_id)


@router.get("/api/ids/alerts")
async def get_alerts(drone_id: Optional[str] = None, limit: int = 100):
    """Get alerts."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    alerts = ids_service.get_alerts(drone_id, limit)
    return {"alerts": alerts, "total": len(alerts)}


@router.get("/api/ids/telemetry")
async def get_telemetry():
    """Get current vehicle telemetry snapshot."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    return ids_service.get_telemetry()


@router.get("/api/ids/capture/status")
async def get_capture_status():
    """Return live TShark capture and independent DVD bridge network discovery status."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return await asyncio.to_thread(ids_service.get_capture_status)


@router.post("/api/ids/capture/start")
async def start_capture(prefer_bridge: bool = True, drone_id: str = "UAV-01",
                        principal: Principal = Depends(require_role("analyst"))):
    """Start live Wireshark/TShark wire capture monitoring independent DVD traffic."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return await asyncio.to_thread(ids_service.start_tshark_capture, drone_id, prefer_bridge)


@router.post("/api/ids/capture/stop")
async def stop_capture(principal: Principal = Depends(require_role("analyst"))):
    """Stop live Wireshark/TShark wire capture."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return await asyncio.to_thread(ids_service.stop_tshark_capture)


@router.get("/api/ids/telemetry/logs")
async def get_telemetry_logs(
    limit: int = 120,
    msg_type: Optional[str] = None,
    src_ip: Optional[str] = None,
    alerts_only: bool = False,
    since_seq: int = 0,
):
    """Get bounded stream of real-time decoded MAVLink & TShark packet logs."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return ids_service.get_realtime_logs(
        limit=limit,
        msg_type=msg_type,
        src_ip=src_ip,
        alerts_only=alerts_only,
        since_seq=since_seq,
    )


@router.get("/api/ids/telemetry/logs/export")
async def export_telemetry_logs(
    fmt: str = "jsonl",
    msg_type: Optional[str] = None,
    src_ip: Optional[str] = None,
    alerts_only: bool = False,
):
    """Export real-time decoded MAVLink & TShark packet logs in JSONL or CSV."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    payload, media = ids_service.export_realtime_logs(
        fmt=fmt,
        msg_type=msg_type,
        src_ip=src_ip,
        alerts_only=alerts_only,
    )
    ext = "csv" if "csv" in media else "jsonl"
    return Response(
        content=payload,
        media_type=media,
        headers={"Content-Disposition": f"attachment; filename=aeroshield-telemetry-logs.{ext}"},
    )


@router.get("/api/ids/events")
async def get_events(limit: int = 50):
    """Get recent events (newest first)."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    events = ids_service.get_events(limit)
    return {"events": events, "total": len(events)}


@router.get("/api/ids/risk_score/{drone_id}")
async def get_risk_score(drone_id: str):
    """Get risk score for a drone."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    return ids_service.get_risk_score(drone_id)


@router.post("/api/ids/simulate")
async def run_simulation(request: SimulateRequest):
    """Run a simulation scenario."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    result = await asyncio.to_thread(ids_service.run_simulation, request.scenario, request.drone_id)
    return {"status": "completed", "scenario": request.scenario, **result}


@router.post("/api/ids/replay")
async def replay_scenario(request: SimulateRequest):
    """Run a synthetic scenario replay in an isolated engine without resetting live monitoring."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    result = await asyncio.to_thread(ids_service.replay_scenario, request.scenario, request.drone_id)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return {"status": "completed", **result}


@router.get("/api/ids/benchmark")
async def get_benchmark_results():
    """Return offline Benchmark V3/V2 accuracy, FPR, latency, and throughput metrics."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return await asyncio.to_thread(ids_service.get_benchmark_results)


@router.post("/api/ids/event")
async def submit_event(request: EventIngestRequest, raw_request: Request = None):
    """Submit one telemetry event for canonical (Path A) detection.

    Returns the canonical detection output: alerts (rule_id, category,
    severity, confidence, reason codes, supporting features) and Path A
    timing metadata.
    """
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    try:
        payload = request.model_dump(exclude_unset=True)
        if raw_request is not None and raw_request.client and raw_request.client.host:
            raw_inner = dict(payload.get("raw_payload") or {})
            raw_inner.setdefault("_source_ip", raw_request.client.host)
            raw_inner.setdefault("_source_port", raw_request.client.port or 0)
            payload["raw_payload"] = raw_inner
        return ids_service.ingest_event(payload)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/api/ids/scenarios")
async def list_scenarios():
    """List available scenarios."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    scenarios = ids_service.list_scenarios()
    return {"scenarios": scenarios}


@router.get("/api/ids/mission")
async def get_mission_state():
    """Get current mission state."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    return ids_service.get_mission_state()


@router.get("/api/ids/rules")
async def get_rules_status():
    """Get status for all detection rules."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    return ids_service.get_rules_status()


@router.get("/api/ids/threats")
async def get_active_threats():
    """Get active threats (unacknowledged alerts)."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    return ids_service.get_active_threats()


@router.post("/api/ids/acknowledge/{alert_id}")
async def acknowledge_alert(alert_id: str):
    """Acknowledge an alert by ID."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    
    result = ids_service.acknowledge_alert(alert_id)
    if result["status"] == "not_found":
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    return result


@router.get("/api/ids/soc/summary")
async def get_soc_summary(drone_id: str = "UAV-01"):
    """Get SOC-level posture summary, incident counts, and breakdowns."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return ids_service.get_soc_summary(drone_id)


@router.get("/api/ids/soc/incidents")
async def get_soc_incidents(status: Optional[str] = None, severity: Optional[str] = None):
    """Get correlated SOC incidents grouped by rule and drone."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return ids_service.get_soc_incidents(status=status, severity=severity)


@router.get("/api/ids/soc/incidents/{incident_id}")
async def get_soc_incident_forensics(
    incident_id: str,
    arkime_query: str = "",
    display_filter: str = "",
    log_source: str = "live",
    limit: int = 60,
):
    """Return full forensic drilldown for an active incident: rule, triggered events, and Arkime-filtered tshark logs."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    effective_query = arkime_query or display_filter
    result = await asyncio.to_thread(
        ids_service.get_incident_forensics,
        incident_id,
        effective_query,
        log_source,
        limit,
    )
    if result is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return result


@router.get("/api/ids/forensics/tshark")
async def query_tshark_logs(
    arkime_query: str = "",
    display_filter: str = "",
    source_ip: Optional[str] = None,
    incident_id: Optional[str] = None,
    source: str = "live",
    limit: int = 80,
):
    """Inspect live drone MAVLink traffic or .tlog via Arkime search expression + tshark."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    effective_query = arkime_query or display_filter
    return await asyncio.to_thread(
        ids_service.query_tshark_logs,
        effective_query,
        source_ip,
        incident_id,
        source,
        limit,
    )


@router.get("/api/ids/forensics/pcap")
async def download_forensic_pcap(
    source_ip: Optional[str] = None,
    incident_id: Optional[str] = None,
    source: str = "live",
    limit: int = 300,
):
    """Download captured drone MAVLink packets as a Wireshark-ready .pcap file."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    data = await asyncio.to_thread(
        ids_service.build_forensic_pcap,
        source_ip,
        incident_id,
        source,
        limit,
    )
    suffix = incident_id or source_ip or source or "live"
    return Response(
        content=data,
        media_type="application/vnd.tcpdump.pcap",
        headers={"Content-Disposition": f"attachment; filename=aeroshield-{suffix}.pcap"},
    )


@router.get("/api/ids/forensics/wireshark-plugin")
async def download_wireshark_lua_plugin():
    """Download the MAVLink 2.0 Wireshark Lua dissector (mavlink_2_common.lua)."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    lua_path = await asyncio.to_thread(ids_service.get_lua_dissector_path)
    if not lua_path.exists():
        raise HTTPException(status_code=404, detail="MAVLink Wireshark Lua dissector unavailable")
    return Response(
        content=lua_path.read_bytes(),
        media_type="text/x-lua",
        headers={"Content-Disposition": "attachment; filename=mavlink_2_common.lua"},
    )


@router.post("/api/ids/soc/triage/{alert_id}")
async def triage_alert(alert_id: str, request: TriageRequest,
                       principal: Principal = Depends(require_role("analyst"))):
    """Update SOC triage status and analyst note for an alert."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    result = ids_service.triage_alert(
        alert_id=alert_id,
        status=request.status,
        analyst=request.analyst,
        note=request.note,
    )
    if result["status"] == "not_found":
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    if result["status"] == "invalid_status":
        raise HTTPException(status_code=422, detail=f"Invalid triage status. Valid: {result['valid']}")
    return result


@router.get("/api/ids/soc/sources")
async def get_soc_sources():
    """Get observed MAVLink packet source IPs, ports, and attacker classifications."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return ids_service.get_source_ips()


@router.get("/api/ids/soc/export")
async def export_soc_report(fmt: str = "json"):
    """Export SOC incidents and alerts as JSON or CSV."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    body, media_type = ids_service.export_soc_report(fmt=fmt)
    ext = "csv" if media_type == "text/csv" else "json"
    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f"attachment; filename=aeroshield-soc-report.{ext}"},
    )


@router.get("/api/ids/dvd/status")
@router.get("/api/ids/dvd/ports")
async def get_dvd_status():
    """Return wired Damn Vulnerable Drone host port map and reachability."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return await asyncio.to_thread(ids_service.get_dvd_status)


@router.post("/api/ids/dvd/stage/{stage}")
async def trigger_dvd_stage(stage: str, principal: Principal = Depends(require_role("admin"))):
    """Trigger a Damn Vulnerable Drone simulator flight stage or reset."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    result = await asyncio.to_thread(ids_service.trigger_dvd_action, stage)
    if result.get("status") == "invalid_action":
        raise HTTPException(status_code=422, detail=f"Invalid DVD action. Valid: {result['valid']}")
    return result


@router.post("/api/ids/dvd/qgc")
async def launch_dvd_qgc(principal: Principal = Depends(require_role("analyst"))):
    """Launch QGroundControl inside the Damn Vulnerable Drone GCS container."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return await asyncio.to_thread(ids_service.trigger_dvd_action, "qgc")


@router.post("/api/ids/dvd/wire")
async def wire_dvd_telemetry(principal: Principal = Depends(require_role("analyst"))):
    """Wire DVD Companion Computer UDP destinations to AeroShield (:14550) and QGC (:14555)."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return await asyncio.to_thread(ids_service.wire_dvd_telemetry)


@router.get("/api/ids/dvd/attacks")
async def get_dvd_attacks():
    """Return catalog of all 14 DVD attack scenarios with live detection status and attacker IPs."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return ids_service.get_dvd_attacks()


@router.post("/api/ids/dvd/attack/run-all")
async def run_all_dvd_attacks(principal: Principal = Depends(require_role("admin"))):
    """Execute all 14 live Damn Vulnerable Drone attack scenarios and report detections + attacker IPs."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return await asyncio.to_thread(ids_service.run_all_dvd_attacks)


@router.post("/api/ids/dvd/attack/{attack_id}")
async def run_dvd_attack(attack_id: str, principal: Principal = Depends(require_role("admin"))):
    """Execute a live Damn Vulnerable Drone attack scenario against DVD's wired ports."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    result = await asyncio.to_thread(ids_service.run_dvd_attack, attack_id)
    if result.get("status") == "unknown_attack":
        raise HTTPException(status_code=404, detail=f"Unknown DVD attack: {attack_id}")
    return result


@router.get("/api/ids/mavproxy/status")
async def get_mavproxy_status():
    """Return MAVProxy live telemetry tap status and .tlog recording size."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return ids_service.get_mavproxy_status()


@router.post("/api/ids/mavproxy/start")
async def start_mavproxy_tap(launch_container: bool = False):
    """Start MAVProxy live telemetry tap (UDP :14552) from DVD Flight Controller."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return await asyncio.to_thread(ids_service.start_mavproxy_tap, launch_container)


@router.post("/api/ids/mavproxy/stop")
async def stop_mavproxy_tap():
    """Stop MAVProxy live telemetry tap."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return await asyncio.to_thread(ids_service.stop_mavproxy_tap)


@router.get("/api/ids/mavproxy/telemetry")
async def get_mavproxy_telemetry(limit: int = 300):
    """Get multi-channel real-time MAVProxy telemetry time series for Plotly / UAVLogViewer."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    return ids_service.get_mavproxy_telemetry(limit=limit)


@router.get("/api/ids/mavproxy/tlog")
@router.get("/api/ids/mavproxy/live.tlog")
async def download_mavproxy_tlog():
    """Download the live recorded ArduPilot .tlog binary file for ArduPilot UAVLogViewer."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    tap = ids_service.get_mavproxy_tap()
    if not tap.tlog_path.exists():
        raise HTTPException(status_code=404, detail="No live MAVProxy .tlog recorded yet")
    data = tap.tlog_path.read_bytes()
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": "attachment; filename=aeroshield-mavproxy-live.tlog"},
    )


# ---------------------------------------------------------------------------
# Aswastha/Aswasth Mission Planning & Fly (GCS) Endpoints
# ---------------------------------------------------------------------------

class GcsMissionDraftRequest(BaseModel):
    name: str = "New Mission"
    waypoints: List[dict] = []
    rtl_after: Optional[bool] = None


class GcsMissionSaveRequest(BaseModel):
    name: str = "New Mission"
    waypoints: List[dict] = []
    rtl_after: bool = True
    mission_id: Optional[str] = None


class GcsBoxSurveyRequest(BaseModel):
    center_lat: Optional[float] = None
    center_lon: Optional[float] = None
    leg_m: float = 30.0
    alt_agl_m: float = 20.0
    speed_mps: float = 5.0


class GcsMissionUploadRequest(BaseModel):
    name: Optional[str] = None
    waypoints: Optional[List[dict]] = None
    rtl_after: Optional[bool] = None
    connection: Optional[str] = None
    source_system: int = 255
    vehicle_id: str = "UAV-01"


class GcsDtoTransitionRequest(BaseModel):
    status: str
    assigned_vehicle: Optional[str] = None


class GcsCommandRequest(BaseModel):
    command: str
    altitude_m: float = 10.0
    force: bool = False
    connection: Optional[str] = None
    source_system: int = 255
    upload_if_needed: bool = False


class GcsMissionDownloadRequest(BaseModel):
    connection: Optional[str] = None
    source_system: int = 255


class GcsDvdMissionLoadRequest(BaseModel):
    recenter_to_drone: bool = False
    min_alt_m: Optional[float] = None


@router.get("/api/gcs/state")
async def gcs_get_state():
    """Return full Aswasth Mission Planner & Fly state enriched with live telemetry."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    return ids_service.get_gcs_state()


@router.post("/api/gcs/mission/draft")
async def gcs_set_draft_mission(req: GcsMissionDraftRequest):
    """Persist active mission draft waypoints and name."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    try:
        ids_service.gcs.set_draft_mission(req.name, req.waypoints, req.rtl_after)
        return ids_service.get_gcs_state()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/api/gcs/mission/validate")
async def gcs_validate_mission(req: GcsMissionDraftRequest):
    """Validate mission waypoints against MissionValidator, DTO bounds, and return metrics."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    metrics = compute_mission_metrics(req.waypoints)
    probs = validate_mission(req.waypoints)
    dto_probs = validate_dto(ids_service.gcs.dto, req.waypoints)
    return {
        "metrics": metrics,
        "problems": probs,
        "dto_problems": dto_probs,
        "valid": len(probs) == 0 and len(dto_probs) == 0,
    }


@router.post("/api/gcs/mission/preset/box-survey")
async def gcs_box_survey_preset(req: GcsBoxSurveyRequest):
    """Load Aswasth's 4-leg Box Survey Pattern centered on current drone position or given coordinates."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    pos = ids_service.get_telemetry().get("position") or {}
    clat = req.center_lat if req.center_lat is not None else pos.get("lat")
    clon = req.center_lon if req.center_lon is not None else pos.get("lon")
    ids_service.gcs.build_box_survey_preset(
        center_lat=clat,
        center_lon=clon,
        leg_m=req.leg_m,
        alt_agl_m=req.alt_agl_m,
        speed_mps=req.speed_mps,
    )
    return ids_service.get_gcs_state()


@router.get("/api/gcs/missions")
async def gcs_list_missions():
    """List saved missions."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    return {"missions": ids_service.get_gcs_state()["saved_missions"]}


@router.post("/api/gcs/mission/save")
async def gcs_save_mission(req: GcsMissionSaveRequest):
    """Save current mission into the persistent mission library."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    try:
        res = ids_service.gcs.save_mission(req.name, req.waypoints, req.rtl_after, req.mission_id)
        return {"saved": res["saved"], "state": ids_service.get_gcs_state()}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/api/gcs/mission/load/{mission_id}")
async def gcs_load_mission(mission_id: str):
    """Load a saved mission as the active draft."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    if ids_service.gcs.load_mission(mission_id) is None:
        raise HTTPException(status_code=404, detail=f"Mission not found: {mission_id}")
    return ids_service.get_gcs_state()


@router.delete("/api/gcs/mission/{mission_id}")
async def gcs_delete_mission(mission_id: str):
    """Delete a saved mission from the library."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    if not ids_service.gcs.delete_mission(mission_id):
        raise HTTPException(status_code=404, detail=f"Mission not found: {mission_id}")
    return ids_service.get_gcs_state()


@router.post("/api/gcs/mission/upload")
async def gcs_upload_mission(req: GcsMissionUploadRequest,
                             principal: Principal = Depends(require_role("analyst"))):
    """Upload active/provided mission via MAVLink mission protocol to the flight controller."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    res = await asyncio.to_thread(
        ids_service.gcs.upload_mission,
        req.waypoints,
        req.name,
        req.rtl_after,
        req.connection,
        req.source_system,
        req.vehicle_id,
    )
    if res.get("accepted") and res.get("waypoints"):
        ids_service.sync_gcs_mission_to_ids(res["waypoints"])
    res["state"] = ids_service.get_gcs_state()
    return res


@router.post("/api/gcs/mission/download")
async def gcs_download_mission(req: GcsMissionDownloadRequest = GcsMissionDownloadRequest()):
    """Pull the mission currently saved on the live DVD ArduCopter flight controller."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    res = await asyncio.to_thread(
        ids_service.gcs.download_mission,
        req.connection,
        req.source_system,
    )
    if res.get("accepted") and res.get("waypoints"):
        ids_service.sync_gcs_mission_to_ids(res["waypoints"])
    res["state"] = ids_service.get_gcs_state()
    return res


@router.get("/api/gcs/dvd-missions")
async def gcs_list_dvd_missions():
    """List saved mission files discovered in the Damn Vulnerable Drone workspace."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    return {"missions": ids_service.gcs.list_dvd_missions()}


@router.post("/api/gcs/dvd-missions/load/{mission_id}")
async def gcs_load_dvd_mission(mission_id: str, req: GcsDvdMissionLoadRequest = GcsDvdMissionLoadRequest()):
    """Load a saved DVD mission file into the active draft (exact coordinates or recentered on drone)."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    re_lat = None
    re_lon = None
    if req.recenter_to_drone:
        pos = ids_service.get_telemetry().get("position") or {}
        re_lat = pos.get("lat")
        re_lon = pos.get("lon")
    res = ids_service.gcs.load_dvd_mission(
        mission_id,
        recenter_lat=re_lat,
        recenter_lon=re_lon,
        min_alt_m=req.min_alt_m,
    )
    if res is None:
        raise HTTPException(status_code=404, detail=f"DVD mission not found: {mission_id}")
    res["state"] = ids_service.get_gcs_state()
    return res


@router.post("/api/gcs/dto")
async def gcs_update_dto(patch: dict):
    """Update Drone Tasking Order (DTO) metadata, payload task, time window, or operational bounds."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    try:
        ids_service.gcs.update_dto(patch)
        return ids_service.get_gcs_state()
    except (ValueError, KeyError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/api/gcs/dto/transition")
async def gcs_transition_dto(req: GcsDtoTransitionRequest):
    """Transition DTO lifecycle status (DRAFT -> SUBMITTED -> APPROVED -> ASSIGNED -> ACTIVE -> COMPLETED / ABORTED)."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    try:
        ids_service.gcs.transition_dto(req.status, req.assigned_vehicle)
        return ids_service.get_gcs_state()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/api/gcs/geofences")
async def gcs_list_geofences():
    """Return geofences and live containment status."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    st = ids_service.get_gcs_state()
    return {"geofences": st["geofences"], "status": st["geofence_status"]}


@router.post("/api/gcs/geofences")
async def gcs_add_geofence(body: dict):
    """Add a Polygon or Circle KEEP_IN / KEEP_OUT geofence."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    try:
        res = ids_service.gcs.add_geofence(body)
        return {"geofence": res["geofence"], "state": ids_service.get_gcs_state()}
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.delete("/api/gcs/geofences/{fence_id}")
async def gcs_delete_geofence(fence_id: str):
    """Delete a geofence by ID."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    if not ids_service.gcs.delete_geofence(fence_id):
        raise HTTPException(status_code=404, detail=f"Geofence not found: {fence_id}")
    return ids_service.get_gcs_state()


@router.get("/api/gcs/geofences/export")
async def gcs_export_geofences():
    """Export all geofences as RFC 7946 GeoJSON with Aswasth gcs_v2 schema."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    import json as _json
    data = export_geofences_geojson(ids_service.gcs.geofences)
    return Response(
        content=_json.dumps(data, indent=2),
        media_type="application/geo+json",
        headers={"Content-Disposition": "attachment; filename=aeroshield-geofences.geojson"},
    )


@router.post("/api/gcs/geofences/import")
async def gcs_import_geofences(geojson: dict):
    """Import geofences from an RFC 7946 GeoJSON FeatureCollection."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    try:
        res = ids_service.gcs.import_geojson(geojson)
        return {"imported_count": res["imported_count"], "state": ids_service.get_gcs_state()}
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/api/gcs/command")
async def gcs_execute_command(req: GcsCommandRequest,
                              principal: Principal = Depends(require_role("admin"))):
    """Send an Aswasth flight command (ARM, DISARM, TAKEOFF, HOLD, RTL, LAND, START/PAUSE MISSION) to the FC."""
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")
    res = await asyncio.to_thread(
        ids_service.gcs.send_flight_command,
        req.command,
        req.altitude_m,
        req.force,
        req.connection,
        req.source_system,
        req.upload_if_needed,
    )
    if req.command.upper() == "AUTOPILOT_FLY" and ids_service.gcs.waypoints:
        ids_service.sync_gcs_mission_to_ids(ids_service.gcs.waypoints)
    res["state"] = ids_service.get_gcs_state()
    return res


@router.websocket("/api/ids/ws")
async def realtime_ids_websocket(websocket: WebSocket):
    """Stream real-time IDS posture, telemetry, alerts, incidents, attacker IPs, and MAVProxy plots."""
    await websocket.accept()
    if not ids_service:
        await websocket.close(code=1011, reason="IDS service not initialized")
        return

    tick = 0
    dvd_ports_cache = None
    last_sent_sig = None
    last_alert_ver = -1
    last_tap_count = -1
    last_dvd_bucket = -1
    last_log_seq = -1
    try:
        while True:
            dvd_bucket = tick // 12
            dvd_changed = (dvd_ports_cache is None) or (dvd_bucket != last_dvd_bucket)
            if dvd_changed:
                dvd_ports_cache = await asyncio.to_thread(ids_service.get_dvd_status)
                last_dvd_bucket = dvd_bucket

            state_ver = ids_service._state_version
            alert_ver = getattr(ids_service, "_alert_version", state_ver)
            tap_count = ids_service.mavproxy_tap.message_count if ids_service.mavproxy_tap is not None else 0
            log_seq = getattr(ids_service, "_realtime_log_seq", 0)
            sig = (state_ver, alert_ver, tap_count, dvd_bucket, log_seq)
            if sig != last_sent_sig:
                is_initial = last_sent_sig is None
                alerts_changed = is_initial or (alert_ver != last_alert_ver)
                tap_changed = is_initial or (tap_count != last_tap_count)
                logs_changed = is_initial or (log_seq != last_log_seq)

                status_obj = ids_service.get_status("UAV-01")
                payload = {
                    "ts": asyncio.get_running_loop().time(),
                    "status": status_obj,
                    "capture": status_obj.get("capture"),
                    "telemetry": ids_service.get_telemetry(),
                    "flight": ids_service.flight_lifecycle.get_state_snapshot(ids_service.telemetry),
                    "events": ids_service.get_events(limit=45),
                    "sources": ids_service.get_source_ips()["sources"],
                }

                if alerts_changed:
                    incidents_list = ids_service.get_soc_incidents()["incidents"]
                    payload["incidents"] = incidents_list
                    payload["alerts"] = ids_service.get_alerts(limit=120)
                    payload["attacks"] = ids_service.get_dvd_attacks()["attacks"]
                    payload["summary"] = ids_service.get_soc_summary(
                        "UAV-01",
                        incidents=incidents_list,
                        sources=payload["sources"],
                    )
                    last_alert_ver = alert_ver
                else:
                    payload["summary"] = ids_service.get_soc_summary(
                        "UAV-01",
                        sources=payload["sources"],
                    )

                if logs_changed:
                    payload["telemetry_logs"] = ids_service.get_realtime_logs(limit=150)["logs"]
                    last_log_seq = log_seq

                if is_initial:
                    payload["rules"] = ids_service.get_rules_status()["rules"]
                    payload["mission"] = ids_service.get_mission_state()

                if is_initial or dvd_changed:
                    payload["dvd_ports"] = dvd_ports_cache

                if tap_changed:
                    payload["mavproxy"] = ids_service.get_mavproxy_telemetry(limit=150)
                    last_tap_count = tap_count

                await websocket.send_json(payload)
                last_sent_sig = sig
            tick += 1
            await asyncio.sleep(0.65)
    except (WebSocketDisconnect, Exception):
        pass
