# ============================================
# FILE: src/api/routes.py
# DESCRIPTION: REST API routes
# ============================================

from fastapi import APIRouter, HTTPException
from typing import List, Optional
from pydantic import BaseModel, ValidationError

from src.api.schemas import EventIngestRequest

router = APIRouter()


class StartRequest(BaseModel):
    connection_string: str
    drone_id: str = "UAV-01"


class StopRequest(BaseModel):
    drone_id: str = "UAV-01"


class SimulateRequest(BaseModel):
    scenario: str
    drone_id: str = "UAV-01"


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
    
    result = ids_service.start_monitoring(request.connection_string, request.drone_id)
    return {"status": "started", "drone_id": request.drone_id, **result}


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
    
    result = ids_service.run_simulation(request.scenario, request.drone_id)
    return {"status": "completed", "scenario": request.scenario, **result}


@router.post("/api/ids/event")
async def submit_event(request: EventIngestRequest):
    """Submit one telemetry event for canonical (Path A) detection.

    Returns the canonical detection output: alerts (rule_id, category,
    severity, confidence, reason codes, supporting features) and Path A
    timing metadata.
    """
    if not ids_service:
        raise HTTPException(status_code=503, detail="IDS service not initialized")

    try:
        return ids_service.ingest_event(request.model_dump(exclude_unset=True))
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
