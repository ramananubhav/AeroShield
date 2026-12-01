"""
AERO-SHIELD IDS Service

Thin service/orchestration wrapper around the CANONICAL Path A ``IDSEngine``.

Authoritative detection for EVERY API request flows through one pipeline:

    IDSService -> IDSEngine.process_event
                    -> Normalizer / state update
                    -> L0-L3 detectors (incl. cyber-physical L2)
                    -> RiskFusionEngine
                    -> AlertGenerator

This service retains the API-facing lifecycle (start/stop monitoring,
simulation, alert storage, serialization) and adapts REST payloads to the
canonical ``UAVEvent``. It does NOT independently execute the legacy Path B
components (``RuleEngine``, ``CyberPhysicalEngine``, ``DynamicRiskScore``);
those remain importable in ``src.detection`` / ``src.alerting`` for
compatibility and auditability but are not constructed or run here.
"""

import time
from dataclasses import asdict
from typing import List, Dict, Optional

from src.models import UAVEvent, SecurityAlert
from src.engine import IDSEngine
from src.detection.specs import RULE_SPECS
from src.ingestion.mavlink_listener import MAVLinkListener
from src.alerting.forensic_capture import ForensicCapture
from src.api.schemas import EventIngestRequest, event_from_request
from src.scenarios.benign_scenarios import NormalFlight
from src.scenarios.gps_spoofing import GPSSpoofAbrupt, GPSSpoofGradual
from src.scenarios.command_injection import CommandInjectionAlt, CommandInjectionMode
from src.scenarios.communication import MAVLinkAnomaly
from src.scenarios.telemetry import TelemetryManipulation
from src.scenarios.denial_of_service import DOSGap, DOSFlood
from src.scenarios.integrity import FirmwareTamper, ConfigTamper
from src.scenarios.mission_deviation import MissionDeviation


class IDSService:
    """API-facing service. Detection authority is the canonical engine."""

    def __init__(self, engine: Optional[IDSEngine] = None):
        """Initialize IDS service around a canonical engine."""
        self.engine = engine or IDSEngine()
        self.forensic_capture: Optional[ForensicCapture] = None
        self.listener: Optional[MAVLinkListener] = None
        self.is_running = False
        self.alerts: List[SecurityAlert] = []
        self.message_count = 0

        # Telemetry tracker — captures latest vehicle state from live events
        self.telemetry = {
            "flight_mode": "UNKNOWN",
            "armed": False,
            # Vehicle position from GLOBAL_POSITION_INT only; alt is AMSL (m).
            "position": None,       # {"lat": float, "lon": float, "alt": float}
            "relative_alt": None,   # m above home (GLOBAL_POSITION_INT.relative_alt)
            "velocity": None,       # NED m/s from GLOBAL_POSITION_INT vx/vy/vz
            "groundspeed": None,    # m/s, VFR_HUD.groundspeed
            "airspeed": None,       # m/s, VFR_HUD.airspeed
            "climb_rate": None,     # m/s, VFR_HUD.climb (positive up)
            "heading": None,        # degrees
            "gps_quality": None,    # {"fix_type": int, "satellites": int, "hdop": float}
            "battery": None,        # {"voltage": float, "current": float, "remaining": int}
            "attitude": None,       # {"roll": float, "pitch": float, "yaw": float}
            "mission_state": None,  # "WP<seq>" from MISSION_CURRENT; None until seen
            "current_waypoint": None,  # MISSION_CURRENT.seq
            "home": None,           # HOME_POSITION {"lat", "lon", "alt" AMSL}
            "system_id": None,
            "component_id": None,
            "last_heartbeat_time": 0.0,
            "last_position_time": 0.0,
            "last_event_time": 0.0,
        }

        # Bounded event buffer for dashboard polling
        self.event_buffer: List[dict] = []
        self.event_buffer_max = 200

        # Listener uptime tracking
        self.listener_start_time: Optional[float] = None

        # Acknowledged alert IDs
        self.acknowledged_alerts: set = set()

    # -- lifecycle -----------------------------------------------------------

    def start_monitoring(self, connection_string: str, drone_id: str = "UAV-01") -> dict:
        """Start monitoring a drone (listener -> canonical _process_event)."""
        if self.is_running:
            return {"status": "already_running"}

        self.listener = MAVLinkListener(connection_string, drone_id)
        self.listener.register_callback(self._process_event)
        self.forensic_capture = ForensicCapture(f"run_{int(time.time())}")

        self.listener.start()
        self.is_running = True
        self.listener_start_time = time.time()

        return {"status": "started", "connection": connection_string}

    def stop_monitoring(self, drone_id: str = "UAV-01") -> dict:
        """Stop monitoring."""
        if self.listener:
            self.listener.stop()

        self.is_running = False

        if self.forensic_capture:
            self.forensic_capture.save_run()

        return {"status": "stopped", "alerts_generated": len(self.alerts)}

    def get_status(self, drone_id: str = "UAV-01") -> dict:
        """Get monitoring status (canonical flight phase)."""
        listener_stats = self.listener.get_stats() if self.listener else {}

        return {
            "is_running": self.is_running,
            "drone_id": drone_id,
            "message_count": self.message_count,
            "alert_count": len(self.alerts),
            "flight_state": self.engine.level3.get_flight_phase(),
            "listener_stats": listener_stats,
            "telemetry": self.get_telemetry(),
            "listener_uptime": self.get_listener_uptime(),
        }

    def get_alerts(self, drone_id: Optional[str] = None, limit: int = 100) -> List[dict]:
        """Get stored canonical alerts."""
        alerts = self.alerts
        if drone_id:
            alerts = [a for a in alerts if a.drone_id == drone_id]

        return [asdict(a) for a in alerts[-limit:]]

    def get_risk_score(self, drone_id: str) -> dict:
        """Canonical risk from RiskFusionEngine (no independent risk model).

        ``DynamicRiskScore`` (Path B) is not used. ``contributing_factors``
        had no canonical equivalent and is intentionally not fabricated.
        """
        current = float(self.engine.fusion.current_risk)
        return {
            "drone_id": drone_id,
            "score": round(current, 1),
            "level": self.engine.fusion._get_risk_level(current),
            "recommendation": "",
            "source": "RiskFusionEngine",
            "total_alerts": len(self.alerts),
        }

    def list_scenarios(self) -> List[dict]:
        """List available scenarios (contract IDs)."""
        return [
            {"id": "S00", "name": "Normal Flight", "type": "benign"},
            {"id": "S01", "name": "GPS Spoof (Abrupt)", "type": "attack"},
            {"id": "S02", "name": "Command Injection (Mode)", "type": "attack"},
            {"id": "S03", "name": "MAVLink Anomaly", "type": "attack"},
            {"id": "S04", "name": "Telemetry Manipulation", "type": "attack"},
            {"id": "S05", "name": "GPS Spoof (Gradual)", "type": "attack"},
            {"id": "S06", "name": "Command Injection (Alt)", "type": "attack"},
            {"id": "S07", "name": "DoS (Communication Loss)", "type": "attack"},
            {"id": "S08", "name": "DoS (Message Flood)", "type": "attack"},
            {"id": "S09", "name": "Firmware Tampering", "type": "attack"},
            {"id": "S10", "name": "Config Tampering", "type": "attack"},
            {"id": "S11", "name": "Mission Deviation", "type": "attack"},
        ]

    def run_simulation(self, scenario: str, drone_id: str = "UAV-01") -> dict:
        """Run a scenario through the canonical engine, then report."""
        scenario_map = {
            "S00": NormalFlight,
            "S01": GPSSpoofAbrupt,
            "S02": CommandInjectionMode,
            "S03": MAVLinkAnomaly,
            "S04": TelemetryManipulation,
            "S05": GPSSpoofGradual,
            "S06": CommandInjectionAlt,
            "S07": DOSGap,
            "S08": DOSFlood,
            "S09": FirmwareTamper,
            "S10": ConfigTamper,
            "S11": MissionDeviation,
        }

        scenario_class = scenario_map.get(scenario)
        if not scenario_class:
            return {"error": f"Unknown scenario: {scenario}"}

        scenario_obj = scenario_class(drone_id=drone_id)
        events = scenario_obj.generate_events()

        # Each simulation is a deterministic standalone run of the canonical
        # pipeline (fresh engine state, matching benchmark semantics).
        self.engine.reset()

        alerts = []
        for event in events:
            alerts.extend(self._process_event(event))

        ground_truth = scenario_obj.get_ground_truth()

        return {
            "scenario": scenario,
            "events_generated": len(events),
            "alerts_generated": len(alerts),
            "expected_alerts": scenario_obj.get_expected_alerts(),
            "ground_truth": ground_truth.to_dict(),
        }

    # -- canonical ingestion -------------------------------------------------

    def process_payload(self, payload: dict) -> UAVEvent:
        """Adapter: validated REST payload -> canonical UAVEvent."""
        request = EventIngestRequest.model_validate(payload)
        return event_from_request(request)

    def ingest_event(self, payload: dict) -> dict:
        """REST payload -> canonical UAVEvent -> IDSEngine -> detection output."""
        event = self.process_payload(payload)
        alerts = self._process_event(event)
        return self._canonical_response(event, alerts)

    def _process_event(self, event: UAVEvent) -> List[SecurityAlert]:
        """
        Route ONE event through the canonical Path A pipeline.

        Returns the canonical SecurityAlerts produced by IDSEngine. Never
        calls Path B rule engines.
        """
        self.message_count += 1

        # Update telemetry tracker
        self._update_telemetry(event)

        # Buffer event for dashboard polling
        self._buffer_event(event)

        if self.forensic_capture:
            self.forensic_capture.capture_event(event)

        alerts = self.engine.process_event(event)

        for alert in alerts:
            if self.forensic_capture:
                self.forensic_capture.capture_alert(alert)
            self.alerts.append(alert)

        return alerts

    def _update_telemetry(self, event: UAVEvent) -> None:
        """Update telemetry tracker from a live event."""
        t = self.telemetry
        t["last_event_time"] = event.timestamp

        if event.system_id:
            t["system_id"] = event.system_id
        if event.component_id:
            t["component_id"] = event.component_id
        if event.event_type == "HEARTBEAT" and event.flight_mode:
            t["flight_mode"] = event.flight_mode
        if event.event_type == "HEARTBEAT" and event.armed is not None:
            t["armed"] = event.armed
        payload = event.raw_payload or {}
        # Only the fused vehicle position (GLOBAL_POSITION_INT -> GPS_POSITION)
        # defines where the vehicle is. GPS_RAW_INT carries the raw GPS antenna
        # altitude and MISSION_ITEM carries plan/home coordinates; letting
        # either overwrite the vehicle position made the displayed altitude
        # and map marker jump between different quantities.
        if (event.event_type == "GPS_POSITION" and event.position
                and "lat" in event.position and "lon" in event.position):
            t["position"] = {
                "lat": event.position["lat"],
                "lon": event.position["lon"],
                "alt": event.position.get("alt", 0.0),
            }
            t["last_position_time"] = event.timestamp
            if payload.get("relative_alt") is not None:
                t["relative_alt"] = payload["relative_alt"]
            if event.velocity:
                t["velocity"] = dict(event.velocity)
        if event.event_type == "VFR_HUD":
            for key, src in (("groundspeed", "groundspeed"),
                             ("airspeed", "airspeed"),
                             ("climb_rate", "climb")):
                if payload.get(src) is not None:
                    t[key] = payload[src]
        if event.heading is not None:
            t["heading"] = event.heading
        if event.gps_quality:
            t["gps_quality"] = dict(event.gps_quality)
        if event.battery:
            t["battery"] = dict(event.battery)
        if event.attitude:
            t["attitude"] = dict(event.attitude)
        # Every UAVEvent carries the model default mission_state="IDLE"; only
        # MISSION_CURRENT (-> MISSION_STATE) actually reports the mission state.
        if event.event_type == "MISSION_STATE" and event.mission_state:
            t["mission_state"] = event.mission_state
            seq = event.mission_state[2:] if event.mission_state.startswith("WP") else ""
            if seq.isdigit():
                t["current_waypoint"] = int(seq)
        if event.event_type == "HEARTBEAT":
            t["last_heartbeat_time"] = event.timestamp

    def _buffer_event(self, event: UAVEvent) -> None:
        """Add event to bounded buffer (newest first)."""
        entry = {
            "event_id": event.event_id,
            "timestamp": event.timestamp,
            "event_type": event.event_type,
            "message_type": event.message_type,
            "source": event.source,
            "severity": event.severity,
            "flight_mode": event.flight_mode,
            "armed": event.armed,
            "position": event.position,
            "velocity": event.velocity,
            "heading": event.heading,
            "gps_quality": event.gps_quality,
            "battery": event.battery,
            "attitude": event.attitude,
            "mission_state": event.mission_state,
            "system_id": event.system_id,
            "component_id": event.component_id,
        }
        self.event_buffer.insert(0, entry)
        if len(self.event_buffer) > self.event_buffer_max:
            self.event_buffer.pop()

    def get_telemetry(self) -> dict:
        """Return current telemetry snapshot."""
        snapshot = dict(self.telemetry)
        home = getattr(self.listener, "home_position", None) if self.listener else None
        if home:
            snapshot["home"] = dict(home)
        return snapshot

    def get_events(self, limit: int = 50) -> List[dict]:
        """Return recent events (newest first)."""
        return self.event_buffer[:limit]

    def get_listener_uptime(self) -> float:
        """Return listener uptime in seconds."""
        if self.listener_start_time is None:
            return 0.0
        return time.time() - self.listener_start_time

    def get_mission_state(self) -> dict:
        """Return current mission state from the engine."""
        l3 = self.engine.level3
        pos = self.telemetry.get("position") or {}
        return {
            "mission_state": self.telemetry.get("mission_state"),
            "current_waypoint": self.telemetry.get("current_waypoint"),
            "flight_phase": l3.get_flight_phase(),
            "planned_waypoints": len(l3.planned_waypoints),
            "waypoints": [
                {"lat": wp[0], "lon": wp[1], "alt": wp[2]}
                for wp in l3.planned_waypoints
            ],
            "current_position": pos,
            "deviation_m": l3._calculate_mission_deviation(pos) if pos and "lat" in pos and "lon" in pos and l3.planned_waypoints else None,
            "in_deviation_episode": l3.in_deviation_episode,
        }

    def get_rules_status(self) -> dict:
        """Return status for all rules R001-R014."""
        from src.detection.specs import RULE_SPECS
        rules = []
        for rule_id in sorted(RULE_SPECS.keys()):
            spec = RULE_SPECS[rule_id]
            # Check if this rule has fired
            active_alerts = [a for a in self.alerts if a.rule_id == rule_id]
            last_alert = active_alerts[-1] if active_alerts else None
            rules.append({
                "rule_id": rule_id,
                "name": spec.name,
                "category": spec.category,
                "severity": spec.severity,
                "level": spec.level,
                "active": len(active_alerts) > 0,
                "alert_count": len(active_alerts),
                "last_alert_time": last_alert.timestamp if last_alert else 0.0,
                "acknowledged": any(a.alert_id in self.acknowledged_alerts for a in active_alerts),
            })
        return {"rules": rules, "total": len(rules)}

    def acknowledge_alert(self, alert_id: str) -> dict:
        """Acknowledge an alert by ID."""
        for alert in self.alerts:
            if alert.alert_id == alert_id:
                self.acknowledged_alerts.add(alert_id)
                return {"status": "acknowledged", "alert_id": alert_id}
        return {"status": "not_found", "alert_id": alert_id}

    def get_active_threats(self) -> dict:
        """Return active threat information from alerts."""
        active = []
        for alert in self.alerts:
            if alert.alert_id not in self.acknowledged_alerts:
                active.append({
                    "alert_id": alert.alert_id,
                    "rule_id": alert.rule_id,
                    "category": alert.category,
                    "severity": alert.severity,
                    "confidence": alert.confidence,
                    "title": alert.title,
                    "description": alert.description,
                    "timestamp": alert.timestamp,
                    "detection_latency_ms": alert.detection_latency_ms,
                    "indicators": alert.indicators,
                    "evidence_ids": alert.evidence_ids,
                    "supporting_data": alert.supporting_data,
                    "acknowledged": False,
                })
        return {"threats": active, "total": len(active)}

    def _canonical_response(self, event: UAVEvent,
                            alerts: List[SecurityAlert]) -> dict:
        """Serialize the Path A result for REST consumers."""
        evaluation_by_rule = {}
        for ev in self.engine.last_evaluations:
            evaluation_by_rule.setdefault(ev.rule_id, ev)

        alert_info = []
        for alert in alerts:
            ev = evaluation_by_rule.get(alert.rule_id)
            spec = RULE_SPECS.get(alert.rule_id)
            alert_info.append({
                "alert_id": alert.alert_id,
                "rule_id": alert.rule_id,
                "category": spec.category if spec else alert.category,
                "severity": spec.severity if spec else alert.severity,
                "runtime_severity": alert.severity,  # RiskFusionEngine band
                "confidence": alert.confidence,
                "description": alert.description,
                "detector": alert.detector,
                "flight_phase": alert.flight_phase,
                "reason_codes": list(ev.reason_codes) if ev else [],
                "supporting_features": dict(ev.supporting_features) if ev else {},
                "evidence_ids": list(alert.evidence_ids),
            })

        timing_ms = None
        timing = self.engine.last_timing
        if timing is not None and timing.is_timed():
            timing_ms = {
                "total_processing_ms": timing.total_processing_ms(),
                "normalize_ms": timing.normalize_ms(),
                "detect_ms": timing.detect_ms(),
                "fusion_ms": timing.fusion_ms(),
                "alert_ms": timing.alert_ms(),
                "cyber_physical_ms": timing.cyber_physical_ms(),
            }

        return {
            "event_id": event.event_id,
            "alerts": alert_info,
            "timing_ms": timing_ms,
        }