"""
AERO-SHIELD Data Models
Universal event model for drone telemetry and security alerts.
"""

from dataclasses import dataclass, field
from typing import Optional, List, Set
import uuid
import time


@dataclass
class UAVEvent:
    """Universal event model for all drone telemetry."""
    
    # Identification
    event_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: float = field(default_factory=time.time)
    drone_id: str = "UAV-01"
    flight_id: str = "FLIGHT-001"
    source: str = "MAVLink"
    
    # Event Classification
    event_type: str = "UNKNOWN"
    severity: str = "INFO"
    
    # Navigation
    position: Optional[dict] = None
    velocity: Optional[dict] = None
    acceleration: Optional[dict] = None
    attitude: Optional[dict] = None
    heading: Optional[float] = None
    
    # System State
    flight_mode: str = "UNKNOWN"
    armed: bool = False
    mission_state: str = "IDLE"
    
    # Communication
    system_id: int = 0
    component_id: int = 0
    message_type: str = "UNKNOWN"
    
    # Sensors
    gps_quality: Optional[dict] = None
    battery: Optional[dict] = None
    
    # Command
    command: Optional[dict] = None
    
    # Integrity
    firmware_version: Optional[str] = None
    configuration: Optional[dict] = None
    
    # Raw Data
    raw_payload: Optional[dict] = None
    evidence_id: str = ""

    # Transport direction (S2-01 uplink mirroring). Proven by ingress socket,
    # never by sysid: "DOWNSTREAM" = vehicle -> IDS, "UPSTREAM" = GCS -> vehicle
    # mirror, "UNKNOWN" = no transport claim (scenarios, replay, REST ingest, bridge tap).
    direction: str = "UNKNOWN"


@dataclass
class UAVState:
    """Current state of the drone for consistency checks."""
    
    last_position: Optional[dict] = None
    last_position_time: float = 0.0
    last_velocity: Optional[dict] = None
    last_velocity_time: float = 0.0
    
    last_attitude: Optional[dict] = None
    last_attitude_time: float = 0.0
    last_heading: Optional[float] = None
    last_heading_time: float = 0.0
    
    last_gps_quality: Optional[dict] = None
    last_gps_time: float = 0.0
    last_battery: Optional[dict] = None
    last_battery_time: float = 0.0
    
    flight_mode: str = "UNKNOWN"
    armed: bool = False
    mission_state: str = "IDLE"
    
    last_heartbeat_time: float = 0.0
    known_system_ids: Set[int] = field(default_factory=lambda: {1})
    known_component_ids: Set[int] = field(default_factory=lambda: {1, 200})
    
    firmware_version: str = ""
    configuration_hash: str = ""
    
    message_count: int = 0
    last_message_time: float = 0.0
    message_rates: dict = field(default_factory=dict)


@dataclass
class SecurityAlert:
    """IDS Alert with evidence."""
    
    alert_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: float = field(default_factory=time.time)
    drone_id: str = "UAV-01"
    flight_id: str = "FLIGHT-001"
    
    category: str = "UNKNOWN"
    severity: str = "LOW"
    confidence: float = 0.0
    
    detector: str = "UNKNOWN"
    rule_id: str = ""
    flight_phase: str = "UNKNOWN"
    
    title: str = ""
    description: str = ""
    indicators: List[str] = field(default_factory=list)
    evidence_ids: List[str] = field(default_factory=list)
    supporting_data: dict = field(default_factory=dict)
    
    detection_latency_ms: float = 0.0
    
    recommended_action: str = ""


@dataclass
class DetectionResult:
    """Result from a single detector."""
    rule_id: str
    detector: str
    category: str
    confidence: float
    description: str
    indicators: List[str] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
