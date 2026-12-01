# ============================================
# FILE: src/models/drone_event.py
# DESCRIPTION: DEPRECATED — use src.models.UAVEvent instead
# ============================================
# NOTE: This module is a legacy compatibility shim. New code MUST import
# UAVEvent from src.models (see CONTRACT.md). This module will be removed
# after the old DroneEvent consumers are fully migrated.

from dataclasses import dataclass, field
from typing import Optional, Dict
import uuid


@dataclass
class DroneEvent:
    """DEPRECATED event model — use src.models.UAVEvent instead."""
    timestamp: float                    # Unix epoch with microseconds
    source: str                         # "MAVLink", "PCAP", "LOG_REPLAY"
    drone_id: str                       # "UAV-01", etc.
    event_type: str                     # "GPS_POSITION", "ATTITUDE", "COMMAND", etc.
    severity: str = "INFO"              # "INFO", "WARNING", "CRITICAL"
    value: Dict = field(default_factory=dict)
    location: Optional[Dict[str, float]] = None  # {"lat": float, "lon": float, "alt": float}
    evidence_id: str = ""               # Links to source evidence
    raw_reference: str = ""             # Pointer to original raw data
    flight_mode: Optional[str] = None   # Current flight mode
    system_id: Optional[int] = None     # MAVLink system ID
    component_id: Optional[int] = None  # MAVLink component ID
    event_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "source": self.source,
            "drone_id": self.drone_id,
            "event_type": self.event_type,
            "severity": self.severity,
            "value": self.value,
            "location": self.location,
            "evidence_id": self.evidence_id,
            "raw_reference": self.raw_reference,
            "flight_mode": self.flight_mode,
            "system_id": self.system_id,
            "component_id": self.component_id,
        }