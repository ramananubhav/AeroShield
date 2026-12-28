"""
AERO-SHIELD REST request schemas + canonical UAVEvent adapter (Step 6).

Interface layer only. Converts validated REST payloads into the canonical
``UAVEvent`` and passes them to ``IDSEngine``. No detection logic lives here
and no REST-specific rules are defined.
"""

from typing import Dict, Optional

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from src.models import UAVEvent
from src.detection.specs import EVENT_TYPE_VOCAB


class EventIngestRequest(BaseModel):
    """One canonical telemetry event as submitted over REST.

    Mirrors the canonical ``UAVEvent`` contract (``src.models``). Unknown
    fields are rejected so malformed input fails explicitly instead of being
    silently ignored.
    """

    model_config = ConfigDict(extra="forbid")

    event_id: Optional[str] = None
    timestamp: float                 # required, must be a positive number
    drone_id: str = "UAV-01"
    flight_id: str = "FLIGHT-001"
    source: str = "MAVLink"
    event_type: str                  # required, must be in EVENT_TYPE_VOCAB
    severity: str = "INFO"

    position: Optional[Dict] = None
    velocity: Optional[Dict] = None
    acceleration: Optional[Dict] = None
    attitude: Optional[Dict] = None
    heading: Optional[float] = None

    flight_mode: str = "UNKNOWN"
    armed: bool = False
    mission_state: str = "IDLE"

    system_id: int = 1
    component_id: int = 1
    message_type: str = "UNKNOWN"

    # S2-01 transport direction (accepted for schema compatibility; live
    # direction is proven strictly by the ingress listener, never REST input).
    direction: str = "UNKNOWN"

    gps_quality: Optional[Dict] = None
    battery: Optional[Dict] = None
    command: Optional[Dict] = None
    firmware_version: Optional[str] = None
    configuration: Optional[Dict] = None
    raw_payload: Optional[Dict] = None
    evidence_id: str = ""

    @field_validator("event_type")
    @classmethod
    def _event_type_in_vocab(cls, value: str) -> str:
        if value not in EVENT_TYPE_VOCAB:
            raise ValueError(
                f"event_type must be one of: {sorted(EVENT_TYPE_VOCAB)}")
        return value

    @field_validator("timestamp")
    @classmethod
    def _timestamp_positive(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("timestamp must be a positive number")
        return value


def event_from_request(request: "EventIngestRequest") -> UAVEvent:
    """Build the canonical ``UAVEvent`` from a validated REST payload.

    Raises ``ValueError`` for payloads that cannot form a valid event (the
    normalizer is never fed invented/partial telemetry).
    """
    data = request.model_dump(exclude_unset=True)
    if data["event_type"] == "GPS_POSITION":
        position = data.get("position")
        if not isinstance(position, dict) or "lat" not in position or "lon" not in position:
            raise ValueError(
                "GPS_POSITION payloads require position.lat and position.lon")
    return UAVEvent(**data)