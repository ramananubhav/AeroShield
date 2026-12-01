"""
AERO-SHIELD Scenario Base
Base scenario class and canonical event-building helpers.
"""

from typing import List

from src.models import UAVEvent
from src.models.ground_truth import GroundTruthRecord


def make_gps_event(
    timestamp: float,
    drone_id: str,
    lat: float,
    lon: float,
    alt: float,
    severity: str = "INFO",
    system_id: int = 1,
    component_id: int = 1,
    fix_type: int = 3,
    satellites: int = 12,
) -> UAVEvent:
    """
    Build a GPS_POSITION UAVEvent.

    Args:
        timestamp: Event timestamp
        drone_id: Drone identifier
        lat: Latitude in degrees
        lon: Longitude in degrees
        alt: Altitude in meters
        severity: Event severity
        system_id: MAVLink system ID
        component_id: MAVLink component ID
        fix_type: GPS fix type
        satellites: Number of satellites in view

    Returns:
        UAVEvent with position and GPS quality populated
    """
    return UAVEvent(
        timestamp=timestamp,
        source="SCENARIO",
        drone_id=drone_id,
        event_type="GPS_POSITION",
        severity=severity,
        position={"lat": lat, "lon": lon, "alt": alt},
        gps_quality={"fix_type": fix_type, "satellites": satellites},
        raw_payload={
            "lat": lat,
            "lon": lon,
            "alt": alt,
            "fix_type": fix_type,
            "satellites": satellites,
        },
        system_id=system_id,
        component_id=component_id,
        message_type="GPS_RAW_INT",
    )


def make_heartbeat_event(
    timestamp: float,
    drone_id: str,
    flight_mode: str = "AUTO",
    armed: bool = True,
    system_id: int = 1,
    component_id: int = 1,
) -> UAVEvent:
    """
    Build a HEARTBEAT UAVEvent.

    Args:
        timestamp: Event timestamp
        drone_id: Drone identifier
        flight_mode: Current flight mode
        armed: Whether the drone is armed
        system_id: MAVLink system ID
        component_id: MAVLink component ID

    Returns:
        UAVEvent with heartbeat payload in raw_payload
    """
    return UAVEvent(
        timestamp=timestamp,
        source="SCENARIO",
        drone_id=drone_id,
        event_type="HEARTBEAT",
        severity="INFO",
        flight_mode=flight_mode,
        armed=armed,
        mission_state="WP1" if flight_mode == "AUTO" else "IDLE",
        raw_payload={
            "type": 2,
            "autopilot": 3,
            "base_mode": 128 if armed else 64,
            "custom_mode": 3,
            "system_status": 4,
        },
        system_id=system_id,
        component_id=component_id,
        message_type="HEARTBEAT",
    )


def make_command_event(
    timestamp: float,
    drone_id: str,
    command: dict,
    severity: str = "CRITICAL",
    system_id: int = 1,
    component_id: int = 1,
) -> UAVEvent:
    """
    Build a COMMAND UAVEvent.

    Args:
        timestamp: Event timestamp
        drone_id: Drone identifier
        command: MAVLink command payload
        severity: Event severity
        system_id: MAVLink system ID
        component_id: MAVLink component ID

    Returns:
        UAVEvent with command payload populated
    """
    return UAVEvent(
        timestamp=timestamp,
        source="SCENARIO",
        drone_id=drone_id,
        event_type="COMMAND",
        severity=severity,
        command=command,
        raw_payload=command,
        system_id=system_id,
        component_id=component_id,
        message_type="COMMAND_LONG",
    )


def make_param_event(
    timestamp: float,
    drone_id: str,
    param_name: str,
    param_value,
    system_id: int = 1,
    component_id: int = 1,
) -> UAVEvent:
    """
    Build a PARAM_VALUE UAVEvent.

    Args:
        timestamp: Event timestamp
        drone_id: Drone identifier
        param_name: Parameter name
        param_value: Parameter value
        system_id: MAVLink system ID
        component_id: MAVLink component ID

    Returns:
        UAVEvent with parameter change in raw_payload
    """
    return UAVEvent(
        timestamp=timestamp,
        source="SCENARIO",
        drone_id=drone_id,
        event_type="PARAM_VALUE",
        severity="INFO",
        raw_payload={"param_name": param_name, "param_value": param_value},
        flight_mode="AUTO",
        armed=True,
        system_id=system_id,
        component_id=component_id,
        message_type="PARAM_VALUE",
    )


def make_status_event(
    timestamp: float,
    drone_id: str,
    text: str,
    severity: str = "INFO",
    system_id: int = 1,
    component_id: int = 1,
) -> UAVEvent:
    """
    Build a STATUSTEXT UAVEvent.

    Args:
        timestamp: Event timestamp
        drone_id: Drone identifier
        text: Status text payload
        severity: Event severity
        system_id: MAVLink system ID
        component_id: MAVLink component ID

    Returns:
        UAVEvent with status text in raw_payload
    """
    return UAVEvent(
        timestamp=timestamp,
        source="SCENARIO",
        drone_id=drone_id,
        event_type="STATUSTEXT",
        severity=severity,
        raw_payload={"text": text},
        flight_mode="AUTO",
        armed=True,
        system_id=system_id,
        component_id=component_id,
        message_type="STATUSTEXT",
    )


class BaseScenario:
    """Base class for all scenarios."""

    def __init__(self, scenario_id: str, drone_id: str = "UAV-01"):
        """
        Initialize base scenario.

        Args:
            scenario_id: Unique scenario identifier
            drone_id: Drone identifier
        """
        self.scenario_id = scenario_id
        self.drone_id = drone_id

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate drone events for this scenario.

        Returns:
            List of UAVEvent objects
        """
        raise NotImplementedError

    def get_ground_truth(self) -> GroundTruthRecord:
        """
        Get ground truth for this scenario.

        Returns:
            GroundTruthRecord
        """
        raise NotImplementedError

    def get_expected_alerts(self) -> List[str]:
        """
        Get expected alert rule IDs.

        Returns:
            List of rule IDs
        """
        raise NotImplementedError