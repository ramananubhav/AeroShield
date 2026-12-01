"""
AERO-SHIELD Telemetry Manipulation Scenario
Sensor readings offset to deceive the ground station.
"""

import time
from typing import List

from src.models import UAVEvent
from src.models.ground_truth import GroundTruthRecord
from src.scenarios.base_scenario import BaseScenario, make_gps_event


def make_battery_event(timestamp: float, drone_id: str, voltage: float) -> UAVEvent:
    """Build a BATTERY UAVEvent with given voltage."""
    return UAVEvent(
        timestamp=timestamp,
        source="SCENARIO",
        drone_id=drone_id,
        event_type="BATTERY",
        severity="INFO",
        battery={"voltage": voltage, "current": 5.0, "remaining": 85},
        flight_mode="AUTO",
        armed=True,
        system_id=1,
        component_id=1,
        message_type="SYS_STATUS",
    )


class TelemetryManipulation(BaseScenario):
    """Battery voltage reading offset to hide/induce failure."""

    def __init__(self, drone_id: str = "UAV-01", voltage_offset: float = 5.0):
        """
        Initialize telemetry manipulation scenario.

        Args:
            drone_id: Drone identifier
            voltage_offset: Voltage offset applied during the attack
        """
        super().__init__("S04", drone_id)
        self.voltage_offset = voltage_offset
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for telemetry manipulation.

        Returns:
            List of UAVEvent objects
        """
        events = []
        base_time = time.time()

        for i in range(10):
            t = base_time + i
            events.append(make_gps_event(
                t, self.drone_id, 12.9716 + i * 0.00001, 77.5946 + i * 0.00001, 100.0
            ))
            events.append(make_battery_event(t, self.drone_id, 12.3))

        for i in range(3):
            t = base_time + 10.0 + i
            events.append(make_battery_event(
                t, self.drone_id, 12.3 + self.voltage_offset
            ))

        return events

    def get_ground_truth(self) -> GroundTruthRecord:
        """Get ground truth for this scenario."""
        return GroundTruthRecord(
            run_id=self.scenario_id,
            start_time=self.start_time,
            end_time=self.start_time + 15.0,
            is_attack=True,
            attack_type="telemetry_manipulation",
            attack_start=self.start_time + 10.0,
            attack_end=self.start_time + 13.0,
            description=f"Telemetry manipulation: voltage offset by {self.voltage_offset}V",
            expected_alerts=["R007"],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return ["R007"]