"""
AERO-SHIELD Benign Scenarios
Normal (benign) flight scenarios for validation.
"""

import time
from typing import List

from src.models import UAVEvent
from src.models.ground_truth import GroundTruthRecord
from src.scenarios.base_scenario import BaseScenario, make_gps_event, make_heartbeat_event


class NormalFlight(BaseScenario):
    """Standard mission with no anomalies."""

    def __init__(self, drone_id: str = "UAV-01", duration: float = 60.0):
        """
        Initialize normal flight scenario.

        Args:
            drone_id: Drone identifier
            duration: Flight duration in seconds
        """
        super().__init__("S00", drone_id)
        self.duration = duration
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for normal flight.

        Returns:
            List of UAVEvent objects
        """
        events = []
        base_time = time.time()

        for i in range(int(self.duration)):
            t = base_time + i
            lat = 12.9716 + i * 0.00001
            lon = 77.5946 + i * 0.00001
            alt = 100.0 + (i % 10) * 0.1

            events.append(make_gps_event(t, self.drone_id, lat, lon, alt))
            events.append(make_heartbeat_event(t, self.drone_id))

        return events

    def get_ground_truth(self) -> GroundTruthRecord:
        """Get ground truth for this scenario."""
        return GroundTruthRecord(
            run_id=self.scenario_id,
            start_time=self.start_time,
            end_time=self.start_time + self.duration,
            is_attack=False,
            attack_type=None,
            attack_start=0,
            attack_end=0,
            description="Normal flight with no anomalies",
            expected_alerts=[],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return []