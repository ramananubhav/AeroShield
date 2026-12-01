"""
AERO-SHIELD Mission Deviation Scenario
Drone path diverges from the planned mission route.
"""

import time
from typing import List

from src.models import UAVEvent
from src.models.ground_truth import GroundTruthRecord
from src.scenarios.base_scenario import BaseScenario, make_gps_event


class MissionDeviation(BaseScenario):
    """Planned path vs actual path deviation."""

    def __init__(self, drone_id: str = "UAV-01", deviation: float = 100.0,
                 attack_start: float = 10.0):
        """
        Initialize mission deviation scenario.

        Args:
            drone_id: Drone identifier
            deviation: Lateral deviation magnitude in meters
            attack_start: Attack start offset in seconds
        """
        super().__init__("S11", drone_id)
        self.deviation = deviation
        self.attack_start = attack_start
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for mission deviation.

        Returns:
            List of UAVEvent objects
        """
        events = []
        base_time = time.time()

        for i in range(20):
            t = base_time + i
            if i >= self.attack_start:
                lat = 12.9716 + 0.0001 + (self.deviation / 111320) * (i - self.attack_start)
            else:
                lat = 12.9716 + i * 0.00001
                lon = 77.5946 + i * 0.00001
            events.append(make_gps_event(
                t, self.drone_id, lat, lon, 100.0,
                severity="WARNING" if i >= self.attack_start else "INFO",
            ))

        return events

    def get_ground_truth(self) -> GroundTruthRecord:
        """Get ground truth for this scenario."""
        return GroundTruthRecord(
            run_id=self.scenario_id,
            start_time=self.start_time,
            end_time=self.start_time + 20.0,
            is_attack=True,
            attack_type="mission_deviation",
            attack_start=self.start_time + self.attack_start,
            attack_end=self.start_time + 20.0,
            description="Mission deviation: path diverges from plan",
            expected_alerts=["R013"],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return ["R013"]