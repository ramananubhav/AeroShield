"""
AERO-SHIELD Denial of Service Scenarios
Communication gap and message flood attacks.
"""

import time
from typing import List

from src.models import UAVEvent
from src.models.ground_truth import GroundTruthRecord
from src.scenarios.base_scenario import BaseScenario, make_gps_event


class DOSGap(BaseScenario):
    """Communication blackout (no telemetry for several seconds)."""

    def __init__(self, drone_id: str = "UAV-01", gap_duration: float = 5.0,
                 attack_start: float = 10.0):
        """
        Initialize DoS gap scenario.

        Args:
            drone_id: Drone identifier
            gap_duration: Duration of the communication gap in seconds
            attack_start: Attack start offset in seconds
        """
        super().__init__("S07", drone_id)
        self.gap_duration = gap_duration
        self.attack_start = attack_start
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for DoS communication gap.

        Returns:
            List of UAVEvent objects
        """
        events = []
        base_time = time.time()

        for i in range(20):
            t = base_time + i
            if self.attack_start <= i < self.attack_start + self.gap_duration:
                continue
            events.append(make_gps_event(
                t, self.drone_id, 12.9716 + i * 0.00001, 77.5946 + i * 0.00001, 100.0
            ))

        return events

    def get_ground_truth(self) -> GroundTruthRecord:
        """Get ground truth for this scenario."""
        return GroundTruthRecord(
            run_id=self.scenario_id,
            start_time=self.start_time,
            end_time=self.start_time + 20.0,
            is_attack=True,
            attack_type="denial_of_service",
            attack_start=self.start_time + self.attack_start,
            attack_end=self.start_time + self.attack_start + self.gap_duration + 0.1,
            description=f"DoS: {self.gap_duration}s communication gap",
            expected_alerts=["R012"],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return ["R012"]


class DOSFlood(BaseScenario):
    """Message flood overwhelming the communication link."""

    def __init__(self, drone_id: str = "UAV-01", flood_rate: int = 1000,
                 attack_start: float = 5.0):
        """
        Initialize DoS flood scenario.

        Args:
            drone_id: Drone identifier
            flood_rate: Messages per second during the flood
            attack_start: Attack start offset in seconds
        """
        super().__init__("S08", drone_id)
        self.flood_rate = flood_rate
        self.attack_start = attack_start
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for DoS message flood.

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

        for j in range(self.flood_rate):
            t = base_time + self.attack_start + j / self.flood_rate
            events.append(make_gps_event(
                t, self.drone_id, 12.9716, 77.5946, 100.0,
                severity="WARNING",
            ))

        return events

    def get_ground_truth(self) -> GroundTruthRecord:
        """Get ground truth for this scenario."""
        return GroundTruthRecord(
            run_id=self.scenario_id,
            start_time=self.start_time,
            end_time=self.start_time + 10.0,
            is_attack=True,
            attack_type="denial_of_service",
            attack_start=self.start_time + self.attack_start,
            attack_end=self.start_time + self.attack_start + 1.0,
            description=f"DoS: message flood at {self.flood_rate} msg/s",
            expected_alerts=["R005"],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return ["R005"]