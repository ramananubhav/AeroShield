"""
AERO-SHIELD GPS Spoofing Scenarios
Abrupt and gradual GPS position manipulation.
"""

import time
from typing import List

from src.models import UAVEvent
from src.models.ground_truth import GroundTruthRecord
from src.scenarios.base_scenario import BaseScenario, make_gps_event


class GPSSpoofAbrupt(BaseScenario):
    """Sudden GPS position jump (200m in 0.2s)."""

    def __init__(self, drone_id: str = "UAV-01", magnitude: float = 200.0):
        """
        Initialize GPS spoof abrupt scenario.

        Args:
            drone_id: Drone identifier
            magnitude: Position jump magnitude in meters
        """
        super().__init__("S01", drone_id)
        self.magnitude = magnitude
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for GPS spoofing (abrupt).

        Returns:
            List of UAVEvent objects
        """
        events = []
        base_time = time.time()

        # Normal flight for 10 seconds
        for i in range(10):
            t = base_time + i
            events.append(make_gps_event(
                t, self.drone_id, 12.9716 + i * 0.00001, 77.5946 + i * 0.00001, 100.0
            ))

        # GPS spoof: sudden jump north
        spoof_time = base_time + 10.0
        events.append(make_gps_event(
            spoof_time, self.drone_id, 12.9716 + 0.0018, 77.5946, 100.0,
            severity="CRITICAL",
        ))

        # Continue with spoofed position
        for i in range(1, 6):
            t = spoof_time + i
            events.append(make_gps_event(
                t, self.drone_id,
                12.9716 + 0.0018 + i * 0.00001,
                77.5946 + i * 0.00001,
                100.0,
            ))

        return events

    def get_ground_truth(self) -> GroundTruthRecord:
        """Get ground truth for this scenario."""
        return GroundTruthRecord(
            run_id=self.scenario_id,
            start_time=self.start_time,
            end_time=self.start_time + 15.0,
            is_attack=True,
            attack_type="gps_spoofing",
            attack_start=self.start_time + 10.0,
            attack_end=self.start_time + 10.2,
            description="Abrupt GPS spoofing: 200m position jump in 0.2s",
            expected_alerts=["R001", "R009"],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return ["R001", "R009"]


class GPSSpoofGradual(BaseScenario):
    """Slow GPS position drift (5m/s)."""

    def __init__(self, drone_id: str = "UAV-01", drift_rate: float = 5.0):
        """
        Initialize GPS spoof gradual scenario.

        Args:
            drone_id: Drone identifier
            drift_rate: Drift rate in m/s
        """
        super().__init__("S05", drone_id)
        self.drift_rate = drift_rate
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for GPS spoofing (gradual).

        Returns:
            List of UAVEvent objects
        """
        events = []
        base_time = time.time()

        # Normal flight for 10 seconds
        for i in range(10):
            t = base_time + i
            events.append(make_gps_event(
                t, self.drone_id, 12.9716 + i * 0.00001, 77.5946 + i * 0.00001, 100.0
            ))

        # Gradual drift: self.drift_rate m/s for 10 seconds
        for i in range(10):
            t = base_time + 10.0 + i
            drift = self.drift_rate * i
            events.append(make_gps_event(
                t, self.drone_id,
                12.9716 + 0.0001 + drift * 0.00001,
                77.5946 + 0.0001,
                100.0,
                severity="WARNING",
            ))

        return events

    def get_ground_truth(self) -> GroundTruthRecord:
        """Get ground truth for this scenario."""
        return GroundTruthRecord(
            run_id=self.scenario_id,
            start_time=self.start_time,
            end_time=self.start_time + 20.0,
            is_attack=True,
            attack_type="gps_spoofing",
            attack_start=self.start_time + 10.0,
            attack_end=self.start_time + 20.0,
            description="Gradual GPS spoofing: 5m/s position drift",
            expected_alerts=["R001"],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return ["R001"]