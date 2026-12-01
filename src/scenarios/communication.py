"""
AERO-SHIELD MAVLink Anomaly Scenario
Unknown system ID appears mid-flight.
"""

import time
from typing import List

from src.models import UAVEvent
from src.models.ground_truth import GroundTruthRecord
from src.scenarios.base_scenario import BaseScenario, make_gps_event


class MAVLinkAnomaly(BaseScenario):
    """Unknown system ID appears during flight."""

    def __init__(self, drone_id: str = "UAV-01", anomaly_system_id: int = 99):
        """
        Initialize MAVLink anomaly scenario.

        Args:
            drone_id: Drone identifier
            anomaly_system_id: Unknown system ID used during the attack
        """
        super().__init__("S03", drone_id)
        self.anomaly_system_id = anomaly_system_id
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for MAVLink anomaly.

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

        for i in range(3):
            t = base_time + 10.0 + i
            event = make_gps_event(
                t, self.drone_id,
                12.9716 + 0.0001 + i * 0.00001,
                77.5946 + 0.0001 + i * 0.00001,
                100.0,
                severity="WARNING",
                system_id=self.anomaly_system_id,
            )
            events.append(event)

        return events

    def get_ground_truth(self) -> GroundTruthRecord:
        """Get ground truth for this scenario."""
        return GroundTruthRecord(
            run_id=self.scenario_id,
            start_time=self.start_time,
            end_time=self.start_time + 15.0,
            is_attack=True,
            attack_type="mavlink_anomaly",
            attack_start=self.start_time + 10.0,
            attack_end=self.start_time + 13.0,
            description="MAVLink anomaly: unknown system ID appears",
            expected_alerts=["R004"],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return ["R004"]