"""
AERO-SHIELD Integrity Scenarios
Firmware tampering and configuration tampering attacks.
"""

import time
from typing import List

from src.models import UAVEvent
from src.models.ground_truth import GroundTruthRecord
from src.scenarios.base_scenario import BaseScenario, make_gps_event, make_param_event


class FirmwareTamper(BaseScenario):
    """Firmware version mismatch (tampered image)."""

    def __init__(self, drone_id: str = "UAV-01", baseline_version: str = "ArduCopter V3.2.1",
                 tampered_version: str = "ArduCopter V3.2.1-TAMPERED",
                 attack_start: float = 10.0):
        """
        Initialize firmware tamper scenario.

        Args:
            drone_id: Drone identifier
            baseline_version: Expected firmware version
            tampered_version: Tampered firmware version
            attack_start: Attack start offset in seconds
        """
        super().__init__("S09", drone_id)
        self.baseline_version = baseline_version
        self.tampered_version = tampered_version
        self.attack_start = attack_start
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for firmware tampering.

        Returns:
            List of UAVEvent objects
        """
        events = []
        base_time = time.time()

        events.append(make_param_event(
            base_time, self.drone_id, "FIRMWARE_VERSION", self.baseline_version
        ))

        for i in range(10):
            t = base_time + i
            events.append(make_gps_event(
                t, self.drone_id, 12.9716 + i * 0.00001, 77.5946 + i * 0.00001, 100.0
            ))

        events.append(make_param_event(
            base_time + self.attack_start,
            self.drone_id,
            "FIRMWARE_VERSION",
            self.tampered_version,
        ))

        return events

    def get_ground_truth(self) -> GroundTruthRecord:
        """Get ground truth for this scenario."""
        return GroundTruthRecord(
            run_id=self.scenario_id,
            start_time=self.start_time,
            end_time=self.start_time + 15.0,
            is_attack=True,
            attack_type="firmware_tampering",
            attack_start=self.start_time + self.attack_start,
            attack_end=self.start_time + self.attack_start + 0.1,
            description="Firmware tampering: version mismatch detected",
            expected_alerts=["R014"],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return ["R014"]


class ConfigTamper(BaseScenario):
    """Critical configuration parameters changed (geofence disabled)."""

    CRITICAL_PARAMS = {
        "FENCE_ENABLE": [(1, 0)],
        "RTL_ALT": [(1500, 50)],
        "FS_BATT_ENABLE": [(1, 0)],
    }

    def __init__(self, drone_id: str = "UAV-01", attack_start: float = 10.0):
        """
        Initialize config tamper scenario.

        Args:
            drone_id: Drone identifier
            attack_start: Attack start offset in seconds
        """
        super().__init__("S10", drone_id)
        self.attack_start = attack_start
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for config tampering.

        Returns:
            List of UAVEvent objects
        """
        events = []
        base_time = time.time()

        events.append(make_param_event(base_time, self.drone_id, "FENCE_ENABLE", 1))
        events.append(make_param_event(base_time, self.drone_id, "RTL_ALT", 1500))
        events.append(make_param_event(base_time, self.drone_id, "FS_BATT_ENABLE", 1))

        for i in range(10):
            t = base_time + i
            events.append(make_gps_event(
                t, self.drone_id, 12.9716 + i * 0.00001, 77.5946 + i * 0.00001, 100.0
            ))

        events.append(make_param_event(base_time + self.attack_start, self.drone_id, "FENCE_ENABLE", 0))
        events.append(make_param_event(base_time + self.attack_start, self.drone_id, "RTL_ALT", 50))
        events.append(make_param_event(base_time + self.attack_start, self.drone_id, "FS_BATT_ENABLE", 0))

        return events

    def get_ground_truth(self) -> GroundTruthRecord:
        """Get ground truth for this scenario."""
        return GroundTruthRecord(
            run_id=self.scenario_id,
            start_time=self.start_time,
            end_time=self.start_time + 15.0,
            is_attack=True,
            attack_type="config_tampering",
            attack_start=self.start_time + self.attack_start,
            attack_end=self.start_time + self.attack_start + 0.1,
            description="Config tampering: critical parameters changed",
            expected_alerts=["R014"],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return ["R014"]