"""
AERO-SHIELD Command Injection Scenarios
Unauthorized MAVLink command and mode-change injection.
"""

import time
from typing import List

from src.models import UAVEvent
from src.models.ground_truth import GroundTruthRecord
from src.scenarios.base_scenario import BaseScenario, make_gps_event, make_command_event


class CommandInjectionAlt(BaseScenario):
    """Unauthorized altitude command."""

    def __init__(self, drone_id: str = "UAV-01", target_alt: float = 200.0):
        """
        Initialize command injection altitude scenario.

        Args:
            drone_id: Drone identifier
            target_alt: Unauthorized target altitude
        """
        super().__init__("S06", drone_id)
        self.target_alt = target_alt
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for command injection (altitude).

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

        # Inject unauthorized altitude command
        inject_time = base_time + 10.0
        events.append(make_command_event(
            inject_time,
            self.drone_id,
            {
                "command": 178,  # DO_CHANGE_SPEED
                "param1": 0,
                "param2": self.target_alt,  # Unauthorized altitude
                "target_system": 1,
                "target_component": 1,
            },
        ))

        # Continue flight
        for i in range(1, 6):
            t = inject_time + i
            events.append(make_gps_event(
                t, self.drone_id,
                12.9716 + 0.0001 + i * 0.00001,
                77.5946 + 0.0001 + i * 0.00001,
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
            attack_type="command_injection",
            attack_start=self.start_time + 10.0,
            attack_end=self.start_time + 10.1,
            description=f"Command injection: unauthorized altitude command to {self.target_alt}m",
            expected_alerts=["R008"],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return ["R008"]


class CommandInjectionMode(BaseScenario):
    """Unauthorized mode change."""

    def __init__(self, drone_id: str = "UAV-01", target_mode: str = "RTL"):
        """
        Initialize command injection mode scenario.

        Args:
            drone_id: Drone identifier
            target_mode: Unauthorized target mode
        """
        super().__init__("S02", drone_id)
        self.target_mode = target_mode
        self.start_time = time.time()

    def generate_events(self) -> List[UAVEvent]:
        """
        Generate events for command injection (mode).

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

        # Inject unauthorized mode change
        inject_time = base_time + 10.0
        events.append(make_command_event(
            inject_time,
            self.drone_id,
            {
                "command": 176,  # DO_SET_MODE
                "param1": 1,
                "param2": 6,  # RTL mode
                "target_system": 1,
                "target_component": 1,
            },
        ))

        return events

    def get_ground_truth(self) -> GroundTruthRecord:
        """Get ground truth for this scenario."""
        return GroundTruthRecord(
            run_id=self.scenario_id,
            start_time=self.start_time,
            end_time=self.start_time + 15.0,
            is_attack=True,
            attack_type="command_injection",
            attack_start=self.start_time + 10.0,
            attack_end=self.start_time + 10.1,
            description=f"Command injection: unauthorized mode change to {self.target_mode}",
            expected_alerts=["R006"],
        )

    def get_expected_alerts(self) -> List[str]:
        """Get expected alert rule IDs."""
        return ["R006"]