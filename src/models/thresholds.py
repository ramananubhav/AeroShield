# ============================================
# FILE: src/models/thresholds.py
# DESCRIPTION: Flight-phase adaptive thresholds
# ============================================

from dataclasses import dataclass, field
from typing import Dict


@dataclass
class Thresholds:
    """Flight-phase adaptive detection thresholds."""
    max_speed: float = 25.0              # m/s
    max_climb_rate: float = 10.0         # m/s
    max_position_jump: float = 50.0      # meters
    gps_imu_threshold: float = 50.0      # m/s^2 difference
    gps_velocity_threshold: float = 30.0  # m/s difference
    min_battery_voltage: float = 10.0    # volts
    max_message_rate: float = 180.0      # Hz
    
    # Phase-specific overrides
    phase_thresholds: Dict[str, Dict[str, float]] = field(default_factory=lambda: {
        "TAKEOFF": {"max_speed": 5.0, "max_climb_rate": 5.0, "max_position_jump": 2.0},
        "CLIMB": {"max_speed": 10.0, "max_climb_rate": 8.0, "max_position_jump": 5.0},
        "CRUISE": {"max_speed": 25.0, "max_climb_rate": 3.0, "max_position_jump": 10.0},
        "MANEUVER": {"max_speed": 15.0, "max_climb_rate": 3.0, "max_position_jump": 15.0},
        "DESCENT": {"max_speed": 10.0, "max_climb_rate": 5.0, "max_position_jump": 5.0},
        "LANDING": {"max_speed": 4.0, "max_climb_rate": 2.0, "max_position_jump": 2.0},
        "RTL": {"max_speed": 15.0, "max_climb_rate": 5.0, "max_position_jump": 10.0},
        "LOITER": {"max_speed": 3.0, "max_climb_rate": 2.0, "max_position_jump": 3.0},
    })
    
    def get_phase_threshold(self, phase: str, key: str) -> float:
        """Get threshold for a specific phase, falling back to default."""
        if phase in self.phase_thresholds and key in self.phase_thresholds[phase]:
            return self.phase_thresholds[phase][key]
        return getattr(self, key, float('inf'))
