# ============================================
# FILE: src/models/drone_state.py
# DESCRIPTION: Physical state of the drone for cyber-physical consistency
# ============================================

from dataclasses import dataclass, field
from typing import Optional, Dict


@dataclass
class DroneState:
    """Current physical state of the drone for cyber-physical consistency checks."""
    last_gps_position: Optional[Dict[str, float]] = None
    last_gps_time: float = 0.0
    last_imu_acceleration: Optional[Dict[str, float]] = None
    last_imu_time: float = 0.0
    last_velocity: Optional[Dict[str, float]] = None
    last_velocity_time: float = 0.0
    last_altitude: float = 0.0
    last_altitude_time: float = 0.0
    last_heading: float = 0.0
    last_heading_time: float = 0.0
    last_battery_voltage: float = 0.0
    last_battery_time: float = 0.0
    
    def update_gps(self, position: Dict[str, float], timestamp: float) -> None:
        """Update GPS position."""
        self.last_gps_position = position
        self.last_gps_time = timestamp
    
    def update_imu(self, acceleration: Dict[str, float], timestamp: float) -> None:
        """Update IMU acceleration."""
        self.last_imu_acceleration = acceleration
        self.last_imu_time = timestamp
    
    def update_velocity(self, velocity: Dict[str, float], timestamp: float) -> None:
        """Update velocity."""
        self.last_velocity = velocity
        self.last_velocity_time = timestamp
    
    def update_altitude(self, altitude: float, timestamp: float) -> None:
        """Update altitude."""
        self.last_altitude = altitude
        self.last_altitude_time = timestamp
    
    def update_heading(self, heading: float, timestamp: float) -> None:
        """Update heading."""
        self.last_heading = heading
        self.last_heading_time = timestamp
    
    def update_battery(self, voltage: float, timestamp: float) -> None:
        """Update battery voltage."""
        self.last_battery_voltage = voltage
        self.last_battery_time = timestamp
    
    def to_dict(self) -> dict:
        return {
            "last_gps_position": self.last_gps_position,
            "last_gps_time": self.last_gps_time,
            "last_imu_acceleration": self.last_imu_acceleration,
            "last_imu_time": self.last_imu_time,
            "last_velocity": self.last_velocity,
            "last_velocity_time": self.last_velocity_time,
            "last_altitude": self.last_altitude,
            "last_altitude_time": self.last_altitude_time,
            "last_heading": self.last_heading,
            "last_heading_time": self.last_heading_time,
            "last_battery_voltage": self.last_battery_voltage,
            "last_battery_time": self.last_battery_time
        }
