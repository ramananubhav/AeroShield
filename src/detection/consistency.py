"""
AERO-SHIELD Cyber-Physical Consistency Engine
Cross-checks communication against physical sensor data.
"""

import math
import time
from typing import List, Optional

from src.models import UAVEvent, SecurityAlert
from src.models.drone_state import DroneState
from src.models.thresholds import Thresholds


class CyberPhysicalEngine:
    """Cross-checks communication against physical sensor data."""

    def __init__(self, thresholds: Optional[Thresholds] = None):
        """
        Initialize cyber-physical engine.

        Args:
            thresholds: Detection thresholds (uses defaults if None)
        """
        self.state = DroneState()
        self.thresholds = thresholds or Thresholds()

    def update(self, event: UAVEvent) -> List[SecurityAlert]:
        """
        Update state and check consistency.

        Args:
            event: New UAVEvent

        Returns:
            List of SecurityAlert objects from consistency checks
        """
        alerts = []

        if event.event_type == "GPS_POSITION":
            if event.position:
                self.state.update_gps(event.position, event.timestamp)
            alert = self._check_gps_imu(event)
            if alert:
                alerts.append(alert)
            alert = self._check_gps_velocity(event)
            if alert:
                alerts.append(alert)

        elif event.event_type == "ATTITUDE":
            attitude = event.attitude or {}
            accel = {
                "x": attitude.get("rollspeed", 0),
                "y": attitude.get("pitchspeed", 0),
                "z": attitude.get("yawspeed", 0),
            }
            self.state.update_imu(accel, event.timestamp)

        elif event.event_type == "GLOBAL_POSITION":
            if event.position:
                self.state.update_gps(event.position, event.timestamp)
            velocity = event.velocity or {}
            self.state.update_velocity(velocity, event.timestamp)
            position = event.position or {}
            altitude = position.get("alt", position.get("relative_alt", 0))
            self.state.update_altitude(altitude, event.timestamp)
            if event.heading is not None:
                self.state.update_heading(event.heading, event.timestamp)

            alert = self._check_gps_velocity(event)
            if alert:
                alerts.append(alert)

        elif event.event_type in ("SYSTEM_STATUS", "BATTERY"):
            voltage = self._get_battery_voltage(event)
            self.state.update_battery(voltage, event.timestamp)

        return alerts

    @staticmethod
    def _get_battery_voltage(event: UAVEvent) -> float:
        """Read battery voltage from typed or raw payload fields."""
        if event.battery and "voltage" in event.battery:
            return event.battery.get("voltage", 0)
        if event.raw_payload:
            return event.raw_payload.get("voltage_battery", event.raw_payload.get("voltage", 0))
        return 0

    def get_state(self) -> dict:
        """Get current drone state."""
        return self.state.to_dict()

    def _check_gps_imu(self, event: UAVEvent) -> Optional[SecurityAlert]:
        """Check GPS vs IMU consistency."""
        if not self.state.last_gps_position or not self.state.last_imu_acceleration:
            return None

        dt = event.timestamp - self.state.last_gps_time
        if dt <= 0 or dt > 5.0:  # Too old
            return None

        imu = self.state.last_imu_acceleration
        imu_magnitude = math.sqrt(imu['x'] ** 2 + imu['y'] ** 2 + imu['z'] ** 2)

        if imu_magnitude > self.thresholds.gps_imu_threshold:
            return self._make_alert(
                event=event,
                title="GPS/IMU disagreement",
                description=f"IMU acceleration ({imu_magnitude:.1f} m/s²) inconsistent with GPS",
                confidence=0.85,
                indicators=[
                    f"IMU acceleration: {imu_magnitude:.1f} m/s²",
                    f"GPS position: {event.position}",
                ],
                raw_data={"imu_magnitude": imu_magnitude, "location": event.position},
            )
        return None

    def _check_gps_velocity(self, event: UAVEvent) -> Optional[SecurityAlert]:
        """Check GPS vs velocity consistency."""
        if not self.state.last_gps_position or not self.state.last_velocity:
            return None

        dt = event.timestamp - self.state.last_gps_time
        if dt <= 0 or dt > 5.0:
            return None

        velocity = self.state.last_velocity
        speed = math.sqrt(velocity['vx'] ** 2 + velocity['vy'] ** 2 + velocity['vz'] ** 2)

        if speed > self.thresholds.gps_velocity_threshold:
            return self._make_alert(
                event=event,
                title="GPS/velocity inconsistency",
                description=f"Reported velocity ({speed:.1f} m/s) inconsistent with GPS",
                confidence=0.80,
                indicators=[
                    f"Velocity: {speed:.1f} m/s",
                    f"GPS position: {event.position}",
                ],
                raw_data={"speed": speed, "location": event.position},
            )
        return None

    def _check_position_mission(self, event: UAVEvent) -> Optional[SecurityAlert]:
        """Check position vs mission plan."""
        return None

    def _make_alert(self, event: UAVEvent, title: str, description: str,
                    confidence: float, indicators: List[str], raw_data: dict) -> SecurityAlert:
        return SecurityAlert(
            timestamp=event.timestamp,
            drone_id=event.drone_id,
            category="NAVIGATION",
            severity="HIGH",
            confidence=confidence,
            detector="cyber_physical_engine",
            rule_id="R009",
            flight_phase="UNKNOWN",
            title=title,
            description=description,
            indicators=indicators,
            evidence_ids=[eid for eid in (event.evidence_id, event.event_id) if eid],
            supporting_data={"related_events": [event.event_id], **raw_data},
            recommended_action="Verify GPS signal authenticity, check for spoofing",
        )