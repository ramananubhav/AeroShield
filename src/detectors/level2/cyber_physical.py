"""
AERO-SHIELD Level 2 Detectors — Cyber-Physical Consistency
Cross-checks communication against physical sensor data.
"""

import time
import logging
import math
from typing import List, Optional

from src.models import UAVEvent, UAVState, DetectionResult
from src.features.extractor import FeatureExtractor

logger = logging.getLogger(__name__)


class CyberPhysicalDetector:
    """Level 2: Cyber-physical consistency checks."""
    
    def __init__(self, config: dict = None):
        self.config = config or {}
        self.gps_imu_threshold = self.config.get("gps_imu_threshold", 5.0)
        self.gps_velocity_threshold = self.config.get("gps_velocity_threshold", 10.0)
        self.min_gps_satellites = self.config.get("min_gps_satellites", 6)
        self.min_gps_fix = self.config.get("min_gps_fix", 3)
        self.require_prior_gps_fix = bool(self.config.get("require_prior_gps_fix", False))

        # Merged Path B R009 sub-checks (Step 2). Thresholds mirror the legacy
        # implementations (RuleEngine._check_gps_imu_disagreement and
        # CyberPhysicalEngine thresholds) and are guarded by data presence so
        # they never fire on S00-S11.
        self.baro_alt_threshold = self.config.get("baro_alt_threshold", 300.0)
        self.imu_magnitude_threshold = self.config.get("imu_magnitude_threshold", 80.0)
        self.velocity_magnitude_threshold = self.config.get("velocity_magnitude_threshold", 30.0)
        self.max_cyber_physical_age = self.config.get("max_cyber_physical_age", 5.0)

        self.feature_extractor = FeatureExtractor()
        self._flat_attitude_streak = 0
        self._prev_speed: Optional[float] = None
        self._prev_speed_time: float = 0.0
        self._gps_lock_acquired: bool = False
    
    def check(self, event: UAVEvent, state: UAVState) -> List[DetectionResult]:
        """Run all cyber-physical consistency checks."""
        results = []
        features = self.feature_extractor.extract(state)
        
        # R009: GPS/IMU disagreement
        # Compare GPS-derived speed with IMU-derived motion
        if features.get("speed_total") is not None and state.last_attitude:
            gps_speed = features.get("speed_horizontal", 0.0)
            now = event.timestamp
            a_long = 0.0
            if self._prev_speed is not None and self._prev_speed_time > 0:
                dt = now - self._prev_speed_time
                if 0.05 <= dt <= 2.0:
                    a_long = (gps_speed - self._prev_speed) / dt
            self._prev_speed = gps_speed
            self._prev_speed_time = now

            # If GPS shows high speed but attitude doesn't show corresponding motion
            if gps_speed > self.gps_imu_threshold and features.get("position_speed", 0) >= 5.0:
                # Total tilt (pitch & roll) with deceleration flare gating (stage3-final)
                pitch = abs(state.last_attitude.get("pitch", 0.0))
                roll = abs(state.last_attitude.get("roll", 0.0))
                total_tilt = math.sqrt(pitch ** 2 + roll ** 2)

                # At high speed, we expect some attitude change
                expected_pitch = math.degrees(math.atan2(gps_speed, 100))  # rough estimate

                if a_long < -0.3 or total_tilt >= expected_pitch * 0.1:
                    self._flat_attitude_streak = 0
                else:
                    self._flat_attitude_streak += 1
                    if self._flat_attitude_streak >= 3:
                        results.append(DetectionResult(
                            rule_id="R009",
                            detector="cyber_physical",
                            category="NAVIGATION",
                            confidence=0.85,
                            description=f"GPS/IMU disagreement: GPS speed {gps_speed:.1f} m/s "
                                       f"but IMU tilt only {total_tilt:.1f}° (pitch {pitch:.1f}°, roll {roll:.1f}°)",
                            indicators=[
                                f"GPS horizontal speed: {gps_speed:.1f} m/s",
                                f"IMU pitch: {pitch:.1f}°",
                                f"IMU roll: {roll:.1f}°",
                                f"Total tilt: {total_tilt:.1f}°",
                                f"Longitudinal accel: {a_long:.2f} m/s²",
                                f"Expected pitch: ~{expected_pitch:.1f}°",
                                f"Inconsistency epochs: {self._flat_attitude_streak}",
                            ],
                            evidence={
                                "gps_speed": gps_speed,
                                "pitch": pitch,
                                "roll": roll,
                                "total_tilt": total_tilt,
                                "a_long": a_long,
                                "epochs": self._flat_attitude_streak,
                            },
                        ))
            else:
                self._flat_attitude_streak = 0
        
        # R009: GPS vs velocity cross-check
        if features.get("position_speed") and state.last_velocity:
            position_speed = features.get("position_speed", 0)
            velocity_speed = features.get("speed_horizontal", 0)
            
            if position_speed >= 5.0 and velocity_speed >= 1.0:
                discrepancy = abs(position_speed - velocity_speed)
                if discrepancy > self.gps_velocity_threshold:
                    results.append(DetectionResult(
                        rule_id="R009",
                        detector="cyber_physical",
                        category="NAVIGATION",
                        confidence=min(discrepancy / self.gps_velocity_threshold * 0.3, 1.0),
                        description=f"GPS vs velocity discrepancy: {discrepancy:.1f} m/s "
                                   f"(position-based: {position_speed:.1f}, "
                                   f"velocity-based: {velocity_speed:.1f})",
                        indicators=[
                            f"Position-derived speed: {position_speed:.1f} m/s",
                            f"Velocity-derived speed: {velocity_speed:.1f} m/s",
                            f"Discrepancy: {discrepancy:.1f} m/s",
                        ],
                        evidence={
                            "position_speed": position_speed,
                            "velocity_speed": velocity_speed,
                        },
                    ))

        # R009 (merged, Step 2): GPS-alt vs baro-alt disagreement.
        # Mirrors Path B RuleEngine._check_gps_imu_disagreement.
        baro_alt = (event.raw_payload or {}).get("baro_alt")
        if event.position and "alt" in event.position and baro_alt is not None:
            try:
                gps_alt = float(event.position["alt"])
                baro_alt_f = float(baro_alt)
            except (TypeError, ValueError):
                pass
            else:
                difference = abs(gps_alt - baro_alt_f)
                if difference > self.baro_alt_threshold:
                    results.append(DetectionResult(
                        rule_id="R009",
                        detector="cyber_physical",
                        category="NAVIGATION",
                        confidence=0.70,
                        description=f"GPS vs baro-altitude disagreement: {difference:.1f} m",
                        indicators=[
                            f"GPS altitude: {gps_alt:.1f} m",
                            f"Barometric altitude: {baro_alt_f:.1f} m",
                            f"Difference: {difference:.1f} m",
                        ],
                        evidence={
                            "reason_code": "GPS_BARO_DISC",
                            "gps_alt": gps_alt,
                            "baro_alt": baro_alt_f,
                            "difference": difference,
                        },
                    ))

        # R009 (merged, Step 2): IMU angular-rate magnitude spike.
        # Mirrors Path B CyberPhysicalEngine._check_gps_imu.
        if state.last_position and state.last_attitude:
            dt = event.timestamp - state.last_position_time
            if 0 < dt <= self.max_cyber_physical_age:
                rollspeed = state.last_attitude.get("rollspeed", 0)
                pitchspeed = state.last_attitude.get("pitchspeed", 0)
                yawspeed = state.last_attitude.get("yawspeed", 0)
                if (event.raw_payload or {}).get("imu_rates_unit") == "rad/s":
                    rollspeed = math.degrees(rollspeed)
                    pitchspeed = math.degrees(pitchspeed)
                    yawspeed = math.degrees(yawspeed)
                imu_magnitude = math.sqrt(rollspeed ** 2 + pitchspeed ** 2 + yawspeed ** 2)
                if imu_magnitude > self.imu_magnitude_threshold:
                    results.append(DetectionResult(
                        rule_id="R009",
                        detector="cyber_physical",
                        category="NAVIGATION",
                        confidence=0.85,
                        description=f"Suspicious IMU angular-rate magnitude: {imu_magnitude:.1f} deg/s",
                        indicators=[
                            f"IMU angular-rate magnitude: {imu_magnitude:.1f} deg/s",
                            f"Roll rate: {rollspeed:.2f}, Pitch rate: {pitchspeed:.2f}, Yaw rate: {yawspeed:.2f}",
                        ],
                        evidence={
                            "reason_code": "IMU_ACCEL_DISC",
                            "imu_magnitude": imu_magnitude,
                            "rollspeed": rollspeed,
                            "pitchspeed": pitchspeed,
                            "yawspeed": yawspeed,
                        },
                    ))

        # R009 (merged, Step 2): velocity magnitude spike.
        # Mirrors Path B CyberPhysicalEngine._check_gps_velocity.
        if state.last_position and state.last_velocity:
            dt = event.timestamp - state.last_position_time
            if 0 < dt <= self.max_cyber_physical_age:
                velocity_speed = features.get("speed_total") or 0
                if velocity_speed > self.velocity_magnitude_threshold:
                    results.append(DetectionResult(
                        rule_id="R009",
                        detector="cyber_physical",
                        category="NAVIGATION",
                        confidence=0.80,
                        description=f"High GPS velocity magnitude: {velocity_speed:.1f} m/s",
                        indicators=[f"Velocity magnitude: {velocity_speed:.1f} m/s"],
                        evidence={
                            "reason_code": "GPS_VEL_DISC",
                            "speed_total": velocity_speed,
                        },
                    ))

        # GPS quality check
        if state.last_gps_quality:
            fix_type = state.last_gps_quality.get("fix_type", 0)
            satellites = state.last_gps_quality.get("satellites", 0)

            if fix_type >= self.min_gps_fix and satellites >= self.min_gps_satellites:
                self._gps_lock_acquired = True
            elif not self.require_prior_gps_fix or self._gps_lock_acquired:
                if fix_type < self.min_gps_fix:
                    results.append(DetectionResult(
                        rule_id="R011",
                        detector="cyber_physical",
                        category="TELEMETRY",
                        confidence=0.5,
                        description=f"Poor GPS fix: type {fix_type} (min {self.min_gps_fix})",
                        indicators=[
                            f"Fix type: {fix_type}",
                            f"Satellites: {satellites}",
                        ],
                        evidence={"fix_type": fix_type, "satellites": satellites},
                    ))

                if satellites < self.min_gps_satellites:
                    results.append(DetectionResult(
                        rule_id="R011",
                        detector="cyber_physical",
                        category="TELEMETRY",
                        confidence=0.4,
                        description=f"Low satellite count: {satellites} (min {self.min_gps_satellites})",
                        indicators=[f"Satellites: {satellites}"],
                        evidence={"satellites": satellites},
                    ))
        
        return results
    
    def reset(self):
        """Reset cyber-physical detector state."""
        self.feature_extractor.reset()
        self._flat_attitude_streak = 0
        self._prev_speed = None
        self._prev_speed_time = 0.0
        self._gps_lock_acquired = False
