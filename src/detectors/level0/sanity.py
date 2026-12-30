"""
AERO-SHIELD Level 0 Detectors — Sanity Checks
Fast, always-active checks for impossible values and state combinations.
"""

import time
import logging
import math
from typing import List, Optional

from src.models import UAVEvent, UAVState, DetectionResult
from src.features.extractor import FeatureExtractor

logger = logging.getLogger(__name__)


class SanityDetector:
    """Level 0: Sanity checks for impossible values."""
    
    def __init__(self, config: dict = None):
        self.config = config or {}
        self.max_position_speed = self.config.get("max_position_speed", 25.0)
        self.max_velocity = self.config.get("max_velocity", 25.0)
        self.max_climb_rate = self.config.get("max_climb_rate", 10.0)
        self.min_battery_voltage = self.config.get("min_battery_voltage", 10.0)
        self.max_altitude = self.config.get("max_altitude", 10000.0)
        self.feature_extractor = FeatureExtractor()
    
    def check(self, event: UAVEvent, state: UAVState) -> List[DetectionResult]:
        """Run all sanity checks on the event."""
        results = []
        
        # Update features
        features = self.feature_extractor.extract(state)
        
        # R001: Impossible position change
        if features.get("position_speed", 0) > self.max_position_speed:
            results.append(DetectionResult(
                rule_id="R001",
                detector="sanity",
                category="NAVIGATION",
                confidence=min(features["position_speed"] / self.max_position_speed * 0.5, 1.0),
                description=f"Impossible position change: {features['position_speed']:.1f} m/s "
                           f"(max {self.max_position_speed} m/s)",
                indicators=[
                    f"Position speed: {features['position_speed']:.1f} m/s",
                    f"Distance: {features.get('distance_from_prev', 0):.1f} m",
                ],
                evidence={"position_speed": features["position_speed"]},
            ))
        
        # R002: Impossible velocity
        if features.get("speed_total", 0) > self.max_velocity:
            results.append(DetectionResult(
                rule_id="R002",
                detector="sanity",
                category="NAVIGATION",
                confidence=min(features["speed_total"] / self.max_velocity * 0.5, 1.0),
                description=f"Impossible velocity: {features['speed_total']:.1f} m/s "
                           f"(max {self.max_velocity} m/s)",
                indicators=[
                    f"Speed total: {features['speed_total']:.1f} m/s",
                    f"Speed horizontal: {features.get('speed_horizontal', 0):.1f} m/s",
                    f"Speed vertical: {features.get('speed_vertical', 0):.1f} m/s",
                ],
                evidence={"speed_total": features["speed_total"]},
            ))
        
        # R003: Impossible altitude change
        if features.get("speed_vertical", 0) > self.max_climb_rate:
            results.append(DetectionResult(
                rule_id="R003",
                detector="sanity",
                category="NAVIGATION",
                confidence=min(features["speed_vertical"] / self.max_climb_rate * 0.5, 1.0),
                description=f"Impossible climb rate: {features['speed_vertical']:.1f} m/s "
                           f"(max {self.max_climb_rate} m/s)",
                indicators=[f"Vertical speed: {features['speed_vertical']:.1f} m/s"],
                evidence={"speed_vertical": features["speed_vertical"]},
            ))
        
        # R007: Low battery voltage (< 10V) or high voltage anomaly (> 16V)
        # 99.9V is the sentinel "no data" value — skip it
        battery_voltage = features.get("battery_voltage", 99.9)
        if battery_voltage >= 99.0:
            pass  # No battery data available
        elif battery_voltage < self.min_battery_voltage:
            results.append(DetectionResult(
                rule_id="R007",
                detector="sanity",
                category="TELEMETRY",
                confidence=0.7,
                description=f"Low battery voltage: {battery_voltage:.1f}V "
                           f"(min {self.min_battery_voltage}V)",
                indicators=[f"Voltage: {battery_voltage:.1f}V"],
                evidence={"battery_voltage": battery_voltage, "reason_code": "BATT_UNDER_10"},
            ))
        elif battery_voltage > 16.0:
            results.append(DetectionResult(
                rule_id="R007",
                detector="sanity",
                category="TELEMETRY",
                confidence=0.7,
                description=f"Abnormal battery voltage: {battery_voltage:.1f}V "
                           f"(expected ~12V, max ~16V)",
                indicators=[f"Voltage: {battery_voltage:.1f}V"],
                evidence={"battery_voltage": battery_voltage, "reason_code": "BATT_OVER_16"},
            ))
        
        # R011: Sensor range violation
        if features.get("alt", 0) > self.max_altitude:
            results.append(DetectionResult(
                rule_id="R011",
                detector="sanity",
                category="TELEMETRY",
                confidence=0.8,
                description=f"Altitude exceeds maximum: {features['alt']:.0f}m "
                           f"(max {self.max_altitude}m)",
                indicators=[f"Altitude: {features['alt']:.0f}m"],
                evidence={"altitude": features["alt"], "reason_code": "ALT_GT_10K"},
            ))
        
        return results
    
    def reset(self):
        """Reset sanity detector state."""
        self.feature_extractor.reset()
