"""
AERO-SHIELD Risk Fusion Engine
Combines detector outputs into risk scores with temporal persistence and confidence decay.
"""

import time
import logging
from typing import List, Dict
from collections import defaultdict

from src.models import DetectionResult, SecurityAlert

logger = logging.getLogger(__name__)


class RiskFusionEngine:
    """Fuses detection results into risk scores and generates alerts."""
    
    def __init__(self, config: dict = None):
        self.config = config or {}
        self.risk_scores = self.config.get("risk_scores", {
            "communication": 70,
            "navigation": 95,
            "command": 95,
            "telemetry": 60,
            "mission": 80,
            "integrity": 85,
            "cyber_physical": 85,
        })
        self.decay_rates = self.config.get("decay_rates", {
            "communication": 0.1,
            "navigation": 0.02,
            "command": 0.02,
            "telemetry": 0.05,
            "mission": 0.02,
            "integrity": 0.02,
            "cyber_physical": 0.02,
        })
        self.risk_levels = self.config.get("risk_levels", {
            "LOW": [0, 30],
            "ELEVATED": [31, 60],
            "HIGH": [61, 80],
            "CRITICAL": [81, 100],
        })
        
        self.current_risk = 0.0
        self.risk_history: List[tuple] = []  # (timestamp, risk_score)
        self.active_indicators: Dict[str, float] = defaultdict(float)  # category -> last_seen_time
        self.alert_threshold = float(self.config.get("alert_threshold", 15.0))
        self.min_confidence = float(self.config.get("min_confidence", 0.3))
    
    def fuse(self, detections: List[DetectionResult], timestamp: float = None) -> (float, str):
        """
        Fuse detection results into a single risk score.
        Returns (risk_score, risk_level).
        """
        if timestamp is None:
            timestamp = time.time()
        
        # Apply decay
        self._apply_decay(timestamp)
        
        # Add new detections
        for detection in detections:
            if detection.confidence < self.min_confidence:
                continue  # Skip low-confidence detections
            
            category = detection.category.lower()
            points = self._risk_points(category)
            
            # Weight by confidence
            weighted_points = points * detection.confidence
            
            # Add to current risk
            self.current_risk += weighted_points
            
            # Track active indicator
            self.active_indicators[category] = timestamp
            
            logger.debug(f"Detection: {detection.rule_id} +{weighted_points:.1f} "
                        f"(confidence: {detection.confidence:.2f})")
        
        # Cap at 100
        self.current_risk = min(self.current_risk, 100.0)
        
        # Record history
        self.risk_history.append((timestamp, self.current_risk))
        
        # Determine risk level
        risk_level = self._get_risk_level(self.current_risk)
        
        return self.current_risk, risk_level
    
    def _risk_points(self, category: str) -> float:
        """
        Resolve risk points for a detection category.

        Looks up the canonical category token first, then falls back to the
        legacy suffixed keys ("navigation_anomaly", etc.) so older configs
        keep working.

        Args:
            category: Lowercased detection category (e.g. "navigation")

        Returns:
            Float risk points for the category
        """
        for suffix in ("", "_anomaly", "_deviation", "_violation", "_inconsistency"):
            key = category + suffix
            if key in self.risk_scores:
                return float(self.risk_scores[key])
        return 10.0

    def _decay_rate_for(self, category: str) -> float:
        """
        Resolve decay rate for a detection category.

        Args:
            category: Lowercased detection category (e.g. "navigation")

        Returns:
            Float decay rate (points per second)
        """
        for suffix in ("", "_anomaly", "_deviation", "_violation", "_inconsistency"):
            key = category + suffix
            if key in self.decay_rates:
                return float(self.decay_rates[key])
        return 0.3

    def should_alert(self) -> bool:
        """Check if current risk warrants an alert."""
        return self.current_risk >= self.alert_threshold
    
    def create_alert(self, detections: List[DetectionResult], 
                     flight_phase: str = "UNKNOWN") -> SecurityAlert:
        """Create a security alert from current detections."""
        if not detections:
            return None
        
        # Find highest confidence detection
        primary = max(detections, key=lambda d: d.confidence)
        
        # Build indicators list
        indicators = []
        for d in detections:
            indicators.extend(d.indicators)
        
        # Build supporting data
        supporting_data = {
            "risk_score": self.current_risk,
            "risk_level": self._get_risk_level(self.current_risk),
            "detection_count": len(detections),
            "categories": list(set(d.category for d in detections)),
        }
        
        # Determine severity
        risk_level = self._get_risk_level(self.current_risk)
        severity_map = {
            "LOW": "LOW",
            "ELEVATED": "MEDIUM",
            "HIGH": "HIGH",
            "CRITICAL": "CRITICAL",
        }
        severity = severity_map.get(risk_level, "MEDIUM")
        
        # Build recommended action
        recommended_action = self._get_recommended_action(primary.category, severity)
        
        alert = SecurityAlert(
            timestamp=time.time(),
            drone_id="UAV-01",
            flight_id="FLIGHT-001",
            category=primary.category,
            severity=severity,
            confidence=primary.confidence,
            detector=primary.detector,
            rule_id=primary.rule_id,
            flight_phase=flight_phase,
            title=f"{primary.category} Anomaly Detected",
            description=primary.description,
            indicators=indicators[:10],  # Limit to 10
            supporting_data=supporting_data,
            detection_latency_ms=0.0,  # Will be set by caller
            recommended_action=recommended_action,
        )
        
        return alert
    
    def _apply_decay(self, timestamp: float):
        """Apply time-based decay to risk score."""
        if not self.risk_history:
            return
        
        last_time = self.risk_history[-1][0]
        dt = timestamp - last_time
        
        if dt <= 0:
            return
        
        # Decay each active indicator
        total_decay = 0.0
        for category, last_seen in list(self.active_indicators.items()):
            time_since_seen = timestamp - last_seen
            decay_rate = self._decay_rate_for(category)
            total_decay += decay_rate * time_since_seen
        
        self.current_risk = max(0.0, self.current_risk - total_decay)
    
    def _get_risk_level(self, score: float) -> str:
        """Get risk level string from score."""
        if not self.risk_levels:
            return "LOW"
        # Bands are checked from lowest lower-bound upward; a score above every
        # band maps to the highest level.
        ordered = sorted(self.risk_levels.items(), key=lambda item: item[1][0])
        level = ordered[0][0]
        for candidate, (low, _) in ordered:
            if score >= low:
                level = candidate
        return level
    
    def _get_recommended_action(self, category: str, severity: str) -> str:
        """Get recommended action based on category and severity."""
        actions = {
            "COMMUNICATION": {
                "LOW": "Monitor communication patterns",
                "MEDIUM": "Verify communication source integrity",
                "HIGH": "Check for unauthorized devices on the link",
                "CRITICAL": "Switch to manual control, investigate communication breach",
            },
            "NAVIGATION": {
                "LOW": "Monitor GPS signal quality",
                "MEDIUM": "Cross-check GPS with IMU data",
                "HIGH": "Verify GPS signal authenticity, check for spoofing",
                "CRITICAL": "Switch to manual control, GPS spoofing suspected",
            },
            "COMMAND": {
                "LOW": "Log command for review",
                "MEDIUM": "Verify command source and context",
                "HIGH": "Check for unauthorized command injection",
                "CRITICAL": "Switch to manual control, command injection suspected",
            },
            "TELEMETRY": {
                "LOW": "Monitor sensor readings",
                "MEDIUM": "Cross-check sensor data for consistency",
                "HIGH": "Verify sensor integrity, check for manipulation",
                "CRITICAL": "Switch to backup sensors, telemetry manipulation suspected",
            },
            "MISSION": {
                "LOW": "Monitor mission progress",
                "MEDIUM": "Verify mission parameters",
                "HIGH": "Check for mission deviation or manipulation",
                "CRITICAL": "Abort mission, return to launch",
            },
            "INTEGRITY": {
                "LOW": "Log configuration change",
                "MEDIUM": "Verify configuration change authorization",
                "HIGH": "Check for unauthorized configuration changes",
                "CRITICAL": "Halt operations, firmware integrity compromised",
            },
        }
        
        category_actions = actions.get(category, {})
        return category_actions.get(severity, "Investigate and monitor")
    
    def reset(self):
        """Reset fusion engine state."""
        self.current_risk = 0.0
        self.risk_history.clear()
        self.active_indicators.clear()
