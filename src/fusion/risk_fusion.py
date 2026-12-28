"""
AERO-SHIELD Risk Fusion Engine (v2 — Explainable, Anti-Double-Counting)

Combines detector outputs into a bounded 0-100 risk score incorporating:
  - Detection confidence
  - Rule severity multiplier (from authoritative ``RULE_SPECS``)
  - Per-rule burst frequency saturation (prevents double-counting repeats)
  - Temporal cross-category correlation bonus (multi-stage attacks)
  - Asset criticality & operational impact multipliers
  - Time-based per-category decay

Every ``fuse()`` call records an explainable breakdown accessible via
``get_explanation()``.
"""

import time
import logging
from typing import Any, Dict, List, Optional
from collections import defaultdict

from src.models import DetectionResult, SecurityAlert

logger = logging.getLogger(__name__)

_SEVERITY_WEIGHTS: Dict[str, float] = {
    "LOW": 0.65,
    "MEDIUM": 0.85,
    "HIGH": 1.0,
    "CRITICAL": 1.15,
}


def _lookup_rule_severity(rule_id: str) -> Optional[str]:
    try:
        from src.detection.specs import RULE_SPECS
        spec = RULE_SPECS.get(rule_id)
        return spec.severity if spec else None
    except Exception:
        return None


class RiskFusionEngine:
    """Fuses detection results into explainable risk scores and generates alerts."""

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

        # v2 anti-double-counting & explainability parameters
        self.asset_criticality = float(self.config.get("asset_criticality", 1.0))
        self.dedup_window_s = float(self.config.get("dedup_window_s", 10.0))
        self.correlation_window_s = float(self.config.get("correlation_window_s", 30.0))
        self.correlation_bonus_per_category = float(self.config.get("correlation_bonus_per_category", 5.0))
        self.max_correlation_bonus = float(self.config.get("max_correlation_bonus", 15.0))

        self._rule_burst_state: Dict[str, tuple[float, int]] = {}  # rule_id -> (window_start, hit_count)
        self._last_contributors: List[Dict[str, Any]] = []
        self._last_correlation_bonus = 0.0
        self._last_decay = 0.0
        self._last_timestamp: Optional[float] = None

    def fuse(self, detections: List[DetectionResult], timestamp: float = None,
             operational_impact: float = 1.0) -> (float, str):
        """
        Fuse detection results into a single explainable 0-100 risk score.
        Returns (risk_score, risk_level).
        """
        if timestamp is None:
            timestamp = time.time()

        decay_applied = self._apply_decay(timestamp)
        self._last_decay = round(decay_applied, 2)
        self._last_timestamp = timestamp

        new_contributors: List[Dict[str, Any]] = []
        for detection in detections:
            if detection.confidence < self.min_confidence:
                continue

            category = detection.category.lower()
            base_points = self._risk_points(category)
            sev = (_lookup_rule_severity(detection.rule_id) or "HIGH").upper()
            sev_weight = _SEVERITY_WEIGHTS.get(sev, 1.0)

            # Frequency saturation per rule within dedup_window_s to avoid double-counting bursts
            w_start, prior_hits = self._rule_burst_state.get(detection.rule_id, (0.0, 0))
            if (timestamp - w_start) <= self.dedup_window_s:
                repeat_index = prior_hits + 1
                self._rule_burst_state[detection.rule_id] = (w_start, repeat_index)
            else:
                repeat_index = 1
                self._rule_burst_state[detection.rule_id] = (timestamp, 1)

            # First hit in burst = 1.0x; repeat hits saturate smoothly (0.38x, 0.25x, 0.18x...)
            dedup_factor = 1.0 if repeat_index == 1 else (1.0 / (1.0 + 1.6 * (repeat_index - 1)))
            weighted_points = (
                base_points
                * float(detection.confidence)
                * sev_weight
                * self.asset_criticality
                * float(operational_impact)
                * dedup_factor
            )

            self.current_risk += weighted_points
            self.active_indicators[category] = timestamp

            new_contributors.append({
                "rule_id": detection.rule_id,
                "category": detection.category,
                "severity": sev,
                "confidence": round(float(detection.confidence), 3),
                "base_points": base_points,
                "severity_weight": sev_weight,
                "asset_criticality": self.asset_criticality,
                "repeat_in_window": repeat_index,
                "dedup_factor": round(dedup_factor, 3),
                "delta_points": round(weighted_points, 2),
                "description": detection.description,
            })

            logger.debug(
                "Detection: %s +%.1f (conf=%.2f, sev=%s, repeat=%d, factor=%.2f)",
                detection.rule_id, weighted_points, detection.confidence, sev, repeat_index, dedup_factor,
            )

        # Temporal cross-category correlation bonus (only when adding fresh detections)
        corr_bonus = 0.0
        if new_contributors:
            active_cats = [
                cat for cat, last_ts in self.active_indicators.items()
                if (timestamp - last_ts) <= self.correlation_window_s
            ]
            if len(active_cats) >= 2:
                corr_bonus = min(
                    self.max_correlation_bonus,
                    (len(active_cats) - 1) * self.correlation_bonus_per_category,
                )
                self.current_risk += corr_bonus
            self._last_contributors = (new_contributors + self._last_contributors)[:12]
            self._last_correlation_bonus = round(corr_bonus, 2)

        self.current_risk = min(self.current_risk, 100.0)
        self.risk_history.append((timestamp, self.current_risk))
        risk_level = self._get_risk_level(self.current_risk)
        return self.current_risk, risk_level

    def get_explanation(self) -> Dict[str, Any]:
        """Return a structured, auditable explanation of the current risk score."""
        now = self._last_timestamp or time.time()
        active_cats = sorted(
            cat for cat, ts in self.active_indicators.items()
            if (now - ts) <= self.correlation_window_s
        )
        level = self._get_risk_level(self.current_risk)
        return {
            "formula_version": "2.0",
            "score": round(self.current_risk, 1),
            "level": level,
            "formula": "min(100, decay + sum(base * conf * sev_w * asset_crit * impact * dedup) + corr_bonus)",
            "parameters": {
                "alert_threshold": self.alert_threshold,
                "min_confidence": self.min_confidence,
                "asset_criticality": self.asset_criticality,
                "dedup_window_s": self.dedup_window_s,
                "correlation_window_s": self.correlation_window_s,
                "correlation_bonus_per_category": self.correlation_bonus_per_category,
                "max_correlation_bonus": self.max_correlation_bonus,
            },
            "thresholds": dict(self.risk_levels),
            "active_categories": active_cats,
            "correlation_bonus": self._last_correlation_bonus,
            "last_decay_applied": self._last_decay,
            "contributors": list(self._last_contributors),
        }

    def _risk_points(self, category: str) -> float:
        for suffix in ("", "_anomaly", "_deviation", "_violation", "_inconsistency"):
            key = category + suffix
            if key in self.risk_scores:
                return float(self.risk_scores[key])
        return 10.0

    def _decay_rate_for(self, category: str) -> float:
        for suffix in ("", "_anomaly", "_deviation", "_violation", "_inconsistency"):
            key = category + suffix
            if key in self.decay_rates:
                return float(self.decay_rates[key])
        return 0.3

    def should_alert(self) -> bool:
        return self.current_risk >= self.alert_threshold

    def create_alert(self, detections: List[DetectionResult],
                     flight_phase: str = "UNKNOWN") -> SecurityAlert:
        if not detections:
            return None

        primary = max(detections, key=lambda d: d.confidence)
        indicators = []
        for d in detections:
            indicators.extend(d.indicators)

        risk_level = self._get_risk_level(self.current_risk)
        supporting_data = {
            "risk_score": round(self.current_risk, 1),
            "risk_level": risk_level,
            "detection_count": len(detections),
            "categories": list(set(d.category for d in detections)),
            "correlation_bonus": self._last_correlation_bonus,
            "formula_version": "2.0",
        }

        severity_map = {
            "LOW": "LOW",
            "ELEVATED": "MEDIUM",
            "HIGH": "HIGH",
            "CRITICAL": "CRITICAL",
        }
        severity = severity_map.get(risk_level, "MEDIUM")
        recommended_action = self._get_recommended_action(primary.category, severity)

        return SecurityAlert(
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
            indicators=indicators[:10],
            supporting_data=supporting_data,
            detection_latency_ms=0.0,
            recommended_action=recommended_action,
        )

    def _apply_decay(self, timestamp: float) -> float:
        if not self.risk_history:
            return 0.0
        last_time = self.risk_history[-1][0]
        dt = timestamp - last_time
        if dt <= 0:
            return 0.0
        total_decay = 0.0
        for category, last_seen in list(self.active_indicators.items()):
            time_since_seen = timestamp - last_seen
            decay_rate = self._decay_rate_for(category)
            total_decay += decay_rate * time_since_seen
        before = self.current_risk
        self.current_risk = max(0.0, self.current_risk - total_decay)
        return before - self.current_risk

    def _get_risk_level(self, score: float) -> str:
        if not self.risk_levels:
            return "LOW"
        ordered = sorted(self.risk_levels.items(), key=lambda item: item[1][0])
        level = ordered[0][0]
        for candidate, (low, _) in ordered:
            if score >= low:
                level = candidate
        return level

    def _get_recommended_action(self, category: str, severity: str) -> str:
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
        return actions.get(category, {}).get(severity, "Investigate and monitor")

    def reset(self):
        self.current_risk = 0.0
        self.risk_history.clear()
        self.active_indicators.clear()
        self._rule_burst_state.clear()
        self._last_contributors.clear()
        self._last_correlation_bonus = 0.0
        self._last_decay = 0.0
        self._last_timestamp = None
