# ============================================
# FILE: src/models/alert.py
# DESCRIPTION: DEPRECATED — use src.models.SecurityAlert instead
# ============================================
# NOTE: This module is a legacy compatibility shim. New code MUST import
# SecurityAlert from src.models (see CONTRACT.md). This module will be
# removed after the old Alert consumers are fully migrated.

from dataclasses import dataclass, field
from typing import List, Dict


@dataclass
class Alert:
    """DEPRECATED alert model — use src.models.SecurityAlert instead."""
    alert_id: str
    timestamp: float
    drone_id: str
    severity: str                       # "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    category: str                       # "COMMUNICATION", "NAVIGATION", "FLIGHT_CONTROL", etc.
    title: str
    description: str
    confidence: float                   # 0.0 - 1.0
    indicators: List[str]               # What triggered the alert
    evidence_ids: List[str]             # References to evidence
    flight_phase: str                   # Flight phase when detected
    related_events: List[str]           # Related DroneEvent IDs
    rule_id: str                        # Which rule triggered
    raw_data: Dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "drone_id": self.drone_id,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "confidence": self.confidence,
            "indicators": self.indicators,
            "evidence_ids": self.evidence_ids,
            "flight_phase": self.flight_phase,
            "related_events": self.related_events,
            "rule_id": self.rule_id,
            "raw_data": self.raw_data,
        }