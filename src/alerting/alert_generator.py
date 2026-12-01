"""
AERO-SHIELD Alert Generator & Forensic Capture
Generates explainable alerts and captures evidence.
"""

import json
import time
import logging
import os
from typing import List, Optional
from pathlib import Path

from src.models import SecurityAlert, UAVEvent

logger = logging.getLogger(__name__)


class AlertGenerator:
    """Generates and manages security alerts."""
    
    def __init__(self, log_file: str = "runs/alerts.jsonl",
                 evidence_dir: str = "runs/evidence"):
        self.log_file = Path(log_file)
        self.evidence_dir = Path(evidence_dir)
        self.alerts: List[SecurityAlert] = []
        self.alert_count = 0
        
        # Create directories
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
    
    def generate(self, alert: SecurityAlert) -> SecurityAlert:
        """Generate and log an alert."""
        if alert is None:
            return None
        
        self.alert_count += 1
        alert.alert_id = f"ALERT-{self.alert_count:04d}"
        
        # Add to in-memory list
        self.alerts.append(alert)
        
        # Log to file
        self._log_alert(alert)
        
        logger.warning(f"ALERT [{alert.severity}] {alert.title}: {alert.description}")
        
        return alert
    
    def _log_alert(self, alert: SecurityAlert):
        """Log alert to JSONL file."""
        try:
            with open(self.log_file, 'a') as f:
                f.write(json.dumps({
                    "alert_id": alert.alert_id,
                    "timestamp": alert.timestamp,
                    "drone_id": alert.drone_id,
                    "flight_id": alert.flight_id,
                    "category": alert.category,
                    "severity": alert.severity,
                    "confidence": alert.confidence,
                    "detector": alert.detector,
                    "rule_id": alert.rule_id,
                    "flight_phase": alert.flight_phase,
                    "title": alert.title,
                    "description": alert.description,
                    "indicators": alert.indicators,
                    "evidence_ids": alert.evidence_ids,
                    "supporting_data": alert.supporting_data,
                    "detection_latency_ms": alert.detection_latency_ms,
                    "recommended_action": alert.recommended_action,
                }) + '\n')
        except Exception as e:
            logger.error(f"Failed to log alert: {e}")
    
    def get_alerts(self, severity: str = None, category: str = None) -> List[SecurityAlert]:
        """Get alerts with optional filtering."""
        result = self.alerts
        
        if severity:
            result = [a for a in result if a.severity == severity]
        if category:
            result = [a for a in result if a.category == category]
        
        return result
    
    def get_summary(self) -> dict:
        """Get alert summary."""
        summary = {
            "total": len(self.alerts),
            "by_severity": {},
            "by_category": {},
        }
        
        for alert in self.alerts:
            summary["by_severity"][alert.severity] = \
                summary["by_severity"].get(alert.severity, 0) + 1
            summary["by_category"][alert.category] = \
                summary["by_category"].get(alert.category, 0) + 1
        
        return summary
    
    def clear(self):
        """Clear all alerts."""
        self.alerts.clear()
        self.alert_count = 0


class ForensicCapture:
    """Captures evidence for investigation."""
    
    def __init__(self, evidence_dir: str = "runs/evidence"):
        self.evidence_dir = Path(evidence_dir)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.captured_events: List[UAVEvent] = []
    
    def capture(self, event: UAVEvent, alert_id: str = None):
        """Capture an event as evidence."""
        self.captured_events.append(event)
    
    def save_evidence(self, alert_id: str, events: List[UAVEvent]) -> str:
        """Save evidence for an alert to file."""
        if not events:
            return ""
        
        evidence_file = self.evidence_dir / f"evidence_{alert_id}.jsonl"
        
        try:
            with open(evidence_file, 'w') as f:
                for event in events:
                    f.write(json.dumps({
                        "event_id": event.event_id,
                        "timestamp": event.timestamp,
                        "event_type": event.event_type,
                        "position": event.position,
                        "velocity": event.velocity,
                        "attitude": event.attitude,
                        "flight_mode": event.flight_mode,
                        "system_id": event.system_id,
                        "component_id": event.component_id,
                        "message_type": event.message_type,
                        "gps_quality": event.gps_quality,
                        "battery": event.battery,
                        "raw_payload": event.raw_payload,
                    }) + '\n')
            
            logger.info(f"Evidence saved: {evidence_file}")
            return str(evidence_file)
        except Exception as e:
            logger.error(f"Failed to save evidence: {e}")
            return ""
    
    def get_captured_events(self) -> List[UAVEvent]:
        """Get all captured events."""
        return self.captured_events
    
    def clear(self):
        """Clear captured events."""
        self.captured_events.clear()
