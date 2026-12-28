"""
AERO-SHIELD Level 1 Detectors — Communication IDS
Detects protocol anomalies, source verification, and timing issues.
"""

import logging
from typing import List, Set
from collections import deque, defaultdict

from src.models import UAVEvent, UAVState, DetectionResult

logger = logging.getLogger(__name__)


class CommunicationDetector:
    """Level 1: Communication anomaly detection."""

    def __init__(self, config: dict = None):
        self.config = config or {}
        self.max_message_rate = self.config.get("max_message_rate", 100)
        self.telemetry_gap_threshold = self.config.get("telemetry_gap_threshold", 1.0)
        self.known_system_ids: Set[int] = set(self.config.get("known_system_ids", [1]))
        self.known_component_ids: Set[int] = set(self.config.get("known_component_ids", [1, 200]))

        self.message_counts = defaultdict(int)  # type: ignore
        self.rate_window: deque = deque()
        self.rate_alarm_active: bool = False
        self.last_telemetry_time = 0.0
        self.last_heartbeat_time = 0.0
        self.last_timestamp = 0.0
        self.last_event_time = 0.0
        self.last_source_timestamp = None  # R010 source-clock track (time_boot_ms)

    def reset(self):
        """Reset communication detector state."""
        self.message_counts.clear()
        self.rate_window.clear()
        self.rate_alarm_active = False
        self.last_telemetry_time = 0.0
        self.last_heartbeat_time = 0.0
        self.last_timestamp = 0.0
        self.last_event_time = 0.0
        self.last_source_timestamp = None

    def check(self, event: UAVEvent, state: UAVState) -> List[DetectionResult]:
        """Run all communication checks."""
        results = []

        # Update counters
        self.message_counts[event.message_type] += 1

        # S2-01 direction scoping for R004: unknown-sysid/compid is a vehicle
        # identity check. Transport-proven UPSTREAM events originate from the
        # GCS ingress socket, never trusted by sysid alone.
        is_uplink = getattr(event, "direction", "UNKNOWN") == "UPSTREAM"

        # R004: Unknown system ID
        if not is_uplink and event.system_id not in self.known_system_ids:
            results.append(DetectionResult(
                rule_id="R004",
                detector="communication",
                category="COMMUNICATION",
                confidence=0.9,
                description=f"Unknown system ID: {event.system_id}",
                indicators=[f"System ID {event.system_id} not in known IDs: {self.known_system_ids}"],
                evidence={"system_id": event.system_id},
            ))

        # R004: Unknown component ID
        if not is_uplink and event.component_id not in self.known_component_ids:
            results.append(DetectionResult(
                rule_id="R004",
                detector="communication",
                category="COMMUNICATION",
                confidence=0.7,
                description=f"Unknown component ID: {event.component_id}",
                indicators=[f"Component ID {event.component_id} not in known IDs: {self.known_component_ids}"],
                evidence={"component_id": event.component_id},
            ))

        # R005: Message rate anomaly (event-time window of 1 second)
        self.rate_window.append(event.timestamp)
        while self.rate_window and event.timestamp - self.rate_window[0] > 1.0:
            self.rate_window.popleft()

        if len(self.rate_window) > self.max_message_rate:
            # Single alert per burst episode (until rate recovers).
            # Floor confidence at 0.55 so an initial threshold breach is not
            # dropped by alerting.min_confidence (0.5) while rate_alarm_active latches.
            if not self.rate_alarm_active:
                self.rate_alarm_active = True
                rate = len(self.rate_window)
                results.append(DetectionResult(
                    rule_id="R005",
                    detector="communication",
                    category="COMMUNICATION",
                    confidence=min(max(0.55, rate / self.max_message_rate * 0.5), 1.0),
                    description=f"Message rate anomaly: {rate} msgs in last 1s "
                               f"(max {self.max_message_rate} Hz)",
                    indicators=[f"{event.message_type}: {rate} Hz"],
                    evidence={"message_type": event.message_type, "rate": rate},
                ))
        else:
            self.rate_alarm_active = False
        
        # R010: Timestamp inconsistency (receive-time channel)
        if event.timestamp < self.last_timestamp and self.last_timestamp > 0:
            results.append(DetectionResult(
                rule_id="R010",
                detector="communication",
                category="COMMUNICATION",
                confidence=0.6,
                description=f"Timestamp inconsistency: {event.timestamp} < {self.last_timestamp}",
                indicators=[
                    f"Current timestamp: {event.timestamp}",
                    f"Previous timestamp: {self.last_timestamp}",
                ],
                evidence={"timestamp": event.timestamp, "last_timestamp": self.last_timestamp},
            ))
        self.last_timestamp = event.timestamp

        # R010: Source-clock monotonicity channel (GPS_POSITION only)
        # The MAVLink source timestamp (time_boot_ms) is distinct from the
        # local receive timestamp. GPS_POSITION events carry raw_payload["time_boot_ms"]
        # which is the vehicle's internal clock since boot. A backward jump in this
        # source timestamp indicates a clock regression anomaly.
        if event.event_type == "GPS_POSITION" and event.raw_payload is not None:
            source_ts = event.raw_payload.get("time_boot_ms")
            if source_ts is not None:
                if self.last_source_timestamp is not None and source_ts < self.last_source_timestamp:
                    results.append(DetectionResult(
                        rule_id="R010",
                        detector="communication",
                        category="COMMUNICATION",
                        confidence=0.6,
                        description=f"Source clock regression: {source_ts} < {self.last_source_timestamp}",
                        indicators=[
                            f"Current source timestamp: {source_ts} ms",
                            f"Previous source timestamp: {self.last_source_timestamp} ms",
                        ],
                        evidence={"source_timestamp": source_ts, "last_source_timestamp": self.last_source_timestamp},
                    ))
                self.last_source_timestamp = source_ts

        # R012: Telemetry gap (only when the link is silent, not interrupted by other traffic)
        # HEARTBEAT is a control/keep-alive message, not telemetry. Including it causes
        # false positives when SITL sends only heartbeats at ~1Hz (normal jitter > 1s).
        if event.event_type in ["GPS_POSITION", "BATTERY"]:
            if self.last_telemetry_time > 0:
                gap = event.timestamp - self.last_telemetry_time
                since_any = event.timestamp - self.last_event_time if self.last_event_time > 0 else 0.0
                if gap > self.telemetry_gap_threshold and since_any > self.telemetry_gap_threshold:
                    results.append(DetectionResult(
                        rule_id="R012",
                        detector="communication",
                        category="COMMUNICATION",
                        confidence=min(gap / self.telemetry_gap_threshold * 0.2, 0.8),
                        description=f"Telemetry gap: {gap:.1f}s (threshold {self.telemetry_gap_threshold}s)",
                        indicators=[f"Gap duration: {gap:.1f}s"],
                        evidence={"gap": gap},
                    ))
            self.last_telemetry_time = event.timestamp

        # Track last event of any type (link activity)
        if event.timestamp > self.last_event_time:
            self.last_event_time = event.timestamp
        
        return results
