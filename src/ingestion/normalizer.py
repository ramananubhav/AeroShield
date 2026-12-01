"""
AERO-SHIELD Message Normalizer
Normalizes messages from different sources to UAVEvent.
"""

from typing import List

from src.models import UAVEvent


class MessageNormalizer:
    """Normalizes messages from different sources to UAVEvent."""

    def normalize_mavlink(self, msg, drone_id: str) -> List[UAVEvent]:
        """Normalize MAVLink message."""
        # This is handled by MAVLinkListener._convert_to_events
        # This method is for external use if needed
        return []

    def normalize_pcap(self, packet, drone_id: str) -> List[UAVEvent]:
        """Normalize PCAP packet."""
        # PCAP reading would require scapy - placeholder for now
        return []

    def normalize_log(self, log_entry: dict, drone_id: str) -> List[UAVEvent]:
        """Normalize log entry."""
        # Log replay is handled by LogReplayer
        return []