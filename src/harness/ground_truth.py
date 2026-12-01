"""
AERO-SHIELD Active Harness — Ground Truth

Independent ground truth for live/active scenarios.

Ground truth is recorded by the scenario DEFINITION at build time (indexes and
virtual timestamps of the attack window) together with wall-clock markers the
harness fills while running (when the attack actually entered the transport,
when the stream started/ended). It is NEVER derived from IDS alerts.
"""

from dataclasses import dataclass, field
from typing import Tuple, Optional


@dataclass
class ActiveGroundTruth:
    # Identity / labelling
    scenario_id: str
    system_id: int
    drone_id: str
    attack_id: str
    attack_rule_ids: Tuple[str, ...]     # canonical rules the attack intends to trip
    attack_category: str
    expected_rule_ids: Tuple[str, ...]   # full set of rules expected for this scenario

    # Virtual timeline (seconds since stream start, deterministic)
    injection_virtual_time: float        # attack begins at/after this virtual time
    attack_end_virtual_time: float
    recovery_virtual_time: float
    # Event-index timeline (0-based stream order)
    attack_start_index: int
    attack_end_index: int
    stream_event_count: int

    # Wall-clock markers filled by the harness (0.0 = unfilled)
    attack_system_id: int = 0            # source sysid the attack injects from
    stream_start_wall: float = 0.0
    injection_wall: float = 0.0          # first attack message pushed to transport
    attack_end_wall: float = 0.0         # last attack message pushed to transport
    stream_end_wall: float = 0.0         # last stream message pushed to transport
    first_attack_receive_wall: float = 0.0  # wall receive of first attack event
    recovery_wall: float = 0.0

    def to_dict(self) -> dict:
        return {
            "scenario_id": self.scenario_id,
            "system_id": self.system_id,
            "drone_id": self.drone_id,
            "attack_id": self.attack_id,
            "attack_rule_ids": list(self.attack_rule_ids),
            "attack_category": self.attack_category,
            "expected_rule_ids": list(self.expected_rule_ids),
            "attack_system_id": self.attack_system_id,
            "injection_virtual_time": self.injection_virtual_time,
            "attack_end_virtual_time": self.attack_end_virtual_time,
            "recovery_virtual_time": self.recovery_virtual_time,
            "attack_start_index": self.attack_start_index,
            "attack_end_index": self.attack_end_index,
            "stream_event_count": self.stream_event_count,
            "stream_start_wall": self.stream_start_wall,
            "injection_wall": self.injection_wall,
            "attack_end_wall": self.attack_end_wall,
            "stream_end_wall": self.stream_end_wall,
            "first_attack_receive_wall": self.first_attack_receive_wall,
            "recovery_wall": self.recovery_wall,
        }