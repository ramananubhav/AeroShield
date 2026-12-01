# ============================================
# FILE: src/models/ground_truth.py
# DESCRIPTION: Ground truth for validation
# ============================================

from dataclasses import dataclass, field
from typing import Optional, List


@dataclass
class GroundTruthRecord:
    """Ground truth for a test run."""
    run_id: str
    start_time: float
    end_time: float
    is_attack: bool
    attack_type: Optional[str]
    attack_start: float
    attack_end: float
    description: str
    expected_alerts: List[str] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "is_attack": self.is_attack,
            "attack_type": self.attack_type,
            "attack_start": self.attack_start,
            "attack_end": self.attack_end,
            "description": self.description,
            "expected_alerts": self.expected_alerts
        }
