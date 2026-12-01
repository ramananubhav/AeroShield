# ============================================
# FILE: src/models/benchmark.py
# DESCRIPTION: Benchmark result model
# ============================================

from dataclasses import dataclass, field
from typing import List, Dict


@dataclass
class BenchmarkResult:
    """Benchmark results."""
    run_id: str
    accuracy: float
    fpr: float                          # False positive rate
    fnr: float                          # False negative rate
    median_latency_ms: float
    coverage: float
    cpu_percent: float
    ram_mb: float
    distance_m: float
    total_messages: int = 0
    total_alerts: int = 0
    true_positives: int = 0
    false_positives: int = 0
    true_negatives: int = 0
    false_negatives: int = 0
    scenario_results: List[Dict] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "accuracy": self.accuracy,
            "fpr": self.fpr,
            "fnr": self.fnr,
            "median_latency_ms": self.median_latency_ms,
            "coverage": self.coverage,
            "cpu_percent": self.cpu_percent,
            "ram_mb": self.ram_mb,
            "distance_m": self.distance_m,
            "total_messages": self.total_messages,
            "total_alerts": self.total_alerts,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "true_negatives": self.true_negatives,
            "false_negatives": self.false_negatives,
            "scenario_results": self.scenario_results
        }
