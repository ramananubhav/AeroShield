"""
AERO-SHIELD Benchmark v3 — processing/timing statistics

Percentiles over the engine's per-event processing times (event_timings
side-map, ms). ``describe_ms`` never fabricates values: empty inputs yield
None percentiles. Throughput separates the durations that actually count:
wall-clock stream duration vs. as-fast-as-possible feed duration.
"""

import math
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class ProcessingStats:
    count: int = 0
    avg_ms: Optional[float] = None
    median_ms: Optional[float] = None
    p95_ms: Optional[float] = None
    p99_ms: Optional[float] = None
    max_ms: Optional[float] = None
    min_ms: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "processing_avg_ms": self.avg_ms,
            "processing_median_ms": self.median_ms,
            "processing_p95_ms": self.p95_ms,
            "processing_p99_ms": self.p99_ms,
            "processing_max_ms": self.max_ms,
            "processing_min_ms": self.min_ms,
            "processing_sample_count": self.count,
        }


def percentile(sorted_values: List[float], p: float) -> Optional[float]:
    """Linear-interpolated percentile over a SORTED list (0 <= p <= 100)."""
    n = len(sorted_values)
    if n == 0:
        return None
    idx = (n - 1) * p / 100.0
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return sorted_values[lo]
    frac = idx - lo
    return sorted_values[lo] + frac * (sorted_values[hi] - sorted_values[lo])


def describe_ms(values: List[float]) -> ProcessingStats:
    """Aggregate per-event engine processing times (milliseconds)."""
    vals = [float(v) for v in values if v is not None and math.isfinite(v)]
    if not vals:
        return ProcessingStats()
    s = sorted(vals)
    n = len(s)
    return ProcessingStats(
        count=n,
        avg_ms=sum(s) / n,
        median_ms=percentile(s, 50.0),
        p95_ms=percentile(s, 95.0),
        p99_ms=percentile(s, 99.0),
        max_ms=s[-1],
        min_ms=s[0],
    )


@dataclass
class Throughput:
    events: int = 0
    wall_seconds: float = 0.0
    events_per_sec: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "events": self.events,
            "wall_seconds": round(self.wall_seconds, 6),
            "events_per_sec": round(self.events_per_sec, 3)
            if self.events_per_sec is not None else None,
        }