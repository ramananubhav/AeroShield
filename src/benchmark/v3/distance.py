"""
AERO-SHIELD Benchmark v3 — deterministic distance calculation

Distance is computed from the TELEMETRY stream's reported position samples
(GLOBAL_POSITION_INT lat/lon at 1e7 deg units). Consecutive-valid-position
segments are summed via haversine; invalid/missing samples are SKIPPED and
never bridge a gap (a segment across a missing sample is not counted). The
result is reported with explicit units (metres) plus valid/missing counts.

NOTE: for spoofed streams this is the distance implied by the reported
positions (it legitimately includes a spoofed ''jump''). It is NOT claimed as
physical flight distance; the report distinguishes the two.
"""

import math
from dataclasses import dataclass
from typing import List, Optional

_EARTH_RADIUS_M = 6371000.0
_DEG = math.pi / 180.0
_GPS_LAT_LON_SCALE = 1e7
_GPS_ALT_SCALE = 1e3


@dataclass
class PositionSample:
    lat: float
    lon: float
    alt_m: Optional[float]
    valid: bool
    source_index: int


def haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Haversine great-circle distance between two lat/lon points (metres)."""
    phi1, phi2 = lat1 * _DEG, lat2 * _DEG
    dphi = (lat2 - lat1) * _DEG
    dlmb = (lon2 - lon1) * _DEG
    a = (math.sin(dphi / 2) ** 2
         + math.cos(phi1) * math.cos(phi2) * math.sin(dlmb / 2) ** 2)
    return 2 * _EARTH_RADIUS_M * math.asin(math.sqrt(min(1.0, a)))


def extract_positions(steps) -> List[PositionSample]:
    """Pull GPU-position samples from a harness step list (deterministic)."""
    samples: List[PositionSample] = []
    for i, step in enumerate(steps):
        msg = step.message
        if msg is None or msg.get_type() != "GLOBAL_POSITION_INT":
            continue
        lat = msg.lat / _GPS_LAT_LON_SCALE
        lon = msg.lon / _GPS_LAT_LON_SCALE
        alt = msg.alt / _GPS_ALT_SCALE
        valid = (
            not (abs(lat) < 1e-9 and abs(lon) < 1e-9)
            and -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0
        )
        samples.append(PositionSample(lat=lat, lon=lon, alt_m=alt,
                                      valid=valid, source_index=i))
    return samples


@dataclass
class DistanceResult:
    distance_m: float = 0.0
    valid_samples: int = 0
    invalid_samples: int = 0
    segments: int = 0
    duration_s: float = 0.0
    average_ground_speed_mps: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "distance_m": round(self.distance_m, 3),
            "distance_valid_samples": self.valid_samples,
            "distance_invalid_samples": self.invalid_samples,
            "distance_segments": self.segments,
            "duration_s": round(self.duration_s, 3),
            "average_ground_speed_mps":
                (round(self.average_ground_speed_mps, 3)
                 if self.average_ground_speed_mps is not None else None),
        }


def compute_distance(samples: List[PositionSample],
                     duration_s: float = 0.0) -> DistanceResult:
    total = 0.0
    valid, invalid, segments = 0, 0, 0
    prev: Optional[PositionSample] = None
    for s in samples:
        if not s.valid:
            invalid += 1
            prev = None                      # never bridge an invalid gap
            continue
        if prev is not None:
            total += haversine_m(prev.lat, prev.lon, s.lat, s.lon)
            segments += 1
        valid += 1
        prev = s
    result = DistanceResult(distance_m=total, valid_samples=valid,
                            invalid_samples=invalid, segments=segments,
                            duration_s=duration_s)
    if duration_s > 0 and valid > 0:
        result.average_ground_speed_mps = total / duration_s
    return result