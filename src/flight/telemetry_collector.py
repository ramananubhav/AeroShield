"""Event-driven flight telemetry collector active ONLY during valid flight sessions.

Suppresses routine idle telemetry writes and flight-plot population when the
drone is unarmed/IDLE, while tracking idle_suppressed_count transparently.
"""

from __future__ import annotations

import math
import threading
from collections import deque
from typing import Deque, Dict, List, Optional, Tuple

from src.flight.session_manager import FlightSessionManager


def _haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2.0 * r * math.asin(min(1.0, math.sqrt(a)))


class FlightTelemetryCollector:
    """Buffers and persists telemetry exclusively for an active flight session."""

    def __init__(self, sessions: FlightSessionManager, sample_interval_s: float = 0.5, max_buffer: int = 1000):
        self.sessions = sessions
        self.sample_interval_s = sample_interval_s
        self._lock = threading.Lock()
        self._active_session_id: Optional[str] = None
        self._last_sample_ts: float = 0.0
        self._last_pos: Optional[Tuple[float, float]] = None
        self._last_mode: Optional[str] = None
        self._last_wp: Optional[int] = None
        self._max_alt_m: float = 0.0
        self._max_speed_ms: float = 0.0
        self._distance_m: float = 0.0
        self._buffer: Deque[dict] = deque(maxlen=max_buffer)
        self.idle_suppressed_count: int = 0
        self.active_samples_written: int = 0

    def start_session(self, session_id: str) -> None:
        with self._lock:
            self._active_session_id = session_id
            self._last_sample_ts = 0.0
            self._last_pos = None
            self._last_mode = None
            self._last_wp = None
            self._max_alt_m = 0.0
            self._max_speed_ms = 0.0
            self._distance_m = 0.0
            self._buffer.clear()

    def end_session(self, session_id: Optional[str] = None) -> None:
        with self._lock:
            if session_id is None or self._active_session_id == session_id:
                self._active_session_id = None
                self._buffer.clear()

    @property
    def max_alt_m(self) -> float:
        with self._lock:
            return self._max_alt_m

    @property
    def max_speed_ms(self) -> float:
        with self._lock:
            return self._max_speed_ms

    @property
    def distance_m(self) -> float:
        with self._lock:
            return self._distance_m

    def get_active_samples(self, limit: int = 300) -> List[dict]:
        with self._lock:
            items = list(self._buffer)
        return items[-max(1, min(limit, 1000)) :]

    def build_sample(self, telemetry: dict, timestamp: float, source_ip: Optional[str] = None) -> dict:
        pos = telemetry.get("position") or {}
        vel = telemetry.get("velocity") or {}
        att = telemetry.get("attitude") or {}
        bat = telemetry.get("battery") or {}
        gps = telemetry.get("gps_quality") or {}
        vx, vy, vz = vel.get("vx"), vel.get("vy"), vel.get("vz")
        gs = telemetry.get("groundspeed")
        if gs is None and vx is not None and vy is not None:
            gs = round(math.hypot(float(vx), float(vy)), 3)
        return {
            "timestamp": float(timestamp),
            "flight_mode": telemetry.get("flight_mode"),
            "armed": bool(telemetry.get("armed")),
            "lat": pos.get("lat"),
            "lon": pos.get("lon"),
            "alt_amsl": pos.get("alt"),
            "rel_alt": telemetry.get("relative_alt"),
            "vx": vx,
            "vy": vy,
            "vz": vz,
            "groundspeed": gs,
            "airspeed": telemetry.get("airspeed"),
            "climb_rate": telemetry.get("climb_rate"),
            "heading": telemetry.get("heading"),
            "roll": att.get("roll"),
            "pitch": att.get("pitch"),
            "yaw": att.get("yaw"),
            "voltage": bat.get("voltage"),
            "current": bat.get("current"),
            "remaining": bat.get("remaining"),
            "gps_fix": gps.get("fix_type"),
            "satellites": gps.get("satellites"),
            "hdop": gps.get("hdop"),
            "current_waypoint": telemetry.get("current_waypoint"),
            "source_ip": source_ip or telemetry.get("last_source_ip"),
        }

    def record_if_active(
        self,
        telemetry: dict,
        timestamp: float,
        *,
        source_ip: Optional[str] = None,
        force: bool = False,
        peak_risk_score: Optional[float] = None,
    ) -> bool:
        """Persist a telemetry sample iff a flight session is active. Returns True if recorded."""
        with self._lock:
            sid = self._active_session_id
            if not sid:
                self.idle_suppressed_count += 1
                return False

            mode = str(telemetry.get("flight_mode") or "UNKNOWN")
            wp = telemetry.get("current_waypoint")
            significant_change = (mode != self._last_mode) or (wp is not None and wp != self._last_wp)
            if not force and not significant_change and (timestamp - self._last_sample_ts) < self.sample_interval_s:
                return False

            sample = self.build_sample(telemetry, timestamp, source_ip=source_ip)
            rel_alt = sample.get("rel_alt")
            if rel_alt is not None and float(rel_alt) > self._max_alt_m:
                self._max_alt_m = float(rel_alt)
            gs = sample.get("groundspeed")
            if gs is not None and float(gs) > self._max_speed_ms:
                self._max_speed_ms = float(gs)

            lat, lon = sample.get("lat"), sample.get("lon")
            if lat is not None and lon is not None:
                if self._last_pos is not None:
                    d = _haversine_m(self._last_pos[0], self._last_pos[1], float(lat), float(lon))
                    # Ignore GPS spoof jumps > 500m when accumulating flown track distance.
                    if 0.5 <= d <= 500.0:
                        self._distance_m += d
                self._last_pos = (float(lat), float(lon))

            self._last_sample_ts = float(timestamp)
            self._last_mode = mode
            self._last_wp = wp
            self._buffer.append(sample)
            self.active_samples_written += 1

            max_alt = self._max_alt_m
            max_spd = self._max_speed_ms
            dist = self._distance_m

        self.sessions.record_telemetry_sample(sid, sample)
        self.sessions.update_session_metrics(
            sid,
            max_alt_m=max_alt,
            max_speed_ms=max_spd,
            distance_m=dist,
            current_mode=mode,
            peak_risk_score=peak_risk_score,
        )
        return True
