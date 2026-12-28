"""Aswastha/Aswasth Mission Planning & Fly backend ported natively to AeroShield.

Ports the domain models, validation rules, route metrics, Drone Tasking Order
(DTO) state machine, RFC 7946 GeoJSON geofencing, and MAVLink mission/flight
command execution from ``Aswastha/Aswasth`` onto ``pymavlink`` so operators can
plan, validate, upload, and fly missions against the independent DVD ArduCopter
flight controller while AeroShield's passive ``tshark`` IDS monitors every packet.
"""

from __future__ import annotations

import json
import logging
import math
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# Standard IUGG volumetric mean Earth radius in metres (matches Aswasth MissionMetrics)
EARTH_RADIUS_M = 6_371_008.8
MAX_ALTITUDE_AGL_M = 10_000.0
MAX_SPEED_MPS = 100.0
DEFAULT_HOME_LAT = 37.241861
DEFAULT_HOME_LON = -115.796917
DEFAULT_FC_CONNECTIONS = ("tcp:10.13.0.3:5760", "tcp:127.0.0.1:5760", "tcp:127.0.0.1:5762")
DEFAULT_DVD_MISSION_DIRS = (
    Path("/workspaces/Damn-Vulnerable-Drone/ground-control-station/missions"),
)

WAYPOINT_ACTIONS = ("WAYPOINT", "TAKEOFF", "LAND", "LOITER", "RETURN_TO_LAUNCH")
PAYLOAD_TASKS = (
    "SURVEILLANCE",
    "MAPPING",
    "RECONNAISSANCE",
    "DELIVERY",
    "INSPECTION",
    "SEARCH_AND_RESCUE",
)
COMMAND_KINDS = (
    "ARM",
    "DISARM",
    "TAKEOFF",
    "HOLD",
    "RETURN_TO_LAUNCH",
    "LAND",
    "START_MISSION",
    "PAUSE_MISSION",
    "AUTOPILOT_FLY",
)

ACTION_TO_MAV_CMD: Dict[str, int] = {
    "WAYPOINT": 16,          # MAV_CMD_NAV_WAYPOINT
    "TAKEOFF": 22,           # MAV_CMD_NAV_TAKEOFF
    "LAND": 21,              # MAV_CMD_NAV_LAND
    "LOITER": 17,            # MAV_CMD_NAV_LOITER_UNLIM
    "RETURN_TO_LAUNCH": 20,  # MAV_CMD_NAV_RETURN_TO_LAUNCH
}

MAV_CMD_TO_ACTION: Dict[int, str] = {
    16: "WAYPOINT",          # MAV_CMD_NAV_WAYPOINT
    17: "LOITER",            # MAV_CMD_NAV_LOITER_UNLIM
    18: "LOITER",            # MAV_CMD_NAV_LOITER_TURNS
    19: "LOITER",            # MAV_CMD_NAV_LOITER_TIME
    20: "RETURN_TO_LAUNCH",  # MAV_CMD_NAV_RETURN_TO_LAUNCH
    21: "LAND",              # MAV_CMD_NAV_LAND
    22: "TAKEOFF",           # MAV_CMD_NAV_TAKEOFF
    31: "LOITER",            # MAV_CMD_NAV_LOITER_TO_ALT
    82: "WAYPOINT",          # MAV_CMD_NAV_SPLINE_WAYPOINT
}
_NAV_MAV_CMDS = set(MAV_CMD_TO_ACTION.keys()) | {83, 84, 85, 93}

DTO_TRANSITIONS: Dict[str, set[str]] = {
    "DRAFT": {"SUBMITTED", "ABORTED"},
    "SUBMITTED": {"APPROVED", "DRAFT", "ABORTED"},
    "APPROVED": {"ASSIGNED", "DRAFT", "ABORTED"},
    "ASSIGNED": {"ACTIVE", "APPROVED", "ABORTED"},
    "ACTIVE": {"COMPLETED", "ABORTED"},
    "COMPLETED": set(),
    "ABORTED": set(),
}

_MAV_MISSION_RESULT_LABELS: Dict[int, str] = {
    0: "ACCEPTED",
    1: "ERROR",
    2: "UNSUPPORTED_FRAME",
    3: "UNSUPPORTED",
    4: "NO_SPACE",
    5: "INVALID",
    6: "INVALID_PARAM1",
    7: "INVALID_PARAM2",
    8: "INVALID_PARAM3",
    9: "INVALID_PARAM4",
    10: "INVALID_PARAM5_X",
    11: "INVALID_PARAM6_Y",
    12: "INVALID_PARAM7",
    13: "INVALID_SEQUENCE",
    14: "DENIED",
    15: "OPERATION_CANCELLED",
}

_MAV_RESULT_LABELS: Dict[int, str] = {
    0: "ACCEPTED",
    1: "TEMPORARILY_REJECTED",
    2: "DENIED",
    3: "UNSUPPORTED",
    4: "FAILED",
    5: "IN_PROGRESS",
    6: "CANCELLED",
}


def haversine_distance_m(lat1_deg: float, lon1_deg: float, lat2_deg: float, lon2_deg: float) -> float:
    """Great-circle 2D ground distance using Aswasth's spherical Haversine formula (m)."""
    lat1 = math.radians(lat1_deg)
    lat2 = math.radians(lat2_deg)
    d_lat = lat2 - lat1
    d_lon = math.radians(lon2_deg - lon1_deg)
    sin_dlat = math.sin(d_lat / 2.0)
    sin_dlon = math.sin(d_lon / 2.0)
    a = sin_dlat * sin_dlat + math.cos(lat1) * math.cos(lat2) * sin_dlon * sin_dlon
    c = 2.0 * math.asin(math.sqrt(max(0.0, min(1.0, a))))
    return EARTH_RADIUS_M * c


def _offset_latlon(lat_deg: float, lon_deg: float, north_m: float, east_m: float) -> Tuple[float, float]:
    d_lat = (north_m / EARTH_RADIUS_M) * (180.0 / math.pi)
    cos_lat = max(math.cos(math.radians(lat_deg)), 1e-6)
    d_lon = (east_m / (EARTH_RADIUS_M * cos_lat)) * (180.0 / math.pi)
    return round(lat_deg + d_lat, 7), round(lon_deg + d_lon, 7)


def _point_in_polygon(lat: float, lon: float, polygon: List[List[float]]) -> bool:
    """Ray-casting point-in-polygon check where each vertex is ``[lat, lon]``."""
    n = len(polygon)
    if n < 3:
        return False
    inside = False
    j = n - 1
    for i in range(n):
        yi, xi = float(polygon[i][0]), float(polygon[i][1])
        yj, xj = float(polygon[j][0]), float(polygon[j][1])
        intersects = ((xi > lon) != (xj > lon)) and (
            lat < (yj - yi) * (lon - xi) / ((xj - xi) if abs(xj - xi) > 1e-12 else 1e-12) + yi
        )
        if intersects:
            inside = not inside
        j = i
    return inside


def _distance_to_segment_m(lat: float, lon: float, a: List[float], b: List[float]) -> float:
    """Approximate planar distance in metres from point (lat, lon) to segment (a, b)."""
    ref_lat = math.radians(lat)
    m_per_lat = 111_132.92
    m_per_lon = max(111_412.84 * math.cos(ref_lat), 1e-3)
    px, py = (lon - a[1]) * m_per_lon, (lat - a[0]) * m_per_lat
    sx, sy = (b[1] - a[1]) * m_per_lon, (b[0] - a[0]) * m_per_lat
    seg_len2 = sx * sx + sy * sy
    if seg_len2 <= 1e-12:
        return math.hypot(px, py)
    t = max(0.0, min(1.0, (px * sx + py * sy) / seg_len2))
    return math.hypot(px - t * sx, py - t * sy)


def _distance_to_polygon_edge_m(lat: float, lon: float, polygon: List[List[float]]) -> float:
    if len(polygon) < 2:
        return float("inf")
    dists = [
        _distance_to_segment_m(lat, lon, polygon[i], polygon[(i + 1) % len(polygon)])
        for i in range(len(polygon))
    ]
    return min(dists)


def _parse_iso(ts: str) -> Optional[datetime]:
    try:
        raw = str(ts).strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def compute_mission_metrics(waypoints: List[dict]) -> dict:
    """Compute cumulative 2D/3D distances, flight time, ascent/descent, and max altitude."""
    if not waypoints:
        return {
            "ground_distance_m": 0.0,
            "distance_3d_m": 0.0,
            "flight_time_s": 0.0,
            "cumulative_ascent_m": 0.0,
            "cumulative_descent_m": 0.0,
            "max_altitude_agl_m": 0.0,
            "waypoint_count": 0,
            "segment_count": 0,
        }
    if len(waypoints) == 1:
        alt0 = max(0.0, float(waypoints[0].get("alt_agl_m", 0.0)))
        return {
            "ground_distance_m": 0.0,
            "distance_3d_m": 0.0,
            "flight_time_s": 0.0,
            "cumulative_ascent_m": 0.0,
            "cumulative_descent_m": 0.0,
            "max_altitude_agl_m": round(alt0, 2),
            "waypoint_count": 1,
            "segment_count": 0,
        }

    total_ground = 0.0
    total_3d = 0.0
    total_time = 0.0
    ascent = 0.0
    descent = 0.0
    max_alt = float(waypoints[0].get("alt_agl_m", 0.0))

    for i in range(len(waypoints) - 1):
        cur = waypoints[i]
        nxt = waypoints[i + 1]
        c_lat = float(cur.get("lat", 0.0))
        c_lon = float(cur.get("lon", 0.0))
        c_alt = float(cur.get("alt_agl_m", 0.0))
        n_lat = float(nxt.get("lat", 0.0))
        n_lon = float(nxt.get("lon", 0.0))
        n_alt = float(nxt.get("alt_agl_m", 0.0))
        n_spd = float(nxt.get("speed_mps", 5.0))

        max_alt = max(max_alt, n_alt)
        if not (-90 <= c_lat <= 90 and -180 <= c_lon <= 180 and -90 <= n_lat <= 90 and -180 <= n_lon <= 180):
            continue
        seg_ground = haversine_distance_m(c_lat, c_lon, n_lat, n_lon)
        alt_delta = n_alt - c_alt
        seg_3d = math.sqrt(seg_ground * seg_ground + alt_delta * alt_delta)
        total_ground += seg_ground
        total_3d += seg_3d
        if alt_delta > 0:
            ascent += alt_delta
        elif alt_delta < 0:
            descent += -alt_delta
        if math.isfinite(n_spd) and n_spd > 0:
            total_time += seg_3d / n_spd

    return {
        "ground_distance_m": round(total_ground, 2),
        "distance_3d_m": round(total_3d, 2),
        "flight_time_s": round(total_time, 1),
        "cumulative_ascent_m": round(ascent, 2),
        "cumulative_descent_m": round(descent, 2),
        "max_altitude_agl_m": round(max(0.0, max_alt), 2),
        "waypoint_count": len(waypoints),
        "segment_count": max(0, len(waypoints) - 1),
    }


def validate_waypoint(wp: dict) -> Optional[str]:
    """Return human-actionable problem string, or None when valid (ports MissionValidator)."""
    try:
        lat = float(wp.get("lat"))
        lon = float(wp.get("lon"))
        alt = float(wp.get("alt_agl_m"))
        spd = float(wp.get("speed_mps"))
    except (TypeError, ValueError):
        return "Coordinates, altitude, and speed must be numeric"

    if not math.isfinite(lat) or lat < -90.0 or lat > 90.0:
        return "Latitude is missing or outside -90 to 90"
    if not math.isfinite(lon) or lon < -180.0 or lon > 180.0:
        return "Longitude is missing or outside -180 to 180"
    if not math.isfinite(alt) or alt < 0.0 or alt > MAX_ALTITUDE_AGL_M:
        return f"Altitude must be between 0 and {int(MAX_ALTITUDE_AGL_M)} m"
    if not math.isfinite(spd) or spd <= 0.0 or spd > MAX_SPEED_MPS:
        return f"Speed must be above 0 and at most {int(MAX_SPEED_MPS)} m/s"
    action = str(wp.get("action") or "WAYPOINT").upper()
    if action not in WAYPOINT_ACTIONS:
        return f"Unsupported action '{action}' (valid: {', '.join(WAYPOINT_ACTIONS)})"
    return None


def validate_mission(waypoints: List[dict]) -> List[str]:
    """Return list of mission problems in operator reading order."""
    problems: List[str] = []
    if not waypoints:
        problems.append("The mission has no waypoints")
        return problems
    for idx, wp in enumerate(waypoints, start=1):
        prob = validate_waypoint(wp)
        if prob:
            problems.append(f"WP{idx}: {prob}")
    return problems


def validate_dto(dto: dict, waypoints: List[dict]) -> List[str]:
    """Port of Aswasth ``DtoValidator.problems`` checking assignment, bounds, and mission."""
    problems: List[str] = []
    status = str(dto.get("status") or "DRAFT").upper()
    assigned = dto.get("assigned_vehicle")
    if status in ("ASSIGNED", "ACTIVE") and not assigned:
        problems.append(f"A vehicle must be assigned when status is {status}")

    if status != "DRAFT" and not waypoints:
        problems.append(f"Flight plan must contain at least one waypoint for {status} DTO")
    elif waypoints:
        problems.extend(validate_mission(waypoints))

    area = dto.get("operational_area") or {}
    try:
        s_lat = float(area.get("south_deg", -90.0))
        n_lat = float(area.get("north_deg", 90.0))
        w_lon = float(area.get("west_deg", -180.0))
        e_lon = float(area.get("east_deg", 180.0))
    except (TypeError, ValueError):
        problems.append("Operational area bounds must be numeric")
        return problems

    if s_lat > n_lat or w_lon > e_lon:
        problems.append("Operational area min bounds must not exceed max bounds")
        return problems

    for idx, wp in enumerate(waypoints, start=1):
        try:
            lat = float(wp.get("lat"))
            lon = float(wp.get("lon"))
        except (TypeError, ValueError):
            continue
        if not (s_lat <= lat <= n_lat and w_lon <= lon <= e_lon):
            problems.append(
                f"WP{idx} ({lat:.6f}, {lon:.6f}) falls outside operational area "
                f"[{s_lat:.4f}..{n_lat:.4f}, {w_lon:.4f}..{e_lon:.4f}]"
            )
    return problems


def normalize_waypoints(waypoints: List[dict]) -> List[dict]:
    normalized: List[dict] = []
    for idx, wp in enumerate(waypoints, start=1):
        action = str(wp.get("action") or "WAYPOINT").upper()
        if action not in WAYPOINT_ACTIONS:
            action = "WAYPOINT"
        normalized.append({
            "seq": idx,
            "lat": round(float(wp.get("lat", 0.0)), 7),
            "lon": round(float(wp.get("lon", 0.0)), 7),
            "alt_agl_m": round(float(wp.get("alt_agl_m", 30.0)), 2),
            "speed_mps": round(float(wp.get("speed_mps", 5.0)), 2),
            "action": action,
        })
    return normalized


def evaluate_geofences(fences: List[dict], telemetry: Optional[dict], waypoints: List[dict]) -> dict:
    """Evaluate drone position & planned waypoints against active KEEP_IN / KEEP_OUT fences."""
    breaches: List[dict] = []
    warnings: List[dict] = []
    pos = (telemetry or {}).get("position")
    rel_alt = (telemetry or {}).get("relative_alt")

    if pos and pos.get("lat") is not None and pos.get("lon") is not None:
        d_lat = float(pos["lat"])
        d_lon = float(pos["lon"])
        d_alt = float(rel_alt if rel_alt is not None else 0.0)
        for f in fences:
            if not f.get("enabled", True):
                continue
            purpose = str(f.get("purpose") or "KEEP_OUT").upper()
            floor_m = float(f.get("floor_m", 0.0))
            ceiling_m = float(f.get("ceiling_m", 500.0))
            margin_m = float(f.get("margin_m", 15.0))
            shape = str(f.get("shape") or "POLYGON").upper()
            in_alt = floor_m <= d_alt <= ceiling_m

            inside = False
            edge_dist = float("inf")
            if shape == "CIRCLE":
                c = f.get("center") or [d_lat, d_lon]
                radius = float(f.get("radius_m", 50.0))
                dist = haversine_distance_m(d_lat, d_lon, float(c[0]), float(c[1]))
                inside = dist <= radius
                edge_dist = abs(radius - dist)
            elif shape == "POLYGON":
                poly = f.get("vertices") or []
                if len(poly) >= 3:
                    inside = _point_in_polygon(d_lat, d_lon, poly)
                    edge_dist = _distance_to_polygon_edge_m(d_lat, d_lon, poly)

            if purpose == "KEEP_OUT":
                if inside and in_alt:
                    breaches.append({"fence_id": f["id"], "name": f["name"], "purpose": purpose, "reason": "Inside KEEP_OUT zone"})
                elif not inside and edge_dist <= margin_m and in_alt:
                    warnings.append({"fence_id": f["id"], "name": f["name"], "purpose": purpose, "distance_m": round(edge_dist, 1)})
            elif purpose == "KEEP_IN":
                if (not inside) or (not in_alt):
                    reason = "Outside KEEP_IN boundary" if not inside else f"Altitude {d_alt:.1f}m outside [{floor_m:.0f}..{ceiling_m:.0f}m]"
                    breaches.append({"fence_id": f["id"], "name": f["name"], "purpose": purpose, "reason": reason})
                elif edge_dist <= margin_m:
                    warnings.append({"fence_id": f["id"], "name": f["name"], "purpose": purpose, "distance_m": round(edge_dist, 1)})

    route_conflicts: List[dict] = []
    for idx, wp in enumerate(waypoints, start=1):
        try:
            w_lat, w_lon, w_alt = float(wp["lat"]), float(wp["lon"]), float(wp.get("alt_agl_m", 30.0))
        except (KeyError, TypeError, ValueError):
            continue
        for f in fences:
            if not f.get("enabled", True):
                continue
            purpose = str(f.get("purpose") or "KEEP_OUT").upper()
            in_alt = float(f.get("floor_m", 0.0)) <= w_alt <= float(f.get("ceiling_m", 500.0))
            shape = str(f.get("shape") or "POLYGON").upper()
            inside = False
            if shape == "CIRCLE":
                c = f.get("center") or [0.0, 0.0]
                inside = haversine_distance_m(w_lat, w_lon, float(c[0]), float(c[1])) <= float(f.get("radius_m", 50.0))
            elif shape == "POLYGON":
                poly = f.get("vertices") or []
                inside = len(poly) >= 3 and _point_in_polygon(w_lat, w_lon, poly)

            if purpose == "KEEP_OUT" and inside and in_alt:
                route_conflicts.append({"wp_seq": idx, "fence_id": f["id"], "name": f["name"], "reason": f"WP{idx} enters KEEP_OUT '{f['name']}'"})
            elif purpose == "KEEP_IN" and (not inside or not in_alt):
                route_conflicts.append({"wp_seq": idx, "fence_id": f["id"], "name": f["name"], "reason": f"WP{idx} outside KEEP_IN '{f['name']}'"})

    return {
        "breaches": breaches,
        "warnings": warnings,
        "route_conflicts": route_conflicts,
    }


def export_geofences_geojson(fences: List[dict]) -> dict:
    """Export geofences in RFC 7946 GeoJSON with Aswasth ``properties.gcs_v2`` schema 2.0.0."""
    features: List[dict] = []
    for f in fences:
        shape = str(f.get("shape") or "POLYGON").upper()
        if shape == "CIRCLE":
            c = f.get("center") or [DEFAULT_HOME_LAT, DEFAULT_HOME_LON]
            geom = {"type": "Point", "coordinates": [float(c[1]), float(c[0])]}
        else:
            verts = f.get("vertices") or []
            ring = [[float(v[1]), float(v[0])] for v in verts]
            if ring and ring[0] != ring[-1]:
                ring.append(list(ring[0]))
            geom = {"type": "Polygon", "coordinates": [ring]}

        features.append({
            "type": "Feature",
            "id": f["id"],
            "geometry": geom,
            "properties": {
                "name": f["name"],
                "gcs_v2": {
                    "schemaVersion": "2.0.0",
                    "shape": shape,
                    "purpose": str(f.get("purpose") or "KEEP_OUT").upper(),
                    "radiusM": float(f.get("radius_m", 0.0)),
                    "floorM": float(f.get("floor_m", 0.0)),
                    "ceilingM": float(f.get("ceiling_m", 150.0)),
                    "marginM": float(f.get("margin_m", 15.0)),
                    "enabled": bool(f.get("enabled", True)),
                },
            },
        })
    return {
        "type": "FeatureCollection",
        "metadata": {
            "schemaVersion": "2.0.0",
            "generator": "AeroShield-Aswasth-GCS",
            "updatedAt": datetime.now(timezone.utc).isoformat(),
        },
        "features": features,
    }


def import_geofences_geojson(geojson: dict) -> List[dict]:
    """Import RFC 7946 GeoJSON FeatureCollection (supports Aswasth ``gcs_v2`` or plain 2D shapes)."""
    if not isinstance(geojson, dict) or geojson.get("type") != "FeatureCollection":
        raise ValueError("Expected a GeoJSON FeatureCollection")
    out: List[dict] = []
    for idx, feat in enumerate(geojson.get("features") or []):
        geom = feat.get("geometry") or {}
        props = feat.get("properties") or {}
        meta = props.get("gcs_v2") or {}
        gtype = geom.get("type")
        name = str(props.get("name") or f"Imported Fence {idx + 1}")
        fid = str(feat.get("id") or f"fence-{uuid.uuid4().hex[:8]}")
        purpose = str(meta.get("purpose") or "KEEP_OUT").upper()
        if purpose not in ("KEEP_IN", "KEEP_OUT"):
            purpose = "KEEP_OUT"
        common = {
            "id": fid,
            "name": name,
            "purpose": purpose,
            "floor_m": float(meta.get("floorM", 0.0)),
            "ceiling_m": float(meta.get("ceilingM", 150.0)),
            "margin_m": float(meta.get("marginM", 15.0)),
            "enabled": bool(meta.get("enabled", True)),
        }
        if gtype == "Point":
            coords = geom.get("coordinates") or []
            if len(coords) >= 2:
                out.append({
                    **common,
                    "shape": "CIRCLE",
                    "center": [float(coords[1]), float(coords[0])],
                    "radius_m": max(5.0, float(meta.get("radiusM", 50.0))),
                    "vertices": [],
                })
        elif gtype == "Polygon":
            rings = geom.get("coordinates") or []
            if rings and len(rings[0]) >= 3:
                ring = rings[0]
                if len(ring) >= 4 and ring[0] == ring[-1]:
                    ring = ring[:-1]
                out.append({
                    **common,
                    "shape": "POLYGON",
                    "vertices": [[float(pt[1]), float(pt[0])] for pt in ring],
                    "center": None,
                    "radius_m": 0.0,
                })
    return out


class AswasthGCSService:
    """Unified Mission Planner & Fly service integrated with AeroShield."""

    def __init__(
        self,
        state_path: Optional[Path] = None,
        fc_connections: Tuple[str, ...] = DEFAULT_FC_CONNECTIONS,
        dvd_mission_dirs: Tuple[Path, ...] = DEFAULT_DVD_MISSION_DIRS,
    ):
        self._lock = threading.Lock()
        self.state_path = Path(state_path) if state_path else Path("runs/aswasth_gcs_state.json")
        self.fc_connections = tuple(fc_connections)
        self.dvd_mission_dirs = tuple(Path(p) for p in dvd_mission_dirs)
        self.mission_name = "New Mission"
        self.mission_source = "custom"
        self.waypoints: List[dict] = []
        self.home_position: Optional[dict] = None
        self.rtl_after = True
        self.mission_uploaded = False
        self.uploaded_has_home_prefix = True
        self.active_connection: Optional[str] = fc_connections[0] if fc_connections else None
        self.saved_missions: Dict[str, dict] = {}
        self.geofences: List[dict] = []
        self.command_history: Deque[dict] = deque(maxlen=50)

        now = datetime.now(timezone.utc)
        self.dto: dict = {
            "dto_id": "DTO-2026-001",
            "task_name": "Tactical Flight Task",
            "operator_callsign": "HAWK-1",
            "assigned_vehicle": None,
            "payload_task": "SURVEILLANCE",
            "status": "DRAFT",
            "valid_from": now.isoformat(),
            "valid_until": (now + timedelta(hours=6)).isoformat(),
            "operational_area": {
                "south_deg": -90.0,
                "north_deg": 90.0,
                "west_deg": -180.0,
                "east_deg": 180.0,
            },
        }
        self._load_state()

    def _load_state(self) -> None:
        if not self.state_path.exists():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data.get("mission_name"), str):
                self.mission_name = data["mission_name"]
            if isinstance(data.get("mission_source"), str):
                self.mission_source = data["mission_source"]
            if isinstance(data.get("waypoints"), list):
                self.waypoints = normalize_waypoints(data["waypoints"])
            if isinstance(data.get("home_position"), dict):
                self.home_position = dict(data["home_position"])
            if isinstance(data.get("rtl_after"), bool):
                self.rtl_after = data["rtl_after"]
            if isinstance(data.get("saved_missions"), dict):
                self.saved_missions = data["saved_missions"]
            if isinstance(data.get("geofences"), list):
                self.geofences = data["geofences"]
            if isinstance(data.get("dto"), dict):
                self.dto.update(data["dto"])
        except Exception as exc:
            logger.warning("Failed to load Aswasth GCS state: %s", exc)

    def _save_state(self) -> None:
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "mission_name": self.mission_name,
                "mission_source": self.mission_source,
                "waypoints": self.waypoints,
                "home_position": self.home_position,
                "rtl_after": self.rtl_after,
                "saved_missions": self.saved_missions,
                "geofences": self.geofences,
                "dto": self.dto,
            }
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            tmp.replace(self.state_path)
        except Exception as exc:
            logger.warning("Failed to save Aswasth GCS state: %s", exc)

    @staticmethod
    def _parse_dvd_mission_file(path: Path) -> List[dict]:
        """Parse a DVD mission file (.txt lat,lon,alt CSV, QGC WPL 110 .waypoints, or QGC .plan JSON)."""
        text = path.read_text(encoding="utf-8", errors="ignore").strip()
        if not text:
            return []
        suffix = path.suffix.lower()
        raw_wps: List[dict] = []

        if suffix == ".plan" or text.startswith("{"):
            data = json.loads(text)
            items = ((data.get("mission") or {}).get("items")) or []
            for idx, item in enumerate(items):
                cmd = int(item.get("command", 16))
                if cmd not in _NAV_MAV_CMDS:
                    continue
                params = item.get("params") or []
                lat = float(params[4]) if len(params) > 4 and params[4] is not None else 0.0
                lon = float(params[5]) if len(params) > 5 and params[5] is not None else 0.0
                alt = float(params[6]) if len(params) > 6 and params[6] is not None else 10.0
                if idx == 0 and cmd == 16 and len(items) > 1 and alt <= 0.1:
                    continue
                raw_wps.append({
                    "lat": lat,
                    "lon": lon,
                    "alt_agl_m": max(0.0, alt),
                    "speed_mps": 5.0,
                    "action": MAV_CMD_TO_ACTION.get(cmd, "WAYPOINT"),
                })
            return normalize_waypoints(raw_wps)

        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if lines and lines[0].upper().startswith("QGC WPL"):
            for ln in lines[1:]:
                parts = ln.split("\t") if "\t" in ln else ln.split()
                if len(parts) < 11:
                    continue
                seq = int(parts[0])
                cmd = int(parts[3])
                if seq == 0 or cmd not in _NAV_MAV_CMDS:
                    continue
                raw_wps.append({
                    "lat": float(parts[8]),
                    "lon": float(parts[9]),
                    "alt_agl_m": max(0.0, float(parts[10])),
                    "speed_mps": 5.0,
                    "action": MAV_CMD_TO_ACTION.get(cmd, "WAYPOINT"),
                })
            return normalize_waypoints(raw_wps)

        # Standard DVD CSV format: "lat, lon, alt" (waypoints_circle.txt)
        for ln in lines:
            parts = [p.strip() for p in ln.split(",")]
            if len(parts) < 2:
                continue
            try:
                lat = float(parts[0])
                lon = float(parts[1])
                alt = float(parts[2]) if len(parts) >= 3 else 3.0
            except ValueError:
                continue
            if -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0:
                raw_wps.append({
                    "lat": lat,
                    "lon": lon,
                    "alt_agl_m": max(0.0, alt),
                    "speed_mps": 5.0,
                    "action": "WAYPOINT",
                })
        return normalize_waypoints(raw_wps)

    def _discover_dvd_mission_entries(self) -> Dict[str, Tuple[Path, dict]]:
        entries: Dict[str, Tuple[Path, dict]] = {}
        seen_names: set[str] = set()
        for base in self.dvd_mission_dirs:
            if not base.exists() or not base.is_dir():
                continue
            for p in sorted(base.iterdir()):
                if not p.is_file() or p.suffix.lower() not in (".txt", ".waypoints", ".plan"):
                    continue
                if p.name in seen_names:
                    continue
                try:
                    wps = self._parse_dvd_mission_file(p)
                except Exception as exc:
                    logger.warning("Skipping DVD mission file %s: %s", p, exc)
                    continue
                if not wps:
                    continue
                seen_names.add(p.name)
                mid = f"dvd-{p.stem}"
                nice = p.stem.replace("_", " ").replace("-", " ").title()
                if p.name == "waypoints_circle.txt":
                    nice = "DVD Circle Mission (Stage 3)"
                metrics = compute_mission_metrics(wps)
                lats = [w["lat"] for w in wps]
                lons = [w["lon"] for w in wps]
                summary = {
                    "id": mid,
                    "name": nice,
                    "filename": p.name,
                    "path": str(p),
                    "source": "dvd-file",
                    "waypoint_count": len(wps),
                    "center": [round(sum(lats) / len(lats), 7), round(sum(lons) / len(lons), 7)],
                    "default_alt_m": round(wps[0]["alt_agl_m"], 1),
                    "metrics": metrics,
                }
                entries[mid] = (p, summary)
        return entries

    def list_dvd_missions(self) -> List[dict]:
        """List saved mission files discovered in the Damn Vulnerable Drone workspace."""
        return [meta for _, meta in self._discover_dvd_mission_entries().values()]

    def load_dvd_mission(
        self,
        mission_id: str,
        recenter_lat: Optional[float] = None,
        recenter_lon: Optional[float] = None,
        min_alt_m: Optional[float] = None,
    ) -> Optional[dict]:
        """Load a saved DVD mission file into the active draft, optionally recentered on the drone."""
        entries = self._discover_dvd_mission_entries()
        item = entries.get(mission_id)
        if not item:
            return None
        path, meta = item
        wps = self._parse_dvd_mission_file(path)
        if not wps:
            return None

        recentered = False
        if recenter_lat is not None and recenter_lon is not None:
            orig_lat = float(wps[0]["lat"])
            orig_lon = float(wps[0]["lon"])
            d_lat = float(recenter_lat) - orig_lat
            d_lon = float(recenter_lon) - orig_lon
            shifted = []
            for wp in wps:
                alt = float(wp["alt_agl_m"])
                if min_alt_m is not None:
                    alt = max(alt, float(min_alt_m))
                shifted.append({
                    **wp,
                    "lat": round(float(wp["lat"]) + d_lat, 7),
                    "lon": round(float(wp["lon"]) + d_lon, 7),
                    "alt_agl_m": round(alt, 2),
                })
            wps = normalize_waypoints(shifted)
            recentered = True
        elif min_alt_m is not None:
            wps = normalize_waypoints([
                {**wp, "alt_agl_m": max(float(wp["alt_agl_m"]), float(min_alt_m))}
                for wp in wps
            ])

        with self._lock:
            self.mission_name = meta["name"] + (" (At Drone)" if recentered else "")
            self.mission_source = "dvd-file"
            self.waypoints = wps
            self.rtl_after = False
            self.mission_uploaded = False
            self._save_state()
        return {"loaded": meta, "recentered": recentered, "waypoints": wps, "state": self.get_state()}

    def get_state(self, telemetry: Optional[dict] = None) -> dict:
        with self._lock:
            metrics = compute_mission_metrics(self.waypoints)
            mission_probs = validate_mission(self.waypoints)
            dto_probs = validate_dto(self.dto, self.waypoints)
            fence_eval = evaluate_geofences(self.geofences, telemetry, self.waypoints)
            saved_list = sorted(
                self.saved_missions.values(),
                key=lambda m: m.get("updated_at", 0),
                reverse=True,
            )
            now_dt = datetime.now(timezone.utc)
            vf = _parse_iso(self.dto.get("valid_from", ""))
            vu = _parse_iso(self.dto.get("valid_until", ""))
            in_window = bool(vf and vu and vf <= now_dt <= vu)

            cur_wp_seq = (telemetry or {}).get("current_waypoint")
            if cur_wp_seq is None:
                mstate = str((telemetry or {}).get("mission_state") or "")
                if mstate.startswith("WP"):
                    digits = mstate[2:].lstrip("_")
                    if digits.isdigit():
                        cur_wp_seq = int(digits)
            total_wps = len(self.waypoints)
            flight_mode = str((telemetry or {}).get("flight_mode") or "").upper()
            active_idx: Optional[int] = None
            if total_wps > 0 and cur_wp_seq is not None and flight_mode == "AUTO":
                if self.uploaded_has_home_prefix:
                    active_idx = max(0, min(int(cur_wp_seq) - 1, total_wps))
                else:
                    active_idx = max(0, min(int(cur_wp_seq), total_wps))

            pos = (telemetry or {}).get("position")
            dist_to_wp1_m: Optional[float] = None
            if pos and pos.get("lat") is not None and pos.get("lon") is not None and total_wps > 0:
                dist_to_wp1_m = round(
                    haversine_distance_m(float(pos["lat"]), float(pos["lon"]), float(self.waypoints[0]["lat"]), float(self.waypoints[0]["lon"])),
                    1,
                )

            home_out = self.home_position or (telemetry or {}).get("home")
            if total_wps == 0:
                phase = "IDLE"
            elif flight_mode == "AUTO" and cur_wp_seq is not None:
                phase = f"FLYING WP {min((active_idx or 0) + 1, total_wps)}/{total_wps}"
            elif self.mission_uploaded:
                phase = "UPLOADED - READY"
            else:
                phase = "DRAFT"

            dvd_missions = self.list_dvd_missions()
            return {
                "mission": {
                    "name": self.mission_name,
                    "source": self.mission_source,
                    "waypoints": list(self.waypoints),
                    "rtl_after": self.rtl_after,
                    "uploaded": self.mission_uploaded,
                    "home": home_out,
                    "metrics": metrics,
                    "problems": mission_probs,
                    "valid": len(mission_probs) == 0,
                    "distance_to_wp1_m": dist_to_wp1_m,
                },
                "mission_progress": {
                    "phase": phase,
                    "current_waypoint_seq": cur_wp_seq,
                    "active_index": active_idx,
                    "total_waypoints": total_wps,
                    "flight_mode": flight_mode or None,
                    "armed": bool((telemetry or {}).get("armed", False)),
                },
                "home": home_out,
                "dto": {
                    **dict(self.dto),
                    "problems": dto_probs,
                    "valid": len(dto_probs) == 0,
                    "within_time_window": in_window,
                },
                "geofences": list(self.geofences),
                "geofence_status": fence_eval,
                "saved_missions": saved_list,
                "dvd_missions": dvd_missions,
                "commands": list(self.command_history),
                "active_connection": self.active_connection,
                "fc_connections": list(self.fc_connections),
                "enums": {
                    "waypoint_actions": list(WAYPOINT_ACTIONS),
                    "payload_tasks": list(PAYLOAD_TASKS),
                    "command_kinds": list(COMMAND_KINDS),
                },
            }

    def set_draft_mission(self, name: str, waypoints: List[dict], rtl_after: Optional[bool] = None) -> dict:
        norm = normalize_waypoints(waypoints)
        with self._lock:
            self.mission_name = (name or "New Mission").strip() or "New Mission"
            self.mission_source = "custom"
            self.waypoints = norm
            if rtl_after is not None:
                self.rtl_after = bool(rtl_after)
            self.mission_uploaded = False
            self._save_state()
        return self.get_state()

    def build_box_survey_preset(
        self,
        center_lat: Optional[float] = None,
        center_lon: Optional[float] = None,
        leg_m: float = 30.0,
        alt_agl_m: float = 20.0,
        speed_mps: float = 5.0,
    ) -> dict:
        """Port of Aswasth's ``tools/sitl/scenarios/box_survey_pattern.json`` 4-leg box survey."""
        clat = float(center_lat if center_lat is not None else DEFAULT_HOME_LAT)
        clon = float(center_lon if center_lon is not None else DEFAULT_HOME_LON)
        leg = max(10.0, min(float(leg_m), 500.0))
        alt = max(2.5, min(float(alt_agl_m), 400.0))
        spd = max(1.0, min(float(speed_mps), 30.0))

        n_lat, n_lon = _offset_latlon(clat, clon, leg, 0.0)
        ne_lat, ne_lon = _offset_latlon(clat, clon, leg, leg)
        e_lat, e_lon = _offset_latlon(clat, clon, 0.0, leg)

        wps = normalize_waypoints([
            {"lat": clat, "lon": clon, "alt_agl_m": alt, "speed_mps": spd, "action": "TAKEOFF"},
            {"lat": n_lat, "lon": n_lon, "alt_agl_m": alt, "speed_mps": spd, "action": "WAYPOINT"},
            {"lat": ne_lat, "lon": ne_lon, "alt_agl_m": alt, "speed_mps": spd, "action": "WAYPOINT"},
            {"lat": e_lat, "lon": e_lon, "alt_agl_m": alt, "speed_mps": spd, "action": "WAYPOINT"},
            {"lat": clat, "lon": clon, "alt_agl_m": alt, "speed_mps": spd, "action": "RETURN_TO_LAUNCH"},
        ])
        with self._lock:
            self.mission_name = "Box Survey Pattern"
            self.waypoints = wps
            self.rtl_after = True
            self.mission_uploaded = False
            self._save_state()
        return self.get_state()

    def save_mission(self, name: str, waypoints: List[dict], rtl_after: bool = True, mission_id: Optional[str] = None) -> dict:
        clean_name = (name or "New Mission").strip() or "New Mission"
        norm = normalize_waypoints(waypoints)
        probs = validate_mission(norm)
        mid = mission_id or f"msn-{uuid.uuid4().hex[:8]}"
        metrics = compute_mission_metrics(norm)
        record = {
            "id": mid,
            "name": clean_name,
            "waypoints": norm,
            "rtl_after": bool(rtl_after),
            "metrics": metrics,
            "valid": len(probs) == 0,
            "updated_at": time.time(),
        }
        with self._lock:
            self.mission_name = clean_name
            self.waypoints = norm
            self.rtl_after = bool(rtl_after)
            self.saved_missions[mid] = record
            self._save_state()
        return {"saved": record, "state": self.get_state()}

    def load_mission(self, mission_id: str) -> Optional[dict]:
        with self._lock:
            rec = self.saved_missions.get(mission_id)
            if not rec:
                return None
            self.mission_name = rec["name"]
            self.waypoints = normalize_waypoints(rec["waypoints"])
            self.rtl_after = bool(rec.get("rtl_after", True))
            self.mission_uploaded = False
            self._save_state()
        return self.get_state()

    def delete_mission(self, mission_id: str) -> bool:
        with self._lock:
            existed = mission_id in self.saved_missions
            self.saved_missions.pop(mission_id, None)
            if existed:
                self._save_state()
            return existed

    def update_dto(self, patch: dict) -> dict:
        with self._lock:
            for key in ("dto_id", "task_name", "operator_callsign"):
                if key in patch:
                    val = str(patch[key] or "").strip()
                    if not val:
                        raise ValueError(f"{key} cannot be empty")
                    self.dto[key] = val
            if "payload_task" in patch:
                pt = str(patch["payload_task"]).upper()
                if pt not in PAYLOAD_TASKS:
                    raise ValueError(f"Invalid payload_task '{pt}'")
                self.dto["payload_task"] = pt
            if "valid_from" in patch and "valid_until" in patch:
                vf = _parse_iso(patch["valid_from"])
                vu = _parse_iso(patch["valid_until"])
                if not vf or not vu or vu <= vf:
                    raise ValueError("valid_until must be strictly after valid_from")
                self.dto["valid_from"] = vf.isoformat()
                self.dto["valid_until"] = vu.isoformat()
            if "operational_area" in patch and isinstance(patch["operational_area"], dict):
                oa = patch["operational_area"]
                s_lat = float(oa["south_deg"])
                n_lat = float(oa["north_deg"])
                w_lon = float(oa["west_deg"])
                e_lon = float(oa["east_deg"])
                if not (-90 <= s_lat <= n_lat <= 90 and -180 <= w_lon <= e_lon <= 180):
                    raise ValueError("Operational area bounds must satisfy -90<=south<=north<=90 and -180<=west<=east<=180")
                self.dto["operational_area"] = {
                    "south_deg": round(s_lat, 6),
                    "north_deg": round(n_lat, 6),
                    "west_deg": round(w_lon, 6),
                    "east_deg": round(e_lon, 6),
                }
            self._save_state()
        return self.get_state()

    def transition_dto(self, target_status: str, assigned_vehicle: Optional[str] = None) -> dict:
        target = str(target_status or "").upper().strip()
        if target not in DTO_TRANSITIONS:
            raise ValueError(f"Unknown DTO status '{target}'")
        with self._lock:
            current = str(self.dto.get("status") or "DRAFT").upper()
            if target != current and target not in DTO_TRANSITIONS.get(current, set()):
                raise ValueError(f"Illegal DTO transition from {current} to {target}")
            if target in ("SUBMITTED", "APPROVED", "ASSIGNED", "ACTIVE"):
                test_dto = dict(self.dto)
                test_dto["status"] = target
                if assigned_vehicle is not None:
                    test_dto["assigned_vehicle"] = assigned_vehicle
                elif target in ("ASSIGNED", "ACTIVE") and not test_dto.get("assigned_vehicle"):
                    test_dto["assigned_vehicle"] = "UAV-01"
                probs = validate_dto(test_dto, self.waypoints)
                if probs:
                    raise ValueError(f"Cannot transition to {target}: {probs[0]}")
                if test_dto.get("assigned_vehicle"):
                    self.dto["assigned_vehicle"] = test_dto["assigned_vehicle"]
            self.dto["status"] = target
            self._save_state()
        return self.get_state()

    def add_geofence(self, data: dict) -> dict:
        shape = str(data.get("shape") or "POLYGON").upper()
        purpose = str(data.get("purpose") or "KEEP_OUT").upper()
        if shape not in ("POLYGON", "CIRCLE"):
            raise ValueError("shape must be POLYGON or CIRCLE")
        if purpose not in ("KEEP_IN", "KEEP_OUT"):
            raise ValueError("purpose must be KEEP_IN or KEEP_OUT")
        name = str(data.get("name") or f"{purpose} {shape.title()}").strip()
        floor_m = float(data.get("floor_m", 0.0))
        ceiling_m = float(data.get("ceiling_m", 150.0))
        margin_m = max(0.0, float(data.get("margin_m", 15.0)))
        if ceiling_m < floor_m:
            raise ValueError("ceiling_m must be >= floor_m")

        fence: dict = {
            "id": str(data.get("id") or f"fence-{uuid.uuid4().hex[:8]}"),
            "name": name,
            "shape": shape,
            "purpose": purpose,
            "floor_m": floor_m,
            "ceiling_m": ceiling_m,
            "margin_m": margin_m,
            "enabled": bool(data.get("enabled", True)),
            "vertices": [],
            "center": None,
            "radius_m": 0.0,
        }
        if shape == "CIRCLE":
            c = data.get("center")
            if not isinstance(c, list) or len(c) < 2:
                raise ValueError("CIRCLE fence requires center=[lat, lon]")
            radius = float(data.get("radius_m", 50.0))
            if radius <= 0:
                raise ValueError("radius_m must be positive")
            fence["center"] = [round(float(c[0]), 7), round(float(c[1]), 7)]
            fence["radius_m"] = round(radius, 2)
        else:
            verts = data.get("vertices") or []
            if len(verts) < 3:
                raise ValueError("POLYGON fence requires at least 3 vertices")
            fence["vertices"] = [[round(float(v[0]), 7), round(float(v[1]), 7)] for v in verts]

        with self._lock:
            self.geofences.append(fence)
            self._save_state()
        return {"geofence": fence, "state": self.get_state()}

    def delete_geofence(self, fence_id: str) -> bool:
        with self._lock:
            before = len(self.geofences)
            self.geofences = [f for f in self.geofences if f.get("id") != fence_id]
            changed = len(self.geofences) < before
            if changed:
                self._save_state()
            return changed

    def import_geojson(self, geojson: dict) -> dict:
        imported = import_geofences_geojson(geojson)
        with self._lock:
            self.geofences.extend(imported)
            self._save_state()
        return {"imported_count": len(imported), "state": self.get_state()}

    def _connect_fc(self, connection: Optional[str] = None, source_system: int = 255, source_component: int = 190):
        """Open MAVLink connection to the DVD ArduCopter SITL (target 1:1)."""
        from pymavlink import mavutil

        candidates = [connection] if connection else list(self.fc_connections)
        last_err: Optional[Exception] = None
        for conn in candidates:
            if not conn:
                continue
            master = None
            try:
                master = mavutil.mavlink_connection(conn, source_system=int(source_system), source_component=int(source_component))
                deadline = time.time() + 2.5
                found_fc = False
                while time.time() < deadline:
                    hb = master.recv_match(type="HEARTBEAT", blocking=True, timeout=0.35)
                    if hb is not None and hb.get_srcSystem() == 1 and hb.get_srcComponent() == 1:
                        found_fc = True
                        break
                master.target_system = 1
                master.target_component = 1
                if found_fc:
                    self.active_connection = conn
                    return master, conn
                master.close()
            except Exception as exc:
                last_err = exc
                if master is not None:
                    try:
                        master.close()
                    except Exception:
                        pass
        raise ConnectionError(f"Could not reach flight controller heartbeat on {candidates}: {last_err or 'timeout'}")

    def _record_command(self, kind: str, accepted: bool, outcome: str, message: str, conn: str = "", source_system: int = 255) -> dict:
        rec = {
            "id": uuid.uuid4().hex[:8],
            "ts": time.time(),
            "command": kind,
            "accepted": bool(accepted),
            "outcome": outcome,
            "message": message,
            "connection": conn,
            "source_system": int(source_system),
        }
        with self._lock:
            self.command_history.appendleft(rec)
        return rec

    def upload_mission(
        self,
        waypoints: Optional[List[dict]] = None,
        name: Optional[str] = None,
        rtl_after: Optional[bool] = None,
        connection: Optional[str] = None,
        source_system: int = 255,
        vehicle_id: str = "UAV-01",
    ) -> dict:
        """Upload planned waypoints via MAVLink mission protocol (MISSION_COUNT -> MISSION_ITEM_INT -> ACK)."""
        from pymavlink import mavutil

        with self._lock:
            wps = normalize_waypoints(waypoints if waypoints is not None else self.waypoints)
            if name is not None:
                self.mission_name = name.strip() or self.mission_name
            if rtl_after is not None:
                self.rtl_after = bool(rtl_after)
            use_rtl = self.rtl_after
            self.waypoints = wps
            dto_probs = validate_dto(self.dto, wps)
            self._save_state()

        if not wps:
            rec = self._record_command("UPLOAD_MISSION", False, "INVALID", "Mission has no waypoints", source_system=source_system)
            return {**rec, "problems": ["The mission has no waypoints"], "state": self.get_state()}
        if dto_probs:
            rec = self._record_command("UPLOAD_MISSION", False, "INVALID", dto_probs[0], source_system=source_system)
            return {**rec, "problems": dto_probs, "state": self.get_state()}

        # Build ArduPilot mission item sequence: seq 0 is home placeholder, followed by planned waypoints.
        home_lat = int(round(wps[0]["lat"] * 1e7))
        home_lon = int(round(wps[0]["lon"] * 1e7))
        items: List[Tuple[int, int, int, float, float, float]] = [
            # (frame, command, current, lat_e7, lon_e7, alt_m)
            (mavutil.mavlink.MAV_FRAME_GLOBAL_RELATIVE_ALT_INT, 16, 0, home_lat, home_lon, 0.0)
        ]
        for idx, wp in enumerate(wps):
            cmd = ACTION_TO_MAV_CMD.get(wp["action"], 16)
            lat_e7 = int(round(wp["lat"] * 1e7))
            lon_e7 = int(round(wp["lon"] * 1e7))
            alt_m = float(wp["alt_agl_m"])
            items.append((mavutil.mavlink.MAV_FRAME_GLOBAL_RELATIVE_ALT_INT, cmd, 1 if idx == 0 else 0, lat_e7, lon_e7, alt_m))
        if use_rtl and wps[-1]["action"] != "RETURN_TO_LAUNCH":
            items.append((mavutil.mavlink.MAV_FRAME_GLOBAL_RELATIVE_ALT_INT, 20, 0, 0, 0, 0.0))

        master = None
        used_conn = connection or self.active_connection or ""
        try:
            master, used_conn = self._connect_fc(connection=connection, source_system=source_system)
            # Send MISSION_CLEAR_ALL and consume its ACK before starting the upload count handshake;
            # otherwise ArduCopter's clear-all MISSION_ACK(ACCEPTED) can prematurely terminate upload!
            master.mav.mission_clear_all_send(1, 1)
            clear_deadline = time.time() + 1.0
            while time.time() < clear_deadline:
                clr = master.recv_match(type="MISSION_ACK", blocking=True, timeout=0.25)
                if clr is not None:
                    break

            master.mav.mission_count_send(1, 1, len(items), 0)

            deadline = time.time() + max(10.0, len(items) * 0.45)
            ack_type: Optional[int] = None
            sent_seqs: set[int] = set()
            while time.time() < deadline:
                msg = master.recv_match(
                    type=["MISSION_REQUEST_INT", "MISSION_REQUEST", "MISSION_ACK"],
                    blocking=True,
                    timeout=0.5,
                )
                if msg is None:
                    continue
                mtype = msg.get_type()
                if mtype == "MISSION_ACK":
                    cand_type = int(msg.type)
                    if cand_type == 0 and len(sent_seqs) < len(items):
                        # Ignore stale ACCEPTED ack from clear-all or prior transaction.
                        continue
                    ack_type = cand_type
                    break
                req_seq = int(msg.seq)
                if 0 <= req_seq < len(items):
                    frame, cmd, cur, x_e7, y_e7, z_m = items[req_seq]
                    master.mav.mission_item_int_send(
                        1, 1, req_seq, frame, cmd, cur, 1,
                        0, 0, 0, 0, int(x_e7), int(y_e7), float(z_m), 0,
                    )
                    sent_seqs.add(req_seq)

            if ack_type == 0 and len(sent_seqs) >= len(items):
                with self._lock:
                    self.mission_uploaded = True
                    self.uploaded_has_home_prefix = True
                    self.home_position = {
                        "lat": round(home_lat / 1e7, 7),
                        "lon": round(home_lon / 1e7, 7),
                        "alt": 0.0,
                    }
                    cur_status = self.dto.get("status", "DRAFT")
                    if cur_status in ("DRAFT", "SUBMITTED", "APPROVED"):
                        self.dto["status"] = "ASSIGNED"
                        self.dto["assigned_vehicle"] = vehicle_id
                    self._save_state()
                rec = self._record_command(
                    "UPLOAD_MISSION",
                    True,
                    "ACCEPTED",
                    f"Uploaded {len(wps)} waypoint(s){' + RTL' if use_rtl and wps[-1]['action'] != 'RETURN_TO_LAUNCH' else ''} to FC",
                    conn=used_conn,
                    source_system=source_system,
                )
                return {**rec, "uploaded_items": len(items), "waypoints": wps, "state": self.get_state()}

            label = _MAV_MISSION_RESULT_LABELS.get(ack_type if ack_type is not None else -1, "TIMEOUT")
            rec = self._record_command("UPLOAD_MISSION", False, label, f"Mission upload returned {label}", conn=used_conn, source_system=source_system)
            return {**rec, "state": self.get_state()}
        except Exception as exc:
            rec = self._record_command("UPLOAD_MISSION", False, "FAILED", str(exc), conn=used_conn, source_system=source_system)
            return {**rec, "state": self.get_state()}
        finally:
            if master is not None:
                try:
                    master.close()
                except Exception:
                    pass

    def download_mission(
        self,
        connection: Optional[str] = None,
        source_system: int = 255,
    ) -> dict:
        """Download the mission currently saved on the DVD ArduCopter flight controller."""
        master = None
        used_conn = connection or self.active_connection or ""
        try:
            master, used_conn = self._connect_fc(connection=connection, source_system=source_system)
            count_msg = None
            for _attempt in range(2):
                master.mav.mission_request_list_send(1, 1, 0)
                deadline = time.time() + 2.5
                while time.time() < deadline:
                    msg = master.recv_match(type="MISSION_COUNT", blocking=True, timeout=0.45)
                    if msg is not None:
                        count_msg = msg
                        break
                if count_msg is not None:
                    break
            if count_msg is None:
                rec = self._record_command("DOWNLOAD_MISSION", False, "TIMEOUT", "No MISSION_COUNT reply from FC", conn=used_conn, source_system=source_system)
                return {**rec, "waypoints": [], "count": 0, "state": self.get_state()}

            total = int(count_msg.count)
            if total <= 0:
                rec = self._record_command(
                    "DOWNLOAD_MISSION",
                    True,
                    "EMPTY",
                    "No mission currently saved on DVD FC (0 items). Load DVD Circle Mission or upload a plan first.",
                    conn=used_conn,
                    source_system=source_system,
                )
                return {**rec, "waypoints": [], "count": 0, "home": None, "state": self.get_state()}

            raw_items: List[dict] = []
            for seq in range(total):
                item_msg = None
                for use_int in (True, False):
                    if use_int:
                        master.mav.mission_request_int_send(1, 1, seq, 0)
                    else:
                        master.mav.mission_request_send(1, 1, seq, 0)
                    item_deadline = time.time() + 1.8
                    while time.time() < item_deadline:
                        cand = master.recv_match(type=["MISSION_ITEM_INT", "MISSION_ITEM"], blocking=True, timeout=0.4)
                        if cand is not None and int(cand.seq) == seq:
                            item_msg = cand
                            break
                    if item_msg is not None:
                        break
                if item_msg is None:
                    rec = self._record_command(
                        "DOWNLOAD_MISSION",
                        False,
                        "TIMEOUT",
                        f"Timed out waiting for mission item seq={seq}/{total - 1}",
                        conn=used_conn,
                        source_system=source_system,
                    )
                    return {**rec, "waypoints": [], "count": total, "state": self.get_state()}

                mtype = item_msg.get_type()
                if mtype == "MISSION_ITEM_INT":
                    lat = float(item_msg.x) / 1e7
                    lon = float(item_msg.y) / 1e7
                else:
                    lat = float(item_msg.x)
                    lon = float(item_msg.y)
                raw_items.append({
                    "seq": seq,
                    "cmd": int(item_msg.command),
                    "frame": int(item_msg.frame),
                    "lat": round(lat, 7),
                    "lon": round(lon, 7),
                    "alt": round(float(item_msg.z), 2),
                })

            try:
                master.mav.mission_ack_send(1, 1, 0, 0)
            except Exception:
                pass

            home: Optional[dict] = None
            nav_items = raw_items
            if raw_items and raw_items[0]["seq"] == 0 and raw_items[0]["cmd"] == 16 and len(raw_items) > 1:
                home = {"lat": raw_items[0]["lat"], "lon": raw_items[0]["lon"], "alt": raw_items[0]["alt"]}
                nav_items = raw_items[1:]
            has_home_prefix = home is not None

            fallback_lat = home["lat"] if home else (nav_items[0]["lat"] if nav_items else DEFAULT_HOME_LAT)
            fallback_lon = home["lon"] if home else (nav_items[0]["lon"] if nav_items else DEFAULT_HOME_LON)
            wps: List[dict] = []
            for it in nav_items:
                if it["cmd"] not in _NAV_MAV_CMDS:
                    continue
                action = MAV_CMD_TO_ACTION.get(it["cmd"], "WAYPOINT")
                lat, lon = it["lat"], it["lon"]
                if action == "RETURN_TO_LAUNCH" and abs(lat) < 1e-6 and abs(lon) < 1e-6:
                    lat, lon = fallback_lat, fallback_lon
                alt_agl = max(0.0, it["alt"])
                if home and it["frame"] in (0, 5):  # AMSL frame -> approximate AGL relative to home
                    alt_agl = max(0.0, round(it["alt"] - home["alt"], 2))
                wps.append({
                    "lat": lat,
                    "lon": lon,
                    "alt_agl_m": alt_agl,
                    "speed_mps": 5.0,
                    "action": action,
                })

            norm_wps = normalize_waypoints(wps)
            with self._lock:
                self.mission_name = "DVD FC Mission"
                self.mission_source = "dvd-fc"
                self.waypoints = norm_wps
                self.home_position = home
                self.mission_uploaded = len(norm_wps) > 0
                self.uploaded_has_home_prefix = has_home_prefix
                self.rtl_after = bool(norm_wps and norm_wps[-1]["action"] == "RETURN_TO_LAUNCH")
                self._save_state()

            rec = self._record_command(
                "DOWNLOAD_MISSION",
                True,
                "ACCEPTED",
                f"Downloaded {len(norm_wps)} waypoint(s) from DVD FC ({total} raw items)",
                conn=used_conn,
                source_system=source_system,
            )
            return {**rec, "count": total, "home": home, "waypoints": norm_wps, "state": self.get_state()}
        except Exception as exc:
            rec = self._record_command("DOWNLOAD_MISSION", False, "FAILED", str(exc), conn=used_conn, source_system=source_system)
            return {**rec, "waypoints": [], "count": 0, "state": self.get_state()}
        finally:
            if master is not None:
                try:
                    master.close()
                except Exception:
                    pass

    def send_flight_command(
        self,
        kind: str,
        altitude_m: float = 10.0,
        force: bool = False,
        connection: Optional[str] = None,
        source_system: int = 255,
        upload_if_needed: bool = False,
    ) -> dict:
        """Execute one Aswasth flight command against the DVD ArduCopter flight controller."""
        from pymavlink import mavutil

        cmd_kind = str(kind or "").upper().strip()
        if cmd_kind not in COMMAND_KINDS:
            rec = self._record_command(cmd_kind, False, "INVALID", f"Unknown command '{cmd_kind}'", source_system=source_system)
            return {**rec, "state": self.get_state()}

        if cmd_kind in ("TAKEOFF", "AUTOPILOT_FLY"):
            if not math.isfinite(altitude_m) or altitude_m < 1.0 or altitude_m > 500.0:
                rec = self._record_command(cmd_kind, False, "INVALID", "Takeoff altitude must be between 1 and 500 m AGL", source_system=source_system)
                return {**rec, "state": self.get_state()}

        # Ensure mission is uploaded before AUTOPILOT_FLY when requested or not yet uploaded.
        if cmd_kind == "AUTOPILOT_FLY" and (upload_if_needed or not self.mission_uploaded):
            if not self.waypoints:
                rec = self._record_command(cmd_kind, False, "INVALID", "No mission waypoints loaded for autopilot flight", source_system=source_system)
                return {**rec, "state": self.get_state()}
            up = self.upload_mission(connection=connection, source_system=source_system)
            if not up.get("accepted"):
                rec = self._record_command(cmd_kind, False, up.get("outcome", "UPLOAD_FAILED"), f"Upload before autopilot failed: {up.get('message')}", conn=up.get("connection", ""), source_system=source_system)
                return {**rec, "state": self.get_state()}

        master = None
        used_conn = connection or self.active_connection or ""
        try:
            master, used_conn = self._connect_fc(connection=connection, source_system=source_system)

            def _wait_cmd_ack(expected_cmd: int, timeout_s: float = 2.0) -> Tuple[bool, str]:
                end = time.time() + timeout_s
                while time.time() < end:
                    ack = master.recv_match(type="COMMAND_ACK", blocking=True, timeout=0.35)
                    if ack is not None and int(ack.command) == int(expected_cmd):
                        res = int(ack.result)
                        lbl = _MAV_RESULT_LABELS.get(res, f"CODE_{res}")
                        return res == 0, lbl
                return True, "SENT"

            def _get_rel_alt_and_armed() -> Tuple[float, bool, int]:
                rel = 0.0
                armed = False
                cmode = 0
                end = time.time() + 1.0
                got_pos = False
                got_hb = False
                while time.time() < end and not (got_pos and got_hb):
                    m = master.recv_match(type=["GLOBAL_POSITION_INT", "HEARTBEAT"], blocking=True, timeout=0.25)
                    if m is None:
                        continue
                    if m.get_type() == "GLOBAL_POSITION_INT":
                        rel = float(m.relative_alt) / 1000.0
                        got_pos = True
                    elif m.get_type() == "HEARTBEAT" and m.get_srcSystem() == 1 and m.get_srcComponent() == 1:
                        armed = bool(int(m.base_mode) & mavutil.mavlink.MAV_MODE_FLAG_SAFETY_ARMED)
                        cmode = int(m.custom_mode)
                        got_hb = True
                return rel, armed, cmode

            if cmd_kind == "ARM":
                master.mav.command_long_send(
                    1, 1, mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 0,
                    1, 21196 if force else 0, 0, 0, 0, 0, 0,
                )
                ok, lbl = _wait_cmd_ack(mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM)
                msg = f"ARM {lbl}"

            elif cmd_kind == "DISARM":
                master.mav.command_long_send(
                    1, 1, mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 0,
                    0, 21196 if force else 0, 0, 0, 0, 0, 0,
                )
                ok, lbl = _wait_cmd_ack(mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM)
                msg = f"DISARM {lbl}"

            elif cmd_kind == "TAKEOFF":
                master.mav.set_mode_send(
                    1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mavutil.mavlink.COPTER_MODE_GUIDED,
                )
                time.sleep(0.15)
                master.mav.command_long_send(
                    1, 1, mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 0,
                    1, 21196, 0, 0, 0, 0, 0,
                )
                _wait_cmd_ack(mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, timeout_s=1.2)
                time.sleep(0.25)
                master.mav.command_long_send(
                    1, 1, mavutil.mavlink.MAV_CMD_NAV_TAKEOFF, 0,
                    0, 0, 0, 0, 0, 0, float(altitude_m),
                )
                ok, lbl = _wait_cmd_ack(mavutil.mavlink.MAV_CMD_NAV_TAKEOFF)
                msg = f"TAKEOFF to {altitude_m:.1f}m AGL: {lbl}"

            elif cmd_kind in ("HOLD", "PAUSE_MISSION"):
                master.mav.set_mode_send(
                    1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mavutil.mavlink.COPTER_MODE_LOITER,
                )
                ok, lbl = True, "ACCEPTED"
                msg = f"{cmd_kind} -> LOITER mode sent"

            elif cmd_kind == "RETURN_TO_LAUNCH":
                master.mav.set_mode_send(
                    1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mavutil.mavlink.COPTER_MODE_RTL,
                )
                ok, lbl = True, "ACCEPTED"
                msg = "RTL mode engaged"

            elif cmd_kind == "LAND":
                master.mav.set_mode_send(
                    1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mavutil.mavlink.COPTER_MODE_LAND,
                )
                ok, lbl = True, "ACCEPTED"
                msg = "LAND mode engaged"

            elif cmd_kind == "START_MISSION":
                master.mav.set_mode_send(
                    1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mavutil.mavlink.COPTER_MODE_AUTO,
                )
                time.sleep(0.1)
                start_seq = 1 if self.uploaded_has_home_prefix else 0
                try:
                    master.mav.mission_set_current_send(1, 1, start_seq)
                except Exception:
                    pass
                master.mav.command_long_send(
                    1, 1, mavutil.mavlink.MAV_CMD_MISSION_START, 0,
                    start_seq, 0, 0, 0, 0, 0, 0,
                )
                ok, lbl = _wait_cmd_ack(mavutil.mavlink.MAV_CMD_MISSION_START, timeout_s=1.5)
                if ok:
                    with self._lock:
                        if self.dto.get("status") == "ASSIGNED":
                            self.dto["status"] = "ACTIVE"
                            self._save_state()
                msg = f"START_MISSION (AUTO, WP1 seq={start_seq}): {lbl}"

            elif cmd_kind == "AUTOPILOT_FLY":
                # Full DVD Stage 2 + Stage 3 autopilot flight sequence:
                # GUIDED -> ARM -> TAKEOFF (if on ground) -> wait airborne -> AUTO -> MISSION_START
                rel_alt, armed, _ = _get_rel_alt_and_armed()
                climbed = False
                if rel_alt < 1.5 or not armed:
                    master.mav.set_mode_send(
                        1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mavutil.mavlink.COPTER_MODE_GUIDED,
                    )
                    time.sleep(0.2)
                    if not armed:
                        master.mav.command_long_send(
                            1, 1, mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 0,
                            1, 21196, 0, 0, 0, 0, 0,
                        )
                        _wait_cmd_ack(mavutil.mavlink.MAV_CMD_COMPONENT_ARM_DISARM, timeout_s=1.5)
                        time.sleep(0.35)
                    target_alt = float(altitude_m)
                    master.mav.command_long_send(
                        1, 1, mavutil.mavlink.MAV_CMD_NAV_TAKEOFF, 0,
                        0, 0, 0, 0, 0, 0, target_alt,
                    )
                    _wait_cmd_ack(mavutil.mavlink.MAV_CMD_NAV_TAKEOFF, timeout_s=1.5)
                    climb_deadline = time.time() + 10.0
                    while time.time() < climb_deadline:
                        gp = master.recv_match(type="GLOBAL_POSITION_INT", blocking=True, timeout=0.4)
                        if gp is not None:
                            rel_alt = float(gp.relative_alt) / 1000.0
                            if rel_alt >= min(target_alt * 0.5, 2.0):
                                climbed = True
                                break
                else:
                    climbed = True

                start_seq = 1 if self.uploaded_has_home_prefix else 0
                master.mav.set_mode_send(
                    1, mavutil.mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mavutil.mavlink.COPTER_MODE_AUTO,
                )
                time.sleep(0.2)
                try:
                    master.mav.mission_set_current_send(1, 1, start_seq)
                except Exception:
                    pass
                master.mav.command_long_send(
                    1, 1, mavutil.mavlink.MAV_CMD_MISSION_START, 0,
                    start_seq, 0, 0, 0, 0, 0, 0,
                )
                ok, lbl = _wait_cmd_ack(mavutil.mavlink.MAV_CMD_MISSION_START, timeout_s=1.8)
                with self._lock:
                    if self.dto.get("status") in ("ASSIGNED", "APPROVED"):
                        self.dto["status"] = "ACTIVE"
                        self._save_state()
                msg = (
                    f"AUTOPILOT FLY engaged (AUTO, seq={start_seq}, alt={rel_alt:.1f}m"
                    f"{'' if climbed else ', still climbing'}): {lbl}"
                )

            rec = self._record_command(cmd_kind, ok, lbl, msg, conn=used_conn, source_system=source_system)
            return {**rec, "state": self.get_state()}
        except Exception as exc:
            rec = self._record_command(cmd_kind, False, "FAILED", str(exc), conn=used_conn, source_system=source_system)
            return {**rec, "state": self.get_state()}
        finally:
            if master is not None:
                try:
                    master.close()
                except Exception:
                    pass
