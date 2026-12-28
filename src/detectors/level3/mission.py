"""
AERO-SHIELD Level 3 Detectors — Mission/Control IDS
Detects mission deviations and command context anomalies.
"""

import time
import logging
import math
from collections import deque
from typing import Dict, List, Optional, Tuple

from src.models import UAVEvent, UAVState, DetectionResult
from src.detectors.flight_state import FlightStateMachine
from src.detection.specs import CONFIG_COMMAND_SET, CRITICAL_PARAMS

logger = logging.getLogger(__name__)

_ARDUPILOT_MODE_MAP = {
    0: "STABILIZE", 1: "ACRO", 2: "ALT_HOLD", 3: "AUTO", 4: "GUIDED",
    5: "LOITER", 6: "RTL", 7: "CIRCLE", 9: "LAND", 11: "DRIFT",
    13: "SPORT", 14: "FLIP", 15: "AUTOTUNE", 16: "POSHOLD", 17: "BRAKE",
    18: "THROW", 19: "AVOID_ADSB", 20: "GUIDED_NOGPS", 21: "SMART_RTL",
    22: "FLOWHOLD", 23: "FOLLOW", 24: "ZIGZAG",
}


class MissionDetector:
    """Level 3: Mission deviation and command context detection."""

    # Source-of-truth vocabulary lives in src.detection.specs (Step 4).
    CRITICAL_PARAMS = CRITICAL_PARAMS

    def __init__(self, config: dict = None):
        self.config = config or {}
        self.flight_state = FlightStateMachine()
        self.phase_thresholds = config.get("phase_thresholds", {}) if config else {}

        # Mission tracking
        self.planned_waypoints: List[Tuple[float, float, float]] = []  # (lat, lon, alt)
        self._mission_by_seq: Dict[int, Tuple[float, float, float]] = {}
        self.mission_start_position: Optional[Tuple[float, float]] = None
        self.last_command_time = 0.0
        self.command_count = 0

        # Mode change tracking (10s sliding window for rapid-change detection)
        self.last_mode: str = "UNKNOWN"
        self.last_armed: bool = False
        self.mode_change_window_s: float = 10.0
        self.mode_change_times: deque = deque()
        self.recent_mode_commands: deque = deque()  # (timestamp, sysid, target_mode, direction)
        self.mode_change_count: int = 0
        self.suspicious_mode_changes: List[dict] = []

        # Mission deviation tracking (R013)
        self.in_deviation_episode: bool = False
        self.episode_consistent_since: float = 0.0
        self.r013_threshold = self.config.get("deviation_threshold", 50.0)

        # Parameter integrity (R014)
        self.param_baseline: dict = {}
    
    def set_mission(self, waypoints: List[Tuple[float, float, float]]):
        """Set planned mission waypoints."""
        self.planned_waypoints = waypoints
        if waypoints:
            self.mission_start_position = (waypoints[0][0], waypoints[0][1])
    
    def check(self, event: UAVEvent, state: UAVState) -> List[DetectionResult]:
        """Run all mission/control checks."""
        results = []
        
        # Track MAV_CMD_DO_SET_MODE (176) commands for R006 uplink authorization correlation
        if event.event_type in ("COMMAND", "COMMAND_LONG") and event.command:
            if event.command.get("command", 0) == 176:
                raw_mode = event.command.get("param2", 0)
                try:
                    target_mode = _ARDUPILOT_MODE_MAP.get(int(float(raw_mode)), str(raw_mode))
                except (ValueError, TypeError):
                    target_mode = str(raw_mode)
                self.recent_mode_commands.append((
                    event.timestamp,
                    getattr(event, "system_id", 0),
                    target_mode,
                    getattr(event, "direction", "UNKNOWN"),
                ))
                while self.recent_mode_commands and event.timestamp - self.recent_mode_commands[0][0] > 10.0:
                    self.recent_mode_commands.popleft()

        # Update flight state from vehicle HEARTBEATs only (skip transport-proven UPSTREAM GCS heartbeats)
        if event.event_type == "HEARTBEAT" and getattr(event, "direction", "UNKNOWN") != "UPSTREAM":
            current_mode = event.flight_mode
            authorized_by_uplink = False

            # Check for mode change
            if current_mode != self.last_mode and self.last_mode != "UNKNOWN":
                self.mode_change_times.append(event.timestamp)
                cutoff = event.timestamp - self.mode_change_window_s
                while self.mode_change_times and self.mode_change_times[0] < cutoff:
                    self.mode_change_times.popleft()
                self.mode_change_count = len(self.mode_change_times)

                matching_cmd = None
                for cmd_ts, cmd_sysid, tgt_mode, cmd_dir in reversed(self.recent_mode_commands):
                    if -0.5 <= (event.timestamp - cmd_ts) <= 2.0 and tgt_mode == current_mode:
                        matching_cmd = (cmd_ts, cmd_sysid, tgt_mode, cmd_dir)
                        break

                if matching_cmd is not None:
                    _cmd_ts, cmd_sysid, _tgt_mode, cmd_dir = matching_cmd
                    if cmd_sysid == 255 and cmd_dir == "UPSTREAM":
                        # Transport-proven authorized GCS operator command suppresses R006.
                        authorized_by_uplink = True
                    elif cmd_sysid not in (1, 255):
                        results.append(DetectionResult(
                            rule_id="R006",
                            detector="mission",
                            category="COMMAND",
                            confidence=0.95,
                            description=f"Unauthorized mode change injected from rogue sysid={cmd_sysid}: {self.last_mode} → {current_mode}",
                            indicators=[
                                f"Previous mode: {self.last_mode}",
                                f"Current mode: {current_mode}",
                                f"Rogue system ID: {cmd_sysid}",
                                f"Flight state: {self.flight_state.get_state()}",
                            ],
                            evidence={
                                "previous_mode": self.last_mode,
                                "current_mode": current_mode,
                                "command_sysid": cmd_sysid,
                                "reason": f"Rogue command injected from sysid {cmd_sysid}",
                            },
                        ))
                        authorized_by_uplink = True  # Already emitted higher-confidence rogue alert

                if not authorized_by_uplink:
                    # Check if mode change is suspicious
                    is_suspicious, reason = self._check_mode_change(self.last_mode, current_mode, state)
                    if is_suspicious:
                        results.append(DetectionResult(
                            rule_id="R006",
                            detector="mission",
                            category="COMMAND",
                            confidence=0.85,
                            description=f"Suspicious mode change: {self.last_mode} → {current_mode}",
                            indicators=[
                                f"Previous mode: {self.last_mode}",
                                f"Current mode: {current_mode}",
                                f"Reason: {reason}",
                                f"Flight state: {self.flight_state.get_state()}",
                            ],
                            evidence={
                                "previous_mode": self.last_mode,
                                "current_mode": current_mode,
                                "reason": reason,
                            },
                        ))

            # In-flight disarm check (MAVLink keeps mode e.g. AUTO when armed flips True -> False)
            if self.last_armed and event.armed is False and current_mode in (
                "AUTO", "GUIDED", "LOITER", "CRUISE", "RTL", "CIRCLE", "POSHOLD",
            ):
                results.append(DetectionResult(
                    rule_id="R006",
                    detector="mission",
                    category="COMMAND",
                    confidence=0.9,
                    description=f"In-flight disarm detected in {current_mode} mode",
                    indicators=[
                        f"Flight mode: {current_mode}",
                        "Armed state transitioned True -> False while airborne/active",
                    ],
                    evidence={"flight_mode": current_mode, "armed": False, "previous_armed": True},
                ))

            self.last_mode = current_mode
            if event.armed is not None:
                self.last_armed = bool(event.armed)

            # Also update flight state machine
            is_normal, reason = self.flight_state.update_from_mode(current_mode)
            if not is_normal and not authorized_by_uplink:
                results.append(DetectionResult(
                    rule_id="R006",
                    detector="mission",
                    category="COMMAND",
                    confidence=0.75,
                    description=f"Unexpected flight mode change: {reason}",
                    indicators=[
                        f"Current mode: {current_mode}",
                        f"Flight state: {self.flight_state.get_state()}",
                        f"Reason: {reason}",
                    ],
                    evidence={
                        "flight_mode": current_mode,
                        "flight_state": self.flight_state.get_state(),
                    },
                ))
        
        # R008: Command outside mission envelope
        if event.event_type in ("COMMAND", "COMMAND_ACK") and event.command:
            cmd = event.command.get("command", 0)
            # Config-command vocabulary from src.detection.specs (Step 4).
            if cmd in CONFIG_COMMAND_SET:
                # These are parameter/config commands
                results.append(DetectionResult(
                    rule_id="R008",
                    detector="mission",
                    category="COMMAND",
                    confidence=0.6,
                    description=f"Configuration command detected: {cmd}",
                    indicators=[f"Command: {cmd}"],
                    evidence={"command": cmd},
                ))

        # R013: Mission deviation (plan-based)
        self._parse_mission_plan(event)
        if event.position and "lat" in event.position and "lon" in event.position:
            self._check_mission_plan(event, results)

        # R014: Critical parameter change
        self._check_parameter_integrity(event, results)
        
        # Flight-phase specific checks
        phase = self.flight_state.get_state()
        thresholds = self.phase_thresholds.get(phase, {})
        
        if thresholds and state.last_velocity:
            speed = math.sqrt(
                state.last_velocity.get("vx", 0)**2 +
                state.last_velocity.get("vy", 0)**2
            )
            max_speed = thresholds.get("max_speed", 25.0)
            if speed > max_speed:
                results.append(DetectionResult(
                    rule_id="R002",
                    detector="mission",
                    category="NAVIGATION",
                    confidence=min(speed / max_speed * 0.3, 0.8),
                    description=f"Speed exceeds {phase} limit: {speed:.1f} m/s "
                               f"(max {max_speed} m/s)",
                    indicators=[
                        f"Speed: {speed:.1f} m/s",
                        f"Flight phase: {phase}",
                        f"Phase max speed: {max_speed} m/s",
                    ],
                    evidence={"speed": speed, "phase": phase},
                ))
        
        return results
    
    def _check_mode_change(self, old_mode: str, new_mode: str, state: UAVState) -> Tuple[bool, str]:
        """
        Check if a mode change is suspicious.
        Returns (is_suspicious, reason).
        """
        # Define suspicious mode changes
        suspicious_changes = {
            "AUTO": ["RTL", "LAND", "BRAKE", "THROW"],  # Mission modes that shouldn't change to these
            "GUIDED": ["RTL", "LAND", "BRAKE"],
            "LOITER": ["RTL", "LAND"],
            "CRUISE": ["RTL", "LAND"],
            "MISSION": ["RTL", "LAND"],
        }
        
        # Check if this change is suspicious
        if old_mode in suspicious_changes:
            if new_mode in suspicious_changes[old_mode]:
                return True, f"{old_mode} should not normally change to {new_mode}"
        
        # Check for rapid mode changes (more than 3 in 10 seconds)
        if self.mode_change_count > 3:
            return True, f"Rapid mode changes detected: {self.mode_change_count} changes"
        
        # Check if armed state changed unexpectedly
        if state.armed and new_mode in ["DISARMED"]:
            return True, "Drone disarmed while in flight"
        
        return False, ""
    
    def _calculate_mission_deviation(self, position: dict) -> float:
        """Calculate deviation from planned mission path in meters."""
        if not self.planned_waypoints:
            return 0.0

        lat = position.get("lat", 0)
        lon = position.get("lon", 0)

        # Find closest distance to any waypoint segment
        min_distance = float('inf')

        for i in range(len(self.planned_waypoints) - 1):
            wp1 = self.planned_waypoints[i]
            wp2 = self.planned_waypoints[i + 1]

            # Calculate distance from point to line segment
            dist = self._point_to_segment_distance(lat, lon, wp1[0], wp1[1], wp2[0], wp2[1])
            min_distance = min(min_distance, dist)

        return min_distance if min_distance != float('inf') else 0.0

    def _point_to_segment_distance(self, px: float, py: float,
                                    x1: float, y1: float,
                                    x2: float, y2: float) -> float:
        """Distance from point to segment projected into local meters."""
        mid_lat = (x1 + x2) / 2
        m_per_lat = 111320.0
        m_per_lon = 111320.0 * math.cos(math.radians(mid_lat))

        # Segment endpoints in local meters
        sx = (x2 - x1) * m_per_lat
        sy = (y2 - y1) * m_per_lon

        # Point relative to segment start
        ox = (px - x1) * m_per_lat
        oy = (py - y1) * m_per_lon

        seg_len2 = sx * sx + sy * sy
        if seg_len2 == 0:
            return math.hypot(ox, oy)

        t = (ox * sx + oy * sy) / seg_len2
        t = max(0.0, min(1.0, t))
        closest_x = t * sx
        closest_y = t * sy
        return math.hypot(ox - closest_x, oy - closest_y)

    def _parse_mission_plan(self, event: UAVEvent):
        """Populate planned waypoints from MISSION_ITEM events."""
        payload = event.raw_payload or {}
        if event.event_type == "MISSION_ITEM":
            lat = payload.get("lat") or (event.position.get("lat") if event.position else None)
            lon = payload.get("lon") or (event.position.get("lon") if event.position else None)
            alt = payload.get("alt") or (event.position.get("alt") if event.position else 100.0)
            if lat is not None and lon is not None:
                wp = (float(lat), float(lon), float(alt))
                seq = payload.get("waypoint_seq")
                if seq is not None:
                    self._mission_by_seq[int(seq)] = wp
                    self.planned_waypoints = [
                        self._mission_by_seq[k] for k in sorted(self._mission_by_seq)
                    ]
                elif not self.planned_waypoints or self.planned_waypoints[-1] != wp:
                    self.planned_waypoints.append(wp)
        elif event.event_type == "MISSION" and isinstance(payload.get("waypoints"), list):
            for wp in payload["waypoints"]:
                self.planned_waypoints.append((float(wp["lat"]), float(wp["lon"]), float(wp.get("alt", 100.0))))

    def _check_mission_plan(self, event: UAVEvent, results: List[DetectionResult]):
        """R013: fire when actual position deviates from the planned route."""
        if not self.planned_waypoints:
            return

        lat = event.position.get("lat")
        lon = event.position.get("lon")
        if lat is None or lon is None:
            return

        deviation = self._calculate_mission_deviation({"lat": lat, "lon": lon})
        t = event.timestamp

        if deviation > self.r013_threshold:
            self.episode_consistent_since = 0.0
            if not self.in_deviation_episode:
                self.in_deviation_episode = True
                results.append(DetectionResult(
                    rule_id="R013",
                    detector="mission",
                    category="MISSION",
                    confidence=min(0.4 + deviation / 100.0 * 0.55, 0.95),
                    description=f"Mission deviation: {deviation:.0f}m from planned path",
                    indicators=[
                        f"Deviation: {deviation:.0f}m",
                        f"Current position: ({lat:.6f}, {lon:.6f})",
                        f"Waypoints: {len(self.planned_waypoints)}",
                    ],
                    evidence={
                        "deviation": deviation,
                        "position": event.position,
                    },
                ))
        elif self.in_deviation_episode:
            # Close the episode after sustained consistency on the plan
            if self.episode_consistent_since == 0.0:
                self.episode_consistent_since = t
            elif t - self.episode_consistent_since >= 3.0:
                self.in_deviation_episode = False
                self.episode_consistent_since = 0.0

    def _check_parameter_integrity(self, event: UAVEvent, results: List[DetectionResult]):
        """R014: Detect changes to critical parameters."""
        if event.event_type != "PARAM_VALUE":
            return

        payload = event.raw_payload or {}
        name = payload.get("param_name")
        value = payload.get("param_value")
        if not name:
            return

        if name not in self.param_baseline or value == self.param_baseline[name]:
            self.param_baseline[name] = value
            return

        if name in self.CRITICAL_PARAMS:
            old_value = self.param_baseline[name]
            results.append(DetectionResult(
                rule_id="R014",
                detector="mission",
                category="INTEGRITY",
                confidence=0.95,
                description=f"Critical parameter {name} changed from {old_value} to {value}",
                indicators=[
                    f"Parameter: {name}",
                    f"Change: {old_value} -> {value}",
                ],
                evidence={"param_name": name, "old_value": old_value, "new_value": value},
            ))
    
    def get_flight_phase(self) -> str:
        """Get current flight phase."""
        return self.flight_state.get_state()
    
    def reset(self):
        """Reset mission detector state."""
        self.flight_state.reset()
        self.last_mode = "UNKNOWN"
        self.last_armed = False
        self.mode_change_times.clear()
        self.recent_mode_commands.clear()
        self.mode_change_count = 0
        self.suspicious_mode_changes.clear()
        self.last_command_time = 0.0
        self.planned_waypoints.clear()
        self._mission_by_seq.clear()
        self.in_deviation_episode = False
        self.episode_consistent_since = 0.0
        self.param_baseline.clear()
