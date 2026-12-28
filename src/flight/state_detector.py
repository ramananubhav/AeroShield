"""Pure state-transition detector driven strictly by confirmed FC/DVD telemetry.

Never trusts frontend button clicks as proof of arming, takeoff, autopilot,
return-to-home, or landing completion.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Optional, Tuple

FLIGHT_STATES: Tuple[str, ...] = (
    "IDLE",
    "ARMING",
    "ARMED",
    "TAKING_OFF",
    "AIRBORNE",
    "AUTOPILOT",
    "RETURNING_HOME",
    "LANDING",
    "DISARMED",
    "ANALYZING",
    "COMPLETED",
    "ERROR",
)

ACTIVE_SESSION_STATES: FrozenSet[str] = frozenset({
    "ARMING",
    "ARMED",
    "TAKING_OFF",
    "AIRBORNE",
    "AUTOPILOT",
    "RETURNING_HOME",
    "LANDING",
    "ERROR",
})

TERMINAL_SESSION_STATES: FrozenSet[str] = frozenset({
    "COMPLETED",
    "INCOMPLETE",
})

VALID_TRANSITIONS: Dict[str, FrozenSet[str]] = {
    "IDLE": frozenset({"ARMING", "ARMED", "ERROR"}),
    "ARMING": frozenset({"ARMED", "IDLE", "ERROR"}),
    "ARMED": frozenset({"TAKING_OFF", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME", "DISARMED", "ERROR"}),
    "TAKING_OFF": frozenset({"AIRBORNE", "AUTOPILOT", "RETURNING_HOME", "LANDING", "DISARMED", "ERROR"}),
    "AIRBORNE": frozenset({"AUTOPILOT", "RETURNING_HOME", "LANDING", "DISARMED", "ERROR"}),
    "AUTOPILOT": frozenset({"AIRBORNE", "RETURNING_HOME", "LANDING", "DISARMED", "ERROR"}),
    "RETURNING_HOME": frozenset({"LANDING", "AIRBORNE", "AUTOPILOT", "DISARMED", "ERROR"}),
    "LANDING": frozenset({"DISARMED", "AIRBORNE", "RETURNING_HOME", "ERROR"}),
    "DISARMED": frozenset({"COMPLETED", "ANALYZING", "ARMED", "ERROR"}),
    "ANALYZING": frozenset({"COMPLETED", "IDLE", "ERROR"}),
    "COMPLETED": frozenset({"IDLE", "ANALYZING", "ARMED"}),
    "ERROR": frozenset({"IDLE", "ARMED", "TAKING_OFF", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME", "LANDING", "DISARMED", "COMPLETED"}),
}

# Modes corresponding to DVD Stage 3 (autopilot-flight.py sets AUTO)
AUTOPILOT_MODES: FrozenSet[str] = frozenset({"AUTO"})
RTH_MODES: FrozenSet[str] = frozenset({"RTL", "SMART_RTL", "QRTL"})
LAND_MODES: FrozenSet[str] = frozenset({"LAND"})

# Authoritative R001-R014 lifecycle compatibility matrix verified against DVD
RULE_LIFECYCLE_COMPATIBILITY: List[dict] = [
    {"rule_id": "R001", "level": "L0", "name": "Position Jump / Teleportation", "required_input": "GLOBAL_POSITION_INT (lat, lon)", "active_states": ["IDLE", "ARMED", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Active whenever non-(0,0) GPS fixes arrive."},
    {"rule_id": "R002", "level": "L0", "name": "Excessive Velocity", "required_input": "GLOBAL_POSITION_INT (vx, vy, vz)", "active_states": ["IDLE", "ARMED", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Detects spoofed velocity vectors in any state."},
    {"rule_id": "R003", "level": "L0", "name": "Excessive Climb Rate", "required_input": "GLOBAL_POSITION_INT (vz / alt)", "active_states": ["ARMED", "TAKING_OFF", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Flags abnormal vertical climb/descent spoofing."},
    {"rule_id": "R004", "level": "L1", "name": "Unknown System / Component ID", "required_input": "Any MAVLink frame (sysid, compid)", "active_states": ["IDLE", "ARMED", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Detects rogue GCS/node injection even while idle."},
    {"rule_id": "R005", "level": "L1", "name": "MAVLink Message Flood", "required_input": "Any MAVLink frame rate", "active_states": ["IDLE", "ARMED", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Detects DoS floods in all operational states."},
    {"rule_id": "R006", "level": "L3", "name": "Suspicious Mode Change / In-Flight Disarm", "required_input": "HEARTBEAT (custom_mode, armed)", "active_states": ["IDLE", "ARMED", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Detects mode hijacks, rapid flipping, and in-flight disarming."},
    {"rule_id": "R007", "level": "L0", "name": "Battery Voltage Anomaly", "required_input": "SYS_STATUS (voltage_battery)", "active_states": ["IDLE", "ARMED", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Skips 0/65535 mV init sentinels; detects spoofed low/high voltage."},
    {"rule_id": "R008", "level": "L3", "name": "Unauthorized Config Command", "required_input": "COMMAND_LONG / COMMAND_INT", "active_states": ["IDLE", "ARMED", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Detects configuration commands (e.g. DO_SET_HOME, SET_MODE) in any state."},
    {"rule_id": "R009", "level": "L2", "name": "GPS / IMU / Baro Disagreement", "required_input": "GLOBAL_POSITION_INT + ATTITUDE/SCALED_PRESSURE", "active_states": ["ARMED", "TAKING_OFF", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Converts MAVLink rad/s rates to deg/s when tagged."},
    {"rule_id": "R010", "level": "L1", "name": "Timestamp Regression / Replay", "required_input": "time_boot_ms", "active_states": ["IDLE", "ARMED", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Flags backward MAVLink timestamps."},
    {"rule_id": "R011", "level": "L0/L2", "name": "GPS Quality / Jamming / Alt Spoof", "required_input": "GPS_RAW_INT (fix_type, satellites)", "active_states": ["IDLE", "ARMED", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Flags GPS jamming (fix<3 or sats<6) and extreme altitude."},
    {"rule_id": "R012", "level": "L1", "name": "Telemetry Gap / Link Loss", "required_input": "Event arrival timing", "active_states": ["IDLE", "ARMED", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Correlates with lifecycle CONNECTION_LOST events."},
    {"rule_id": "R013", "level": "L3", "name": "Mission Waypoint Deviation", "required_input": "MISSION_ITEM_INT + GLOBAL_POSITION_INT", "active_states": ["AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Requires uploaded waypoints; most meaningful during Stage 3 AUTO flight."},
    {"rule_id": "R014", "level": "L3", "name": "Critical Parameter Modification", "required_input": "PARAM_VALUE", "active_states": ["IDLE", "ARMED", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME"], "dvd_compatible": True, "notes": "Flags changes to FENCE_ENABLE, RTL_ALT, FS_BATT_ENABLE, etc. (including DVD Stage 4 RTL_ALT change)."},
]


@dataclass(frozen=True)
class TransitionDecision:
    next_state: str
    event_type: str
    reason: str
    metadata: dict


class FlightStateDetector:
    """Evaluates confirmed telemetry against the valid flight lifecycle state machine."""

    def __init__(
        self,
        takeoff_alt_m: float = 0.4,
        airborne_alt_m: float = 1.2,
        ground_alt_m: float = 0.6,
        climb_mps: float = 0.45,
        descent_mps: float = -0.2,
    ):
        self.takeoff_alt_m = takeoff_alt_m
        self.airborne_alt_m = airborne_alt_m
        self.ground_alt_m = ground_alt_m
        self.climb_mps = climb_mps
        self.descent_mps = descent_mps

    @staticmethod
    def is_valid_transition(from_state: str, to_state: str) -> bool:
        if from_state == to_state:
            return True
        return to_state in VALID_TRANSITIONS.get(from_state, frozenset())

    def evaluate(
        self,
        current_state: str,
        *,
        armed: Optional[bool],
        flight_mode: str,
        rel_alt_m: Optional[float],
        climb_rate_mps: Optional[float],
        vz_down_mps: Optional[float],
        max_alt_m: float,
        is_fc_heartbeat: bool,
    ) -> Optional[TransitionDecision]:
        """Return a TransitionDecision only when real FC telemetry warrants a change."""
        mode = str(flight_mode or "UNKNOWN").upper()
        rel_alt = float(rel_alt_m) if rel_alt_m is not None else 0.0
        # Derive vertical climb (positive up) from either VFR_HUD.climb or -GLOBAL_POSITION_INT.vz
        if climb_rate_mps is not None:
            v_up = float(climb_rate_mps)
        elif vz_down_mps is not None:
            v_up = -float(vz_down_mps)
        else:
            v_up = 0.0

        # 1. Idle / Completed -> Armed (strictly confirmed by FC heartbeat!)
        if current_state in ("IDLE", "COMPLETED", "DISARMED"):
            if is_fc_heartbeat and armed is True:
                return TransitionDecision(
                    next_state="ARMED",
                    event_type="ARM",
                    reason=f"Flight controller heartbeat confirmed ARMED in mode {mode}.",
                    metadata={"mode": mode, "rel_alt_m": round(rel_alt, 3)},
                )
            return None

        # 2. Any active flying/armed state -> Disarmed (strictly confirmed by FC heartbeat!)
        if current_state in ("ARMING", "ARMED", "TAKING_OFF", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME", "LANDING"):
            if is_fc_heartbeat and armed is False:
                unexpected = rel_alt >= 1.0 and current_state in ("TAKING_OFF", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME")
                return TransitionDecision(
                    next_state="DISARMED",
                    event_type="DISARM",
                    reason=(
                        f"Unexpected mid-air disarm detected at {rel_alt:.2f} m AGL in {mode}."
                        if unexpected
                        else f"Flight controller heartbeat confirmed DISARMED on ground ({rel_alt:.2f} m AGL) in {mode}."
                    ),
                    metadata={
                        "mode": mode,
                        "rel_alt_m": round(rel_alt, 3),
                        "unexpected_disarm": unexpected,
                        "previous_state": current_state,
                    },
                )

        # 3. Mode-driven priority transitions while armed
        if armed is True or current_state in ("ARMED", "TAKING_OFF", "AIRBORNE", "AUTOPILOT", "RETURNING_HOME", "LANDING"):
            if mode in RTH_MODES and current_state not in ("RETURNING_HOME", "LANDING"):
                if is_fc_heartbeat:
                    return TransitionDecision(
                        next_state="RETURNING_HOME",
                        event_type="RTH_INITIATED",
                        reason=f"Flight controller confirmed {mode} mode (Return to Home) at {rel_alt:.2f} m AGL.",
                        metadata={"mode": mode, "rel_alt_m": round(rel_alt, 3)},
                    )

            if mode in LAND_MODES and current_state != "LANDING":
                if is_fc_heartbeat:
                    return TransitionDecision(
                        next_state="LANDING",
                        event_type="LANDING_DETECTED",
                        reason=f"Flight controller confirmed LAND mode at {rel_alt:.2f} m AGL.",
                        metadata={"mode": mode, "rel_alt_m": round(rel_alt, 3)},
                    )

            if mode in AUTOPILOT_MODES and current_state in ("ARMED", "TAKING_OFF", "AIRBORNE", "RETURNING_HOME", "LANDING"):
                if is_fc_heartbeat:
                    return TransitionDecision(
                        next_state="AUTOPILOT",
                        event_type="AUTOPILOT_ACTIVATED",
                        reason=f"Flight controller confirmed AUTO mode (Autopilot) at {rel_alt:.2f} m AGL.",
                        metadata={"mode": mode, "rel_alt_m": round(rel_alt, 3)},
                    )

            # Altitude/climb-driven transitions
            if current_state == "ARMED":
                if rel_alt >= self.airborne_alt_m:
                    return TransitionDecision(
                        next_state="AIRBORNE",
                        event_type="TAKEOFF",
                        reason=f"Vehicle climbed to {rel_alt:.2f} m AGL (airborne threshold {self.airborne_alt_m:.1f} m).",
                        metadata={"mode": mode, "rel_alt_m": round(rel_alt, 3), "climb_rate_mps": round(v_up, 2)},
                    )
                if rel_alt >= self.takeoff_alt_m or v_up >= self.climb_mps:
                    return TransitionDecision(
                        next_state="TAKING_OFF",
                        event_type="TAKEOFF",
                        reason=f"Takeoff motion detected ({rel_alt:.2f} m AGL, climb {v_up:.2f} m/s).",
                        metadata={"mode": mode, "rel_alt_m": round(rel_alt, 3), "climb_rate_mps": round(v_up, 2)},
                    )

            elif current_state == "TAKING_OFF":
                if rel_alt >= self.airborne_alt_m or (rel_alt >= 0.8 and abs(v_up) < 0.35):
                    return TransitionDecision(
                        next_state="AIRBORNE",
                        event_type="STATE_TRANSITION",
                        reason=f"Reached airborne hover/flight at {rel_alt:.2f} m AGL in {mode}.",
                        metadata={"mode": mode, "rel_alt_m": round(rel_alt, 3), "climb_rate_mps": round(v_up, 2)},
                    )

            elif current_state == "RETURNING_HOME":
                if max_alt_m >= 1.0 and rel_alt <= 1.2 and (v_up <= self.descent_mps or rel_alt <= self.ground_alt_m + 0.35):
                    return TransitionDecision(
                        next_state="LANDING",
                        event_type="LANDING_DETECTED",
                        reason=f"RTH final descent detected at {rel_alt:.2f} m AGL (climb {v_up:.2f} m/s).",
                        metadata={"mode": mode, "rel_alt_m": round(rel_alt, 3), "climb_rate_mps": round(v_up, 2)},
                    )

            elif current_state == "AIRBORNE":
                if max_alt_m >= 1.0 and rel_alt <= 0.9 and v_up <= self.descent_mps:
                    return TransitionDecision(
                        next_state="LANDING",
                        event_type="LANDING_DETECTED",
                        reason=f"Controlled descent detected near ground ({rel_alt:.2f} m AGL, climb {v_up:.2f} m/s).",
                        metadata={"mode": mode, "rel_alt_m": round(rel_alt, 3), "climb_rate_mps": round(v_up, 2)},
                    )

            elif current_state == "AUTOPILOT":
                # Exited AUTO back to manual/GUIDED/LOITER while still armed in air
                if is_fc_heartbeat and mode not in AUTOPILOT_MODES and mode not in RTH_MODES and mode not in LAND_MODES:
                    return TransitionDecision(
                        next_state="AIRBORNE",
                        event_type="MODE_CHANGE",
                        reason=f"Exited AUTO mode into {mode} at {rel_alt:.2f} m AGL.",
                        metadata={"mode": mode, "rel_alt_m": round(rel_alt, 3)},
                    )

        return None
