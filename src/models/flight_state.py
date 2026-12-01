# ============================================
# FILE: src/models/flight_state.py
# DESCRIPTION: Flight state machine model
# ============================================

from dataclasses import dataclass
from typing import Dict, List, Optional, Set


@dataclass
class FlightStateEvent:
    """Current flight state."""
    ts: float
    stage: str                          # "TAKEOFF", "CLIMB", "CRUISE", "DESCENT", "LANDING", "RTL", "LOITER"
    mode: str                           # Flight mode string
    armed: bool
    mission_state: str                  # Current mission state


# Valid flight states
FLIGHT_STATES = [
    "UNKNOWN", "DISARMED", "ARMED", "TAKEOFF", "CLIMB",
    "CRUISE", "MANEUVER", "DESCENT", "LANDING", "LANDED",
    "RTL", "LOITER", "MISSION", "FAILSAFE", "EMERGENCY"
]

# Valid transitions between states
VALID_TRANSITIONS: Dict[str, Set[str]] = {
    "UNKNOWN": {"DISARMED"},
    "DISARMED": {"ARMED"},
    "ARMED": {"TAKEOFF", "DISARMED"},
    "TAKEOFF": {"CLIMB", "ARMED"},
    "CLIMB": {"CRUISE", "TAKEOFF"},
    "CRUISE": {"MANEUVER", "DESCENT", "RTL", "LOITER", "MISSION"},
    "MANEUVER": {"CRUISE", "DESCENT"},
    "DESCENT": {"LANDING", "CRUISE"},
    "LANDING": {"LANDED", "TAKEOFF"},
    "LANDED": {"DISARMED", "ARMED"},
    "RTL": {"LANDING", "CRUISE"},
    "LOITER": {"CRUISE", "RTL"},
    "MISSION": {"CRUISE", "RTL"},
    "FAILSAFE": {"EMERGENCY", "RTL"},
    "EMERGENCY": {"LANDED"}
}
