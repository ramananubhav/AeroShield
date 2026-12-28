"""
AERO-SHIELD Flight State Machine
Tracks and manages drone flight state.
"""

import time
import logging
from typing import List, Tuple

logger = logging.getLogger(__name__)


class FlightStateMachine:
    """Tracks and manages drone flight state."""
    
    STATES = [
        "UNKNOWN",
        "DISARMED",
        "ARMING",
        "ARMED",
        "TAKEOFF",
        "CLIMB",
        "CRUISE",
        "MANEUVER",
        "DESCENT",
        "LANDING",
        "LANDED",
        "RTL",
        "LOITER",
        "MISSION",
        "FAILSAFE",
        "EMERGENCY"
    ]
    
    # Define normal transitions
    NORMAL_TRANSITIONS = {
        "UNKNOWN": ["DISARMED", "ARMING", "ARMED"],
        "DISARMED": ["ARMING", "ARMED", "UNKNOWN"],
        "ARMING": ["ARMED", "DISARMED", "EMERGENCY"],
        "ARMED": ["TAKEOFF", "DISARMED", "EMERGENCY", "LOITER", "CRUISE", "MISSION"],
        "TAKEOFF": ["CLIMB", "ARMED", "EMERGENCY", "LANDING", "CRUISE", "LOITER"],
        "CLIMB": ["CRUISE", "MANEUVER", "DESCENT", "EMERGENCY", "RTL", "LOITER", "MISSION"],
        "CRUISE": ["MANEUVER", "DESCENT", "RTL", "LOITER", "EMERGENCY", "MISSION", "LANDING"],
        "MANEUVER": ["CRUISE", "CLIMB", "DESCENT", "EMERGENCY", "RTL", "MISSION", "LOITER"],
        "DESCENT": ["LANDING", "CRUISE", "MANEUVER", "EMERGENCY", "LOITER"],
        "LANDING": ["LANDED", "TAKEOFF", "EMERGENCY", "DISARMED"],
        "LANDED": ["DISARMED", "ARMED", "ARMING"],
        "RTL": ["LANDING", "CRUISE", "EMERGENCY", "MISSION", "LOITER"],
        "LOITER": ["CRUISE", "RTL", "LANDING", "EMERGENCY", "MISSION", "MANEUVER"],
        "MISSION": ["CRUISE", "RTL", "EMERGENCY", "MANEUVER", "LOITER", "LANDING"],
        "FAILSAFE": ["RTL", "LANDING", "EMERGENCY"],
        "EMERGENCY": ["LANDING", "LANDED", "DISARMED"],
    }
    
    def __init__(self):
        self.current_state = "UNKNOWN"
        self.state_history: List[Tuple[str, float, str]] = []  # (state, time, reason)
        self.state_entry_time = time.time()
        self._initial_transition_done = False  # Skip R006 on first mode transition
    
    def transition(self, new_state: str, timestamp: float = None, reason: str = "") -> bool:
        """
        Transition to a new flight state.
        Returns True if transition is normal, False if suspicious.
        """
        if timestamp is None:
            timestamp = time.time()
        
        if new_state not in self.STATES:
            logger.warning(f"Unknown flight state: {new_state}")
            return False
        
        if new_state == self.current_state:
            return True
        
        # Check if transition is normal
        is_normal = self.is_normal_transition(new_state)
        
        # Record transition
        self.state_history.append((self.current_state, timestamp, reason))
        self.current_state = new_state
        self.state_entry_time = timestamp
        
        if not is_normal:
            logger.warning(f"Abnormal transition: {self.state_history[-1][0]} -> {new_state}")
        
        return is_normal
    
    def is_normal_transition(self, new_state: str) -> bool:
        """Check if a state transition is normal."""
        if self.current_state == "UNKNOWN":
            return True  # Seed baseline state without flagging
        if self.current_state not in self.NORMAL_TRANSITIONS:
            return True  # Unknown current state, allow
        
        allowed = self.NORMAL_TRANSITIONS.get(self.current_state, [])
        return new_state in allowed
    
    def reset(self):
        """Reset flight state machine."""
        self.current_state = "UNKNOWN"
        self.state_history.clear()
        self.state_entry_time = time.time()
    
    def get_state(self) -> str:
        """Get current flight state."""
        return self.current_state
    
    def get_time_in_state(self) -> float:
        """Get time spent in current state."""
        return time.time() - self.state_entry_time
    
    def update_from_mode(self, mode_string: str) -> Tuple[bool, str]:
        """
        Update flight state from MAVLink mode string.
        Returns (is_normal, reason).
        """
        mode = mode_string.upper()
        
        # Map mode to state
        state_mapping = {
            "STABILIZE": "CRUISE",
            "ACRO": "MANEUVER",
            "ALT_HOLD": "CRUISE",
            "AUTO": "MISSION",
            "GUIDED": "CRUISE",
            "LOITER": "LOITER",
            "RTL": "RTL",
            "CIRCLE": "MANEUVER",
            "LAND": "LANDING",
            "DRIFT": "CRUISE",
            "SPORT": "MANEUVER",
            "FLIP": "MANEUVER",
            "AUTOTUNE": "MANEUVER",
            "POSHOLD": "LOITER",
            "BRAKE": "LOITER",
            "THROW": "MANEUVER",
            "AVOID_ADSB": "CRUISE",
            "GUIDED_NOGPS": "CRUISE",
            "SMART_RTL": "RTL",
            "FLOWHOLD": "LOITER",
            "FOLLOW": "CRUISE",
            "ZIGZAG": "MANEUVER",
        }
        
        new_state = state_mapping.get(mode, None)
        if new_state is None:
            return True, f"Unknown mode {mode}"
        
        is_normal = self.transition(new_state, reason=f"Mode change: {mode}")
        reason = "Normal transition" if is_normal else f"Unexpected: {self.state_history[-1][0] if self.state_history else 'UNKNOWN'} -> {new_state}"
        
        return is_normal, reason
    
    def get_phase_thresholds(self, config: dict) -> dict:
        """Get detection thresholds for current flight phase."""
        return config.get("phase_thresholds", {}).get(self.current_state, {})
