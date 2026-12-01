# ============================================
# FILE: src/detection/flight_state.py
# DESCRIPTION: Flight state machine for context-aware detection
# ============================================

from typing import Dict, Set, Optional, List
from src.models.flight_state import FlightStateEvent, FLIGHT_STATES, VALID_TRANSITIONS


class FlightStateMachine:
    """Tracks and manages drone flight state."""

    def __init__(self):
        """Initialize flight state machine."""
        self.current_state = "UNKNOWN"
        self.state_history: List[Dict] = []
        self.armed = False
        self.current_mode = "UNKNOWN"
        self.mission_state = "IDLE"
        self.last_transition_time = 0.0

    def transition(self, new_state: str, timestamp: float, reason: str = "") -> bool:
        """
        Transition to a new state.

        Args:
            new_state: Target state
            timestamp: When the transition occurred
            reason: Why the transition occurred

        Returns:
            True if transition was valid, False otherwise
        """
        is_valid = self.is_normal_transition(new_state)
        
        self.state_history.append({
            "from": self.current_state,
            "to": new_state,
            "timestamp": timestamp,
            "reason": reason,
            "valid": is_valid
        })
        
        self.current_state = new_state
        self.last_transition_time = timestamp
        return is_valid

    def is_normal_transition(self, new_state: str) -> bool:
        """
        Check if a transition is normal.

        Args:
            new_state: Target state

        Returns:
            True if transition is in the valid transitions list
        """
        if self.current_state not in VALID_TRANSITIONS:
            return False
        return new_state in VALID_TRANSITIONS[self.current_state]

    def get_state(self) -> str:
        """Get current state."""
        return self.current_state

    def get_time_in_state(self, current_time: float) -> float:
        """Get time spent in current state."""
        return current_time - self.last_transition_time

    def get_state_history(self) -> list:
        """Get state transition history."""
        return self.state_history

    def update_from_heartbeat(self, event) -> Optional[str]:
        """
        Update state from a HEARTBEAT event.

        Args:
            event: UAVEvent with HEARTBEAT data

        Returns:
            New state if changed, None otherwise
        """
        if event.event_type != "HEARTBEAT":
            return None

        payload = event.raw_payload or {}
        base_mode = payload.get("base_mode", 0)
        system_status = payload.get("system_status", 0)
        
        # Update armed status
        self.armed = bool(base_mode & 0x80)  # MAV_MODE_FLAG_SAFETY_ARMED
        
        # Determine state from system status
        new_state = None
        if system_status == 0:
            new_state = "UNKNOWN"
        elif system_status == 1:
            new_state = "DISARMED"
        elif system_status == 2:
            new_state = "ARMED"
        elif system_status == 3:
            new_state = "CRUISE"  # Simplified
        elif system_status == 4:
            new_state = "FAILSAFE"
        
        if new_state and new_state != self.current_state:
            self.transition(new_state, event.timestamp, "heartbeat")
            return new_state
        return None

    def update_from_mode(self, mode: str, timestamp: float) -> Optional[str]:
        """
        Update state from flight mode change.

        Args:
            mode: New flight mode string
            timestamp: When the mode changed

        Returns:
            New state if changed, None otherwise
        """
        self.current_mode = mode
        
        # Map common modes to states
        mode_to_state = {
            "STABILIZE": "MANEUVER",
            "ALT_HOLD": "CRUISE",
            "LOITER": "LOITER",
            "RTL": "RTL",
            "AUTO": "MISSION",
            "LAND": "LANDING",
            "GUIDED": "CRUISE",
        }
        
        new_state = mode_to_state.get(mode)
        if new_state and new_state != self.current_state:
            self.transition(new_state, timestamp, f"mode={mode}")
            return new_state
        return None
