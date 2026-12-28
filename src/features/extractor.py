"""
AERO-SHIELD Normalizer & Feature Extraction
Converts raw events into normalized UAVState and feature vectors.
"""

import time
import logging
import math
from typing import Tuple, Optional
from collections import defaultdict

from src.models import UAVEvent, UAVState

logger = logging.getLogger(__name__)


class Normalizer:
    """Normalizes raw UAVEvents and maintains UAVState."""
    
    def __init__(self):
        self.state = UAVState()
        self.message_counts = defaultdict(int)
        self.last_rate_check = time.time()
    
    def normalize(self, event: UAVEvent) -> Tuple[UAVEvent, UAVState]:
        """Normalize event and update state."""
        # Update state based on event type
        self._update_state(event)
        
        # Update message counts
        self.message_counts[event.message_type] += 1
        self.state.message_count += 1
        self.state.last_message_time = event.timestamp
        
        return event, self.state
    
    def _update_state(self, event: UAVEvent):
        """Update UAVState from event."""
        if event.event_type == "GPS_POSITION":
            if event.position:
                self.state.last_position = event.position
                self.state.last_position_time = event.timestamp
            if event.velocity:
                self.state.last_velocity = event.velocity
                self.state.last_velocity_time = event.timestamp
            if event.heading is not None:
                self.state.last_heading = event.heading
                self.state.last_heading_time = event.timestamp
                
        elif event.event_type == "GPS_QUALITY":
            if event.gps_quality:
                self.state.last_gps_quality = event.gps_quality
                self.state.last_gps_time = event.timestamp
                
        elif event.event_type == "ATTITUDE":
            if event.attitude:
                self.state.last_attitude = event.attitude
                self.state.last_attitude_time = event.timestamp
                
        elif event.event_type == "BATTERY":
            if event.battery:
                self.state.last_battery = event.battery
                self.state.last_battery_time = event.timestamp
                
        elif event.event_type == "VFR_HUD":
            if event.heading is not None:
                self.state.last_heading = event.heading
                self.state.last_heading_time = event.timestamp
            if event.velocity:
                self.state.last_velocity = event.velocity
                self.state.last_velocity_time = event.timestamp
                
        elif event.event_type == "HEARTBEAT":
            # S2-01: UAVState tracks the vehicle. GCS heartbeats arriving on a
            # transport-proven uplink mirror must not overwrite vehicle state.
            if getattr(event, "direction", "UNKNOWN") == "UPSTREAM":
                return
            self.state.flight_mode = event.flight_mode
            self.state.armed = event.armed
            self.state.last_heartbeat_time = event.timestamp
            # Track known IDs
            self.state.known_system_ids.add(event.system_id)
            self.state.known_component_ids.add(event.component_id)
            
        elif event.event_type == "MISSION_STATE":
            self.state.mission_state = event.mission_state
            
        elif event.event_type == "PARAM_VALUE":
            if event.raw_payload:
                self.state.configuration_hash = str(event.raw_payload.get('param_value', ''))
    
    def get_message_rate(self, message_type: str = None) -> float:
        """Calculate current message rate in Hz."""
        now = time.time()
        elapsed = now - self.last_rate_check
        if elapsed <= 0:
            return 0.0
        
        if message_type:
            count = self.message_counts.get(message_type, 0)
        else:
            count = sum(self.message_counts.values())
        
        rate = count / elapsed
        self.message_counts.clear()
        self.last_rate_check = now
        return rate
    
    def reset(self):
        """Reset normalizer state."""
        self.state = UAVState()
        self.message_counts.clear()
        self.last_rate_check = time.time()


class FeatureExtractor:
    """Extracts features from UAVState for detection."""
    
    def __init__(self):
        self.prev_position = None
        self.prev_position_time = 0.0
        self.prev_velocity = None
        self.prev_velocity_time = 0.0
    
    def extract(self, state: UAVState) -> dict:
        """Extract features from current state."""
        features = {
            "timestamp": time.time(),
            "has_position": state.last_position is not None,
            "has_velocity": state.last_velocity is not None,
            "has_attitude": state.last_attitude is not None,
            "has_battery": state.last_battery is not None,
            "has_gps_quality": state.last_gps_quality is not None,
        }
        
        # Position features
        if state.last_position:
            features["lat"] = state.last_position.get("lat", 0)
            features["lon"] = state.last_position.get("lon", 0)
            features["alt"] = state.last_position.get("alt", 0)
            
            if self.prev_position and self.prev_position_time > 0:
                dt = state.last_position_time - self.prev_position_time
                if dt > 0:
                    distance = self._haversine_distance(
                        self.prev_position["lat"], self.prev_position["lon"],
                        state.last_position["lat"], state.last_position["lon"]
                    )
                    features["position_speed"] = distance / dt
                    features["distance_from_prev"] = distance
                else:
                    features["position_speed"] = 0.0
                    features["distance_from_prev"] = 0.0
            else:
                features["position_speed"] = 0.0
                features["distance_from_prev"] = 0.0
            
            self.prev_position = state.last_position.copy()
            self.prev_position_time = state.last_position_time
        
        # Velocity features
        if state.last_velocity:
            vx = state.last_velocity.get("vx", 0)
            vy = state.last_velocity.get("vy", 0)
            vz = state.last_velocity.get("vz", 0)
            features["speed_horizontal"] = math.sqrt(vx**2 + vy**2)
            features["speed_vertical"] = abs(vz)
            features["speed_total"] = math.sqrt(vx**2 + vy**2 + vz**2)
        else:
            features["speed_horizontal"] = 0.0
            features["speed_vertical"] = 0.0
            features["speed_total"] = 0.0
        
        # Battery features
        if state.last_battery:
            features["battery_voltage"] = state.last_battery.get("voltage", 0)
            features["battery_current"] = state.last_battery.get("current", 0)
            features["battery_remaining"] = state.last_battery.get("remaining", 0)
        
        # GPS quality features
        if state.last_gps_quality:
            features["gps_fix_type"] = state.last_gps_quality.get("fix_type", 0)
            features["gps_satellites"] = state.last_gps_quality.get("satellites", 0)
            features["gps_hdop"] = state.last_gps_quality.get("hdop", 99.9)
        
        # Heading features
        if state.last_heading is not None:
            features["heading"] = state.last_heading
        
        return features
    
    def _haversine_distance(self, lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        """Calculate distance between two GPS coordinates in meters."""
        R = 6371000  # Earth radius in meters
        
        phi1 = math.radians(lat1)
        phi2 = math.radians(lat2)
        dphi = math.radians(lat2 - lat1)
        dlambda = math.radians(lon2 - lon1)
        
        a = math.sin(dphi/2)**2 + \
            math.cos(phi1) * math.cos(phi2) * math.sin(dlambda/2)**2
        c = 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))
        
        return R * c
    
    def reset(self):
        """Reset feature extractor."""
        self.prev_position = None
        self.prev_position_time = 0.0
        self.prev_velocity = None
        self.prev_velocity_time = 0.0
