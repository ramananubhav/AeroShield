"""
AERO-SHIELD Log Replayer
Replays recorded flight logs (TLOG, BIN, ULog).
"""

import time
import logging
import math
from typing import Optional, Generator, Callable
from pathlib import Path

from pymavlink import mavutil

from src.models import UAVEvent

logger = logging.getLogger(__name__)


class LogReplayer:
    """Replays recorded flight log files."""
    
    def __init__(self, log_path: str, speed: float = 1.0):
        self.log_path = Path(log_path)
        self.speed = speed
        self.connection = None
        self.is_playing = False
        self.message_count = 0
        self.start_time = None
        self.real_start_time = None
    
    def load(self) -> bool:
        """Load log file."""
        if not self.log_path.exists():
            logger.error(f"Log file not found: {self.log_path}")
            return False
        
        try:
            self.connection = mavutil.mavfile(str(self.log_path))
            logger.info(f"Loaded log file: {self.log_path}")
            return True
        except Exception as e:
            logger.error(f"Failed to load log file: {e}")
            return False
    
    def replay(self, callback: Callable[[UAVEvent], None] = None) -> Generator[UAVEvent, None, None]:
        """Replay log messages."""
        if self.connection is None:
            if not self.load():
                return
        
        self.is_playing = True
        self.start_time = None
        self.real_start_time = time.time()
        self.message_count = 0
        
        while self.is_playing:
            msg = self.connection.recv_msg()
            if msg is None:
                break
            
            # Track timing
            if self.start_time is None:
                self.start_time = msg._timestamp
            
            # Calculate delay
            if self.speed > 0:
                msg_delay = msg._timestamp - self.start_time
                expected_real_time = self.real_start_time + (msg_delay / self.speed)
                sleep_time = expected_real_time - time.time()
                if sleep_time > 0:
                    time.sleep(sleep_time)
            
            # Convert and yield
            event = self._convert_to_event(msg)
            if event:
                self.message_count += 1
                if callback:
                    callback(event)
                yield event
        
        self.is_playing = False
        logger.info(f"Replay complete: {self.message_count} messages")
    
    def stop(self):
        """Stop replay."""
        self.is_playing = False
    
    def _convert_to_event(self, msg) -> Optional[UAVEvent]:
        """Convert MAVLink message to UAVEvent."""
        msg_type = msg.get_type()
        timestamp = getattr(msg, '_timestamp', time.time())
        
        event = UAVEvent(
            timestamp=timestamp,
            source="LOG_REPLAY",
            system_id=msg.get_srcSystem(),
            component_id=msg.get_srcComponent(),
            message_type=msg_type,
        )
        
        if msg_type == 'HEARTBEAT':
            event.event_type = "HEARTBEAT"
            event.flight_mode = self._get_mode_string(msg.custom_mode)
            event.armed = (msg.base_mode & 128) != 0  # MAV_MODE_FLAG_SAFETY_ARMED
            
        elif msg_type == 'GLOBAL_POSITION_INT':
            event.event_type = "GPS_POSITION"
            event.position = {
                "lat": msg.lat / 1e7,
                "lon": msg.lon / 1e7,
                "alt": msg.alt / 1000.0,
            }
            event.velocity = {
                "vx": msg.vx / 100.0,
                "vy": msg.vy / 100.0,
                "vz": msg.vz / 100.0,
            }
            event.heading = msg.hdg / 100.0 if msg.hdg != 0 else None
            
        elif msg_type == 'ATTITUDE':
            event.event_type = "ATTITUDE"
            event.attitude = {
                "roll": msg.roll,
                "pitch": msg.pitch,
                "yaw": msg.yaw,
            }
            
        elif msg_type == 'GPS_RAW_INT':
            event.event_type = "GPS_QUALITY"
            event.gps_quality = {
                "fix_type": msg.fix_type,
                "satellites": msg.satellites_visible,
                "hdop": msg.eph / 100.0,
            }
            event.position = {
                "lat": msg.lat / 1e7,
                "lon": msg.lon / 1e7,
                "alt": msg.alt / 1000.0,
            }
            
        elif msg_type == 'SYS_STATUS':
            event.event_type = "BATTERY"
            event.battery = {
                "voltage": msg.voltage_battery / 1000.0,
                "current": msg.current_battery / 100.0,
                "remaining": msg.battery_remaining,
            }
            
        elif msg_type == 'VFR_HUD':
            event.event_type = "VFR_HUD"
            event.heading = msg.heading
            event.velocity = {
                "vx": msg.airspeed * math.cos(math.radians(msg.heading)),
                "vy": msg.airspeed * math.sin(math.radians(msg.heading)),
                "vz": -msg.climb,
            }
            
        elif msg_type == 'COMMAND_ACK':
            event.event_type = "COMMAND_ACK"
            event.command = {
                "command": msg.command,
                "result": msg.result,
            }
            
        elif msg_type == 'MISSION_CURRENT':
            event.event_type = "MISSION_STATE"
            event.mission_state = f"WP{msg.seq}"
            
        elif msg_type == 'NAMED_VALUE_FLOAT':
            event.event_type = "NAMED_VALUE"
            event.raw_payload = {
                "name": msg.name,
                "value": msg.value,
            }
        
        return event
    
    def _get_mode_string(self, custom_mode: int) -> str:
        """Convert custom mode number to string."""
        modes = {
            0: "STABILIZE", 1: "ACRO", 2: "ALT_HOLD", 3: "AUTO",
            4: "GUIDED", 5: "LOITER", 6: "RTL", 7: "CIRCLE",
            9: "LAND", 11: "DRIFT", 13: "SPORT", 14: "FLIP",
            15: "AUTOTUNE", 16: "POSHOLD", 17: "BRAKE", 18: "THROW",
            20: "GUIDED_NOGPS", 21: "SMART_RTL", 22: "FLOWHOLD",
            23: "FOLLOW", 24: "ZIGZAG",
        }
        return modes.get(custom_mode, f"MODE_{custom_mode}")


class CSVReplayer:
    """Fallback CSV-based replayer for when MAVLink logs aren't available."""
    
    def __init__(self, csv_path: str, speed: float = 1.0):
        self.csv_path = Path(csv_path)
        self.speed = speed
        self.is_playing = False
        self.message_count = 0
    
    def load(self) -> bool:
        """Load CSV file."""
        if not self.csv_path.exists():
            logger.error(f"CSV file not found: {self.csv_path}")
            return False
        logger.info(f"Loaded CSV file: {self.csv_path}")
        return True
    
    def replay(self, callback: Callable[[UAVEvent], None] = None) -> Generator[UAVEvent, None, None]:
        """Replay CSV messages."""
        import csv
        
        if not self.csv_path.exists():
            return
        
        self.is_playing = True
        self.message_count = 0
        
        with open(self.csv_path, 'r') as f:
            reader = csv.DictReader(f)
            start_time = None
            
            for row in reader:
                if not self.is_playing:
                    break
                
                timestamp = float(row.get('timestamp', time.time()))
                if start_time is None:
                    start_time = timestamp
                    self.real_start_time = time.time()
                
                # Calculate delay
                if self.speed > 0:
                    msg_delay = timestamp - start_time
                    expected_real_time = self.real_start_time + (msg_delay / self.speed)
                    sleep_time = expected_real_time - time.time()
                    if sleep_time > 0:
                        time.sleep(sleep_time)
                
                event = UAVEvent(
                    timestamp=timestamp,
                    source="CSV_REPLAY",
                    drone_id=row.get('drone_id', 'UAV-01'),
                    flight_id=row.get('flight_id', 'FLIGHT-001'),
                    event_type=row.get('event_type', 'UNKNOWN'),
                    system_id=int(row.get('system_id', 1)),
                    component_id=int(row.get('component_id', 1)),
                    message_type=row.get('message_type', 'UNKNOWN'),
                    flight_mode=row.get('flight_mode', 'UNKNOWN'),
                    armed=row.get('armed', 'false').lower() == 'true',
                    mission_state=row.get('mission_state', 'IDLE'),
                )
                
                # Parse optional fields
                if 'lat' in row and 'lon' in row:
                    event.position = {
                        "lat": float(row['lat']),
                        "lon": float(row['lon']),
                        "alt": float(row.get('alt', 0)),
                    }
                
                if 'vx' in row and 'vy' in row:
                    event.velocity = {
                        "vx": float(row['vx']),
                        "vy": float(row['vy']),
                        "vz": float(row.get('vz', 0)),
                    }
                
                if 'roll' in row and 'pitch' in row:
                    event.attitude = {
                        "roll": float(row['roll']),
                        "pitch": float(row['pitch']),
                        "yaw": float(row.get('yaw', 0)),
                    }
                
                if 'voltage' in row:
                    event.battery = {
                        "voltage": float(row['voltage']),
                        "current": float(row.get('current', 0)),
                        "remaining": float(row.get('remaining', 0)),
                    }
                
                if 'heading' in row:
                    event.heading = float(row['heading'])
                
                self.message_count += 1
                if callback:
                    callback(event)
                yield event
        
        self.is_playing = False
        logger.info(f"CSV replay complete: {self.message_count} messages")
    
    def stop(self):
        """Stop replay."""
        self.is_playing = False
