"""
AERO-SHIELD Attack Scenarios
Generates synthetic attack events for testing and validation.

Scenario IDs follow the CONTRACT (MASTER_PLAN section 7.3):
    S00  Normal Flight (benign baseline)
    S01  GPS Spoofing (Abrupt)
    S02  Command Injection (Mode)
    S03  MAVLink Anomaly
    S04  Telemetry Manipulation
    S05  GPS Spoofing (Gradual)
    S06  Command Injection (Alt)
    S07  DoS (Communication Loss)
    S08  DoS (Message Flood)
    S09  Firmware Tampering
    S10  Config Tampering
    S11  Mission Deviation
"""

import time
import logging
import random
import math
from typing import List, Generator, Tuple, Callable
from dataclasses import dataclass, field

from src.models import UAVEvent

logger = logging.getLogger(__name__)


@dataclass
class ScenarioConfig:
    """Configuration for an attack scenario."""
    scenario_id: str
    name: str
    category: str
    description: str
    attack_start_time: float
    attack_end_time: float
    severity: str = "HIGH"
    parameters: dict = None
    expected_alerts: List[str] = field(default_factory=list)


class ScenarioGenerator:
    """Generates attack scenario events."""
    
    def __init__(self, base_lat: float = 23.0522, base_lon: float = 72.5612,
                 base_alt: float = 100.0):
        self.base_lat = base_lat
        self.base_lon = base_lon
        self.base_alt = base_alt
    
    def _normal_velocity(self, heading: float, speed: float) -> dict:
        """Build a normal-ish velocity dict for an event."""
        return {
            "vx": speed * math.cos(math.radians(heading)),
            "vy": speed * math.sin(math.radians(heading)),
            "vz": random.uniform(-0.1, 0.1),
        }
    
    def _gps_event(self, timestamp: float, lat: float, lon: float, alt: float) -> UAVEvent:
        """Build a GPS_POSITION event with sane telemetry."""
        return UAVEvent(
            timestamp=timestamp,
            source="SCENARIO",
            event_type="GPS_POSITION",
            position={"lat": lat, "lon": lon, "alt": alt},
            velocity=self._normal_velocity(random.uniform(0, 360), random.uniform(5, 15)),
            heading=random.uniform(0, 360),
            flight_mode="AUTO",
            armed=True,
            mission_state="WP1",
            system_id=1,
            component_id=1,
            message_type="GLOBAL_POSITION_INT",
            gps_quality={"fix_type": 3, "satellites": 12, "hdop": 1.2},
            battery={"voltage": 12.3, "current": 5.0, "remaining": 85},
        )
    
    def generate_normal_flight(self, duration: float = 60.0, 
                                start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate normal flight events."""
        if start_time is None:
            start_time = time.time()
        
        t = start_time
        end_time = start_time + duration
        
        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt
        
        while t < end_time:
            heading = random.uniform(0, 360)
            speed = random.uniform(5, 15)
            dt = 0.1
            
            lat += (speed * dt * math.cos(math.radians(heading))) / 111320
            lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
            alt += random.uniform(-0.5, 0.5)
            
            yield self._gps_event(t, lat, lon, alt)
            t += dt
    
    def generate_gps_spoofing_abrupt(self, duration: float = 60.0,
                                      attack_start: float = 10.0,
                                      attack_duration: float = 5.0,
                                      position_jump: float = 200.0,
                                      start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate GPS spoofing attack (abrupt position jump)."""
        if start_time is None:
            start_time = time.time()
        
        t = start_time
        end_time = start_time + duration

        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt

        yield self._waypoint_event(t, lat, lon, alt, 0)
        plan_seq = 1

        while t < end_time:
            in_attack = attack_start <= (t - start_time) < (attack_start + attack_duration)
            dt = 0.1

            if in_attack:
                jump_lat = random.uniform(-position_jump/111320, position_jump/111320)
                jump_lon = random.uniform(-position_jump/111320, position_jump/111320)
                lat += jump_lat
                lon += jump_lon
            else:
                heading = random.uniform(0, 360)
                speed = random.uniform(5, 15)
                lat += (speed * dt * math.cos(math.radians(heading))) / 111320
                lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
                # Upload planned waypoints during the honest pre-attack phase
                if (t - start_time) < attack_start:
                    if plan_seq % 5 == 0:
                        yield self._waypoint_event(t, lat, lon, alt, plan_seq)
                    plan_seq += 1
            
            alt += random.uniform(-0.5, 0.5)
            
            yield self._gps_event(t, lat, lon, alt)
            t += dt
    
    def generate_gps_spoofing_gradual(self, duration: float = 60.0,
                                       attack_start: float = 10.0,
                                       drift_rate: float = 6.0,
                                       start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate GPS spoofing attack (gradual lateral drift)."""
        if start_time is None:
            start_time = time.time()

        t = start_time
        end_time = start_time + duration

        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt

        yield self._waypoint_event(t, lat, lon, alt, 0)
        plan_seq = 1

        while t < end_time:
            dt = 0.1
            in_attack = (t - start_time) >= attack_start

            if in_attack:
                # Lateral drift (east), perpendicular to a northbound plan
                lon += (drift_rate * dt) / (111320 * math.cos(math.radians(lat)))
            else:
                heading = random.uniform(0, 360)
                speed = random.uniform(5, 15)
                lat += (speed * dt * math.cos(math.radians(heading))) / 111320
                lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
                if (t - start_time) < attack_start:
                    if plan_seq % 5 == 0:
                        yield self._waypoint_event(t, lat, lon, alt, plan_seq)
                    plan_seq += 1
            
            alt += random.uniform(-0.5, 0.5)
            
            yield self._gps_event(t, lat, lon, alt)
            t += dt
    
    def generate_command_injection_mode(self, duration: float = 60.0,
                                         attack_start: float = 10.0,
                                         attack_duration: float = 5.0,
                                         start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate command injection attack (unauthorized mode change to RTL)."""
        if start_time is None:
            start_time = time.time()
        
        t = start_time
        end_time = start_time + duration
        
        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt
        current_mode = "AUTO"
        
        while t < end_time:
            if attack_start <= (t - start_time) < (attack_start + attack_duration):
                current_mode = "RTL"
            else:
                current_mode = "AUTO"
            
            heading = random.uniform(0, 360)
            speed = random.uniform(5, 15)
            dt = 0.1
            
            lat += (speed * dt * math.cos(math.radians(heading))) / 111320
            lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
            alt += random.uniform(-0.5, 0.5)
            
            yield UAVEvent(
                timestamp=t,
                source="SCENARIO",
                event_type="HEARTBEAT",
                position={"lat": lat, "lon": lon, "alt": alt},
                velocity=self._normal_velocity(heading, speed),
                heading=heading,
                flight_mode=current_mode,
                armed=True,
                mission_state="WP1",
                system_id=1,
                component_id=1,
                message_type="HEARTBEAT",
                gps_quality={"fix_type": 3, "satellites": 12, "hdop": 1.2},
                battery={"voltage": 12.3, "current": 5.0, "remaining": 85},
            )
            t += dt
    
    def generate_command_injection_alt(self, duration: float = 60.0,
                                        attack_start: float = 10.0,
                                        attack_duration: float = 1.0,
                                        target_alt: float = 200.0,
                                        start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate command injection attack (unauthorized altitude change)."""
        if start_time is None:
            start_time = time.time()
        
        t = start_time
        end_time = start_time + duration
        
        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt
        
        while t < end_time:
            in_attack = attack_start <= (t - start_time) < (attack_start + attack_duration)
            
            heading = random.uniform(0, 360)
            speed = random.uniform(5, 15)
            dt = 0.1
            
            if in_attack:
                yield UAVEvent(
                    timestamp=t,
                    source="SCENARIO",
                    event_type="COMMAND",
                    command={"command": 178, "target_alt": target_alt},
                    raw_payload={"command": 178, "target_alt": target_alt},
                    flight_mode="AUTO",
                    armed=True,
                    system_id=1,
                    component_id=1,
                    message_type="COMMAND_LONG",
                )
            else:
                lat += (speed * dt * math.cos(math.radians(heading))) / 111320
                lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
                alt += random.uniform(-0.5, 0.5)
                yield self._gps_event(t, lat, lon, alt)
            t += dt
    
    def generate_mavlink_anomaly(self, duration: float = 60.0,
                                  attack_start: float = 10.0,
                                  attack_duration: float = 5.0,
                                  start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate MAVLink anomaly (unknown system ID)."""
        if start_time is None:
            start_time = time.time()
        
        t = start_time
        end_time = start_time + duration
        
        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt
        
        while t < end_time:
            in_attack = attack_start <= (t - start_time) < (attack_start + attack_duration)
            
            heading = random.uniform(0, 360)
            speed = random.uniform(5, 15)
            dt = 0.1
            
            lat += (speed * dt * math.cos(math.radians(heading))) / 111320
            lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
            alt += random.uniform(-0.5, 0.5)
            
            event = self._gps_event(t, lat, lon, alt)
            if in_attack:
                event.system_id = 99
            yield event
            t += dt
    
    def generate_telemetry_manipulation(self, duration: float = 60.0,
                                         attack_start: float = 10.0,
                                         attack_duration: float = 5.0,
                                         voltage_offset: float = 5.0,
                                         start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate telemetry manipulation attack (voltage offset)."""
        if start_time is None:
            start_time = time.time()
        
        t = start_time
        end_time = start_time + duration
        
        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt
        
        while t < end_time:
            in_attack = attack_start <= (t - start_time) < (attack_start + attack_duration)
            
            heading = random.uniform(0, 360)
            speed = random.uniform(5, 15)
            dt = 0.1
            
            lat += (speed * dt * math.cos(math.radians(heading))) / 111320
            lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
            alt += random.uniform(-0.5, 0.5)
            
            voltage = 12.3 + (voltage_offset if in_attack else 0)
            
            yield UAVEvent(
                timestamp=t,
                source="SCENARIO",
                event_type="BATTERY",
                position={"lat": lat, "lon": lon, "alt": alt},
                velocity=self._normal_velocity(heading, speed),
                heading=heading,
                flight_mode="AUTO",
                armed=True,
                mission_state="WP1",
                system_id=1,
                component_id=1,
                message_type="SYS_STATUS",
                gps_quality={"fix_type": 3, "satellites": 12, "hdop": 1.2},
                battery={"voltage": voltage, "current": 5.0, "remaining": 85},
            )
            t += dt
    
    def generate_dos_gap(self, duration: float = 60.0,
                         attack_start: float = 10.0,
                         gap_duration: float = 5.0,
                         start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate denial of service attack (communication loss / gap)."""
        if start_time is None:
            start_time = time.time()
        
        t = start_time
        end_time = start_time + duration
        
        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt
        
        while t < end_time:
            gap_start = start_time + attack_start
            gap_end = gap_start + gap_duration
            
            if gap_start <= t < gap_end:
                t += 0.1
                continue
            
            heading = random.uniform(0, 360)
            speed = random.uniform(5, 15)
            dt = 0.1
            
            lat += (speed * dt * math.cos(math.radians(heading))) / 111320
            lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
            alt += random.uniform(-0.5, 0.5)
            
            yield self._gps_event(t, lat, lon, alt)
            t += dt
    
    def generate_dos_flood(self, duration: float = 20.0,
                           attack_start: float = 5.0,
                           attack_duration: float = 1.0,
                           start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate denial of service attack (message flood)."""
        if start_time is None:
            start_time = time.time()
        
        t = start_time
        end_time = start_time + duration
        
        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt
        
        while t < end_time:
            in_attack = attack_start <= (t - start_time) < (attack_start + attack_duration)
            
            if in_attack:
                for _ in range(100):
                    yield self._gps_event(t, lat, lon, alt)
                t += 0.1
                continue
            
            heading = random.uniform(0, 360)
            speed = random.uniform(5, 15)
            dt = 0.1
            
            lat += (speed * dt * math.cos(math.radians(heading))) / 111320
            lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
            alt += random.uniform(-0.5, 0.5)
            
            yield self._gps_event(t, lat, lon, alt)
            t += dt
    
    def _param_event(self, timestamp: float, name: str, value) -> UAVEvent:
        """Build a PARAM_VALUE event."""
        return UAVEvent(
            timestamp=timestamp,
            source="SCENARIO",
            event_type="PARAM_VALUE",
            raw_payload={"param_name": name, "param_value": value},
            flight_mode="AUTO",
            armed=True,
            system_id=1,
            component_id=1,
            message_type="PARAM_VALUE",
        )

    def _waypoint_event(self, timestamp: float, lat: float, lon: float,
                        alt: float, seq: int) -> UAVEvent:
        """Build a MISSION_ITEM event (uploaded planned waypoint)."""
        return UAVEvent(
            timestamp=timestamp,
            source="SCENARIO",
            event_type="MISSION_ITEM",
            position={"lat": lat, "lon": lon, "alt": alt},
            raw_payload={"waypoint_seq": seq, "lat": lat, "lon": lon, "alt": alt},
            flight_mode="AUTO",
            armed=True,
            system_id=1,
            component_id=1,
            message_type="MISSION_ITEM",
        )
    
    def generate_firmware_tamper(self, duration: float = 20.0,
                                 attack_start: float = 5.0,
                                 start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate firmware tampering attack (version mismatch)."""
        if start_time is None:
            start_time = time.time()
        
        t = start_time
        end_time = start_time + duration
        
        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt
        firmware_flashed = False
        
        yield self._param_event(t, "FIRMWARE_VERSION", "ArduCopter V3.2.1")
        
        while t < end_time:
            if not firmware_flashed and (t - start_time) >= attack_start:
                yield self._param_event(t, "FIRMWARE_VERSION", "ArduCopter V3.2.1-TAMPERED")
                firmware_flashed = True
            
            heading = random.uniform(0, 360)
            speed = random.uniform(5, 15)
            dt = 0.1
            
            lat += (speed * dt * math.cos(math.radians(heading))) / 111320
            lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
            alt += random.uniform(-0.5, 0.5)
            
            yield self._gps_event(t, lat, lon, alt)
            t += dt
    
    def generate_config_tamper(self, duration: float = 20.0,
                               attack_start: float = 5.0,
                               start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate config tampering attack (critical parameter change)."""
        if start_time is None:
            start_time = time.time()
        
        t = start_time
        end_time = start_time + duration
        
        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt
        baseline_sent = False
        
        yield self._param_event(t, "FENCE_ENABLE", 1)
        yield self._param_event(t, "RTL_ALT", 1500)
        yield self._param_event(t, "FS_BATT_ENABLE", 1)
        
        while t < end_time:
            if not baseline_sent and (t - start_time) >= attack_start:
                yield self._param_event(t, "FENCE_ENABLE", 0)
                yield self._param_event(t, "RTL_ALT", 50)
                yield self._param_event(t, "FS_BATT_ENABLE", 0)
                baseline_sent = True
            
            heading = random.uniform(0, 360)
            speed = random.uniform(5, 15)
            dt = 0.1
            
            lat += (speed * dt * math.cos(math.radians(heading))) / 111320
            lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
            alt += random.uniform(-0.5, 0.5)
            
            yield self._gps_event(t, lat, lon, alt)
            t += dt
    
    def generate_mission_deviation(self, duration: float = 20.0,
                                   attack_start: float = 5.0,
                                   start_time: float = None) -> Generator[UAVEvent, None, None]:
        """Generate mission deviation attack (path diverges from plan)."""
        if start_time is None:
            start_time = time.time()

        t = start_time
        end_time = start_time + duration

        lat = self.base_lat
        lon = self.base_lon
        alt = self.base_alt
        current = None

        yield self._waypoint_event(t, lat, lon, alt, 0)
        plan_seq = 1

        while t < end_time:
            dt = 0.1
            in_attack = (t - start_time) >= attack_start

            if in_attack:
                lon += (12.0 * dt) / (111320 * math.cos(math.radians(lat)))
            else:
                heading = random.uniform(0, 360)
                speed = random.uniform(5, 15)
                lat += (speed * dt * math.cos(math.radians(heading))) / 111320
                lon += (speed * dt * math.sin(math.radians(heading))) / (111320 * math.cos(math.radians(lat)))
                current = (lat, lon)
                if (t - start_time) < attack_start:
                    if plan_seq % 5 == 0:
                        yield self._waypoint_event(t, lat, lon, alt, plan_seq)
                    plan_seq += 1
            
            alt += random.uniform(-0.5, 0.5)
            
            yield self._gps_event(t, lat, lon, alt)
            t += dt


def _benign_config() -> ScenarioConfig:
    """Config for the benign baseline scenario."""
    return ScenarioConfig(
        scenario_id="S00",
        name="Normal Flight",
        category="benign",
        description="Normal flight with no anomalies",
        attack_start_time=0.0,
        attack_end_time=-1.0,
        severity="INFO",
        expected_alerts=[],
    )


def _make_registry(duration: int = 15) -> List[Tuple[ScenarioConfig, Callable]]:
    """Build the canonical benchmark registry (S00-S11)."""
    generator = ScenarioGenerator()
    
    entries = [
        (
            _benign_config(),
            lambda st: generator.generate_normal_flight(duration=duration, start_time=st),
        ),
        (
            ScenarioConfig(
                "S01", "GPS Spoofing (Abrupt)", "NAVIGATION",
                "Sudden 200m position jump", 3.0, 6.0,
                expected_alerts=["R001", "R009", "R013"],
            ),
            lambda st: generator.generate_gps_spoofing_abrupt(
                duration=duration, attack_start=3.0, attack_duration=3.0,
                position_jump=200.0, start_time=st),
        ),
        (
            ScenarioConfig(
                "S02", "Command Injection (Mode)", "COMMAND",
                "Unauthorized mode change to RTL", 3.0, 4.0,
                expected_alerts=["R006"],
            ),
            lambda st: generator.generate_command_injection_mode(
                duration=duration, attack_start=3.0, attack_duration=1.0, start_time=st),
        ),
        (
            ScenarioConfig(
                "S03", "MAVLink Anomaly", "COMMUNICATION",
                "Unknown system ID appears", 3.0, 6.0,
                expected_alerts=["R004"],
            ),
            lambda st: generator.generate_mavlink_anomaly(
                duration=duration, attack_start=3.0, attack_duration=3.0, start_time=st),
        ),
        (
            ScenarioConfig(
                "S04", "Telemetry Manipulation", "TELEMETRY",
                "Voltage reading offset by 5V", 3.0, 6.0,
                expected_alerts=["R007"],
            ),
            lambda st: generator.generate_telemetry_manipulation(
                duration=duration, attack_start=3.0, attack_duration=3.0,
                voltage_offset=5.0, start_time=st),
        ),
        (
            ScenarioConfig(
                "S05", "GPS Spoofing (Gradual)", "NAVIGATION",
                "Slow position drift", 3.0, duration,
                expected_alerts=["R013"],
            ),
            lambda st: generator.generate_gps_spoofing_gradual(
                duration=duration, attack_start=3.0, drift_rate=12.0, start_time=st),
        ),
        (
            ScenarioConfig(
                "S06", "Command Injection (Alt)", "COMMAND",
                "Unauthorized altitude command", 3.0, 4.0,
                expected_alerts=["R008"],
            ),
            lambda st: generator.generate_command_injection_alt(
                duration=duration, attack_start=3.0, target_alt=200.0, start_time=st),
        ),
        (
            ScenarioConfig(
                "S07", "DoS (Communication Loss)", "AVAILABILITY",
                "5-second communication gap", 3.0, 8.1,
                expected_alerts=["R012"],
            ),
            lambda st: generator.generate_dos_gap(
                duration=duration, attack_start=3.0, gap_duration=5.0, start_time=st),
        ),
        (
            ScenarioConfig(
                "S08", "DoS (Message Flood)", "AVAILABILITY",
                "1000 messages/second flood", 5.0, 6.0,
                expected_alerts=["R005"],
            ),
            lambda st: generator.generate_dos_flood(
                duration=duration, attack_start=5.0, attack_duration=1.0, start_time=st),
        ),
        (
            ScenarioConfig(
                "S09", "Firmware Tampering", "INTEGRITY",
                "Firmware version mismatch", 5.0, 5.1,
                expected_alerts=["R014"],
            ),
            lambda st: generator.generate_firmware_tamper(
                duration=duration, attack_start=5.0, start_time=st),
        ),
        (
            ScenarioConfig(
                "S10", "Config Tampering", "INTEGRITY",
                "Critical parameter changed (geofence disabled)", 5.0, 5.1,
                expected_alerts=["R014"],
            ),
            lambda st: generator.generate_config_tamper(
                duration=duration, attack_start=5.0, start_time=st),
        ),
        (
            ScenarioConfig(
                "S11", "Mission Deviation", "MISSION",
                "Actual path deviates from planned", 5.0, duration,
                expected_alerts=["R013"],
            ),
            lambda st: generator.generate_mission_deviation(
                duration=duration, attack_start=5.0, start_time=st),
        ),
    ]
    
    return entries


def benchmark_scenarios() -> List[Tuple[ScenarioConfig, Callable]]:
    """Return the canonical benchmark scenario registry."""
    return _make_registry()