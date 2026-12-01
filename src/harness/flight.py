"""
AERO-SHIELD Active Harness — MAVLink message builders and flight helpers

Builds real pymavlink v2 dialect messages (with srcSystem/srcComponent headers)
so the production ingestion path (``MAVLinkListener._convert_to_event``) is
exercised with genuine MAVLink telemetry.

Flight representation: an armed Copter-like profile whose position advances
at a per-second ``speed`` and whose GLOBAL_POSITION_INT velocity field always
matches that per-second speed (the canonical R009 GPS-vs-velocity cross-check
stays quiet unless a scenario deliberately breaks consistency).
"""

import math

from pymavlink.dialects.v20 import common as _common

_DIALECT = _common.MAVLink(None)


def _pack(fn, *args, system: int = 1, component: int = 1):
    msg = fn(*args)
    msg._header.srcSystem = system
    msg._header.srcComponent = component
    return msg


def mav_heartbeat(custom_mode: int, armed: bool = True,
                  system: int = 1, component: int = 1):
    base_mode = 129 if armed else 1   # SAFETY_ARMED | CUSTOM_MODE_ENABLED
    return _pack(_DIALECT.heartbeat_encode, 2, 3, base_mode, custom_mode,
                 4, 3, system=system, component=component)


def mav_gps(lat: float, lon: float, alt: float, vx: float = 0.0,
            vy: float = 0.0, vz: float = 0.0, hdg: float = 0.0,
            system: int = 1, component: int = 1):
    return _pack(
        _DIALECT.global_position_int_encode,
        1,
        int(lat * 1e7), int(lon * 1e7), int(alt * 1000.0), 0,
        int(vx * 100.0), int(vy * 100.0), int(vz * 100.0), int(hdg * 100.0),
        system=system, component=component)


def mav_sys_status(voltage_v: float, current_a: float = 5.0,
                   remaining_pct: int = 97, system: int = 1, component: int = 1):
    return _pack(
        _DIALECT.sys_status_encode,
        1, 1, 1, 10, int(voltage_v * 1000.0), int(current_a * 100.0),
        remaining_pct, 0, 0, 0, 0, 0, 0,
        system=system, component=component)


def mav_attitude(roll_deg: float, pitch_deg: float, yaw_deg: float,
                 system: int = 1, component: int = 1):
    return _pack(
        _DIALECT.attitude_encode,
        1,
        math.radians(roll_deg), math.radians(pitch_deg), math.radians(yaw_deg),
        0, 0, 0, system=system, component=component)


def mav_scaled_pressure(press_abs_hpa: float, system: int = 1, component: int = 1):
    return _pack(
        _DIALECT.scaled_pressure_encode,
        1, float(press_abs_hpa), 0.0, 2500,
        system=system, component=component)


def mav_mission_item(seq: int, lat: float, lon: float, alt: float,
                     command: int = 16, system: int = 1, component: int = 1):
    return _pack(
        _DIALECT.mission_item_int_encode,
        system, component, seq, 0, command, 0, 1, 0, 0, 0, 0,
        int(lat * 1e7), int(lon * 1e7), float(alt), 0,
        system=system, component=component)


def mav_command_long(command: int, param1: float = 0.0,
                     system: int = 1, component: int = 1,
                     target_system: int = 1, target_component: int = 1):
    return _pack(
        _DIALECT.command_long_encode,
        target_system, target_component, command, 0,
        param1, 0, 0, 0, 0, 0, 0,
        system=system, component=component)


class Drone:
    """Stateful flight profile + real MAVLink message production."""

    def __init__(self, system_id: int = 1, component_id: int = 1,
                 drone_id: str = "UAV-01",
                 base_lat: float = 35.1234567, base_lon: float = -122.4567890):
        self.system_id = system_id
        self.component_id = component_id
        self.drone_id = drone_id
        self.base_lat = base_lat
        self.base_lon = base_lon

        self.lat = base_lat
        self.lon = base_lon
        self.alt = 100.0
        self.heading = 0.0            # degrees, 0 = north
        self.vx = 0.0
        self.vy = 0.0
        self.vz = 0.0
        self.mode = "AUTO"            # custom_mode 3
        self.custom_mode = 3
        self.armed = True
        self.battery_v = 12.6

    # -- movement ----------------------------------------------------------
    def move(self, speed_mps: float, heading_deg: float, dt: float,
             climb_mps: float = 0.0):
        """Advance over ``dt`` seconds at a per-second speed.

        Position and the GLOBAL_POSITION_INT velocity field stay consistent:
        position moves ``speed*dt`` and velocity reports ``speed`` m/s, so the
        canonical R009 GPS-vs-velocity cross-check has nothing to flag.
        """
        rad = math.radians(heading_deg)
        self.lat += speed_mps * dt * math.cos(rad) / 111320.0
        self.lon += speed_mps * dt * math.sin(rad) / self._m_per_lon()
        self.alt += climb_mps * dt
        self.vx = speed_mps * math.cos(rad)
        self.vy = speed_mps * math.sin(rad)
        self.vz = climb_mps
        self.heading = heading_deg

    def jump_to(self, lat: float, lon: float, alt: float = None):
        """Teleport (attack vector). Velocity field is left as-is; callers set
        exploreable vx/vy explicitly when they want a consistent-of-discrepancy
        spoof."""
        self.lat = lat
        self.lon = lon
        if alt is not None:
            self.alt = alt

    def _m_per_lon(self) -> float:
        return 111320.0 * math.cos(math.radians(self.lat))

    def set_mode(self, mode: str):
        mapping = {
            "STABILIZE": 0, "ACRO": 1, "ALT_HOLD": 2, "AUTO": 3, "GUIDED": 4,
            "LOITER": 5, "RTL": 6, "CIRCLE": 7, "LAND": 9, "BRAKE": 17,
        }
        self.mode = mode
        self.custom_mode = mapping.get(mode, 3)

    # -- MAVLink message production ----------------------------------------
    def heartbeat(self, mode: str = None, armed: bool = None,
                  system: int = None) -> object:
        mode = mode or self.mode
        if mode != self.mode:
            self.set_mode(mode)
        if armed is not None:
            self.armed = armed
        return mav_heartbeat(self.custom_mode, self.armed,
                             system=system or self.system_id)

    def gps(self, lat=None, lon=None, alt=None, vx=None, vy=None, vz=None,
            system: int = 1) -> object:
        return mav_gps(
            self.lat if lat is None else lat,
            self.lon if lon is None else lon,
            self.alt if alt is None else alt,
            self.vx if vx is None else vx,
            self.vy if vy is None else vy,
            self.vz if vz is None else vz,
            self.heading,
            system=system or self.system_id)

    def sys_status(self, voltage_v: float = None) -> object:
        return mav_sys_status(voltage_v if voltage_v is not None else self.battery_v,
                              system=self.system_id)

    def attitude(self, pitch_deg: float = 3.0) -> object:
        return mav_attitude(0.0, pitch_deg, self.heading, system=self.system_id)

    def scaled_pressure(self, press_abs_hpa: float) -> object:
        return mav_scaled_pressure(press_abs_hpa, system=self.system_id)

    def mission_item(self, seq: int, lat: float, lon: float, alt: float) -> object:
        return mav_mission_item(seq, lat, lon, alt, system=self.system_id)

    def command_long(self, command: int, param1: float = 0.0) -> object:
        return mav_command_long(command, param1, system=self.system_id)


# Standard pressure altitude (m) -> hPa, for honest R009 baro baselines.
def pressure_for_alt(alt_m: float) -> float:
    return 1013.25 * (1.0 - alt_m / 44330.0) ** 5.255