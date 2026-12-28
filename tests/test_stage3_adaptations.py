"""Focused tests verifying lightweight adaptations from AeroShield-stage3-final."""

from __future__ import annotations

import math

from src.detectors.flight_state import FlightStateMachine
from src.detectors.level1.communication import CommunicationDetector
from src.detectors.level2.cyber_physical import CyberPhysicalDetector
from src.detectors.level3.mission import MissionDetector
from src.features.extractor import Normalizer
from src.models import UAVEvent, UAVState


def test_direction_scoped_r004_and_extractor():
    comm = CommunicationDetector({"known_system_ids": [1], "known_component_ids": [1, 200]})
    ext = Normalizer()

    # Vehicle baseline
    veh_hb = UAVEvent(timestamp=10.0, event_type="HEARTBEAT", flight_mode="AUTO", armed=True, system_id=1, component_id=1, direction="DOWNSTREAM")
    _, state = ext.normalize(veh_hb)
    assert comm.check(veh_hb, state) == []

    # Transport-proven UPSTREAM GCS heartbeat must NOT trigger R004 or overwrite vehicle mode/armed
    gcs_hb = UAVEvent(timestamp=10.5, event_type="HEARTBEAT", flight_mode="STABILIZE", armed=False, system_id=255, component_id=190, direction="UPSTREAM")
    _, state = ext.normalize(gcs_hb)
    assert state.flight_mode == "AUTO"
    assert state.armed is True
    assert [r for r in comm.check(gcs_hb, state) if r.rule_id == "R004"] == []

    # Unattributed/DOWNSTREAM rogue sysid MUST still trigger R004 (never exempted by sysid alone)
    rogue_hb = UAVEvent(timestamp=11.0, event_type="HEARTBEAT", flight_mode="AUTO", armed=True, system_id=99, component_id=190, direction="UNKNOWN")
    assert any(r.rule_id == "R004" for r in comm.check(rogue_hb, state))


def test_r006_uplink_authorization_and_security_boundary():
    det = MissionDetector()
    st = UAVState(armed=True)
    det.check(UAVEvent(timestamp=100.0, event_type="HEARTBEAT", flight_mode="AUTO", armed=True, system_id=1), st)

    # Transport-proven UPSTREAM GCS command (sysid=255) suppresses R006 for AUTO -> RTL
    det.check(UAVEvent(timestamp=100.5, event_type="COMMAND", command={"command": 176, "param2": 6}, system_id=255, direction="UPSTREAM"), st)
    res_auth = det.check(UAVEvent(timestamp=101.0, event_type="HEARTBEAT", flight_mode="RTL", armed=True, system_id=1, direction="DOWNSTREAM"), st)
    assert [r for r in res_auth if r.rule_id == "R006"] == []

    # Spoofed sysid=255 on UNKNOWN direction must NOT suppress R006
    det.reset()
    det.check(UAVEvent(timestamp=200.0, event_type="HEARTBEAT", flight_mode="AUTO", armed=True, system_id=1), st)
    det.check(UAVEvent(timestamp=200.5, event_type="COMMAND", command={"command": 176, "param2": 6}, system_id=255, direction="UNKNOWN"), st)
    res_spoof = det.check(UAVEvent(timestamp=201.0, event_type="HEARTBEAT", flight_mode="RTL", armed=True, system_id=1, direction="DOWNSTREAM"), st)
    assert any(r.rule_id == "R006" for r in res_spoof)

    # Rogue sysid=250 command fires high-confidence R006 immediately
    det.reset()
    det.check(UAVEvent(timestamp=300.0, event_type="HEARTBEAT", flight_mode="GUIDED", armed=True, system_id=1), st)
    det.check(UAVEvent(timestamp=300.5, event_type="COMMAND", command={"command": 176, "param2": 9}, system_id=250, direction="UPSTREAM"), st)
    res_rogue = det.check(UAVEvent(timestamp=301.0, event_type="HEARTBEAT", flight_mode="LAND", armed=True, system_id=1, direction="DOWNSTREAM"), st)
    assert any(r.rule_id == "R006" and r.confidence >= 0.95 for r in res_rogue)


def test_r009_flare_gating_and_rad_per_sec_preserved():
    det = CyberPhysicalDetector()
    st = UAVState(
        last_attitude={"pitch": 0.0, "roll": 0.0, "rollspeed": 1.6, "pitchspeed": 0.0, "yawspeed": 0.0},
        last_velocity={"vx": 15.0, "vy": 0.0, "vz": 0.0},
        last_position={"lat": 37.0, "lon": -115.0, "alt": 100.0},
        last_position_time=100.0,
    )
    # 1. rad/s IMU conversion fix preserved (1.6 rad/s = ~91.7 deg/s > 50 deg/s)
    ev_rad = UAVEvent(timestamp=100.5, event_type="ATTITUDE", system_id=1, raw_payload={"imu_rates_unit": "rad/s"})
    assert any(r.rule_id == "R009" and "IMU angular-rate" in r.description for r in det.check(ev_rad, st))

    # 2. Active deceleration flare (speed dropping 15 -> 13 -> 11 -> 9 m/s over 0.5s steps, a_long = -4 m/s^2) suppresses flat-tilt R009
    det.reset()
    st_flare = UAVState(last_attitude={"pitch": 0.0, "roll": 0.0})
    for idx, spd in enumerate((15.0, 13.0, 11.0, 9.0)):
        t = 200.0 + idx * 0.5
        st_flare.last_velocity = {"vx": spd, "vy": 0.0, "vz": 0.0}
        ev = UAVEvent(timestamp=t, event_type="GPS_POSITION", system_id=1, position={"lat": 37.0 + idx * 0.0001, "lon": -115.0, "alt": 100.0})
        res = det.check(ev, st_flare)
        assert [r for r in res if "GPS/IMU disagreement" in r.description] == []

    # 3. Check FSM relaxed ArduCopter transitions (ARMED -> MISSION, LANDING -> DISARMED)
    fsm = FlightStateMachine()
    assert fsm.transition("ARMED", 1.0) is True
    assert fsm.transition("MISSION", 2.0) is True
    assert fsm.transition("LANDING", 3.0) is True
    assert fsm.transition("DISARMED", 4.0) is True
