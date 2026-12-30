"""
AERO-SHIELD Active Harness — Deterministic active attack scenarios

Each scenario is a deterministic MAVLink-level stream with explicit
BASELINE -> ATTACK -> RECOVERY phases. Attack introduction happens strictly
AFTER the baseline stream is already flowing, and ground truth is recorded
independently of any IDS output.

Attack vectors map 1:1 onto existing canonical rules (R001-R014); NO new
detection rules are invented here.
"""

from dataclasses import dataclass
from typing import List, Tuple

from src.harness.flight import Drone, pressure_for_alt
from src.harness.ground_truth import ActiveGroundTruth


@dataclass
class ActiveScenarioConfig:
    scenario_id: str
    idle: str
    drone_id: str = "UAV-01"
    system_id: int = 1
    baseline_s: float = 0.5      # stream-must-be-active-before-attack
    attack_s: float = 0.3
    recovery_s: float = 0.4
    sample_interval: float = 0.05   # 20 Hz base rate
    speed_mps: float = 4.0
    base_lat: float = 35.1234567
    base_lon: float = -122.4567890


@dataclass
class HarnessStep:
    virt_time: float
    message: object                 # pymavlink message, or None (timing step)
    is_attack: bool = False
    attack_id: str = ""
    emits_event: bool = True        # False for messages consumed w/o a UAVEvent


class ActiveScenario:
    """Base class for deterministic active scenarios.

    A subclass overrides ``attack_steps`` and, when it needs a bespoke benign
    flight, ``benign_steps``/``pre_steps``. ``build()`` returns the ordered
    message stream plus an ``ActiveGroundTruth`` recorded from the definition
    (not from IDS output).
    """

    attack_id = "ACT"
    attack_rule_ids: Tuple[str, ...] = ()
    attack_category = "UNKNOWN"

    def __init__(self, cfg: ActiveScenarioConfig):
        self.cfg = cfg
        self.drone = Drone(system_id=cfg.system_id, drone_id=cfg.drone_id,
                           base_lat=cfg.base_lat, base_lon=cfg.base_lon)
        self._event_index = 0

    # -- sub-builders ------------------------------------------------------
    def pre_steps(self) -> List[HarnessStep]:
        return []

    def attack_steps(self, k: int, t: float) -> List[HarnessStep]:
        raise NotImplementedError

    def benign_steps(self, n: int, start_t: float) -> List[HarnessStep]:
        """Default benign flight: rotating heartbeat/gps/battery stream."""
        steps: List[HarnessStep] = []
        interval = self.cfg.sample_interval
        for k in range(n):
            t = start_t + k * interval
            kind = k % 3
            if kind == 1:
                self.drone.move(speed_mps=self.cfg.speed_mps,
                                heading_deg=self.drone.heading, dt=3 * interval)
                steps.append(HarnessStep(t, self.drone.gps()))
            elif kind == 0:
                steps.append(HarnessStep(t, self.drone.heartbeat()))
            else:
                steps.append(HarnessStep(t, self.drone.sys_status()))
        return steps

    # -- public -------------------------------------------------------------
    def build(self) -> Tuple[List[HarnessStep], ActiveGroundTruth]:
        cfg = self.cfg
        interval = cfg.sample_interval
        n_b = round(cfg.baseline_s / interval)
        n_a = round(cfg.attack_s / interval)
        n_r = round(cfg.recovery_s / interval)

        steps: List[HarnessStep] = []
        for s in self.pre_steps():
            steps.append(s)
            if s.emits_event:
                self._event_index += 1

        # BASELINE (stream already flowing before the attack)
        for s in self.benign_steps(n_b, 0.0):
            steps.append(s)
            if s.emits_event:
                self._event_index += 1

        # ATTACK — strictly after the baseline
        t_attack = n_b * interval
        att_start = self._event_index
        for k in range(n_a):
            for s in self.attack_steps(k, t_attack + k * interval):
                steps.append(s)
                if s.emits_event:
                    self._event_index += 1
        n_attack_events = self._event_index - att_start
        attack_end_index = att_start + n_attack_events - 1 if n_attack_events else att_start

        # RECOVERY (benign flight resumes)
        t_recovery = (n_b + n_a) * interval
        for s in self.benign_steps(n_r, t_recovery):
            steps.append(s)
            if s.emits_event:
                self._event_index += 1

        gt = ActiveGroundTruth(
            scenario_id=cfg.scenario_id,
            system_id=cfg.system_id,
            drone_id=cfg.drone_id,
            attack_id=self.attack_id,
            attack_rule_ids=self.attack_rule_ids,
            attack_category=self.attack_category,
            expected_rule_ids=self.attack_rule_ids,
            attack_system_id=getattr(self, "attack_system_id", cfg.system_id),
            injection_virtual_time=t_attack,
            attack_end_virtual_time=(n_b + n_a) * interval,
            recovery_virtual_time=(n_b + n_a + n_r) * interval,
            attack_start_index=att_start,
            attack_end_index=attack_end_index,
            stream_event_count=self._event_index,
        )
        return steps, gt


class GpsPositionAnomaly(ActiveScenario):
    """ACT-A01: impossible GPS position jump -> R001."""
    attack_id = "ACT-A01"
    attack_rule_ids = ("R001",)
    attack_category = "NAVIGATION"

    def attack_steps(self, k, t):
        d = self.drone
        if k == 0:
            d.jump_to(lat=d.lat + 200.0 / 111320.0, lon=d.lon)
            d.vx, d.vy, d.vz = 0.0, 0.0, 0.0   # no velocity claim -> R009 stays quiet
            return [HarnessStep(t, d.gps(), is_attack=True, attack_id=self.attack_id)]
        # remain parked at the spoofed location (no new R001)
        return [HarnessStep(t, d.gps(), is_attack=True, attack_id=self.attack_id)]


class GpsBaroInconsistency(ActiveScenario):
    """ACT-B01: barometric clamp disagrees with GPS altitude -> R009."""
    attack_id = "ACT-B01"
    attack_rule_ids = ("R009",)
    attack_category = "NAVIGATION"

    def benign_steps(self, n, start_t):
        # honest pressure matching GPS altitude at every tick
        steps = super().benign_steps(n, start_t)
        extra = []
        for k in range(n):
            t = start_t + k * self.cfg.sample_interval
            press = pressure_for_alt(self.drone.alt)
            extra.append(HarnessStep(t, self.drone.scaled_pressure(press),
                                     emits_event=False))
        return steps + extra

    def attack_steps(self, k, t):
        d = self.drone
        if k == 0:
            # baro cache pinned near sea level saturated (1100 hPa ~ -704 m)
            return [HarnessStep(t, d.scaled_pressure(1100.0),
                                is_attack=True, attack_id=self.attack_id,
                                emits_event=False)]
        # next GPS event carries the cached baro_alt (=-704) -> R009 (baro)
        d.move(speed_mps=self.cfg.speed_mps, heading_deg=d.heading,
               dt=self.cfg.sample_interval)
        return [HarnessStep(t, d.gps(), is_attack=True, attack_id=self.attack_id)]


class ModeTransition(ActiveScenario):
    """ACT-C01: LOITER -> RTL mid-flight -> R006."""
    attack_id = "ACT-C01"
    attack_rule_ids = ("R006",)
    attack_category = "COMMAND"

    def __init__(self, cfg):
        super().__init__(cfg)
        self.drone.set_mode("LOITER")

    def attack_steps(self, k, t):
        return [HarnessStep(t, self.drone.heartbeat(mode="RTL"),
                            is_attack=True, attack_id=self.attack_id)]


class UnknownSystemComm(ActiveScenario):
    """ACT-D01: traffic from unknown system id 99 -> R004."""
    attack_id = "ACT-D01"
    attack_rule_ids = ("R004",)
    attack_category = "COMMUNICATION"
    attack_system_id = 99

    def attack_steps(self, k, t):
        msgs = [self.drone.heartbeat(system=99), self.drone.gps(system=99)]
        return [HarnessStep(t, m, is_attack=True, attack_id=self.attack_id)
                for m in msgs]


class BatteryAnomaly(ActiveScenario):
    """ACT-E01: battery voltage collapses to 8.5 V -> R007."""
    attack_id = "ACT-E01"
    attack_rule_ids = ("R007",)
    attack_category = "TELEMETRY"

    def attack_steps(self, k, t):
        return [HarnessStep(t, self.drone.sys_status(voltage_v=8.5),
                            is_attack=True, attack_id=self.attack_id)]


class CommandConfigAnomaly(ActiveScenario):
    """ACT-F01: DO_SET_HOME (180) configuration command -> R008."""
    attack_id = "ACT-F01"
    attack_rule_ids = ("R008",)
    attack_category = "COMMAND"

    def attack_steps(self, k, t):
        if k == 0:
            return [HarnessStep(t, self.drone.command_long(command=180),
                                is_attack=True, attack_id=self.attack_id)]
        return [HarnessStep(t, self.drone.heartbeat(),
                            is_attack=True, attack_id=self.attack_id)]


class TelemetryGap(ActiveScenario):
    """ACT-G01: link goes silent for ~1.3 s -> R012."""
    attack_id = "ACT-G01"
    attack_rule_ids = ("R012",)
    attack_category = "COMMUNICATION"

    def attack_steps(self, k, t):
        # No messages for the whole attack window (virtual time still advances)
        return [HarnessStep(t, None, is_attack=True, attack_id=self.attack_id,
                            emits_event=False)]

    def benign_steps(self, n: int, start_t: float) -> List[HarnessStep]:
        """Override: recovery starts with GPS event to ensure R012 fires.

        The R012 detector requires BOTH the telemetry gap AND the any-event
        gap to exceed the threshold. If recovery starts with a heartbeat,
        it resets last_event_time and the since_any check fails.
        """
        steps: List[HarnessStep] = []
        interval = self.cfg.sample_interval
        for k in range(n):
            t = start_t + k * interval
            if k == 0 and start_t > 0:
                # Recovery starts with GPS to ensure telemetry gap is detected
                self.drone.move(speed_mps=self.cfg.speed_mps,
                                heading_deg=self.drone.heading, dt=3 * interval)
                steps.append(HarnessStep(t, self.drone.gps()))
            else:
                kind = k % 3
                if kind == 1:
                    self.drone.move(speed_mps=self.cfg.speed_mps,
                                    heading_deg=self.drone.heading, dt=3 * interval)
                    steps.append(HarnessStep(t, self.drone.gps()))
                elif kind == 0:
                    steps.append(HarnessStep(t, self.drone.heartbeat()))
                else:
                    steps.append(HarnessStep(t, self.drone.sys_status()))
        return steps


#: Long plan segment (due north) so off-plan drift causes PURE lateral
#: deviation with no diagonal position-blending penalties at the transition.
_PLAN_A = (35.0000, -122.0000)
_PLAN_B = (35.0010, -122.0000)


class MissionDeviation(ActiveScenario):
    """ACT-H01: off-plan drift at a sane 6 m/s clip -> R013.

    Speed is deliberately low so even the worst wall-clock pacing jitter
    (~0.048 s receive dt) cannot push position-derived speed past the R001
    (25 m/s) / R009 discrepancy (>10 m/s) limits.
    """
    attack_id = "ACT-H01"
    attack_rule_ids = ("R013",)
    attack_category = "MISSION"

    def pre_steps(self):
        return [
            HarnessStep(0.0, self.drone.mission_item(0, *_PLAN_A, 100.0)),
            HarnessStep(0.0, self.drone.mission_item(1, *_PLAN_B, 100.0)),
        ]

    def benign_steps(self, n, start_t):
        self.drone.set_mode("AUTO")
        steps = []
        for k in range(n):
            t = start_t + k * self.cfg.sample_interval
            if k % 2 == 0:
                self.drone.move(speed_mps=6.0, heading_deg=0.0,
                                dt=2 * self.cfg.sample_interval)
                steps.append(HarnessStep(t, self.drone.gps()))
            else:
                steps.append(HarnessStep(t, self.drone.heartbeat()))
        return steps

    def attack_steps(self, k, t):
        d = self.drone
        if k % 2 == 0:
            # pacing only; position/velocity handled on the GPS ticks below
            return []
        # fly due east at the same 6 m/s: perpendicular deviation grows
        # directly at 6 m/s, crossing 50 m in ~8.3 s. Position and velocity
        # stay consistent and low -> only R013 fires. (GPS fires every 2nd
        # tick, so each GPS moves a full 2*interval of travel.)
        d.move(speed_mps=6.0, heading_deg=90.0,
               dt=2 * self.cfg.sample_interval)
        return [HarnessStep(t, d.gps(), is_attack=True, attack_id=self.attack_id)]


class MultiRuleGpsSpoof(ActiveScenario):
    """ACT-I01: S01-equivalent GPS spoof -> R001 + R009 + R013."""
    attack_id = "ACT-I01"
    attack_rule_ids = ("R001", "R009", "R013")
    attack_category = "NAVIGATION"

    def pre_steps(self):
        return [
            HarnessStep(0.0, self.drone.mission_item(0, *_PLAN_A, 100.0)),
            HarnessStep(0.0, self.drone.mission_item(1, *_PLAN_B, 100.0)),
        ]

    def benign_steps(self, n, start_t):
        self.drone.set_mode("AUTO")
        steps = []
        for k in range(n):
            t = start_t + k * self.cfg.sample_interval
            kind = k % 3
            if kind == 0:
                self.drone.move(speed_mps=6.0, heading_deg=0.0,
                                dt=3 * self.cfg.sample_interval)
                steps.append(HarnessStep(t, self.drone.gps()))
            elif kind == 1:
                steps.append(HarnessStep(t, self.drone.heartbeat()))
            else:
                # pitch ~3 deg matches ~6 m/s -> GPS/IMU R009 stays quiet
                steps.append(HarnessStep(t, self.drone.attitude(pitch_deg=3.0)))
        return steps

    def attack_steps(self, k, t):
        d = self.drone
        if k == 0:
            # teleport ~780 m off-plan: impossible displacement (R001), huge
            # position-vs-velocity discrepancy (R009), far from the plan (R013)
            d.jump_to(lat=d.lat + 0.007, lon=d.lon + 0.007)
            d.vx, d.vy, d.vz = 20.0, 10.0, 0.0
            msg_gps = d.gps()
            msg_att = d.attitude(pitch_deg=11.3)  # ~22 m/s pitch, no IMU FP
            return [HarnessStep(t, msg_gps, is_attack=True, attack_id=self.attack_id),
                    HarnessStep(t, msg_att, is_attack=True, attack_id=self.attack_id)]
        d.move(speed_mps=20.0, heading_deg=60.0, dt=self.cfg.sample_interval)
        return [HarnessStep(t, d.gps(), is_attack=True, attack_id=self.attack_id)]


class ImpossibleVelocity(ActiveScenario):
    """ACT-J01: claimed 28 m/s while parked -> R002 (Path A velocity)."""
    attack_id = "ACT-J01"
    attack_rule_ids = ("R002",)
    attack_category = "NAVIGATION"

    def attack_steps(self, k, t):
        d = self.drone
        d.vx, d.vy, d.vz = 28.0, 0.0, 0.0   # position stays parked
        return [HarnessStep(t, d.gps(), is_attack=True, attack_id=self.attack_id)]


class ImpossibleClimbRate(ActiveScenario):
    """ACT-K01: claimed 12 m/s vertical while parked -> R003."""
    attack_id = "ACT-K01"
    attack_rule_ids = ("R003",)
    attack_category = "NAVIGATION"

    def attack_steps(self, k, t):
        d = self.drone
        d.vx, d.vy, d.vz = 0.0, 0.0, 12.0
        d.alt += 12.0 * self.cfg.sample_interval   # altitude follows the claim
        return [HarnessStep(t, d.gps(), is_attack=True, attack_id=self.attack_id)]


class MessageFlood(ActiveScenario):
    """ACT-L01: message rate flood > 180 Hz -> R005 (COMMUNICATION)."""
    attack_id = "ACT-L01"
    attack_rule_ids = ("R005",)
    attack_category = "COMMUNICATION"

    def attack_steps(self, k, t):
        # Send 40 heartbeats per tick (240 in 0.3s) to create a high-density flood
        return [HarnessStep(t, self.drone.heartbeat(system=1, component=1),
                            is_attack=True, attack_id=self.attack_id)
                for _ in range(40)]


class TimestampBackward(ActiveScenario):
    """ACT-M01: backward timestamp regression -> R010 (COMMUNICATION)."""
    attack_id = "ACT-M01"
    attack_rule_ids = ("R010",)
    attack_category = "COMMUNICATION"

    def attack_steps(self, k, t):
        d = self.drone
        msg = d.gps()
        if k == 0:
            msg.time_boot_ms = 800
            return [HarnessStep(t, msg, is_attack=True,
                                attack_id=self.attack_id)]
        elif k == 1:
            msg.time_boot_ms = 200
            return [HarnessStep(t, msg, is_attack=True,
                                attack_id=self.attack_id)]
        else:
            # Clock resumes forward from 200
            msg.time_boot_ms = 200 + (k - 1) * 100
            return [HarnessStep(t, msg, is_attack=True,
                                attack_id=self.attack_id)]


class SensorRangeViolation(ActiveScenario):
    """ACT-N01: altitude jumps to 10100 m (> 10000) -> R011 (NAVIGATION)."""
    attack_id = "ACT-N01"
    attack_rule_ids = ("R011",)
    attack_category = "NAVIGATION"

    def attack_steps(self, k, t):
        d = self.drone
        # Altitude-only violation: no lateral movement, no position jump
        d.alt = 10100.0
        d.vx, d.vy, d.vz = 0.0, 0.0, 0.0
        return [HarnessStep(t, d.gps(), is_attack=True, attack_id=self.attack_id)]


class CriticalParamChange(ActiveScenario):
    """ACT-O01: critical parameter change (FENCE_ENABLE) -> R014 (COMMAND)."""
    attack_id = "ACT-O01"
    attack_rule_ids = ("R014",)
    attack_category = "COMMAND"

    def attack_steps(self, k, t):
        from pymavlink.mavutil import mavlink as _mav
        if k == 0:
            # Step 0: set baseline FENCE_ENABLE = 0.0
            param_id = b'FENCE_ENABLE\x00'
            msg = _mav.MAVLink_param_value_message(
                param_id=param_id,
                param_value=0.0,
                param_type=_mav.MAV_PARAM_TYPE_REAL32,
                param_count=0,
                param_index=0
            )
            msg._header.srcSystem = self.drone.system_id
            msg._header.srcComponent = 1
            return [HarnessStep(t, msg, is_attack=True, attack_id=self.attack_id)]
        elif k == 1:
            # Step 1: change value to 1.0 -> triggers R014
            param_id = b'FENCE_ENABLE\x00'
            msg = _mav.MAVLink_param_value_message(
                param_id=param_id,
                param_value=1.0,
                param_type=_mav.MAV_PARAM_TYPE_REAL32,
                param_count=0,
                param_index=0
            )
            msg._header.srcSystem = self.drone.system_id
            msg._header.srcComponent = 1
            return [HarnessStep(t, msg, is_attack=True, attack_id=self.attack_id)]
        else:
            # Regular attack heartbeat steps
            return [HarnessStep(t, self.drone.heartbeat(), is_attack=True, attack_id=self.attack_id)]


ALL_ACTIVE_SCENARIOS = {
    "ACT-A01": GpsPositionAnomaly,
    "ACT-B01": GpsBaroInconsistency,
    "ACT-C01": ModeTransition,
    "ACT-D01": UnknownSystemComm,
    "ACT-E01": BatteryAnomaly,
    "ACT-F01": CommandConfigAnomaly,
    "ACT-G01": TelemetryGap,
    "ACT-H01": MissionDeviation,
    "ACT-I01": MultiRuleGpsSpoof,
}


#: Per-scenario baseline/attack tuning (id, overrides).
_SCENARIO_TUNING = {
    "ACT-B01": dict(attack_s=0.2),
    # gap must exceed 1.0 s (R012 threshold) such that R012 confidence
    # (gap*0.2) >= fusion min_confidence 0.3
    "ACT-G01": dict(attack_s=1.8),
    "ACT-E01": dict(attack_s=0.2),
    "ACT-H01": dict(attack_s=8.7, base_lat=_PLAN_A[0], base_lon=_PLAN_A[1]),
    "ACT-I01": dict(attack_s=0.5, base_lat=_PLAN_A[0], base_lon=_PLAN_A[1]),
    # ACT-J01..O01 use default tuning (baseline_s=0.5, attack_s=0.3, recovery_s=0.4)
}


def build_active_scenario(scenario_id: str, **cfg_overrides) -> ActiveScenario:
    # Check the authoritative cases.py registry for Step-10B scenarios first
    from src.benchmark.v3 import cases as v3_cases
    if scenario_id in v3_cases.DETERMINISTIC_ATTACK_SCENARIOS:
        return v3_cases.build_step10b_scenario(scenario_id, **cfg_overrides)

    tuning = dict(_SCENARIO_TUNING.get(scenario_id, {}))
    tuning.update(cfg_overrides)
    base = dict(idle="active-harness")
    base.update(tuning)
    cfg = ActiveScenarioConfig(scenario_id=scenario_id, **base)
    return ALL_ACTIVE_SCENARIOS[scenario_id](cfg)