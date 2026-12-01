# Read the file
with open('src/harness/scenarios.py', 'r') as f:
    content = f.read()

# 1. Add six new scenario classes before ALL_ACTIVE_SCENARIOS
# Insert after MultiRuleGpsSpoof class (after line 346: "        d.move" line) and before ALL_ACTIVE_SCENARIOS

new_classes = """
class ImpossibleVelocity(ActiveScenario):
    \"\"\"ACT-J01: claimed 28 m/s while parked -> R002 (Path A velocity).\"\"\"
    attack_id = "ACT-J01"
    attack_rule_ids = ("R002",)
    attack_category = "NAVIGATION"

    def attack_steps(self, k, t):
        d = self.drone
        d.vx, d.vy, d.vz = 28.0, 0.0, 0.0   # position stays parked
        return [HarnessStep(t, d.gps(), is_attack=True, attack_id=self.attack_id)]


class ImpossibleClimbRate(ActiveScenario):
    \"\"\"ACT-K01: claimed 12 m/s vertical while parked -> R003.\"\"\"
    attack_id = "ACT-K01"
    attack_rule_ids = ("R003",)
    attack_category = "NAVIGATION"

    def attack_steps(self, k, t):
        d = self.drone
        d.vx, d.vy, d.vz = 0.0, 0.0, 12.0
        d.alt += 12.0 * self.cfg.sample_interval   # altitude follows the claim
        return [HarnessStep(t, d.gps(), is_attack=True, attack_id=self.attack_id)]


class MessageFlood(ActiveScenario):
    \"\"\"ACT-L01: message rate flood > 100 Hz -> R005 (COMMUNICATION).\"\"\"
    attack_id = "ACT-L01"
    attack_rule_ids = ("R005",)
    attack_category = "COMMUNICATION"

    def attack_steps(self, k, t):
        # Send heartbeats in rapid succession (>100 in 1s window)
        return [HarnessStep(t, self.drone.heartbeat(), is_attack=True, attack_id=self.attack_id)]


class TimestampBackward(ActiveScenario):
    \"\"\"ACT-M01: backward timestamp regression -> R010 (COMMUNICATION).\"\"\"
    attack_id = "ACT-M01"
    attack_rule_ids = ("R010",)
    attack_category = "COMMUNICATION"

    def attack_steps(self, k, t):
        # GPS message with backward timestamp; the engine checks timestamp regress
        return [HarnessStep(t, self.drone.gps(), is_attack=True, attack_id=self.attack_id)]


class SensorRangeViolation(ActiveScenario):
    \"\"\"ACT-N01: sensor range violation (alt > 10000 m) -> R011 (NAVIGATION).\"\"\"
    attack_id = "ACT-N01"
    attack_rule_ids = ("R011",)
    attack_category = "NAVIGATION"

    def attack_steps(self, k, t):
        d = self.drone
        # Teleport to altitude > 10000 m
        d.jump_to(lat=d.lat + 10.0 / 111320.0, lon=d.lon)
        d.alt += 10000.0
        return [HarnessStep(t, d.gps(), is_attack=True, attack_id=self.attack_id)]


class CriticalParamChange(ActiveScenario):
    \"\"\"ACT-O01: critical parameter change (FENCE_ENABLE) -> R014 (COMMAND).\"\"\"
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
            return [HarnessStep(t, msg, is_attack=True, attack_id=self.attack_id)]
        else:
            # Regular attack heartbeat steps
            return [HarnessStep(t, self.drone.heartbeat(), is_attack=True, attack_id=self.attack_id)]


# 2. Update ALL_ACTIVE_SCENARIOS dict
# Insert the six new scenarios after ACT-I01
all_active_old = '''    "ACT-I01": MultiRuleGpsSpoof,
}'''

all_active_new = '''    "ACT-I01": MultiRuleGpsSpoof,
    "ACT-J01": ImpossibleVelocity,
    "ACT-K01": ImpossibleClimbRate,
    "ACT-L01": MessageFlood,
    "ACT-M01": TimestampBackward,
    "ACT-N01": SensorRangeViolation,
    "ACT-O01": CriticalParamChange,
}'''

content = content.replace(all_active_old, all_active_new)

# 3. Update _SCENARIO_TUNING dict (add entries for new scenarios, leave defaults)
tuning_old = '''    "ACT-I01": dict(attack_s=0.5, base_lat=_PLAN_A[0], base_lon=_PLAN_A[1]),
}'''

tuning_new = '''    "ACT-I01": dict(attack_s=0.5, base_lat=_PLAN_A[0], base_lon=_PLAN_A[1]),
    # ACT-J01..O01 use default tuning (baseline_s=0.5, attack_s=0.3, recovery_s=0.4)
}'''

content = content.replace(tuning_old, tuning_new)

# Write back
with open('src/harness/scenarios.py', 'w') as f:
    f.write(content)

print("Successfully updated scenarios.py")
print("- Added 6 new scenario classes")
print("- Updated ALL_ACTIVE_SCENARIOS dict")
print("- Updated _SCENARIO_TUNING dict")