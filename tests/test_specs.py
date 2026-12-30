"""
Tests for the authoritative R001-R014 detection specification (Step 1:
freeze/reconcile rule semantics).

These tests pin:
  * table completeness (exactly R001..R014, no extras)
  * field validity against the canonical vocabulary
  * canonical (Path A) threshold constants
  * legacy (Path B) equivalence for KEEP_PATH_A rules
  * the reconciliation disposition of every rule (all KEEP_PATH_A; R013
    KEEP_PATH_A_SUPERIOR; R009 merged from Path B in Step 2)
"""

import pytest

from src.detection import specs
from src.detection.rule_engine import RuleEngine
from src.detectors.level0.sanity import SanityDetector
from src.detectors.level1.communication import CommunicationDetector
from src.detectors.level2.cyber_physical import CyberPhysicalDetector
from src.detectors.level3.mission import MissionDetector


# ---------------------------------------------------------------------------
# 1. Table completeness
# ---------------------------------------------------------------------------

def test_registry_contains_exactly_r001_to_r014():
    assert list(specs.RULE_SPECS.keys()) == [f"R{i:03d}" for i in range(1, 15)]
    assert specs.RULES == tuple(f"R{i:03d}" for i in range(1, 15))


def test_no_unknown_rule_ids_in_registry():
    for rule_id in specs.RULE_SPECS:
        assert rule_id.startswith("R") and rule_id[1:].isdigit()


# ---------------------------------------------------------------------------
# 2. Field validity
# ---------------------------------------------------------------------------

def test_all_specs_have_valid_enumerations():
    for rule_id, spec in specs.RULE_SPECS.items():
        assert rule_id == spec.rule_id, "dict key must match rule_id"
        assert spec.category in specs.CATEGORIES, rule_id
        assert spec.severity in specs.SEVERITIES, rule_id
        assert spec.reconciliation in specs.RECONCILIATION_STATES, rule_id


def test_all_specs_have_required_fields_populated():
    for rule_id, spec in specs.RULE_SPECS.items():
        assert spec.name, rule_id
        assert spec.purpose, rule_id
        assert 0.0 < spec.base_confidence <= 1.0, rule_id
        assert spec.algorithm, rule_id
        assert spec.normal_condition, rule_id
        assert spec.trigger_condition, rule_id
        assert spec.expected_output, rule_id
        assert spec.canonical_impl, rule_id
        assert spec.legacy_impl, rule_id
        assert spec.trigger_event_types, rule_id
        assert spec.reason_codes, rule_id
        assert isinstance(spec.thresholds, dict), rule_id


def test_trigger_event_tokens_are_valid():
    valid = specs.EVENT_TYPE_VOCAB | {specs.TRIGGER_ANY, specs.TRIGGER_POSITION}
    for spec in specs.RULE_SPECS.values():
        for token in spec.trigger_event_types:
            assert token in valid, spec.rule_id


def test_reason_codes_are_unique_across_rules():
    seen = []
    for spec in specs.RULE_SPECS.values():
        for code in spec.reason_codes:
            assert code not in seen, f"duplicate reason code {code}"
            seen.append(code)
    assert len(seen) == sum(len(s.reason_codes) for s in specs.RULE_SPECS.values())


def test_reason_codes_non_empty_per_rule():
    for spec in specs.RULE_SPECS.values():
        assert len(spec.reason_codes) >= 1, spec.rule_id


# ---------------------------------------------------------------------------
# 3. Canonical (Path A) threshold constants
# ---------------------------------------------------------------------------

def test_r001_r002_r003_r007_r011_sanity_thresholds():
    sanity = SanityDetector()
    s = {}
    for rule_id in ("R001", "R002", "R003", "R007", "R011"):
        s[rule_id] = specs.get_rule_spec(rule_id)

    assert s["R001"].thresholds["max_position_speed"] == sanity.max_position_speed == 25.0
    assert s["R002"].thresholds["max_velocity"] == sanity.max_velocity == 25.0
    assert s["R003"].thresholds["max_climb_rate"] == sanity.max_climb_rate == 10.0
    assert s["R007"].thresholds["min_battery_voltage"] == sanity.min_battery_voltage == 10.0
    assert s["R007"].thresholds["max_battery_voltage"] == 16.0  # hardcoded upper bound
    assert s["R011"].thresholds["max_altitude"] == sanity.max_altitude == 10000.0


def test_r004_r005_r010_r012_communication_thresholds():
    comm = CommunicationDetector()
    r004 = specs.get_rule_spec("R004")
    r005 = specs.get_rule_spec("R005")
    r010 = specs.get_rule_spec("R010")
    r012 = specs.get_rule_spec("R012")

    assert comm.max_message_rate == r005.thresholds["max_message_rate"] == 180.0
    assert comm.telemetry_gap_threshold == r012.thresholds["telemetry_gap_threshold"] == 1.0
    assert comm.known_system_ids == {1}
    assert comm.known_component_ids == {1, 191, 200}
    assert r010.thresholds == {}
    # R004 has no numeric thresholds; semantically it is the membership check
    # against the two seeded known sets.
    assert 1.0 == r004.thresholds["known_system_ids"] == 1.0


def test_r012_heartbeat_does_not_trigger_telemetry_gap():
    """R012 must not treat HEARTBEAT as a telemetry event.

    SITL sends only HEARTBEAT at ~1Hz. Normal jitter causes intervals
    slightly > 1.0s, which would falsely trigger R012 if HEARTBEAT were
    included. HEARTBEAT is a control/keep-alive message, not telemetry.
    """
    from src.models import UAVEvent, UAVState

    comm = CommunicationDetector()
    state = UAVState()

    # Simulate SITL sending only heartbeats at ~1Hz with jitter
    base_time = 1000.0
    for i in range(10):
        # Alternate between 0.997s and 1.003s intervals (normal jitter)
        dt = 0.997 if i % 2 == 0 else 1.003
        event = UAVEvent(
            timestamp=base_time + i * dt,
            event_type="HEARTBEAT",
            system_id=1,
            component_id=1,
            flight_mode="STABILIZE",
            armed=False,
        )
        results = comm.check(event, state)
        r012_results = [r for r in results if r.rule_id == "R012"]
        assert len(r012_results) == 0, (
            f"R012 should not trigger on HEARTBEAT (gap={dt:.3f}s, "
            f"threshold={comm.telemetry_gap_threshold}s)"
        )


def test_r012_gps_position_gap_still_triggers():
    """R012 must still trigger on GPS_POSITION telemetry gaps."""
    from src.models import UAVEvent, UAVState

    comm = CommunicationDetector()
    state = UAVState()

    # First GPS event seeds the baseline
    event1 = UAVEvent(
        timestamp=1000.0,
        event_type="GPS_POSITION",
        position={"lat": 12.9716, "lon": 77.5946, "alt": 100.0},
        system_id=1,
        component_id=1,
    )
    comm.check(event1, state)

    # Second GPS event after 5s gap (exceeds 1.0s threshold)
    event2 = UAVEvent(
        timestamp=1005.0,
        event_type="GPS_POSITION",
        position={"lat": 12.9716, "lon": 77.5946, "alt": 100.0},
        system_id=1,
        component_id=1,
    )
    results = comm.check(event2, state)
    r012_results = [r for r in results if r.rule_id == "R012"]
    assert len(r012_results) == 1, "R012 must trigger on GPS_POSITION gap > 1.0s"


def test_r012_triggers_when_attitude_wakes_link_before_gps_position():
    """Real ArduPilot/mavlink-routerd bursts send ATTITUDE ~50ms before GPS after a blackout."""
    from src.detectors.level1.communication import CommunicationDetector
    from src.models import UAVEvent, UAVState

    comm = CommunicationDetector()
    state = UAVState()
    events = [
        UAVEvent(timestamp=1.0, event_type="GPS_POSITION", system_id=1, component_id=1,
                 position={"lat": 37.24, "lon": -115.80, "alt": 140.0}),
        # 2.5s total silence, woken by ATTITUDE 60ms before GLOBAL_POSITION_INT
        UAVEvent(timestamp=3.50, event_type="ATTITUDE", system_id=1, component_id=1,
                 attitude={"roll": 0.0, "pitch": 0.0, "yaw": 0.0}),
        UAVEvent(timestamp=3.56, event_type="GPS_POSITION", system_id=1, component_id=1,
                 position={"lat": 37.24, "lon": -115.80, "alt": 140.0}),
        # Normal 0.4s follow-up must NOT re-trigger R012
        UAVEvent(timestamp=3.96, event_type="GPS_POSITION", system_id=1, component_id=1,
                 position={"lat": 37.24, "lon": -115.80, "alt": 140.0}),
    ]
    r012_hits = []
    for ev in events:
        r012_hits.extend([r for r in comm.check(ev, state) if r.rule_id == "R012"])
    assert len(r012_hits) == 1, f"expected exactly 1 R012 alert, got {len(r012_hits)}"


def test_tshark_epoch_ts_parses_wireshark4_iso_nanoseconds():
    """Wireshark 4.x emits frame_frame_time_epoch as ISO-8601 ns string, not float."""
    from src.ingestion.tshark_stream import _parse_epoch_ts

    ts_iso = _parse_epoch_ts("2023-11-14T22:13:20.123456000Z")
    ts_flt = _parse_epoch_ts("1700000000.123456")
    assert abs(ts_iso - 1700000000.123456) < 1e-5
    assert abs(ts_flt - 1700000000.123456) < 1e-5


def test_r009_l2_thresholds():
    cp = CyberPhysicalDetector()
    r009 = specs.get_rule_spec("R009")
    assert cp.gps_imu_threshold == r009.thresholds["gps_imu_threshold"] == 5.0
    assert cp.gps_velocity_threshold == r009.thresholds["gps_velocity_threshold"] == 10.0
    assert cp.min_gps_fix == r011_thresholds("min_gps_fix") == 3.0
    assert cp.min_gps_satellites == r011_thresholds("min_gps_satellites") == 6.0
    assert r009.thresholds["guard_position_speed"] == 5.0
    assert cp.baro_alt_threshold == r009.thresholds["baro_alt_threshold"] == 300.0
    assert cp.imu_magnitude_threshold == r009.thresholds["imu_magnitude_threshold"] == 80.0
    assert cp.velocity_magnitude_threshold == r009.thresholds["velocity_magnitude_threshold"] == 30.0
    assert cp.max_cyber_physical_age == r009.thresholds["max_cyber_physical_age"] == 5.0


def r011_thresholds(key):
    return specs.get_rule_spec("R011").thresholds[key]


def test_r006_r008_r013_r014_l3_constants():
    mission = MissionDetector()
    r003 = specs.get_rule_spec("R003")
    r006 = specs.get_rule_spec("R006")
    r008 = specs.get_rule_spec("R008")
    r013 = specs.get_rule_spec("R013")
    r014 = specs.get_rule_spec("R014")

    assert mission.r013_threshold == r013.thresholds["deviation_threshold"] == 50.0
    assert r013.thresholds["episode_close_s"] == 3.0
    assert set(r008.thresholds) == set(specs.CONFIG_COMMAND_SET)
    assert set(r014.thresholds) == specs.CRITICAL_PARAMS == mission.CRITICAL_PARAMS
    assert r006.thresholds["max_rapid_mode_changes"] == 3.0
    # Phase-based R002 override in L3 cannot loosen the absolute 25 m/s cap.
    assert r003.severity == "HIGH"


# ---------------------------------------------------------------------------
# 4. Legacy (Path B) equivalence for KEEP_PATH_A rules
# ---------------------------------------------------------------------------

def test_rules_registered_in_path_b_match_spec_metadata():
    """Every R001-R014 rule registered by Path B must agree on id, severity
    and category with the canonical spec (they are the same rule)."""
    engine = RuleEngine()
    registered = {r.rule_id: r for r in engine.get_rules()}
    assert set(registered) == set(specs.RULE_SPECS)

    for rule_id, rule in registered.items():
        spec = specs.get_rule_spec(rule_id)
        assert rule.name == spec.name, rule_id
        assert rule.severity == spec.severity, rule_id
        assert rule.category == spec.category, rule_id


def test_legacy_constants_equivalent_for_keep_path_a():
    """For KEEP_PATH_A rules the static Path B thresholds equal the canonical
    specification thresholds."""
    assert RuleEngine.MAX_SPEED == specs.get_rule_spec("R001").thresholds["max_position_speed"] == 25.0
    assert RuleEngine.MAX_SPEED == specs.get_rule_spec("R002").thresholds["max_velocity"] == 25.0
    assert RuleEngine.MAX_CLIMB_RATE == specs.get_rule_spec("R003").thresholds["max_climb_rate"] == 10.0
    assert RuleEngine.MAX_ALTITUDE_RATE == specs.get_rule_spec("R003").thresholds["max_climb_rate"] == 10.0
    assert specs.get_rule_spec("R007").thresholds["max_battery_voltage"] == 16.0
    assert len(specs.CONFIG_COMMAND_SET) == len(specs.get_rule_spec("R008").thresholds)


# ---------------------------------------------------------------------------
# 5. Reconciliation dispositions pinned
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("identical", [
    "R001", "R002", "R003", "R004", "R005", "R006", "R007", "R008", "R009",
    "R011", "R012", "R014",
])
def test_keep_path_a_rules(identical):
    assert specs.get_rule_spec(identical).reconciliation == specs.KEEP_PATH_A


def test_reconciliation_dispositions_pinned():
    assert specs.get_rule_spec("R009").reconciliation == specs.KEEP_PATH_A
    assert specs.get_rule_spec("R013").reconciliation == specs.KEEP_PATH_A_SUPERIOR

    known_keep = {r for r, spec in specs.RULE_SPECS.items()
                  if spec.reconciliation == specs.KEEP_PATH_A}
    assert known_keep == {"R001", "R002", "R003", "R004", "R005", "R006",
                          "R007", "R008", "R009", "R010", "R011", "R012", "R014"}
    assert specs.get_rule_spec("R009").reconciliation == specs.KEEP_PATH_A
    assert specs.get_rule_spec("R013").reconciliation == specs.KEEP_PATH_A_SUPERIOR


def test_divergent_rules_document_their_differences():
    for rule_id in ("R004", "R006", "R007", "R009", "R011", "R012", "R013"):
        spec = specs.get_rule_spec(rule_id)
        assert spec.divergence_note, f"{rule_id} must document its divergence"
    # Fully equivalent rules may keep an empty divergence note.
    for rule_id in ("R001", "R002", "R003", "R005", "R008", "R010", "R014"):
        assert len(specs.get_rule_spec(rule_id).divergence_note) > 0, rule_id


# ---------------------------------------------------------------------------
# 6. Vocabulary coverage
# ---------------------------------------------------------------------------

def test_event_vocabulary_covers_normalizer_and_scenario_types():
    needed = {
        "GPS_POSITION", "GPS_QUALITY", "GLOBAL_POSITION", "ATTITUDE", "BATTERY",
        "VFR_HUD", "HEARTBEAT", "MISSION_STATE", "MISSION_ITEM", "PARAM_VALUE",
        "COMMAND", "COMMAND_ACK", "STATUSTEXT", "MISSION", "SYSTEM_STATUS",
        "UNKNOWN",
    }
    assert needed <= specs.EVENT_TYPE_VOCAB


def test_get_rule_spec_helpers():
    assert specs.get_rule_spec("R001").rule_id == "R001"
    assert specs.reason_codes_for("R009") == ("GPS_VEL_DISC", "GPS_BARO_DISC", "IMU_ACCEL_DISC")
    with pytest.raises(KeyError):
        specs.get_rule_spec("R099")
    with pytest.raises(KeyError):
        specs.reason_codes_for("NOPE")