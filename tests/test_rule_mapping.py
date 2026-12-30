"""
Step 4: authoritative R001-R014 rule / category / severity / spec mapping.

Pins the single-source-of-truth registry in src.detection.specs and its
consistency with:
  * config/default.yaml runtime values
  * canonical detector runtime values
  * the canonical event-type and reason-code vocabularies
  * detector output metadata (rule_id / category)
No second rule registry is introduced.
"""

import pytest

from src.config import config
from src.detection import specs
from src.detection.specs import (
    REASON_CODE_VOCAB,
    rule_level,
    validate_spec_registry,
    get_rule_spec,
)
from src.detectors.level0.sanity import SanityDetector
from src.detectors.level1.communication import CommunicationDetector
from src.detectors.level2.cyber_physical import CyberPhysicalDetector
from src.detectors.level3.mission import MissionDetector


# ---------------------------------------------------------------------------
# Registry structure
# ---------------------------------------------------------------------------

def test_registry_has_exactly_r001_r014_and_no_duplicates():
    assert list(specs.RULE_SPECS.keys()) == [f"R{i:03d}" for i in range(1, 15)]
    assert len(specs.RULE_SPECS) == 14


def test_validated_registry_has_no_violations():
    assert validate_spec_registry() == []


def test_levels_match_canonical_placement():
    expected_levels = {
        "R001": 0, "R002": 0, "R003": 0, "R004": 1, "R005": 1,
        "R006": 3, "R007": 0, "R008": 3, "R009": 2, "R010": 1,
        "R011": 0, "R012": 1, "R013": 3, "R014": 3,
    }
    for rule_id, level in expected_levels.items():
        assert get_rule_spec(rule_id).level == level
        assert rule_level(rule_id) == level
    # R011 is split across L0 (altitude) and L2 (fix/satellites).
    assert get_rule_spec("R011").levels == (0, 2)


def test_canonical_impl_anchor_matches_level():
    for rule_id in specs.RULES:
        spec = get_rule_spec(rule_id)
        anchors = spec.canonical_impl.split(";")
        anchored_levels = {a.strip().split(".")[2] for a in anchors
                           if a.strip().split(".", 2)[:2] == ["src", "detectors"]}
        primary = f"level{spec.level}"
        assert primary in anchored_levels, f"{rule_id}: {spec.canonical_impl}"
        if spec.levels:
            for extra in spec.levels:
                assert f"level{extra}" in anchored_levels, f"{rule_id} extra level"


def test_no_second_rule_registry_introduced():
    # Detectors do not define their own threshold dictionaries for shared keys;
    # the vocabularies used at runtime are the registry exports.
    assert MissionDetector.CRITICAL_PARAMS == specs.CRITICAL_PARAMS
    assert specs.CONFIG_COMMAND_SET == specs.get_rule_spec("R008").thresholds.keys()
    assert not hasattr(MissionDetector, "CONFIG_COMMAND_SET")


# ---------------------------------------------------------------------------
# Category / severity / event-type / reason-code vocabulary
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("rule_id", specs.RULES)
def test_category_and_severity_valid(rule_id):
    spec = get_rule_spec(rule_id)
    assert spec.category in specs.CATEGORIES
    assert spec.severity in specs.SEVERITIES


def test_trigger_event_types_all_valid():
    valid = set(specs.EVENT_TYPE_VOCAB) | {specs.TRIGGER_ANY, specs.TRIGGER_POSITION}
    for rule_id in specs.RULES:
        for token in get_rule_spec(rule_id).trigger_event_types:
            assert token in valid, f"{rule_id} uses {token!r}"


def test_concrete_event_type_tokens_exist_in_vocab():
    assert "GPS_POSITION" in specs.EVENT_TYPE_VOCAB
    assert "GLOBAL_POSITION" in specs.EVENT_TYPE_VOCAB
    assert "HEARTBEAT" in specs.EVENT_TYPE_VOCAB
    assert "BATTERY" in specs.EVENT_TYPE_VOCAB
    assert "PARAM_VALUE" in specs.EVENT_TYPE_VOCAB
    assert "MISSION_ITEM" in specs.EVENT_TYPE_VOCAB
    assert "COMMAND" in specs.EVENT_TYPE_VOCAB


def test_r012_uses_only_path_a_telemetry_tokens():
    # Path A watches GPS_POSITION/BATTERY (HEARTBEAT is control, not telemetry).
    assert get_rule_spec("R012").trigger_event_types == ("GPS_POSITION", "BATTERY")


def test_reason_codes_unique_and_in_vocabulary():
    seen = {}
    for rule_id in specs.RULES:
        for code in get_rule_spec(rule_id).reason_codes:
            assert code in REASON_CODE_VOCAB
            assert code not in seen, f"{code} duplicated by {seen[code]} and {rule_id}"
            seen[code] = rule_id
    assert len(seen) == len(REASON_CODE_VOCAB)


def test_r009_reason_code_spellings_are_canonical():
    assert get_rule_spec("R009").reason_codes == \
        ("GPS_VEL_DISC", "GPS_BARO_DISC", "IMU_ACCEL_DISC")
    for code in ("GPS_VEL_DISC", "GPS_BARO_DISC", "IMU_ACCEL_DISC"):
        assert code in REASON_CODE_VOCAB


def test_r009_five_sub_check_metadata_pinned():
    spec = get_rule_spec("R009")
    assert spec.level == 2
    # Five distinct sub-checks: attitude, velocity-discrepancy, baro, imu-rate,
    # velocity-magnitude - each with its own threshold.
    assert set(spec.thresholds) == {
        "gps_imu_threshold", "guard_position_speed", "gps_velocity_threshold",
        "min_velocity_speed", "baro_alt_threshold", "imu_magnitude_threshold",
        "velocity_magnitude_threshold", "max_cyber_physical_age",
    }
    for key, value in {
        "gps_imu_threshold": 5.0,
        "guard_position_speed": 5.0,
        "gps_velocity_threshold": 10.0,
        "min_velocity_speed": 1.0,
        "baro_alt_threshold": 300.0,
        "imu_magnitude_threshold": 80.0,
        "velocity_magnitude_threshold": 30.0,
        "max_cyber_physical_age": 5.0,
    }.items():
        assert spec.thresholds[key] == value, key


# ---------------------------------------------------------------------------
# Config / runtime threshold consistency
# ---------------------------------------------------------------------------

# (level section, config key, rule that owns the key in the spec)
CONFIG_KEYS = {
    "level0": {
        "max_position_speed": "R001",
        "max_velocity": "R002",
        "max_climb_rate": "R003",
        "min_battery_voltage": "R007",   # R007 also has hardcoded upper bound
        "max_altitude": "R011",
    },
    "level1": {
        "max_message_rate": "R005",
        "telemetry_gap_threshold": "R012",
    },
    "level2": {
        "gps_imu_threshold": "R009",
        "gps_velocity_threshold": "R009",
        "min_gps_satellites": "R011",
        "min_gps_fix": "R011",
        "baro_alt_threshold": "R009",
        "imu_magnitude_threshold": "R009",
        "velocity_magnitude_threshold": "R009",
        "max_cyber_physical_age": "R009",
    },
}


@pytest.mark.parametrize("level_section,key,rule_id", [
    (section, key, rule)
    for section, mapping in CONFIG_KEYS.items()
    for key, rule in mapping.items()
])
def test_config_matches_spec_threshold(level_section, key, rule_id):
    section = config.detection[level_section]
    assert key in section, f"{level_section}.{key} must exist in config"
    assert float(section[key]) == float(get_rule_spec(rule_id).thresholds[key]), \
        f"{key} config != spec for {rule_id}"


def test_documented_detector_specific_thresholds_not_normalized():
    """Thresholds intentionally hardcoded in code (not config knobs) are
    pinned so they cannot drift; they are NOT silently moved to config."""
    documented = {
        ("level0", "max_battery_voltage"): 16.0,        # R007 upper bound, sanity.py
        ("level2", "guard_position_speed"): 5.0,        # R009 sub-check (a) gate
        ("level2", "min_velocity_speed"): 1.0,          # R009 sub-check (b) gate
        ("level3", "max_rapid_mode_changes"): 3.0,      # R006 rapid-change litmus
        ("level3", "deviation_threshold"): 50.0,        # R013 (MissionDetector default)
        ("level3", "episode_close_s"): 3.0,             # R013 episode close
    }
    for (section, key), value in documented.items():
        assert key not in config.detection[section], \
            f"{key} must remain detective-specific (not in config)"


def test_detector_runtime_values_match_spec():
    cfg = config.detection
    d0 = SanityDetector(cfg["level0"])
    d1 = CommunicationDetector(cfg["level1"])
    d2 = CyberPhysicalDetector(cfg["level2"])
    d3 = MissionDetector(cfg["level3"])

    assert d0.max_position_speed == get_rule_spec("R001").thresholds["max_position_speed"]
    assert d0.max_velocity == get_rule_spec("R002").thresholds["max_velocity"]
    assert d0.max_climb_rate == get_rule_spec("R003").thresholds["max_climb_rate"]
    assert d0.min_battery_voltage == get_rule_spec("R007").thresholds["min_battery_voltage"]
    assert d0.max_altitude == get_rule_spec("R011").thresholds["max_altitude"]

    assert d1.max_message_rate == get_rule_spec("R005").thresholds["max_message_rate"]
    assert d1.telemetry_gap_threshold == get_rule_spec("R012").thresholds["telemetry_gap_threshold"]

    r009 = get_rule_spec("R009").thresholds
    assert d2.gps_imu_threshold == r009["gps_imu_threshold"]
    assert d2.gps_velocity_threshold == r009["gps_velocity_threshold"]
    assert d2.baro_alt_threshold == r009["baro_alt_threshold"]
    assert d2.imu_magnitude_threshold == r009["imu_magnitude_threshold"]
    assert d2.velocity_magnitude_threshold == r009["velocity_magnitude_threshold"]
    assert d2.max_cyber_physical_age == r009["max_cyber_physical_age"]
    assert d2.min_gps_fix == get_rule_spec("R011").thresholds["min_gps_fix"]
    assert d2.min_gps_satellites == get_rule_spec("R011").thresholds["min_gps_satellites"]

    assert d3.r013_threshold == get_rule_spec("R013").thresholds["deviation_threshold"]


def test_known_ids_config_matches_spec_and_detector():
    cfg = config.detection
    d1 = CommunicationDetector(cfg["level1"])
    assert set(cfg["level1"]["known_system_ids"]) == {1}
    assert set(cfg["level1"]["known_component_ids"]) == {1, 191, 200}
    assert d1.known_system_ids == {1}
    assert d1.known_component_ids == {1, 191, 200}


# ---------------------------------------------------------------------------
# Detector output metadata is consistent with RuleSpec
# ---------------------------------------------------------------------------

def _engine_detections(events):
    from src.engine import IDSEngine
    from src.models import UAVEvent

    ids = IDSEngine()
    ids.throttle_disabled = True
    seen = []
    ids.on_detection = seen.append
    for event in events:
        ids.process_event(event)
    return seen


def _ev(game, **kwargs):
    from src.models import UAVEvent

    base = dict(event_type=game, timestamp=1000.0, system_id=1, component_id=1,
                flight_mode="AUTO")
    base.update(kwargs)
    return UAVEvent(**base)


def test_r001_r011_category_matches_spec():
    seen = _engine_detections([
        _ev("GPS_POSITION", timestamp=1000.0, position={"lat": 0.0, "lon": 0.0, "alt": 0.0}),
        _ev("GPS_POSITION", timestamp=1001.0, position={"lat": 1.0, "lon": 0.0, "alt": 0.0}),
        _ev("GPS_POSITION", timestamp=1002.0, position={"lat": 1.0, "lon": 0.0, "alt": 20000.0}),
    ])
    for rule_id in ("R001", "R011"):
        detections = [d for d in seen if d.rule_id == rule_id]
        assert detections, rule_id
        assert all(d.category == get_rule_spec(rule_id).category for d in detections)


def test_r004_category_matches_spec():
    seen = _engine_detections([_ev("HEARTBEAT", system_id=99)])
    detections = [d for d in seen if d.rule_id == "R004"]
    assert detections
    assert all(d.category == get_rule_spec("R004").category for d in detections)


def test_r006_category_matches_spec():
    seen = _engine_detections([
        _ev("HEARTBEAT", timestamp=1000.0, flight_mode="AUTO"),
        _ev("HEARTBEAT", timestamp=1001.0, flight_mode="RTL"),
    ])
    detections = [d for d in seen if d.rule_id == "R006"]
    assert detections
    assert all(d.category == get_rule_spec("R006").category for d in detections)


def test_r007_category_matches_spec():
    seen = _engine_detections([_ev("BATTERY", battery={"voltage": 8.0})])
    detections = [d for d in seen if d.rule_id == "R007"]
    assert detections
    assert all(d.category == get_rule_spec("R007").category for d in detections)


def test_r008_category_matches_spec_consuming_registry_set():
    seen = _engine_detections([_ev("COMMAND", command={"command": 178})])
    detections = [d for d in seen if d.rule_id == "R008"]
    assert detections
    assert all(d.category == get_rule_spec("R008").category for d in detections)


def test_r014_category_matches_spec_consuming_registry_set():
    seen = _engine_detections([
        _ev("PARAM_VALUE", raw_payload={"param_name": "FENCE_ENABLE", "param_value": 1}),
        _ev("PARAM_VALUE", raw_payload={"param_name": "FENCE_ENABLE", "param_value": 0},
            timestamp=1001.0),
    ])
    detections = [d for d in seen if d.rule_id == "R014"]
    assert detections
    assert all(d.category == get_rule_spec("R014").category for d in detections)
    assert any(d.evidence.get("param_name") == "FENCE_ENABLE" for d in detections)