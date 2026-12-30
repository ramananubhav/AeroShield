"""
Tests for the Step 2 merge of Path B R009 sub-checks into the canonical
Level 2 CyberPhysicalDetector:
  * GPS-alt vs baro-alt disagreement (reason GPS_BARO_DISC)
  * IMU angular-rate magnitude (reason IMU_ACCEL_DISC)
  * velocity magnitude (reason GPS_VEL_DISC)

All sub-checks are data-presence/freshness guarded, so the S00-S11 benchmark
outcome must remain unchanged (regression gate: TP=13, TN=1, FP=0, FN=0).
"""

import time

from src.models import UAVEvent, UAVState
from src.detectors.level2.cyber_physical import CyberPhysicalDetector


def make_event(timestamp=1000.0, alt=None, baro_alt=None, event_type="GPS_POSITION"):
    position = None
    if alt is not None:
        position = {"lat": 1.0, "lon": 1.0, "alt": alt}
    raw_payload = None
    if baro_alt is not None:
        raw_payload = {"baro_alt": baro_alt}
    return UAVEvent(timestamp=timestamp, event_type=event_type,
                    position=position, raw_payload=raw_payload)


def make_state(**kwargs):
    state = UAVState()
    for key, value in kwargs.items():
        setattr(state, key, value)
    return state


def r009_results(detector, event, state):
    return [r for r in detector.check(event, state) if r.rule_id == "R009"]


POSITION = {"lat": 1.0, "lon": 1.0, "alt": 100.0}


# ---------------------------------------------------------------------------
# (c) GPS-alt vs baro-alt disagreement
# ---------------------------------------------------------------------------

def test_baro_fires_on_large_disagreement():
    detector = CyberPhysicalDetector()
    results = r009_results(detector, make_event(alt=100.0, baro_alt=700.0), make_state())
    assert len(results) == 1
    result = results[0]
    assert result.evidence["reason_code"] == "GPS_BARO_DISC"
    assert result.confidence == 0.70
    assert result.evidence["difference"] == 600.0


def test_baro_silent_when_disagreement_is_small():
    detector = CyberPhysicalDetector()
    results = r009_results(detector, make_event(alt=100.0, baro_alt=110.0), make_state())
    assert results == []


def test_baro_silent_without_baro_altitude():
    detector = CyberPhysicalDetector()
    results = r009_results(detector, make_event(alt=100.0, baro_alt=None), make_state())
    assert results == []


def test_baro_silent_without_position_altitude():
    detector = CyberPhysicalDetector()
    event = UAVEvent(timestamp=1000.0, event_type="GPS_POSITION",
                     position={"lat": 1.0, "lon": 1.0},
                     raw_payload={"baro_alt": 700.0})
    results = r009_results(detector, event, make_state())
    assert results == []


# ---------------------------------------------------------------------------
# (d) IMU angular-rate magnitude
# ---------------------------------------------------------------------------

def test_imu_fires_on_high_rate_magnitude():
    detector = CyberPhysicalDetector()
    event = make_event(timestamp=1000.5, alt=100.0)
    state = make_state(
        last_position=POSITION,
        last_position_time=1000.0,
        last_attitude={"rollspeed": 70.0, "pitchspeed": 50.0, "yawspeed": 30.0},
    )
    results = r009_results(detector, event, state)
    assert len(results) == 1
    result = results[0]
    assert result.evidence["reason_code"] == "IMU_ACCEL_DISC"
    assert result.confidence == 0.85
    assert result.evidence["imu_magnitude"] > 80.0


def test_imu_silent_when_rates_are_normal():
    detector = CyberPhysicalDetector()
    event = make_event(timestamp=1000.5, alt=100.0)
    state = make_state(
        last_position=POSITION,
        last_position_time=1000.0,
        last_attitude={"rollspeed": 40.0, "pitchspeed": 30.0, "yawspeed": 20.0},
    )
    assert r009_results(detector, event, state) == []


def test_imu_silent_without_attitude():
    detector = CyberPhysicalDetector()
    event = make_event(timestamp=1000.5, alt=100.0)
    state = make_state(last_position=POSITION, last_position_time=1000.0)
    assert r009_results(detector, event, state) == []


def test_imu_silent_without_position():
    detector = CyberPhysicalDetector()
    event = make_event(timestamp=1000.5, alt=100.0)
    state = make_state(last_attitude={"rollspeed": 60.0, "pitchspeed": 0.0, "yawspeed": 0.0})
    assert r009_results(detector, event, state) == []


def test_imu_silent_when_gps_is_stale():
    detector = CyberPhysicalDetector()
    event = make_event(timestamp=1006.0, alt=100.0)
    state = make_state(
        last_position=POSITION,
        last_position_time=1000.0,
        last_attitude={"rollspeed": 60.0, "pitchspeed": 0.0, "yawspeed": 0.0},
    )
    assert r009_results(detector, event, state) == []


# ---------------------------------------------------------------------------
# (e) velocity magnitude
# ---------------------------------------------------------------------------

def test_velocity_fires_on_high_magnitude():
    detector = CyberPhysicalDetector()
    event = make_event(timestamp=1000.5, alt=100.0)
    state = make_state(
        last_position=POSITION,
        last_position_time=1000.0,
        last_velocity={"vx": 34.0, "vy": 0.0, "vz": 0.0},
    )
    results = r009_results(detector, event, state)
    assert len(results) == 1
    result = results[0]
    assert result.evidence["reason_code"] == "GPS_VEL_DISC"
    assert result.confidence == 0.80
    assert result.evidence["speed_total"] == 34.0


def test_velocity_silent_within_threshold():
    detector = CyberPhysicalDetector()
    event = make_event(timestamp=1000.5, alt=100.0)
    state = make_state(
        last_position=POSITION,
        last_position_time=1000.0,
        last_velocity={"vx": 20.0, "vy": 0.0, "vz": 0.0},
    )
    assert r009_results(detector, event, state) == []


def test_velocity_silent_without_velocity_data():
    detector = CyberPhysicalDetector()
    event = make_event(timestamp=1000.5, alt=100.0)
    state = make_state(last_position=POSITION, last_position_time=1000.0)
    assert r009_results(detector, event, state) == []


def test_velocity_silent_without_position():
    detector = CyberPhysicalDetector()
    event = make_event(timestamp=1000.5, alt=100.0)
    state = make_state(last_velocity={"vx": 34.0, "vy": 0.0, "vz": 0.0})
    assert r009_results(detector, event, state) == []


def test_velocity_silent_when_gps_is_stale():
    detector = CyberPhysicalDetector()
    event = make_event(timestamp=1006.0, alt=100.0)
    state = make_state(
        last_position=POSITION,
        last_position_time=1000.0,
        last_velocity={"vx": 34.0, "vy": 0.0, "vz": 0.0},
    )
    assert r009_results(detector, event, state) == []


# ---------------------------------------------------------------------------
# Engine wiring
# ---------------------------------------------------------------------------

def test_engine_emits_r009_for_baro_spoof():
    from src.engine import IDSEngine

    ids = IDSEngine()
    ids.throttle_disabled = True
    event = UAVEvent(timestamp=1000.0, event_type="GPS_POSITION",
                     position={"lat": 1.0, "lon": 1.0, "alt": 100.0},
                     raw_payload={"baro_alt": 900.0})
    alerts = ids.process_event(event)
    assert any(alert.rule_id == "R009" for alert in alerts)


def test_benchmark_scenarios_unchanged_after_merge():
    from src.engine import IDSEngine
    from src.scenarios import benchmark_scenarios

    expected_hits = {
        "S00": [],
        "S01": ["R001", "R009", "R013"],
        "S02": ["R006"],
        "S03": ["R004"],
        "S04": ["R007"],
        "S05": ["R013"],
        "S06": ["R008"],
        "S07": ["R012"],
        "S08": ["R005"],
        "S09": ["R014"],
        "S10": ["R014"],
        "S11": ["R013"],
    }

    ids = IDSEngine()
    ids.throttle_disabled = True
    rows = {}
    for cfg, factory in benchmark_scenarios():
        ids.reset()
        start = time.time()
        collected = []
        for event in factory(start):
            for alert in ids.process_event(event):
                collected.append((alert.rule_id, event.timestamp - start))
        is_benign = cfg.attack_end_time < 0 or cfg.category.lower() == "benign"
        ws, we = cfg.attack_start_time, cfg.attack_end_time
        in_window = sorted({r for r, t in collected if not is_benign and ws <= t <= we})
        unexpected = sorted({r for r, t in collected
                             if (is_benign or not (ws <= t <= we))
                             or (not is_benign and ws <= t <= we and r not in cfg.expected_alerts)})
        rows[cfg.scenario_id] = (sorted(cfg.expected_alerts), in_window, unexpected)

    for sid, (exp, hit, unexp) in rows.items():
        assert hit == expected_hits[sid], f"{sid}: hit {hit} != {expected_hits[sid]}"
        assert unexp == [], f"{sid}: unexpected alerts {unexp}"

    tp = sum(len(hit) for _, hit, _ in rows.values())
    fp = sum(len(unexp) for _, _, unexp in rows.values())
    assert tp == 13
    assert fp == 0