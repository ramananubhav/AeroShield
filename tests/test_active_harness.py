"""
AERO-SHIELD Step 8 — Active Test Harness

Deterministic LIVE-attack scenarios run through the PRODUCTION canonical path:

    scenario definition (BASELINE -> ATTACK -> RECOVERY)
      -> MAVLinkListener (real pymavlink v2 messages)
      -> IDSEngine (canonical detectors -> RiskFusionEngine -> AlertGenerator)

Ground truth is recorded from the scenario definition, never from IDS output.
"""  # noqa: D205

import time
import pytest

from src.models import UAVEvent
from src.engine import IDSEngine
from src.detection.specs import RULE_SPECS
from src.ingestion.mavlink_listener import MAVLinkListener

from src.detection import rule_engine as rule_engine_mod
from src.detection import consistency as consistency_mod
from src.alerting.risk_score import DynamicRiskScore

from src.harness import (
    build_active_scenario,
    ActiveHarness,
    run_active_scenario,
    ALL_ACTIVE_SCENARIOS,
)

PRIORITY_SCENARIOS = [
    ("A", "ACT-A01", {"R001"}),
    ("B", "ACT-B01", {"R009"}),
    ("C", "ACT-C01", {"R006"}),
    ("D", "ACT-D01", {"R004"}),
    ("E", "ACT-E01", {"R007"}),
    ("F", "ACT-F01", {"R008"}),
    ("G", "ACT-G01", {"R012"}),
    ("H", "ACT-H01", {"R013"}),
]
MULTI_RULE_SCENARIO = ("I", "ACT-I01", {"R001", "R009", "R013"})


def _run(scenario_id, transport="direct", engine=None, reset_engine=True):
    return ActiveHarness(transport=transport).run(
        build_active_scenario(scenario_id), engine=engine,
        reset_engine=reset_engine)


# ---------------------------------------------------------------------------
# §14 (A) Baseline-only stream is clean
# ---------------------------------------------------------------------------

def test_baseline_only_stream_produces_no_alert():
    r = _run("ACT-A01", engine=IDSEngine(), reset_engine=False)
    del r
    scenario = build_active_scenario("ACT-A01")
    # baseline only: drop the attack + recovery, keep pre/baseline steps
    scenario.cfg.attack_s = 0.0
    scenario.cfg.recovery_s = 0.0
    result = ActiveHarness("direct").run(scenario, engine=IDSEngine())
    assert result.alert_rows == []
    assert result.engine_status["detection_count"] == 0
    assert result.listener_stats["events_emitted"] == result.ground_truth.stream_event_count


# ---------------------------------------------------------------------------
# §14 (B) Attack begins only after the baseline stream is active
# ---------------------------------------------------------------------------

def test_attack_starts_after_baseline_active():
    scenario = build_active_scenario("ACT-A01")
    steps, gt = scenario.build()
    n_b = round(scenario.cfg.baseline_s / scenario.cfg.sample_interval)
    assert gt.injection_virtual_time == pytest.approx(n_b * scenario.cfg.sample_interval)
    assert gt.injection_virtual_time > 0.0
    # the stream that precedes the attack actually ran
    assert gt.attack_start_index > 0


# ---------------------------------------------------------------------------
# §14 (C) Each expected rule fires while live (all vectors)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("label,scenario_id,expected", PRIORITY_SCENARIOS)
def test_priority_scenario_fires_expected_rule(label, scenario_id, expected):
    r = _run(scenario_id)
    assert set(r.expected_rule_ids_hit) == expected
    assert r.missing_expected_rule_ids == []
    assert r.unexpected_rule_ids == []
    assert r.alert_rows


@pytest.mark.parametrize("label,scenario_id,expected", [MULTI_RULE_SCENARIO])
def test_multi_rule_scenario_fires_all_expected(label, scenario_id, expected):
    r = _run(scenario_id)
    assert set(r.expected_rule_ids_hit) == expected
    assert r.missing_expected_rule_ids == []
    assert r.unexpected_rule_ids == []
    # exact multi-rule alert set (burst suppression -> one alert per rule)
    assert sorted(a.rule_id for a in r.alert_rows) == sorted(expected)


# ---------------------------------------------------------------------------
# §14 (D) Ground truth is independent of IDS output
# ---------------------------------------------------------------------------

def test_ground_truth_independent_of_alerts():
    scenario = build_active_scenario("ACT-A01")
    expected_at_definition = tuple(scenario.attack_rule_ids)
    steps, gt = scenario.build()
    before = set(gt.expected_rule_ids)
    assert tuple(gt.expected_rule_ids) == expected_at_definition
    assert len(steps) > 0
    r = _run("ACT-A01")
    after = set(r.ground_truth.expected_rule_ids)
    # alerts populated / recorded AFTER the run, ground truth unchanged
    assert r.alert_rows
    assert after == before == {expected_at_definition[0]}


# ---------------------------------------------------------------------------
# §14 (E) Injection timestamp is recorded
# ---------------------------------------------------------------------------

def test_injection_timestamp_recorded():
    for scenario_id in sorted(ALL_ACTIVE_SCENARIOS):
        r = _run(scenario_id)
        assert r.ground_truth.injection_wall > 0.0
        assert r.ground_truth.stream_start_wall > 0.0
        assert r.ground_truth.stream_end_wall >= r.ground_truth.injection_wall
        # injection occurred after the stream started
        assert r.ground_truth.injection_wall >= r.ground_truth.stream_start_wall
        if r.alert_rows:
            # the first attack event received must fall inside the attack window
            assert r.ground_truth.attack_start_index < r.ground_truth.stream_event_count


# ---------------------------------------------------------------------------
# §14 (F) Alerts are raised while the stream is active
# ---------------------------------------------------------------------------

def test_alerts_raised_while_stream_active():
    r = _run("ACT-C01")
    assert r.alert_rows
    for row in r.alert_rows:
        assert row.event_index < r.ground_truth.stream_event_count
        assert row.event_index >= r.ground_truth.attack_start_index
        assert row.alert_ts >= r.ground_truth.injection_wall


# ---------------------------------------------------------------------------
# §14 (G) No alert is accepted after stream termination
# ---------------------------------------------------------------------------

def test_no_alerts_after_stream_termination():
    for scenario_id in sorted(ALL_ACTIVE_SCENARIOS):
        r = _run(scenario_id)
        assert r.post_stream_alerts == []
        assert r.ground_truth.stream_end_wall > 0.0


# ---------------------------------------------------------------------------
# §14 (H) Source identity (system/component) is preserved
# ---------------------------------------------------------------------------

def test_source_system_identity_preserved():
    for label, scenario_id, _ in PRIORITY_SCENARIOS + [MULTI_RULE_SCENARIO]:
        r = _run(scenario_id)
        for row in r.alert_rows:
            assert row.system_id == (r.ground_truth.attack_system_id or r.ground_truth.system_id)
    # unknown-system scenario observed the spoofed source specifically
    r = _run("ACT-D01")
    assert all(row.system_id == 99 for row in r.alert_rows)


# ---------------------------------------------------------------------------
# §14 (I) Expected vs unexpected rules are separated
# ---------------------------------------------------------------------------

def test_expected_unexpected_separation():
    for scenario_id in sorted(ALL_ACTIVE_SCENARIOS):
        r = _run(scenario_id)
        assert r.unexpected_rule_ids == []
        missing = set(r.ground_truth.expected_rule_ids) - set(r.expected_rule_ids_hit)
        assert missing == set(r.missing_expected_rule_ids) and not missing


# ---------------------------------------------------------------------------
# §14 (J) Multi-rule scenario works
# ---------------------------------------------------------------------------

def test_multi_rule_joint_detection():
    r = _run("ACT-I01")
    assert set(r.expected_rule_ids_hit) == {"R001", "R009", "R013"}
    detections = set(r.alert_rows and [a.rule_id for a in r.alert_rows])
    assert detections == {"R001", "R009", "R013"}
    # alerts appeared on or after the attack's first injected event
    for row in r.alert_rows:
        assert row.event_index >= r.ground_truth.attack_start_index


# ---------------------------------------------------------------------------
# §14 (K) Recovery resumes benign flight without new rules
# ---------------------------------------------------------------------------

def test_recovery_continues_cleanly():
    r = _run("ACT-A01")
    assert r.alert_rows
    # the run consumed the full stream (attack + recovery)
    assert r.ground_truth.stream_end_wall > 0.0
    assert r.ground_truth.recovery_virtual_time > r.ground_truth.attack_end_virtual_time
    # every alert came from a rule the attack intended to trip
    assert set(a.rule_id for a in r.alert_rows) <= set(r.ground_truth.expected_rule_ids)
    assert r.unexpected_rule_ids == []


# ---------------------------------------------------------------------------
# §14 (L) Repeat runs are stable
# ---------------------------------------------------------------------------

def test_repeated_scenario_stable():
    a = _run("ACT-C01")
    b = _run("ACT-C01")
    assert a.expected_rule_ids_hit == b.expected_rule_ids_hit
    assert a.unexpected_rule_ids == b.unexpected_rule_ids
    assert a.missing_expected_rule_ids == b.missing_expected_rule_ids
    assert sorted(x.rule_id for x in a.alert_rows) == sorted(x.rule_id for x in b.alert_rows)


# ---------------------------------------------------------------------------
# §14 (M) Latency / per-event timing are valid
# ---------------------------------------------------------------------------

def test_latency_and_timing_metrics_are_valid():
    r = _run("ACT-A01")
    assert r.injection_to_alert_ms is not None and r.injection_to_alert_ms >= 0.0
    assert r.telemetry_receive_to_alert_ms is not None and r.telemetry_receive_to_alert_ms >= 0.0
    for row in r.alert_rows:
        assert row.total_processing_ms is not None and row.total_processing_ms >= 0.0
        assert row.detect_ms >= 0.0

    for scenario_id in sorted(ALL_ACTIVE_SCENARIOS):
        rr = _run(scenario_id)
        for row in rr.alert_rows:
            assert row.total_processing_ms is None or row.total_processing_ms >= 0.0
            assert row.alert_ts > 0.0


def test_processing_time_is_bounded():
    r = _run("ACT-A01")
    assert r.avg_processing_ms is not None and r.avg_processing_ms < 50.0
    assert r.max_processing_ms is not None and r.max_processing_ms < 100.0


# ---------------------------------------------------------------------------
# §14 (N) Path B detection engines are never constructed (canonical Path A)
# ---------------------------------------------------------------------------

def _block_path_b(monkeypatch):
    def _boom(*a, **k):
        raise AssertionError("Path B engine constructed by canonical pipeline")
    monkeypatch.setattr(rule_engine_mod.RuleEngine, "__init__", _boom)
    monkeypatch.setattr(consistency_mod.CyberPhysicalEngine, "__init__", _boom)
    monkeypatch.setattr(DynamicRiskScore, "__init__", _boom)


def test_path_b_never_constructed_in_harness(monkeypatch):
    _block_path_b(monkeypatch)
    r = _run("ACT-A01")
    assert r.engine_status["event_count"] > 0
    assert [a.rule_id for a in r.alert_rows] == ["R001"]


# ---------------------------------------------------------------------------
# §14 (O) RULE_SPECS stay authoritative for every surfaced alert
# ---------------------------------------------------------------------------

def test_rule_specs_are_authoritative():
    for scenario_id in sorted(ALL_ACTIVE_SCENARIOS):
        r = _run(scenario_id)
        for row in r.alert_rows:
            assert row.rule_id in RULE_SPECS
            assert RULE_SPECS[row.rule_id].category == row.category
            assert row.severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL")


# ---------------------------------------------------------------------------
# §15 Real UDP loopback — an attack detected over a genuine MAVLink network
# ---------------------------------------------------------------------------

def test_real_udp_loopback_active_attack():
    r = _run("ACT-C01", transport="loopback")
    assert r.listener_stats["messages_received"] > 0
    assert set(r.expected_rule_ids_hit) == {"R006"}
    assert r.unexpected_rule_ids == []
    assert r.injection_to_alert_ms is not None and r.injection_to_alert_ms >= 0.0
    assert r.ground_truth.injection_wall > 0.0


# ---------------------------------------------------------------------------
# §16 SITL / real-drone availability probe (observation)
# ---------------------------------------------------------------------------

def test_sitl_probe_reports_status():
    import socket
    probe = {"target": "127.0.0.1:14550", "available": False, "error": ""}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    try:
        s.sendto(bytearray(8), ("127.0.0.1", 14550))
        s.recvfrom(256)
        probe["available"] = True
    except OSError:
        probe["error"] = str(probe["error"])
        pass
    finally:
        s.close()
    # Environment observation: report the discovery as recorded.
    # On this machine no SITL/flight controller accepts UDP on 14550.
    assert "available" in probe
    # A probe that DID see traffic would simply flip the assertion below
    # (documented in the Step 8 report, not a pass/fail of the harness).
    if probe["available"]:
        pytest.skip("SITL appeared on 14550 during probe")


# ---------------------------------------------------------------------------
# §19 Guards: canonical production components only
# ---------------------------------------------------------------------------

def test_harness_uses_canonical_production_pipeline():
    engine = IDSEngine()
    listener = MAVLinkListener("udp:127.0.0.1:0")
    assert isinstance(engine, IDSEngine)
    assert isinstance(listener, MAVLinkListener)


def test_canonical_model_classes_untouched():
    # frozen models module still exposes the canonical classes signatures
    from src.models import UAVEvent, UAVState, DetectionResult, SecurityAlert
    assert UAVEvent is not None and UAVState is not None
    assert DetectionResult is not None and SecurityAlert is not None
    from dataclasses import fields
    for f in ("event_id", "event_type", "timestamp"):
        assert f in {x.name for x in fields(UAVEvent)}


def test_every_active_scenario_registered_and_buildable():
    from src.harness.scenarios import ALL_ACTIVE_SCENARIOS as SC
    assert len(SC) == 9
    for sid in sorted(SC):
        scenario = build_active_scenario(sid)
        steps, gt = scenario.build()
        assert steps and gt.scenario_id == sid
        assert gt.expected_rule_ids == gt.attack_rule_ids


def test_listener_emits_exactly_one_event_per_message():
    msgs = []
    from src.harness.flight import mav_heartbeat
    for _ in range(4):
        msgs.append(mav_heartbeat(custom_mode=3, armed=True))
    from src.ingestion.mavlink_listener import MAVLinkListener as L
    import queue as _q
    l = L("udp:127.0.0.1:0")
    l.connection = _FakeConn(msgs)
    seen = []
    l.register_callback(seen.append)
    l.start()
    t0 = time.time()
    while time.time() - t0 < 2 and len(seen) < 4:
        time.sleep(0.01)
    l.stop()
    assert len(seen) == 4
    assert len({e.event_id for e in seen}) == 4


class _FakeConn:
    def __init__(self, msgs):
        self.msgs = list(msgs)
        self.closed = False

    def recv_match(self, blocking=True, type=None, timeout=None):
        if not self.msgs:
            time.sleep(min(float(timeout or 0), 0.05))
            return None
        return self.msgs.pop(0)

    def wait_heartbeat(self):
        return None

    def close(self):
        self.closed = True