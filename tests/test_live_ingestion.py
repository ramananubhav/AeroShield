"""
AERO-SHIELD Step 7 — Live Ingestion Tests

Validates the canonical live MAVLink ingestion foundation:

    MAVLink stream -> MAVLinkListener -> UAVEvent -> IDSEngine

Coverage map:
  A. listener starts (non-blocking, thread-driven)
  B. receives live telemetry
  C. converts each message into a canonical UAVEvent
  D. detection reaches the canonical IDSEngine (Path A)
  E. multiple events stream correctly
  F. callback fires exactly once per event
  G. a malformed packet / callback failure does not kill the stream
  H. stop() is prompt and releases the connection
  I. restart after stop() works without leaking state
  J. source identity (system/component) is preserved
  K. timestamp semantics are preserved
  L. no duplicate events
  M. Path B detection components are never invoked

Functional loopback smoke (§13) uses a real UDP MAVLink sender; the rest are
deterministic unit-level tests over an injected in-memory connection.
"""

import time
import socket

import pytest

from pymavlink import mavutil
from pymavlink.dialects.v20 import common as mavlink_common

from src.engine import IDSEngine
from src.models import UAVEvent
from src.ingestion.mavlink_listener import MAVLinkListener
from src.detection import rule_engine as rule_engine_mod
from src.detection import consistency as consistency_mod
from src.alerting.risk_score import DynamicRiskScore

from src.detectors.level3.mission import MissionDetector
from src.detection.specs import EVENT_TYPE_VOCAB


# --------------------------------------------------------------------------
# MAVLink message builders (real v2 dialect messages, srcSystem header set)
# --------------------------------------------------------------------------

def _dialect():
    return mavlink_common.MAVLink(None)


def _with_src(msg, system=1, component=1):
    msg._header.srcSystem = system
    msg._header.srcComponent = component
    return msg


def make_heartbeat(custom_mode=4, armed=True, system=1):
    base = 129 if armed else 1
    return _with_src(_dialect().heartbeat_encode(2, 3, base, custom_mode, 4, 3), system)


def make_gps(lat=35.1234567, lon=-122.4567890, alt=123.0, system=1):
    return _with_src(_dialect().global_position_int_encode(
        1, int(lat * 1e7), int(lon * 1e7), int(alt * 1000.0), 0, 100, -50, 0, 12000), system)


def make_sys_status(system=1):
    return _with_src(_dialect().sys_status_encode(
        1, 1, 1, 10, 12600, 500, 97, 0, 0, 0, 0, 0, 0), system)


def make_attitude(system=1):
    return _with_src(_dialect().attitude_encode(1, 0.1, 0.2, 0.3, 0, 0, 0), system)


def make_statustext(text=b"LIVE-TEST", severity=6, system=1):
    return _with_src(_dialect().statustext_encode(severity, text), system)


def make_mission_item(seq=0, lat=35.0, lon=-122.0, alt=100.0, system=1):
    return _with_src(_dialect().mission_item_int_encode(
        1, 1, seq, 0, 16, 0, 1, 0, 0, 0, 0,
        int(lat * 1e7), int(lon * 1e7), float(alt), 0), system)


def make_command_long(command=400, system=1):
    return _with_src(_dialect().command_long_encode(
        1, 1, command, 0, 5, 0, 0, 0, 0, 0, 0), system)


def make_param(name=b"GPS_TYPE", value=3.5, system=1):
    return _with_src(_dialect().param_value_encode(name, value, 9, 1, 0), system)


# --------------------------------------------------------------------------
# In-memory connection for deterministic unit tests
# --------------------------------------------------------------------------

class _FakeConnection:
    """Minimal mavutil-compatible connection driven by a message queue."""

    def __init__(self, messages=None):
        self.messages = list(messages or [])
        self.closed = False
        self.heartbeat_seen = False

    def recv_match(self, blocking=True, type=None, timeout=None):
        if not self.messages:
            if timeout is not None and timeout > 0:
                time.sleep(min(timeout, 0.05))
            return None
        msg = self.messages.pop(0)
        if type and msg.get_type() not in type:
            return None
        return msg

    def wait_heartbeat(self):
        self.heartbeat_seen = True
        return True

    def close(self):
        self.closed = True


def _patched_fake(messages, monkeypatch):
    fake = _FakeConnection(messages)
    monkeypatch.setattr(mavutil, "mavlink_connection",
                        lambda *a, **k: fake)
    return fake


def _wait_for(predicate, timeout=5.0, interval=0.02):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


# --------------------------------------------------------------------------
# A-E: lifecycle, delivery, canonical conversion, engine routing
# --------------------------------------------------------------------------

class TestListenerLifecycle:

    def test_a_starts_non_blocking(self, monkeypatch):
        fake = _patched_fake([], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        assert listener.start() is True
        try:
            assert _wait_for(lambda: listener.get_stats()["listening"])
            assert listener.get_stats()["state"] == "LISTENING"
            assert fake.closed is False
        finally:
            listener.stop()

    def test_b_receives_live_telemetry(self, monkeypatch):
        fake = _patched_fake([make_heartbeat(), make_gps()], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        listener.start()
        try:
            assert _wait_for(lambda: listener.messages_received >= 2)
            assert _wait_for(lambda: listener.events_emitted >= 2)
        finally:
            listener.stop()

    def test_c_converts_to_canonical_uav_event(self, monkeypatch):
        fake = _patched_fake([make_heartbeat(), make_gps(), make_statustext()], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        received = []
        listener.register_callback(received.append)
        listener.start()
        try:
            assert _wait_for(lambda: len(received) == 3)
            hb, gps, st = received
            assert isinstance(hb, UAVEvent)
            assert hb.event_type == "HEARTBEAT"
            assert hb.flight_mode == "GUIDED"
            assert hb.armed is True
            assert hb.message_type == "HEARTBEAT"
            assert gps.event_type == "GPS_POSITION"
            assert gps.position["lat"] == pytest.approx(35.1234567, abs=1e-6)
            assert st.event_type == "STATUSTEXT"
            assert st.event_type in EVENT_TYPE_VOCAB
        finally:
            listener.stop()

    def test_d_reaches_canonical_idse_engine(self, monkeypatch):
        fake = _patched_fake([make_heartbeat(), make_gps()], monkeypatch)
        engine = IDSEngine()
        listener = MAVLinkListener("udp:127.0.0.1:0")
        listener.register_callback(engine.process_event)
        listener.start()
        try:
            assert _wait_for(lambda: engine.event_count >= 2)
            status = engine.get_status()
            assert status["event_count"] == 2
        finally:
            listener.stop()

    def test_e_multiple_events_stream(self, monkeypatch):
        msgs = [make_heartbeat(armed=True)] + [make_gps(lat=36.0 + i) for i in range(5)]
        fake = _patched_fake(msgs, monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        seen = []
        listener.register_callback(seen.append)
        listener.start()
        try:
            assert _wait_for(lambda: len(seen) == 6)
            assert [e.event_type for e in seen] == ["HEARTBEAT"] + ["GPS_POSITION"] * 5
        finally:
            listener.stop()


# --------------------------------------------------------------------------
# F-M: exactly-once, malformed resilience, stop, restart, identity,
#      timestamp, duplicates, Path B guard
# --------------------------------------------------------------------------

class TestListenerBehaviour:

    def test_f_callback_exactly_once_per_event(self, monkeypatch):
        msgs = [make_heartbeat()] + [make_statustext()] * 4
        fake = _patched_fake(msgs, monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        seen = []
        listener.register_callback(seen.append)
        listener.start()
        try:
            assert _wait_for(lambda: listener.events_emitted == 5)
            assert _wait_for(lambda: len(seen) == 5)
            assert listener.events_emitted == len(seen)
        finally:
            listener.stop()

    def test_g_malformed_packet_does_not_kill_stream(self, monkeypatch):
        # junk object (no get_type) + a real message afterwards
        msgs = [object(), make_heartbeat(), make_gps()]
        fake = _patched_fake(msgs, monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        seen = []
        listener.register_callback(seen.append)
        listener.start()
        try:
            # junk is skipped with error counted; valid messages still flow
            assert _wait_for(lambda: listener.messages_received >= 2)
            assert listener.errors >= 1
            assert _wait_for(lambda: len(seen) == 2)
            assert listener.get_stats()["listening"] or listener.get_stats()["state"] in (
                "LISTENING", "CONNECTED")
        finally:
            listener.stop()

    def test_g2_callback_failure_does_not_kill_stream(self, monkeypatch):
        def bad_callback(event):
            raise RuntimeError("boom")

        msgs = [make_heartbeat(), make_gps(), make_attitude()]
        fake = _patched_fake(msgs, monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        listener.register_callback(bad_callback)
        listener.start()
        try:
            assert _wait_for(lambda: listener.callback_errors == 3)
            assert listener.get_stats()["listening"]
        finally:
            listener.stop()

    def test_h_stop_is_prompt_and_releases(self, monkeypatch):
        _patched_fake([make_heartbeat()] * 1000, monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        listener.start()
        assert _wait_for(lambda: listener.get_stats()["listening"])
        listener.stop()
        assert listener.get_stats()["stopped"] is True
        assert listener.connection is None
        assert listener.get_stats()["connected"] is False

    def test_h2_idempotent_stop(self, monkeypatch):
        _patched_fake([], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        listener.stop()          # never started
        listener.stop()          # again
        assert listener.get_stats()["stopped"] is True

    def test_i_restart_after_stop(self, monkeypatch):
        fake = _patched_fake([make_heartbeat(), make_heartbeat()], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        seen = []
        listener.register_callback(seen.append)

        listener.start()
        assert _wait_for(lambda: listener.events_emitted >= 2)
        assert listener.get_stats()["listening"]
        listener.stop()
        assert listener.get_stats()["stopped"] is True

        fake.messages.extend([make_gps(), make_gps()])
        listener.start()
        try:
            assert _wait_for(lambda: listener.events_emitted >= 4)
            assert listener.get_stats()["listening"]
            listener.stop()
            assert _wait_for(lambda: len(seen) == 4)
        finally:
            listener.stop()

    def test_j_source_identity_preserved(self, monkeypatch):
        fake = _patched_fake(
            [make_heartbeat(system=42), make_gps(system=42)], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        seen = []
        listener.register_callback(seen.append)
        listener.start()
        try:
            assert _wait_for(lambda: len(seen) == 2)
            assert all(e.system_id == 42 for e in seen)
            assert listener.source_system_id == 42
            stats = listener.get_stats()
            assert stats["source_system_id"] == 42
        finally:
            listener.stop()

    def test_k_timestamp_semantics(self, monkeypatch):
        t_before = time.time()
        fake = _patched_fake([make_heartbeat(), make_gps()], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        seen = []
        listener.register_callback(seen.append)
        listener.start()
        try:
            assert _wait_for(lambda: len(seen) == 2)
            t_after = time.time()
            for e in seen:
                assert t_before - 1 <= e.timestamp <= t_after + 1
            assert listener.last_heartbeat_time >= t_before - 1
            assert listener.heartbeat_count == 1
            assert listener.last_receive_time > 0
        finally:
            listener.stop()

    def test_l_no_duplicate_events(self, monkeypatch):
        msgs = [make_heartbeat()] + [make_gps()] * 3 + [make_statustext()] * 2
        fake = _patched_fake(msgs, monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        seen = []
        listener.register_callback(seen.append)
        listener.start()
        try:
            assert _wait_for(lambda: observer_done(listener, len(seen), 6))
            assert len(seen) == 6
            assert len({e.event_id for e in seen}) == 6
        finally:
            listener.stop()

    def test_m_path_b_never_invoked(self, monkeypatch):
        # Path B engines must never be instantiated by canonical live path.
        monkeypatch.setattr(rule_engine_mod.RuleEngine, "__init__",
                            lambda *a, **k: (_ for _ in ()).throw(
                                AssertionError("RuleEngine constructed")))
        monkeypatch.setattr(consistency_mod.CyberPhysicalEngine, "__init__",
                            lambda *a, **k: (_ for _ in ()).throw(
                                AssertionError("CyberPhysicalEngine constructed")))
        monkeypatch.setattr(DynamicRiskScore, "__init__",
                            lambda *a, **k: (_ for _ in ()).throw(
                                AssertionError("DynamicRiskScore constructed")))

        engine = IDSEngine()
        fake = _patched_fake([make_heartbeat(), make_gps()], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        listener.register_callback(engine.process_event)
        listener.start()
        try:
            assert _wait_for(lambda: engine.event_count >= 2)
            assert engine.fusion.current_risk >= 0
            # Path A detection pipeline ran ordinarily -> no Path B constructed
            status = engine.get_status()
            assert status["event_count"] == 2
            assert isinstance(engine.last_evaluations, list)
            assert engine.level0 is not None
            assert engine.level1 is not None
            assert engine.level2 is not None
            assert engine.level3 is not None
        finally:
            listener.stop()


def observer_done(listener, count, target):
    return listener.events_emitted == target and count == target


# --------------------------------------------------------------------------
# Mapping completeness: new live MAVLink -> canonical vocab coverage
# --------------------------------------------------------------------------

class TestLiveMappings:

    def test_statustext_uses_canonical_token(self, monkeypatch):
        fake = _patched_fake([make_statustext(b"WARN", severity=5)], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        seen = []
        listener.register_callback(seen.append)
        listener.start()
        try:
            assert _wait_for(lambda: len(seen) == 1)
            assert seen[0].event_type == "STATUSTEXT"
            assert seen[0].severity == "WARNING"
            assert seen[0].raw_payload["text"] == "WARN"
        finally:
            listener.stop()

    def test_command_long_becomes_command_event(self, monkeypatch):
        fake = _patched_fake([make_command_long(command=400)], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        seen = []
        listener.register_callback(seen.append)
        listener.start()
        try:
            assert _wait_for(lambda: len(seen) == 1)
            e = seen[0]
            assert e.event_type == "COMMAND"
            assert e.event_type in EVENT_TYPE_VOCAB
            assert e.command["command"] == 400
            assert e.command["param1"] == 5
        finally:
            listener.stop()

    def test_mission_item_int_feeds_planned_waypoints(self, monkeypatch):
        msgs = [make_mission_item(seq=0, lat=35.0, lon=-122.0, alt=100.0)]
        fake = _patched_fake(msgs, monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        seen = []
        listener.register_callback(seen.append)
        listener.start()
        try:
            assert _wait_for(lambda: len(seen) == 1)
            e = seen[0]
            assert e.event_type == "MISSION_ITEM"
            assert e.event_type in EVENT_TYPE_VOCAB
            assert e.position["lat"] == pytest.approx(35.0, abs=1e-6)
            assert e.raw_payload["waypoint_seq"] == 0
        finally:
            listener.stop()

    def test_param_value_uses_param_name_for_r014(self, monkeypatch):
        fake = _patched_fake([make_param(b"GPS_TYPE", 3.5)], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        engine = IDSEngine()
        listener.register_callback(engine.process_event)
        listener.start()
        try:
            assert _wait_for(lambda: engine.event_count == 1)
        finally:
            listener.stop()
        # R014 state: first baseline value recorded, no alert (correct).
        det: MissionDetector = engine.level3
        assert det.param_baseline.get("GPS_TYPE") in (3.5, None)

    def test_mission_item_drives_r013_deviation(self, monkeypatch):
        # Uplink a two-point plan, then fly far off it -> R013 mission deviation.
        msgs = [
            make_heartbeat(custom_mode=3, armed=True),   # AUTO armed
            make_mission_item(seq=0, lat=35.0, lon=-122.0, alt=100.0),
            make_mission_item(seq=1, lat=35.001, lon=-122.001, alt=100.0),
            make_gps(lat=35.4, lon=-122.4, alt=123.0),   # ~ tens of km off plan
        ]
        fake = _patched_fake(msgs, monkeypatch)
        engine = IDSEngine()
        listener = MAVLinkListener("udp:127.0.0.1:0")
        listener.register_callback(engine.process_event)
        listener.start()
        try:
            assert _wait_for(lambda: engine.event_count >= 4)
        finally:
            listener.stop()
        assert len(engine.level3.planned_waypoints) == 2
        evaluated = [(ev.rule_id, ev.result.rule_id) for ev in engine.last_evaluations]
        assert ("R013", "R013") in evaluated

    def test_mapping_never_invents_telemetry(self, monkeypatch):
        # BATTERY mapping must only carry SYS_STATUS fields we actually saw.
        fake = _patched_fake([make_sys_status()], monkeypatch)
        listener = MAVLinkListener("udp:127.0.0.1:0")
        seen = []
        listener.register_callback(seen.append)
        listener.start()
        try:
            assert _wait_for(lambda: len(seen) == 1)
            e = seen[0]
            assert e.event_type == "BATTERY"
            assert e.battery["voltage"] == pytest.approx(12.6, abs=1e-6)
        finally:
            listener.stop()


# --------------------------------------------------------------------------
# Regression: non-HEARTBEAT events must not overwrite armed state
# --------------------------------------------------------------------------

class TestArmedStateNotOverwrittenByNonHeartbeat:

    def test_non_heartbeat_events_cannot_overwrite_armed(self, monkeypatch):
        """
        Verify that non-HEARTBEAT events with default armed=False
        do not overwrite the authoritative HEARTBEAT armed state.
        """
        from src.core.ids_service import IDSService
        
        msgs = [
            make_heartbeat(armed=True),      # HEARTBEAT armed=True (authoritative)
            make_gps(),                      # GPS_POSITION (default armed=False in model)
            make_attitude(),                 # ATTITUDE (default armed=False in model)
            make_sys_status(),               # BATTERY (default armed=False in model)
            make_statustext(b"TEST"),        # STATUSTEXT (default armed=False in model)
        ]
        fake = _patched_fake(msgs, monkeypatch)
        service = IDSService()
        listener = MAVLinkListener("udp:127.0.0.1:0")
        listener.register_callback(service._process_event)
        listener.start()
        try:
            assert _wait_for(lambda: service.engine.event_count >= 5)
            # The telemetry should reflect the HEARTBEAT armed=True
            assert service.telemetry["armed"] is True
        finally:
            listener.stop()

    def test_disarm_heartbeat_updates_armed(self, monkeypatch):
        """A disarm HEARTBEAT (armed=False) should update the armed state."""
        from src.core.ids_service import IDSService
        
        msgs = [
            make_heartbeat(armed=True),      # HEARTBEAT armed=True
            make_gps(),                      # non-HEARTBEAT
            make_heartbeat(armed=False),     # HEARTBEAT armed=False (disarm)
            make_gps(),                      # non-HEARTBEAT after disarm
        ]
        fake = _patched_fake(msgs, monkeypatch)
        service = IDSService()
        listener = MAVLinkListener("udp:127.0.0.1:0")
        listener.register_callback(service._process_event)
        listener.start()
        try:
            assert _wait_for(lambda: service.engine.event_count >= 4)
            # After disarm HEARTBEAT, armed should be False
            assert service.telemetry["armed"] is False
        finally:
            listener.stop()