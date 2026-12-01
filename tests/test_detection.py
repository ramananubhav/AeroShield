# ============================================
# FILE: tests/test_detection.py
# DESCRIPTION: Tests for detection engine
# ============================================

import pytest
from src.models import UAVEvent
from src.detection.rule_engine import RuleEngine, Rule
from src.detection.flight_state import FlightStateMachine
from src.detection.consistency import CyberPhysicalEngine


class TestRuleEngine:
    """Tests for RuleEngine."""

    def test_create_rule_engine(self):
        """Test creating a RuleEngine."""
        engine = RuleEngine()
        assert len(engine.get_rules()) == 14

    def test_add_rule(self):
        """Test adding a rule."""
        engine = RuleEngine()
        engine.add_rule(Rule(
            "R999", "test_rule", "Test rule",
            "LOW", "TEST", lambda event, context: None,
        ))
        assert len(engine.get_rules()) == 15

    def test_evaluate_normal_event(self):
        """Test evaluating a normal event."""
        engine = RuleEngine()
        event = UAVEvent(
            timestamp=1000.0,
            source="MAVLink",
            drone_id="UAV-01",
            event_type="GPS_POSITION",
            position={"lat": 12.9716, "lon": 77.5946, "alt": 100.0},
            system_id=1,
        )
        alerts = engine.evaluate(event)
        assert len(alerts) == 0

    def test_evaluate_impossible_position(self):
        """Test R001: Impossible position change."""
        engine = RuleEngine()

        # First event to establish baseline
        event1 = UAVEvent(
            timestamp=1000.0,
            source="MAVLink",
            drone_id="UAV-01",
            event_type="GPS_POSITION",
            position={"lat": 12.9716, "lon": 77.5946, "alt": 100.0},
            system_id=1,
        )
        engine.evaluate(event1)

        # Second event with impossible jump (200m in 0.1s = 2000 m/s)
        event2 = UAVEvent(
            timestamp=1000.1,
            source="MAVLink",
            drone_id="UAV-01",
            event_type="GPS_POSITION",
            position={"lat": 12.9734, "lon": 77.5946, "alt": 100.0},  # ~200m north
            system_id=1,
        )
        alerts = engine.evaluate(event2)

        # Should trigger R001
        assert len(alerts) > 0
        assert alerts[0].rule_id == "R001"
        assert alerts[0].severity == "CRITICAL"

    def test_evaluate_impossible_velocity(self):
        """Test R002: Impossible velocity."""
        engine = RuleEngine()

        event = UAVEvent(
            timestamp=1000.0,
            source="MAVLink",
            drone_id="UAV-01",
            event_type="GLOBAL_POSITION",
            velocity={"vx": 30.0, "vy": 0.0, "vz": 0.0},  # 30 m/s
            system_id=1,
        )
        alerts = engine.evaluate(event)

        # Should trigger R002
        r002_alerts = [a for a in alerts if a.rule_id == "R002"]
        assert len(r002_alerts) > 0

    def test_evaluate_unknown_system(self):
        """Test R004: Unknown system ID."""
        engine = RuleEngine()

        # First establish known systems
        for i in range(6):
            event = UAVEvent(
                timestamp=1000.0 + i,
                source="MAVLink",
                drone_id="UAV-01",
                event_type="HEARTBEAT",
                system_id=1,
            )
            engine.evaluate(event)

        # Now send from unknown system
        event = UAVEvent(
            timestamp=1006.0,
            source="MAVLink",
            drone_id="UAV-01",
            event_type="HEARTBEAT",
            system_id=99,
        )
        alerts = engine.evaluate(event)

        # Should trigger R004
        r004_alerts = [a for a in alerts if a.rule_id == "R004"]
        assert len(r004_alerts) > 0


class TestExtraRules:
    """Tests for R006-R014 contract rules."""

    def test_full_rule_registry(self):
        """All contract rules R001-R014 are registered."""
        engine = RuleEngine()
        rule_ids = {r.rule_id for r in engine.get_rules()}
        assert rule_ids == {f"R{str(i).zfill(3)}" for i in range(1, 15)}

    def test_r006_mode_change(self):
        """R006: unexpected mode change fires."""
        engine = RuleEngine()

        event1 = UAVEvent(
            timestamp=1000.0, source="MAVLink", drone_id="UAV-01",
            event_type="HEARTBEAT", flight_mode="AUTO", system_id=1,
        )
        engine.evaluate(event1)

        event2 = UAVEvent(
            timestamp=1001.0, source="MAVLink", drone_id="UAV-01",
            event_type="HEARTBEAT", flight_mode="RTL", system_id=1,
        )
        alerts = engine.evaluate(event2)

        r006 = [a for a in alerts if a.rule_id == "R006"]
        assert len(r006) == 1
        assert r006[0].severity == "HIGH"

    def test_r007_battery_anomaly(self):
        """R007: out-of-range battery voltage fires."""
        engine = RuleEngine()
        event = UAVEvent(
            timestamp=1000.0, source="MAVLink", drone_id="UAV-01",
            event_type="BATTERY", battery={"voltage": 17.5, "current": 5.0},
            system_id=1,
        )
        alerts = engine.evaluate(event)
        r007 = [a for a in alerts if a.rule_id == "R007"]
        assert len(r007) == 1

    def test_r007_no_alert_on_normal_battery(self):
        """R007: nominal battery voltage does not fire."""
        engine = RuleEngine()
        event = UAVEvent(
            timestamp=1000.0, source="MAVLink", drone_id="UAV-01",
            event_type="BATTERY", battery={"voltage": 12.3, "current": 5.0},
            system_id=1,
        )
        alerts = engine.evaluate(event)
        assert all(a.rule_id != "R007" for a in alerts)

    def test_r012_telemetry_gap(self):
        """R012: telemetry gap fires."""
        engine = RuleEngine()
        event1 = UAVEvent(
            timestamp=1000.0, source="MAVLink", drone_id="UAV-01",
            event_type="GPS_POSITION",
            position={"lat": 12.9716, "lon": 77.5946, "alt": 100.0},
            system_id=1,
        )
        engine.evaluate(event1)
        event2 = UAVEvent(
            timestamp=1005.0, source="MAVLink", drone_id="UAV-01",
            event_type="GPS_POSITION",
            position={"lat": 12.9716, "lon": 77.5946, "alt": 100.0},
            system_id=1,
        )
        alerts = engine.evaluate(event2)
        r012 = [a for a in alerts if a.rule_id == "R012"]
        assert len(r012) == 1

    def test_r014_param_change(self):
        """R014: critical parameter change fires."""
        engine = RuleEngine()
        event1 = UAVEvent(
            timestamp=1000.0, source="MAVLink", drone_id="UAV-01",
            event_type="PARAM_VALUE",
            raw_payload={"param_name": "FENCE_ENABLE", "param_value": 1},
            system_id=1,
        )
        engine.evaluate(event1)
        event2 = UAVEvent(
            timestamp=1001.0, source="MAVLink", drone_id="UAV-01",
            event_type="PARAM_VALUE",
            raw_payload={"param_name": "FENCE_ENABLE", "param_value": 0},
            system_id=1,
        )
        alerts = engine.evaluate(event2)
        r014 = [a for a in alerts if a.rule_id == "R014"]
        assert len(r014) == 1
        assert r014[0].category == "INTEGRITY"

    def test_r013_mission_deviation(self):
        """R013: deviation from planned path fires."""
        engine = RuleEngine()
        engine.context["planned_waypoints"] = [
            {"lat": 12.9716, "lon": 77.5946},
            {"lat": 12.9720, "lon": 77.5946},
            {"lat": 12.9724, "lon": 77.5946},
        ]
        event = UAVEvent(
            timestamp=1000.0, source="MAVLink", drone_id="UAV-01",
            event_type="GPS_POSITION",
            position={"lat": 12.97782, "lon": 77.5946, "alt": 100.0},  # ~700m off
            system_id=1,
        )
        alerts = engine.evaluate(event)
        r013 = [a for a in alerts if a.rule_id == "R013"]
        assert len(r013) == 1


class TestFlightStateMachine:
    """Tests for FlightStateMachine."""

    def test_create_fsm(self):
        """Test creating a FlightStateMachine."""
        fsm = FlightStateMachine()
        assert fsm.get_state() == "UNKNOWN"

    def test_normal_transition(self):
        """Test normal state transition."""
        fsm = FlightStateMachine()
        result = fsm.transition("DISARMED", 1000.0, "arming")
        assert result == True
        assert fsm.get_state() == "DISARMED"

    def test_invalid_transition(self):
        """Test invalid state transition."""
        fsm = FlightStateMachine()
        result = fsm.transition("CRUISE", 1000.0, "invalid")
        assert result == False

    def test_is_normal_transition(self):
        """Test is_normal_transition method."""
        fsm = FlightStateMachine()
        assert fsm.is_normal_transition("DISARMED") == True
        assert fsm.is_normal_transition("CRUISE") == False

    def test_state_history(self):
        """Test state history tracking."""
        fsm = FlightStateMachine()
        fsm.transition("DISARMED", 1000.0)
        fsm.transition("ARMED", 1001.0)
        history = fsm.get_state_history()
        assert len(history) == 2
        assert history[0]["from"] == "UNKNOWN"
        assert history[0]["to"] == "DISARMED"


class TestCyberPhysicalEngine:
    """Tests for CyberPhysicalEngine."""

    def test_create_engine(self):
        """Test creating a CyberPhysicalEngine."""
        engine = CyberPhysicalEngine()
        assert engine.get_state() is not None

    def test_update_gps(self):
        """Test updating with GPS event."""
        engine = CyberPhysicalEngine()
        event = UAVEvent(
            timestamp=1000.0,
            source="MAVLink",
            drone_id="UAV-01",
            event_type="GPS_POSITION",
            position={"lat": 12.9716, "lon": 77.5946, "alt": 100.0},
        )
        alerts = engine.update(event)
        assert isinstance(alerts, list)

    def test_update_imu(self):
        """Test updating with IMU event."""
        engine = CyberPhysicalEngine()
        event = UAVEvent(
            timestamp=1000.0,
            source="MAVLink",
            drone_id="UAV-01",
            event_type="ATTITUDE",
            attitude={"rollspeed": 1.0, "pitchspeed": 2.0, "yawspeed": 3.0},
        )
        alerts = engine.update(event)
        assert isinstance(alerts, list)