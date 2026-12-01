# ============================================
# FILE: tests/test_models.py
# DESCRIPTION: Tests for data models
# ============================================

import pytest
from dataclasses import asdict
from src.models import UAVEvent, SecurityAlert
from src.models.flight_state import FlightStateEvent, FLIGHT_STATES, VALID_TRANSITIONS
from src.models.drone_state import DroneState
from src.models.thresholds import Thresholds
from src.models.benchmark import BenchmarkResult
from src.models.ground_truth import GroundTruthRecord


class TestUAVEvent:
    """Tests for UAVEvent model."""

    def test_create_uav_event(self):
        """Test creating a UAVEvent."""
        event = UAVEvent(
            timestamp=1000.0,
            source="MAVLink",
            drone_id="UAV-01",
            event_type="GPS_POSITION",
            position={"lat": 12.97, "lon": 77.59, "alt": 100.0},
        )
        assert event.timestamp == 1000.0
        assert event.source == "MAVLink"
        assert event.drone_id == "UAV-01"
        assert event.event_type == "GPS_POSITION"
        assert event.severity == "INFO"
        assert event.position["lat"] == 12.97
        assert event.event_id is not None

    def test_uav_event_serializes(self):
        """Test UAVEvent serializes via dataclasses.asdict."""
        event = UAVEvent(
            timestamp=1000.0,
            source="MAVLink",
            drone_id="UAV-01",
            event_type="GPS_POSITION",
            position={"lat": 12.97, "lon": 77.59, "alt": 100.0},
            system_id=1,
            component_id=1,
        )
        d = asdict(event)
        assert d["timestamp"] == 1000.0
        assert d["source"] == "MAVLink"
        assert d["drone_id"] == "UAV-01"
        assert d["event_type"] == "GPS_POSITION"
        assert d["position"]["lat"] == 12.97


class TestSecurityAlert:
    """Tests for SecurityAlert model."""

    def test_create_alert(self):
        """Test creating a SecurityAlert."""
        alert = SecurityAlert(
            alert_id="ALT-001",
            timestamp=1000.0,
            drone_id="UAV-01",
            severity="CRITICAL",
            category="NAVIGATION",
            title="Test Alert",
            description="Test description",
            confidence=0.95,
            indicators=["indicator1"],
            evidence_ids=["ev1"],
            flight_phase="CRUISE",
            rule_id="R001",
        )
        assert alert.alert_id == "ALT-001"
        assert alert.severity == "CRITICAL"
        assert alert.confidence == 0.95

    def test_alert_serializes(self):
        """Test SecurityAlert serializes via dataclasses.asdict."""
        alert = SecurityAlert(
            alert_id="ALT-001",
            timestamp=1000.0,
            drone_id="UAV-01",
            severity="HIGH",
            category="COMMUNICATION",
            title="Test",
            description="Test",
            confidence=0.8,
            indicators=[],
            evidence_ids=[],
            flight_phase="UNKNOWN",
            rule_id="R002",
        )
        d = asdict(alert)
        assert d["alert_id"] == "ALT-001"
        assert d["severity"] == "HIGH"


class TestLegacyShims:
    """Smoke tests for deprecated model shims."""

    def test_deprecated_drone_event_still_importable(self):
        """Test the deprecated DroneEvent shim still works."""
        from src.models.drone_event import DroneEvent

        event = DroneEvent(
            timestamp=1000.0,
            source="MAVLink",
            drone_id="UAV-01",
            event_type="GPS_POSITION",
        )
        assert event.to_dict()["event_id"] is not None

    def test_deprecated_alert_still_importable(self):
        """Test the deprecated Alert shim still works."""
        from src.models.alert import Alert

        alert = Alert(
            alert_id="ALT-001",
            timestamp=1000.0,
            drone_id="UAV-01",
            severity="CRITICAL",
            category="NAVIGATION",
            title="Test",
            description="Test",
            confidence=0.95,
            indicators=[],
            evidence_ids=[],
            flight_phase="CRUISE",
            related_events=[],
            rule_id="R001",
        )
        assert alert.to_dict()["alert_id"] == "ALT-001"


class TestDroneState:
    """Tests for DroneState model."""

    def test_create_drone_state(self):
        """Test creating a DroneState."""
        state = DroneState()
        assert state.last_gps_position is None
        assert state.last_gps_time == 0.0

    def test_update_gps(self):
        """Test updating GPS position."""
        state = DroneState()
        state.update_gps({"lat": 12.97, "lon": 77.59, "alt": 100.0}, 1000.0)
        assert state.last_gps_position["lat"] == 12.97
        assert state.last_gps_time == 1000.0

    def test_update_imu(self):
        """Test updating IMU acceleration."""
        state = DroneState()
        state.update_imu({"x": 1.0, "y": 2.0, "z": 3.0}, 1000.0)
        assert state.last_imu_acceleration["x"] == 1.0
        assert state.last_imu_time == 1000.0

    def test_to_dict(self):
        """Test DroneState to_dict method."""
        state = DroneState()
        state.update_gps({"lat": 12.97, "lon": 77.59, "alt": 100.0}, 1000.0)
        d = state.to_dict()
        assert d["last_gps_position"]["lat"] == 12.97


class TestThresholds:
    """Tests for Thresholds model."""

    def test_default_thresholds(self):
        """Test default thresholds."""
        t = Thresholds()
        assert t.max_speed == 25.0
        assert t.max_climb_rate == 10.0

    def test_phase_thresholds(self):
        """Test phase-specific thresholds."""
        t = Thresholds()
        cruise_speed = t.get_phase_threshold("CRUISE", "max_speed")
        assert cruise_speed == 25.0
        takeoff_speed = t.get_phase_threshold("TAKEOFF", "max_speed")
        assert takeoff_speed == 5.0

    def test_fallback_to_default(self):
        """Test fallback to default threshold."""
        t = Thresholds()
        unknown = t.get_phase_threshold("UNKNOWN", "max_speed")
        assert unknown == 25.0


class TestBenchmarkResult:
    """Tests for BenchmarkResult model."""

    def test_create_benchmark_result(self):
        """Test creating a BenchmarkResult."""
        result = BenchmarkResult(
            run_id="BENCH-001",
            accuracy=0.95,
            fpr=0.02,
            fnr=0.03,
            median_latency_ms=25.0,
            coverage=1.0,
            cpu_percent=15.0,
            ram_mb=45.0,
            distance_m=5000.0,
        )
        assert result.run_id == "BENCH-001"
        assert result.accuracy == 0.95

    def test_benchmark_result_to_dict(self):
        """Test BenchmarkResult to_dict method."""
        result = BenchmarkResult(
            run_id="BENCH-001",
            accuracy=0.95,
            fpr=0.02,
            fnr=0.03,
            median_latency_ms=25.0,
            coverage=1.0,
            cpu_percent=15.0,
            ram_mb=45.0,
            distance_m=5000.0,
        )
        d = result.to_dict()
        assert d["run_id"] == "BENCH-001"
        assert d["accuracy"] == 0.95


class TestGroundTruthRecord:
    """Tests for GroundTruthRecord model."""

    def test_create_ground_truth(self):
        """Test creating a GroundTruthRecord."""
        gt = GroundTruthRecord(
            run_id="S01",
            start_time=0.0,
            end_time=60.0,
            is_attack=False,
            attack_type=None,
            attack_start=0.0,
            attack_end=0.0,
            description="Normal flight",
        )
        assert gt.run_id == "S01"
        assert gt.is_attack == False

    def test_ground_truth_to_dict(self):
        """Test GroundTruthRecord to_dict method."""
        gt = GroundTruthRecord(
            run_id="S03",
            start_time=0.0,
            end_time=15.0,
            is_attack=True,
            attack_type="gps_spoofing",
            attack_start=10.0,
            attack_end=10.2,
            description="GPS spoof",
        )
        d = gt.to_dict()
        assert d["run_id"] == "S03"
        assert d["is_attack"] == True