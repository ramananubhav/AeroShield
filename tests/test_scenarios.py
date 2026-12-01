# ============================================
# FILE: tests/test_scenarios.py
# DESCRIPTION: Tests for attack scenarios
# ============================================

import pytest
from src.scenarios.gps_spoofing import GPSSpoofAbrupt, GPSSpoofGradual
from src.scenarios.command_injection import CommandInjectionAlt, CommandInjectionMode
from src.scenarios.communication import MAVLinkAnomaly
from src.scenarios.telemetry import TelemetryManipulation
from src.scenarios.denial_of_service import DOSGap, DOSFlood
from src.scenarios.integrity import FirmwareTamper, ConfigTamper
from src.scenarios.mission_deviation import MissionDeviation
from src.scenarios.benign_scenarios import NormalFlight
from src.scenarios import benchmark_scenarios


class TestGPSSpoofAbrupt:
    """Tests for GPSSpoofAbrupt scenario (contract S01)."""

    def test_create_scenario(self):
        """Test creating GPS spoof abrupt scenario."""
        scenario = GPSSpoofAbrupt()
        assert scenario.scenario_id == "S01"
        assert scenario.magnitude == 200.0

    def test_generate_events(self):
        """Test generating events."""
        scenario = GPSSpoofAbrupt()
        events = scenario.generate_events()
        assert len(events) > 0
        assert events[0].event_type == "GPS_POSITION"

    def test_ground_truth(self):
        """Test ground truth."""
        scenario = GPSSpoofAbrupt()
        gt = scenario.get_ground_truth()
        assert gt.is_attack == True
        assert gt.attack_type == "gps_spoofing"

    def test_expected_alerts(self):
        """Test expected alerts."""
        scenario = GPSSpoofAbrupt()
        alerts = scenario.get_expected_alerts()
        assert "R001" in alerts


class TestGPSSpoofGradual:
    """Tests for GPSSpoofGradual scenario (contract S05)."""

    def test_create_scenario(self):
        """Test creating GPS spoof gradual scenario."""
        scenario = GPSSpoofGradual()
        assert scenario.scenario_id == "S05"
        assert scenario.drift_rate == 5.0

    def test_generate_events(self):
        """Test generating events."""
        scenario = GPSSpoofGradual()
        events = scenario.generate_events()
        assert len(events) > 0


class TestCommandInjectionAlt:
    """Tests for CommandInjectionAlt scenario (contract S06)."""

    def test_create_scenario(self):
        """Test creating command injection altitude scenario."""
        scenario = CommandInjectionAlt()
        assert scenario.scenario_id == "S06"
        assert scenario.target_alt == 200.0

    def test_generate_events(self):
        """Test generating events."""
        scenario = CommandInjectionAlt()
        events = scenario.generate_events()
        assert len(events) > 0
        # Should have a COMMAND event
        command_events = [e for e in events if e.event_type == "COMMAND"]
        assert len(command_events) > 0

    def test_ground_truth(self):
        """Test ground truth."""
        scenario = CommandInjectionAlt()
        gt = scenario.get_ground_truth()
        assert gt.is_attack == True
        assert gt.attack_type == "command_injection"


class TestCommandInjectionMode:
    """Tests for CommandInjectionMode scenario (contract S02)."""

    def test_create_scenario(self):
        """Test creating command injection mode scenario."""
        scenario = CommandInjectionMode()
        assert scenario.scenario_id == "S02"
        assert scenario.target_mode == "RTL"

    def test_generate_events(self):
        """Test generating events."""
        scenario = CommandInjectionMode()
        events = scenario.generate_events()
        assert len(events) > 0


class TestNormalFlight:
    """Tests for NormalFlight scenario (contract S00)."""

    def test_create_scenario(self):
        """Test creating normal flight scenario."""
        scenario = NormalFlight()
        assert scenario.scenario_id == "S00"
        assert scenario.duration == 60.0

    def test_generate_events(self):
        """Test generating events."""
        scenario = NormalFlight(duration=10.0)
        events = scenario.generate_events()
        assert len(events) > 0
        # All events should be INFO severity
        for event in events:
            assert event.severity == "INFO"

    def test_ground_truth(self):
        """Test ground truth."""
        scenario = NormalFlight()
        gt = scenario.get_ground_truth()
        assert gt.is_attack == False
        assert gt.attack_type is None

    def test_expected_alerts(self):
        """Test expected alerts (should be empty)."""
        scenario = NormalFlight()
        alerts = scenario.get_expected_alerts()
        assert len(alerts) == 0


class TestNewContractScenarios:
    """Tests for the new contract scenarios S03, S04, S07-S11."""

    def test_mavlink_anomaly(self):
        """S03: MAVLink anomaly."""
        scenario = MAVLinkAnomaly()
        assert scenario.scenario_id == "S03"
        events = scenario.generate_events()
        assert len(events) > 0
        sysid_probe = [e for e in events if e.system_id == scenario.anomaly_system_id]
        assert len(sysid_probe) > 0
        assert scenario.get_expected_alerts() == ["R004"]

    def test_telemetry_manipulation(self):
        """S04: telemetry manipulation."""
        scenario = TelemetryManipulation()
        assert scenario.scenario_id == "S04"
        events = scenario.generate_events()
        assert any(e.battery and e.battery["voltage"] > 16.0 for e in events)
        assert scenario.get_expected_alerts() == ["R007"]

    def test_dos_gap(self):
        """S07: DoS communication gap."""
        scenario = DOSGap(gap_duration=5.0)
        assert scenario.scenario_id == "S07"
        events = scenario.generate_events()
        assert len(events) > 0
        assert scenario.get_expected_alerts() == ["R012"]

    def test_dos_flood(self):
        """S08: DoS message flood."""
        scenario = DOSFlood(flood_rate=200)
        assert scenario.scenario_id == "S08"
        events = scenario.generate_events()
        assert len(events) > 100
        assert scenario.get_expected_alerts() == ["R005"]

    def test_firmware_tamper(self):
        """S09: firmware tampering."""
        scenario = FirmwareTamper()
        assert scenario.scenario_id == "S09"
        events = scenario.generate_events()
        assert any(e.raw_payload and e.raw_payload.get("param_name") == "FIRMWARE_VERSION"
                   for e in events)
        assert scenario.get_expected_alerts() == ["R014"]

    def test_config_tamper(self):
        """S10: config tampering."""
        scenario = ConfigTamper()
        assert scenario.scenario_id == "S10"
        events = scenario.generate_events()
        fence = [e for e in events if e.raw_payload and e.raw_payload.get("param_name") == "FENCE_ENABLE"]
        assert len(fence) == 2
        assert fence[0].raw_payload["param_value"] == 1
        assert fence[1].raw_payload["param_value"] == 0
        assert scenario.get_expected_alerts() == ["R014"]

    def test_mission_deviation(self):
        """S11: mission deviation."""
        scenario = MissionDeviation()
        assert scenario.scenario_id == "S11"
        events = scenario.generate_events()
        assert len(events) > 0
        assert scenario.get_expected_alerts() == ["R013"]


class TestBenchmarkRegistry:
    """Tests for the canonical benchmark registry."""

    def test_registry_has_contract_scenarios(self):
        """Registry covers S00-S11."""
        scenarios = benchmark_scenarios()
        ids = [config.scenario_id for config, _ in scenarios]
        assert len(scenarios) == 12
        assert ids == [f"S{str(i).zfill(2)}" for i in range(12)]

    def test_registry_configs_have_expected_alerts(self):
        """Each attack config carries expected alert rules."""
        scenarios = benchmark_scenarios()
        for config, _ in scenarios:
            if config.scenario_id != "S00":
                assert config.expected_alerts, f"{config.scenario_id} missing expected alerts"
                assert config.attack_end_time >= config.attack_start_time
