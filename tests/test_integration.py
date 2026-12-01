# ============================================
# FILE: tests/test_integration.py
# DESCRIPTION: Integration tests
# ============================================

import pytest
from src.core.ids_service import IDSService
from src.scenarios.gps_spoofing import GPSSpoofAbrupt
from src.scenarios.benign_scenarios import NormalFlight
from src.scenarios import ScenarioGenerator, ScenarioConfig
from src.benchmark.benchmark import BenchmarkRunner


class TestIDSService:
    """Tests for IDSService."""
    
    def test_create_service(self):
        """Test creating an IDSService."""
        service = IDSService()
        assert service.is_running == False
        assert len(service.alerts) == 0
    
    def test_list_scenarios(self):
        """Test listing scenarios."""
        service = IDSService()
        scenarios = service.list_scenarios()
        assert len(scenarios) == 12
        assert scenarios[0]["id"] == "S00"

    def test_run_simulation_normal(self):
        """Test running normal flight simulation."""
        service = IDSService()
        result = service.run_simulation("S00")
        assert result["scenario"] == "S00"
        assert result["events_generated"] > 0

    def test_run_simulation_gps_spoof(self):
        """Test running GPS spoof simulation."""
        service = IDSService()
        result = service.run_simulation("S01")
        assert result["scenario"] == "S01"
        assert result["events_generated"] > 0
        assert result["alerts_generated"] > 0  # Should detect the spoof
    
    def test_get_risk_score(self):
        """Test getting risk score."""
        service = IDSService()
        score = service.get_risk_score("UAV-01")
        assert score["drone_id"] == "UAV-01"
        assert score["score"] == 0.0
    
    def test_get_alerts(self):
        """Test getting alerts."""
        service = IDSService()
        alerts = service.get_alerts()
        assert isinstance(alerts, list)


class TestBenchmark:
    """Tests for BenchmarkRunner."""

    def test_create_benchmark(self):
        """Test creating a BenchmarkRunner."""
        service = IDSService()
        benchmark = BenchmarkRunner()
        assert len(benchmark.results) == 0

    def test_run_scenario(self):
        """Test running a scenario."""
        service = IDSService()
        benchmark = BenchmarkRunner()
        generator = ScenarioGenerator()
        config = ScenarioConfig(
            scenario_id="S00",
            name="Normal Flight",
            category="benign",
            description="Normal flight with no anomalies",
            attack_start_time=0.0,
            attack_end_time=-1.0,
        )
        result = benchmark.run_scenario(
            config,
            lambda st: generator.generate_normal_flight(duration=5.0),
            service._process_event,
        )
        assert result.run_id.startswith("BENCH-S00")
        assert result.total_events > 0

    def test_run_all_scenarios(self):
        """Test running all scenarios."""
        service = IDSService()
        benchmark = BenchmarkRunner()
        generator = ScenarioGenerator()
        scenarios = [
            (
                ScenarioConfig("S00", "Normal Flight", "benign", "Normal flight",
                               0.0, -1.0),
                lambda st: generator.generate_normal_flight(duration=5.0),
            ),
            (
                ScenarioConfig("S01", "GPS Spoof (Abrupt)", "NAVIGATION",
                               "Abrupt GPS jump", 3.0, 6.0,
                               expected_alerts=["R001"]),
                lambda st: generator.generate_gps_spoofing_abrupt(
                    duration=10.0, attack_start=3.0, position_jump=200.0),
            ),
        ]
        results = benchmark.run_all_scenarios(scenarios, service._process_event)
        assert len(results) == 2

    def test_generate_report(self):
        """Test generating report."""
        service = IDSService()
        benchmark = BenchmarkRunner()
        generator = ScenarioGenerator()
        config = ScenarioConfig(
            scenario_id="S00",
            name="Normal Flight",
            category="benign",
            description="Normal flight with no anomalies",
            attack_start_time=0.0,
            attack_end_time=-1.0,
        )
        benchmark.run_scenario(config, lambda st: generator.generate_normal_flight(duration=5.0),
                               service._process_event)
        report = benchmark.generate_report()
        assert "BENCHMARK REPORT" in report
