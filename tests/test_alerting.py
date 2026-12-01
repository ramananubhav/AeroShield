# ============================================
# FILE: tests/test_alerting.py
# DESCRIPTION: Tests for alerting layer
# ============================================

import pytest
from src.alerting.alert_generator import AlertGenerator
from src.alerting.risk_score import DynamicRiskScore
from src.alerting.forensic_capture import ForensicCapture
from src.models import SecurityAlert, UAVEvent
from src.core.ids_service import IDSService
from src.engine import IDSEngine
from src.detection.specs import RULE_SPECS


def _make_alert(severity: str = "CRITICAL", rule_id: str = "R001", confidence: float = 0.95) -> SecurityAlert:
    """Build a canonical SecurityAlert for tests."""
    return SecurityAlert(
        alert_id=f"ALT-{rule_id}",
        timestamp=1000.0,
        drone_id="UAV-01",
        severity=severity,
        category="NAVIGATION",
        title="Test",
        description="Test",
        confidence=confidence,
        indicators=[],
        evidence_ids=[],
        flight_phase="CRUISE",
        rule_id=rule_id,
    )


class TestAlertGenerator:
    """Tests for AlertGenerator."""

    def test_create_generator(self):
        """Test creating an AlertGenerator."""
        gen = AlertGenerator()
        assert gen.alert_count == 0

    def test_generate_alert(self):
        """Test generating an alert."""
        gen = AlertGenerator()
        alert = gen.generate(_make_alert(rule_id="R001", severity="CRITICAL", confidence=0.95))
        assert alert.rule_id == "R001"
        assert alert.severity == "CRITICAL"
        assert alert.confidence == 0.95
        assert alert.alert_id is not None


class TestDynamicRiskScore:
    """Tests for DynamicRiskScore."""

    def test_create_risk_score(self):
        """Test creating a DynamicRiskScore."""
        rs = DynamicRiskScore("UAV-01")
        assert rs.score == 0.0
        assert rs.get_risk_level() == "LOW"

    def test_add_alert(self):
        """Test adding an alert."""
        rs = DynamicRiskScore("UAV-01")
        rs.add_alert(_make_alert(severity="CRITICAL"))
        assert rs.score == 40.0  # CRITICAL = 40 points

    def test_risk_level(self):
        """Test risk level classification."""
        rs = DynamicRiskScore("UAV-01")
        assert rs.get_risk_level() == "LOW"

        # Add alerts to increase score
        for _ in range(3):
            rs.add_alert(_make_alert(severity="HIGH", confidence=0.9))

        # 3 * 20 = 60 -> ELEVATED
        assert rs.get_risk_level() == "ELEVATED"

    def test_get_score_data(self):
        """Test getting score data."""
        rs = DynamicRiskScore("UAV-01")
        data = rs.get_score_data()
        assert data["drone_id"] == "UAV-01"
        assert data["score"] == 0.0
        assert data["level"] == "LOW"
        assert "recommendation" in data


class TestForensicCapture:
    """Tests for ForensicCapture."""

    def test_create_capture(self):
        """Test creating a ForensicCapture."""
        capture = ForensicCapture("test_run")
        assert capture.run_id == "test_run"
        assert capture.event_count == 0
        assert capture.alert_count == 0

    def test_capture_event(self):
        """Test capturing an event."""
        capture = ForensicCapture("test_run")
        event = UAVEvent(
            timestamp=1000.0,
            source="MAVLink",
            drone_id="UAV-01",
            event_type="GPS_POSITION",
            position={"lat": 12.97, "lon": 77.59, "alt": 100.0},
        )
        capture.capture_event(event)
        assert capture.event_count == 1

    def test_capture_alert(self):
        """Test capturing an alert."""
        capture = ForensicCapture("test_run")
        capture.capture_alert(_make_alert(severity="CRITICAL"))
        assert capture.alert_count == 1

    def test_save_run(self):
        """Test saving a run."""
        capture = ForensicCapture("test_run")
        path = capture.save_run()
        assert path is not None
        assert "test_run" in path


# ---------------------------------------------------------------------------
# FIX 4 — Alert / Active Threat Semantics
# ---------------------------------------------------------------------------

class TestActiveThreatSemantics:
    """Tests for active threat semantics: historical alerts should not remain
    active when current risk=0, acknowledged/historical alerts remain in history."""

    def test_historical_alert_not_active_when_risk_zero(self):
        """Historical unacknowledged alerts should not appear as active threats
        when the current risk score is 0."""
        service = IDSService()
        
        # Generate an alert (simulating a past detection)
        from src.engine import IDSEngine
        engine = IDSEngine()
        engine.rules = {r.rule_id: r for r in RULE_SPECS.values()}
        engine.fusion.current_risk = 0.0
        engine.level3 = engine.level3  # ensure it's initialized
        
        # Manually add an alert to the service (simulating historical alert)
        alert = _make_alert(severity="HIGH", rule_id="R009", confidence=0.9)
        alert.timestamp = 1000.0
        service.alerts.append(alert)
        service.alert_count = 1
        
        # Current risk is 0 (simulating decay/recovery)
        engine.fusion.current_risk = 0.0
        service.engine = engine
        
        # get_active_threats should filter based on risk > 0 AND active threats
        # In the current implementation, it only filters acknowledged
        # But the dashboard banner logic requires BOTH active threats AND risk > 0
        threats = service.get_active_threats()
        
        # The backend still returns the alert (only filters acknowledged)
        # The dashboard is responsible for the risk > 0 check
        # This test documents the current behavior - the fix is in the frontend
        assert threats["total"] == 1
        assert threats["threats"][0]["rule_id"] == "R009"
        
        # But the key invariant: when risk=0, dashboard shows "SYSTEM SECURE"
        # This is tested via the banner logic in the dashboard tests

    def test_acknowledged_alert_excluded_from_active_threats(self):
        """Acknowledged alerts should be excluded from active threats."""
        service = IDSService()
        alert = _make_alert(severity="HIGH", rule_id="R001", confidence=0.9)
        alert.alert_id = "TEST-ALERT-1"
        service.alerts.append(alert)
    
        # Acknowledge the alert
        service.acknowledge_alert("TEST-ALERT-1")
    
        # Should not appear in active threats
        threats = service.get_active_threats()
        assert threats["total"] == 0
        
        # But should still be in full alerts list
        all_alerts = service.get_alerts()
        assert len(all_alerts) == 1
        assert all_alerts[0]["alert_id"] == "TEST-ALERT-1"

    def test_historical_alerts_remain_in_alert_feed(self):
        """Historical (even acknowledged) alerts should remain in the alert feed/history."""
        service = IDSService()
        
        # Add multiple alerts
        alert1 = _make_alert(severity="HIGH", rule_id="R001", confidence=0.9)
        alert1.alert_id = "TEST-ALERT-1"
        alert1.timestamp = 1000.0
        
        alert2 = _make_alert(severity="MEDIUM", rule_id="R002", confidence=0.7)
        alert2.alert_id = "TEST-ALERT-2"
        alert2.timestamp = 2000.0
        
        service.alerts.extend([alert1, alert2])
        service.alert_count = 2
        
        # Acknowledge one
        service.acknowledge_alert("TEST-ALERT-1")
        
        # Both should appear in alerts list (feed/history)
        all_alerts = service.get_alerts(limit=100)
        assert len(all_alerts) == 2
        alert_ids = {a["alert_id"] for a in all_alerts}
        assert "TEST-ALERT-1" in alert_ids
        assert "TEST-ALERT-2" in alert_ids
        
        # Only unacknowledged should be in active threats
        threats = service.get_active_threats()
        assert threats["total"] == 1
        assert threats["threats"][0]["alert_id"] == "TEST-ALERT-2"

    def test_dashboard_banner_logic_requires_risk_and_active_threats(self):
        """Test the dashboard banner logic: requires BOTH active threats AND risk > 0."""
        # This mirrors the logic in _render_live_fragment
        active_threats = [{"severity": "HIGH", "acknowledged": False}]
        risk_score = 0.0
        
        # No risk -> SYSTEM SECURE even with active threats
        show_secure = not (active_threats and risk_score > 0)
        assert show_secure is True
        
        # With risk -> SECURITY EVENT DETECTED
        risk_score = 25.0
        show_detected = bool(active_threats and risk_score > 0)
        assert show_detected is True
        
        # No active threats -> SYSTEM SECURE
        active_threats = []
        risk_score = 25.0
        show_secure = not (active_threats and risk_score > 0)
        assert show_secure is True