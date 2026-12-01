"""
AERO-SHIELD Baseline Fixes — Regression Tests

Covers the three approved live SITL baseline fixes:

  FIX 1 — R001 position history driven only by GPS_POSITION.
          GPS_QUALITY (raw GPS) must no longer feed last_position.
  FIX 2 — MAVLinkListener bounded queue must actually drop the oldest
          event at capacity and count it in events_dropped.
  FIX 3 — IDSService must preserve the last valid HEARTBEAT flight_mode
          across non-HEARTBEAT events carrying the "UNKNOWN" default.

No SITL, Mission Planner, mission, arming, or attack injection is used.
"""

import pytest

from src.models import UAVEvent
from src.engine import IDSEngine
from src.features.extractor import Normalizer
from src.detectors.level0.sanity import SanityDetector
from src.ingestion.mavlink_listener import MAVLinkListener
from src.core.ids_service import IDSService


def _gps_event(ts, lat, lon=35.0, alt=100.0):
    return UAVEvent(
        timestamp=ts,
        source="MAVLink",
        drone_id="UAV-01",
        system_id=1,
        component_id=1,
        message_type="GLOBAL_POSITION_INT",
        event_type="GPS_POSITION",
        position={"lat": lat, "lon": lon, "alt": alt},
    )


def _quality_event(ts, lat, lon=35.0, alt=100.0):
    return UAVEvent(
        timestamp=ts,
        source="MAVLink",
        drone_id="UAV-01",
        system_id=1,
        component_id=1,
        message_type="GPS_RAW_INT",
        event_type="GPS_QUALITY",
        position={"lat": lat, "lon": lon, "alt": alt},
        gps_quality={"fix_type": 3, "satellites": 12, "hdop": 1.0},
    )


def _interleaved_stationary_stream():
    """A stationary SITL-like stream: each GPS_POSITION is followed ~0.5ms
    later by a GPS_QUALITY (raw GPS) whose position differs by 2 LSB."""
    events = []
    t = 0.0
    for i in range(12):
        gps_lat = 35.0000000 + (i % 2) * 1e-7
        events.append(_gps_event(t, lat=gps_lat))
        t += 0.0005
        events.append(_quality_event(t, lat=gps_lat + 2e-7))
        t += 0.2495
    return events


# ---------------------------------------------------------------------------
# FIX 1 — R001 position history (GPS_POSITION only)
# ---------------------------------------------------------------------------

class TestR001PositionHistory:

    def test_gps_quality_no_longer_updates_position_history(self):
        normalizer = Normalizer()
        normalizer.normalize(_gps_event(0.0, lat=35.0000001))
        normalizer.normalize(_quality_event(0.0005, lat=35.0000003))

        state = normalizer.state
        assert state.last_position["lat"] == pytest.approx(35.0000001)
        assert state.last_position_time == 0.0
        assert state.last_gps_quality is not None
        assert state.last_gps_time == pytest.approx(0.0005)

    def test_interleaved_stationary_stream_produces_no_r001(self):
        """Sub-millisecond interleaving must not manufacture an impossible
        position change (the EKF vs raw GPS comparison artifact)."""
        normalizer = Normalizer()
        sanity = SanityDetector({"max_position_speed": 25.0})

        r001 = []
        for event in _interleaved_stationary_stream():
            ev, state = normalizer.normalize(event)
            r001.extend(
                r for r in sanity.check(ev, state) if r.rule_id == "R001"
            )
        assert r001 == []

    def test_engine_interleaved_stream_emits_no_r001_alert(self):
        engine = IDSEngine()
        alerts = []
        for event in _interleaved_stationary_stream():
            alerts.extend(engine.process_event(event))
        assert not [a for a in alerts if a.rule_id == "R001"]
        assert not [a for a in engine.last_evaluations
                    if a.rule_id == "R001"]

    def test_slow_stationary_gps_drift_stays_below_threshold(self):
        """A GPS_POSITION-only stream at 5 Hz with 1 LSB jitter remains ~0.05
        m/s, far below the 25 m/s threshold."""
        engine = IDSEngine()
        alerts = []
        for i in range(20):
            lat = 35.0000000 + (i % 2) * 1e-7
            alerts.extend(engine.process_event(
                _gps_event(i * 0.25, lat=lat)))
        assert not [a for a in alerts if a.rule_id == "R001"]


# ---------------------------------------------------------------------------
# FIX 2 — bounded event queue (oldest dropped at capacity)
# ---------------------------------------------------------------------------

class TestBoundedQueue:

    def test_queue_bounded_drops_oldest_and_counts(self):
        listener = MAVLinkListener("udp:127.0.0.1:0", queue_maxsize=5)
        for i in range(12):
            listener._dispatch(_gps_event(float(i), lat=35.0))

        stats = listener.get_stats()
        assert stats["queue_size"] == 5
        assert stats["queue_maxsize"] == 5
        assert stats["events_dropped"] == 7

        drained = [listener._queue.pop() for _ in range(5)]
        assert len(drained) == 5
        # Oldest remaining events (indices 7..11) are drained first, FIFO.
        assert [e.timestamp for e in drained] == [7.0, 8.0, 9.0, 10.0, 11.0]

    def test_queue_newest_first_ordering_preserved(self):
        listener = MAVLinkListener("udp:127.0.0.1:0", queue_maxsize=5)
        for i in range(12):
            listener._dispatch(_gps_event(float(i), lat=35.0))
        # left end (index 0) is the newest; right end is the oldest remaining
        assert listener._queue[0].timestamp == 11.0
        assert listener._queue[-1].timestamp == 7.0

    def test_below_capacity_no_drops(self):
        listener = MAVLinkListener("udp:127.0.0.1:0", queue_maxsize=5)
        for i in range(3):
            listener._dispatch(_gps_event(float(i), lat=35.0))
        assert len(listener._queue) == 3
        assert listener.events_dropped == 0


# ---------------------------------------------------------------------------
# FIX 3 — flight mode preservation
# ---------------------------------------------------------------------------

class TestFlightModePreservation:

    def _heartbeat(self, ts, mode="STABILIZE"):
        return UAVEvent(
            timestamp=ts,
            source="MAVLink",
            drone_id="UAV-01",
            system_id=1,
            component_id=1,
            message_type="HEARTBEAT",
            event_type="HEARTBEAT",
            flight_mode=mode,
            armed=False,
        )

    def test_heartbeat_mode_persists_across_unknown_events(self):
        service = IDSService()
        service._process_event(self._heartbeat(100.0))
        assert service.telemetry["flight_mode"] == "STABILIZE"

        service._process_event(_gps_event(100.25, lat=35.0))
        assert service.telemetry["flight_mode"] == "STABILIZE"

        service._process_event(UAVEvent(
            timestamp=100.3, source="MAVLink", drone_id="UAV-01",
            system_id=1, component_id=1, message_type="ATTITUDE",
            event_type="ATTITUDE",
            attitude={"roll": 0.1, "pitch": 0.2, "yaw": 0.3}))
        assert service.telemetry["flight_mode"] == "STABILIZE"

    def test_later_heartbeat_still_updates_mode(self):
        service = IDSService()
        service._process_event(self._heartbeat(100.0, mode="STABILIZE"))
        service._process_event(_gps_event(100.25, lat=35.0))
        service._process_event(self._heartbeat(101.0, mode="GUIDED"))
        assert service.telemetry["flight_mode"] == "GUIDED"

    def test_non_heartbeat_explicit_mode_never_overwrites(self):
        """Only HEARTBEAT events may update telemetry.flight_mode."""
        service = IDSService()
        service._process_event(self._heartbeat(100.0, mode="STABILIZE"))
        gps = _gps_event(100.25, lat=35.0)
        gps.flight_mode = "GUIDED"  # explicit but produced by a GPS_POSITION
        service._process_event(gps)
        assert service.telemetry["flight_mode"] == "STABILIZE"


# ---------------------------------------------------------------------------
# FIX 4 — armed state preservation (new baseline fix)
# ---------------------------------------------------------------------------

class TestArmedStatePreservation:

    def _heartbeat(self, ts, armed=True, mode="AUTO"):
        return UAVEvent(
            timestamp=ts,
            source="MAVLink",
            drone_id="UAV-01",
            system_id=1,
            component_id=1,
            message_type="HEARTBEAT",
            event_type="HEARTBEAT",
            flight_mode=mode,
            armed=armed,
        )

    def test_armed_propagation_preserved(self):
        """
        HEARTBEAT armed=True -> subsequent non-HEARTBEAT events
        -> telemetry["armed"] remains True
        
        Then:
        HEARTBEAT armed=False -> telemetry["armed"] becomes False
        """
        service = IDSService()
        
        # Initial state - no armed data yet
        assert service.telemetry.get("armed") is False
        
        # HEARTBEAT with armed=True
        service._process_event(self._heartbeat(100.0, armed=True, mode="AUTO"))
        assert service.telemetry["armed"] is True
        
        # Non-HEARTBEAT events should NOT overwrite armed state
        service._process_event(_gps_event(100.25, lat=35.0))
        assert service.telemetry["armed"] is True
        
        service._process_event(UAVEvent(
            timestamp=100.3, source="MAVLink", drone_id="UAV-01",
            system_id=1, component_id=1, message_type="ATTITUDE",
            event_type="ATTITUDE",
            attitude={"roll": 0.1, "pitch": 0.2, "yaw": 0.3}))
        assert service.telemetry["armed"] is True
        
        service._process_event(UAVEvent(
            timestamp=100.35, source="MAVLink", drone_id="UAV-01",
            system_id=1, component_id=1, message_type="VFR_HUD",
            event_type="VFR_HUD",
            velocity={"vx": 1.0, "vy": 0.0, "vz": 0.0}))
        assert service.telemetry["armed"] is True
        
        # Now HEARTBEAT with armed=False (disarm)
        service._process_event(self._heartbeat(101.0, armed=False, mode="AUTO"))
        assert service.telemetry["armed"] is False
        
        # Subsequent non-HEARTBEAT events should not overwrite
        service._process_event(_gps_event(101.25, lat=35.0))
        assert service.telemetry["armed"] is False

    def test_armed_state_via_telemetry_endpoint(self):
        """Verify the telemetry endpoint returns the correct armed state."""
        service = IDSService()
        service._process_event(self._heartbeat(100.0, armed=True))
        telemetry = service.get_telemetry()
        assert telemetry["armed"] is True
        
        service._process_event(_gps_event(100.25, lat=35.0))
        telemetry = service.get_telemetry()
        assert telemetry["armed"] is True
        
        service._process_event(self._heartbeat(101.0, armed=False))
        telemetry = service.get_telemetry()
        assert telemetry["armed"] is False