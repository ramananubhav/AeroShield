"""
Live Operations runtime regression tests.

The real dashboard script is executed with Streamlit's AppTest; the FastAPI
client is replaced by a stub returning fixed API payloads, so no live stack is
needed. Covers: link status text/colour, LAT/LON, alert details open/close
without an overlay, discrete map heights, exactly one map per view, mission
view conditional map and mission fields.
"""

import json
import time
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from src.dashboard.app import (
    COLOR_BAD, COLOR_OK, COLOR_WARN, LINK_STALE_S, MAP_HEIGHTS,
    coord_text, link_status, security_event_active,
)

APP = str(Path(__file__).resolve().parents[1] / "src" / "dashboard" / "app.py")
LAT, LON = 23.0997663, 72.6023913
HOME = {"lat": 23.1001687, "lon": 72.6021408, "alt": 60.08}


def _status(now, hb_age=0.2):
    return {
        "is_running": True, "drone_id": "UAV-01", "message_count": 1234, "alert_count": 1,
        "flight_state": "MISSION", "listener_uptime": 60.0,
        "listener_stats": {
            "state": "LISTENING", "connected": True, "listening": True, "receiving": True,
            "last_heartbeat_time": now - hb_age, "last_receive_time": now - 0.1,
            "messages_received": 1300, "events_dropped": 0, "errors": 0,
            "queue_size": 0, "queue_maxsize": 10000,
        },
    }


def _telemetry(now):
    return {
        "flight_mode": "AUTO", "armed": True,
        "position": {"lat": LAT, "lon": LON, "alt": 160.07}, "relative_alt": 100.0,
        "groundspeed": 5.2, "heading": 89, "velocity": {"vx": 0.0, "vy": 5.2, "vz": 0.0},
        "gps_quality": {"fix_type": 6, "satellites": 10, "hdop": 1.2},
        "battery": {"voltage": 12.31, "current": 28.8, "remaining": 80},
        "attitude": {"roll": 0.0, "pitch": 0.0, "yaw": 89.0},
        "mission_state": "WP4", "current_waypoint": 4, "home": HOME,
        "system_id": 1, "last_heartbeat_time": now - 0.2, "last_position_time": now - 0.1,
    }


ALERT = {
    "alert_id": "ALERT-0002", "timestamp": time.time() - 30, "drone_id": "UAV-01",
    "category": "COMMAND", "severity": "HIGH", "confidence": 0.85, "detector": "mission",
    "rule_id": "R006", "flight_phase": "CRUISE", "title": "COMMAND Anomaly Detected",
    "description": "Suspicious mode change: GUIDED → AUTO",
    "indicators": ["Previous mode: GUIDED", "Current mode: AUTO"],
    "supporting_data": {"risk_score": 80.0, "risk_level": "HIGH"},
    "recommended_action": "Verify command source",
}


class StubClient:
    """LiveClient stand-in returning fixed API payloads."""

    def __init__(self, route=True, risk_level="LOW"):
        self.connected = True
        self.route = route
        self.risk_level = risk_level
        self.acked = []

    def get_status(self):
        return _status(time.time())

    def get_telemetry(self):
        return _telemetry(time.time())

    def get_alerts(self, limit=100):
        return {"alerts": [ALERT]}

    def get_events(self, limit=50):
        return {"events": []}

    def get_risk(self, drone_id="UAV-01"):
        return {"score": 0.0 if self.risk_level == "LOW" else 70.0, "level": self.risk_level}

    def get_mission(self):
        wps = []
        if self.route:
            wps = [HOME, {"lat": 23.1034768, "lon": 72.6099904, "alt": 100.0},
                   HOME, {"lat": 23.0919488, "lon": 72.597312, "alt": 100.0}]
        return {"mission_state": "WP4", "current_waypoint": 4, "flight_phase": "MISSION",
                "planned_waypoints": len(wps), "waypoints": wps,
                "current_position": {"lat": LAT, "lon": LON, "alt": 160.07},
                "deviation_m": 12.3, "in_deviation_episode": False}

    def get_rules(self):
        return {"rules": [{"rule_id": "R006", "category": "COMMAND", "active": True, "alert_count": 1}]}

    def get_threats(self):
        return {"threats": [dict(ALERT, acknowledged=False)]}

    def acknowledge(self, alert_id):
        self.acked.append(alert_id)
        return {"status": "acknowledged", "alert_id": alert_id}


class HistoryClient(StubClient):
    """N historical R006 alerts, all unacknowledged, risk LOW; alerts poll can fail."""

    def __init__(self, n=30, fail_alerts=False, **kw):
        super().__init__(**kw)
        self.n = n
        self.fail_alerts = fail_alerts
        self.alerts = [dict(ALERT, alert_id=f"ALERT-{i:04d}", timestamp=time.time() - 1000 + i,
                            description=f"Suspicious mode change #{i}") for i in range(1, n + 1)]

    def get_status(self):
        s = _status(time.time())
        s["alert_count"] = self.n
        return s

    def get_alerts(self, limit=100):
        return None if self.fail_alerts else {"alerts": self.alerts[-limit:]}

    def get_threats(self):
        return {"threats": [dict(a, acknowledged=False) for a in self.alerts]}


def _app(client):
    at = AppTest.from_file(APP, default_timeout=60)
    at.session_state["live"] = {"client": client, "last_poll": 0, "selected_alert_id": None}
    return at.run()


def _protos(at):
    out = []

    def walk(node):
        proto = getattr(node, "proto", None)
        if proto is not None:
            out.append(proto)
        for child in getattr(node, "children", {}).values():
            walk(child)
    walk(at._tree)
    return out


def _maps(at):
    return [p for p in _protos(at)
            if type(p).__name__ == "ComponentInstance" and "map_div" in p.json_args]


def _html(at):
    return " ".join(m.value for m in at.markdown)


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def test_link_status_text_and_colour_agree():
    now = 1000.0
    assert link_status(True, _status(now, hb_age=0.3), now) == ("MAVLINK CONNECTED", COLOR_OK, True)
    text, colour, ok = link_status(True, _status(now, hb_age=LINK_STALE_S + 2), now)
    assert text.startswith("MAVLINK STALE") and colour == COLOR_BAD and not ok
    assert link_status(False, {}, now)[1] == COLOR_BAD
    stopped = _status(now); stopped["listener_stats"]["listening"] = False
    assert link_status(True, stopped, now)[:2] == ("IDS LISTENER STOPPED", COLOR_BAD)
    no_hb = _status(now); no_hb["listener_stats"]["last_heartbeat_time"] = 0.0
    assert link_status(True, no_hb, now)[1] == COLOR_WARN


def test_security_banner_only_for_unacknowledged_alerts_above_low():
    assert security_event_active([ALERT], "HIGH")
    assert not security_event_active([ALERT], "LOW")     # historical alert, risk decayed
    assert not security_event_active([], "HIGH")


def test_link_status_uses_api_measured_heartbeat_age_and_colour_matches_text():
    now = 1000.0
    fresh = _status(now); fresh["listener_stats"]["heartbeat_age_s"] = 0.4
    stale = _status(now); stale["listener_stats"]["heartbeat_age_s"] = 7.0
    disc = _status(now); disc["listener_stats"]["connected"] = False
    cases = [
        link_status(True, fresh, now, fetched_at=now - 0.5),
        link_status(True, stale, now, fetched_at=now - 0.5),
        link_status(True, fresh, now, fetched_at=now - 10.0),   # status snapshot itself old
        link_status(True, disc, now, fetched_at=now),
        link_status(False, fresh, now),
    ]
    assert cases[0] == ("MAVLINK CONNECTED", COLOR_OK, True)
    assert [c[2] for c in cases[1:]] == [False] * 4
    for text, colour, healthy in cases:
        # green <=> healthy <=> "MAVLINK CONNECTED"; never green text for a bad link
        assert (colour == COLOR_OK) == healthy == (text == "MAVLINK CONNECTED")


def test_alert_summary_history_is_not_active():
    from src.dashboard.app import alert_summary
    assert alert_summary(30, 30, security_event=False) == {"active": 0, "history": 30, "unacknowledged": 30}
    assert alert_summary(30, 2, security_event=True)["active"] == 2


def test_coord_text():
    assert coord_text(LAT) == "23.0997663"
    assert coord_text(None) == "—"


# ---------------------------------------------------------------------------
# Rendered dashboard
# ---------------------------------------------------------------------------

def test_header_status_is_green_when_link_healthy_even_with_alerts():
    at = _app(StubClient())
    assert not at.exception
    html = _html(at)
    assert f'color:{COLOR_OK};font-family:\'Courier New\',monospace;">MAVLINK CONNECTED' in html
    assert f'color:{COLOR_BAD};font-family:\'Courier New\',monospace;">MAVLINK CONNECTED' not in html


def test_live_lat_lon_are_rendered_from_position():
    html = _html(_app(StubClient()))
    assert ">LAT<" in html and ">LON<" in html
    assert "23.0997663" in html and "72.6023913" in html


def test_security_view_has_exactly_one_live_map_with_discrete_heights():
    at = _app(StubClient())
    maps = _maps(at)
    assert len(maps) == 1
    args = json.loads(maps[0].json_args)
    assert args["height"] in MAP_HEIGHTS
    assert "feature_group" in args and args["feature_group"]
    heights = [p for p in _protos(at) if type(p).__name__ == "ButtonGroup"
               and "px" in str(p)]
    assert heights, "map height must be a discrete segmented control"
    labels = [o.content for o in heights[0].options]
    assert labels == [f"{h} px" for h in MAP_HEIGHTS]


def test_changing_map_height_changes_rendered_height():
    at = _app(StubClient())
    at.session_state["live_map_height"] = 600
    at.run()
    maps = _maps(at)
    assert len(maps) == 1 and json.loads(maps[0].json_args)["height"] == 600


def test_live_map_identity_stable_across_polls():
    at = _app(StubClient())
    first = _maps(at)[0]
    at.session_state["live"]["last_poll"] = 0      # force a new poll
    at.run()
    second = _maps(at)[0]
    assert first.id == second.id
    assert json.loads(first.json_args)["script"] == json.loads(second.json_args)["script"]


def _map_path(at):
    """Index path of the live map in the element tree (what React keys on)."""
    def walk(node, path):
        proto = getattr(node, "proto", None)
        if type(proto).__name__ == "ComponentInstance" and "map_div" in proto.json_args:
            return path
        for idx, child in getattr(node, "children", {}).items():
            found = walk(child, path + [idx])
            if found is not None:
                return found
        return None
    return walk(at._tree, [])


def test_map_position_unchanged_when_security_state_changes():
    """A risk change re-renders the banner section; the map must keep its slot."""
    secure = _map_path(_app(StubClient(risk_level="LOW")))
    event = _map_path(_app(StubClient(risk_level="HIGH")))
    assert secure is not None and secure == event


def test_alert_click_opens_inline_details_and_close_works():
    at = _app(StubClient(risk_level="HIGH"))
    at.button(key="alert_ALERT-0002").click().run()
    assert not at.exception
    html = _html(at)
    assert "position:fixed" not in html            # no page-covering overlay
    assert "INCIDENT ALERT-0002" in html
    assert "Suspicious mode change: GUIDED → AUTO" in html
    assert len(_maps(at)) == 1                     # dashboard still renders normally
    at.button(key="incident_close").click().run()
    assert not at.exception
    assert "INCIDENT ALERT-0002" not in _html(at)
    assert at.session_state["live"]["selected_alert_id"] is None


def test_alert_acknowledge_from_details():
    client = StubClient(risk_level="HIGH")
    at = _app(client)
    at.button(key="alert_ALERT-0002").click().run()
    at.button(key="incident_ack").click().run()
    assert client.acked == ["ALERT-0002"]
    assert not at.exception


def test_banner_secure_when_only_historical_alerts():
    html = _html(_app(StubClient(risk_level="LOW")))
    assert "SYSTEM SECURE" in html and "SECURITY EVENT DETECTED" not in html
    html = _html(_app(StubClient(risk_level="HIGH")))
    assert "SECURITY EVENT DETECTED" in html


def test_thirty_historical_alerts_show_as_history_not_active():
    at = _app(HistoryClient(n=30, risk_level="LOW"))
    assert not at.exception
    html = _html(at)
    assert "ACTIVE 0" in html and "HISTORY 30" in html
    assert "SYSTEM SECURE" in html and "SECURITY EVENT DETECTED" not in html
    assert "ALERT HISTORY (30)" in html
    assert "30 alert(s) in this session's history, none active" in html
    assert "No alerts raised" not in html and "No alerts — system monitoring normally" not in html
    feed = [b for b in at.button if b.key and b.key.startswith("alert_")]
    assert [b.key for b in feed][:2] == ["alert_ALERT-0030", "alert_ALERT-0029"]   # newest first
    assert len(feed) == 10


def test_failed_alert_poll_keeps_last_alerts_and_warns():
    client = HistoryClient(n=30)
    at = _app(client)
    client.fail_alerts = True
    at.session_state["live"]["last_poll"] = 0
    at.run()
    html = _html(at)
    assert "ALERT HISTORY (30)" in html
    assert len([b for b in at.button if b.key and b.key.startswith("alert_")]) == 10
    assert any("API poll failed for: alerts" in w.value for w in at.warning)


def test_never_fetched_alerts_are_unavailable_not_empty():
    at = _app(HistoryClient(n=30, fail_alerts=True))
    assert any("Alert list unavailable" in w.value for w in at.warning)
    assert "No alerts raised" not in " ".join(i.value for i in at.info)


def test_map_position_unchanged_when_poll_warning_appears():
    client = HistoryClient(n=3)
    at = _app(client)
    before = _map_path(at)
    client.fail_alerts = True
    at.session_state["live"]["last_poll"] = 0
    at.run()
    assert any("API poll failed" in w.value for w in at.warning)
    assert _map_path(at) == before


def test_gps_cell_shows_reported_fix_with_source_tooltip():
    class Fix3D(StubClient):
        def get_telemetry(self):
            t = _telemetry(time.time()); t["gps_quality"] = {"fix_type": 3, "satellites": 7, "hdop": 1.0}
            return t
    html = _html(_app(Fix3D()))
    assert ">3D<" in html and ">7<" in html
    assert "GPS_RAW_INT.fix_type" in html and "does not indicate physical RTK hardware" in html


def test_mission_view_fields_and_single_map_when_plan_exists():
    at = _app(StubClient(route=True))
    at.session_state["live_view"] = "MISSION"
    at.run()
    assert not at.exception
    html = _html(at)
    assert "WP4" in html and ">4<" in html        # mission state, current waypoint
    assert "3 distinct (4 items received)" in html
    assert "12.3 m" in html
    maps = _maps(at)
    assert len(maps) == 1                          # mission map only; live map not rendered
    assert "72.6099904" in json.loads(maps[0].json_args)["feature_group"]


def test_mission_view_without_plan_shows_no_map():
    at = _app(StubClient(route=False))
    at.session_state["live_view"] = "MISSION"
    at.run()
    assert len(_maps(at)) == 0
    assert "No mission plan received" in _html(at)
