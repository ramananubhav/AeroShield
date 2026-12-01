"""
Live UI / telemetry consistency regression tests.

  * ALT shown to the operator is GLOBAL_POSITION_INT.relative_alt (altitude
    above home, what Mission Planner displays), never the AMSL position alt.
  * SPEED shown is VFR_HUD.groundspeed as reported by the vehicle.
  * Only GLOBAL_POSITION_INT moves the vehicle position; GPS_RAW_INT and
    MISSION_ITEM must not overwrite it.
  * HOME_POSITION is cached for distance-to-home; MISSION_ITEM_INT.z is metres.
  * The live map's base map is identical across polls (stable component key),
    so the component is not remounted (no blinking) while the UAV moves.
"""

import inspect

from pymavlink.dialects.v20 import common as mavlink_common

from src.core.ids_service import IDSService
from src.ingestion.mavlink_listener import MAVLinkListener


def _dialect():
    return mavlink_common.MAVLink(None)


def _with_src(msg, system=1, component=1):
    msg._header.srcSystem = system
    msg._header.srcComponent = component
    return msg


HOME = (23.1001687, 72.6021409)


def _gpi(lat, lon, alt_amsl, rel_alt, vx=300, vy=400):
    return _with_src(_dialect().global_position_int_encode(
        1000, int(lat * 1e7), int(lon * 1e7), int(alt_amsl * 1000), int(rel_alt * 1000),
        vx, vy, 0, 9000))


def _vfr(groundspeed, airspeed=7.0, alt=70.0, climb=0.5, heading=90):
    return _with_src(_dialect().vfr_hud_encode(airspeed, groundspeed, heading, 40, alt, climb))


def _gps_raw(lat, lon, alt_amsl):
    return _with_src(_dialect().gps_raw_int_encode(
        1000, 6, int(lat * 1e7), int(lon * 1e7), int(alt_amsl * 1000), 121, 65535, 0, 65535, 10))


def _listener():
    return MAVLinkListener("udp:127.0.0.1:0")


# ---------------------------------------------------------------------------
# Listener normalisation
# ---------------------------------------------------------------------------

def test_global_position_carries_relative_alt_and_keeps_amsl_position():
    ev = _listener()._convert_to_event(_gpi(*HOME, alt_amsl=70.0, rel_alt=10.0))
    assert ev.position["alt"] == 70.0                    # AMSL unchanged
    assert ev.raw_payload["relative_alt"] == 10.0        # above home


def test_vfr_hud_exposes_reported_groundspeed_without_changing_velocity():
    ev = _listener()._convert_to_event(_vfr(groundspeed=5.0, airspeed=7.0, heading=90))
    assert ev.raw_payload["groundspeed"] == 5.0
    assert ev.raw_payload["climb"] == 0.5
    # Canonical velocity (used by detectors) keeps its existing definition.
    assert abs(ev.velocity["vy"] - 7.0) < 1e-6


def test_mission_item_int_z_is_metres():
    msg = _with_src(_dialect().mission_item_int_encode(
        1, 1, 1, 3, 16, 0, 1, 0, 0, 0, 0, int(HOME[0] * 1e7), int(HOME[1] * 1e7), 25.0, 0))
    ev = _listener()._convert_to_event(msg)
    assert ev.position["alt"] == 25.0
    assert ev.raw_payload["alt"] == 25.0


def test_listener_reports_heartbeat_age_for_link_health():
    lis = _listener()
    assert lis.get_stats()["heartbeat_age_s"] is None           # no HEARTBEAT yet
    lis._convert_to_event(_with_src(_dialect().heartbeat_encode(2, 3, 129, 4, 4, 3)))
    age = lis.get_stats()["heartbeat_age_s"]
    assert age is not None and 0.0 <= age < 1.0


def test_home_position_is_cached_without_emitting_an_event():
    lis = _listener()
    msg = _with_src(_dialect().home_position_encode(
        int(HOME[0] * 1e7), int(HOME[1] * 1e7), 60000, 0, 0, 0, [1, 0, 0, 0], 0, 0, 0))
    assert lis._convert_to_event(msg) is None
    assert lis.home_position == {"lat": HOME[0], "lon": HOME[1], "alt": 60.0}


# ---------------------------------------------------------------------------
# IDS telemetry state (what /api/ids/telemetry returns)
# ---------------------------------------------------------------------------

def _feed(service, lis, msg):
    ev = lis._convert_to_event(msg)
    if ev is not None:
        service._update_telemetry(ev)


def test_only_global_position_int_sets_vehicle_position_and_alt():
    service, lis = IDSService(), _listener()
    _feed(service, lis, _gpi(*HOME, alt_amsl=70.0, rel_alt=10.0))
    # Raw GPS antenna altitude and a mission/home item must not overwrite it.
    _feed(service, lis, _gps_raw(HOME[0], HOME[1], alt_amsl=91.5))
    _feed(service, lis, _with_src(_dialect().mission_item_int_encode(
        1, 1, 0, 0, 16, 0, 1, 0, 0, 0, 0, int(HOME[0] * 1e7), int(HOME[1] * 1e7), 0.0, 0)))
    t = service.get_telemetry()
    assert t["position"]["alt"] == 70.0
    assert t["relative_alt"] == 10.0
    assert t["gps_quality"]["fix_type"] == 6          # GPS_RAW_INT still used for GPS quality


def test_groundspeed_comes_from_vfr_hud():
    service, lis = IDSService(), _listener()
    _feed(service, lis, _gpi(*HOME, alt_amsl=70.0, rel_alt=10.0, vx=300, vy=400))
    _feed(service, lis, _vfr(groundspeed=4.2, airspeed=9.9))
    t = service.get_telemetry()
    assert t["groundspeed"] == 4.2
    assert t["velocity"]["vx"] == 3.0                  # NED velocity from GLOBAL_POSITION_INT only


def test_mission_state_only_from_mission_current():
    service, lis = IDSService(), _listener()
    _feed(service, lis, _with_src(_dialect().mission_current_encode(4)))
    _feed(service, lis, _gpi(*HOME, alt_amsl=70.0, rel_alt=10.0))   # carries model default "IDLE"
    _feed(service, lis, _vfr(groundspeed=1.0))
    t = service.get_telemetry()
    assert t["mission_state"] == "WP4"
    assert t["current_waypoint"] == 4


def test_unknown_state_is_not_presented_as_live_values():
    t = IDSService().get_telemetry()
    assert t["last_heartbeat_time"] == 0.0             # dashboard shows ARM "—" until a HEARTBEAT
    assert t["mission_state"] is None
    assert t["relative_alt"] is None and t["groundspeed"] is None and t["home"] is None


# ---------------------------------------------------------------------------
# Dashboard presentation
# ---------------------------------------------------------------------------

def test_dashboard_alt_is_relative_not_amsl():
    from src.dashboard.app import live_altitude_text
    telemetry = {"position": {"lat": HOME[0], "lon": HOME[1], "alt": 70.0}, "relative_alt": 10.0}
    assert live_altitude_text(telemetry) == "10.0 m"
    assert live_altitude_text({"position": {"alt": 70.0}}) == "—"


def test_dashboard_speed_is_vfr_groundspeed_not_derived():
    from src.dashboard.app import live_speed_text
    telemetry = {"velocity": {"vx": 30.0, "vy": 40.0}, "groundspeed": 4.2}
    assert live_speed_text(telemetry) == "4.2 m/s"
    assert live_speed_text({"velocity": {"vx": 3.0, "vy": 4.0}}) == "—"


def test_home_distance_is_computed_or_unavailable():
    from src.dashboard.app import home_distance_text
    home = {"lat": HOME[0], "lon": HOME[1], "alt": 60.0}
    assert home_distance_text({"position": {"lat": HOME[0], "lon": HOME[1]}}) == "—"
    assert home_distance_text({"position": {"lat": HOME[0], "lon": HOME[1]}, "home": home}) == "0 m"
    north_100m = HOME[0] + 100.0 / 111195.0
    assert home_distance_text({"position": {"lat": north_100m, "lon": HOME[1]}, "home": home}) == "100 m"


def test_distinct_route_collapses_repeated_home_reads():
    from src.dashboard.app import distinct_route
    home = {"lat": HOME[0], "lon": HOME[1], "alt": 0.0}
    assert len(distinct_route([home, home, home])) == 1
    wp = {"lat": HOME[0] + 0.001, "lon": HOME[1], "alt": 20.0}
    wp_int = {"lat": HOME[0] + 0.001 + 3e-7, "lon": HOME[1], "alt": 20.0}  # MISSION_ITEM_INT rounding
    # A GCS re-reading the whole plan resends every point; the route is still home -> wp.
    assert distinct_route([home, wp, home, wp_int, home]) == [HOME, (HOME[0] + 0.001, HOME[1])]


def test_live_map_base_is_stable_while_uav_moves():
    """The component key hashes the base map script; it must not change with position."""
    import folium
    from streamlit_folium import _get_map_string, generate_js_hash
    from src.dashboard.app import live_map_layers, map_origin

    live = {}
    keys = set()
    for step in range(3):
        telemetry = {"position": {"lat": HOME[0] + step * 1e-4, "lon": HOME[1], "alt": 70.0},
                     "relative_alt": 10.0, "heading": 90 * step}
        origin = map_origin(live, "map_origin", [telemetry.get("home"), telemetry["position"]])
        base = folium.Map(location=list(origin), zoom_start=17, control_scale=True)
        base.get_root().render()
        keys.add(generate_js_hash(_get_map_string(base), "live_map_350"))
        live_map_layers(telemetry, [[HOME[0], HOME[1]]])  # moving content builds independently
    assert len(keys) == 1
    assert live["map_origin"] == HOME


def test_live_fragment_uses_stable_single_map():
    import src.dashboard.app as app
    source = inspect.getsource(app._render_live_fragment)
    assert "feature_group_to_add=" in source
    assert "returned_objects=[]" in source
    assert 'key=f"live_map_{map_height}"' in source    # no data-derived key
    assert "st.tabs(" not in source                     # only the selected view renders
    assert source.count("st_folium(") == 2              # one live map, one mission map
    assert "0.0km" not in source                        # no hardcoded HOME distance
