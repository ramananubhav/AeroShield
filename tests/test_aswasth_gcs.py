"""Tests for the ported Aswastha/Aswasth Mission Planning & Fly (GCS) integration."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from src.api.routes import set_service
from src.core.aswasth_gcs import (
    AswasthGCSService,
    compute_mission_metrics,
    evaluate_geofences,
    export_geofences_geojson,
    haversine_distance_m,
    import_geofences_geojson,
    validate_dto,
    validate_mission,
)
from src.core.ids_service import IDSService
from src.main import app


def test_mission_metrics_and_validator():
    wps = [
        {"lat": 37.241861, "lon": -115.796917, "alt_agl_m": 10.0, "speed_mps": 5.0, "action": "TAKEOFF"},
        {"lat": 37.242761, "lon": -115.796917, "alt_agl_m": 30.0, "speed_mps": 5.0, "action": "WAYPOINT"},
    ]
    assert validate_mission(wps) == []
    metrics = compute_mission_metrics(wps)
    ground_expected = haversine_distance_m(37.241861, -115.796917, 37.242761, -115.796917)
    assert abs(metrics["ground_distance_m"] - ground_expected) < 0.2
    assert metrics["distance_3d_m"] > metrics["ground_distance_m"]
    assert abs(metrics["cumulative_ascent_m"] - 20.0) < 0.01
    assert metrics["cumulative_descent_m"] == 0.0
    assert metrics["max_altitude_agl_m"] == 30.0
    assert metrics["flight_time_s"] > 0

    assert validate_mission([]) == ["The mission has no waypoints"]
    bad = [{"lat": 95.0, "lon": 0.0, "alt_agl_m": 10.0, "speed_mps": 5.0, "action": "WAYPOINT"}]
    assert any("Latitude" in p for p in validate_mission(bad))
    bad_speed = [{"lat": 37.0, "lon": -115.0, "alt_agl_m": 10.0, "speed_mps": 0.0, "action": "WAYPOINT"}]
    assert any("Speed" in p for p in validate_mission(bad_speed))


def test_dto_lifecycle_and_bounds(tmp_path: Path):
    gcs = AswasthGCSService(state_path=tmp_path / "gcs.json")
    # Cannot submit empty mission
    with pytest.raises(ValueError, match="waypoint"):
        gcs.transition_dto("SUBMITTED")

    gcs.build_box_survey_preset(center_lat=37.241861, center_lon=-115.796917, leg_m=40.0, alt_agl_m=20.0)
    # Tighten operational area so WP falls outside
    gcs.update_dto({
        "dto_id": "DTO-TEST-1",
        "task_name": "Perimeter Patrol",
        "operator_callsign": "EAGLE-1",
        "payload_task": "MAPPING",
        "operational_area": {
            "south_deg": 37.240,
            "north_deg": 37.241,
            "west_deg": -115.798,
            "east_deg": -115.795,
        },
    })
    probs = validate_dto(gcs.dto, gcs.waypoints)
    assert any("outside operational area" in p for p in probs)
    with pytest.raises(ValueError, match="outside operational area"):
        gcs.transition_dto("SUBMITTED")

    # Expand operational area cleanly -> DRAFT -> SUBMITTED -> APPROVED -> ASSIGNED -> ACTIVE -> COMPLETED
    gcs.update_dto({
        "operational_area": {
            "south_deg": 37.240,
            "north_deg": 37.244,
            "west_deg": -115.799,
            "east_deg": -115.794,
        },
    })
    gcs.transition_dto("SUBMITTED")
    gcs.transition_dto("APPROVED")
    gcs.transition_dto("ASSIGNED", assigned_vehicle="UAV-01")
    gcs.transition_dto("ACTIVE")
    gcs.transition_dto("COMPLETED")
    assert gcs.dto["status"] == "COMPLETED"
    # Terminal state rejects transitions
    with pytest.raises(ValueError, match="Illegal DTO transition"):
        gcs.transition_dto("DRAFT")


def test_geofences_evaluation_and_geojson_roundtrip(tmp_path: Path):
    gcs = AswasthGCSService(state_path=tmp_path / "gcs.json")
    poly_res = gcs.add_geofence({
        "name": "No-Fly Box",
        "shape": "POLYGON",
        "purpose": "KEEP_OUT",
        "vertices": [
            [37.241, -115.798],
            [37.243, -115.798],
            [37.243, -115.795],
            [37.241, -115.795],
        ],
        "floor_m": 0,
        "ceiling_m": 100,
        "margin_m": 15,
    })
    circle_res = gcs.add_geofence({
        "name": "Safe Circle",
        "shape": "CIRCLE",
        "purpose": "KEEP_IN",
        "center": [37.242, -115.7965],
        "radius_m": 200,
        "floor_m": 0,
        "ceiling_m": 120,
    })
    assert poly_res["geofence"]["shape"] == "POLYGON"
    assert circle_res["geofence"]["shape"] == "CIRCLE"

    eval_in = evaluate_geofences(
        gcs.geofences,
        {"position": {"lat": 37.242, "lon": -115.7965}, "relative_alt": 25.0},
        [{"lat": 37.242, "lon": -115.7965, "alt_agl_m": 25.0}],
    )
    assert any(b["name"] == "No-Fly Box" for b in eval_in["breaches"])
    assert any(c["name"] == "No-Fly Box" for c in eval_in["route_conflicts"])

    exported = export_geofences_geojson(gcs.geofences)
    assert exported["type"] == "FeatureCollection"
    assert exported["metadata"]["schemaVersion"] == "2.0.0"
    reimported = import_geofences_geojson(exported)
    assert len(reimported) == 2
    assert {f["shape"] for f in reimported} == {"POLYGON", "CIRCLE"}


def test_gcs_rest_api_persistence_and_mocked_mavlink(tmp_path: Path, monkeypatch):
    svc = IDSService()
    svc.gcs = AswasthGCSService(state_path=tmp_path / "gcs.json")
    set_service(svc)
    client = TestClient(app)

    # Box survey preset + save + reload
    preset = client.post("/api/gcs/mission/preset/box-survey", json={"leg_m": 40, "alt_agl_m": 25})
    assert preset.status_code == 200
    assert len(preset.json()["mission"]["waypoints"]) == 5

    saved = client.post("/api/gcs/mission/save", json={
        "name": "Saved Survey",
        "waypoints": preset.json()["mission"]["waypoints"],
        "rtl_after": True,
    })
    assert saved.status_code == 200
    mid = saved.json()["saved"]["id"]
    assert len(client.get("/api/gcs/missions").json()["missions"]) == 1

    # Validation endpoint
    val = client.post("/api/gcs/mission/validate", json={
        "name": "Check",
        "waypoints": preset.json()["mission"]["waypoints"],
    })
    assert val.status_code == 200
    assert val.json()["valid"] is True

    # Mock MAVLink upload + verify R013 syncs planned_waypoints
    fake_master = MagicMock()
    sent_items = []
    fake_master.mav.mission_item_int_send.side_effect = lambda *args: sent_items.append(args)

    clear_ack = MagicMock()
    clear_ack.get_type.return_value = "MISSION_ACK"
    clear_ack.type = 0
    req_msgs = [clear_ack]
    for i in range(6):  # home + 5 waypoints
        m = MagicMock()
        m.get_type.return_value = "MISSION_REQUEST_INT"
        m.seq = i
        req_msgs.append(m)
    ack = MagicMock()
    ack.get_type.return_value = "MISSION_ACK"
    ack.type = 0
    req_msgs.append(ack)
    fake_master.recv_match.side_effect = req_msgs

    monkeypatch.setattr(svc.gcs, "_connect_fc", lambda **kw: (fake_master, "tcp:mock:5760"))
    up = client.post("/api/gcs/mission/upload", json={"source_system": 255})
    assert up.status_code == 200
    body = up.json()
    assert body["accepted"] is True
    assert len(sent_items) == 6
    assert body["state"]["mission"]["uploaded"] is True
    assert body["state"]["dto"]["status"] == "ASSIGNED"
    assert len(svc.engine.level3.planned_waypoints) == 5

    # Mock flight command (TAKEOFF): ARM ack (400) followed by TAKEOFF ack (22)
    ack_arm = MagicMock()
    ack_arm.command = 400
    ack_arm.result = 0
    cmd_ack = MagicMock()
    cmd_ack.command = 22
    cmd_ack.result = 0
    fake_master.recv_match.side_effect = [ack_arm, cmd_ack]
    cmd = client.post("/api/gcs/command", json={"command": "TAKEOFF", "altitude_m": 15.0, "source_system": 255})
    assert cmd.status_code == 200
    assert cmd.json()["accepted"] is True

    # Delete saved mission cleanly
    reloaded = client.post(f"/api/gcs/mission/load/{mid}")
    assert reloaded.status_code == 200
    assert client.delete(f"/api/gcs/mission/{mid}").status_code == 200
    assert client.get("/api/gcs/missions").json()["missions"] == []


def test_dvd_mission_discovery_and_load(tmp_path: Path):
    dvd_dir = tmp_path / "missions"
    dvd_dir.mkdir()
    (dvd_dir / "waypoints_circle.txt").write_text(
        "37.241861, -115.796917, 3\n"
        "37.241961, -115.796917, 3\n"
        "37.241961, -115.796817, 3\n",
        encoding="utf-8",
    )
    (dvd_dir / "patrol.waypoints").write_text(
        "QGC WPL 110\n"
        "0\t1\t0\t16\t0\t0\t0\t0\t37.241861\t-115.796917\t137.0\t1\n"
        "1\t0\t3\t22\t0\t0\t0\t0\t37.241861\t-115.796917\t15.0\t1\n"
        "2\t0\t3\t16\t0\t0\t0\t0\t37.242200\t-115.796500\t15.0\t1\n",
        encoding="utf-8",
    )
    gcs = AswasthGCSService(state_path=tmp_path / "gcs.json", dvd_mission_dirs=(dvd_dir,))
    found = gcs.list_dvd_missions()
    assert {m["id"] for m in found} == {"dvd-waypoints_circle", "dvd-patrol"}
    circle_meta = next(m for m in found if m["id"] == "dvd-waypoints_circle")
    assert circle_meta["waypoint_count"] == 3
    assert circle_meta["name"] == "DVD Circle Mission (Stage 3)"

    exact = gcs.load_dvd_mission("dvd-waypoints_circle")
    assert exact is not None
    assert exact["recentered"] is False
    assert abs(exact["waypoints"][0]["lat"] - 37.241861) < 1e-6

    shifted = gcs.load_dvd_mission("dvd-waypoints_circle", recenter_lat=37.250000, recenter_lon=-115.790000, min_alt_m=10.0)
    assert shifted is not None
    assert shifted["recentered"] is True
    assert abs(shifted["waypoints"][0]["lat"] - 37.250000) < 1e-6
    assert abs(shifted["waypoints"][0]["lon"] - (-115.790000)) < 1e-6
    assert shifted["waypoints"][0]["alt_agl_m"] == 10.0


def test_download_mission_and_autopilot_fly_and_wp_parse(tmp_path: Path, monkeypatch):
    from src.models import UAVEvent

    svc = IDSService()
    svc.gcs = AswasthGCSService(state_path=tmp_path / "gcs.json")
    set_service(svc)
    client = TestClient(app)

    # Verify WP_<seq> parsing sets current_waypoint cleanly & compid=191 HB does not clobber FC AUTO mode
    ev = UAVEvent(event_type="MISSION_STATE", mission_state="WP_4", message_type="MISSION_CURRENT", source="tshark")
    svc._update_telemetry(ev)
    assert svc.get_telemetry()["current_waypoint"] == 4
    hb_fc = UAVEvent(event_type="HEARTBEAT", system_id=1, component_id=1, flight_mode="AUTO", armed=True, source="tshark")
    hb_comp = UAVEvent(event_type="HEARTBEAT", system_id=1, component_id=191, flight_mode="STABILIZE", armed=False, source="tshark")
    svc._update_telemetry(hb_fc)
    svc._update_telemetry(hb_comp)
    assert svc.get_telemetry()["flight_mode"] == "AUTO"
    assert svc.get_telemetry()["armed"] is True

    fake_master = MagicMock()
    monkeypatch.setattr(svc.gcs, "_connect_fc", lambda **kw: (fake_master, "tcp:mock:5760"))

    # 1. Empty FC mission returns EMPTY gracefully without wiping draft
    cnt_empty = MagicMock()
    cnt_empty.count = 0
    fake_master.recv_match.side_effect = [cnt_empty]
    empty_res = client.post("/api/gcs/mission/download", json={"source_system": 1})
    assert empty_res.status_code == 200
    assert empty_res.json()["outcome"] == "EMPTY"
    assert empty_res.json()["count"] == 0

    # 2. Download Home + TAKEOFF + WAYPOINT + RTL (0,0 filled from home)
    def _mk_item(seq, cmd, x, y, z, frame=6, mtype="MISSION_ITEM_INT"):
        m = MagicMock()
        m.get_type.return_value = mtype
        m.seq = seq
        m.command = cmd
        m.frame = frame
        m.x = x
        m.y = y
        m.z = z
        return m

    cnt = MagicMock()
    cnt.count = 4
    fake_master.recv_match.side_effect = [
        cnt,
        _mk_item(0, 16, 372418610, -1157969170, 0.0),
        _mk_item(1, 22, 372418610, -1157969170, 12.0),
        _mk_item(2, 16, 372422000, -1157969170, 15.0),
        _mk_item(3, 20, 0, 0, 0.0),
    ]
    dl = client.post("/api/gcs/mission/download", json={"source_system": 1})
    assert dl.status_code == 200
    body = dl.json()
    assert body["accepted"] is True
    assert body["home"]["lat"] == pytest.approx(37.241861, abs=1e-6)
    assert len(body["waypoints"]) == 3
    assert [w["action"] for w in body["waypoints"]] == ["TAKEOFF", "WAYPOINT", "RETURN_TO_LAUNCH"]
    assert body["waypoints"][2]["lat"] == pytest.approx(37.241861, abs=1e-6)
    assert len(svc.engine.level3.planned_waypoints) == 3

    # 3. Verify AUTOPILOT_FLY runs GUIDED -> ARM -> TAKEOFF -> climb -> AUTO -> MISSION_START
    gp_low = MagicMock()
    gp_low.get_type.return_value = "GLOBAL_POSITION_INT"
    gp_low.relative_alt = 100  # 0.1m
    hb_dis = MagicMock()
    hb_dis.get_type.return_value = "HEARTBEAT"
    hb_dis.get_srcSystem.return_value = 1
    hb_dis.get_srcComponent.return_value = 1
    hb_dis.base_mode = 81  # disarmed
    hb_dis.custom_mode = 0
    ack_arm = MagicMock()
    ack_arm.command = 400
    ack_arm.result = 0
    ack_to = MagicMock()
    ack_to.command = 22
    ack_to.result = 0
    gp_up = MagicMock()
    gp_up.get_type.return_value = "GLOBAL_POSITION_INT"
    gp_up.relative_alt = 5200  # 5.2m
    ack_ms = MagicMock()
    ack_ms.command = 300
    ack_ms.result = 0

    fake_master.recv_match.side_effect = [gp_low, hb_dis, ack_arm, ack_to, gp_up, ack_ms]
    fly = client.post("/api/gcs/command", json={"command": "AUTOPILOT_FLY", "altitude_m": 10.0, "source_system": 1})
    assert fly.status_code == 200
    assert fly.json()["accepted"] is True
    assert "AUTOPILOT FLY engaged" in fly.json()["message"]
    fake_master.mav.mission_set_current_send.assert_called_with(1, 1, 1)
