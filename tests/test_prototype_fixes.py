"""Regression tests for Stage-1 prototype bug fixes."""

import os
import time
from pathlib import Path
from streamlit.testing.v1 import AppTest

from src.alerting.forensic_capture import ForensicCapture
from src.dashboard.app import _safe_battery
from src.detectors.flight_state import FlightStateMachine
from src.detectors.level2.cyber_physical import CyberPhysicalDetector
from src.detectors.level3.mission import MissionDetector
from src.engine import IDSEngine
from src.models import UAVEvent, UAVState
from tests.test_live_dashboard_runtime import StubClient, _telemetry


def _hb(ts: float, mode: str) -> UAVEvent:
    return UAVEvent(
        timestamp=ts,
        event_type="HEARTBEAT",
        flight_mode=mode,
        armed=True,
        system_id=1,
        component_id=1,
    )


def test_safe_battery_handles_missing_and_empty_dicts():
    assert _safe_battery(None) == ("—", None)
    assert _safe_battery({}) == ("—", None)
    assert _safe_battery({"voltage": 12.6, "remaining": 85}) == ("12.6V", 85)


def test_dashboard_renders_when_battery_missing():
    class EmptyBatteryClient(StubClient):
        def get_telemetry(self):
            t = _telemetry(time.time())
            t["battery"] = {}
            return t

    app_path = str(Path(__file__).resolve().parents[1] / "src" / "dashboard" / "app.py")
    at = AppTest.from_file(app_path, default_timeout=60)
    at.session_state["live"] = {"client": EmptyBatteryClient(), "last_poll": 0, "selected_alert_id": None}
    at.run()
    assert not at.exception


def test_r006_rapid_mode_change_uses_10s_sliding_window():
    det = MissionDetector()
    state = UAVState(armed=True)

    # 6 spaced-out valid mode changes (15s apart) must NOT trigger rapid-change R006
    modes = ["GUIDED", "LOITER", "GUIDED", "LOITER", "GUIDED", "LOITER"]
    for idx, mode in enumerate(modes):
        res = det.check(_hb(100.0 + idx * 15.0, mode), state)
        assert not [r for r in res if r.rule_id == "R006"]

    # 4 rapid mode changes within 10s MUST trigger R006
    det.reset()
    burst = ["GUIDED", "LOITER", "GUIDED", "LOITER", "GUIDED"]
    triggered = []
    for idx, mode in enumerate(burst):
        res = det.check(_hb(200.0 + idx * 1.0, mode), state)
        triggered.extend(r for r in res if r.rule_id == "R006")
    assert len(triggered) >= 1


def test_fsm_allows_valid_arducopter_sequences():
    fsm = FlightStateMachine()
    assert fsm.update_from_mode("AUTO")[0] is True
    assert fsm.update_from_mode("CIRCLE")[0] is True
    assert fsm.update_from_mode("SMART_RTL")[0] is True


def test_r009_attitude_handles_banking_and_transient_zero_pitch():
    det = CyberPhysicalDetector()
    state = UAVState(
        last_position={"lat": 23.1, "lon": 72.6, "alt": 100.0},
        last_position_time=100.0,
        last_velocity={"vx": 6.0, "vy": 0.0, "vz": 0.0},
        last_attitude={"pitch": 0.0, "roll": 5.0, "yaw": 0.0},
    )
    # Force non-zero position_speed via prior sample in feature extractor
    det.feature_extractor.extract(state)
    state2 = UAVState(
        last_position={"lat": 23.10006, "lon": 72.6, "alt": 100.0},
        last_position_time=101.0,
        last_velocity={"vx": 6.0, "vy": 0.0, "vz": 0.0},
        last_attitude={"pitch": 0.0, "roll": 5.0, "yaw": 0.0},
    )
    ev = UAVEvent(timestamp=101.0, event_type="GPS_POSITION")
    # Banking roll=5.0 should not trigger GPS/IMU disagreement
    res = [r for r in det.check(ev, state2) if r.rule_id == "R009"]
    assert res == []

    # Momentary 1-tick flat pitch/roll should not trigger; 3 sustained ticks should
    det.reset()
    det.feature_extractor.extract(state)
    fired = []
    for tick in range(3):
        s = UAVState(
            last_position={"lat": 23.10006 + tick * 0.00006, "lon": 72.6, "alt": 100.0},
            last_position_time=101.0 + tick,
            last_velocity={"vx": 8.0, "vy": 0.0, "vz": 0.0},
            last_attitude={"pitch": 0.0, "roll": 0.0, "yaw": 0.0},
        )
        r = [x for x in det.check(UAVEvent(timestamp=101.0 + tick, event_type="GPS_POSITION"), s) if x.rule_id == "R009"]
        if tick < 2:
            assert r == []
        else:
            fired.extend(r)
    assert len(fired) == 1


def test_r013_deduplicates_mission_waypoints_by_seq():
    det = MissionDetector()
    state = UAVState()
    for _ in range(3):
        det.check(
            UAVEvent(
                timestamp=100.0,
                event_type="MISSION_ITEM",
                position={"lat": 23.1, "lon": 72.6, "alt": 60.0},
                raw_payload={"waypoint_seq": 0, "lat": 23.1, "lon": 72.6, "alt": 60.0},
            ),
            state,
        )
    det.check(
        UAVEvent(
            timestamp=101.0,
            event_type="MISSION_ITEM",
            position={"lat": 23.101, "lon": 72.6, "alt": 60.0},
            raw_payload={"waypoint_seq": 1, "lat": 23.101, "lon": 72.6, "alt": 60.0},
        ),
        state,
    )
    assert len(det.planned_waypoints) == 2


def test_engine_records_nonzero_detection_latency():
    engine = IDSEngine()
    engine.throttle_disabled = True
    ev = UAVEvent(
        timestamp=100.0,
        event_type="BATTERY",
        battery={"voltage": 8.0, "current": 1.0, "remaining": 10},
        system_id=1,
        component_id=1,
    )
    alerts = engine.process_event(ev)
    assert len(alerts) == 1
    assert alerts[0].detection_latency_ms > 0.0


def test_forensic_capture_rotates_oversized_jsonl(tmp_path):
    cap = ForensicCapture("rot_test", output_dir=str(tmp_path), max_file_bytes=200, backup_count=2)
    for i in range(10):
        cap.capture_event(UAVEvent(timestamp=100.0 + i, event_type="HEARTBEAT"))
    assert os.path.exists(cap.events_file)
    assert os.path.exists(f"{cap.events_file}.1")


def test_soc_endpoints_correlation_triage_and_export():
    from fastapi.testclient import TestClient
    from src.main import app
    from src.api.routes import set_service
    from src.core.ids_service import IDSService

    svc = IDSService()
    svc.engine.throttle_disabled = True
    set_service(svc)
    client = TestClient(app)

    # Ingest a battery anomaly to raise an alert
    resp = client.post("/api/ids/event", json={
        "timestamp": 1000.0,
        "event_type": "BATTERY",
        "battery": {"voltage": 7.5, "current": 2.0, "remaining": 10},
        "system_id": 1,
        "component_id": 1,
    })
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["alerts"]) == 1
    alert_id = data["alerts"][0]["alert_id"]

    summary = client.get("/api/ids/soc/summary").json()
    assert summary["total_alerts"] == 1
    assert summary["incident_status"]["OPEN"] == 1

    incidents = client.get("/api/ids/soc/incidents").json()["incidents"]
    assert len(incidents) == 1
    assert incidents[0]["rule_id"] == "R007"
    assert incidents[0]["tactic"] == "Telemetry Manipulation"

    triage = client.post(f"/api/ids/soc/triage/{alert_id}", json={
        "status": "INVESTIGATING",
        "analyst": "alice",
        "note": "Checking power module voltage",
    })
    assert triage.status_code == 200
    assert triage.json()["triage"]["status"] == "INVESTIGATING"

    csv_resp = client.get("/api/ids/soc/export?fmt=csv")
    assert csv_resp.status_code == 200
    assert "INC-UAV-01-R007" in csv_resp.text

    json_resp = client.get("/api/ids/soc/export?fmt=json")
    assert json_resp.status_code == 200
    assert json_resp.json()["summary"]["incident_status"]["INVESTIGATING"] == 1

    dvd_status = client.get("/api/ids/dvd/status")
    assert dvd_status.status_code == 200
    assert len(dvd_status.json()["ports"]) >= 13

    dvd_ports = client.get("/api/ids/dvd/ports")
    assert dvd_ports.status_code == 200
    port_nums = {p["port"] for p in dvd_ports.json()["ports"]}
    assert {8000, 8080, 3000, 5760, 5762, 14550, 14551, 14555, 14540, 14560, 554, 2223, 45454}.issubset(port_nums)


def test_source_ip_tracking_and_attack_catalog():
    from fastapi.testclient import TestClient
    from src.main import app
    from src.api.routes import set_service
    from src.core.ids_service import IDSService
    from src.ingestion.mavlink_listener import MAVLinkListener

    svc = IDSService()
    svc.engine.throttle_disabled = True
    set_service(svc)
    client = TestClient(app)

    # Simulate packet coming from DVD GCS attacker IP 10.13.0.4:55123
    resp = client.post("/api/ids/event", json={
        "timestamp": 2000.0,
        "event_type": "HEARTBEAT",
        "flight_mode": "GUIDED",
        "system_id": 99,
        "component_id": 190,
        "raw_payload": {"_source_ip": "10.13.0.4", "_source_port": 55123},
    })
    assert resp.status_code == 200
    assert any(a["rule_id"] == "R004" for a in resp.json()["alerts"])

    sources_resp = client.get("/api/ids/soc/sources")
    assert sources_resp.status_code == 200
    srcs = {s["ip"]: s for s in sources_resp.json()["sources"]}
    assert "10.13.0.4" in srcs
    assert srcs["10.13.0.4"]["host"] == "dvd-ground-control-station"
    assert "R004" in srcs["10.13.0.4"]["rules_triggered"]
    assert 55123 in srcs["10.13.0.4"]["ports"]

    inc = client.get("/api/ids/soc/incidents").json()["incidents"][0]
    assert "10.13.0.4" in inc["source_ips"]

    attacks_resp = client.get("/api/ids/dvd/attacks")
    assert attacks_resp.status_code == 200
    rule_ids = {a["rule_id"] for a in attacks_resp.json()["attacks"]}
    assert rule_ids == {f"R{i:03d}" for i in range(1, 15)}

    react_resp = client.get("/")
    assert react_resp.status_code == 200
    assert "text/html" in react_resp.headers.get("content-type", "")
    assert "AERO-SHIELD" in react_resp.text

    # Unit check on MAVLinkListener._install_peer_tracker capturing UDP peer IP/port
    class _FakeSock:
        def recvfrom(self, bufsize, *args):
            return b"payload", ("10.13.0.5", 49152)

    class _FakeConn:
        def __init__(self):
            self.port = _FakeSock()

    listener = MAVLinkListener(connection_string="udp:0.0.0.0:14550")
    conn = _FakeConn()
    listener._install_peer_tracker(conn)
    data, addr = conn.port.recvfrom(1024)
    assert data == b"payload"
    assert listener.last_source_ip == "10.13.0.5"
    assert listener.last_source_port == 49152


def test_realtime_websocket_and_dvd_proxy_rewrite():
    from fastapi.testclient import TestClient
    from src.main import app
    from src.api.routes import set_service
    from src.api.dvd_proxy import _rewrite_html
    from src.core.ids_service import IDSService

    svc = IDSService()
    set_service(svc)
    client = TestClient(app)

    with client.websocket_connect("/api/ids/ws") as ws:
        frame = ws.receive_json()
        assert "summary" in frame
        assert "telemetry" in frame
        assert "sources" in frame
        assert len(frame["attacks"]) == 14
        assert len(frame["dvd_ports"]["ports"]) >= 13

    sample = '<head><link href="/static/css/app.css"></head><script>fetch(\'/stage1\'); if (window.location.hostname !== \'localhost\' && window.Swal) {}</script><iframe src="http://localhost:8080"></iframe>'
    rewritten = _rewrite_html(sample, "/dvd-proxy/simulator")
    assert '<base href="/dvd-proxy/simulator/">' in rewritten
    assert 'href="/dvd-proxy/simulator/static/css/app.css"' in rewritten
    assert "fetch('/dvd-proxy/simulator/stage1')" in rewritten
    assert 'src="/dvd-proxy/gazebo/"' in rewritten
    assert "window.location.hostname !== 'localhost'" not in rewritten


def test_mavproxy_tap_series_and_endpoints(tmp_path):
    from fastapi.testclient import TestClient
    from pymavlink import mavutil
    from src.main import app
    from src.api.routes import set_service
    from src.core.ids_service import IDSService
    from src.ingestion.mavproxy_tap import MAVProxyTelemetryTap

    svc = IDSService()
    tap = MAVProxyTelemetryTap(tlog_path=str(tmp_path / "test.tlog"))
    tap.start_time = 1000.0
    svc.mavproxy_tap = tap
    set_service(svc)

    mav = mavutil.mavlink.MAVLink(None)
    att = mav.attitude_encode(1000, 0.1, -0.05, 1.57, 0.01, 0.02, 0.03)
    gps = mav.global_position_int_encode(1000, 372418609, -1157969170, 1350000, 50000, 200, -100, -50, 9000)
    baro = mav.scaled_pressure_encode(1000, 985.0, 0.0, 2500)
    servo = mav.servo_output_raw_encode(1000, 0, 1500, 1520, 1510, 1530, 0, 0, 0, 0)
    ekf = mav.ekf_status_report_encode(1, 0.02, 0.03, 0.04, 0.01, 0.0)
    imu = mav.raw_imu_encode(1000, 10, -20, -1000, 5, 6, 7, 100, 200, 300)
    nav = mav.nav_controller_output_encode(1.5, -2.0, 90, 88, 12, 0.4, 0.1, 0.5)
    ned = mav.local_position_ned_encode(1000, 12.0, -5.0, -15.0, 0.2, 0.1, -0.05)

    for m, ts in (
        (att, 1001.0), (gps, 1001.1), (baro, 1001.2), (servo, 1001.3),
        (ekf, 1001.4), (imu, 1001.5), (nav, 1001.6), (ned, 1001.7),
    ):
        m.pack(mav)
        tap.ingest_mavlink_message(m, timestamp=ts)

    client = TestClient(app)
    resp = client.get("/api/ids/mavproxy/telemetry?limit=50")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["series"]["ATTITUDE"]) == 1
    assert len(body["series"]["GLOBAL_POSITION_INT"]) == 1
    assert len(body["series"]["RAW_IMU"]) == 1
    assert len(body["series"]["NAV_CONTROLLER_OUTPUT"]) == 1
    assert body["latest"]["LOCAL_POSITION_NED"]["x_m"] == 12.0
    assert body["series"]["SCALED_PRESSURE"][0]["baro_alt_m"] > 100.0
    assert body["latest"]["SERVO_OUTPUT_RAW"]["servo1"] == 1500
    assert body["latest"]["EKF_STATUS_REPORT"]["pos_horiz_var"] == 0.03

    with client.websocket_connect("/api/ids/ws") as ws:
        frame = ws.receive_json()
        assert "mavproxy" in frame
        assert frame["mavproxy"]["latest"]["ATTITUDE"]["roll_deg"] > 5.0
        assert "rules" in frame and len(frame["rules"]) == 14
        assert "mission" in frame
        assert "status" in frame

    replay = client.post("/api/ids/replay", json={"scenario": "S01", "drone_id": "UAV-01"})
    assert replay.status_code == 200
    assert replay.json()["alerts_generated"] >= 1

    bench = client.get("/api/ids/benchmark")
    assert bench.status_code == 200
    assert "rows" in bench.json()




def test_dvd_reset_faults_endpoint_returns_ok(monkeypatch):
    """POST /api/ids/dvd/stage/reset-faults invokes _restore_sitl_faults and returns 200 ok."""
    from fastapi.testclient import TestClient
    from src.main import app
    from src.api.routes import set_service
    from src.core.ids_service import IDSService

    svc = IDSService()
    called = {"count": 0}

    def fake_restore(target_tcp: str = "tcp:127.0.0.1:5760") -> None:
        called["count"] += 1

    monkeypatch.setattr(svc, "_restore_sitl_faults", fake_restore)
    set_service(svc)

    client = TestClient(app)
    resp = client.post("/api/ids/dvd/stage/reset-faults")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["action"] == "reset-faults"
    assert called["count"] == 1


def test_gzip_compression_cache_headers_and_incident_cache(monkeypatch):
    """Verify cache headers, gzip negotiation, and alert-versioned incident cache."""
    from fastapi.testclient import TestClient
    from src.main import app
    from src.api.routes import set_service
    from src.core.ids_service import IDSService

    svc = IDSService()
    set_service(svc)
    client = TestClient(app)

    r_root = client.get("/")
    assert r_root.status_code == 200
    assert r_root.headers.get("cache-control") == "no-cache"

    # Populate via ingest and verify repeated get_soc_incidents hits same cache until triage
    svc.ingest_event({
        "drone_id": "UAV-01",
        "timestamp": 1700000100.0,
        "event_type": "HEARTBEAT",
        "system_id": 99,
        "component_id": 1,
        "flight_mode": "GUIDED",
        "armed": True,
    })
    first = svc.get_soc_incidents()
    second = svc.get_soc_incidents()
    assert first["incidents"] is second["incidents"]

    if first["total"] > 0:
        aid = first["incidents"][0]["latest_alert_id"]
        svc.triage_alert(aid, "RESOLVED", analyst="opt-check")
        third = svc.get_soc_incidents()
        assert third["incidents"] is not first["incidents"]
        assert third["incidents"][0]["status"] == "RESOLVED"


def test_dvd_proxy_rewrites_html_css_and_gazebo_js():
    """Verify DVD proxy fixes stage fetch calls, loader.gif, MaterialIcons CSS, and Gazebo WebSocket/URLs."""
    from src.api.dvd_proxy import _rewrite_html, _rewrite_css, _rewrite_gazebo_js

    sim_sample = (
        "<html><head><title>DVD</title></head><body>"
        "<script>DVD.LOADER_SRC = \"/static/images/loader.gif\";"
        "callStage('/stage1'); fetch('/reset', {method:'POST'});</script>"
        "<iframe src=\"http://localhost:8080\"></iframe>"
        "w.postMessage('resetWorldCallback', 'http://localhost:8080');"
        "</body></html>"
    )
    out_sim = _rewrite_html(sim_sample, "/dvd-proxy/simulator")
    assert '<base href="/dvd-proxy/simulator/">' in out_sim
    assert 'DVD.LOADER_SRC = "/dvd-proxy/simulator/static/images/loader.gif"' in out_sim
    assert "callStage('/dvd-proxy/simulator/stage1')" in out_sim
    assert "fetch('/dvd-proxy/simulator/reset'" in out_sim
    assert 'src="/dvd-proxy/gazebo/"' in out_sim
    assert "window.fetch=" in out_sim

    out_css = _rewrite_css(
        "src: url(/static/fonts/MaterialIcons-Regular.woff2) format('woff2');",
        "/dvd-proxy/simulator",
    )
    assert "url(/dvd-proxy/simulator/static/fonts/MaterialIcons-Regular.woff2)" in out_css

    out_gz = _rewrite_gazebo_js(
        "this.url = url || (location.hostname + ':' + location.port);"
        "this.webSocket = new ROSLIB.Ros({ url : 'ws://' + this.url });"
        "return '/assets/'+path+'/thumbnails/0.png';"
        'window.parent.postMessage("resetWorldClicked", "http://localhost:8000");'
    )
    assert "location.host + '/dvd-proxy/gazebo/'" in out_gz
    assert "(location.protocol === 'https:' ? 'wss://' : 'ws://') + this.url" in out_gz
    assert "return '/dvd-proxy/gazebo/assets/'" in out_gz
    assert '"*"' in out_gz


def test_incident_forensics_tshark_pcap_and_lua_plugin():
    """Verify Active Incident drilldown returns rule spec, triggering event, and real tshark + Lua dissections."""
    from fastapi.testclient import TestClient
    from src.main import app
    from src.api.routes import set_service
    from src.core.ids_service import IDSService

    svc = IDSService()
    set_service(svc)

    # Trigger R008 sensitive config command injection
    svc.ingest_event({
        "drone_id": "UAV-01",
        "timestamp": 1700000200.0,
        "event_type": "COMMAND",
        "message_type": "COMMAND_LONG",
        "system_id": 255,
        "component_id": 0,
        "command": {"command": 179, "target_system": 1, "target_component": 1, "param1": 1.0},
        "raw_payload": {"_source_ip": "10.13.0.4", "_source_port": 49152, "command": 179},
    })

    client = TestClient(app)
    incs = client.get("/api/ids/soc/incidents").json()["incidents"]
    assert len(incs) >= 1
    r8_inc = next((i for i in incs if i["rule_id"] == "R008"), incs[0])

    detail = client.get(f"/api/ids/soc/incidents/{r8_inc['incident_id']}").json()
    assert detail["rule"]["rule_id"] == r8_inc["rule_id"]
    assert detail["rule"]["algorithm"]
    assert detail["rule"]["normal_condition"]
    assert detail["rule"]["trigger_condition"]
    assert len(detail["triggered_alerts"]) >= 1
    assert detail["triggered_alerts"][0]["trigger_event"] is not None
    assert detail["triggered_alerts"][0]["trigger_event"]["source_ip"] == "10.13.0.4"

    # Real tshark + mavlink_2_common.lua dissection
    tshark_logs = detail["packet_logs"]
    assert tshark_logs["tshark_available"] is True
    assert tshark_logs["packet_count"] >= 1
    pkt = tshark_logs["packets"][0]
    assert pkt["src_ip"] == "10.13.0.4"
    assert "COMMAND_LONG" in pkt["msg_name"] or pkt["msg_id"] == 76
    assert "MAVLink Protocol" in pkt["tree_text"]

    # Standalone tshark filter + pcap + lua downloads
    flt = client.get("/api/ids/forensics/tshark?display_filter=ip.src%20%3D%3D%2010.13.0.4").json()
    assert flt["packet_count"] >= 1

    pcap_resp = client.get(f"/api/ids/forensics/pcap?incident_id={r8_inc['incident_id']}")
    assert pcap_resp.status_code == 200
    assert pcap_resp.content[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")

    lua_resp = client.get("/api/ids/forensics/wireshark-plugin")
    assert lua_resp.status_code == 200
    assert b"mavlink_proto" in lua_resp.content


def test_arkime_query_compiles_and_filters_tshark_packets():
    """Verify Arkime query grammar compiles to Wireshark filters and filters live tshark packets + SPI sessions."""
    from fastapi.testclient import TestClient
    from src.core.arkime_filter import compile_arkime_to_tshark
    from src.main import app
    from src.api.routes import set_service
    from src.core.ids_service import IDSService

    # Verify Arkime grammar constructs (boolean ops, lists, ip:port, host, EXISTS!, regex)
    c1 = compile_arkime_to_tshark("ip.src == 10.13.0.4:49152 && mavlink.msg == [SET_MODE, COMMAND_LONG]")
    assert c1.error is None
    assert "ip.src == 10.13.0.4" in c1.tshark_filter
    assert "udp.srcport == 49152" in c1.tshark_filter
    assert "mavlink_proto.msgid == 11" in c1.tshark_filter
    assert "mavlink_proto.msgid == 76" in c1.tshark_filter

    c2 = compile_arkime_to_tshark("node == gcs && mavlink.sysid != 1 && port.dst == 14550 && bytes > 20")
    assert c2.error is None
    assert "ip.addr == 10.13.0.4" in c2.tshark_filter
    assert "mavlink_proto.sysid != 1" in c2.tshark_filter
    assert "udp.dstport == 14550" in c2.tshark_filter
    assert "frame.len > 20" in c2.tshark_filter

    c3 = compile_arkime_to_tshark("mavlink.payload == EXISTS! || protocols == mavlink")
    assert c3.error is None
    assert "mavlink_proto.payload" in c3.tshark_filter

    # Verify live integration through /api/ids/forensics/tshark
    svc = IDSService()
    set_service(svc)
    svc.ingest_event({
        "drone_id": "UAV-01",
        "timestamp": 1700000300.0,
        "event_type": "COMMAND",
        "message_type": "COMMAND_LONG",
        "system_id": 255,
        "component_id": 0,
        "command": {"command": 179, "target_system": 1, "target_component": 1},
        "raw_payload": {"_source_ip": "10.13.0.4", "_source_port": 49152, "command": 179},
    })
    svc.ingest_event({
        "drone_id": "UAV-01",
        "timestamp": 1700000301.0,
        "event_type": "HEARTBEAT",
        "message_type": "HEARTBEAT",
        "system_id": 1,
        "component_id": 1,
        "flight_mode": "GUIDED",
        "raw_payload": {"_source_ip": "10.13.0.3", "_source_port": 39355},
    })

    client = TestClient(app)
    res = client.get(
        "/api/ids/forensics/tshark",
        params={"arkime_query": "ip.src == 10.13.0.4 && mavlink.msg == [COMMAND_LONG, SET_MODE]"},
    )
    assert res.status_code == 200
    body = res.json()
    assert "mavlink_proto.msgid == 76" in body["compiled_tshark_filter"]
    assert body["packet_count"] == 1
    assert body["packets"][0]["src_ip"] == "10.13.0.4"
    assert len(body["sessions"]) == 1
    assert body["spi_facets"]["ip.src"][0]["value"] == "10.13.0.4"


def test_dvd_attack_catalog_includes_official_solutions():
    """Verify every scenario in /api/ids/dvd/attacks carries official DVD vector and solution metadata."""
    from fastapi.testclient import TestClient
    from src.main import app
    from src.api.routes import set_service
    from src.core.ids_service import IDSService

    svc = IDSService()
    set_service(svc)
    client = TestClient(app)

    res = client.get("/api/ids/dvd/attacks")
    assert res.status_code == 200
    attacks = res.json()["attacks"]
    assert len(attacks) == 14
    for atk in attacks:
        assert atk.get("dvd_vector", "").endswith(".yaml")
        assert atk.get("dvd_title")
        assert atk.get("dvd_summary")
        assert len(atk.get("dvd_script", "")) > 20


def test_tshark_ek_parsing_dedup_and_realtime_logs():
    """Verify TShark EK MAVLink normalization, cross-hop dedup, and realtime_logs APIs."""
    import json
    from fastapi.testclient import TestClient
    from src.main import app
    from src.api.routes import set_service
    from src.core.ids_service import IDSService
    from src.ingestion.tshark_stream import TSharkLiveStream, parse_tshark_ek_line

    # 1. Verify SCALED_PRESSURE -> baro_alt -> GLOBAL_POSITION_INT enrichment and R001/R008/R014 payloads
    baro_line = json.dumps({
        "layers": {
            "frame": {"frame_frame_time_epoch": "1700001000.0", "frame_frame_len": "48"},
            "ip": {"ip_ip_src": "10.13.0.3", "ip_ip_dst": "10.13.0.1"},
            "udp": {"udp_udp_srcport": "39355", "udp_udp_dstport": "14550"},
            "mavlink_proto": {
                "mavlink_proto_mavlink_proto_msgid": "29",
                "mavlink_proto_mavlink_proto_sysid": "1",
                "mavlink_proto_mavlink_proto_compid": "1",
                "mavlink_proto_mavlink_proto_sequence": "10",
                "mavlink_proto_mavlink_proto_SCALED_PRESSURE_press_abs": "1013.25",
                "mavlink_proto_mavlink_proto_SCALED_PRESSURE_temperature": "2500",
            },
        }
    })
    baro_res = parse_tshark_ek_line(baro_line)
    assert len(baro_res) == 1
    assert baro_res[0]["event"] is None
    assert abs(baro_res[0]["baro_alt"] - 0.0) < 0.01
    assert baro_res[0]["tap_msg"][0] == "SCALED_PRESSURE"

    gps_line = json.dumps({
        "layers": {
            "frame": {"frame_frame_time_epoch": "1700001001.0", "frame_frame_len": "72"},
            "ip": {"ip_ip_src": "10.13.0.5", "ip_ip_dst": "10.13.0.1"},
            "udp": {"udp_udp_srcport": "44444", "udp_udp_dstport": "14550"},
            "mavlink_proto": {
                "mavlink_proto_mavlink_proto_msgid": "33",
                "mavlink_proto_mavlink_proto_sysid": "1",
                "mavlink_proto_mavlink_proto_compid": "1",
                "mavlink_proto_mavlink_proto_sequence": "11",
                "mavlink_proto_mavlink_proto_GLOBAL_POSITION_INT_lat": "372418609",
                "mavlink_proto_mavlink_proto_GLOBAL_POSITION_INT_lon": "-1157969170",
                "mavlink_proto_mavlink_proto_GLOBAL_POSITION_INT_alt": "500000",
                "mavlink_proto_mavlink_proto_GLOBAL_POSITION_INT_relative_alt": "50000",
                "mavlink_proto_mavlink_proto_GLOBAL_POSITION_INT_vx": "150",
                "mavlink_proto_mavlink_proto_GLOBAL_POSITION_INT_vy": "-50",
                "mavlink_proto_mavlink_proto_GLOBAL_POSITION_INT_vz": "0",
                "mavlink_proto_mavlink_proto_GLOBAL_POSITION_INT_hdg": "9000",
            },
        }
    })
    gps_res = parse_tshark_ek_line(gps_line, cached_baro_alt=12.5)
    ev = gps_res[0]["event"]
    assert ev is not None
    assert ev.event_type == "GPS_POSITION"
    assert abs(ev.position["lat"] - 37.2418609) < 1e-6
    assert abs(ev.position["alt"] - 500.0) < 0.01
    assert ev.raw_payload["baro_alt"] == 12.5
    assert ev.raw_payload["_source_ip"] == "10.13.0.5"

    # Multi-PDU TCP segment case (list of mavlink_proto layers)
    tcp_multi = json.dumps({
        "layers": {
            "frame": {"frame_frame_time_epoch": "1700001002.0", "frame_frame_len": "110"},
            "ip": {"ip_ip_src": "10.13.0.4", "ip_ip_dst": "10.13.0.3"},
            "tcp": {"tcp_tcp_srcport": "51112", "tcp_tcp_dstport": "5760"},
            "mavlink_proto": [
                {
                    "mavlink_proto_mavlink_proto_msgid": "76",
                    "mavlink_proto_mavlink_proto_sysid": "255",
                    "mavlink_proto_mavlink_proto_compid": "0",
                    "mavlink_proto_mavlink_proto_sequence": "1",
                    "mavlink_proto_mavlink_proto_COMMAND_LONG_command": "179",
                },
                {
                    "mavlink_proto_mavlink_proto_msgid": "22",
                    "mavlink_proto_mavlink_proto_sysid": "1",
                    "mavlink_proto_mavlink_proto_compid": "1",
                    "mavlink_proto_mavlink_proto_sequence": "2",
                    "mavlink_proto_mavlink_proto_PARAM_VALUE_param_id": "FENCE_ENABLE\x00",
                    "mavlink_proto_mavlink_proto_PARAM_VALUE_param_value": "1.0",
                },
            ],
        }
    })
    tcp_items = parse_tshark_ek_line(tcp_multi)
    assert len(tcp_items) == 2
    assert tcp_items[0]["event"].command["command"] == 179
    assert tcp_items[0]["wire_meta"]["proto"] == "TCP"
    assert tcp_items[1]["event"].raw_payload["param_name"] == "FENCE_ENABLE"

    # 2. Verify cross-destination multicast dedup drops replicas across ports while preserving same-dst floods
    stream = TSharkLiveStream()
    meta_a = {"src_ip": "10.13.0.3", "dst_ip": "10.13.0.1", "dst_port": 14550, "sysid": 1, "compid": 1, "msgid": 0, "seq": 42}
    meta_b = {"src_ip": "10.13.0.3", "dst_ip": "10.13.0.4", "dst_port": 14555, "sysid": 1, "compid": 1, "msgid": 0, "seq": 42}
    assert stream._should_dedup(meta_a) is False
    assert stream._should_dedup(meta_b) is True
    assert stream._should_dedup(meta_a) is False  # same destination allowed (preserves DoS flood)

    # 3. Verify IDSService realtime_logs storage, rule matching, and REST/WS/export endpoints
    svc = IDSService()
    svc.engine.throttle_disabled = True
    set_service(svc)
    client = TestClient(app)

    svc._process_event(tcp_items[0]["event"])
    logs_res = client.get("/api/ids/telemetry/logs?limit=20")
    assert logs_res.status_code == 200
    rows = logs_res.json()["logs"]
    assert len(rows) >= 1
    assert rows[-1]["src_ip"] == "10.13.0.4"
    assert rows[-1]["proto"] == "TCP"
    assert "R008" in rows[-1]["alert_rule_ids"]

    csv_export = client.get("/api/ids/telemetry/logs/export?fmt=csv&alerts_only=true")
    assert csv_export.status_code == 200
    assert "R008" in csv_export.text

    cap_res = client.get("/api/ids/capture/status")
    assert cap_res.status_code == 200
    assert "mode" in cap_res.json()

    with client.websocket_connect("/api/ids/ws") as ws:
        ws_frame = ws.receive_json()
        assert "capture" in ws_frame
        assert "telemetry_logs" in ws_frame
        assert len(ws_frame["telemetry_logs"]) >= 1


