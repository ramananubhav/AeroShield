"""Regression tests confirming benign DVD simulation operations produce zero false alerts
while genuine attacks for R004, R005, R010, and R011 still fire reliably.
"""

from src.detectors.level1.communication import CommunicationDetector
from src.detectors.level2.cyber_physical import CyberPhysicalDetector
from src.engine import IDSEngine
from src.models import UAVEvent, UAVState


def test_r004_allows_dvd_companion_compid_191_but_flags_rogue_ids():
    comm = CommunicationDetector()
    state = UAVState()

    benign_companion = UAVEvent(
        timestamp=100.0, event_type="STATUSTEXT", system_id=1, component_id=191,
        message_type="STATUSTEXT", direction="DOWNSTREAM",
    )
    assert [r for r in comm.check(benign_companion, state) if r.rule_id == "R004"] == []

    rogue_comp = UAVEvent(
        timestamp=100.5, event_type="COMMAND", system_id=1, component_id=240,
        message_type="COMMAND_LONG", command={"command": 176}, direction="DOWNSTREAM",
    )
    assert any(r.rule_id == "R004" for r in comm.check(rogue_comp, state))

    rogue_sys = UAVEvent(
        timestamp=101.0, event_type="HEARTBEAT", system_id=99, component_id=190,
        message_type="HEARTBEAT", direction="DOWNSTREAM",
    )
    assert any(r.rule_id == "R004" for r in comm.check(rogue_sys, state))


def test_r005_silent_on_126hz_mission_upload_but_fires_on_flood():
    comm = CommunicationDetector()
    state = UAVState()

    # Stage 3 AUTO mission-upload burst (126 msgs inside 1s)
    r005_benign = []
    for i in range(126):
        ev = UAVEvent(
            timestamp=200.0 + i * 0.007, event_type="MISSION_ITEM",
            system_id=1, component_id=1, message_type="MISSION_ITEM_INT",
        )
        r005_benign.extend(r for r in comm.check(ev, state) if r.rule_id == "R005")
    assert r005_benign == []

    # True DoS burst (220 frames in <0.1s, matching dvd-mavlink-flood)
    comm.reset()
    r005_attack = []
    for i in range(220):
        ev = UAVEvent(
            timestamp=210.0 + i * 0.0004, event_type="ATTITUDE",
            system_id=1, component_id=1, message_type="ATTITUDE",
        )
        r005_attack.extend(r for r in comm.check(ev, state) if r.rule_id == "R005")
    assert len(r005_attack) == 1


def test_r010_silent_across_vehicle_baseline_reset_but_catches_midboot_replay():
    engine = IDSEngine()
    engine.throttle_disabled = True

    def _gps(ts: float, boot_ms: int) -> UAVEvent:
        return UAVEvent(
            timestamp=ts, event_type="GPS_POSITION", system_id=1, component_id=1,
            message_type="GLOBAL_POSITION_INT",
            position={"lat": 37.2468, "lon": -115.7919, "alt": 140.0},
            velocity={"vx": 0.0, "vy": 0.0, "vz": 0.0},
            raw_payload={"time_boot_ms": boot_ms, "baro_alt": 140.0},
        )

    # Prior boot at ~40 min uptime
    assert engine.process_event(_gps(1000.0, 2_399_997)) == []
    # Trigger a real mid-flight replay alert to verify baseline reset preserves alert history
    replay_alerts = engine.process_event(_gps(1001.0, 100))
    assert any(a.rule_id == "R010" for a in replay_alerts)
    alerts_before = engine.alert_count

    # Simulate POST /reset + Stage 1 rebooting SITL cleanly back to time_boot_ms=16857
    engine.reset_vehicle_baselines()
    assert engine.alert_count == alerts_before
    assert engine.process_event(_gps(1020.0, 16_857)) == []

    # Mid-boot clock regression after reboot must still fire R010
    post_reboot_replay = engine.process_event(_gps(1021.0, 500))
    assert any(a.rule_id == "R010" for a in post_reboot_replay)
    assert engine.alert_count == alerts_before + 1


def test_r011_suppresses_cold_boot_gps_warmup_but_fires_on_post_lock_jamming():
    cp = CyberPhysicalDetector({"require_prior_gps_fix": True, "min_gps_fix": 3, "min_gps_satellites": 6})
    state = UAVState()

    def _check_gps(ts: float, fix_type: int, satellites: int):
        state.last_gps_quality = {"fix_type": fix_type, "satellites": satellites}
        ev = UAVEvent(
            timestamp=ts, event_type="GPS_QUALITY", system_id=1, component_id=1,
            gps_quality={"fix_type": fix_type, "satellites": satellites},
        )
        return [r for r in cp.check(ev, state) if r.rule_id == "R011"]

    # Cold boot acquisition sequence (Fix 0 -> Fix 1 -> Fix 2) produces zero alerts
    assert _check_gps(10.0, 0, 0) == []
    assert _check_gps(12.0, 1, 3) == []
    assert _check_gps(14.0, 2, 5) == []

    # First valid 3D lock acquired
    assert _check_gps(16.0, 6, 10) == []

    # Subsequent GNSS jamming degradation immediately triggers R011
    jam_hits = _check_gps(20.0, 1, 2)
    assert len(jam_hits) == 2

    # After reset (next cold boot), warm-up is suppressed again until lock returns
    cp.reset()
    assert _check_gps(40.0, 0, 0) == []


def test_tshark_stage1_mavftp_and_gcs_handshake_do_not_false_alert():
    import json
    from src.ingestion.tshark_stream import parse_tshark_ek_line

    def _ek(src_ip: str, msgid: int, sysid: int, compid: int) -> str:
        return json.dumps({
            "layers": {
                "frame": {"frame_frame_time_epoch": "1798664121.272", "frame_frame_len": "110"},
                "ip": {"ip_ip_src": src_ip, "ip_ip_dst": "10.13.0.1"},
                "udp": {"udp_udp_srcport": "14550", "udp_udp_dstport": "14550"},
                "mavlink_proto": {
                    "mavlink_proto_mavlink_proto_msgid": str(msgid),
                    "mavlink_proto_mavlink_proto_sysid": str(sysid),
                    "mavlink_proto_mavlink_proto_compid": str(compid),
                    "mavlink_proto_mavlink_proto_sequence": "1",
                    "mavlink_proto_mavlink_proto_magic": "0xfd",
                },
            }
        })

    # Legitimate MAVFTP (msgid=110) from FC/companion (1) or GCS (255) stays visible in logs without IDS event
    ftp_fc = parse_tshark_ek_line(_ek("10.13.0.3", 110, 1, 1))[0]
    assert ftp_fc["wire_meta"]["msg_type"] == "FILE_TRANSFER_PROTOCOL"
    assert ftp_fc["event"] is None

    ftp_gcs = parse_tshark_ek_line(_ek("10.13.0.4", 110, 255, 230))[0]
    assert ftp_gcs["wire_meta"]["msg_type"] == "FILE_TRANSFER_PROTOCOL"
    assert ftp_gcs["event"] is None

    # Rogue sysid=99 sending MAVFTP still reaches IDS (triggers R004)
    ftp_rogue = parse_tshark_ek_line(_ek("10.13.0.4", 110, 99, 190))[0]
    assert ftp_rogue["event"] is not None
    assert ftp_rogue["event"].direction == "UNKNOWN"

    # Standard GCS (sysid=255) Stage 1 handshake messages stay visible without tripping false R004
    for msgid in (4, 40, 43, 47, 51, 111):
        res = parse_tshark_ek_line(_ek("10.13.0.4", msgid, 255, 230))[0]
        assert res["event"] is None
        assert res["wire_meta"]["msg_type"] != f"MSG_{msgid}"

