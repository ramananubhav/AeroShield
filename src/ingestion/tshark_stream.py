"""Live Wireshark/TShark wire-level MAVLink stream and normalizer.

Captures packets directly off the independent DVD Docker bridge via a minimal
AF_PACKET sidecar container (Mode A, no host dumpcap capabilities needed) or via
multi-port host UDP sockets (Mode B zero-privilege fallback), pipes standard
libpcap Ethernet frames into ``tshark -l -n -r - -X lua_script:... -T ek``,
and normalizes dissected MAVLink v1/v2 payloads into canonical ``UAVEvent`` objects.
"""

from __future__ import annotations

import json
import logging
import math
import os
import select
import shutil
import socket
import struct
import subprocess
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from src.models import UAVEvent

logger = logging.getLogger(__name__)

_DEFAULT_LUA_PATH = Path("runs/wireshark/mavlink_2_common.lua")
_MAV_PREFIX = "mavlink_proto_mavlink_proto_"
_PCAP_GLOBAL_HDR = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

# High-rate ArduPilot diagnostic / secondary plot IDs that produce no canonical IDS rule
# events when arriving at normal telemetry cadence; sampled before piping to Lua tshark
# so tshark maintains zero-backlog (<100ms) real-time latency, while any flood burst
# (>80 Hz per ID) still passes straight through untouched.
_DIAG_SLOW_MSGIDS = frozenset({2, 49, 66, 111, 116, 125, 129, 132, 136, 137, 152, 163, 164, 165, 168, 173, 178, 182, 226, 230, 245})
_PLOT_1HZ_MSGIDS = frozenset({27, 29, 32, 36, 62, 65, 193, 241})

MAV_CAPTURE_PORTS = frozenset({
    5760, 5761, 5762, 5763,
    14540, 14550, 14551, 14552, 14555, 14560, 14580, 18570,
})

_MAVLINK_MSG_NAMES: Dict[int, str] = {
    0: "HEARTBEAT",
    1: "SYS_STATUS",
    2: "SYSTEM_TIME",
    4: "PING",
    11: "SET_MODE",
    20: "PARAM_REQUEST_READ",
    21: "PARAM_REQUEST_LIST",
    22: "PARAM_VALUE",
    23: "PARAM_SET",
    24: "GPS_RAW_INT",
    27: "RAW_IMU",
    29: "SCALED_PRESSURE",
    30: "ATTITUDE",
    32: "LOCAL_POSITION_NED",
    33: "GLOBAL_POSITION_INT",
    35: "RC_CHANNELS_SCALED",
    36: "SERVO_OUTPUT_RAW",
    39: "MISSION_ITEM",
    40: "MISSION_REQUEST",
    42: "MISSION_CURRENT",
    43: "MISSION_REQUEST_LIST",
    44: "MISSION_COUNT",
    45: "MISSION_CLEAR_ALL",
    47: "MISSION_ACK",
    49: "GPS_GLOBAL_ORIGIN",
    51: "MISSION_REQUEST_INT",
    62: "NAV_CONTROLLER_OUTPUT",
    65: "RC_CHANNELS",
    66: "REQUEST_DATA_STREAM",
    73: "MISSION_ITEM_INT",
    74: "VFR_HUD",
    75: "COMMAND_INT",
    76: "COMMAND_LONG",
    77: "COMMAND_ACK",
    110: "FILE_TRANSFER_PROTOCOL",
    111: "TIMESYNC",
    116: "SCALED_IMU2",
    125: "POWER_STATUS",
    129: "SCALED_IMU3",
    132: "DISTANCE_SENSOR",
    136: "TERRAIN_REPORT",
    137: "SCALED_PRESSURE2",
    147: "BATTERY_STATUS",
    152: "MEMINFO",
    163: "AHRS",
    164: "SIMSTATE",
    165: "HWSTATUS",
    168: "WIND",
    173: "RANGEFINDER",
    178: "AHRS2",
    182: "AHRS3",
    193: "EKF_STATUS_REPORT",
    226: "RPM",
    230: "ESTIMATOR_STATUS",
    241: "VIBRATION",
    242: "HOME_POSITION",
    245: "EXTENDED_SYS_STATE",
    253: "STATUSTEXT",
}

_COPTER_MODES: Dict[int, str] = {
    0: "STABILIZE", 1: "ACRO", 2: "ALT_HOLD", 3: "AUTO",
    4: "GUIDED", 5: "LOITER", 6: "RTL", 7: "CIRCLE",
    9: "LAND", 11: "DRIFT", 13: "SPORT", 14: "FLIP",
    15: "AUTOTUNE", 16: "POSHOLD", 17: "BRAKE", 18: "THROW",
    19: "AVOID_ADSB", 20: "GUIDED_NOGPS", 21: "SMART_RTL",
    22: "FLOWHOLD", 23: "FOLLOW", 24: "ZIGZAG",
}

# Lightweight AF_PACKET -> pcap stdout sniffer run inside ephemeral sidecar container.
# Keeps all MAVLink TCP/UDP port traffic plus any packet whose payload starts with
# MAVLink v1 (0xFE) or v2 (0xFD) magic bytes, filtering out high-rate HTTP/VNC traffic.
_SIDECAR_SNIFFER_SCRIPT = r"""
import ctypes, signal, socket, struct, sys, time
iface = sys.argv[1]
PORTS = (5760, 5761, 5762, 5763, 14540, 14550, 14551, 14552, 14555, 14560, 14580, 18570)
running = True
def stop_handler(*_):
    global running
    running = False
signal.signal(signal.SIGTERM, stop_handler)
signal.signal(signal.SIGINT, stop_handler)

# Classic in-kernel BPF accepting only IPv4 TCP/UDP packets touching MAVLink ports.
# Drops high-rate Gazebo FDM (9002/9003), HTTP (8000/8080), and DDS traffic in-kernel
# so userspace capture stays real-time with zero stale SO_RCVBUF backlog.
def _attach_mavlink_bpf(sock):
    insns = [
        (0x28, 0, 0, 12),      # ldh [12] (ethertype)
        (0x15, 0, 0, 0x0800),  # jeq #IPv4
        (0x30, 0, 0, 23),      # ldb [23] (ip.proto)
        (0x15, 1, 0, 6),       # jeq #TCP -> ldxb
        (0x15, 0, 0, 17),      # jeq #UDP -> ldxb
        (0xB1, 0, 0, 14),      # ldxb 4*([14]&0xf)
        (0x48, 0, 0, 14),      # ldh [x+14] (sport)
    ]
    n = len(PORTS)
    drop = 8 + 2 * n
    accept = drop + 1
    insns[1] = (0x15, 0, drop - 2, 0x0800)
    insns[4] = (0x15, 0, drop - 5, 17)
    for i, p in enumerate(PORTS):
        insns.append((0x15, accept - (7 + i) - 1, 0, p))
    insns.append((0x48, 0, 0, 16))  # ldh [x+16] (dport)
    for i, p in enumerate(PORTS):
        insns.append((0x15, accept - (8 + n + i) - 1, 0, p))
    insns.append((0x06, 0, 0, 0))      # ret 0 (drop)
    insns.append((0x06, 0, 0, 65535))  # ret 65535 (accept)
    raw = b"".join(struct.pack("<HBBI", c, jt, jf, k) for c, jt, jf, k in insns)
    buf = ctypes.create_string_buffer(raw)
    fprog = struct.pack("HP", len(insns), ctypes.addressof(buf))
    sock.setsockopt(socket.SOL_SOCKET, 26, fprog)
    return buf  # keep buffer referenced

sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
try:
    ifidx = socket.if_nametoindex(iface)
    sock.setsockopt(263, 1, struct.pack("IHH8s", ifidx, 1, 0, b""))
except OSError:
    pass
sock.bind((iface, 0))
_bpf_ref = None
try:
    _bpf_ref = _attach_mavlink_bpf(sock)
except OSError:
    pass
try:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
except OSError:
    pass
# Enable kernel packet arrival timestamps (SO_TIMESTAMP=29) so DoS floods keep
# their true wire inter-arrival timing even while userspace tshark dissects.
_use_so_ts = False
try:
    sock.setsockopt(socket.SOL_SOCKET, 29, 1)
    _use_so_ts = True
except OSError:
    pass
# Drain any pre-filter packets queued between socket() and SO_ATTACH_FILTER.
sock.setblocking(False)
while True:
    try:
        sock.recvfrom(65535)
    except BlockingIOError:
        break
    except OSError:
        break
sock.settimeout(0.5)
dedup = {}
out = sys.stdout.buffer
out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
out.flush()
_pending = bytearray()
_last_flush = time.monotonic()
while running:
    try:
        if _use_so_ts:
            pkt, anc, _flags, _addr = sock.recvmsg(65535, 256)
            sec = usec = None
            for lvl, typ, data in anc:
                if lvl == socket.SOL_SOCKET and typ == 29 and len(data) >= 16:
                    sec, usec = struct.unpack_from("qq", data, 0)
                    break
            if sec is None:
                t = time.time()
                sec = int(t)
                usec = int((t - sec) * 1_000_000)
            t = sec + usec * 1e-6
        else:
            pkt, _ = sock.recvfrom(65535)
            t = time.time()
            sec = int(t)
            usec = int((t - sec) * 1_000_000)
    except socket.timeout:
        if _pending:
            try:
                out.write(_pending)
                out.flush()
            except BrokenPipeError:
                break
            _pending.clear()
            _last_flush = time.monotonic()
        continue
    except OSError:
        break
    n = len(pkt)
    if n < 34 or pkt[12] != 0x08 or pkt[13] != 0x00:
        continue
    proto = pkt[23]
    if proto not in (6, 17):
        continue
    l4 = 14 + (pkt[14] & 0x0F) * 4
    if l4 + 8 > n:
        continue
    sp, dp = struct.unpack_from("!HH", pkt, l4)
    keep = (sp in PORTS) or (dp in PORTS)
    pay = l4 + 8 if proto == 17 else (l4 + (((pkt[l4 + 12] >> 4) & 0x0F) * 4) if l4 + 20 <= n else n)
    if not keep:
        continue
    # Drop cross-destination mavlink-routerd UDP multicast replicas inside sidecar (keeps floods to same dst intact).
    if proto == 17 and pay + 10 <= n:
        m = pkt[pay]
        if m == 0xFD:
            key = (pkt[26:30], pkt[pay+4], pkt[pay+5], pkt[pay+6], pkt[pay+7:pay+10])
        elif m == 0xFE:
            key = (pkt[26:30], pkt[pay+2], pkt[pay+3], pkt[pay+4], pkt[pay+5:pay+6])
        else:
            key = None
        if key is not None:
            if len(dedup) > 2048:
                cut = t - 0.5
                dedup = {k: v for k, v in dedup.items() if v[0] >= cut}
            dst = (pkt[30:34], dp)
            prev = dedup.get(key)
            if prev is not None and (t - prev[0]) < 0.15 and prev[1] != dst:
                continue
            dedup[key] = (t, dst)
    _pending.extend(struct.pack("<IIII", sec, usec, n, n))
    _pending.extend(pkt)
    now_m = time.monotonic()
    if len(_pending) >= 4096 or (now_m - _last_flush) >= 0.015:
        try:
            out.write(_pending)
            out.flush()
        except BrokenPipeError:
            break
        _pending.clear()
        _last_flush = now_m
if _pending:
    try:
        out.write(_pending)
        out.flush()
    except BrokenPipeError:
        pass
"""


def _unwrap_val(val: Any) -> Any:
    if isinstance(val, list):
        return val[-1] if val else None
    return val


def _mp_raw(mp: dict, key: str) -> Any:
    if not mp:
        return None
    val = mp.get(_MAV_PREFIX + key)
    if val is None:
        val = mp.get(key)
    return _unwrap_val(val)


def _mp_int(mp: dict, *keys: str, default: Optional[int] = None) -> Optional[int]:
    for key in keys:
        val = _mp_raw(mp, key)
        if val is None or val == "":
            continue
        try:
            if isinstance(val, str) and val.lower().startswith("0x"):
                return int(val, 16)
            return int(float(val))
        except (TypeError, ValueError):
            continue
    return default


def _mp_float(mp: dict, *keys: str, default: Optional[float] = None) -> Optional[float]:
    for key in keys:
        val = _mp_raw(mp, key)
        if val is None or val == "":
            continue
        try:
            return float(val)
        except (TypeError, ValueError):
            continue
    return default


def _mp_str(mp: dict, *keys: str, default: str = "") -> str:
    for key in keys:
        val = _mp_raw(mp, key)
        if val is not None and str(val) != "":
            return str(val).rstrip("\x00 ")
    return default


def _mp_suffix_num(mp: dict, suffix: str) -> Optional[float]:
    for k, v in mp.items():
        if k.endswith(suffix):
            u = _unwrap_val(v)
            if u is None or u == "":
                continue
            try:
                return float(u)
            except (TypeError, ValueError):
                continue
    return None


def _baro_alt_hpa(press_abs: Optional[float]) -> Optional[float]:
    if not press_abs or press_abs <= 0.0:
        return None
    return 44330.0 * (1.0 - (press_abs / 1013.25) ** (1.0 / 5.255))


def extract_mavlink_frames_from_eth(eth_pkt: bytes) -> List[Tuple[str, int, str, int, int, int, int, int, bytes]]:
    """Slice an Ethernet+IPv4+(UDP|TCP) frame into raw MAVLink v1/v2 packets.

    Returns list of tuples:
    ``(src_ip, src_port, dst_ip, dst_port, sysid, compid, seq, msgid, raw_mavlink_bytes)``.
    """
    n = len(eth_pkt)
    if n < 34 or eth_pkt[12] != 0x08 or eth_pkt[13] != 0x00:
        return []
    ihl = (eth_pkt[14] & 0x0F) * 4
    proto = eth_pkt[23]
    if proto not in (6, 17) or 14 + ihl >= n:
        return []
    src_ip = socket.inet_ntoa(eth_pkt[26:30])
    dst_ip = socket.inet_ntoa(eth_pkt[30:34])
    l4 = 14 + ihl
    if proto == 17:
        if l4 + 8 > n:
            return []
        sport, dport, ulen = struct.unpack_from("!HHH", eth_pkt, l4)
        end = min(n, l4 + max(ulen, 8))
        payload = eth_pkt[l4 + 8 : end]
    else:
        if l4 + 20 > n:
            return []
        sport, dport = struct.unpack_from("!HH", eth_pkt, l4)
        doff = ((eth_pkt[l4 + 12] >> 4) & 0x0F) * 4
        if doff < 20 or l4 + doff >= n:
            return []
        payload = eth_pkt[l4 + doff :]

    frames: List[Tuple[str, int, str, int, int, int, int, int, bytes]] = []
    i = 0
    pn = len(payload)
    while i < pn:
        b = payload[i]
        if b == 0xFD and i + 12 <= pn:
            plen = payload[i + 1]
            incompat = payload[i + 2]
            sig_len = 13 if (incompat & 0x01) else 0
            total_len = 12 + plen + sig_len
            if i + total_len <= pn:
                seq = payload[i + 4]
                sysid = payload[i + 5]
                compid = payload[i + 6]
                msgid = payload[i + 7] | (payload[i + 8] << 8) | (payload[i + 9] << 16)
                frames.append((src_ip, sport, dst_ip, dport, sysid, compid, seq, msgid, payload[i : i + total_len]))
                i += total_len
                continue
        elif b == 0xFE and i + 8 <= pn:
            plen = payload[i + 1]
            total_len = 8 + plen
            if i + total_len <= pn:
                seq = payload[i + 2]
                sysid = payload[i + 3]
                compid = payload[i + 4]
                msgid = payload[i + 5]
                frames.append((src_ip, sport, dst_ip, dport, sysid, compid, seq, msgid, payload[i : i + total_len]))
                i += total_len
                continue
        i += 1
    return frames


def _parse_epoch_ts(raw_val: Any) -> float:
    """Parse tshark ``frame_frame_time_epoch`` (Wireshark 3.x float or 4.x ISO-8601 ns string)."""
    if raw_val is None or raw_val == "":
        return time.time()
    try:
        return float(raw_val)
    except (TypeError, ValueError):
        pass
    s = str(raw_val).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    if "." in s:
        head, tail = s.split(".", 1)
        frac, sep, tz = tail.partition("+")
        if not sep:
            frac, sep, tz = tail.partition("-")
        s = f"{head}.{frac[:6]}{sep}{tz}"
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return time.time()


def parse_tshark_ek_line(
    line: str,
    drone_id: str = "UAV-01",
    cached_baro_alt: Optional[float] = None,
) -> List[dict]:
    """Parse a single ``tshark -T ek`` NDJSON line containing dissected ``mavlink_proto``.

    Returns a list of normalized items, one per MAVLink PDU in the packet:
    ``{"event": Optional[UAVEvent], "baro_alt": Optional[float], "tap_msg": Optional[Tuple[str, dict]], "wire_meta": dict}``
    """
    if '"layers"' not in line:
        return []
    try:
        doc = json.loads(line)
    except ValueError:
        return []
    layers = doc.get("layers")
    if not isinstance(layers, dict):
        return []

    mp_raw = layers.get("mavlink_proto")
    if not mp_raw:
        return []
    mp_list = mp_raw if isinstance(mp_raw, list) else [mp_raw]

    frame_layer = layers.get("frame") or {}
    ip_layer = layers.get("ip") or {}
    udp_layer = layers.get("udp") or {}
    tcp_layer = layers.get("tcp") or {}

    epoch_ts = _parse_epoch_ts(_unwrap_val(frame_layer.get("frame_frame_time_epoch")))
    try:
        frame_len = int(float(_unwrap_val(frame_layer.get("frame_frame_len")) or 0))
    except (TypeError, ValueError):
        frame_len = 0

    src_ip = str(_unwrap_val(ip_layer.get("ip_ip_src")) or "127.0.0.1")
    dst_ip = str(_unwrap_val(ip_layer.get("ip_ip_dst")) or "127.0.0.1")
    proto = "TCP" if tcp_layer else ("UDP" if udp_layer else "RAW")
    raw_sport = _unwrap_val(udp_layer.get("udp_udp_srcport") or tcp_layer.get("tcp_tcp_srcport")) or 0
    raw_dport = _unwrap_val(udp_layer.get("udp_udp_dstport") or tcp_layer.get("tcp_tcp_dstport")) or 0
    try:
        src_port = int(float(raw_sport))
    except (TypeError, ValueError):
        src_port = 0
    try:
        dst_port = int(float(raw_dport))
    except (TypeError, ValueError):
        dst_port = 0

    results: List[dict] = []
    cur_baro = cached_baro_alt

    for mp in mp_list:
        if not isinstance(mp, dict):
            continue
        msgid = _mp_int(mp, "msgid", default=-1)
        if msgid is None or msgid < 0:
            continue
        sysid = _mp_int(mp, "sysid", default=0) or 0
        compid = _mp_int(mp, "compid", default=0) or 0
        seq = _mp_int(mp, "sequence", default=0) or 0
        magic = _mp_str(mp, "magic", default="0xfd")
        msg_type = _MAVLINK_MSG_NAMES.get(msgid, f"MSG_{msgid}")

        # Compact dissector subset for expandable telemetry log inspection
        dissected_fields: Dict[str, Any] = {}
        for k, v in mp.items():
            if not k.startswith(_MAV_PREFIX):
                continue
            short = k[len(_MAV_PREFIX) :]
            if short in ("raw", "crc", "signature"):
                continue
            dissected_fields[short] = _unwrap_val(v)

        wire_meta = {
            "timestamp": epoch_ts,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "proto": proto,
            "raw_len": frame_len,
            "magic": magic,
            "msgid": msgid,
            "msg_type": msg_type,
            "sysid": sysid,
            "compid": compid,
            "seq": seq,
            "tshark_fields": dissected_fields,
        }

        base_payload: Dict[str, Any] = {
            "_source_ip": src_ip,
            "_source_port": src_port,
            "_dst_ip": dst_ip,
            "_dst_port": dst_port,
            "_proto": proto,
            "_raw_len": frame_len,
            "_magic": magic,
            "_msgid": msgid,
            "_seq": seq,
            "_via": "tshark",
        }

        # Standard GCS (sysid=255) uplink command/parameter/mission traffic is scoped
        # UPSTREAM so QGC/MAVProxy/AeroShield don't trigger false R004 (unknown sysid=255),
        # while rogue sysids (e.g. 99) remain UNKNOWN and R006/R008/R013/R014 still fire.
        direction = (
            "UPSTREAM"
            if sysid == 255 and msgid in (4, 11, 20, 21, 23, 39, 40, 43, 44, 45, 47, 51, 66, 73, 75, 76, 84, 86, 110, 111)
            else "UNKNOWN"
        )
        event: Optional[UAVEvent] = UAVEvent(
            timestamp=epoch_ts,
            source="TShark-MAVLink",
            drone_id=drone_id,
            system_id=sysid,
            component_id=compid,
            message_type=msg_type,
            direction=direction,
            raw_payload=dict(base_payload),
        )
        tap_msg: Optional[Tuple[str, dict]] = None

        if msgid == 0:  # HEARTBEAT
            hb_type = _mp_int(mp, "HEARTBEAT_type", default=None)
            custom_mode = _mp_int(mp, "HEARTBEAT_custom_mode", default=0) or 0
            base_mode = _mp_int(mp, "HEARTBEAT_base_mode", default=0) or 0
            sys_status = _mp_int(mp, "HEARTBEAT_system_status", default=0) or 0
            armed_flag = _mp_int(mp, "HEARTBEAT_base_mode_MAV_MODE_FLAG_SAFETY_ARMED", default=None)
            armed = bool(armed_flag) if armed_flag is not None else ((base_mode & 0x80) != 0)
            if hb_type == 6 and sysid == 255:
                # Standard GCS MAVProxy/QGC keepalive (sysid=255 MAV_TYPE_GCS):
                # log telemetry presence without overwriting vehicle mode (GUIDED -> STABILIZE).
                wire_meta["msg_type"] = "GCS_HEARTBEAT"
                event = None
            elif hb_type == 18 and sysid == 1:
                # Built-in DVD MAVROS companion heartbeat (MAV_TYPE_ONBOARD_CONTROLLER, compid=191):
                # log visibly without causing false-positive R004 / R006 AUTO<->STABILIZE flips.
                wire_meta["msg_type"] = "COMPANION_HEARTBEAT"
                event = None
            else:
                mode_str = _COPTER_MODES.get(custom_mode, f"MODE_{custom_mode}")
                event.event_type = "HEARTBEAT"
                event.flight_mode = mode_str
                event.armed = armed
                event.severity = "INFO"
                event.raw_payload.update({
                    "base_mode": base_mode,
                    "custom_mode": custom_mode,
                    "system_status": sys_status,
                })
                tap_msg = ("HEARTBEAT", {"mode": mode_str, "armed": armed})

        elif msgid in (2, 111) and sysid == 1 and compid == 191:
            # Passive clock-sync frames (SYSTEM_TIME=2, TIMESYNC=111) emitted continuously by
            # DVD's built-in onboard MAVROS companion. Still logged visibly in Telemetry Logs,
            # while command/control frames from compid=191 continue to hit L1/L3 IDS rules.
            wire_meta["msg_type"] = "COMPANION_SYSTEM_TIME" if msgid == 2 else "COMPANION_TIMESYNC"
            event = None

        elif msgid == 110:
            # Legitimate MAVFTP parameter/file transfer bursts (e.g. MAVProxy @PARAM/param.pck
            # on Stage 1 boot). Remain visible in Telemetry Logs & PCAP without tripping R004/R005;
            # rogue sysids (e.g. 99) still pass through to the IDS rules.
            wire_meta["msg_type"] = "FILE_TRANSFER_PROTOCOL"
            if sysid in (1, 255):
                event = None
            else:
                event.event_type = "FILE_TRANSFER_PROTOCOL"

        elif msgid == 33:  # GLOBAL_POSITION_INT
            lat_i = _mp_float(mp, "GLOBAL_POSITION_INT_lat", default=0.0) or 0.0
            lon_i = _mp_float(mp, "GLOBAL_POSITION_INT_lon", default=0.0) or 0.0
            if int(lat_i) == 0 and int(lon_i) == 0:
                # Uninitialized EKF Null-Island sentinel prior to SITL origin lock.
                wire_meta["msg_type"] = "GPS_UNINITIALIZED"
                event = None
            else:
                alt_mm = _mp_float(mp, "GLOBAL_POSITION_INT_alt", default=0.0) or 0.0
                rel_mm = _mp_float(mp, "GLOBAL_POSITION_INT_relative_alt", default=0.0) or 0.0
                vx_cms = _mp_float(mp, "GLOBAL_POSITION_INT_vx", default=0.0) or 0.0
                vy_cms = _mp_float(mp, "GLOBAL_POSITION_INT_vy", default=0.0) or 0.0
                vz_cms = _mp_float(mp, "GLOBAL_POSITION_INT_vz", default=0.0) or 0.0
                hdg_cd = _mp_float(mp, "GLOBAL_POSITION_INT_hdg", default=0.0) or 0.0
                t_boot = _mp_int(mp, "GLOBAL_POSITION_INT_time_boot_ms", default=None)
                lat = lat_i / 1e7
                lon = lon_i / 1e7
                alt = alt_mm / 1000.0
                rel_alt = rel_mm / 1000.0
                vx = vx_cms / 100.0
                vy = vy_cms / 100.0
                vz = vz_cms / 100.0
                event.event_type = "GPS_POSITION"
                event.position = {"lat": lat, "lon": lon, "alt": alt}
                event.velocity = {"vx": vx, "vy": vy, "vz": vz}
                event.heading = (hdg_cd / 100.0) if hdg_cd > 0 and hdg_cd != 65535 else None
                event.severity = "INFO"
                event.raw_payload.update({"relative_alt": rel_alt})
                if cur_baro is not None:
                    event.raw_payload["baro_alt"] = cur_baro
                if t_boot is not None:
                    event.raw_payload["time_boot_ms"] = t_boot
                tap_msg = ("GLOBAL_POSITION_INT", {
                    "lat": lat, "lon": lon, "alt_m": round(alt, 3), "rel_alt_m": round(rel_alt, 3),
                    "vx_ms": round(vx, 3), "vy_ms": round(vy, 3), "vz_ms": round(vz, 3),
                    "ground_speed_ms": round(math.hypot(vx, vy), 3),
                })

        elif msgid == 24:  # GPS_RAW_INT
            fix = _mp_int(mp, "GPS_RAW_INT_fix_type", default=0) or 0
            sats = _mp_int(mp, "GPS_RAW_INT_satellites_visible", default=0) or 0
            eph = _mp_float(mp, "GPS_RAW_INT_eph", default=9999.0) or 9999.0
            vel = _mp_float(mp, "GPS_RAW_INT_vel", default=0.0) or 0.0
            event.event_type = "GPS_QUALITY"
            event.gps_quality = {"fix_type": fix, "satellites": sats, "hdop": round(eph / 100.0, 2)}
            event.severity = "INFO"
            event.raw_payload.update({"fix_type": fix, "satellites": sats})
            tap_msg = ("GPS_RAW_INT", {
                "fix_type": fix, "satellites": sats,
                "hdop": round(eph / 100.0, 2), "vel_ms": round(vel / 100.0, 2),
            })

        elif msgid == 30:  # ATTITUDE
            roll = _mp_float(mp, "ATTITUDE_roll", default=0.0) or 0.0
            pitch = _mp_float(mp, "ATTITUDE_pitch", default=0.0) or 0.0
            yaw = _mp_float(mp, "ATTITUDE_yaw", default=0.0) or 0.0
            rs = _mp_float(mp, "ATTITUDE_rollspeed", default=0.0) or 0.0
            ps = _mp_float(mp, "ATTITUDE_pitchspeed", default=0.0) or 0.0
            ys = _mp_float(mp, "ATTITUDE_yawspeed", default=0.0) or 0.0
            t_boot = _mp_int(mp, "ATTITUDE_time_boot_ms", default=None)
            event.event_type = "ATTITUDE"
            event.attitude = {
                "roll": roll, "pitch": pitch, "yaw": yaw,
                "rollspeed": rs, "pitchspeed": ps, "yawspeed": ys,
            }
            event.severity = "INFO"
            if t_boot is not None:
                event.raw_payload["time_boot_ms"] = t_boot
            event.raw_payload["imu_rates_unit"] = "rad/s"
            tap_msg = ("ATTITUDE", {
                "roll_deg": round(math.degrees(roll), 3),
                "pitch_deg": round(math.degrees(pitch), 3),
                "yaw_deg": round((math.degrees(yaw) + 360.0) % 360.0, 2),
                "rollspeed_dps": round(math.degrees(rs), 3),
                "pitchspeed_dps": round(math.degrees(ps), 3),
                "yawspeed_dps": round(math.degrees(ys), 3),
            })

        elif msgid == 1:  # SYS_STATUS
            v_mv = _mp_float(mp, "SYS_STATUS_voltage_battery", default=0.0) or 0.0
            c_ca = _mp_float(mp, "SYS_STATUS_current_battery", default=0.0) or 0.0
            rem = _mp_int(mp, "SYS_STATUS_battery_remaining", default=0) or 0
            load = _mp_float(mp, "SYS_STATUS_load", default=0.0) or 0.0
            if v_mv <= 0 or v_mv >= 65535:
                # Documented MAVLink sentinel for battery voltage unknown/uninitialized.
                wire_meta["msg_type"] = "SYS_STATUS_UNINIT"
                event = None
            else:
                volt = v_mv / 1000.0
                curr = 0.0 if c_ca < 0 else c_ca / 100.0
                event.event_type = "BATTERY"
                event.battery = {"voltage": volt, "current": curr, "remaining": rem}
                event.severity = "INFO"
                event.raw_payload.update({"voltage": volt, "voltage_battery": volt, "current": curr, "remaining": rem})
                tap_msg = ("SYS_STATUS", {
                    "voltage_v": round(volt, 3), "current_a": round(curr, 3),
                    "remaining_pct": int(rem), "cpu_load_pct": round(load / 10.0, 1),
                })

        elif msgid == 74:  # VFR_HUD
            airspeed = _mp_float(mp, "VFR_HUD_airspeed", default=0.0) or 0.0
            gspeed = _mp_float(mp, "VFR_HUD_groundspeed", default=0.0) or 0.0
            heading = _mp_float(mp, "VFR_HUD_heading", default=0.0) or 0.0
            alt = _mp_float(mp, "VFR_HUD_alt", default=0.0) or 0.0
            climb = _mp_float(mp, "VFR_HUD_climb", default=0.0) or 0.0
            throttle = _mp_int(mp, "VFR_HUD_throttle", default=0) or 0
            event.event_type = "VFR_HUD"
            event.heading = heading
            event.severity = "INFO"
            event.raw_payload.update({
                "airspeed": airspeed, "groundspeed": gspeed,
                "heading": heading, "alt": alt, "climb": climb, "throttle": throttle,
            })
            tap_msg = ("VFR_HUD", {
                "airspeed": round(airspeed, 3), "groundspeed": round(gspeed, 3),
                "climb": round(climb, 3), "throttle": int(throttle),
                "heading": int(heading), "alt": round(alt, 3),
            })

        elif msgid == 11:  # SET_MODE
            custom_mode = _mp_int(mp, "SET_MODE_custom_mode", default=0) or 0
            base_mode = _mp_int(mp, "SET_MODE_base_mode", default=0) or 0
            mode_str = _COPTER_MODES.get(custom_mode, f"MODE_{custom_mode}")
            event.event_type = "COMMAND"
            event.flight_mode = mode_str
            event.command = {"command": 176, "target_system": _mp_int(mp, "SET_MODE_target_system", default=1) or 1}
            event.severity = "INFO"
            event.raw_payload.update({"command": 176, "base_mode": base_mode, "custom_mode": custom_mode, "mode": mode_str})

        elif msgid == 76:  # COMMAND_LONG
            cmd_id = _mp_int(mp, "COMMAND_LONG_command", default=0) or 0
            p1 = _mp_float(mp, "COMMAND_LONG_param1", default=None)
            if p1 is None:
                p1 = _mp_suffix_num(mp, "_param1") or 0.0
            event.event_type = "COMMAND"
            event.command = {"command": cmd_id, "param1": p1}
            event.severity = "INFO"
            event.raw_payload.update({"command": cmd_id, "param1": p1})

        elif msgid == 77:  # COMMAND_ACK
            cmd_id = _mp_int(mp, "COMMAND_ACK_command", default=0) or 0
            res = _mp_int(mp, "COMMAND_ACK_result", default=0) or 0
            event.event_type = "COMMAND_ACK"
            event.command = {"command": cmd_id, "result": res}
            event.severity = "INFO"
            event.raw_payload.update({"command": cmd_id, "result": res})

        elif msgid in (73, 39):  # MISSION_ITEM_INT / MISSION_ITEM
            prefix = "MISSION_ITEM_INT" if msgid == 73 else "MISSION_ITEM"
            wseq = _mp_int(mp, f"{prefix}_seq", default=0) or 0
            wcmd = _mp_int(mp, f"{prefix}_command", default=0) or 0
            rx = _mp_float(mp, f"{prefix}_x", default=None)
            if rx is None:
                rx = _mp_suffix_num(mp, "_x")
            ry = _mp_float(mp, f"{prefix}_y", default=None)
            if ry is None:
                ry = _mp_suffix_num(mp, "_y")
            rz = _mp_float(mp, f"{prefix}_z", default=None)
            if rz is None:
                rz = _mp_suffix_num(mp, "_z")
            lat = (rx / 1e7) if (rx is not None and abs(rx) > 180.0) else (rx or 0.0)
            lon = (ry / 1e7) if (ry is not None and abs(ry) > 180.0) else (ry or 0.0)
            alt = float(rz) if rz is not None else 0.0
            event.event_type = "MISSION_ITEM"
            if lat != 0.0 or lon != 0.0:
                event.position = {"lat": lat, "lon": lon, "alt": alt}
            event.command = {"waypoint_seq": wseq, "command": wcmd}
            event.raw_payload.update({"waypoint_seq": wseq, "command": wcmd, "lat": lat, "lon": lon, "alt": alt})

        elif msgid == 42:  # MISSION_CURRENT
            mseq = _mp_int(mp, "MISSION_CURRENT_seq", default=0) or 0
            event.event_type = "MISSION_STATE"
            event.mission_state = f"WP_{mseq}"
            event.raw_payload.update({"waypoint_seq": mseq})

        elif msgid == 22:  # PARAM_VALUE
            pname = _mp_str(mp, "PARAM_VALUE_param_id", default="")
            pval = _mp_float(mp, "PARAM_VALUE_param_value", default=0.0) or 0.0
            event.event_type = "PARAM_VALUE"
            event.raw_payload.update({"param_name": pname, "param_value": pval})

        elif msgid == 23:  # PARAM_SET
            pname = _mp_str(mp, "PARAM_SET_param_id", default="")
            pval = _mp_float(mp, "PARAM_SET_param_value", default=0.0) or 0.0
            event.event_type = "PARAM_SET"
            event.raw_payload.update({"param_name": pname, "param_value": pval})

        elif msgid == 253:  # STATUSTEXT
            sev = _mp_int(mp, "STATUSTEXT_severity", default=6) or 6
            txt = _mp_str(mp, "STATUSTEXT_text", default="")
            event.event_type = "STATUSTEXT"
            event.severity = "WARNING" if sev <= 4 else "INFO"
            event.raw_payload.update({"severity": sev, "text": txt})

        elif msgid == 29:  # SCALED_PRESSURE
            press = _mp_float(mp, "SCALED_PRESSURE_press_abs", default=None)
            temp_c = (_mp_float(mp, "SCALED_PRESSURE_temperature", default=0.0) or 0.0) / 100.0
            baro = _baro_alt_hpa(press)
            if baro is not None:
                cur_baro = baro
            if press is not None:
                tap_msg = ("SCALED_PRESSURE", {
                    "press_abs_hpa": round(press, 3),
                    "baro_alt_m": round(baro or 0.0, 3),
                    "temperature_c": round(temp_c, 2),
                })
            # Like MAVLinkListener, SCALED_PRESSURE updates baro context & plot without creating a rule event
            event = None

        elif msgid == 242:  # HOME_POSITION
            hlat = (_mp_float(mp, "HOME_POSITION_latitude", default=0.0) or 0.0) / 1e7
            hlon = (_mp_float(mp, "HOME_POSITION_longitude", default=0.0) or 0.0) / 1e7
            halt = (_mp_float(mp, "HOME_POSITION_altitude", default=0.0) or 0.0) / 1000.0
            if hlat != 0.0 or hlon != 0.0:
                wire_meta["home_position"] = {"lat": hlat, "lon": hlon, "alt": halt}
            event = None

        elif msgid == 27:  # RAW_IMU
            ax = (_mp_float(mp, "RAW_IMU_xacc", default=0.0) or 0.0) * 0.00980665
            ay = (_mp_float(mp, "RAW_IMU_yacc", default=0.0) or 0.0) * 0.00980665
            az = (_mp_float(mp, "RAW_IMU_zacc", default=0.0) or 0.0) * 0.00980665
            gx = math.degrees((_mp_float(mp, "RAW_IMU_xgyro", default=0.0) or 0.0) / 1000.0)
            gy = math.degrees((_mp_float(mp, "RAW_IMU_ygyro", default=0.0) or 0.0) / 1000.0)
            gz = math.degrees((_mp_float(mp, "RAW_IMU_zgyro", default=0.0) or 0.0) / 1000.0)
            tap_msg = ("RAW_IMU", {
                "acc_x": round(ax, 3), "acc_y": round(ay, 3), "acc_z": round(az, 3),
                "gyro_x": round(gx, 3), "gyro_y": round(gy, 3), "gyro_z": round(gz, 3),
            })
            event = None

        elif msgid == 241:  # VIBRATION
            tap_msg = ("VIBRATION", {
                "vibe_x": round(_mp_float(mp, "VIBRATION_vibration_x", default=0.0) or 0.0, 4),
                "vibe_y": round(_mp_float(mp, "VIBRATION_vibration_y", default=0.0) or 0.0, 4),
                "vibe_z": round(_mp_float(mp, "VIBRATION_vibration_z", default=0.0) or 0.0, 4),
                "clipping0": int(_mp_int(mp, "VIBRATION_clipping_0", default=0) or 0),
            })
            event = None

        elif msgid == 36:  # SERVO_OUTPUT_RAW
            tap_msg = ("SERVO_OUTPUT_RAW", {
                "servo1": int(_mp_int(mp, "SERVO_OUTPUT_RAW_servo1_raw", default=0) or 0),
                "servo2": int(_mp_int(mp, "SERVO_OUTPUT_RAW_servo2_raw", default=0) or 0),
                "servo3": int(_mp_int(mp, "SERVO_OUTPUT_RAW_servo3_raw", default=0) or 0),
                "servo4": int(_mp_int(mp, "SERVO_OUTPUT_RAW_servo4_raw", default=0) or 0),
            })
            event = None

        elif msgid == 65:  # RC_CHANNELS
            tap_msg = ("RC_CHANNELS", {
                "ch1": int(_mp_int(mp, "RC_CHANNELS_chan1_raw", default=0) or 0),
                "ch2": int(_mp_int(mp, "RC_CHANNELS_chan2_raw", default=0) or 0),
                "ch3": int(_mp_int(mp, "RC_CHANNELS_chan3_raw", default=0) or 0),
                "ch4": int(_mp_int(mp, "RC_CHANNELS_chan4_raw", default=0) or 0),
            })
            event = None

        elif msgid == 193:  # EKF_STATUS_REPORT
            tap_msg = ("EKF_STATUS_REPORT", {
                "velocity_var": round(_mp_float(mp, "EKF_STATUS_REPORT_velocity_variance", default=0.0) or 0.0, 4),
                "pos_horiz_var": round(_mp_float(mp, "EKF_STATUS_REPORT_pos_horiz_variance", default=0.0) or 0.0, 4),
                "pos_vert_var": round(_mp_float(mp, "EKF_STATUS_REPORT_pos_vert_variance", default=0.0) or 0.0, 4),
                "compass_var": round(_mp_float(mp, "EKF_STATUS_REPORT_compass_variance", default=0.0) or 0.0, 4),
            })
            event = None

        elif msgid == 62:  # NAV_CONTROLLER_OUTPUT
            tap_msg = ("NAV_CONTROLLER_OUTPUT", {
                "nav_roll": round(_mp_float(mp, "NAV_CONTROLLER_OUTPUT_nav_roll", default=0.0) or 0.0, 2),
                "nav_pitch": round(_mp_float(mp, "NAV_CONTROLLER_OUTPUT_nav_pitch", default=0.0) or 0.0, 2),
                "alt_error": round(_mp_float(mp, "NAV_CONTROLLER_OUTPUT_alt_error", default=0.0) or 0.0, 2),
                "xtrack_error": round(_mp_float(mp, "NAV_CONTROLLER_OUTPUT_xtrack_error", default=0.0) or 0.0, 2),
            })
            event = None

        elif msgid == 32:  # LOCAL_POSITION_NED
            tap_msg = ("LOCAL_POSITION_NED", {
                "x_m": round(_mp_float(mp, "LOCAL_POSITION_NED_x", default=0.0) or 0.0, 3),
                "y_m": round(_mp_float(mp, "LOCAL_POSITION_NED_y", default=0.0) or 0.0, 3),
                "z_m": round(_mp_float(mp, "LOCAL_POSITION_NED_z", default=0.0) or 0.0, 3),
            })
            event = None

        else:
            # Non-critical protocol traffic (e.g. SYSTEM_TIME, POWER_STATUS, PARAM_REQUEST_LIST)
            # Still log metadata via wire_meta without distorting rate/type stats unless command/unknown
            if msgid not in _MAVLINK_MSG_NAMES:
                event.event_type = msg_type
            else:
                event = None

        results.append({
            "event": event,
            "baro_alt": cur_baro,
            "tap_msg": tap_msg,
            "wire_meta": wire_meta,
        })

    return results


class TSharkLiveStream:
    """Streams and dissects live MAVLink traffic from independent DVD into IDS events."""

    def __init__(
        self,
        drone_id: str = "UAV-01",
        bridge_iface: Optional[str] = None,
        docker_image: Optional[str] = None,
        udp_ports: Optional[Tuple[int, ...]] = None,
        tshark_bin: str = "tshark",
        lua_path: Optional[Path] = None,
        bridge_ip: str = "10.13.0.1",
        on_event: Optional[Callable[[UAVEvent], None]] = None,
        on_wire_packet: Optional[Callable[[float, str, int, bytes, str, int, int], None]] = None,
        on_tap_message: Optional[Callable[[str, dict, float], None]] = None,
        on_telemetry_only: Optional[Callable[[dict], None]] = None,
    ):
        self.drone_id = drone_id
        self.bridge_iface = bridge_iface
        self.docker_image = docker_image
        self.udp_ports = tuple(udp_ports or (14550, 14552, 14551, 14540))
        self.tshark_bin = tshark_bin
        self.lua_path = Path(lua_path) if lua_path else _DEFAULT_LUA_PATH
        self.bridge_ip = bridge_ip

        self.on_event = on_event
        self.on_wire_packet = on_wire_packet
        self.on_tap_message = on_tap_message
        self.on_telemetry_only = on_telemetry_only

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._tshark_proc: Optional[subprocess.Popen] = None
        self._sidecar_proc: Optional[subprocess.Popen] = None
        self._sidecar_name = f"aeroshield-tshark-cap-{os.getpid()}"
        self._reader_thread: Optional[threading.Thread] = None
        self._feeder_thread: Optional[threading.Thread] = None
        self._udp_sockets: List[Tuple[int, socket.socket]] = []

        self.is_running = False
        self.mode = "stopped"  # docker-bridge | udp-multiport | stopped
        self.bound_udp_ports: List[int] = []
        self.last_error: Optional[str] = None
        self.start_time: Optional[float] = None
        self.last_packet_time: Optional[float] = None
        self.packets_captured = 0
        self.frames_dissected = 0
        self.frames_deduped = 0
        self.events_emitted = 0
        self.proto_counts: Dict[str, int] = {"UDP": 0, "TCP": 0}
        self._recent_wall: Deque[float] = deque()

        # Cross-hop multicast deduplication: (src_ip, sysid, compid, msgid, seq) -> (first_ts, (dst_ip, dst_port))
        self._dedup_seen: Dict[Tuple[str, int, int, int, int], Tuple[float, Tuple[str, int]]] = {}
        # Cache raw MAVLink bytes by (src_ip, src_port, dst_port, sysid, compid, seq, msgid)
        self._wire_cache: Dict[Tuple[str, int, int, int, int, int, int], bytes] = {}
        self.cached_baro_alt: Optional[float] = None
        self.home_position: Optional[dict] = None
        self._last_monotone_ts = 0.0

    def _next_timestamp(self, raw_ts: float) -> float:
        t = float(raw_ts)
        if t <= self._last_monotone_ts:
            t = self._last_monotone_ts + 1e-6
        self._last_monotone_ts = t
        return t

    def _cleanup_stale_sidecars(self) -> None:
        try:
            proc = subprocess.run(
                ["docker", "ps", "-aq", "--filter", "name=aeroshield-tshark-cap-"],
                capture_output=True,
                text=True,
                timeout=2.5,
            )
            ids = [x.strip() for x in (proc.stdout or "").splitlines() if x.strip()]
            if ids:
                subprocess.run(["docker", "rm", "-f", *ids], capture_output=True, timeout=3.0)
        except Exception:
            pass

    def _start_tshark(self) -> bool:
        tshark = shutil.which(self.tshark_bin)
        if not tshark:
            self.last_error = f"{self.tshark_bin} binary not found"
            return False
        from src.core.wireshark_inspector import ensure_lua_dissector
        lua = ensure_lua_dissector()
        cmd = [
            tshark, "-l", "-n", "-r", "-",
            "-o", "tcp.check_checksum:false",
            "-X", f"lua_script:{lua}",
            "-Y", "mavlink_proto",
            "-T", "ek",
        ]
        self._tshark_proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        return True

    def start(self, prefer_bridge: bool = True) -> dict:
        """Start streaming wire capture into tshark dissection."""
        if self.is_running and self._reader_thread and self._reader_thread.is_alive():
            return self.get_status()

        self._stop_event.clear()
        self.last_error = None
        self.start_time = time.time()
        self._cleanup_stale_sidecars()

        if not self._start_tshark():
            self.is_running = False
            self.mode = "stopped"
            return self.get_status()

        bridge_ready = (
            prefer_bridge
            and self.bridge_iface
            and self.docker_image
            and Path(f"/sys/class/net/{self.bridge_iface}").exists()
        )
        if bridge_ready and self._start_bridge_sidecar():
            self.mode = "docker-bridge"
        elif self._start_udp_multiport():
            self.mode = "udp-multiport"
        else:
            self.last_error = "Neither Docker bridge capture nor UDP multi-port capture could start"
            self.stop()
            return self.get_status()

        self.is_running = True
        self._reader_thread = threading.Thread(
            target=self._read_tshark_loop,
            name="tshark-ek-reader",
            daemon=True,
        )
        self._reader_thread.start()
        logger.info("TSharkLiveStream started in %s mode (bridge=%s udp=%s)",
                    self.mode, self.bridge_iface, self.bound_udp_ports)
        return self.get_status()

    def _start_bridge_sidecar(self) -> bool:
        cmd = [
            "docker", "run", "--rm", "-i",
            "--name", self._sidecar_name,
            "--user", "0:0",
            "--cap-add=NET_RAW",
            "--net=host",
            "--entrypoint", "python3",
            str(self.docker_image),
            "-u", "-c", _SIDECAR_SNIFFER_SCRIPT, str(self.bridge_iface),
        ]
        try:
            self._sidecar_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
            # Wait for global pcap header (24 bytes) to verify AF_PACKET bound cleanly
            deadline = time.time() + 10.0
            hdr = b""
            assert self._sidecar_proc.stdout is not None
            fd = self._sidecar_proc.stdout.fileno()
            while len(hdr) < 24 and time.time() < deadline:
                ready, _, _ = select.select([fd], [], [], 0.25)
                if ready:
                    chunk = os.read(fd, 24 - len(hdr))
                    if not chunk:
                        break
                    hdr += chunk
                elif self._sidecar_proc.poll() is not None:
                    break
            if len(hdr) != 24 or hdr[:4] != _PCAP_GLOBAL_HDR[:4]:
                stderr_stream = self._sidecar_proc.stderr
                err = ""
                if stderr_stream is not None:
                    try:
                        sfd = stderr_stream.fileno()
                        chunks: List[bytes] = []
                        while select.select([sfd], [], [], 0.15)[0]:
                            chunk = os.read(sfd, 4096)
                            if not chunk:
                                break
                            chunks.append(chunk)
                        err = b"".join(chunks).decode("utf-8", errors="replace").strip()
                    except Exception:
                        pass
                self._terminate_sidecar()
                self.last_error = f"Docker bridge capture init failed: {err or 'no pcap header'}"
                return False

            if self._tshark_proc and self._tshark_proc.stdin:
                self._tshark_proc.stdin.write(hdr)
                self._tshark_proc.stdin.flush()

            self._feeder_thread = threading.Thread(
                target=self._bridge_pcap_feeder_loop,
                name="tshark-bridge-feeder",
                daemon=True,
            )
            self._feeder_thread.start()
            return True
        except Exception as exc:
            self.last_error = str(exc)
            self._terminate_sidecar()
            return False

    def _start_udp_multiport(self) -> bool:
        sockets: List[Tuple[int, socket.socket]] = []
        for port in self.udp_ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.bind(("0.0.0.0", int(port)))
                sock.setblocking(False)
                sockets.append((int(port), sock))
            except OSError:
                sock.close()
        if not sockets:
            return False
        self._udp_sockets = sockets
        self.bound_udp_ports = [p for p, _ in sockets]
        try:
            if self._tshark_proc and self._tshark_proc.stdin:
                self._tshark_proc.stdin.write(_PCAP_GLOBAL_HDR)
                self._tshark_proc.stdin.flush()
        except Exception as exc:
            self.last_error = str(exc)
            return False

        self._feeder_thread = threading.Thread(
            target=self._udp_pcap_feeder_loop,
            name="tshark-udp-feeder",
            daemon=True,
        )
        self._feeder_thread.start()
        return True

    @staticmethod
    def _read_exact(stream, size: int) -> Optional[bytes]:
        buf = bytearray()
        while len(buf) < size:
            chunk = stream.read(size - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _pre_filter_and_cache(self, eth_pkt: bytes, pkt_ts: Optional[float] = None) -> bool:
        """Cache raw MAVLink wire bytes and drop redundant multicast replicas / high-rate diag frames before tshark."""
        extracted = extract_mavlink_frames_from_eth(eth_pkt)
        if not extracted:
            return True

        proto = eth_pkt[23] if len(eth_pkt) > 23 else 0
        is_udp = proto == 17
        is_tcp = proto == 6
        now = float(pkt_ts) if pkt_ts is not None else time.time()
        if (is_udp or is_tcp) and len(extracted) == 1:
            src_ip, sport, dst_ip, dport, sysid, compid, seq, msgid, _raw = extracted[0]
            # Suppress redundant TCP:5760 telemetry mirror emitted when AeroShield/scripts open SITL TCP link;
            # command/param/mission/mode/heartbeat/statustext frames remain 100% visible.
            if is_tcp and src_ip == "10.13.0.3" and sport == 5760 and sysid == 1:
                if msgid in _DIAG_SLOW_MSGIDS or msgid in _PLOT_1HZ_MSGIDS or msgid in (1, 24, 30, 33, 74):
                    return False

            if is_udp:
                key = (src_ip, sysid, compid, msgid, seq)
                dst = (dst_ip, dport)
                if not hasattr(self, "_pre_dedup_seen"):
                    self._pre_dedup_seen = {}
                if not hasattr(self, "_diag_sample_last"):
                    self._diag_sample_last = {}
                with self._lock:
                    if len(self._pre_dedup_seen) > 4096:
                        cutoff = now - 1.0
                        self._pre_dedup_seen = {k: v for k, v in self._pre_dedup_seen.items() if v[0] >= cutoff}
                    prev = self._pre_dedup_seen.get(key)
                    if prev is not None and (now - prev[0]) < 0.15 and prev[1] != dst:
                        self.frames_deduped += 1
                        return False
                    self._pre_dedup_seen[key] = (now, dst)

                    bypass_flood = True
                    if msgid in _DIAG_SLOW_MSGIDS:
                        sample_interval = 5.0
                        bypass_flood = False
                    elif msgid in _PLOT_1HZ_MSGIDS:
                        sample_interval = 1.0
                        bypass_flood = False
                    elif msgid == 1 and src_ip == "10.13.0.3":
                        sample_interval = 0.5
                    elif msgid in (24, 30, 33, 74) and src_ip == "10.13.0.3":
                        sample_interval = 0.35
                    else:
                        sample_interval = 0.0
                    if sample_interval > 0.0 and sysid == 1:
                        skey = (src_ip, msgid)
                        prev_s = self._diag_sample_last.get(skey, 0.0)
                        dt_s = now - prev_s
                        if (0.0 <= dt_s < sample_interval) and (not bypass_flood or dt_s >= 0.012):
                            return False
                        self._diag_sample_last[skey] = now

        with self._lock:
            if len(self._wire_cache) > 4096:
                self._wire_cache.clear()
            for src_ip, sport, _dst_ip, dport, sysid, compid, seq, msgid, raw_bytes in extracted:
                self._wire_cache[(src_ip, sport, dport, sysid, compid, seq, msgid)] = raw_bytes
        return True

    def _bridge_pcap_feeder_loop(self) -> None:
        assert self._sidecar_proc is not None and self._sidecar_proc.stdout is not None
        fd = self._sidecar_proc.stdout.fileno()
        buf = bytearray()
        while not self._stop_event.is_set():
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            pos = 0
            blen = len(buf)
            batch = bytearray()
            while blen - pos >= 16:
                sec, usec, incl_len, _orig_len = struct.unpack_from("<IIII", buf, pos)
                if incl_len <= 0 or incl_len > 65535:
                    pos = blen
                    break
                end = pos + 16 + incl_len
                if end > blen:
                    break
                rec_hdr = bytes(buf[pos : pos + 16])
                pkt = bytes(buf[pos + 16 : end])
                pos = end
                self.packets_captured += 1
                self.last_packet_time = time.time()
                if self._pre_filter_and_cache(pkt, pkt_ts=sec + usec * 1e-6):
                    batch.extend(rec_hdr)
                    batch.extend(pkt)
            if pos > 0:
                del buf[:pos]
            if batch and self._tshark_proc and self._tshark_proc.stdin:
                try:
                    self._tshark_proc.stdin.write(batch)
                    self._tshark_proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    break

    def _udp_pcap_feeder_loop(self) -> None:
        sock_map = {sock: port for port, sock in self._udp_sockets}
        socks = list(sock_map.keys())
        while not self._stop_event.is_set() and socks:
            try:
                ready, _, _ = select.select(socks, [], [], 0.25)
            except Exception:
                break
            for sock in ready:
                dport = sock_map[sock]
                try:
                    data, addr = sock.recvfrom(8192)
                except OSError:
                    continue
                if not data:
                    continue
                src_ip, sport = str(addr[0]), int(addr[1])
                from src.core.wireshark_inspector import wrap_ethernet_udp
                eth_pkt = wrap_ethernet_udp(src_ip, sport, self.bridge_ip, dport, data)
                now = time.time()
                sec = int(now)
                usec = int((now - sec) * 1_000_000)
                rec_hdr = struct.pack("<IIII", sec, usec, len(eth_pkt), len(eth_pkt))
                self.packets_captured += 1
                self.last_packet_time = now
                if not self._pre_filter_and_cache(eth_pkt, pkt_ts=now):
                    continue
                if self._tshark_proc and self._tshark_proc.stdin:
                    try:
                        self._tshark_proc.stdin.write(rec_hdr + eth_pkt)
                        self._tshark_proc.stdin.flush()
                    except (BrokenPipeError, OSError):
                        return

    def _should_dedup(self, meta: dict) -> bool:
        """Drop identical mavlink-routerd multicast replicas across different destinations.

        Never drops identical frames aimed at the SAME ``(dst_ip, dst_port)`` so
        DoS flood attacks (R005) are preserved verbatim.
        """
        key = (
            meta["src_ip"],
            meta["sysid"],
            meta["compid"],
            meta["msgid"],
            meta["seq"],
        )
        dst = (meta["dst_ip"], meta["dst_port"])
        now = time.time()
        with self._lock:
            if len(self._dedup_seen) > 4096:
                cutoff = now - 1.0
                self._dedup_seen = {k: v for k, v in self._dedup_seen.items() if v[0] >= cutoff}
            prev = self._dedup_seen.get(key)
            if prev is not None and (now - prev[0]) < 0.15 and prev[1] != dst:
                self.frames_deduped += 1
                return True
            self._dedup_seen[key] = (now, dst)
        return False

    def _lookup_wire_bytes(self, meta: dict) -> bytes:
        key = (
            meta["src_ip"],
            meta["src_port"],
            meta["dst_port"],
            meta["sysid"],
            meta["compid"],
            meta["seq"],
            meta["msgid"],
        )
        with self._lock:
            raw = self._wire_cache.pop(key, None)
        if raw:
            return raw
        from src.core.wireshark_inspector import encode_synthetic_packet
        raw_bytes, _mtype = encode_synthetic_packet({
            "event_type": meta["msg_type"],
            "system_id": meta["sysid"],
            "component_id": meta["compid"],
            "raw_payload": meta.get("tshark_fields") or {},
        })
        return raw_bytes

    def _read_tshark_loop(self) -> None:
        assert self._tshark_proc is not None and self._tshark_proc.stdout is not None
        for raw_line in iter(self._tshark_proc.stdout.readline, b""):
            if self._stop_event.is_set():
                break
            line = raw_line.decode("utf-8", errors="replace")
            if '"layers"' not in line:
                continue
            items = parse_tshark_ek_line(line, drone_id=self.drone_id, cached_baro_alt=self.cached_baro_alt)
            for item in items:
                meta = item["wire_meta"]
                if item.get("baro_alt") is not None:
                    self.cached_baro_alt = item["baro_alt"]
                if "home_position" in meta:
                    self.home_position = meta["home_position"]
                if self._should_dedup(meta):
                    continue

                now = time.time()
                self.frames_dissected += 1
                proto = meta.get("proto", "UDP")
                self.proto_counts[proto] = self.proto_counts.get(proto, 0) + 1
                self._recent_wall.append(now)
                cutoff = now - 5.0
                while self._recent_wall and self._recent_wall[0] < cutoff:
                    self._recent_wall.popleft()

                raw_mav = self._lookup_wire_bytes(meta)
                if self.on_wire_packet:
                    try:
                        self.on_wire_packet(
                            meta["timestamp"],
                            meta["src_ip"],
                            meta["src_port"],
                            raw_mav,
                            meta["msg_type"],
                            meta["sysid"],
                            meta["compid"],
                        )
                    except Exception:
                        pass

                tap_msg = item.get("tap_msg")
                if tap_msg and self.on_tap_message:
                    try:
                        self.on_tap_message(tap_msg[0], tap_msg[1], meta["timestamp"])
                    except Exception:
                        pass

                ev: Optional[UAVEvent] = item.get("event")
                if ev is not None:
                    ev.timestamp = self._next_timestamp(ev.timestamp)
                    self.events_emitted += 1
                    if self.on_event:
                        try:
                            self.on_event(ev)
                        except Exception as exc:
                            logger.debug("on_event callback error: %s", exc)
                elif self.on_telemetry_only:
                    try:
                        self.on_telemetry_only(meta)
                    except Exception:
                        pass

    def _terminate_sidecar(self) -> None:
        if self._sidecar_proc is not None:
            try:
                self._sidecar_proc.terminate()
                self._sidecar_proc.wait(timeout=2.0)
            except Exception:
                try:
                    self._sidecar_proc.kill()
                except Exception:
                    pass
            self._sidecar_proc = None
        try:
            subprocess.run(["docker", "rm", "-f", self._sidecar_name], capture_output=True, timeout=2.5)
        except Exception:
            pass

    def stop(self) -> dict:
        """Stop bridge/UDP capture and terminate streaming tshark process."""
        self._stop_event.set()
        self.is_running = False
        self._terminate_sidecar()
        for _p, sock in self._udp_sockets:
            try:
                sock.close()
            except Exception:
                pass
        self._udp_sockets.clear()
        self.bound_udp_ports.clear()

        if self._tshark_proc is not None:
            try:
                if self._tshark_proc.stdin:
                    self._tshark_proc.stdin.close()
            except Exception:
                pass
            try:
                self._tshark_proc.terminate()
                self._tshark_proc.wait(timeout=2.0)
            except Exception:
                try:
                    self._tshark_proc.kill()
                except Exception:
                    pass
            self._tshark_proc = None

        self.mode = "stopped"
        return self.get_status()

    def get_status(self) -> dict:
        now = time.time()
        cutoff = now - 5.0
        while self._recent_wall and self._recent_wall[0] < cutoff:
            self._recent_wall.popleft()
        pps = round(len(self._recent_wall) / 5.0, 2)
        return {
            "is_running": self.is_running,
            "mode": self.mode,
            "bridge_interface": self.bridge_iface,
            "docker_image": self.docker_image,
            "bound_udp_ports": list(self.bound_udp_ports),
            "packets_captured": self.packets_captured,
            "frames_dissected": self.frames_dissected,
            "frames_deduped": self.frames_deduped,
            "events_emitted": self.events_emitted,
            "dissect_rate_pps": pps,
            "proto_counts": dict(self.proto_counts),
            "last_packet_time": self.last_packet_time,
            "last_error": self.last_error,
        }
