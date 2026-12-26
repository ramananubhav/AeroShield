"""Live MAVLink PCAP builder and tshark + mavlink_2_common.lua dissector."""

from __future__ import annotations

import json
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from pymavlink import mavutil

from src.core.arkime_filter import build_arkime_spi_summary, compile_arkime_to_tshark

LUA_PLUGIN_PATH = Path("runs/wireshark/mavlink_2_common.lua")
DEFAULT_DVD_UDP_PORTS = (14540, 14550, 14551, 14552, 14555, 14560, 14580, 18570)

_COPTER_MODE_NUM = {
    "STABILIZE": 0, "ACRO": 1, "ALT_HOLD": 2, "AUTO": 3, "GUIDED": 4,
    "LOITER": 5, "RTL": 6, "CIRCLE": 7, "LAND": 9, "DRIFT": 11,
    "SPORT": 13, "POSHOLD": 16, "BRAKE": 17, "SMART_RTL": 21,
}


@dataclass(frozen=True)
class CapturedPacket:
    """Single MAVLink wire frame retained in the forensic ring buffer."""

    timestamp: float
    src_ip: str
    src_port: int
    dst_port: int
    raw_bytes: bytes
    msg_type: str = ""
    sysid: int = 0
    compid: int = 0


def ensure_lua_dissector(plugin_path: Path = LUA_PLUGIN_PATH) -> Path:
    """Ensure ``mavlink_2_common.lua`` exists and binds all DVD MAVLink UDP ports."""
    plugin_path.parent.mkdir(parents=True, exist_ok=True)
    if not plugin_path.exists():
        import pymavlink
        from pymavlink.generator import mavgen

        xml_path = Path(pymavlink.__file__).resolve().parent / "dialects" / "v20" / "ardupilotmega.xml"
        if xml_path.exists():
            opts = mavgen.Opts(
                str(plugin_path.with_suffix("")),
                wire_protocol="2.0",
                language="WLua",
                validate=False,
            )
            mavgen.mavgen(opts, [str(xml_path)])

    if plugin_path.exists():
        text = plugin_path.read_text(encoding="utf-8", errors="ignore")
        missing = [p for p in DEFAULT_DVD_UDP_PORTS if f"add({p}, mavlink_proto)" not in text]
        if missing:
            extra = "\n".join(f"udp_dissector_table:add({p}, mavlink_proto)" for p in missing)
            plugin_path.write_text(text + "\n-- AeroShield DVD ports\n" + extra + "\n", encoding="utf-8")
    return plugin_path


def _ipv4_to_bytes(ip: str) -> bytes:
    try:
        return socket.inet_aton(ip)
    except OSError:
        return socket.inet_aton("127.0.0.1")


def wrap_ethernet_udp(src_ip: str, src_port: int, dst_ip: str, dst_port: int, payload: bytes) -> bytes:
    """Wrap raw MAVLink bytes inside Ethernet II + IPv4 + UDP headers."""
    eth = b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00"
    sp = int(src_port) if 0 < int(src_port or 0) <= 65535 else 49152
    dp = int(dst_port) if 0 < int(dst_port or 0) <= 65535 else 14550
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", sp, dp, udp_len, 0)
    tot_len = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, tot_len, 1, 0, 64, 17, 0,
        _ipv4_to_bytes(src_ip),
        _ipv4_to_bytes(dst_ip),
    )
    return eth + ip_hdr + udp_hdr + payload


def encode_synthetic_packet(event_dict: Dict[str, Any]) -> tuple[bytes, str]:
    """Encode an event snapshot into a genuine MAVLink v2 wire frame when raw UDP bytes are unavailable."""
    sysid = int(event_dict.get("system_id") or 1)
    compid = int(event_dict.get("component_id") or 1)
    mav = mavutil.mavlink.MAVLink(None, srcSystem=sysid, srcComponent=compid)
    etype = str(event_dict.get("event_type") or event_dict.get("message_type") or "").upper()
    payload = event_dict.get("raw_payload") or {}
    msg_type = str(event_dict.get("message_type") or etype or "HEARTBEAT").upper()

    try:
        if etype in ("GPS_POSITION", "GLOBAL_POSITION", "GLOBAL_POSITION_INT"):
            pos = event_dict.get("position") or {}
            vel = event_dict.get("velocity") or {}
            boot_ms = int(payload.get("time_boot_ms") or 1000) & 0xFFFFFFFF
            rel_alt = float(payload.get("relative_alt") if payload.get("relative_alt") is not None else pos.get("alt") or 0.0)
            msg = mav.global_position_int_encode(
                boot_ms,
                int(float(pos.get("lat") or 0.0) * 1e7),
                int(float(pos.get("lon") or 0.0) * 1e7),
                int(float(pos.get("alt") or 0.0) * 1000),
                int(rel_alt * 1000),
                int(float(vel.get("vx") or 0.0) * 100),
                int(float(vel.get("vy") or 0.0) * 100),
                int(float(vel.get("vz") or 0.0) * 100),
                int(float(event_dict.get("heading") or 0.0) * 100) % 36000,
            )
            msg_type = "GLOBAL_POSITION_INT"
        elif etype in ("GPS_QUALITY", "GPS_RAW_INT"):
            gq = event_dict.get("gps_quality") or {}
            pos = event_dict.get("position") or {}
            msg = mav.gps_raw_int_encode(
                int((event_dict.get("timestamp") or time.time()) * 1e6) & 0xFFFFFFFFFFFFFFFF,
                int(gq.get("fix_type") if gq.get("fix_type") is not None else 3),
                int(float(pos.get("lat") or 0.0) * 1e7),
                int(float(pos.get("lon") or 0.0) * 1e7),
                int(float(pos.get("alt") or 0.0) * 1000),
                int(float(gq.get("hdop") or 1.2) * 100),
                65535, 65535, 0,
                int(gq.get("satellites") if gq.get("satellites") is not None else 10),
            )
            msg_type = "GPS_RAW_INT"
        elif etype in ("BATTERY", "SYS_STATUS"):
            batt = event_dict.get("battery") or {}
            msg = mav.sys_status_encode(
                0, 0, 0, 120,
                int(float(batt.get("voltage") or 12.6) * 1000),
                int(float(batt.get("current") or 0.0) * 100),
                int(batt.get("remaining") if batt.get("remaining") is not None else 100),
                0, 0, 0, 0, 0, 0,
            )
            msg_type = "SYS_STATUS"
        elif etype in ("COMMAND", "COMMAND_LONG"):
            cmd = event_dict.get("command") or payload
            msg = mav.command_long_encode(
                int(cmd.get("target_system") or 1),
                int(cmd.get("target_component") or 1),
                int(cmd.get("command") or 179),
                int(cmd.get("confirmation") or 0),
                float(cmd.get("param1") or 0.0),
                float(cmd.get("param2") or 0.0),
                float(cmd.get("param3") or 0.0),
                float(cmd.get("param4") or 0.0),
                float(cmd.get("param5") or 0.0),
                float(cmd.get("param6") or 0.0),
                float(cmd.get("param7") or 0.0),
            )
            msg_type = "COMMAND_LONG"
        elif etype in ("PARAM_VALUE",):
            pid = str(payload.get("param_id") or "FENCE_ENABLE")[:16].encode("ascii", errors="ignore")
            pval = float(payload.get("param_value") if payload.get("param_value") is not None else 0.0)
            msg = mav.param_value_encode(pid, pval, mavutil.mavlink.MAV_PARAM_TYPE_REAL32, 1, 0)
            msg_type = "PARAM_VALUE"
        elif etype in ("MISSION_ITEM", "MISSION_ITEM_INT"):
            pos = event_dict.get("position") or {}
            seq = int(payload.get("waypoint_seq") or payload.get("seq") or 0)
            msg = mav.mission_item_int_encode(
                1, 1, seq,
                mavutil.mavlink.MAV_FRAME_GLOBAL_RELATIVE_ALT,
                mavutil.mavlink.MAV_CMD_NAV_WAYPOINT,
                0, 1, 0, 0, 0, 0,
                int(float(pos.get("lat") or 37.24) * 1e7),
                int(float(pos.get("lon") or -115.79) * 1e7),
                float(pos.get("alt") or 50.0),
            )
            msg_type = "MISSION_ITEM_INT"
        elif etype == "VFR_HUD":
            vel = event_dict.get("velocity") or {}
            gs = float(payload.get("groundspeed") or (vel.get("vx", 0.0) ** 2 + vel.get("vy", 0.0) ** 2) ** 0.5)
            msg = mav.vfr_hud_encode(
                float(payload.get("airspeed") or gs),
                gs,
                int(event_dict.get("heading") or 0) % 360,
                int(payload.get("throttle") or 50),
                float((event_dict.get("position") or {}).get("alt") or 0.0),
                float(payload.get("climb") or -(vel.get("vz") or 0.0)),
            )
            msg_type = "VFR_HUD"
        else:
            mode_str = str(event_dict.get("flight_mode") or "GUIDED").upper()
            cmode = _COPTER_MODE_NUM.get(mode_str, 4)
            base_mode = 129 if event_dict.get("armed") else 1
            msg = mav.heartbeat_encode(
                mavutil.mavlink.MAV_TYPE_QUADROTOR,
                mavutil.mavlink.MAV_AUTOPILOT_ARDUPILOTMEGA,
                base_mode,
                cmode,
                mavutil.mavlink.MAV_STATE_ACTIVE,
            )
            msg_type = "HEARTBEAT"
        return bytes(msg.pack(mav)), msg_type
    except Exception:
        msg = mav.heartbeat_encode(2, 3, 1, 4, 4)
        return bytes(msg.pack(mav)), "HEARTBEAT"


class WiresharkMavlinkInspector:
    """Bounded MAVLink wire capture + tshark / mavlink_2_common.lua packet dissector."""

    def __init__(self, max_packets: int = 1500, bridge_ip: str = "10.13.0.1"):
        self._packets: deque[CapturedPacket] = deque(maxlen=max_packets)
        self._lock = threading.Lock()
        self.bridge_ip = bridge_ip

    def record_packet(
        self,
        timestamp: float,
        src_ip: str,
        src_port: int,
        dst_port: int,
        raw_bytes: bytes,
        msg_type: str = "",
        sysid: int = 0,
        compid: int = 0,
    ) -> None:
        if not raw_bytes:
            return
        rec = CapturedPacket(
            timestamp=float(timestamp),
            src_ip=str(src_ip or "127.0.0.1"),
            src_port=int(src_port or 0),
            dst_port=int(dst_port or 14550),
            raw_bytes=bytes(raw_bytes),
            msg_type=str(msg_type or ""),
            sysid=int(sysid or 0),
            compid=int(compid or 0),
        )
        with self._lock:
            self._packets.append(rec)

    def read_tlog_packets(self, tlog_path: Path, limit: int = 120) -> List[CapturedPacket]:
        """Extract the newest raw MAVLink frames from a .tlog file for Wireshark/tshark inspection."""
        if not tlog_path.exists():
            return []
        try:
            size = tlog_path.stat().st_size
            read_tail = min(size, 512 * 1024)
            with open(tlog_path, "rb") as f:
                if size > read_tail:
                    f.seek(size - read_tail)
                buf = f.read()
        except OSError:
            return []

        frames: List[CapturedPacket] = []
        i = 0
        n = len(buf)
        while i + 16 < n:
            magic = buf[i + 8]
            if magic == 0xFD and i + 20 <= n:
                plen = buf[i + 9]
                incompat = buf[i + 10]
                sig_len = 13 if (incompat & 0x01) else 0
                pkt_len = 12 + plen + sig_len
                if pkt_len >= 12 and i + 8 + pkt_len <= n:
                    ts_us = struct.unpack_from(">Q", buf, i)[0]
                    if 946_684_800_000_000 <= ts_us <= 4_102_444_800_000_000:
                        raw = buf[i + 8 : i + 8 + pkt_len]
                        sysid, compid = buf[i + 13], buf[i + 14]
                        frames.append(CapturedPacket(ts_us / 1_000_000.0, "10.13.0.3", 5760, 14552, raw, "", sysid, compid))
                        i += 8 + pkt_len
                        continue
            elif magic == 0xFE and i + 16 <= n:
                plen = buf[i + 9]
                pkt_len = 8 + plen
                if pkt_len >= 8 and i + 8 + pkt_len <= n:
                    ts_us = struct.unpack_from(">Q", buf, i)[0]
                    if 946_684_800_000_000 <= ts_us <= 4_102_444_800_000_000:
                        raw = buf[i + 8 : i + 8 + pkt_len]
                        sysid, compid = buf[i + 11], buf[i + 12]
                        frames.append(CapturedPacket(ts_us / 1_000_000.0, "10.13.0.3", 5760, 14552, raw, "", sysid, compid))
                        i += 8 + pkt_len
                        continue
            i += 1
        return frames[-limit:]

    def select_packets(
        self,
        source: str = "live",
        source_ips: Optional[Sequence[str]] = None,
        min_ts: Optional[float] = None,
        max_ts: Optional[float] = None,
        limit: int = 80,
        tlog_path: Path = Path("runs/mavproxy_live.tlog"),
    ) -> tuple[List[CapturedPacket], str]:
        """Select matching packets from live capture ring or .tlog fallback."""
        ip_set = {str(x) for x in (source_ips or []) if x}
        src_mode = (source or "live").lower()

        if src_mode == "tlog":
            pkts = self.read_tlog_packets(tlog_path, limit=max(limit * 2, 120))
            if ip_set:
                matched = [p for p in pkts if p.src_ip in ip_set]
                if matched:
                    pkts = matched
            return pkts[-limit:], "tlog"

        with self._lock:
            live_list = list(self._packets)

        if live_list:
            filtered = live_list
            if ip_set:
                by_ip = [p for p in filtered if p.src_ip in ip_set]
                if by_ip:
                    filtered = by_ip
            if min_ts is not None:
                by_min = [p for p in filtered if p.timestamp >= float(min_ts) - 5.0]
                if by_min:
                    filtered = by_min
            if max_ts is not None:
                by_max = [p for p in filtered if p.timestamp <= float(max_ts) + 5.0]
                if by_max:
                    filtered = by_max
            return filtered[-limit:], "live"

        tlog_pkts = self.read_tlog_packets(tlog_path, limit=limit)
        if tlog_pkts:
            return tlog_pkts, "tlog"
        return [], "live"

    def build_pcap(self, packets: Sequence[CapturedPacket]) -> bytes:
        """Build a valid Ethernet + IPv4 + UDP PCAP byte buffer."""
        parts = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
        for pkt in packets:
            frame = wrap_ethernet_udp(pkt.src_ip, pkt.src_port, self.bridge_ip, pkt.dst_port, pkt.raw_bytes)
            ts = max(0.0, float(pkt.timestamp))
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000) % 1_000_000
            parts.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)
        return b"".join(parts)

    def dissect(
        self,
        packets: Sequence[CapturedPacket],
        display_filter: str = "",
        limit: int = 80,
    ) -> dict:
        """Compile an Arkime search expression (or TShark filter) and dissect frames via tshark."""
        selected = list(packets)[-limit:]
        compiled = compile_arkime_to_tshark(display_filter)
        if compiled.error:
            return {
                "tshark_available": True,
                "lua_dissector": str(LUA_PLUGIN_PATH),
                "arkime_query": compiled.arkime_query,
                "compiled_tshark_filter": "",
                "packet_count": 0,
                "packets": [],
                "sessions": [],
                "spi_facets": {},
                "filter_error": compiled.error,
            }

        flt = compiled.tshark_filter
        lua_path = ensure_lua_dissector()
        if not selected:
            return {
                "tshark_available": True,
                "lua_dissector": str(lua_path),
                "arkime_query": compiled.arkime_query,
                "compiled_tshark_filter": flt,
                "packet_count": 0,
                "packets": [],
                "sessions": [],
                "spi_facets": {},
                "filter_error": None,
            }

        pcap_bytes = self.build_pcap(selected)
        with tempfile.NamedTemporaryFile(suffix=".pcap") as tmp:
            tmp.write(pcap_bytes)
            tmp.flush()

            base_cmd = ["tshark", "-r", tmp.name, "-X", f"lua_script:{lua_path}"]
            if flt:
                base_cmd.extend(["-Y", flt])

            try:
                proc_json = subprocess.run(
                    [*base_cmd, "-T", "json"],
                    capture_output=True, text=True, timeout=12,
                )
            except FileNotFoundError:
                fb_rows = self._fallback_rows(selected)
                spi = build_arkime_spi_summary(fb_rows)
                return {
                    "tshark_available": False,
                    "lua_dissector": str(lua_path),
                    "arkime_query": compiled.arkime_query,
                    "compiled_tshark_filter": flt,
                    "packet_count": len(fb_rows),
                    "packets": fb_rows,
                    **spi,
                    "filter_error": "tshark binary not found; showing pymavlink fallback decode.",
                }
            except subprocess.TimeoutExpired:
                return {
                    "tshark_available": True,
                    "lua_dissector": str(lua_path),
                    "arkime_query": compiled.arkime_query,
                    "compiled_tshark_filter": flt,
                    "packet_count": 0,
                    "packets": [],
                    "sessions": [],
                    "spi_facets": {},
                    "filter_error": "tshark dissection timed out.",
                }

            if proc_json.returncode != 0:
                return {
                    "tshark_available": True,
                    "lua_dissector": str(lua_path),
                    "arkime_query": compiled.arkime_query,
                    "compiled_tshark_filter": flt,
                    "packet_count": 0,
                    "packets": [],
                    "sessions": [],
                    "spi_facets": {},
                    "filter_error": (proc_json.stderr or "Invalid filter").strip()[:220],
                }

            proc_tree = subprocess.run(
                [*base_cmd, "-O", "mavlink_proto"],
                capture_output=True, text=True, timeout=12,
            )
            tree_map = self._split_frame_trees(proc_tree.stdout)
            rows = self._parse_tshark_json(proc_json.stdout, tree_map, selected)
            spi = build_arkime_spi_summary(rows)
            return {
                "tshark_available": True,
                "lua_dissector": str(lua_path),
                "arkime_query": compiled.arkime_query,
                "compiled_tshark_filter": flt,
                "packet_count": len(rows),
                "packets": rows,
                **spi,
                "filter_error": None,
            }

    @staticmethod
    def _split_frame_trees(tree_stdout: str) -> Dict[int, str]:
        trees: Dict[int, List[str]] = {}
        cur_frame: Optional[int] = None
        for line in (tree_stdout or "").splitlines():
            m = re.match(r"^Frame\s+(\d+):", line)
            if m:
                cur_frame = int(m.group(1))
                trees[cur_frame] = [line]
            elif cur_frame is not None:
                trees[cur_frame].append(line)
        return {k: "\n".join(v).strip() for k, v in trees.items()}

    @staticmethod
    def _clean_payload_tree(raw_tree: Any) -> Dict[str, Any]:
        if not isinstance(raw_tree, dict):
            return {}
        out: Dict[str, Any] = {}
        for k, v in raw_tree.items():
            short = k.replace("mavlink_proto.", "", 1)
            out[short] = v
        return out

    def _parse_tshark_json(
        self, raw_json: str, tree_map: Dict[int, str], orig_packets: Sequence[CapturedPacket]
    ) -> List[dict]:
        try:
            items = json.loads(raw_json or "[]")
        except json.JSONDecodeError:
            return []

        rows: List[dict] = []
        for idx, item in enumerate(items):
            layers = (item.get("_source") or {}).get("layers") or {}
            frame = layers.get("frame") or {}
            ip = layers.get("ip") or {}
            udp = layers.get("udp") or {}
            mv = layers.get("mavlink_proto") or {}
            hdr = mv.get("_ws.lua.text") or {}
            payload_tree = self._clean_payload_tree(mv.get("mavlink_proto.payload_tree"))
            frame_no = int(frame.get("frame.number") or (idx + 1))
            orig = orig_packets[frame_no - 1] if 1 <= frame_no <= len(orig_packets) else None

            msgid_str = str(hdr.get("mavlink_proto.msgid") or "")
            tree_txt = tree_map.get(frame_no, "")
            msg_name = orig.msg_type if (orig and orig.msg_type) else ""
            m_name = re.search(r"Message id:\s+([A-Z0-9_]+)\s+\((\d+)\)", tree_txt)
            if m_name:
                msg_name = m_name.group(1)
                msgid_str = m_name.group(2)

            magic = str(hdr.get("mavlink_proto.magic") or "")
            proto = "MAVLink 2.0" if magic == "0xfd" else ("MAVLink 1.0" if magic == "0xfe" else "MAVLink")
            sysid = int(hdr.get("mavlink_proto.sysid") or (orig.sysid if orig else 0))
            compid = int(hdr.get("mavlink_proto.compid") or (orig.compid if orig else 0))
            seq = int(hdr.get("mavlink_proto.sequence") or 0)
            summary_fields = ", ".join(f"{k.split('_', 1)[-1]}={v}" for k, v in list(payload_tree.items())[:4])

            rows.append({
                "frame": frame_no,
                "timestamp": float(frame.get("frame.time_epoch") or (orig.timestamp if orig else 0.0)),
                "src_ip": str(ip.get("ip.src") or (orig.src_ip if orig else "")),
                "src_port": int(udp.get("udp.srcport") or (orig.src_port if orig else 0)),
                "dst_ip": str(ip.get("ip.dst") or self.bridge_ip),
                "dst_port": int(udp.get("udp.dstport") or (orig.dst_port if orig else 14550)),
                "protocol": proto,
                "length": int(frame.get("frame.len") or (len(orig.raw_bytes) if orig else 0)),
                "msg_id": int(msgid_str) if msgid_str.isdigit() else None,
                "msg_name": msg_name or "MAVLINK",
                "sysid": sysid,
                "compid": compid,
                "sequence": seq,
                "summary": summary_fields or msg_name,
                "fields": payload_tree,
                "tree_text": tree_txt,
                "raw_hex": orig.raw_bytes.hex(" ") if orig else str(udp.get("udp.payload") or "").replace(":", " "),
            })
        return rows

    def _fallback_rows(self, packets: Sequence[CapturedPacket]) -> List[dict]:
        rows = []
        for idx, p in enumerate(packets, start=1):
            rows.append({
                "frame": idx,
                "timestamp": p.timestamp,
                "src_ip": p.src_ip,
                "src_port": p.src_port,
                "dst_ip": self.bridge_ip,
                "dst_port": p.dst_port,
                "protocol": "MAVLink",
                "length": len(p.raw_bytes),
                "msg_id": None,
                "msg_name": p.msg_type or "MAVLINK",
                "sysid": p.sysid,
                "compid": p.compid,
                "sequence": 0,
                "summary": p.msg_type or "MAVLink raw packet",
                "fields": {},
                "tree_text": "",
                "raw_hex": p.raw_bytes.hex(" "),
            })
        return rows
