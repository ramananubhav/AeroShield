"""Live MAVProxy telemetry tap, multi-channel buffer, and .tlog recorder."""

import logging
import math
import os
import struct
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional

from pymavlink import mavutil

logger = logging.getLogger(__name__)

_TAP_MESSAGE_TYPES = [
    "HEARTBEAT",
    "ATTITUDE",
    "GLOBAL_POSITION_INT",
    "VFR_HUD",
    "SYS_STATUS",
    "POWER_STATUS",
    "BATTERY_STATUS",
    "SCALED_PRESSURE",
    "GPS_RAW_INT",
    "SERVO_OUTPUT_RAW",
    "RC_CHANNELS",
    "VIBRATION",
    "EKF_STATUS_REPORT",
    "RAW_IMU",
    "NAV_CONTROLLER_OUTPUT",
    "LOCAL_POSITION_NED",
]

_COPTER_MODES = {
    0: "STABILIZE", 1: "ACRO", 2: "ALT_HOLD", 3: "AUTO",
    4: "GUIDED", 5: "LOITER", 6: "RTL", 7: "CIRCLE",
    9: "LAND", 11: "DRIFT", 13: "SPORT", 14: "FLIP",
    15: "AUTOTUNE", 16: "POSHOLD", 17: "BRAKE", 18: "THROW",
    20: "GUIDED_NOGPS", 21: "SMART_RTL",
}


class MAVProxyTelemetryTap:
    """Streams live MAVProxy telemetry from DVD, buffers time-series channels, and writes .tlog."""

    def __init__(
        self,
        listen_conn: str = "udp:0.0.0.0:14552",
        master_conn: str = "tcp:10.13.0.3:5760",
        container_name: str = "ground-control-station",
        out_target: str = "10.13.0.1:14552",
        streamrate: int = 8,
        tlog_path: str = "runs/mavproxy_live.tlog",
        max_points: int = 1200,
    ):
        self.listen_conn = listen_conn
        self.master_conn = master_conn
        self.container_name = container_name
        self.out_target = out_target
        self.streamrate = int(streamrate)
        self.tlog_path = Path(tlog_path)
        self.max_points = max_points

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._conn = None
        self._tlog_file = None

        self.is_running = False
        self.mavproxy_container_active = False
        self.start_time: Optional[float] = None
        self.last_message_time: Optional[float] = None
        self.message_count = 0
        self.tlog_bytes = 0
        self.msg_type_counts: Dict[str, int] = {}
        self._recent_wall: deque = deque()
        self._last_mode: Optional[str] = None
        self._last_heartbeat_state: Dict[str, Any] = {}

        self.series: Dict[str, deque] = {
            "ATTITUDE": deque(maxlen=max_points),
            "GLOBAL_POSITION_INT": deque(maxlen=max_points),
            "VFR_HUD": deque(maxlen=max_points),
            "SYS_STATUS": deque(maxlen=max_points),
            "SCALED_PRESSURE": deque(maxlen=max_points),
            "GPS_RAW_INT": deque(maxlen=max_points),
            "SERVO_OUTPUT_RAW": deque(maxlen=max_points),
            "RC_CHANNELS": deque(maxlen=max_points),
            "VIBRATION": deque(maxlen=max_points),
            "EKF_STATUS_REPORT": deque(maxlen=max_points),
            "RAW_IMU": deque(maxlen=max_points),
            "NAV_CONTROLLER_OUTPUT": deque(maxlen=max_points),
            "LOCAL_POSITION_NED": deque(maxlen=max_points),
        }
        self.mode_events: deque = deque(maxlen=200)

    def start(self, launch_container_mavproxy: bool = True) -> dict:
        """Start UDP MAVProxy receiver thread and optionally launch MAVProxy inside DVD container."""
        if self.is_running and self._thread and self._thread.is_alive():
            if launch_container_mavproxy and not self._is_container_mavproxy_alive():
                self._launch_container_mavproxy()
            return self.get_status()

        self.tlog_path.parent.mkdir(parents=True, exist_ok=True)
        self._stop_event.clear()
        self.start_time = time.time()
        self.is_running = True

        self._thread = threading.Thread(target=self._run_loop, name="mavproxy-tap", daemon=True)
        self._thread.start()

        if launch_container_mavproxy:
            self._launch_container_mavproxy()

        return self.get_status()

    def stop(self) -> dict:
        """Stop MAVProxy receiver thread and terminate container tap cleanly."""
        self._stop_event.set()
        self.is_running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._close_resources()
        self._stop_container_mavproxy()
        return self.get_status()

    def _is_container_mavproxy_alive(self) -> bool:
        try:
            proc = subprocess.run(
                ["docker", "exec", self.container_name, "pgrep", "-f", "/tmp/mp_tap"],
                capture_output=True,
                text=True,
                timeout=4,
            )
            alive = proc.returncode == 0
            self.mavproxy_container_active = alive
            return alive
        except Exception:
            self.mavproxy_container_active = False
            return False

    def _launch_container_mavproxy(self) -> None:
        """Start headless MAVProxy inside DVD GCS container forwarding all streams to host UDP."""
        try:
            self._stop_container_mavproxy()
            cmd = [
                "docker", "exec", "-d", self.container_name,
                "python3", "/usr/local/bin/mavproxy.py",
                "--daemon", "--non-interactive",
                f"--master={self.master_conn}",
                f"--out=udp:{self.out_target}",
                f"--streamrate={self.streamrate}",
                "--state-basedir=/tmp/mp_tap",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
            if proc.returncode == 0:
                time.sleep(0.35)
                self._is_container_mavproxy_alive()
            else:
                self.mavproxy_container_active = False
                logger.warning("MAVProxy container launch failed: %s", proc.stderr.strip())
        except Exception as exc:
            self.mavproxy_container_active = False
            logger.warning("MAVProxy container launch unavailable: %s", exc)

    def _stop_container_mavproxy(self) -> None:
        try:
            subprocess.run(
                ["docker", "exec", self.container_name, "sh", "-c", "pkill -f '/tmp/mp_tap' || true"],
                capture_output=True,
                timeout=5,
            )
        except Exception:
            pass
        self.mavproxy_container_active = False

    def _close_resources(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
        if self._tlog_file is not None:
            try:
                self._tlog_file.flush()
                self._tlog_file.close()
            except Exception:
                pass
            self._tlog_file = None

    def _run_loop(self) -> None:
        try:
            self._conn = mavutil.mavlink_connection(self.listen_conn)
            mode = "wb" if (self.tlog_path.exists() and self.tlog_path.stat().st_size > 15 * 1024 * 1024) else "ab"
            self._tlog_file = open(self.tlog_path, mode)
            if mode == "wb":
                self.tlog_bytes = 0
            logger.info("MAVProxy telemetry tap listening on %s", self.listen_conn)
        except Exception as exc:
            logger.error("Failed to open MAVProxy tap socket %s: %s", self.listen_conn, exc)
            self.is_running = False
            return

        while not self._stop_event.is_set():
            try:
                msg = self._conn.recv_match(blocking=True, type=_TAP_MESSAGE_TYPES, timeout=0.2)
            except Exception:
                continue
            if msg is None:
                continue

            now = time.time()
            self._write_tlog_packet(msg, now)
            self.ingest_mavlink_message(msg, now)

        self._close_resources()

    def _write_tlog_packet(self, msg: Any, timestamp: float) -> None:
        if self._tlog_file is None:
            return
        try:
            raw = msg.get_msgbuf()
            if not raw:
                return
            frame = struct.pack(">Q", int(timestamp * 1_000_000)) + bytes(raw)
            self._tlog_file.write(frame)
            self.tlog_bytes += len(frame)
            if self.message_count % 100 == 0:
                self._tlog_file.flush()
        except Exception:
            pass

    @staticmethod
    def _baro_alt_m(press_hpa: float) -> float:
        if press_hpa <= 0:
            return 0.0
        return round(44330.0 * (1.0 - (press_hpa / 1013.25) ** 0.1903), 3)

    def _append_tlog_raw(self, raw_mav: bytes, timestamp: float) -> None:
        if not raw_mav:
            return
        try:
            if self._tlog_file is None:
                self.tlog_path.parent.mkdir(parents=True, exist_ok=True)
                mode = "wb" if (self.tlog_path.exists() and self.tlog_path.stat().st_size > 15 * 1024 * 1024) else "ab"
                self._tlog_file = open(self.tlog_path, mode)
                if mode == "wb":
                    self.tlog_bytes = 0
            frame = struct.pack(">Q", int(timestamp * 1_000_000)) + bytes(raw_mav)
            self._tlog_file.write(frame)
            self.tlog_bytes += len(frame)
            if self.message_count % 50 == 0:
                self._tlog_file.flush()
        except Exception:
            pass

    def ingest_normalized(
        self,
        mtype: str,
        data: dict,
        timestamp: Optional[float] = None,
        raw_mav: Optional[bytes] = None,
    ) -> None:
        """Record a pre-parsed MAVLink channel sample (e.g. from TSharkLiveStream)."""
        now = float(timestamp if timestamp is not None else time.time())
        if self.start_time is None:
            self.start_time = now
        self.is_running = True
        t_rel = round(now - self.start_time, 3)

        with self._lock:
            self.message_count += 1
            self.last_message_time = now
            self.msg_type_counts[mtype] = self.msg_type_counts.get(mtype, 0) + 1
            self._recent_wall.append(now)
            cutoff = now - 5.0
            while self._recent_wall and self._recent_wall[0] < cutoff:
                self._recent_wall.popleft()

            if mtype == "HEARTBEAT":
                mode = str(data.get("mode") or "UNKNOWN")
                armed = bool(data.get("armed"))
                self._last_heartbeat_state = {"mode": mode, "armed": armed}
                if mode != self._last_mode:
                    self._last_mode = mode
                    self.mode_events.append({"t": t_rel, "ts": now, "mode": mode, "armed": armed})
            elif mtype in self.series:
                self.series[mtype].append({"t": t_rel, "ts": now, **data})

            if raw_mav:
                self._append_tlog_raw(raw_mav, now)

    def ingest_mavlink_message(self, msg: Any, timestamp: Optional[float] = None) -> None:
        """Record one pymavlink message into the real-time time-series channels."""
        now = float(timestamp if timestamp is not None else time.time())
        t_rel = round(now - (self.start_time or now), 3)
        mtype = msg.get_type()

        with self._lock:
            self.message_count += 1
            self.last_message_time = now
            self.msg_type_counts[mtype] = self.msg_type_counts.get(mtype, 0) + 1
            self._recent_wall.append(now)
            cutoff = now - 5.0
            while self._recent_wall and self._recent_wall[0] < cutoff:
                self._recent_wall.popleft()

            if mtype == "HEARTBEAT":
                mode = _COPTER_MODES.get(getattr(msg, "custom_mode", -1), f"MODE_{getattr(msg, 'custom_mode', 0)}")
                armed = bool(getattr(msg, "base_mode", 0) & 128)
                self._last_heartbeat_state = {"mode": mode, "armed": armed}
                if mode != self._last_mode:
                    self._last_mode = mode
                    self.mode_events.append({"t": t_rel, "ts": now, "mode": mode, "armed": armed})

            elif mtype == "ATTITUDE":
                self.series["ATTITUDE"].append({
                    "t": t_rel,
                    "ts": now,
                    "roll_deg": round(math.degrees(msg.roll), 3),
                    "pitch_deg": round(math.degrees(msg.pitch), 3),
                    "yaw_deg": round((math.degrees(msg.yaw) + 360.0) % 360.0, 2),
                    "rollspeed_dps": round(math.degrees(msg.rollspeed), 3),
                    "pitchspeed_dps": round(math.degrees(msg.pitchspeed), 3),
                    "yawspeed_dps": round(math.degrees(msg.yawspeed), 3),
                })

            elif mtype == "GLOBAL_POSITION_INT":
                vx = msg.vx / 100.0
                vy = msg.vy / 100.0
                vz = msg.vz / 100.0
                self.series["GLOBAL_POSITION_INT"].append({
                    "t": t_rel,
                    "ts": now,
                    "lat": msg.lat / 1e7,
                    "lon": msg.lon / 1e7,
                    "alt_m": round(msg.alt / 1000.0, 3),
                    "rel_alt_m": round(msg.relative_alt / 1000.0, 3),
                    "vx_ms": round(vx, 3),
                    "vy_ms": round(vy, 3),
                    "vz_ms": round(vz, 3),
                    "ground_speed_ms": round(math.hypot(vx, vy), 3),
                })

            elif mtype == "VFR_HUD":
                self.series["VFR_HUD"].append({
                    "t": t_rel,
                    "ts": now,
                    "airspeed": round(float(msg.airspeed), 3),
                    "groundspeed": round(float(msg.groundspeed), 3),
                    "climb": round(float(msg.climb), 3),
                    "throttle": int(msg.throttle),
                    "heading": int(msg.heading),
                    "alt": round(float(msg.alt), 3),
                })

            elif mtype == "SYS_STATUS":
                self.series["SYS_STATUS"].append({
                    "t": t_rel,
                    "ts": now,
                    "voltage_v": round(msg.voltage_battery / 1000.0, 3),
                    "current_a": round(msg.current_battery / 100.0, 3),
                    "remaining_pct": int(msg.battery_remaining),
                    "cpu_load_pct": round(msg.load / 10.0, 1),
                })

            elif mtype == "SCALED_PRESSURE":
                press = float(msg.press_abs)
                self.series["SCALED_PRESSURE"].append({
                    "t": t_rel,
                    "ts": now,
                    "press_abs_hpa": round(press, 3),
                    "baro_alt_m": self._baro_alt_m(press),
                    "temperature_c": round(msg.temperature / 100.0, 2),
                })

            elif mtype == "GPS_RAW_INT":
                self.series["GPS_RAW_INT"].append({
                    "t": t_rel,
                    "ts": now,
                    "fix_type": int(msg.fix_type),
                    "satellites": int(msg.satellites_visible),
                    "hdop": round(msg.eph / 100.0, 2),
                    "vel_ms": round(msg.vel / 100.0, 2),
                })

            elif mtype == "SERVO_OUTPUT_RAW":
                self.series["SERVO_OUTPUT_RAW"].append({
                    "t": t_rel,
                    "ts": now,
                    "servo1": int(msg.servo1_raw),
                    "servo2": int(msg.servo2_raw),
                    "servo3": int(msg.servo3_raw),
                    "servo4": int(msg.servo4_raw),
                })

            elif mtype == "RC_CHANNELS":
                self.series["RC_CHANNELS"].append({
                    "t": t_rel,
                    "ts": now,
                    "ch1": int(msg.chan1_raw),
                    "ch2": int(msg.chan2_raw),
                    "ch3": int(msg.chan3_raw),
                    "ch4": int(msg.chan4_raw),
                })

            elif mtype == "VIBRATION":
                self.series["VIBRATION"].append({
                    "t": t_rel,
                    "ts": now,
                    "vibe_x": round(float(msg.vibration_x), 4),
                    "vibe_y": round(float(msg.vibration_y), 4),
                    "vibe_z": round(float(msg.vibration_z), 4),
                    "clipping0": int(msg.clipping_0),
                })

            elif mtype == "EKF_STATUS_REPORT":
                self.series["EKF_STATUS_REPORT"].append({
                    "t": t_rel,
                    "ts": now,
                    "velocity_var": round(float(msg.velocity_variance), 4),
                    "pos_horiz_var": round(float(msg.pos_horiz_variance), 4),
                    "pos_vert_var": round(float(msg.pos_vert_variance), 4),
                    "compass_var": round(float(msg.compass_variance), 4),
                })

            elif mtype == "RAW_IMU":
                # Convert mG -> m/s^2 approx (* 0.00980665) & mrad/s -> deg/s
                self.series["RAW_IMU"].append({
                    "t": t_rel,
                    "ts": now,
                    "acc_x": round(msg.xacc * 0.00980665, 3),
                    "acc_y": round(msg.yacc * 0.00980665, 3),
                    "acc_z": round(msg.zacc * 0.00980665, 3),
                    "gyro_x": round(math.degrees(msg.xgyro / 1000.0), 3),
                    "gyro_y": round(math.degrees(msg.ygyro / 1000.0), 3),
                    "gyro_z": round(math.degrees(msg.zgyro / 1000.0), 3),
                })

            elif mtype == "NAV_CONTROLLER_OUTPUT":
                self.series["NAV_CONTROLLER_OUTPUT"].append({
                    "t": t_rel,
                    "ts": now,
                    "nav_roll": round(float(msg.nav_roll), 2),
                    "nav_pitch": round(float(msg.nav_pitch), 2),
                    "alt_error": round(float(msg.alt_error), 2),
                    "xtrack_error": round(float(msg.xtrack_error), 2),
                })

            elif mtype == "LOCAL_POSITION_NED":
                self.series["LOCAL_POSITION_NED"].append({
                    "t": t_rel,
                    "ts": now,
                    "x_m": round(float(msg.x), 3),
                    "y_m": round(float(msg.y), 3),
                    "z_m": round(float(msg.z), 3),
                })

    def get_status(self) -> dict:
        with self._lock:
            now = time.time()
            cutoff = now - 5.0
            while self._recent_wall and self._recent_wall[0] < cutoff:
                self._recent_wall.popleft()
            hz = round(len(self._recent_wall) / 5.0, 2)
            tlog_size = os.path.getsize(self.tlog_path) if self.tlog_path.exists() else self.tlog_bytes
            return {
                "is_running": self.is_running,
                "mavproxy_container_active": self.mavproxy_container_active,
                "listen_conn": self.listen_conn,
                "master_conn": self.master_conn,
                "out_target": self.out_target,
                "streamrate_hz": self.streamrate,
                "message_count": self.message_count,
                "message_rate_hz": hz,
                "last_message_time": self.last_message_time,
                "heartbeat": dict(self._last_heartbeat_state),
                "tlog_path": str(self.tlog_path),
                "tlog_bytes": tlog_size,
                "message_types": dict(self.msg_type_counts),
            }

    def get_telemetry_series(self, limit: int = 300) -> dict:
        """Return bounded multi-channel time-series arrays formatted for Plotly / UAVLogViewer."""
        lim = max(10, min(int(limit), self.max_points))
        with self._lock:
            series_out: Dict[str, List[dict]] = {}
            latest: Dict[str, Optional[dict]] = {}
            for key, buf in self.series.items():
                items = list(buf)[-lim:]
                series_out[key] = items
                latest[key] = items[-1] if items else None
            return {
                "status": {
                    "is_running": self.is_running,
                    "mavproxy_container_active": self.mavproxy_container_active,
                    "message_count": self.message_count,
                    "message_rate_hz": round(len(self._recent_wall) / 5.0, 2),
                    "heartbeat": dict(self._last_heartbeat_state),
                    "tlog_bytes": os.path.getsize(self.tlog_path) if self.tlog_path.exists() else self.tlog_bytes,
                },
                "series": series_out,
                "latest": latest,
                "mode_events": list(self.mode_events),
            }
