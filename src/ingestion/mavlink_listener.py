"""
AERO-SHIELD MAVLink Ingestion
Captures live MAVLink telemetry from drones and emits canonical ``UAVEvent``.

Canonical live ingestion contract (Step 7):

    MAVLink stream
      -> MAVLinkListener (background thread, non-blocking start)
      -> canonical UAVEvent  (one conversion path, ``_convert_to_event``)
      -> IDSEngine.process_event()
      -> canonical detectors -> RiskFusionEngine -> AlertGenerator

Delivery semantics:
  * exactly one emission per converted MAVLink message (no duplicates)
  * callback consumers (IDSService) receive every event directly (not queued)
  * generator consumers (CLI ``events()``) read a BOUNDED queue; when full the
    OLDEST event is dropped and counted (never blocks, never unbounded)
  * one malformed packet, callback exception or disconnect does NOT kill the
    stream; errors are logged and counted
  * SCALED_PRESSURE is consumed as barometric context (no standalone canonical
    event type exists); its genuine altitude is cached and attached to the
    next GLOBAL_POSITION_INT raw_payload as ``baro_alt`` for R009.
"""

import time
import math
import logging
import threading
from collections import deque
from typing import Optional, Callable, Generator, List

from pymavlink import mavutil
from pymavlink.dialects.v20 import common as mavlink_common

from src.models import UAVEvent

logger = logging.getLogger(__name__)

#: MAVLink message types we currently understand (the canonical vocabulary).
_MESSAGE_TYPES: List[str] = [
    "HEARTBEAT",
    "GLOBAL_POSITION_INT",
    "ATTITUDE",
    "GPS_RAW_INT",
    "SYS_STATUS",
    "VFR_HUD",
    "COMMAND_ACK",
    "COMMAND_LONG",
    "MISSION_CURRENT",
    "MISSION_ITEM_INT",
    "STATUSTEXT",
    "PARAM_VALUE",
    "SCALED_PRESSURE",
    "HOME_POSITION",
]

#: Poll timeout (s). Keeps stop() responsive without async machinery.
_RECV_TIMEOUT = 0.1


class _MonotonicWallClock:
    """Wall-clock receive time that never runs backwards.

    Follows ``time.time()``. When the host clock is stepped backwards (NTP
    correction, or a Hyper-V/WSL2 guest whose clock runs fast and is pulled
    back by host time sync every ~30 s), it does not jump back: it keeps
    advancing at ``SLEW`` of real rate until the wall clock catches up. Receive
    order is therefore preserved and a local clock correction is not reported
    as an R010 timestamp regression.
    """

    SLEW = 0.9

    def __init__(self):
        self._last: Optional[float] = None
        self._last_mono = 0.0

    def __call__(self) -> float:
        now = time.time()
        mono = time.monotonic()
        if self._last is not None:
            now = max(now, self._last + (mono - self._last_mono) * self.SLEW)
        self._last = now
        self._last_mono = mono
        return now


class MAVLinkListener:
    """Listens to live MAVLink telemetry from a drone.

    Lifecycle states: STOPPED -> CONNECTED -> LISTENING -> STOPPING -> STOPPED.
    ``start()`` never blocks the caller; a daemon thread drives the receive
    loop. ``stop()`` terminates the loop promptly, closes the socket and joins
    the thread. The listener is restartable without leaking resources.
    """

    def __init__(self, connection_string: str = "udp:127.0.0.1:14550",
                 drone_id: str = "UAV-01",
                 system_id: int = 1, component_id: int = 1,
                 queue_maxsize: int = 10000):
        self.connection_string = connection_string
        self.drone_id = drone_id
        self.system_id = system_id
        self.component_id = component_id
        self.connection = None
        self.connected = False

        # Lifecycle state
        self._state = "STOPPED"              # STOPPED|CONNECTING|CONNECTED|LISTENING|STOPPING
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # Delivery
        self._callback: Optional[Callable[[UAVEvent], None]] = None
        self._raw_packet_callback: Optional[Callable[[float, str, int, bytes, str, int, int], None]] = None
        self._queue: deque = deque()          # bounded queue for events()
        self.queue_maxsize = int(queue_maxsize)

        # Counters / observability
        self.messages_received = 0
        self.events_emitted = 0
        self.events_dropped = 0
        self.heartbeat_count = 0
        self.errors = 0
        self.callback_errors = 0
        self.last_receive_time = 0.0
        self.last_heartbeat_time = 0.0
        self.last_event_time = 0.0
        self.last_message_type = ""

        # Source identity (single-UAV foundation; multi-drone is documented
        # as a larger, future effort).
        self.last_system_id = -1
        self.last_component_id = -1
        self.source_system_id: Optional[int] = None
        self.source_component_id: Optional[int] = None
        self.last_source_ip: Optional[str] = None
        self.last_source_port: Optional[int] = None
        self._last_peer_addr: Optional[tuple] = None
        self.source_ip_counts: Dict[str, int] = {}

        # Most recent genuine barometric altitude (m) from SCALED_PRESSURE.
        # Cached and surfaced on the next GLOBAL_POSITION_INT raw_payload so
        # the canonical R009 GPS-vs-baro sub-check can run on real pressure data. None
        # means no baro data has been seen (the field is simply not emitted).
        self.last_baro_alt: Optional[float] = None

        # Vehicle home from HOME_POSITION ({"lat", "lon", "alt"} with alt AMSL,
        # m). Operator context only (distance to home); like SCALED_PRESSURE it
        # produces no canonical event. None until the vehicle reports it.
        self.home_position: Optional[dict] = None

        # Time source for event timestamps. Defaults to non-decreasing
        # wall-clock time for live ingestion. The deterministic direct-mode
        # harness overrides this with a virtual-time source so per-event deltas
        # reflect the scenario's pacing regardless of OS scheduling jitter.
        self.time_source = _MonotonicWallClock()

    # ------------------------------------------------------------------
    # Canonical stream entry points
    # ------------------------------------------------------------------

    def register_callback(self, callback: Callable[[UAVEvent], None]):
        """Set the per-event callback (e.g. IDSService._process_event)."""
        self._callback = callback

    def register_raw_packet_callback(
        self, callback: Optional[Callable[[float, str, int, bytes, str, int, int], None]]
    ):
        """Set an optional callback for raw incoming MAVLink wire packets."""
        self._raw_packet_callback = callback

    def start(self) -> bool:
        """Start listening without blocking the caller.

        Returns True when a listener thread is (or will be) running.
        """
        if self._thread and self._thread.is_alive():
            logger.warning("MAVLink listener already running")
            return True

        self._stop_event.clear()
        self._state = "CONNECTING"
        self._thread = threading.Thread(
            target=self._run, name="mavlink-listener", daemon=True)
        self._thread.start()
        return True

    def events(self) -> Generator[UAVEvent, None, None]:
        """Stream canonical UAVEvent from the bounded queue (FIFO).

        When the queue is full the oldest event is dropped and counted in
        ``events_dropped``; reading this generator never blocks the listener.
        Exits when the listener stops, then drains the remaining queue.
        """
        while not self._stop_event.is_set():
            try:
                yield self._queue.pop()
            except IndexError:
                time.sleep(0.005)

        while True:
            try:
                yield self._queue.pop()
            except IndexError:
                break

    def stop(self, timeout: float = 2.0):
        """Stop listening promptly, release the socket and join the thread.

        Idempotent: calling twice, or stopping a never-started listener, is
        safe. A restart after stop() uses a fresh connection/thread.
        """
        if self._state not in ("CONNECTED", "LISTENING", "CONNECTING"):
            # already stopped
            self._state = "STOPPED"
            self._release()
            return

        self._state = "STOPPING"
        self._stop_event.set()

        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout)
            if thread.is_alive():
                # Can't force-kill; daemon thread. Socket close below unblocks
                # the receive loop as a best effort.
                logger.warning("MAVLink listener thread did not stop in time")

        self._release()
        self._state = "STOPPED"

    def get_stats(self) -> dict:
        """Expose current listener state and counters (no invented values)."""
        thread_alive = self._thread is not None and self._thread.is_alive()
        return {
            "state": self._state,
            "connected": self.connected,
            "listening": thread_alive and not self._stop_event.is_set(),
            "receiving": self.messages_received > 0,
            "stopped": self._state == "STOPPED",
            "connection_string": self.connection_string,
            "source_system_id": self.source_system_id,
            "source_component_id": self.source_component_id,
            "last_source_ip": self.last_source_ip,
            "last_source_port": self.last_source_port,
            "source_ip_counts": dict(self.source_ip_counts),
            "last_receive_time": self.last_receive_time,
            "last_heartbeat_time": self.last_heartbeat_time,
            # Seconds since the last vehicle HEARTBEAT, measured when these
            # stats are read (None before the first one). Clamped at 0 because
            # receive timestamps may run slightly ahead after a host clock step.
            "heartbeat_age_s": (max(0.0, time.time() - self.last_heartbeat_time)
                                if self.last_heartbeat_time else None),
            "last_event_time": self.last_event_time,
            "last_message_type": self.last_message_type,
            "messages_received": self.messages_received,
            "events_emitted": self.events_emitted,
            "events_dropped": self.events_dropped,
            "heartbeat_count": self.heartbeat_count,
            "errors": self.errors,
            "callback_errors": self.callback_errors,
            "queue_size": len(self._queue),
            "queue_maxsize": self.queue_maxsize,
        }

    # ------------------------------------------------------------------
    # Background receive loop
    # ------------------------------------------------------------------

    def _run(self):
        try:
            if not self._open_connection():
                self._state = "STOPPED"
                return
            self._state = "LISTENING"
            while not self._stop_event.is_set():
                try:
                    msg = self._recv(_RECV_TIMEOUT)
                except Exception as exc:  # socket error / transient failure
                    self.errors += 1
                    logger.error("MAVLink receive error: %s", exc)
                    continue

                if msg is None:
                    continue

                now_wall = time.time()
                self.messages_received += 1
                self.last_receive_time = now_wall
                self.last_message_type = msg.get_type()

                if self._raw_packet_callback is not None:
                    try:
                        raw_buf = msg.get_msgbuf()
                        if raw_buf:
                            self._raw_packet_callback(
                                now_wall,
                                self.last_source_ip or "127.0.0.1",
                                int(self.last_source_port or 0),
                                bytes(raw_buf),
                                self.last_message_type,
                                int(msg.get_srcSystem()),
                                int(msg.get_srcComponent()),
                            )
                    except Exception:
                        pass

                try:
                    event = self._convert_to_event(msg)
                except Exception as exc:  # malformed / incomplete message
                    self.errors += 1
                    logger.error("MAVLink conversion error for %s: %s",
                                 msg.get_type(), exc)
                    continue

                if event is None:
                    continue

                self.events_emitted += 1
                self.last_event_time = time.time()
                self._dispatch(event)
        finally:
            if self._state == "LISTENING":
                self._state = "STOPPING"
            self._release()

    def _dispatch(self, event: UAVEvent):
        """Deliver one canonical event to callback and/or bounded queue."""
        if self._callback is not None:
            try:
                self._callback(event)
            except Exception as exc:  # callback failures must not kill stream
                self.callback_errors += 1
                logger.exception("MAVLink callback error: %s", exc)
            # The callback consumed the event; queueing it as well would fill
            # the queue nobody reads and report every later event as dropped.
            return

        if self.queue_maxsize > 0 and len(self._queue) >= self.queue_maxsize:
            self._queue.pop()
            self.events_dropped += 1
        self._queue.appendleft(event)

    def _open_connection(self) -> bool:
        """Open the MAVLink connection (called from the background thread)."""
        if self.connection is not None:
            self.connected = True
            return True
        try:
            self.connection = mavutil.mavlink_connection(self.connection_string)
            self._install_peer_tracker(self.connection)
            self.connected = True
            self._state = "CONNECTED"
            logger.info("MAVLink connected to %s", self.connection_string)
            return True
        except Exception as exc:
            self.errors += 1
            logger.error("MAVLink connection failed: %s", exc)
            return False

    def _install_peer_tracker(self, conn) -> None:
        """Wrap UDP/TCP socket object so recvfrom retains genuine sender (ip, port)."""
        port = getattr(conn, "port", None)
        if port is None:
            return
        if hasattr(port, "recvfrom"):
            listener = self

            class _TrackedSocket:
                def __init__(self, inner):
                    self._inner = inner

                def fileno(self):
                    return self._inner.fileno()

                def recvfrom(self, *args, **kwargs):
                    data, addr = self._inner.recvfrom(*args, **kwargs)
                    if isinstance(addr, tuple) and len(addr) >= 2:
                        src_ip, src_port = str(addr[0]), int(addr[1])
                        listener._last_peer_addr = (src_ip, src_port)
                        listener.last_source_ip = src_ip
                        listener.last_source_port = src_port
                    return data, addr

                def __getattr__(self, name):
                    return getattr(self._inner, name)

            conn.port = _TrackedSocket(port)
        elif hasattr(port, "getpeername"):
            try:
                peer = port.getpeername()
                if isinstance(peer, tuple) and len(peer) >= 2:
                    src_ip, src_port = str(peer[0]), int(peer[1])
                    self._last_peer_addr = (src_ip, src_port)
                    self.last_source_ip = src_ip
                    self.last_source_port = src_port
            except OSError:
                pass

    def _recv(self, timeout: Optional[float]):
        """Receive ONE matching message; returns None on timeout."""
        if self.connection is None:
            return None
        return self.connection.recv_match(
            blocking=True, type=_MESSAGE_TYPES, timeout=timeout)

    def _release(self):
        if self.connection is not None:
            try:
                self.connection.close()
            except Exception as exc:
                logger.error("MAVLink close error: %s", exc)
            finally:
                self.connection = None
                self.connected = False

    # ------------------------------------------------------------------
    # Legacy synchronous compatibility (deprecated, kept for existing callers)
    # ------------------------------------------------------------------

    def connect(self) -> bool:
        """Establish the MAVLink connection synchronously (legacy)."""
        if self.connection is not None:
            self.connected = True
            return True
        return self._open_connection()

    def wait_heartbeat(self) -> bool:
        """Wait for the first heartbeat (legacy, blocks the caller)."""
        if self.connection is None and not self._open_connection():
            return False
        try:
            self.connection.wait_heartbeat()
            self.heartbeat_count += 1
            self.last_heartbeat_time = time.time()
            logger.info("Heartbeat received from drone")
            return True
        except Exception as exc:
            logger.error("Heartbeat timeout: %s", exc)
            return False

    def receive_message(self) -> Optional[UAVEvent]:
        """Receive and convert a single message (legacy, blocking)."""
        if self.connection is None:
            return None
        try:
            msg = self._recv(None)
            if msg is None:
                return None
            self.messages_received += 1
            self.last_receive_time = time.time()
            return self._convert_to_event(msg)
        except Exception as exc:
            self.errors += 1
            logger.error("Message receive error: %s", exc)
            return None

    def receive_loop(self, callback: Callable[[UAVEvent], None] = None) -> Generator[UAVEvent, None, None]:
        """Deprecated synchronous generator; prefer ``start`` + ``events``."""
        if self.connection is None:
            self.connect()
        while self.connected:
            event = self.receive_message()
            if event:
                if callback:
                    callback(event)
                yield event

    def disconnect(self):
        """Close the MAVLink connection (legacy)."""
        self._release()

    # ------------------------------------------------------------------
    # Canonical MAVLink -> UAVEvent conversion (the ONE conversion path)
    # ------------------------------------------------------------------

    def _convert_to_event(self, msg) -> Optional[UAVEvent]:
        """Convert one MAVLink message into a canonical ``UAVEvent``.

        Only genuinely available fields are populated; nothing is invented to
        satisfy a rule. ``UAVEvent.timestamp`` is the local receive time
        (MAVLink v2 carries no absolute wall-clock timestamp in the mapped
        fields); receive-vs-processing separation is preserved by the
        non-frozen Step 5 ``EventTiming`` metadata inside ``IDSEngine``.
        """
        msg_type = msg.get_type()
        timestamp = self.time_source()

        event = UAVEvent(
            timestamp=timestamp,
            source="MAVLink",
            drone_id=self.drone_id,
            system_id=msg.get_srcSystem(),
            component_id=msg.get_srcComponent(),
            message_type=msg_type,
        )

        peer = self._last_peer_addr or getattr(self.connection, "last_address", None)
        if isinstance(peer, tuple) and len(peer) >= 2:
            src_ip, src_port = str(peer[0]), int(peer[1])
            self.last_source_ip = src_ip
            self.last_source_port = src_port
            self.source_ip_counts[src_ip] = self.source_ip_counts.get(src_ip, 0) + 1
            event.raw_payload = {"_source_ip": src_ip, "_source_port": src_port}

        # Source identity tracking (single-UAV foundation).
        sys_id = event.system_id
        comp_id = event.component_id
        self.last_system_id = sys_id
        self.last_component_id = comp_id
        if self.source_system_id is None and sys_id is not None:
            self.source_system_id = sys_id
        if self.source_component_id is None and comp_id is not None:
            self.source_component_id = comp_id

        if msg_type == "HEARTBEAT":
            event.event_type = "HEARTBEAT"
            event.flight_mode = self._get_mode_string(msg.custom_mode)
            event.armed = (msg.base_mode & mavlink_common.MAV_MODE_FLAG_SAFETY_ARMED) != 0
            event.severity = "INFO"
            self.heartbeat_count += 1
            self.last_heartbeat_time = timestamp

        elif msg_type == "GLOBAL_POSITION_INT":
            event.event_type = "GPS_POSITION"
            event.position = {
                "lat": msg.lat / 1e7,
                "lon": msg.lon / 1e7,
                "alt": msg.alt / 1000.0,
            }
            event.velocity = {
                "vx": msg.vx / 100.0,
                "vy": msg.vy / 100.0,
                "vz": msg.vz / 100.0,
            }
            event.heading = msg.hdg / 100.0 if msg.hdg != 0 else None
            payload = {
                "time_boot_ms": getattr(msg, "time_boot_ms", None),
                # Altitude above home (m): the quantity a GCS such as Mission
                # Planner shows as "Altitude". position["alt"] stays AMSL.
                "relative_alt": msg.relative_alt / 1000.0,
            }
            if self.last_baro_alt is not None:
                payload["baro_alt"] = self.last_baro_alt
            if isinstance(event.raw_payload, dict):
                payload.update(event.raw_payload)
            event.raw_payload = payload
            event.severity = "INFO"

        elif msg_type == "ATTITUDE":
            event.event_type = "ATTITUDE"
            event.attitude = {
                "roll": math.degrees(msg.roll),
                "pitch": math.degrees(msg.pitch),
                "yaw": math.degrees(msg.yaw),
            }
            event.severity = "INFO"

        elif msg_type == "GPS_RAW_INT":
            event.event_type = "GPS_QUALITY"
            event.gps_quality = {
                "fix_type": msg.fix_type,
                "satellites": msg.satellites_visible,
                "hdop": msg.eph / 100.0,
            }
            event.position = {
                "lat": msg.lat / 1e7,
                "lon": msg.lon / 1e7,
                "alt": msg.alt / 1000.0,
            }
            event.severity = "INFO"

        elif msg_type == "SYS_STATUS":
            event.event_type = "BATTERY"
            event.battery = {
                "voltage": msg.voltage_battery / 1000.0,
                "current": msg.current_battery / 100.0,
                "remaining": msg.battery_remaining,
            }
            event.severity = "INFO"

        elif msg_type == "VFR_HUD":
            event.event_type = "VFR_HUD"
            event.heading = msg.heading
            event.velocity = {
                "vx": msg.airspeed * math.cos(math.radians(msg.heading)),
                "vy": msg.airspeed * math.sin(math.radians(msg.heading)),
                "vz": -msg.climb,
            }
            # The HUD values exactly as the vehicle reports them (m, m/s, deg,
            # %), for operator display; the canonical velocity above is unchanged.
            raw_hud = {
                "groundspeed": msg.groundspeed,
                "airspeed": msg.airspeed,
                "alt": msg.alt,
                "climb": msg.climb,
                "heading": msg.heading,
                "throttle": msg.throttle,
            }
            if isinstance(event.raw_payload, dict):
                raw_hud.update(event.raw_payload)
            event.raw_payload = raw_hud
            event.severity = "INFO"

        elif msg_type == "COMMAND_ACK":
            event.event_type = "COMMAND_ACK"
            event.command = {
                "command": msg.command,
                "result": msg.result,
            }
            event.severity = "INFO"

        elif msg_type == "COMMAND_LONG":
            # Enables live R006/R008 coverage, same canonical shape the
            # scenarios produce (command.command).
            event.event_type = "COMMAND"
            event.command = {
                "command": msg.command,
                "target_system": msg.target_system,
                "target_component": msg.target_component,
                "confirmation": msg.confirmation,
                "param1": msg.param1,
                "param2": msg.param2,
                "param3": msg.param3,
                "param4": msg.param4,
                "param5": msg.param5,
                "param6": msg.param6,
                "param7": msg.param7,
            }
            if isinstance(event.raw_payload, dict):
                event.raw_payload.update(dict(event.command))
            else:
                event.raw_payload = dict(event.command)
            event.severity = "INFO"

        elif msg_type == "MISSION_CURRENT":
            event.event_type = "MISSION_STATE"
            event.mission_state = f"WP{msg.seq}"
            event.severity = "INFO"

        elif msg_type == "MISSION_ITEM_INT":
            # Enables live R013 planned-waypoint extraction.
            lat = msg.x / 1e7
            lon = msg.y / 1e7
            alt = float(msg.z)  # MISSION_ITEM_INT.z is already metres
            event.event_type = "MISSION_ITEM"
            event.position = {"lat": lat, "lon": lon, "alt": alt}
            mi_payload = {
                "waypoint_seq": msg.seq,
                "lat": lat,
                "lon": lon,
                "alt": alt,
                "command": msg.command,
            }
            if isinstance(event.raw_payload, dict):
                mi_payload.update(event.raw_payload)
            event.raw_payload = mi_payload
            event.severity = "INFO"

        elif msg_type == "SCALED_PRESSURE":
            # Baro context: no standalone canonical event exists in the
            # vocabulary, so consume the message and cache the genuine
            # barometric altitude; it is attached to the next
            # GLOBAL_POSITION_INT raw_payload so the canonical R009 GPS-vs-baro
            # sub-check can run on real pressure data.
            alt = self._baro_altitude_hpa(msg.press_abs)
            if alt is not None:
                self.last_baro_alt = alt
            return None

        elif msg_type == "HOME_POSITION":
            # Operator context (distance to home); no canonical event.
            self.home_position = {
                "lat": msg.latitude / 1e7,
                "lon": msg.longitude / 1e7,
                "alt": msg.altitude / 1000.0,
            }
            return None

        elif msg_type == "STATUSTEXT":
            event.event_type = "STATUSTEXT"   # canonical vocab token
            event.severity = "WARNING" if msg.severity >= 4 else "INFO"
            text = msg.text
            if isinstance(text, bytes):
                text = text.decode("utf-8", errors="ignore")
            st_payload = {"text": text.rstrip("\x00")}
            if isinstance(event.raw_payload, dict):
                st_payload.update(event.raw_payload)
            event.raw_payload = st_payload

        elif msg_type == "PARAM_VALUE":
            event.event_type = "PARAM_VALUE"
            name = msg.param_id
            if isinstance(name, bytes):
                name = name.decode("utf-8", errors="ignore")
            name = name.rstrip("\x00")
            pv_payload = {
                "param_name": name,        # canonical key used by R014
                "param_id": name,
                "param_value": msg.param_value,
            }
            if isinstance(event.raw_payload, dict):
                pv_payload.update(event.raw_payload)
            event.raw_payload = pv_payload
            event.severity = "INFO"

        return event

    @staticmethod
    def _baro_altitude_hpa(press_abs: float) -> Optional[float]:
        """Convert hPa absolute pressure to standard barometric altitude (m)."""
        if not press_abs or press_abs <= 0.0:
            return None
        return 44330.0 * (1.0 - (press_abs / 1013.25) ** (1.0 / 5.255))

    def _get_mode_string(self, custom_mode: int) -> str:
        """Convert custom mode number to string (ArduPilot mapping)."""
        modes = {
            0: "STABILIZE",
            1: "ACRO",
            2: "ALT_HOLD",
            3: "AUTO",
            4: "GUIDED",
            5: "LOITER",
            6: "RTL",
            7: "CIRCLE",
            9: "LAND",
            11: "DRIFT",
            13: "SPORT",
            14: "FLIP",
            15: "AUTOTUNE",
            16: "POSHOLD",
            17: "BRAKE",
            18: "THROW",
            19: "AVOID_ADSB",
            20: "GUIDED_NOGPS",
            21: "SMART_RTL",
            22: "FLOWHOLD",
            23: "FOLLOW",
            24: "ZIGZAG",
        }
        return modes.get(custom_mode, f"MODE_{custom_mode}")