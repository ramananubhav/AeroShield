"""MAVLink fan-out for the AERO-SHIELD portable SITL stack.

Canonical topology::

    ArduCopter SITL <-(tcp 5760)-> mavlink_router <-(udp)-> Mission Planner (Windows :14551)
                                                  --(udp)-> AERO-SHIELD IDS (:14552)

ArduPilot SITL exposes SERIAL0 as a single-client TCP endpoint, so only one
process can hold the vehicle link. That process is this router, and it also
negotiates the vehicle's telemetry stream rates, because ArduPilot delivers
only HEARTBEAT on a link whose streams were never requested. Every consumer
therefore receives the same full-rate vehicle MAVLink over UDP.

Direction rules:
  * vehicle -> every fan-out destination (GCS, IDS, optional LOCAL).
  * GCS/LOCAL -> vehicle: replies arriving on a destination's socket (Mission
    Planner answers the address it hears telemetry from) and datagrams sent to
    the GCS input port are forwarded to the vehicle only, so the GCS can arm,
    change mode, read and write parameters over the same path.
  * IDS is a passive monitor of the vehicle downlink: anything it sends is
    discarded, and GCS uplink traffic (sysid 255) is not mirrored to it.

Configuration (all optional, via environment variables):
  AERO_MAVLINK_SOURCE      vehicle link, default ``tcp:127.0.0.1:5760``
  AERO_ROUTER_GCS_IN       UDP input forwarded to the vehicle, default
                           ``0.0.0.0:14551`` (empty disables it)
  AERO_ROUTER_SRC_IN       extra UDP input forwarded to the vehicle, default
                           off (e.g. ``127.0.0.1:14550``)
  AERO_ROUTER_GCS_OUT      GCS destination, default ``<windows-host>:14551``
  AERO_GCS_HOST / AERO_GCS_PORT  alternative way to set the GCS destination
  AERO_ROUTER_GCS_LOCAL    extra local GCS destination, default off. Set to e.g.
                           ``127.0.0.1:14553`` so a tool inside WSL can listen
                           there, receive telemetry and command the vehicle.
  AERO_ROUTER_IDS_OUT      IDS destination, default ``127.0.0.1:14552``
  AERO_ROUTER_SYSID        vehicle system id override, default auto-detected
"""
import io
import os
import socket
import selectors
import subprocess
import sys
import time

from pymavlink.dialects.v20 import ardupilotmega as mavlink_apm
from pymavlink.dialects.v20 import common as mavlink_common

#: Telemetry requested from the vehicle on behalf of every downstream consumer.
STREAM_INTERVALS_US = {
    "GLOBAL_POSITION_INT": 200_000,
    "GPS_RAW_INT": 200_000,
    "VFR_HUD": 200_000,
    "ATTITUDE": 200_000,
    "SYS_STATUS": 500_000,
    "MISSION_CURRENT": 1_000_000,
    "HOME_POSITION": 5_000_000,
}

ROUTER_SYSID = 255
ROUTER_COMPID = 190
STATS_INTERVAL_S = 30.0
#: Stream requests are repeated at this period until the vehicle is seen
#: streaming GLOBAL_POSITION_INT (a request sent while SITL is still booting
#: is silently lost).
STREAM_RETRY_S = 5.0
RECONNECT_DELAY_S = 2.0
RECV_SIZE = 8192


def log(message):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), message), flush=True)


def detect_windows_host():
    """Best-effort Windows host address for a WSL guest.

    Uses the default-route gateway, which is how WSL (NAT mode) reaches the
    Windows host. Returns ``None`` when it cannot be determined so the caller
    can fall back.
    """
    try:
        out = subprocess.run(["ip", "route", "show", "default"],
                             capture_output=True, text=True, timeout=5)
        for line in out.stdout.splitlines():
            parts = line.split()
            if "default" in parts and "via" in parts:
                idx = parts.index("via")
                if idx + 1 < len(parts):
                    return parts[idx + 1]
    except Exception:
        pass
    return None


def parse_endpoint(text, default_host):
    """Split ``host:port`` (port may be omitted) into a tuple."""
    if not text:
        return None
    if ":" in text:
        host, _, port = text.rpartition(":")
        return (host or default_host, int(port))
    return (text, None)


def connect_vehicle(host, port):
    """Connect to the vehicle TCP port, retrying until it is available."""
    while True:
        try:
            vehicle = socket.create_connection((host, port), timeout=5)
            vehicle.setblocking(False)
            return vehicle
        except OSError as exc:
            log("  vehicle link   : %s:%d unavailable (%s); retrying in %.0fs"
                % (host, port, exc, RECONNECT_DELAY_S))
            time.sleep(RECONNECT_DELAY_S)


def main():
    source = os.environ.get("AERO_MAVLINK_SOURCE", "tcp:127.0.0.1:5760")
    gcs_in = os.environ.get("AERO_ROUTER_GCS_IN", "0.0.0.0:14551")
    src_in = os.environ.get("AERO_ROUTER_SRC_IN", "")

    gcs_out_text = os.environ.get("AERO_ROUTER_GCS_OUT")
    gcs_host = os.environ.get("AERO_GCS_HOST")
    gcs_port = int(os.environ.get("AERO_GCS_PORT", "14551"))
    if gcs_out_text:
        parsed = parse_endpoint(gcs_out_text, gcs_host or "127.0.0.1")
        gcs_host, parsed_port = parsed
        if parsed_port:
            gcs_port = parsed_port
    if not gcs_host:
        gcs_host = detect_windows_host() or "127.0.0.1"

    ids_out_text = os.environ.get("AERO_ROUTER_IDS_OUT", "127.0.0.1:14552")
    ids_host, ids_port = parse_endpoint(ids_out_text, "127.0.0.1")

    sysid_override = os.environ.get("AERO_ROUTER_SYSID")
    gcs_local_text = os.environ.get("AERO_ROUTER_GCS_LOCAL", "")
    targets = [("GCS", (gcs_host, gcs_port)), ("IDS", (ids_host, ids_port))]
    if gcs_local_text:
        lh, lp = parse_endpoint(gcs_local_text, "127.0.0.1")
        targets.append(("LOCAL", (lh, lp)))

    log("MAVLink router starting")
    log("  vehicle source : %s" % source)
    for name, addr in targets:
        log("  fan-out        : %-5s -> %s:%d%s" % (
            name, addr[0], addr[1],
            " (downlink only)" if name == "IDS" else " (bidirectional)"))
    if gcs_host == "127.0.0.1":
        log("  NOTE: GCS host defaulted to 127.0.0.1; set AERO_GCS_HOST to the")
        log("        Windows host address if Mission Planner is on another host.")

    # ------------------------------------------------------------------
    # Vehicle link (TCP client; SITL serial0 accepts exactly one client)
    # ------------------------------------------------------------------
    _, _, endpoint = source.partition(":")
    vhost, _, vport = endpoint.rpartition(":")
    vhost = vhost or "127.0.0.1"
    vport = int(vport)
    vehicle = connect_vehicle(vhost, vport)
    log("  vehicle link   : connected")

    tx_sink = io.BytesIO()
    tx = mavlink_common.MAVLink(tx_sink, srcSystem=ROUTER_SYSID, srcComponent=ROUTER_COMPID)
    rx = mavlink_apm.MAVLink(None, srcSystem=0, srcComponent=0)
    rx.robust_parsing = True

    vehicle_sysid = int(sysid_override) if sysid_override else None
    heartbeat_seen = False
    telemetry_confirmed = False
    next_stream_request = 0.0

    def request_streams():
        """Ask the vehicle for the telemetry streams (idempotent)."""
        target = vehicle_sysid or 1
        try:
            tx_sink.truncate(0)
            tx_sink.seek(0)
            for name, interval_us in STREAM_INTERVALS_US.items():
                tx.command_long_send(
                    target, 1,
                    mavlink_common.MAV_CMD_SET_MESSAGE_INTERVAL,
                    0, getattr(mavlink_common, "MAVLINK_MSG_ID_" + name),
                    interval_us, 0, 0, 0, 0, 0)
            vehicle.sendall(tx_sink.getvalue())
            log("  streams        : requested telemetry from system %d (%s)"
                % (target, ", ".join(sorted(STREAM_INTERVALS_US))))
        except Exception as exc:
            log("  streams        : request failed (%s)" % exc)

    # ------------------------------------------------------------------
    # UDP sockets
    # ------------------------------------------------------------------
    selector = selectors.DefaultSelector()
    send_socks = {}

    def register_udp(text, label):
        if not text:
            return None
        host, port = parse_endpoint(text, "0.0.0.0")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.setblocking(False)
        selector.register(sock, selectors.EVENT_READ, ("uplink", label))
        log("  listening      : udp %s:%d (%s -> vehicle)" % (host, port, label))
        return sock

    register_udp(gcs_in, "gcs-in")
    register_udp(src_in, "source-in")
    selector.register(vehicle, selectors.EVENT_READ, ("vehicle", "vehicle"))

    for name, addr in targets:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(addr)
        sock.setblocking(False)
        send_socks[name] = sock
        # Replies come back to this socket's ephemeral port: GCS/LOCAL replies
        # go to the vehicle, IDS output is read and discarded.
        kind = "discard" if name == "IDS" else "uplink"
        selector.register(sock, selectors.EVENT_READ, (kind, name))

    stats = {"in": 0, "out": 0, "err": 0, "vehicle_in": 0, "uplink": 0,
             "discarded": 0}
    last_report = time.time()

    try:
        while True:
            for key, _ in selector.select(timeout=0.2):
                kind, label = key.data
                try:
                    if kind == "vehicle":
                        data = vehicle.recv(RECV_SIZE)
                        if not data:
                            raise ConnectionResetError("vehicle closed the link")
                        stats["vehicle_in"] += 1
                        stats["in"] += len(data)
                        if not telemetry_confirmed:
                            try:
                                for message in rx.parse_buffer(data) or []:
                                    mtype = message.get_type()
                                    if mtype == "HEARTBEAT" and not heartbeat_seen:
                                        heartbeat_seen = True
                                        if vehicle_sysid is None:
                                            vehicle_sysid = message.get_srcSystem()
                                    elif (mtype == "GLOBAL_POSITION_INT" and heartbeat_seen
                                          and message.get_srcSystem() == (vehicle_sysid or 1)):
                                        telemetry_confirmed = True
                                        log("  streams        : vehicle telemetry confirmed")
                                        break
                            except Exception:
                                pass
                        for sock in send_socks.values():
                            try:
                                sock.send(data)
                                stats["out"] += 1
                            except OSError:
                                # e.g. ICMP port-unreachable while a GCS is
                                # not listening; telemetry to others continues.
                                stats["err"] += 1
                    elif kind == "discard":
                        try:
                            key.fileobj.recv(RECV_SIZE)
                            stats["discarded"] += 1
                        except OSError:
                            pass
                    else:
                        try:
                            data = key.fileobj.recv(RECV_SIZE)
                        except OSError:
                            # Connected UDP sockets surface ICMP errors here.
                            stats["err"] += 1
                            continue
                        stats["uplink"] += 1
                        vehicle.sendall(data)
                except (ConnectionResetError, BrokenPipeError) as exc:
                    log("vehicle link lost (%s); reconnecting" % exc)
                    try:
                        selector.unregister(vehicle)
                    except Exception:
                        pass
                    vehicle.close()
                    time.sleep(RECONNECT_DELAY_S)
                    vehicle = connect_vehicle(vhost, vport)
                    log("  vehicle link   : reconnected")
                    heartbeat_seen = False
                    telemetry_confirmed = False
                    next_stream_request = 0.0
                    rx = mavlink_apm.MAVLink(None, srcSystem=0, srcComponent=0)
                    rx.robust_parsing = True
                    selector.register(vehicle, selectors.EVENT_READ, ("vehicle", "vehicle"))
                    break
                except Exception as exc:
                    stats["err"] += 1
                    log("error: %s" % exc)

            now = time.time()
            # One request per vehicle connection (even if another client already
            # set up telemetry), repeated until position telemetry is seen.
            if (heartbeat_seen and (next_stream_request == 0.0 or not telemetry_confirmed)
                    and now >= next_stream_request):
                next_stream_request = now + STREAM_RETRY_S
                request_streams()

            if now - last_report >= STATS_INTERVAL_S:
                last_report = now
                log("stats: vehicle_frames=%d fanout_packets=%d uplink_packets=%d "
                    "ids_discarded=%d bytes_in=%d errors=%d"
                    % (stats["vehicle_in"], stats["out"], stats["uplink"],
                       stats["discarded"], stats["in"], stats["err"]))
    except KeyboardInterrupt:
        log("router stopped")
    finally:
        selector.close()
        for sock in send_socks.values():
            sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
