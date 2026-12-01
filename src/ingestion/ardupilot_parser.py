"""
AERO-SHIELD ArduPilot DataFlash (BIN) Log Parser
Parses ArduPilot/DataFlash binary log files (.bin) into canonical UAVEvents.

The DataFlash format is FMT-message-driven: the log is a byte stream of
records, each starting with the two-byte sync marker ``0xA3 0x95`` followed
by a one-byte message type. Message layouts are described by earlier ``FMT``
records (message type 128) which publish name, format string and column names
for every other message type.

Design notes:
  * FMT records: ``Type(u8) Length(u8) Name(char[4]) Format(char[16])
    Columns(char[64])``. ``Length`` includes the 3-byte record header, so the
    payload is ``Length - 3`` bytes.
  * Type characters match the reference JSDataFlashParser (Williangalvani /
    ArduPilot UAVLogViewer): ``b/B/M`` int8/uint8, ``h/H`` int16/uint16,
    ``i/I`` int32/uint32, ``f`` float, ``d`` double, ``Q/q`` uint64/int64,
    ``c/C`` = int16/uint16 . 100, ``e/E`` = int32/uint32 . 100, ``L`` =
    int32 scaled 1e-7 (latitude/longitude), ``n/N/Z`` fixed char arrays,
    ``a`` = int16[32].
  * All multi-byte values are little-endian.
  * These DHS logs are old ArduCopter V3.2.x streams without FMTU unit
    records, so the per-type scaling (``c/C/e/E``/100, ``L``/1e7) is applied
    statically.
  * Timestamps: when a valid 3D GPS fix exists we derive an absolute Unix
    epoch from the GPS week + time-of-week fields (leap-second corrected) and
    align the flight's TimeMS boot clock to it. Without a fix we fall back to
    a deterministic monotonic timeline relative to the first TimeMS record.
"""

import logging
import math
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Tuple, Union

from src.models import UAVEvent

logger = logging.getLogger(__name__)

# DataFlash record header.
HEAD1 = 0xA3
HEAD2 = 0x95
FMT_TYPE = 128  # Message type id of FMT records themselves.

#: DataFlash type character -> (struct element format, size in bytes, scale).
FORMAT_CHARS: Dict[str, Tuple[str, int, float]] = {
    "a": ("h", 2, 1.0),  # int16[32] (read as 32 elements)
    "b": ("b", 1, 1.0),
    "B": ("B", 1, 1.0),
    "M": ("B", 1, 1.0),  # flight mode (uint8)
    "h": ("h", 2, 1.0),
    "H": ("H", 2, 1.0),
    "c": ("h", 2, 0.01),  # int16 / 100
    "C": ("H", 2, 0.01),  # uint16 / 100
    "i": ("i", 4, 1.0),
    "I": ("I", 4, 1.0),
    "e": ("i", 4, 0.01),  # int32 / 100
    "E": ("I", 4, 0.01),  # uint32 / 100
    "L": ("i", 4, 1e-7),  # int32 latitude/longitude
    "f": ("f", 4, 1.0),
    "d": ("d", 8, 1.0),
    "Q": ("Q", 8, 1.0),
    "q": ("q", 8, 1.0),
    "n": ("4s", 4, 1.0),  # char[4]
    "N": ("16s", 16, 1.0),  # char[16]
    "Z": ("64s", 64, 1.0),  # char[64]
}

#: Fixed-size element lengths for char buffers.
_STRING_SIZES = {"n": 4, "N": 16, "Z": 64}

#: ArduCopter flight mode number -> name (matches MAVLink custom mode enums).
MODE_NAMES: Dict[int, str] = {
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
    25: "SYSTEMID",
    26: "AUTOROTATE",
}

#: FMT record layout (uint8 Length): Type(u8), Length(u8), Name(char[4]),
#: Format(char[16]), Columns(char[64]). ``Length`` counts the whole record
#: including the 3-byte header, so the payload is ``Length - 3`` bytes.
_FMT_STRUCT = struct.Struct("<BB4s16s64s")

_GPS_EPOCH = 315964800  # GPS epoch (1980-01-06) in Unix seconds.


@dataclass
class DataFlashMessage:
    """A single decoded DataFlash record."""

    msg_type: str
    fields: Dict[str, Any]
    offset: int


@dataclass
class ParsedLog:
    """Result of parsing a DataFlash binary log."""

    path: str
    messages: List[DataFlashMessage] = field(default_factory=list)
    event_type_counts: Dict[str, int] = field(default_factory=dict)
    parameters: Dict[str, float] = field(default_factory=dict)
    firmware_version: Optional[str] = None
    frame: Optional[str] = None
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    events: List[UAVEvent] = field(default_factory=list)


class DataFlashFile:
    """Low-level decoder for ArduPilot DataFlash binary logs.

    Scans for the ``0xA3 0x95`` sync markers, builds the FMT type table from
    ``FMT`` records and decodes every message into :class:`DataFlashMessage`
    objects. Records whose message type has not (yet) been defined by an FMT
    record are skipped by rescanning for the next header. Unknown or corrupted
    bytes are also skipped, so a parse is always best-effort and bounded by the
    buffer length.
    """

    def __init__(self, data: Union[bytes, bytearray]):
        self._data = memoryview(data) if isinstance(data, bytearray) else data
        self._len = len(data)
        self._messages: List[DataFlashMessage] = []
        self._fmt: Dict[int, Dict[str, Any]] = {}
        # Pre-register FMT so its own records can be decoded.
        self._fmt[FMT_TYPE] = {
            "Name": "FMT",
            "Format": "BBnNZ",
            "Columns": ["Type", "Length", "Name", "Format", "Columns"],
        }

    @classmethod
    def from_path(cls, path: Union[str, Path]) -> "DataFlashFile":
        """Load a DataFlash binary log from disk."""
        with open(str(path), "rb") as handle:
            return cls(handle.read())

    def _parse_field(self, fmt_char: str, offset: int) -> Tuple[Any, int]:
        """Decode a single field at *offset*; returns (value, next_offset)."""
        if fmt_char == "a":
            vals = struct.unpack_from("<32h", self._data, offset)
            return list(vals), offset + 64
        if fmt_char in _STRING_SIZES:
            size = _STRING_SIZES[fmt_char]
            raw = bytes(self._data[offset:offset + size])
            value = raw.split(b"\x00", 1)[0].decode("ascii", "replace")
            return value, offset + size
        fmt, size, scale = FORMAT_CHARS[fmt_char]
        [value] = struct.unpack_from("<" + fmt, self._data, offset)
        return value * scale, offset + size

    def _parse_format(self, fmt_def: Dict[str, Any]) -> List[Tuple[str, int]]:
        """Return [(field, offset_within_payload)] for a FMT definition."""
        fmt_string = fmt_def["Format"]
        offset = 0
        parsed: List[Tuple[str, int]] = []
        for char in fmt_string:
            size = self._element_size(char)
            if size == 0:
                break
            parsed.append((char, offset))
            offset += size
        return parsed

    @staticmethod
    def _element_size(fmt_char: str) -> int:
        """Byte size of a single DataFlash element."""
        if fmt_char == "a":
            return 64
        if fmt_char in _STRING_SIZES:
            return _STRING_SIZES[fmt_char]
        entry = FORMAT_CHARS.get(fmt_char)
        return entry[1] if entry else 0

    def _parse_fields(self, fmt_def: Dict[str, Any], offset: int) -> Dict[str, Any]:
        """Decode the full payload of a message into a {column: value} dict."""
        fields: Dict[str, Any] = {}
        cursor = offset
        for index, char in enumerate(fmt_def["Format"]):
            value, cursor = self._parse_field(char, cursor)
            column = fmt_def["Columns"][index] if index < len(fmt_def["Columns"]) else f"F{index}"
            fields[column] = value
        return fields

    def _handle_fmt(self, offset: int) -> int:
        """Register a new FMT definition at *offset*; returns new cursor."""
        try:
            ttype, length, raw_name, raw_format, raw_columns = _FMT_STRUCT.unpack_from(self._data, offset)
        except struct.error:
            return offset
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", "replace")
        fmt_string = raw_format.split(b"\x00", 1)[0].decode("ascii", "replace")
        columns = [
            col for col in raw_columns.split(b"\x00", 1)[0].decode("ascii", "replace").split(",")
            if col
        ]
        self._fmt[ttype] = {
            "Name": name,
            "Format": fmt_string,
            "Columns": columns,
        }
        return offset + _FMT_STRUCT.size

    def parse(self) -> List[DataFlashMessage]:
        """Decode the entire buffer and return the ordered message list."""
        cursor = 0
        messages: List[DataFlashMessage] = []
        fmt_parse_cache: Dict[int, int] = {}

        while cursor < self._len - 2:
            # Scan for the sync marker.
            if self._data[cursor] != HEAD1 or self._data[cursor + 1] != HEAD2:
                cursor += 1
                continue
            cursor += 2
            msg_type = self._data[cursor]
            cursor += 1
            payload_start = cursor

            if msg_type == FMT_TYPE:
                cursor = self._handle_fmt(cursor)
                if cursor > self._len:
                    break
                continue

            fmt_def = self._fmt.get(msg_type)
            if fmt_def is None:
                # Type not defined yet; rescan from after the header.
                continue

            size = fmt_parse_cache.get(msg_type)
            if size is None:
                size = sum(self._element_size(char) for char in fmt_def["Format"])
                fmt_parse_cache[msg_type] = size

            if payload_start + size > self._len:
                break

            fields = self._parse_fields(fmt_def, payload_start)
            messages.append(DataFlashMessage(msg_type=fmt_def["Name"], fields=fields, offset=payload_start))
            cursor = payload_start + size

        self._messages = messages
        return messages


def _tai_leap_seconds(year: int, month: int) -> int:
    """TAI-UTC leap seconds for a given year/month (after 1996)."""
    yyyymm = year * 100 + month
    if yyyymm >= 201701:
        return 37
    if yyyymm >= 201507:
        return 36
    if yyyymm >= 201207:
        return 35
    if yyyymm >= 200901:
        return 34
    if yyyymm >= 200601:
        return 33
    if yyyymm >= 199901:
        return 32
    if yyyymm >= 199707:
        return 31
    if yyyymm >= 199601:
        return 30
    return 0


def _gps_week_to_unix(week: int, tow_ms: int, year: int, month: int) -> float:
    """Convert GPS week + time-of-week (ms) to Unix seconds (UTC)."""
    ms_per_week = 7 * 24 * 60 * 60 * 1000
    gps_seconds = week * 604800 + tow_ms / 1000.0
    leap = _tai_leap_seconds(year, month) - 19
    return _GPS_EPOCH + gps_seconds - leap


class ArduPilotLogParser:
    """Parses ArduPilot DataFlash binary logs into canonical UAVEvents.

    The parser runs in two passes over the decoded records: the first pass
    resolves the timeline base (absolute GPS epoch when a valid 3D fix exists,
    otherwise a monotonic TimeMS-relative timeline) and the second emits a
    :class:`UAVEvent` for every record. Message names map onto the CONTRACT
    event types (GPS_POSITION, ATTITUDE, HEARTBEAT for MODE records, COMMAND,
    PARAM_VALUE, ...) so the events feed the IDS engine directly.
    """

    def __init__(self, drone_id: str = "UAV-01", flight_id: str = "",
                 source: str = "DATAFLASH"):
        self.drone_id = drone_id
        self.flight_id = flight_id
        self.source = source
        self._parameters: Dict[str, float] = {}
        self._last_ms: Optional[float] = None

    # ----------------------------------------------------------------------
    # Public API
    # ----------------------------------------------------------------------

    def parse_to_events(self, path: Union[str, Path]) -> List[UAVEvent]:
        """Parse a DataFlash log file into a list of UAVEvents."""
        return self.parse_file(path).events

    def iter_events(self, path: Union[str, Path]) -> Generator[UAVEvent, None, None]:
        """Parse a DataFlash log file and yield UAVEvents lazily."""
        for event in self.parse_to_events(path):
            yield event

    def parse_file(self, path: Union[str, Path]) -> ParsedLog:
        """Parse a DataFlash log file into a :class:`ParsedLog` result."""
        path = Path(path)
        loader = DataFlashFile.from_path(path)
        messages = loader.parse()
        return self._build_result(str(path), messages)

    # ----------------------------------------------------------------------
    # Timeline resolution
    # ----------------------------------------------------------------------

    def _resolve_time_base(self, messages: List[DataFlashMessage]) -> Tuple[Optional[float], Optional[float]]:
        """Return (epoch_base, fix_time_ms) for the log.

        epoch_base is the Unix epoch (seconds) of the boot clock time 0.0,
        derived from the first GPS record with a valid 3D fix, or None when no
        usable fix exists (in which case a monotonic relative timeline is used).
        """
        for msg in messages:
            if msg.msg_type != "GPS":
                continue
            fields = msg.fields
            status = fields.get("Status", 0)
            week = fields.get("Week", 0)
            tow = fields.get("T", 0)
            if status < 3 or week <= 1000 or tow <= 0:
                continue
            # GPS week/TOW are in UTC-after-leap space; derive the wall time.
            year, month = _gps_week_to_calendar(week)
            epoch_seconds = _gps_week_to_unix(int(week), int(tow), year, month)
            # The GPS record's TimeMS is the boot clock; express epoch as time 0.
            boot_ms = fields.get("TimeMS", 0)
            epoch_base = epoch_seconds - boot_ms / 1000.0
            return epoch_base, float(boot_ms)
        return None, None

    def _timestamp(self, epoch_base: Optional[float], first_ms: Optional[float]) -> float:
        """Timeline timestamp for a record with the current boot clock value."""
        if epoch_base is not None and self._last_ms is not None:
            return epoch_base + self._last_ms / 1000.0
        if self._last_ms is not None and first_ms is not None:
            return (self._last_ms - first_ms) / 1000.0
        return 0.0

    # ----------------------------------------------------------------------
    # Record -> event conversion
    # ----------------------------------------------------------------------

    def _convert(self, msg: DataFlashMessage, timestamp: float) -> Optional[UAVEvent]:
        """Convert a decoded record to a canonical UAVEvent (or None)."""
        fields = msg.fields
        name = msg.msg_type
        event = UAVEvent(
            timestamp=timestamp,
            drone_id=self.drone_id,
            flight_id=self.flight_id,
            source=self.source,
            message_type=name,
            evidence_id=f"{Path(self.flight_id).stem if self.flight_id else 'log'}@{msg.offset}",
        )

        if name == "GPS":
            event.event_type = "GPS_POSITION"
            status = int(fields.get("Status", 0))
            nsats = int(fields.get("NSats", 0))
            hdop = fields.get("HDop", 99.9)
            lat = fields.get("Lat", 0.0)
            lng = fields.get("Lng", 0.0)
            relalt = fields.get("RelAlt", 0.0)
            event.gps_quality = {
                "fix_type": status,
                "satellites": nsats,
                "hdop": hdop,
            }
            event.position = {
                "lat": lat,
                "lon": lng,
                "alt": relalt,
            }
            speed = fields.get("Spd", 0.0)
            course = fields.get("GCrs", 0.0)
            vz = fields.get("VZ", 0.0)
            event.velocity = {
                "vx": speed * math.cos(math.radians(course)),
                "vy": speed * math.sin(math.radians(course)),
                "vz": vz,
            }
            event.heading = course if course else None

        elif name == "ATT":
            event.event_type = "ATTITUDE"
            roll = math.radians(fields.get("Roll", 0.0))
            pitch = math.radians(fields.get("Pitch", 0.0))
            yaw = math.radians(fields.get("Yaw", 0.0))
            event.attitude = {"roll": roll, "pitch": pitch, "yaw": yaw}
            event.raw_payload = {
                "des_roll": fields.get("DesRoll", 0.0),
                "des_pitch": fields.get("DesPitch", 0.0),
                "des_yaw": fields.get("DesYaw", 0.0),
                "err_rp": fields.get("ErrRP", 0.0),
                "err_yaw": fields.get("ErrYaw", 0.0),
            }

        elif name == "MODE":
            event.event_type = "HEARTBEAT"
            mode_num = int(fields.get("Mode", 0))
            event.flight_mode = MODE_NAMES.get(mode_num, f"MODE_{mode_num}")
            event.armed = float(fields.get("ThrCrs", 0.0)) > 0.0
            event.raw_payload = {"mode": mode_num, "throttle_cruise": fields.get("ThrCrs", 0.0)}

        elif name == "CMD":
            event.event_type = "COMMAND"
            event.command = {
                "number": fields.get("CNum", 0),
                "command": fields.get("CId", 0),
                "params": [
                    fields.get("Prm1", 0.0),
                    fields.get("Prm2", 0.0),
                    fields.get("Prm3", 0.0),
                    fields.get("Prm4", 0.0),
                ],
                "lat": fields.get("Lat", 0.0),
                "lng": fields.get("Lng", 0.0),
                "alt": fields.get("Alt", 0.0),
            }

        elif name == "PARM":
            event.event_type = "PARAM_VALUE"
            pname = fields.get("Name", "")
            pvalue = fields.get("Value", 0.0)
            self._parameters[pname] = pvalue
            event.raw_payload = {"param_name": pname, "param_value": pvalue}
            event.configuration = {"name": pname, "value": pvalue}

        elif name == "MSG":
            event.event_type = "STATUSTEXT"
            event.raw_payload = {"message": fields.get("Message", "")}

        elif name == "ERR":
            event.event_type = "ERROR"
            event.raw_payload = {
                "subsystem": fields.get("Subsys", 0),
                "code": fields.get("ECode", 0),
            }

        elif name == "IMU":
            event.event_type = "IMU_DATA"
            event.raw_payload = {
                "gyr_x": fields.get("GyrX", 0.0),
                "gyr_y": fields.get("GyrY", 0.0),
                "gyr_z": fields.get("GyrZ", 0.0),
                "acc_x": fields.get("AccX", 0.0),
                "acc_y": fields.get("AccY", 0.0),
                "acc_z": fields.get("AccZ", 0.0),
            }

        elif name == "BARO":
            event.event_type = "BAROMETER"
            event.raw_payload = {
                "alt": fields.get("Alt", 0.0),
                "press": fields.get("Press", 0.0),
                "temp": fields.get("Temp", 0.0),
                "climb_rate": fields.get("CRt", 0.0),
            }

        elif name == "MAG":
            event.event_type = "MAGNETOMETER"
            event.raw_payload = {
                "mag_x": fields.get("MagX", 0.0),
                "mag_y": fields.get("MagY", 0.0),
                "mag_z": fields.get("MagZ", 0.0),
            }

        elif name == "RCIN":
            event.event_type = "RC_INPUT"
            event.raw_payload = {"channels": [fields.get(f"C{i}", 0) for i in range(1, 15)]}

        elif name == "RCOU":
            event.event_type = "MOTOR_OUTPUT"
            event.raw_payload = {"channels": [fields.get(f"Chan{i}", 0) for i in range(1, 9)]}

        elif name == "CURR":
            event.event_type = "BATTERY"
            event.battery = {
                "voltage": fields.get("Volt", 0.0),
                "current": fields.get("Curr", 0.0),
            }
            event.raw_payload = {
                "thr_out": fields.get("ThrOut", 0.0),
                "thr_int": fields.get("ThrInt", 0.0),
                "vcc": fields.get("Vcc", 0.0),
                "currtot": fields.get("CurrTot", 0.0),
            }

        elif name == "POWR":
            event.event_type = "POWER_STATUS"
            event.battery = {"voltage": fields.get("Vcc", 0.0)}
            event.raw_payload = {
                "vcc": fields.get("Vcc", 0.0),
                "vservo": fields.get("VServo", 0.0),
                "flags": fields.get("Flags", 0),
            }

        elif name == "CAM":
            event.event_type = "CAMERA"
            event.raw_payload = {
                "gpstime": fields.get("GPSTime", 0),
                "gpsweek": fields.get("GPSWeek", 0),
                "lat": fields.get("Lat", 0.0),
                "lng": fields.get("Lng", 0.0),
                "alt": fields.get("Alt", 0.0),
                "relalt": fields.get("RelAlt", 0.0),
                "roll": fields.get("Roll", 0.0),
                "pitch": fields.get("Pitch", 0.0),
                "yaw": fields.get("Yaw", 0.0),
            }

        else:
            event.event_type = "LOG_DATA"
            event.raw_payload = dict(fields)

        return event

    # ----------------------------------------------------------------------
    # Result assembly
    # ----------------------------------------------------------------------

    def _build_result(self, path: str, messages: List[DataFlashMessage]) -> ParsedLog:
        """Assemble a ParsedLog including a fully-timelined event stream."""
        epoch_base, _ = self._resolve_time_base(messages)
        first_ms: Optional[float] = None
        self._last_ms = None
        self._parameters = {}

        events: List[UAVEvent] = []
        counts: Dict[str, int] = {}
        timestamps: List[float] = []

        for msg in messages:
            t_ms = msg.fields.get("TimeMS")
            if t_ms is not None:
                t_ms = float(t_ms)
            if t_ms is None and self._last_ms is not None:
                t_ms = self._last_ms
            if t_ms is not None:
                self._last_ms = t_ms
                if first_ms is None:
                    first_ms = t_ms
            timestamp = self._timestamp(epoch_base, first_ms)
            timestamps.append(timestamp)

            event = self._convert(msg, timestamp)
            if event is None:
                continue
            counts[event.event_type] = counts.get(event.event_type, 0) + 1
            events.append(event)

        firmware_version = None
        frame = None
        for msg in messages:
            if msg.msg_type != "MSG":
                continue
            text = msg.fields.get("Message", "")
            if text.startswith("Ardu") and firmware_version is None:
                firmware_version = text
            elif text.startswith("Frame:") and frame is None:
                frame = text.split(":", 1)[1].strip()

        return ParsedLog(
            path=path,
            messages=messages,
            event_type_counts=counts,
            parameters=dict(self._parameters),
            firmware_version=firmware_version,
            frame=frame,
            start_time=timestamps[0] if timestamps else None,
            end_time=timestamps[-1] if timestamps else None,
            events=events,
        )


def _gps_week_to_calendar(week: int) -> Tuple[int, int]:
    """Approximate calendar date of the first second of a GPS week."""
    week_ms = float(int(week)) * 604800000.0
    # GPS epoch is 1980-01-06 00:00:00 UTC.
    days = int((_GPS_EPOCH + week_ms / 1000.0) // 86400)
    # Civil-from-days algorithm (Howard Hinnant).
    days += 719468
    era = days // 146097
    doe = days - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    year = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + (3 if mp < 10 else -9)
    year += 1 if month <= 2 else 0
    return year, month


def parse_dataflash_log(path: Union[str, Path]) -> ParsedLog:
    """Convenience wrapper that parses a DataFlash log via default settings."""
    return ArduPilotLogParser().parse_file(path)