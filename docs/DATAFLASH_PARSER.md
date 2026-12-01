# ArduPilot DataFlash (.bin) Log Parser

`src/ingestion/ardupilot_parser.py` — turns ArduPilot **DataFlash binary logs**
(`.bin`, the flight controller's onboard flash log) into the canonical
`UAVEvent` stream that the IDS engine consumes.

## 1. Why this exists

The DHS forensic dataset is ArduPilot drone logs
(`data/raw/ArduPilot_Drone/df058_ArduPilot_Drone/Mission_Planner_Logs/`,
ArduCopter V3.2 / V3.2.1, QUAD). `pymavlink`/`LogReplayer` only handle MAVLink
`.tlog` files, so we needed a native DataFlash decoder. The decoder is a port
of the ArduPilot **UAVLogViewer JSDataFlashParser** reference logic.

## 2. The binary format (as implemented)

- Each record: sync bytes `0xA3 0x95`, then **1 byte message type**, then the
  payload.
- **FMT records** (type 128) define every other message's layout:
  `Type(u8), Length(u8), Name(char[4]), Format(char[16]), Columns(char[64])`.
  `Length` counts the **whole record incl. the 3-byte header**; the payload is
  `Length - 3` bytes.
- Type characters (all little-endian):
  `b/B/M` int8/uint8 · `h/H` int16/uint16 · `i/I` int32/uint32 ·
  `f` float32 · `d` float64 · `Q/q` uint64/int64 · `c/C` int16/uint16 **÷100** ·
  `e/E` int32/uint32 **÷100** · `L` int32 **÷1e7** (lat/lng) ·
  `n/N/Z` char[4]/[16]/[64] · `a` int16[32].
- Corruption handling: undeclared types are skipped by rescanning for the next
  marker; garbage bytes are skipped too; a truncated tail is tolerated
  (best-effort, bounded by buffer length).

## 3. Classes / API

### `DataFlashFile`
Low-level decoder.
```python
from src.ingestion import DataFlashFile
msgs = DataFlashFile.from_path("log.bin").parse()
# msgs: List[DataFlashMessage(msg_type, fields: dict, offset: int)]
```

### `ArduPilotLogParser`
Record → canonical event conversion.
```python
from src.ingestion import ArduPilotLogParser

parser = ArduPilotLogParser(drone_id="UAV-01", flight_id="fight_001", source="DATAFLASH")
parsed = parser.parse_file("log.bin")      # ParsedLog
events = parser.parse_to_events("log.bin") # List[UAVEvent]
for ev in parser.iter_events("log.bin"):   # generator
    ...
```

### `ParsedLog`
`path`, `messages`, `event_type_counts`, `parameters` (name → value dict,
feeds future R014), `firmware_version`, `frame`, `start_time`, `end_time`,
`events`.

### Convenience
```python
from src.ingestion import parse_dataflash_log
parsed = parse_dataflash_log("log.bin")
```

## 4. Message → UAVEvent mapping

DataFlash message names are mapped to CONTRACT event types:

| DataFlash msg | event_type | Notes |
|---------------|------------|-------|
| GPS | `GPS_POSITION` | position, velocity (from Spd/GCrs/VZ), heading, `gps_quality` (fix_type/satellites/hdop) |
| ATT | `ATTITUDE` | attitude in **radians** (source is degrees×100) + raw DesRoll/DesPitch/DesYaw |
| MODE | `HEARTBEAT` | `flight_mode` string (ArduCopter mode map); `armed` heuristic from ThrCrs>0 |
| CMD | `COMMAND` | `command` dict {number, id, params[4], lat, lng, alt} |
| PARM | `PARAM_VALUE` | `raw_payload {param_name, param_value}` + accumulated `parameters` |
| MSG | `STATUSTEXT` | firmware/frame also parsed into `ParsedLog` |
| ERR | `ERROR` | subsystem + code |
| IMU | `IMU_DATA` | gyro/accel raw |
| BARO | `BAROMETER` | alt/press/temp/climb |
| MAG | `MAGNETOMETER` | raw |
| RCIN | `RC_INPUT` | channels[1..14] |
| RCOU | `MOTOR_OUTPUT` | channels[1..8] |
| CURR | `BATTERY` | voltage/current (+ vcc, currtot raw) |
| POWR | `POWER_STATUS` | vcc/vservo/flags + battery voltage |
| CAM | `CAMERA` | raw |
| other (CTUN, NTUN, OF, PM, EV, D32, ...) | `LOG_DATA` | `raw_payload` = all fields |

## 5. Timestamps

- If the log contains a **3D GPS fix** (`Status>=3`, `Week>1000`, `TOW>0`):
  derive an **absolute Unix epoch** from GPS week + time-of-week, corrected for
  GPS leap seconds (TAI-UTC − 19), then anchor the boot clock `TimeMS` to it.
  → GPS records carry exact wall-clock; other records are boot-clock-aligned.
- Otherwise (e.g. bench logs with no fix): **monotonic relative timeline**
  starting at 0.0 at the first TimeMS record.
- Records without a `TimeMS` field reuse the most recent TimeMS.
- `evidence_id = "<flight_id stem>@<file_offset of payload>"`.

Decisions confirmed with the project owner: **attitude in radians** (match
MAVLink path), **absolute GPS epoch when a fix exists**, **in-memory output
only** (no auto-export).

## 6. Validation (how we know it’s correct)

`tests/test_ardupilot_parser.py` (9 tests):

1. **Synthetic buffer** — hand-built `.bin` with FMT+GPS+MODE+CMD+PARM:
   scaling (`c`, `L`), undeclared-type skip, garbage resync, truncated tail,
   exact GPS wall-clock decode, event-type mapping.
2. **Bench fixture** `3 12-31-1969 17-00.bin` — per-type message counts equal
   Mission Planner's `.log` sidecar; firmware `ArduCopter V3.2 (c8e0f3e1)`;
   frame QUAD; first mode STABILIZE; 306 unique parameters; monotonic timeline.
3. **Real flight** `2018-06-05 16-58-30.bin` — FMT table and per-type counts
   match the sidecar exactly (**3931/3931 rows, zero diffs**); first 3D-fix
   position equals sidecar `(39.9197446, -105.112762)`; wall-clock =
   `2018-06-03T00:02:59.258Z`.

## 7. Limitations / notes

- Old logs (V3.2) have no `FMTU` unit/instance records; scaling is applied
  statically, matching Mission Planner's display.
- Multi-instance messages (newer firmware `#` units) are not distinguished.
- `armed` is inferred from `ThrCrs > 0` (no explicit armed flag in MODE).
- Binary µ-sync marker `0xA3 0x95` could in theory appear inside a 64-byte
  string field; identical limitation as the reference parser; not seen in the
  DHS corpus.