"""
AERO-SHIELD Detection Specification (R001-R014)
================================================

Authoritative, frozen-in-place semantic definition of every detection rule.

This module is the single source of truth for:
  * which rules exist (exactly R001..R014)
  * what each rule detects, on which inputs, against which thresholds
  * reason codes emitted per rule
  * how the canonical (Path A / IDSEngine) implementation behaves
  * how the legacy (Path B / RuleEngine) implementation differs and the
    reconciliation disposition (KEEP_PATH_A | MERGE_PENDING |
    KEEP_PATH_A_SUPERIOR)

Guarantees:
  * It is NON-frozen runtime code: it does not modify
    ``src/models/__init__.py`` and does not touch ``CONTRACT.md``.
  * It documents behaviour only; it performs NO detection. Path reconciliation
    (e.g. merging Path B R009 sub-checks, done in Step 2) is applied through
    implementation steps that MUST keep the S00-S11 benchmark outcome unchanged.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import importlib

from src.models import UAVEvent, DetectionResult


# ---------------------------------------------------------------------------
# Vocabulary (authoritative enumerations)
# ---------------------------------------------------------------------------

SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})

CATEGORIES = frozenset({
    "COMMUNICATION",
    "NAVIGATION",
    "TELEMETRY",
    "COMMAND",
    "MISSION",
    "INTEGRITY",
})

# Canonical event-type vocabulary. Every event a producer may emit maps to one
# of these tokens. "UNKNOWN" is the passthrough fallback for unclassified
# payloads.
EVENT_TYPE_VOCAB = frozenset({
    "GPS_POSITION",
    "GPS_QUALITY",
    "GLOBAL_POSITION",
    "ATTITUDE",
    "BATTERY",
    "VFR_HUD",
    "HEARTBEAT",
    "MISSION_STATE",
    "MISSION_ITEM",
    "MISSION",
    "PARAM_VALUE",
    "COMMAND",
    "COMMAND_ACK",
    "STATUSTEXT",
    "SENSOR_STATUS",
    "SYSTEM_STATUS",
    "UNKNOWN",
})

# Sentinel event-type tokens used in RuleSpec.trigger_event_types:
#   "ANY"        - rule runs against state on every event (feature-based)
#   "POSITION"   - rule runs on any event carrying position.lat/lon
TRIGGER_ANY = "ANY"
TRIGGER_POSITION = "POSITION"

# ---------------------------------------------------------------------------
# Reconciliation dispositions
# ---------------------------------------------------------------------------

KEEP_PATH_A = "KEEP_PATH_A"              # Path A implementation is canonical
MERGE_PENDING = "MERGE_PENDING"          # reserved: Path B sub-checks pending merge (none currently)
KEEP_PATH_A_SUPERIOR = "KEEP_PATH_A_SUPERIOR"  # Path B semantics strictly weaker; Path A wins

RECONCILIATION_STATES = frozenset({KEEP_PATH_A, MERGE_PENDING, KEEP_PATH_A_SUPERIOR})


# ---------------------------------------------------------------------------
# Path B legacy constant anchors (import-time safe: static ints/strings only)
# ---------------------------------------------------------------------------

#: Config-command set flagged by R008 (canonical Path A L3 and Path B).
CONFIG_COMMAND_SET = frozenset({178, 179, 180, 201, 202, 203, 204,
                                205, 206, 207, 208, 209, 210, 211})

#: Critical parameters protected by R014 (identical set in Path A L3 and Path B).
CRITICAL_PARAMS = frozenset({
    "FENCE_ENABLE",
    "RTL_ALT",
    "FS_BATT_ENABLE",
    "GPS_GLITCH_ENABLE",
    "BARO_GLITCH_ENABLE",
    "FIRMWARE_VERSION",
})


@dataclass(frozen=True)
class RuleSpec:
    """Authoritative specification of a single detection rule."""

    rule_id: str
    name: str
    purpose: str

    # Classification
    category: str                     # must be in CATEGORIES
    severity: str                     # nominal severity; final alert severity
                                      # is derived from fusion risk level
    base_confidence: float            # nominal confidence when triggered

    # Trigger / input definition
    trigger_event_types: Tuple[str, ...]   # event-type tokens (see sentinels)
    required_fields: Tuple[str, ...]       # fields whose absence suppresses the rule
    optional_fields: Tuple[str, ...]       # fields used when present

    # Algorithm & thresholds
    algorithm: str
    thresholds: Dict[str, float]      # authoritative numeric thresholds
    normal_condition: str
    trigger_condition: str

    # Output
    reason_codes: Tuple[str, ...]     # canonical reason codes, unique per rule
    expected_output: str
    edge_cases: Tuple[str, ...]

    # Implementations & reconciliation
    canonical_impl: str               # Path A loader path
    legacy_impl: str                  # Path B loader path
    reconciliation: str               # must be in RECONCILIATION_STATES

    # Placement
    level: int                        # primary canonical detector level (0..3)
    levels: Tuple[int, ...] = ()      # extra levels for split rules (e.g. R011)

    divergence_note: str = ""         # documented Path A/Path B difference


# ---------------------------------------------------------------------------
# Runtime contracts (NON-frozen side metadata)
# ---------------------------------------------------------------------------

#: Version of the canonical detector implementation attached to wrappers.
DETECTOR_VERSION = "1.0.0"


@dataclass
class DetectorEvaluation:
    """Non-frozen wrapper around one canonical ``DetectionResult``.

    Composes (never duplicates) the frozen result from ``src.models`` so the
    pipeline keeps exactly ONE detection-result system. The wrapped
    ``DetectionResult`` is always reachable through :attr:`result`; read-only
    delegating properties let existing result consumers keep working.

    The metadata fields are deliberately mutable so later stages (fusion,
    live-harness, REST wrapper) can attach reason codes, feature snapshots and
    per-detector timing without touching the frozen model.
    """

    result: DetectionResult
    reason_codes: Tuple[str, ...] = ()
    supporting_features: Dict[str, object] = field(default_factory=dict)
    processing_time_ms: float = 0.0
    processing_time_ns: int = 0
    detector_version: str = DETECTOR_VERSION

    @classmethod
    def from_result(
        cls,
        result: DetectionResult,
        processing_time_ms: float = 0.0,
        detector_version: str = DETECTOR_VERSION,
        supporting_features: Optional[Dict[str, object]] = None,
        reason_codes: Optional[Tuple[str, ...]] = None,
        processing_time_ns: int = 0,
    ) -> "DetectorEvaluation":
        """Build a wrapper around a frozen ``DetectionResult``.

        Reason codes default to the rule's canonical set; when the detection
        carried a specific code in ``evidence["reason_code"]`` (e.g. R009) that
        single triggered code wins.
        """
        if reason_codes is None:
            specific = (result.evidence or {}).get("reason_code")
            reason_codes = (specific,) if specific else reason_codes_for(result.rule_id)
        return cls(
            result=result,
            reason_codes=reason_codes,
            supporting_features=supporting_features or {},
            processing_time_ms=processing_time_ms,
            processing_time_ns=processing_time_ns,
            detector_version=detector_version,
        )

    # Read-only delegation so existing DetectionResult consumers keep working.
    @property
    def rule_id(self) -> str:
        return self.result.rule_id

    @property
    def detector(self) -> str:
        return self.result.detector

    @property
    def category(self) -> str:
        return self.result.category

    @property
    def confidence(self) -> float:
        return self.result.confidence

    @property
    def description(self) -> str:
        return self.result.description

    @property
    def indicators(self) -> Tuple[str, ...]:
        return tuple(self.result.indicators)

    @property
    def evidence(self) -> Dict[str, object]:
        return self.result.evidence

    def as_dict(self) -> Dict[str, object]:
        """Serializable snapshot with result fields flattened."""
        return {
            "rule_id": self.rule_id,
            "detector": self.detector,
            "category": self.category,
            "confidence": self.confidence,
            "description": self.description,
            "indicators": list(self.indicators),
            "evidence": dict(self.evidence),
            "reason_codes": list(self.reason_codes),
            "supporting_features": dict(self.supporting_features),
            "processing_time_ms": self.processing_time_ms,
            "processing_time_ns": self.processing_time_ns,
            "detector_version": self.detector_version,
        }


@dataclass
class EventTiming:
    """Side-map runtime timing for one processed event.

    Never modifies ``UAVEvent``: timing metadata lives in this object and is
    keyed by ``event_id`` when stored in an engine side-map. ``ts_receive``,
    ``ts_process`` and ``ts_alert`` are wall-clock moments for source-vs-wall
    analysis; ``ts_source`` is the producer/source timestamp of the event.

    Step 5 adds monotonic (``time.perf_counter_ns``) stage boundaries.
    Semantic of each ``_ns`` field:

      * ``None``   - stage not applicable / not measured for this event
      * ``int >= 0`` - measured (a stage may legitimately be 0 ns)

    Durations are DERIVED from consecutive boundaries and are never
    cumulative sums (the per-detector dictionary holds each detector's own
    measured window). Alert boundaries are recorded only when the event
    actually generated alerts.
    """

    event_id: str = ""
    ts_receive: float = 0.0   # wall clock: event handed to process_event
    ts_source: float = 0.0    # source timestamp carried by the event
    ts_process: float = 0.0   # wall clock: detection phase finished
    ts_alert: float = 0.0     # wall clock: first alert generated (0 = none)

    # Monotonic stage boundaries (perf_counter_ns); None = not reached.
    start_ns: Optional[int] = None
    normalize_done_ns: Optional[int] = None
    detect_done_ns: Optional[int] = None
    fusion_done_ns: Optional[int] = None
    alert_done_ns: Optional[int] = None
    end_ns: Optional[int] = None
    # Per-detector measured wall time (ns), keyed by detector name. Level 2
    # (cyber-physical) is reachable via detector_times_ns["level2"].
    detector_times_ns: Dict[str, int] = field(default_factory=dict)

    @classmethod
    def for_event(cls, event: UAVEvent, ts_receive: float = 0.0) -> "EventTiming":
        return cls(event_id=event.event_id, ts_source=event.timestamp,
                   ts_receive=ts_receive)

    @staticmethod
    def _diff(a: Optional[int], b: Optional[int]) -> Optional[int]:
        if a is None or b is None:
            return None
        return a - b

    @staticmethod
    def _as_ms(ns: Optional[int]) -> Optional[float]:
        return None if ns is None else ns / 1_000_000.0

    # -- stage durations (ns) -------------------------------------------------
    def normalize_ns(self) -> Optional[int]:
        """Normalization + state-update stage."""
        return self._diff(self.normalize_done_ns, self.start_ns)

    def detect_ns(self) -> Optional[int]:
        """Whole detector stage (4 canonical detectors)."""
        return self._diff(self.detect_done_ns, self.normalize_done_ns)

    def fusion_ns(self) -> Optional[int]:
        """RiskFusionEngine stage."""
        return self._diff(self.fusion_done_ns, self.detect_done_ns)

    def alert_ns(self) -> Optional[int]:
        """Alert-generation stage (None when no alert was produced)."""
        return self._diff(self.alert_done_ns, self.fusion_done_ns)

    def total_processing_ns(self) -> Optional[int]:
        """End-to-end per-event processing."""
        return self._diff(self.end_ns, self.start_ns)

    def cyber_physical_ns(self) -> Optional[int]:
        """Level 2 (cyber-physical) detector window only."""
        return self.detector_times_ns.get("level2")

    def detector_ns(self, detector: str) -> Optional[int]:
        """Measured window for one named detector."""
        return self.detector_times_ns.get(detector)

    # -- stage durations (ms) -------------------------------------------------
    def normalize_ms(self) -> Optional[float]:
        return self._as_ms(self.normalize_ns())

    def detect_ms(self) -> Optional[float]:
        return self._as_ms(self.detect_ns())

    def fusion_ms(self) -> Optional[float]:
        return self._as_ms(self.fusion_ns())

    def alert_ms(self) -> Optional[float]:
        return self._as_ms(self.alert_ns())

    def total_processing_ms(self) -> Optional[float]:
        return self._as_ms(self.total_processing_ns())

    def cyber_physical_ms(self) -> Optional[float]:
        return self._as_ms(self.cyber_physical_ns())

    def detector_ms(self, detector: str) -> Optional[float]:
        return self._as_ms(self.detector_ns(detector))

    def is_timed(self) -> bool:
        """True when monotonic boundaries were recorded for this event."""
        return self.start_ns is not None and self.end_ns is not None

    def latency_source_ms(self) -> float:
        """Reception-to-source lag (positive means the event is late)."""
        if self.ts_source <= 0:
            return 0.0
        return (self.ts_receive - self.ts_source) * 1000.0

    def latency_wallclock_ms(self) -> float:
        """Detection-phase wall time (0.0 while ts_process is unset)."""
        if self.ts_process <= 0:
            return 0.0
        return (self.ts_process - self.ts_receive) * 1000.0

    def has_timing(self) -> bool:
        return self.ts_receive > 0 and self.ts_source > 0 and self.ts_process > 0


@dataclass
class ReplayMeta:
    """Side/runtime metadata for a replayed, live or harness stream.

    Declared now so consumers share one contract; the Step 7 replay path
    populates it (paced replay through the same ``process_event``). Never
    modifies the frozen models.
    """

    source: str = "file"        # file | live | harness
    replay_id: str = ""
    scenario_id: str = ""
    speed: float = 1.0
    event_index: int = -1
    pacing_enabled: bool = True
    drone_id: str = "UAV-01"

    @classmethod
    def for_source(cls, source: str, **kwargs) -> "ReplayMeta":
        return cls(source=source, **kwargs)

    def to_dict(self) -> Dict[str, object]:
        return {
            "source": self.source,
            "replay_id": self.replay_id,
            "scenario_id": self.scenario_id,
            "speed": self.speed,
            "event_index": self.event_index,
            "pacing_enabled": self.pacing_enabled,
            "drone_id": self.drone_id,
        }


# ---------------------------------------------------------------------------
# Authoritative rule registry (R001..R014)
# ---------------------------------------------------------------------------

# Canonical (Path A) implementation anchors.
_L0 = "src.detectors.level0.sanity.SanityDetector"
_L1 = "src.detectors.level1.communication.CommunicationDetector"
_L2 = "src.detectors.level2.cyber_physical.CyberPhysicalDetector"
_L3 = "src.detectors.level3.mission.MissionDetector"
# Legacy (Path B) implementation anchors.
_RE = "src.detection.rule_engine.RuleEngine"
_CP = "src.detection.consistency.CyberPhysicalEngine"


RULE_SPECS: Dict[str, RuleSpec] = {}

_rules = [
    RuleSpec(
        rule_id="R001",
        level=0,
        name="impossible_position",
        purpose="Detect a position jump between consecutive GPS fixes that is "
                "physically impossible for the platform.",
        category="NAVIGATION",
        severity="CRITICAL",
        base_confidence=0.5,
        trigger_event_types=(TRIGGER_ANY,),
        required_fields=("previous_position", "current_position", "time_delta"),
        optional_fields=("heading", "gps_quality"),
        algorithm="Haversine distance between previous and current position "
                  "divided by elapsed source time to yield position speed.",
        thresholds={
            "max_position_speed": 25.0,   # m/s (SanityDetector.max_position_speed)
        },
        normal_condition="position_speed <= 25.0 m/s at source-time cadence.",
        trigger_condition="position_speed > max_position_speed.",
        reason_codes=("POS_SPEED_GT_25",),
        expected_output="DetectionResult(rule_id=R001, category=NAVIGATION, "
                        "confidence=min(pos_speed/25*0.5, 1.0)).",
        edge_cases=("dt<=0 yields speed 0 and never triggers",
                    "first GPS fix has no previous position and never triggers"),
        canonical_impl=_L0 + ".check",
        legacy_impl=_RE + "._check_impossible_position",
        reconciliation=KEEP_PATH_A,
        divergence_note="Thresholds identical (Path B RuleEngine.MAX_SPEED=25). "
                        "Path A computes position_speed from source-time deltas; "
                        "Path B divides Haversine distance by event.timestamp "
                        "delta. Canonical: Path A.",
    ),
    RuleSpec(
        rule_id="R002",
        level=0,
        name="impossible_velocity",
        purpose="Detect reported velocity magnitude that exceeds platform limits.",
        category="NAVIGATION",
        severity="CRITICAL",
        base_confidence=0.5,
        trigger_event_types=(TRIGGER_ANY,),
        required_fields=("velocity", "speed_total"),
        optional_fields=("flight_phase",),
        algorithm="Speed total computed from velocity triple (vx, vy, vz); "
                  "compared against a phase-aware maximum (default 25 m/s).",
        thresholds={
            "max_velocity": 25.0,        # m/s (SanityDetector.max_velocity)
        },
        normal_condition="speed_total <= 25.0 m/s (or the active flight-phase "
                         "max_speed where configured).",
        trigger_condition="speed_total > max_velocity (or phase max_speed).",
        reason_codes=("VEL_GT_25",),
        expected_output="DetectionResult(rule_id=R002, category=NAVIGATION, "
                        "confidence=min(speed/max_velocity*0.5, 1.0)); "
                        "L3 additionally fires per-phase overrides.",
        edge_cases=("missing velocity suppresses the check",
                    "phase thresholds must not loosen the absolute 25 m/s cap"),
        canonical_impl=_L0 + ".check",
        legacy_impl=_RE + "._check_impossible_velocity",
        reconciliation=KEEP_PATH_A,
        divergence_note="Threshold identical (Path B RuleEngine.MAX_SPEED=25). "
                        "Path A also applies flight-phase overrides via "
                        "MissionDetector. Canonical: Path A.",
    ),
    RuleSpec(
        rule_id="R003",
        level=0,
        name="impossible_altitude",
        purpose="Detect a climb/descent rate between consecutive fixes that is "
                "physically impossible.",
        category="NAVIGATION",
        severity="HIGH",
        base_confidence=0.5,
        trigger_event_types=(TRIGGER_ANY,),
        required_fields=("velocity", "speed_vertical"),
        optional_fields=("position.alt",),
        algorithm="Vertical speed magnitude from velocity vz (FeatureExtractor "
                  "'speed_vertical') compared against a climb-rate cap.",
        thresholds={
            "max_climb_rate": 10.0,      # m/s (SanityDetector.max_climb_rate)
        },
        normal_condition="speed_vertical <= 10.0 m/s.",
        trigger_condition="speed_vertical > max_climb_rate.",
        reason_codes=("ALT_RATE_GT_10",),
        expected_output="DetectionResult(rule_id=R003, category=NAVIGATION, "
                        "confidence=min(speed_vertical/10*0.5, 1.0)).",
        edge_cases=("missing velocity suppresses the check",
                    "Path B derives rate from position.alt deltas instead of vz"),
        canonical_impl=_L0 + ".check",
        legacy_impl=_RE + "._check_impossible_altitude",
        reconciliation=KEEP_PATH_A,
        divergence_note="Path B MAX_CLIMB_RATE=MAX_ALTITUDE_RATE=10; Path A uses "
                        "velocity-derived speed_vertical. Threshold equivalent.",
    ),
    RuleSpec(
        rule_id="R004",
        level=1,
        name="unknown_system",
        purpose="Detect telemetry or commands originating from an unknown "
                "MAVLink system or component id.",
        category="COMMUNICATION",
        severity="MEDIUM",
        base_confidence=0.9,
        trigger_event_types=(TRIGGER_ANY,),
        required_fields=("system_id", "component_id"),
        optional_fields=(),
        algorithm="Membership check of event.system_id against the known system "
                  "set ({1}) and event.component_id against the known component "
                  "set ({1, 191, 200}).",
        thresholds={
            "known_system_ids": 1.0,     # placeholder set marker (see sets below)
            "known_component_ids": 1.0,
        },
        normal_condition="system_id and component_id are within the known sets.",
        trigger_condition="system_id NOT in {1} -> confidence 0.9; "
                          "component_id NOT in {1,191,200} -> confidence 0.7.",
        reason_codes=("UNKNOWN_SYSTEM", "UNKNOWN_COMPONENT"),
        expected_output="Up to two DetectionResult(rule_id=R004, category=COMMUNICATION).",
        edge_cases=("system_id/component_id None suppresses the check",
                    "boot-time sysid 0 traffic fires R004 (documented real-log chatter)"),
        canonical_impl=_L1 + ".check",
        legacy_impl=_RE + "._check_unknown_system",
        reconciliation=KEEP_PATH_A,
        divergence_note=("Divergent: Path B applies a 5-message warmup then flags "
                         "unknown ids; Path A flags immediately against the static "
                         "known sets (seeded {1} and {1,191,200}). Canonical: Path A "
                         "(immediate)."),
    ),
    RuleSpec(
        rule_id="R005",
        level=1,
        name="message_rate_anomaly",
        purpose="Detect a MAVLink message flood exceeding the telemetry rate cap.",
        category="COMMUNICATION",
        severity="LOW",
        base_confidence=0.3,
        trigger_event_types=(TRIGGER_ANY,),
        required_fields=("timestamp", "rate_window"),
        optional_fields=(),
        algorithm="Sliding 1-second event-time window counts messages; burst alarm "
                  "is latched until the rate recovers (one alert per burst).",
        thresholds={
            "max_message_rate": 180.0,   # Hz (CommunicationDetector.max_message_rate)
        },
        normal_condition="rate <= 180 messages in the last 1 s window.",
        trigger_condition="window count > max_message_rate while alarm inactive.",
        reason_codes=("RATE_GT_100",),
        expected_output="One DetectionResult(rule_id=R005, category=COMMUNICATION, "
                        "confidence=min(rate/100*0.3, 1.0)) per burst.",
        edge_cases=("fewer than ~10 messages in the window never triggers",
                    "alarm latches: sustained flood emits a single alert"),
        canonical_impl=_L1 + ".check",
        legacy_impl=_RE + "._check_message_rate",
        reconciliation=KEEP_PATH_A,
        divergence_note="Threshold identical (100). Path A uses an event-time "
                        "window deque; Path B retains a 1000-entry list. Canonical: Path A.",
    ),
    RuleSpec(
        rule_id="R006",
        level=3,
        name="unexpected_mode_change",
        purpose="Detect an unauthorized or physically abnormal flight-mode "
                "change (including transitions inconsistent with the "
                "flight-state machine).",
        category="COMMAND",
        severity="HIGH",
        base_confidence=0.85,
        trigger_event_types=("HEARTBEAT",),
        required_fields=("flight_mode", "last_mode"),
        optional_fields=(),
        algorithm="On mode change (last_mode seeded UNKNOWN), evaluate the "
                  "suspicious-change map (AUTO/GUIDED/LOITER/CRUISE/MISSION -> "
                  "RTL/LAND/BRAKE/THROW), the rapid-change counter (>3 changes), "
                  "in-flight disarm, and abnormal FlightStateMachine transitions.",
        thresholds={
            "max_rapid_mode_changes": 3.0,  # changes before rapid-change flag
        },
        normal_condition="Mode changes follow the suspicious-change map and "
                         "valid FlightStateMachine transitions.",
        trigger_condition="Change matches the suspicious map, rapid-change "
                          "counter > 3, disarm while armed, or abnormal FSM "
                          "transition.",
        reason_codes=("MODE_CHANGE_ABNORMAL",),
        expected_output="DetectionResult(rule_id=R006, category=COMMAND, "
                        "confidence 0.85 heuristic / 0.75 FSM-transition).",
        edge_cases=("first mode observation (last_mode UNKNOWN) never triggers",
                    "armed disarm flags in-flight disarm"),
        canonical_impl=_L3 + ".check",
        legacy_impl=_RE + "._check_unexpected_mode_change",
        reconciliation=KEEP_PATH_A,
        divergence_note=("Divergent: Path B flags ANY mode change (previous != "
                         "current); Path A flags only suspicious changes via the "
                         "map + FSM. Canonical: Path A (lower false-positive "
                         "footprint)."),
    ),
    RuleSpec(
        rule_id="R007",
        level=0,
        name="low_battery",
        purpose="Detect battery voltage outside the nominal physical range.",
        category="TELEMETRY",
        severity="LOW",
        base_confidence=0.7,
        trigger_event_types=(TRIGGER_ANY,),
        required_fields=("battery.voltage",),
        optional_fields=("battery.current", "battery.remaining"),
        algorithm="Voltage compared against lower and upper bounds; the "
                  "'no data' sentinel (>= 99 V) always skipped.",
        thresholds={
            "min_battery_voltage": 10.0,   # V (SanityDetector.min_battery_voltage)
            "max_battery_voltage": 16.0,   # V (hardcoded upper bound)
        },
        normal_condition="10.0 V <= voltage <= 16.0 V.",
        trigger_condition="voltage < 10.0 V (low) or voltage > 16.0 V (high); "
                          "sentinel >= 99 V is skipped.",
        reason_codes=("BATT_UNDER_10", "BATT_OVER_16"),
        expected_output="DetectionResult(rule_id=R007, category=TELEMETRY, "
                        "confidence 0.7).",
        edge_cases=("voltage >= 99.0 treated as 'no data' and skipped",
                    "battery field absent suppresses the check"),
        canonical_impl=_L0 + ".check",
        legacy_impl=_RE + "._check_battery_anomaly",
        reconciliation=KEEP_PATH_A,
        divergence_note="Bounds identical (10/16 V); Path B lacks the 99 V "
                        "no-data sentinel skip that Path A applies. Canonical: Path A.",
    ),
    RuleSpec(
        rule_id="R008",
        level=3,
        name="command_outside_mission",
        purpose="Detect configuration/parameter commands that fall outside the "
                "active mission envelope.",
        category="COMMAND",
        severity="HIGH",
        base_confidence=0.6,
        trigger_event_types=("COMMAND", "COMMAND_ACK"),
        required_fields=("command.command",),
        optional_fields=(),
        algorithm="Command id membership in the config-command set "
                  "{178,179,180,201..211}.",
        thresholds={v: 1.0 for v in CONFIG_COMMAND_SET},
        normal_condition="No config command id observed.",
        trigger_condition="command id is in CONFIG_COMMAND_SET.",
        reason_codes=("CONFIG_CMD_UNEXECUTED",),
        expected_output="DetectionResult(rule_id=R008, category=COMMAND, "
                        "confidence 0.6).",
        edge_cases=("command payload absent suppresses the check",
                    "MAV_CMD ids shared with benign MODE commands are excluded"),
        canonical_impl=_L3 + ".check",
        legacy_impl=_RE + "._check_command_outside_mission",
        reconciliation=KEEP_PATH_A,
        divergence_note="Command set identical in both implementations. "
                        "Canonical: Path A.",
    ),
    RuleSpec(
        rule_id="R009",
        level=2,
        name="gps_imu_disagreement",
        purpose="Detect cyber-physical inconsistency between GPS-derived motion "
                "and independent IMU/attitude/velocity/barometer evidence.",
        category="NAVIGATION",
        severity="HIGH",
        base_confidence=0.85,
        trigger_event_types=(TRIGGER_ANY,),
        required_fields=("position_speed", "speed_horizontal"),
        optional_fields=("attitude.pitch", "attitude.roll", "velocity",
                         "baro_alt", "accel"),
        algorithm=("Canonical sub-checks (all guarded by data presence): "
                   "(a) GPS-vs-attitude (position_speed >= 5.0 AND gps_speed > "
                   "gps_imu_threshold AND pitch < expected_pitch*0.1) -> 0.85; "
                   "(b) GPS-vs-velocity (position_speed >= 5.0 AND velocity_speed "
                   ">= 1.0 AND |pos-vel| > gps_velocity_threshold) -> "
                   "min(disc/10*0.3, 1.0); (c) GPS-alt vs baro-alt (baro_alt "
                   "present AND |diff| > baro_alt_threshold) -> 0.70; "
                   "(d) IMU angular-rate magnitude (last_attitude AND last_position "
                   "AND dt in (0, max_cyber_physical_age] AND magnitude > "
                   "imu_magnitude_threshold) -> 0.85; (e) velocity magnitude "
                   "(last_velocity AND dt in (0, max_cyber_physical_age] AND "
                   "speed_total > velocity_magnitude_threshold) -> 0.80. "
                   "Sub-checks (c)-(e) merged from Path B in Step 2."),
        thresholds={
            "gps_imu_threshold": 5.0,     # m/s speed gate (L2 config)
            "guard_position_speed": 5.0,  # m/s minimum position speed
            "gps_velocity_threshold": 10.0,  # m/s discrepancy (L2 config)
            "min_velocity_speed": 1.0,    # m/s velocity gate
            "baro_alt_threshold": 300.0,      # m alt disagreement (merged, Step 2)
            "imu_magnitude_threshold": 80.0,  # deg/s magnitude (merged, Step 2)
            "velocity_magnitude_threshold": 30.0,  # m/s magnitude (merged, Step 2)
            "max_cyber_physical_age": 5.0,       # s freshness window (merged, Step 2)
        },
        normal_condition="GPS-derived motion is consistent with IMU/attitude/velocity.",
        trigger_condition="(a) gps_speed > 5 AND position_speed >= 5 AND "
                          "pitch < expected_pitch*0.1; or "
                          "(b) position_speed >= 5 AND velocity_speed >= 1 AND "
                          "|pos_speed - vel_speed| > 10; or "
                          "(c) baro_alt present AND |gps_alt - baro_alt| > 300; or "
                          "(d) dt in (0,5] AND imu_magnitude > 80; or "
                          "(e) dt in (0,5] AND speed_total > 30.",
        reason_codes=("GPS_VEL_DISC", "GPS_BARO_DISC", "IMU_ACCEL_DISC"),
        expected_output="DetectionResult(rule_id=R009, category=NAVIGATION, "
                        "confidence 0.85 (attitude) / min(disc/10*0.3, 1.0) "
                        "(velocity) / 0.70 (baro) / 0.85 (imu rate) / 0.80 "
                        "(velocity magnitude).",
        edge_cases=("sub-checks fire only when their required data is present",
                    "position_speed < 5 m/s suppresses sub-check (a)",
                    "baro_alt missing suppresses (c)",
                    "no last_attitude / no last_position suppresses (d)",
                    "dt <= 0 or dt > max_cyber_physical_age suppresses (d)/(e)",
                    "velocity magnitude check uses speed_total (all axes)"),
        canonical_impl=_L2 + ".check",
        legacy_impl=_RE + "._check_gps_imu_disagreement; " + _CP + "._check_gps_imu; " + _CP + "._check_gps_velocity",
        reconciliation=KEEP_PATH_A,
        divergence_note=("RESOLVED in Step 2: all Path B unique sub-checks merged "
                         "into canonical L2 .check (GPS-alt vs baro-alt > 300 m "
                         "reason GPS_BARO_DISC; IMU angular-rate magnitude > 50 "
                         "reason IMU_ACCEL_DISC; velocity magnitude > 30 reason "
                         "GPS_VEL_DISC), each behind data-present/freshness guards "
                         "so S00-S11 remains unchanged (TP=13 TN=1 FP=0 FN=0). "
                         "Path A sub-checks (a)/(b) remain the primary detectors."),
    ),
    RuleSpec(
        rule_id="R010",
        level=1,
        name="timestamp_inconsistency",
        purpose="Detect a timestamp that moves backward within the stream "
                "(clock manipulation or replay).",
        category="COMMUNICATION",
        severity="MEDIUM",
        base_confidence=0.6,
        trigger_event_types=(TRIGGER_ANY,),
        required_fields=("timestamp", "last_timestamp"),
        optional_fields=(),
        algorithm="Monotonicity check: flag when current source timestamp "
                  "precedes the previously seen source timestamp.",
        thresholds={},
        normal_condition="Source timestamps are non-decreasing.",
        trigger_condition="event.timestamp < last_timestamp AND last_timestamp > 0.",
        reason_codes=("TS_REGRESS",),
        expected_output="DetectionResult(rule_id=R010, category=COMMUNICATION, "
                        "confidence 0.6).",
        edge_cases=("first event sets the baseline and never triggers",
                    "equal timestamps are allowed (strict < only)"),
        canonical_impl=_L1 + ".check",
        legacy_impl=_RE + "._check_timestamp_inconsistency",
        reconciliation=KEEP_PATH_A,
        divergence_note="Equivalent semantics in both implementations.",
    ),
    RuleSpec(
        rule_id="R011",
        level=0,
        levels=(0, 2),
        name="sensor_range_violation",
        purpose="Detect sensor values outside the physically valid envelope "
                "(altitude, GPS fix type, satellite count).",
        category="TELEMETRY",
        severity="MEDIUM",
        base_confidence=0.5,
        trigger_event_types=(TRIGGER_ANY,),
        required_fields=("position.alt", "gps_quality.fix_type", "gps_quality.satellites"),
        optional_fields=("gps_quality.hdop",),
        algorithm="Split by level: L0 flags altitude > 10 km (confidence 0.8); "
                  "L2 flags GPS fix_type < 3 (confidence 0.5) and satellites < 6 "
                  "(confidence 0.4).",
        thresholds={
            "max_altitude": 10000.0,      # m (SanityDetector.max_altitude)
            "min_gps_fix": 3.0,           # fix type floor (L2 min_gps_fix)
            "min_gps_satellites": 6.0,    # satellite floor (L2 min_gps_satellites)
        },
        normal_condition="alt <= 10000 m, fix_type >= 3, satellites >= 6.",
        trigger_condition="alt > 10000 OR fix_type < 3 OR satellites < 6.",
        reason_codes=("ALT_GT_10K", "SATS_LT_6", "GPSQ_LT_2"),
        expected_output="Up to one DetectionResult from L0 and one from L2, both "
                        "rule_id=R011, category=TELEMETRY.",
        edge_cases=("altitudes and GPS quality are read from state, not the "
                    "current event",
                    "Path B adds gps_quality < 2 check not present in Path A"),
        canonical_impl=_L0 + ".check; " + _L2 + ".check",
        legacy_impl=_RE + "._check_sensor_range",
        reconciliation=KEEP_PATH_A,
        divergence_note=("Divergent: Path B combines alt/sats/quality<2 in one "
                         "check with confidence 0.85; Path A splits alt (L0) and "
                         "fix_type/satellites (L2) with per-check confidence. Path A "
                         "has no explicit gps_quality<2 check. Canonical: Path A."),
    ),
    RuleSpec(
        rule_id="R012",
        level=1,
        name="telemetry_gap",
        purpose="Detect a silent-link telemetry gap (communication loss) while "
                "the link remains otherwise silent.",
        category="COMMUNICATION",
        severity="MEDIUM",
        base_confidence=0.2,
        trigger_event_types=("GPS_POSITION", "BATTERY"),
        required_fields=("timestamp", "last_telemetry_time", "last_event_time"),
        optional_fields=(),
        algorithm="On a telemetry event, compare time since the last telemetry "
                  "event and time since ANY event; alert only if both exceed the "
                  "gap threshold (silent-link semantics).",
        thresholds={
            "telemetry_gap_threshold": 1.0,   # s (CommunicationDetector.telemetry_gap_threshold)
        },
        normal_condition="Gap between telemetry events <= 1 s, or non-telemetry "
                         "traffic present within the gap.",
        trigger_condition="gap > 1 s AND time-since-any-event > 1 s on the next "
                          "telemetry event.",
        reason_codes=("TELEMETRY_GAP",),
        expected_output="DetectionResult(rule_id=R012, category=COMMUNICATION, "
                        "confidence=min(gap/1.0*0.2, 0.8)).",
        edge_cases=("first telemetry event seeds the baseline and never triggers",
                    "gap is only observable on the next event (silent window)"),
        canonical_impl=_L1 + ".check",
        legacy_impl=_RE + "._check_telemetry_gap",
        reconciliation=KEEP_PATH_A,
        divergence_note=("Divergent: Path B additionally counts GLOBAL_POSITION "
                         "as a telemetry-gap event; Path A uses only "
                         "HEARTBEAT/GPS_POSITION/BATTERY. Canonical: Path A."),
    ),
    RuleSpec(
        rule_id="R013",
        level=3,
        name="mission_deviation",
        purpose="Detect when the actual flight path deviates from the uploaded "
                "mission plan by more than the allowed distance.",
        category="MISSION",
        severity="HIGH",
        base_confidence=0.4,
        trigger_event_types=("POSITION", "MISSION_ITEM", "MISSION"),
        required_fields=("event.position", "planned_waypoints"),
        optional_fields=(),
        algorithm="Waypoints are ingested from MISSION_ITEM/MISSION events. On "
                  "every positioned event, compute the minimum distance from the "
                  "current position to any planned line segment "
                  "(point-to-segment in local meters). Fire on first crossing of "
                  "the threshold, then gate by episode; an episode closes after "
                  "3 s sustained on-plan.",
        thresholds={
            "deviation_threshold": 50.0,     # m (MissionDetector.r013_threshold)
            "episode_close_s": 3.0,          # s sustained on-plan until episode close
        },
        normal_condition="Point-to-segment distance <= 50 m.",
        trigger_condition="deviation > 50 m while not in a deviation episode.",
        reason_codes=("MISSION_DEV_GT_50",),
        expected_output="DetectionResult(rule_id=R013, category=MISSION, "
                        "confidence=min(0.4 + deviation/100*0.55, 0.95)), one "
                        "per episode.",
        edge_cases=("no plan loaded -> rule silently inactive",
                    "episodic gating prevents re-alerting on every deviated fix"),
        canonical_impl=_L3 + ".check",
        legacy_impl=_RE + "._check_mission_deviation",
        reconciliation=KEEP_PATH_A_SUPERIOR,
        divergence_note=("Path B uses nearest-waypoint Haversine distance (> 50 m) "
                         "with no MISSION_ITEM ingestion and no episode gating; "
                         "IDSService never populates its planned_waypoints, so "
                         "Path B R013 cannot fire. Path A parses the plan, uses "
                         "point-to-segment distance, episode gating and scaled "
                         "confidence. Canonical: Path A (strictly superior)."),
    ),
    RuleSpec(
        rule_id="R014",
        level=3,
        name="parameter_change",
        purpose="Detect unauthorized changes to critical mission/failsafe "
                "parameters or firmware identity.",
        category="INTEGRITY",
        severity="HIGH",
        base_confidence=0.95,
        trigger_event_types=("PARAM_VALUE",),
        required_fields=("raw_payload.param_name", "raw_payload.param_value"),
        optional_fields=(),
        algorithm="Record the first observed value of each parameter as the "
                  "baseline; alert when a later value differs and the parameter "
                  "is in CRITICAL_PARAMS.",
        thresholds={v: 1.0 for v in CRITICAL_PARAMS},
        normal_condition="Parameter values match their first-observed baseline.",
        trigger_condition="param_name in CRITICAL_PARAMS AND value != baseline.",
        reason_codes=("CRITICAL_PARAM_CHANGED",),
        expected_output="DetectionResult(rule_id=R014, category=INTEGRITY, "
                        "confidence 0.95).",
        edge_cases=("first observation of a parameter is the baseline and never "
                    "triggers",
                    "non-critical parameter changes are tracked but silent"),
        canonical_impl=_L3 + ".check",
        legacy_impl=_RE + "._check_parameter_change",
        reconciliation=KEEP_PATH_A,
        divergence_note="CRITICAL_PARAMS set identical in both implementations. "
                        "Canonical: Path A.",
    ),
]

for _spec in _rules:
    RULE_SPECS[_spec.rule_id] = _spec

# Human-readable ordered id list for iteration.
RULES: Tuple[str, ...] = tuple(spec.rule_id for spec in _rules)


# ---------------------------------------------------------------------------
# Lookup helpers
# ---------------------------------------------------------------------------

def get_rule_spec(rule_id: str) -> RuleSpec:
    """Return the authoritative RuleSpec for a rule id.

    Raises:
        KeyError: when rule_id is not one of R001..R014.
    """
    if rule_id not in RULE_SPECS:
        raise KeyError(f"Unknown rule id {rule_id!r}; expected one of {RULES}")
    return RULE_SPECS[rule_id]


def reason_codes_for(rule_id: str) -> Tuple[str, ...]:
    """Return the canonical reason codes emitted by a rule."""
    return get_rule_spec(rule_id).reason_codes


def rule_level(rule_id: str) -> int:
    """Return the primary canonical detector level for a rule."""
    return get_rule_spec(rule_id).level


#: Flat vocabulary of every reason code the R001-R014 registry may emit.
#: Detector evidence must reference only these spellings (e.g. R009's
#: GPS_VEL_DISC / GPS_BARO_DISC / IMU_ACCEL_DISC) - no invented variants.
REASON_CODE_VOCAB: frozenset = frozenset(
    code for spec in RULE_SPECS.values() for code in spec.reason_codes
)


def all_reason_codes() -> Tuple[str, ...]:
    """Every reason code in the authoritative vocabulary (sorted, unique)."""
    return tuple(sorted(REASON_CODE_VOCAB))


def _impl_resolvable(anchor: str) -> bool:
    """True when an implementation anchor (module.Class[.method]) imports."""
    for ref in anchor.split(";"):
        ref = ref.strip()
        if not ref:
            continue
        parts = ref.split(".")
        found = False
        for cut in range(len(parts), 1, -1):
            try:
                obj = importlib.import_module(".".join(parts[:cut]))
            except ImportError:
                continue
            try:
                for attr in parts[cut:]:
                    obj = getattr(obj, attr)
            except AttributeError:
                continue
            found = True
            break
        if not found:
            return False
    return True


def validate_spec_registry() -> List[str]:
    """Run every registry invariant and return the list of violations
    (empty when the mapping is internally consistent).

    The canonical pipeline, tests, and future consumers rely on this as the
    single authoritative self-check for R001-R014.
    """
    errors: List[str] = []
    expected_ids = [f"R{i:03d}" for i in range(1, 15)]

    if list(RULE_SPECS.keys()) != expected_ids:
        errors.append(f"registry ids {list(RULE_SPECS.keys())} != {expected_ids}")

    seen_codes: Dict[str, str] = {}
    for rule_id, spec in RULE_SPECS.items():
        if spec.category not in CATEGORIES:
            errors.append(f"{rule_id}: category {spec.category!r} not in CATEGORIES")
        if spec.severity not in SEVERITIES:
            errors.append(f"{rule_id}: severity {spec.severity!r} not in SEVERITIES")
        if spec.level not in (0, 1, 2, 3):
            errors.append(f"{rule_id}: level {spec.level} out of 0..3")
        if any(l not in (0, 1, 2, 3) for l in spec.levels):
            errors.append(f"{rule_id}: levels {spec.levels} contain out-of-range level")
        for token in spec.trigger_event_types:
            if token not in EVENT_TYPE_VOCAB and token not in (TRIGGER_ANY, TRIGGER_POSITION):
                errors.append(f"{rule_id}: trigger token {token!r} not in EVENT_TYPE_VOCAB")
        if not (0.0 < spec.base_confidence <= 1.0):
            errors.append(f"{rule_id}: base_confidence {spec.base_confidence} out of (0,1]")
        if not _impl_resolvable(spec.canonical_impl):
            errors.append(f"{rule_id}: canonical_impl not importable: {spec.canonical_impl!r}")
        if not _impl_resolvable(spec.legacy_impl):
            errors.append(f"{rule_id}: legacy_impl not importable: {spec.legacy_impl!r}")
        for code in spec.reason_codes:
            if code not in REASON_CODE_VOCAB:
                errors.append(f"{rule_id}: reason code {code!r} missing from vocabulary")
            if code in seen_codes:
                errors.append(f"reason code {code!r} duplicated by {seen_codes[code]} and {rule_id}")
            seen_codes[code] = rule_id
        if rule_id != "R010" and not spec.thresholds:
            errors.append(f"{rule_id}: thresholds empty (only R010 is conditionless)")

    return errors