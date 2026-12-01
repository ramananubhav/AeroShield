"""
AERO-SHIELD Rule Engine
Deterministic detection rules operating on canonical UAVEvent objects.
"""

import math
import time
from typing import List, Dict, Optional, Callable

from src.models import UAVEvent, SecurityAlert


class Rule:
    """A single detection rule."""

    def __init__(self, rule_id: str, name: str, description: str,
                 severity: str, category: str, check_fn: Callable):
        """
        Initialize a rule.

        Args:
            rule_id: Unique rule identifier (e.g., "R001")
            name: Human-readable name
            description: What this rule detects
            severity: Alert severity if triggered
            category: Attack category
            check_fn: Function that evaluates the rule
        """
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.severity = severity
        self.category = category
        self.check_fn = check_fn

    def evaluate(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """Evaluate rule against event."""
        return self.check_fn(event, context)


class RuleEngine:
    """Rule engine for anomaly detection."""

    MAX_SPEED = 25.0
    MAX_CLIMB_RATE = 10.0
    MAX_ALTITUDE_RATE = 10.0

    def __init__(self):
        """Initialize rule engine with default rules."""
        self.rules: List[Rule] = []
        self.context: Dict = {
            "last_gps": None,
            "last_gps_time": 0,
            "last_alt": None,
            "last_alt_time": 0,
            "known_systems": set(),
            "messages_for_system_check": 0,
            "message_times": [],
            "last_mode": None,
            "last_mode_time": 0,
            "last_timestamp": 0.0,
            "last_telemetry_time": 0.0,
            "last_event_time": 0.0,
            "rate_alarm": False,
            "param_baseline": {},
            "planned_waypoints": [],
        }
        self._register_default_rules()

    def _register_default_rules(self):
        """Register all default detection rules."""
        self.rules = [
            Rule("R001", "impossible_position", "Position change exceeds limits",
                 "CRITICAL", "NAVIGATION", self._check_impossible_position),
            Rule("R002", "impossible_velocity", "Velocity exceeds limits",
                 "CRITICAL", "NAVIGATION", self._check_impossible_velocity),
            Rule("R003", "impossible_altitude", "Altitude change exceeds limits",
                 "HIGH", "NAVIGATION", self._check_impossible_altitude),
            Rule("R004", "unknown_system", "Unknown system ID",
                 "MEDIUM", "COMMUNICATION", self._check_unknown_system),
            Rule("R005", "message_rate_anomaly", "Message rate anomaly",
                 "LOW", "COMMUNICATION", self._check_message_rate),
            Rule("R006", "unexpected_mode_change", "Flight mode changed unexpectedly",
                 "HIGH", "COMMAND", self._check_unexpected_mode_change),
            Rule("R007", "low_battery", "Battery voltage anomaly",
                 "LOW", "TELEMETRY", self._check_battery_anomaly),
            Rule("R008", "command_outside_mission", "Command deviates from mission",
                 "HIGH", "COMMAND", self._check_command_outside_mission),
            Rule("R009", "gps_imu_disagreement", "GPS and IMU data inconsistent",
                 "HIGH", "NAVIGATION", self._check_gps_imu_disagreement),
            Rule("R010", "timestamp_inconsistency", "Timestamp goes backward",
                 "MEDIUM", "COMMUNICATION", self._check_timestamp_inconsistency),
            Rule("R011", "sensor_range_violation", "Sensor value out of range",
                 "MEDIUM", "TELEMETRY", self._check_sensor_range),
            Rule("R012", "telemetry_gap", "Missing telemetry",
                 "MEDIUM", "COMMUNICATION", self._check_telemetry_gap),
            Rule("R013", "mission_deviation", "Actual path deviates from planned",
                 "HIGH", "MISSION", self._check_mission_deviation),
            Rule("R014", "parameter_change", "Critical parameter changed",
                 "HIGH", "INTEGRITY", self._check_parameter_change),
        ]

    def evaluate(self, event: UAVEvent) -> List[SecurityAlert]:
        """
        Evaluate all rules against an event.

        Args:
            event: UAVEvent to evaluate

        Returns:
            List of SecurityAlert objects (empty if no rules triggered)
        """
        alerts = []

        # Update context
        self.context["message_times"].append(event.timestamp)
        if len(self.context["message_times"]) > 1000:
            self.context["message_times"] = self.context["message_times"][-500:]

        # Evaluate each rule
        for rule in self.rules:
            result = rule.evaluate(event, self.context)
            if result:
                alerts.append(result)

        # Track last event of any type (after rule evaluation)
        if event.timestamp > self.context.get("last_event_time", 0.0):
            self.context["last_event_time"] = event.timestamp

        return alerts

    def add_rule(self, rule: Rule):
        """
        Register an additional rule.

        Args:
            rule: Rule to add
        """
        self.rules.append(rule)

    def get_rules(self) -> List[Rule]:
        """Get all rules."""
        return self.rules

    def get_context(self) -> dict:
        """Get current context."""
        return self.context

    @staticmethod
    def _get_position(event: UAVEvent) -> Optional[Dict]:
        """Return the event position dict, falling back to raw payload."""
        if event.position:
            return event.position
        if event.raw_payload:
            return event.raw_payload
        return None

    @staticmethod
    def _get_field(event: UAVEvent, key: str, default: float = 0.0) -> float:
        """Read a numeric payload field from the event."""
        if event.velocity and key in event.velocity:
            return event.velocity.get(key, default)
        if event.position and key in event.position:
            return event.position.get(key, default)
        if event.raw_payload:
            return event.raw_payload.get(key, default)
        return default

    def _make_alert(self, event: UAVEvent, rule_id: str, severity: str, category: str,
                    title: str, description: str, confidence: float,
                    indicators: List[str], raw_data: Dict) -> SecurityAlert:
        """Build a SecurityAlert with evidence citations."""
        return SecurityAlert(
            timestamp=event.timestamp,
            drone_id=event.drone_id,
            category=category,
            severity=severity,
            confidence=confidence,
            detector=f"rule_engine:{rule_id}",
            rule_id=rule_id,
            flight_phase="UNKNOWN",
            title=title,
            description=description,
            indicators=indicators,
            evidence_ids=[eid for eid in (event.evidence_id, event.event_id) if eid],
            supporting_data={"related_events": [event.event_id], **raw_data},
            recommended_action=self._recommended_action(category, severity),
        )

    @staticmethod
    def _recommended_action(category: str, severity: str) -> str:
        """Get recommended action for a category/severity pair."""
        actions = {
            "NAVIGATION": {
                "LOW": "Monitor GPS signal quality",
                "MEDIUM": "Cross-check GPS with IMU data",
                "HIGH": "Verify GPS signal authenticity, check for spoofing",
                "CRITICAL": "Switch to manual control, GPS spoofing suspected",
            },
            "COMMUNICATION": {
                "LOW": "Monitor communication patterns",
                "MEDIUM": "Verify communication source integrity",
                "HIGH": "Check for unauthorized devices on the link",
                "CRITICAL": "Switch to manual control, investigate communication breach",
            },
            "TELEMETRY": {
                "LOW": "Monitor telemetry consistency",
                "MEDIUM": "Cross-check telemetry with independent sensors",
                "HIGH": "Trust fallback sensors, telemetry spoofing suspected",
                "CRITICAL": "Switch to manual control, telemetry compromised",
            },
            "COMMAND": {
                "LOW": "Monitor control commands",
                "MEDIUM": "Verify command source authenticity",
                "HIGH": "Check command chain, unauthorized command suspected",
                "CRITICAL": "Disable external command link, investigate injection",
            },
            "MISSION": {
                "LOW": "Monitor mission execution",
                "MEDIUM": "Compare flight path with planned route",
                "HIGH": "Assume manual control, mission integrity compromised",
                "CRITICAL": "Abort mission, activate failsafe",
            },
            "INTEGRITY": {
                "LOW": "Monitor system parameters",
                "MEDIUM": "Verify firmware integrity",
                "HIGH": "Re-image firmware, config tampering suspected",
                "CRITICAL": "Ground the drone, forensic investigation required",
            },
        }
        return actions.get(category, {}).get(severity, "Investigate and monitor")

    def _haversine(self, pos1: dict, pos2: dict) -> float:
        """
        Calculate Haversine distance between two points.

        Args:
            pos1: {"lat": float, "lon": float}
            pos2: {"lat": float, "lon": float}

        Returns:
            Distance in meters
        """
        R = 6371000  # Earth radius in meters

        lat1, lon1 = math.radians(pos1["lat"]), math.radians(pos1["lon"])
        lat2, lon2 = math.radians(pos2["lat"]), math.radians(pos2["lon"])

        dlat = lat2 - lat1
        dlon = lon2 - lon1

        a = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
        c = 2 * math.asin(math.sqrt(a))

        return R * c

    def _check_impossible_position(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R001: Detect impossible position changes."""
        if event.event_type != "GPS_POSITION":
            return None

        current_pos = self._get_position(event)
        if not current_pos:
            return None

        last_pos = context.get("last_gps")
        last_time = context.get("last_gps_time", 0)

        if last_pos and event.timestamp > last_time:
            # Calculate distance
            dist = self._haversine(last_pos, current_pos)
            dt = event.timestamp - last_time
            speed = dist / dt if dt > 0 else 0

            if speed > self.MAX_SPEED:
                return self._make_alert(
                    event=event,
                    rule_id="R001",
                    severity="CRITICAL",
                    category="NAVIGATION",
                    title="Impossible position change",
                    description=f"Position changed {dist:.1f}m in {dt:.2f}s ({speed:.1f} m/s)",
                    confidence=0.95,
                    indicators=[
                        f"Distance: {dist:.1f}m",
                        f"Time: {dt:.2f}s",
                        f"Speed: {speed:.1f} m/s (max: {self.MAX_SPEED} m/s)",
                    ],
                    raw_data={"distance": dist, "time": dt, "speed": speed},
                )

        context["last_gps"] = current_pos
        context["last_gps_time"] = event.timestamp
        return None

    def _check_impossible_velocity(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R002: Detect impossible velocity."""
        if event.event_type != "GLOBAL_POSITION":
            return None

        vx = self._get_field(event, "vx")
        vy = self._get_field(event, "vy")
        vz = self._get_field(event, "vz")
        speed = (vx ** 2 + vy ** 2 + vz ** 2) ** 0.5

        if speed > self.MAX_SPEED:
            return self._make_alert(
                event=event,
                rule_id="R002",
                severity="CRITICAL",
                category="NAVIGATION",
                title="Impossible velocity",
                description=f"Velocity {speed:.1f} m/s exceeds limit",
                confidence=0.95,
                indicators=[f"Speed: {speed:.1f} m/s (max: {self.MAX_SPEED} m/s)"],
                raw_data={"speed": speed},
            )
        return None

    def _check_impossible_altitude(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R003: Detect impossible altitude changes."""
        if event.event_type not in ["GLOBAL_POSITION", "GPS_POSITION"]:
            return None

        position = self._get_position(event)
        alt = position.get("alt", 0) if position else 0
        last_alt = context.get("last_alt")
        last_time = context.get("last_alt_time", 0)

        if last_alt is not None and event.timestamp > last_time:
            dt = event.timestamp - last_time
            alt_rate = abs(alt - last_alt) / dt if dt > 0 else 0

            if alt_rate > self.MAX_ALTITUDE_RATE:
                return self._make_alert(
                    event=event,
                    rule_id="R003",
                    severity="HIGH",
                    category="NAVIGATION",
                    title="Impossible altitude change",
                    description=f"Altitude changed {alt - last_alt:.1f}m in {dt:.2f}s "
                                f"({alt_rate:.1f} m/s)",
                    confidence=0.90,
                    indicators=[
                        f"Altitude change: {alt - last_alt:.1f}m",
                        f"Time: {dt:.2f}s",
                        f"Rate: {alt_rate:.1f} m/s (max: {self.MAX_ALTITUDE_RATE} m/s)",
                    ],
                    raw_data={"alt_change": alt - last_alt, "time": dt, "rate": alt_rate},
                )

        context["last_alt"] = alt
        context["last_alt_time"] = event.timestamp
        return None

    def _check_unknown_system(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R004: Detect unknown system ID."""
        if event.system_id is None:
            return None

        known_systems = context.get("known_systems", set())
        messages_seen = context.get("messages_for_system_check", 0)

        # First few messages establish known systems
        if messages_seen < 5:
            known_systems.add(event.system_id)
            context["known_systems"] = known_systems
            context["messages_for_system_check"] = messages_seen + 1
            return None

        if event.system_id not in known_systems:
            return self._make_alert(
                event=event,
                rule_id="R004",
                severity="MEDIUM",
                category="COMMUNICATION",
                title="Unknown system ID",
                description=f"Message from unknown system ID: {event.system_id}",
                confidence=0.80,
                indicators=[f"Unknown system ID: {event.system_id}"],
                raw_data={"system_id": event.system_id},
            )
        return None

    def _check_message_rate(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R005: Detect message rate anomaly."""
        message_times = context.get("message_times", [])

        if len(message_times) < 10:
            return None

        # Calculate rate over last second
        now = event.timestamp
        recent = [t for t in message_times if now - t <= 1.0]
        rate = len(recent)

        if rate > 100:  # 100 Hz threshold
            # Single alert per burst episode
            if context.get("rate_alarm"):
                return None
            context["rate_alarm"] = True
            return self._make_alert(
                event=event,
                rule_id="R005",
                severity="LOW",
                category="COMMUNICATION",
                title="Message rate anomaly",
                description=f"Message rate {rate} Hz exceeds threshold",
                confidence=0.70,
                indicators=[f"Rate: {rate} Hz (max: 100 Hz)"],
                raw_data={"rate": rate},
            )
        if context.get("rate_alarm"):
            context["rate_alarm"] = False
        return None

    def _check_unexpected_mode_change(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R006: Detect unexpected flight mode changes."""
        if event.event_type not in ("HEARTBEAT", "STATUSTEXT"):
            return None
        if not event.flight_mode:
            return None

        last_mode = context.get("last_mode")
        if last_mode is None and context.get("last_mode_time", 0) == 0:
            context["last_mode"] = event.flight_mode
            context["last_mode_time"] = event.timestamp
            return None

        if last_mode and event.flight_mode != last_mode:
            context["last_mode"] = event.flight_mode
            context["last_mode_time"] = event.timestamp
            return self._make_alert(
                event=event,
                rule_id="R006",
                severity="HIGH",
                category="COMMAND",
                title="Unexpected mode change",
                description=f"Flight mode changed from {last_mode} to {event.flight_mode}",
                confidence=0.85,
                indicators=[f"Mode: {last_mode} -> {event.flight_mode}"],
                raw_data={"last_mode": last_mode, "mode": event.flight_mode},
            )
        return None

    def _check_battery_anomaly(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R007: Detect battery voltage anomalies."""
        voltage = None
        if event.battery and isinstance(event.battery, dict):
            voltage = event.battery.get("voltage")
        if voltage is None and event.raw_payload:
            voltage = event.raw_payload.get("voltage")
        if voltage is None:
            return None
        try:
            voltage = float(voltage)
        except (TypeError, ValueError):
            return None

        if voltage < 10.0 or voltage > 16.0:
            return self._make_alert(
                event=event,
                rule_id="R007",
                severity="LOW",
                category="TELEMETRY",
                title="Battery voltage anomaly",
                description=f"Battery voltage {voltage}V outside nominal range",
                confidence=0.90,
                indicators=[f"Voltage: {voltage}V"],
                raw_data={"voltage": voltage},
            )
        return None

    def _check_command_outside_mission(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R008: Detect commands that conflict with the mission."""
        if event.event_type not in ("COMMAND", "COMMAND_ACK"):
            return None

        command = None
        if event.command and isinstance(event.command, dict):
            command = event.command.get("command")
        if command is None and event.raw_payload:
            command = event.raw_payload.get("command")
        if command is None:
            return None
        try:
            command = int(command)
        except (TypeError, ValueError):
            return None

        config_commands = {178, 179, 180, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211}
        if command in config_commands:
            return self._make_alert(
                event=event,
                rule_id="R008",
                severity="HIGH",
                category="COMMAND",
                title="Command deviates from mission",
                description=f"Configuration command {command} received outside mission plan",
                confidence=0.90,
                indicators=[f"Command ID: {command}"],
                raw_data={"command": command},
            )
        return None

    def _check_gps_imu_disagreement(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R009: Detect GPS vs barometric altitude disagreement."""
        position = self._get_position(event)
        if not position:
            return None

        gps_alt = position.get("alt")
        baro_alt = None
        if event.raw_payload:
            baro_alt = event.raw_payload.get("baro_alt")
        if gps_alt is None or baro_alt is None:
            return None
        try:
            difference = abs(float(gps_alt) - float(baro_alt))
        except (TypeError, ValueError):
            return None

        if difference > 300.0:
            return self._make_alert(
                event=event,
                rule_id="R009",
                severity="HIGH",
                category="NAVIGATION",
                title="GPS/IMU data inconsistent",
                description=f"GPS altitude differs from barometer by {difference:.1f}m",
                confidence=0.70,
                indicators=[f"GPS alt: {gps_alt}m, Baro alt: {baro_alt}m"],
                raw_data={"gps_alt": gps_alt, "baro_alt": baro_alt, "difference": difference},
            )
        return None

    def _check_timestamp_inconsistency(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R010: Detect timestamps that go backward."""
        last_timestamp = context.get("last_timestamp", 0.0)
        if last_timestamp > 0 and event.timestamp < last_timestamp:
            return self._make_alert(
                event=event,
                rule_id="R010",
                severity="MEDIUM",
                category="COMMUNICATION",
                title="Timestamp inconsistency",
                description=f"Timestamp went backward from {last_timestamp:.2f} to {event.timestamp:.2f}",
                confidence=0.80,
                indicators=[f"Last: {last_timestamp:.2f}s, Current: {event.timestamp:.2f}s"],
                raw_data={"last_timestamp": last_timestamp, "timestamp": event.timestamp},
            )
        if event.timestamp > last_timestamp:
            context["last_timestamp"] = event.timestamp
        return None

    def _check_sensor_range(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R011: Detect sensor values outside physical range."""
        position = self._get_position(event)
        if not position:
            return None

        alt = position.get("alt")
        sats = position.get("sats")
        quality = position.get("gps_quality")

        reason = None
        if alt is not None:
            try:
                if float(alt) > 10000.0:
                    reason = f"Altitude {alt}m exceeds 10000m"
            except (TypeError, ValueError):
                pass
        if reason is None and sats is not None:
            try:
                sats = float(sats)
                if sats < 6.0:
                    reason = f"GPS satellites {sats:.0f} below 6"
            except (TypeError, ValueError):
                pass
        if reason is None and quality is not None:
            try:
                quality = float(quality)
                if quality < 2.0:
                    reason = f"GPS quality {quality:.0f} below 2"
            except (TypeError, ValueError):
                pass

        if reason:
            return self._make_alert(
                event=event,
                rule_id="R011",
                severity="MEDIUM",
                category="TELEMETRY",
                title="Sensor range violation",
                description=reason,
                confidence=0.85,
                indicators=[reason],
                raw_data={"alt": alt, "sats": sats, "gps_quality": quality},
            )
        return None

    def _check_telemetry_gap(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R012: Detect missing telemetry (silent link only)."""
        if event.event_type not in ("HEARTBEAT", "GPS_POSITION", "BATTERY", "GLOBAL_POSITION"):
            return None

        last_telemetry = context.get("last_telemetry_time", 0.0)
        if last_telemetry == 0.0:
            context["last_telemetry_time"] = event.timestamp
            return None

        # Update last-any-event tracking first (link activity)
        last_event_time = context.get("last_event_time", 0.0)

        gap = event.timestamp - last_telemetry
        since_any = event.timestamp - last_event_time if last_event_time > 0 else 0.0
        context["last_telemetry_time"] = event.timestamp
        if gap > 1.0 and since_any > 1.0:
            return self._make_alert(
                event=event,
                rule_id="R012",
                severity="MEDIUM",
                category="COMMUNICATION",
                title="Missing telemetry",
                description=f"Telemetry gap of {gap:.2f}s detected",
                confidence=0.85,
                indicators=[f"Gap: {gap:.2f}s"],
                raw_data={"gap": gap},
            )
        return None

    def _check_mission_deviation(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R013: Detect path deviation from the planned route."""
        if event.event_type not in ("GPS_POSITION", "GLOBAL_POSITION"):
            return None

        planned = context.get("planned_waypoints", [])
        if not planned:
            return None

        position = self._get_position(event)
        if not position:
            return None

        # Deviation to nearest planned waypoint (polyline simplification)
        deviation = min(
            self._haversine(position, wp) for wp in planned if "lat" in wp and "lon" in wp
        )
        if deviation > 50.0:
            return self._make_alert(
                event=event,
                rule_id="R013",
                severity="HIGH",
                category="MISSION",
                title="Mission deviation",
                description=f"Position is {deviation:.1f}m from the planned route",
                confidence=0.90,
                indicators=[f"Deviation: {deviation:.1f}m"],
                raw_data={"deviation": deviation},
            )
        return None

    CRITICAL_PARAMS = {
        "FENCE_ENABLE": "geofence must remain enabled",
        "RTL_ALT": "return-to-launch altitude must not be lowered",
        "FS_BATT_ENABLE": "battery failsafe must not be disabled",
        "GPS_GLITCH_ENABLE": "GPS glitch guard must not be disabled",
        "BARO_GLITCH_ENABLE": "barometer glitch guard must not be disabled",
        "FIRMWARE_VERSION": "firmware image must be authentic",
    }

    def _check_parameter_change(self, event: UAVEvent, context: Dict) -> Optional[SecurityAlert]:
        """R014: Detect unauthorized changes to critical parameters."""
        if event.event_type != "PARAM_VALUE":
            return None

        name = None
        value = None
        if event.raw_payload:
            name = event.raw_payload.get("param_name")
            value = event.raw_payload.get("param_value")
        if name is None:
            return None

        baseline = context.setdefault("param_baseline", {})

        # Record baseline on first sighting
        if name not in baseline or value == baseline[name]:
            baseline[name] = value
            return None

        if name in self.CRITICAL_PARAMS:
            return self._make_alert(
                event=event,
                rule_id="R014",
                severity="HIGH",
                category="INTEGRITY",
                title="Critical parameter changed",
                description=f"Parameter {name} changed from {baseline[name]} to {value}",
                confidence=0.95,
                indicators=[
                    f"Parameter: {name}",
                    f"Change: {baseline[name]} -> {value}",
                ],
                raw_data={"param_name": name, "old_value": baseline[name], "new_value": value},
            )
        return None