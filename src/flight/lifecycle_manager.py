"""Central event-driven Flight Lifecycle Manager for AeroShield + DVD.

Separates two distinct paths:
  A. Flight telemetry path -> ONLY collects/persists samples while a session is active.
  B. Security monitoring path -> ALWAYS active (even while IDLE); idle alerts are
     recorded with ``session_id=None`` so no idle flight session is invented.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Dict, List, Optional

from src.core.db import PlatformDB
from src.flight.log_analyzer import FlightLogAnalyzer
from src.flight.session_manager import FlightSessionManager
from src.flight.state_detector import (
    ACTIVE_SESSION_STATES,
    RULE_LIFECYCLE_COMPATIBILITY,
    FlightStateDetector,
)
from src.flight.telemetry_collector import FlightTelemetryCollector

logger = logging.getLogger(__name__)


class FlightLifecycleManager:
    """Thread-safe coordinator of DVD flight state, sessions, telemetry, and analysis."""

    def __init__(
        self,
        db: PlatformDB,
        drone_id: str = "UAV-01",
        connection_timeout_s: float = 6.0,
        telemetry_interval_s: float = 0.5,
    ):
        self.db = db
        self.drone_id = drone_id
        self.connection_timeout_s = connection_timeout_s
        self.detector = FlightStateDetector()
        self.sessions = FlightSessionManager(db)
        self.collector = FlightTelemetryCollector(self.sessions, sample_interval_s=telemetry_interval_s)
        self.analyzer = FlightLogAnalyzer(db, self.sessions)

        self._lock = threading.RLock()
        self.state: str = "IDLE"
        self.active_session_id: Optional[str] = None
        self._pre_error_state: Optional[str] = None
        self._connection_lost: bool = False
        self._last_heartbeat_ts: float = 0.0
        self._last_heartbeat_wall_ts: float = 0.0
        self._last_mode: str = "UNKNOWN"
        self._last_armed: bool = False
        self._last_waypoint: Optional[int] = None
        self._rejected_transitions: int = 0
        self._recovered_on_startup: List[str] = []
        self._last_transition_ts: float = time.time()
        self._last_completed_session_id: Optional[str] = None
        self._milestones: Dict[str, Optional[float]] = {}

        # Recover cleanly after restarts without leaving phantom active sessions.
        self._recovered_on_startup = self.sessions.recover_on_startup()
        if self._recovered_on_startup:
            logger.info("Marked %d interrupted flight session(s) INCOMPLETE on startup: %s", len(self._recovered_on_startup), self._recovered_on_startup)

    # -- query helpers -------------------------------------------------------

    def is_session_active(self) -> bool:
        with self._lock:
            return self.active_session_id is not None and self.state in ACTIVE_SESSION_STATES

    def get_active_session_id(self) -> Optional[str]:
        with self._lock:
            return self.active_session_id

    def get_display_status(self) -> str:
        with self._lock:
            if self.state == "IDLE":
                return "IDLE"
            if self.state == "ARMED":
                return "ARMED"
            if self.state in ("TAKING_OFF", "AIRBORNE"):
                return "AIRBORNE"
            if self.state == "AUTOPILOT":
                return "AUTOPILOT"
            if self.state == "RETURNING_HOME":
                return "RETURN TO HOME"
            return self.state

    def get_state_snapshot(self, telemetry: Optional[dict] = None) -> dict:
        self.check_connection_health()
        with self._lock:
            active_sess = self.sessions.get_session(self.active_session_id) if self.active_session_id else None
            sess_active = active_sess is not None and self.state in ACTIVE_SESSION_STATES
            last_hb = self._last_heartbeat_wall_ts
            hb_age = round(max(0.0, time.time() - last_hb), 2) if last_hb > 0 else None
            return {
                "drone_id": self.drone_id,
                "state": self.state,
                "display_status": self.get_display_status(),
                "session_active": sess_active,
                "session_id": self.active_session_id if sess_active else None,
                "session_label": "ACTIVE" if sess_active else "NOT ACTIVE",
                "last_completed_session_id": self._last_completed_session_id,
                "armed": self._last_armed,
                "flight_mode": self._last_mode,
                "connection_lost": self._connection_lost,
                "heartbeat_age_s": hb_age,
                "last_transition_ts": self._last_transition_ts,
                "milestones": dict(self._milestones) if sess_active else (
                    {
                        "arm_time": active_sess.get("arm_time"),
                        "takeoff_time": active_sess.get("takeoff_time"),
                        "autopilot_time": active_sess.get("autopilot_time"),
                        "rth_time": active_sess.get("rth_time"),
                        "landing_time": active_sess.get("landing_time"),
                        "disarm_time": active_sess.get("disarm_time"),
                    } if active_sess else {}
                ),
                "idle_message": (
                    None if sess_active
                    else "No active flight session. Telemetry collection is waiting for drone arming."
                ),
                "telemetry_metrics": {
                    "idle_suppressed_count": self.collector.idle_suppressed_count,
                    "active_samples_written": self.collector.active_samples_written,
                    "max_alt_m": active_sess["max_alt_m"] if active_sess else 0.0,
                    "max_speed_ms": active_sess["max_speed_ms"] if active_sess else 0.0,
                    "distance_m": active_sess["distance_m"] if active_sess else 0.0,
                },
                "active_session": active_sess,
                "rejected_transitions": self._rejected_transitions,
                "recovered_on_startup": list(self._recovered_on_startup),
                "active_telemetry": self.collector.get_active_samples(limit=240) if sess_active else [],
            }

    # -- event ingestion hooks -----------------------------------------------

    def on_event(
        self,
        event: Any,
        telemetry: dict,
        *,
        source_ip: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Optional[str]:
        """Process one normalized MAVLink event against the lifecycle state machine.

        Returns the active ``session_id`` (or ``None`` while IDLE).
        """
        ts = float(now if now is not None else (getattr(event, "timestamp", None) or time.time()))
        etype = getattr(event, "event_type", "") or ""
        comp_id = getattr(event, "component_id", None)
        sys_id = getattr(event, "system_id", None)
        is_fc_hb = etype == "HEARTBEAT" and comp_id in (None, 0, 1)

        with self._lock:
            if is_fc_hb:
                self._last_heartbeat_ts = ts
                self._last_heartbeat_wall_ts = time.time()
                # Recover cleanly from connection-loss ERROR without creating a duplicate session!
                if self._connection_lost:
                    self._connection_lost = False
                    if self.active_session_id and self.state == "ERROR":
                        restore = self._pre_error_state or ("ARMED" if getattr(event, "armed", False) else "IDLE")
                        if not getattr(event, "armed", False) and restore != "IDLE":
                            self._apply_transition("DISARMED", ts, "DISARM", "Reconnected with FC disarmed.", telemetry, source_ip=source_ip)
                        else:
                            self._apply_transition(restore, ts, "CONNECTION_RESTORED", f"Link restored; resumed state {restore}.", telemetry, source_ip=source_ip)
                    elif self.state == "ERROR":
                        self.state = "IDLE"

                if getattr(event, "armed", None) is not None:
                    self._last_armed = bool(event.armed)
                if getattr(event, "flight_mode", None):
                    self._last_mode = str(event.flight_mode)

            mode = str(telemetry.get("flight_mode") or self._last_mode or "UNKNOWN").upper()
            armed = telemetry.get("armed") if is_fc_hb else self._last_armed
            vel = telemetry.get("velocity") or {}

            decision = self.detector.evaluate(
                self.state,
                armed=armed if is_fc_hb else None if armed is None else bool(armed),
                flight_mode=mode,
                rel_alt_m=telemetry.get("relative_alt"),
                climb_rate_mps=telemetry.get("climb_rate"),
                vz_down_mps=vel.get("vz"),
                max_alt_m=self.collector.max_alt_m,
                is_fc_heartbeat=is_fc_hb,
            )

            if decision is not None:
                if not self.detector.is_valid_transition(self.state, decision.next_state):
                    self._rejected_transitions += 1
                    logger.debug("Rejected invalid lifecycle transition %s -> %s", self.state, decision.next_state)
                else:
                    self._apply_transition(
                        decision.next_state,
                        ts,
                        decision.event_type,
                        decision.reason,
                        telemetry,
                        metadata=decision.metadata,
                        source_ip=source_ip,
                        system_id=sys_id,
                    )

            # Track waypoint changes during active AUTOPILOT session
            wp = telemetry.get("current_waypoint")
            if self.active_session_id and etype == "MISSION_STATE" and wp is not None and wp != self._last_waypoint:
                self._last_waypoint = int(wp)
                self.sessions.record_event(
                    session_id=self.active_session_id,
                    drone_id=self.drone_id,
                    timestamp=ts,
                    event_type="MISSION_WAYPOINT",
                    from_state=self.state,
                    to_state=self.state,
                    source="fc-telemetry",
                    system_id=sys_id,
                    severity="INFO",
                    summary=f"Active mission waypoint reached: WP{wp} (mode {mode})",
                    telemetry=self.collector.build_sample(telemetry, ts, source_ip=source_ip),
                    metadata={"waypoint": int(wp), "mode": mode},
                )

            # Event-driven telemetry: ONLY persist while session is active!
            self.collector.record_if_active(
                telemetry,
                ts,
                source_ip=source_ip,
                force=(decision is not None),
            )
            return self.active_session_id

    def _apply_transition(
        self,
        next_state: str,
        ts: float,
        event_type: str,
        reason: str,
        telemetry: dict,
        metadata: Optional[dict] = None,
        source_ip: Optional[str] = None,
        system_id: Optional[int] = None,
    ) -> None:
        prev_state = self.state
        meta = dict(metadata or {})
        mode = str(telemetry.get("flight_mode") or self._last_mode or "UNKNOWN").upper()

        # Starting a fresh flight session strictly on confirmed ARM transition
        if next_state == "ARMED" and self.active_session_id is None:
            sess = self.sessions.create_session(
                drone_id=self.drone_id,
                initial_mode=mode,
                initial_state={
                    "mode": mode,
                    "position": telemetry.get("position"),
                    "relative_alt": telemetry.get("relative_alt"),
                    "battery": telemetry.get("battery"),
                    "gps_quality": telemetry.get("gps_quality"),
                },
                timestamp=ts,
            )
            self.active_session_id = sess["session_id"]
            self._milestones = {"arm_time": ts}
            self._last_waypoint = telemetry.get("current_waypoint")
            self.collector.start_session(self.active_session_id)
            self.state = "ARMED"
            self._last_transition_ts = ts
            self.sessions.record_event(
                session_id=self.active_session_id,
                drone_id=self.drone_id,
                timestamp=ts,
                event_type="ARM",
                from_state=prev_state,
                to_state="ARMED",
                source="fc-heartbeat",
                system_id=system_id,
                severity="INFO",
                summary=reason,
                telemetry=self.collector.build_sample(telemetry, ts, source_ip=source_ip),
                metadata=meta,
            )
            self.collector.record_if_active(telemetry, ts, source_ip=source_ip, force=True)
            return

        sid = self.active_session_id
        self.state = next_state
        self._last_transition_ts = ts

        milestone_map = {
            "TAKING_OFF": "takeoff_time",
            "AIRBORNE": "takeoff_time",
            "AUTOPILOT": "autopilot_time",
            "RETURNING_HOME": "rth_time",
            "LANDING": "landing_time",
            "DISARMED": "disarm_time",
        }
        mfield = milestone_map.get(next_state)
        if mfield and mfield not in self._milestones:
            self._milestones[mfield] = ts

        if sid:
            self.sessions.record_event(
                session_id=sid,
                drone_id=self.drone_id,
                timestamp=ts,
                event_type=event_type,
                from_state=prev_state,
                to_state=next_state,
                source="fc-telemetry",
                system_id=system_id,
                severity="HIGH" if meta.get("unexpected_disarm") else "INFO",
                summary=reason,
                telemetry=self.collector.build_sample(telemetry, ts, source_ip=source_ip),
                metadata=meta,
            )

            if next_state == "DISARMED":
                self.collector.record_if_active(telemetry, ts, source_ip=source_ip, force=True)
                unexpected = bool(meta.get("unexpected_disarm"))
                if unexpected:
                    self.sessions.update_session_state(
                        sid,
                        state="INCOMPLETE",
                        timestamp=ts,
                        current_mode=mode,
                        completed=False,
                        incomplete_reason=reason,
                        mark_end=True,
                        milestone_field="disarm_time",
                    )
                    self.sessions.record_event(
                        session_id=sid,
                        drone_id=self.drone_id,
                        timestamp=ts,
                        event_type="STATE_TRANSITION",
                        from_state="DISARMED",
                        to_state="INCOMPLETE",
                        source="lifecycle-manager",
                        system_id=system_id,
                        severity="HIGH",
                        summary=f"Flight ended abnormally: {reason}",
                        telemetry={},
                        metadata=meta,
                    )
                else:
                    self.sessions.update_session_state(
                        sid,
                        state="COMPLETED",
                        timestamp=ts,
                        current_mode=mode,
                        completed=True,
                        mark_end=True,
                        milestone_field="disarm_time",
                    )
                    self.sessions.record_event(
                        session_id=sid,
                        drone_id=self.drone_id,
                        timestamp=ts,
                        event_type="STATE_TRANSITION",
                        from_state="DISARMED",
                        to_state="COMPLETED",
                        source="lifecycle-manager",
                        system_id=system_id,
                        severity="INFO",
                        summary=f"Flight session {sid} completed cleanly.",
                        telemetry={},
                        metadata={"max_alt_m": round(self.collector.max_alt_m, 2), "distance_m": round(self.collector.distance_m, 2)},
                    )
                self._last_completed_session_id = sid
                self.collector.end_session(sid)
                self.active_session_id = None
                self.state = "IDLE"
                self._milestones = {}
                self._last_waypoint = None
                self._pre_error_state = None
            else:
                self.sessions.update_session_state(
                    sid,
                    state=next_state,
                    timestamp=ts,
                    current_mode=mode,
                    milestone_field=mfield,
                )

    def reset_from_simulator(
        self,
        reason: str = "DVD simulator reset by operator.",
        now: Optional[float] = None,
    ) -> Optional[str]:
        """Close any active/ERROR session cleanly as INCOMPLETE and return to IDLE on explicit DVD Reset."""
        ts = float(now if now is not None else time.time())
        with self._lock:
            closed_sid = self.active_session_id
            prev = self.state
            if closed_sid:
                self.sessions.update_session_state(
                    closed_sid,
                    state="INCOMPLETE",
                    timestamp=ts,
                    completed=False,
                    incomplete_reason=reason,
                    mark_end=True,
                )
                self.sessions.record_event(
                    session_id=closed_sid,
                    drone_id=self.drone_id,
                    timestamp=ts,
                    event_type="SIMULATOR_RESET",
                    from_state=prev,
                    to_state="INCOMPLETE",
                    source="dvd-simulator",
                    system_id=None,
                    severity="INFO",
                    summary=reason,
                    telemetry={},
                    metadata={"previous_state": prev},
                )
                self.collector.end_session(closed_sid)
                self._last_completed_session_id = closed_sid
            self.active_session_id = None
            self.state = "IDLE"
            self._pre_error_state = None
            self._connection_lost = False
            self._last_heartbeat_ts = 0.0
            self._last_heartbeat_wall_ts = 0.0
            self._last_armed = False
            self._last_mode = "UNKNOWN"
            self._last_waypoint = None
            self._milestones = {}
            self._last_transition_ts = ts
            return closed_sid

    def check_connection_health(self, now: Optional[float] = None) -> bool:
        """Detect link interruption during an active session without duplicating or losing it."""
        ts = float(now if now is not None else time.time())
        with self._lock:
            ref_hb = self._last_heartbeat_ts if now is not None else self._last_heartbeat_wall_ts
            if ref_hb <= 0:
                return False
            age = ts - ref_hb
            if age > self.connection_timeout_s and not self._connection_lost:
                self._connection_lost = True
                if self.active_session_id and self.state in ACTIVE_SESSION_STATES and self.state != "ERROR":
                    self._pre_error_state = self.state
                    prev = self.state
                    self.state = "ERROR"
                    self._last_transition_ts = ts
                    self.sessions.update_session_state(
                        self.active_session_id,
                        state="ERROR",
                        timestamp=ts,
                        incomplete_reason=f"Telemetry connection lost ({age:.1f}s without FC heartbeat).",
                    )
                    self.sessions.record_event(
                        session_id=self.active_session_id,
                        drone_id=self.drone_id,
                        timestamp=ts,
                        event_type="CONNECTION_LOST",
                        from_state=prev,
                        to_state="ERROR",
                        source="heartbeat-watchdog",
                        system_id=None,
                        severity="HIGH",
                        summary=f"DVD/FC heartbeat lost for {age:.1f}s during active state {prev}.",
                        telemetry={},
                        metadata={"heartbeat_age_s": round(age, 2), "previous_state": prev},
                    )
                return True
            return self._connection_lost

    def record_security_alert(
        self,
        alert: Any,
        *,
        source_ip: str = "",
        risk_score: float = 0.0,
        evidence_id: Optional[str] = None,
        system_id: Optional[int] = None,
        telemetry: Optional[dict] = None,
    ) -> Optional[str]:
        """Record a real-time security alert in either active flight session or idle (session_id=None)."""
        with self._lock:
            sid = self.active_session_id
        self.sessions.record_event(
            session_id=sid,
            drone_id=getattr(alert, "drone_id", self.drone_id),
            timestamp=float(getattr(alert, "timestamp", time.time())),
            event_type="SECURITY_ALERT",
            from_state=self.state,
            to_state=self.state,
            source=f"ids:{getattr(alert, 'rule_id', 'UNKNOWN')}",
            system_id=system_id,
            severity=str(getattr(alert, "severity", "MEDIUM")),
            rule_id=str(getattr(alert, "rule_id", "")),
            evidence_id=evidence_id,
            summary=str(getattr(alert, "description", "")),
            telemetry=(telemetry or {}) if sid else {},
            metadata={
                "alert_id": getattr(alert, "alert_id", None),
                "source_ip": source_ip,
                "risk_score": round(float(risk_score or 0.0), 2),
                "category": getattr(alert, "category", ""),
                "idle_detection": sid is None,
            },
        )
        if sid and risk_score > 0:
            self.sessions.update_session_metrics(
                sid,
                max_alt_m=self.collector.max_alt_m,
                max_speed_ms=self.collector.max_speed_ms,
                distance_m=self.collector.distance_m,
                peak_risk_score=float(risk_score),
            )
        return sid

    def analyze_session(self, session_id: str) -> Optional[dict]:
        report = self.analyzer.analyze_session(session_id, persist=True)
        if report:
            self.sessions.record_event(
                session_id=session_id,
                drone_id=report.get("drone_id", self.drone_id),
                timestamp=time.time(),
                event_type="ANALYZE_LOGS",
                from_state=report.get("session_state"),
                to_state=report.get("session_state"),
                source="log-analyzer",
                severity="INFO",
                summary=(
                    f"Generated flight analysis report {report.get('report_id')}: "
                    f"verdict={report['final_security_assessment']['verdict']}"
                ),
                metadata={"report_id": report.get("report_id")},
            )
        return report

    @staticmethod
    def get_rule_compatibility_matrix() -> List[dict]:
        return list(RULE_LIFECYCLE_COMPATIBILITY)
