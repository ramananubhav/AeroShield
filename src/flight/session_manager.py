"""SQLite-backed Flight Session persistence with restart recovery and isolation."""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.core.db import PlatformDB
from src.flight.state_detector import ACTIVE_SESSION_STATES


def _iso_utc(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


class FlightSessionManager:
    """Persists isolated flight sessions, lifecycle events, telemetry, and reports."""

    def __init__(self, db: PlatformDB):
        self.db = db
        self._seq_cache: int = 0

    @staticmethod
    def _row_to_session(row) -> dict:
        start_t = float(row["start_time"])
        end_t = float(row["end_time"]) if row["end_time"] is not None else None
        duration = round(max(0.0, (end_t if end_t is not None else time.time()) - start_t), 2)
        return {
            "session_id": row["session_id"],
            "drone_id": row["drone_id"],
            "state": row["state"],
            "active": row["state"] in ACTIVE_SESSION_STATES,
            "completed": bool(row["completed"]),
            "incomplete_reason": row["incomplete_reason"] or "",
            "start_time": start_t,
            "start_time_iso": _iso_utc(start_t),
            "arm_time": row["arm_time"],
            "arm_time_iso": _iso_utc(row["arm_time"]),
            "takeoff_time": row["takeoff_time"],
            "takeoff_time_iso": _iso_utc(row["takeoff_time"]),
            "autopilot_time": row["autopilot_time"],
            "autopilot_time_iso": _iso_utc(row["autopilot_time"]),
            "rth_time": row["rth_time"],
            "rth_time_iso": _iso_utc(row["rth_time"]),
            "landing_time": row["landing_time"],
            "landing_time_iso": _iso_utc(row["landing_time"]),
            "disarm_time": row["disarm_time"],
            "disarm_time_iso": _iso_utc(row["disarm_time"]),
            "end_time": end_t,
            "end_time_iso": _iso_utc(end_t),
            "duration_s": duration,
            "initial_mode": row["initial_mode"],
            "current_mode": row["current_mode"],
            "max_alt_m": round(float(row["max_alt_m"] or 0.0), 3),
            "max_speed_ms": round(float(row["max_speed_ms"] or 0.0), 3),
            "distance_m": round(float(row["distance_m"] or 0.0), 2),
            "telemetry_count": int(row["telemetry_count"] or 0),
            "event_count": int(row["event_count"] or 0),
            "alert_count": int(row["alert_count"] or 0),
            "peak_risk_score": round(float(row["peak_risk_score"] or 0.0), 2),
            "initial_state": json.loads(row["initial_state_json"] or "{}"),
            "summary": json.loads(row["summary_json"] or "{}"),
            "updated_at": float(row["updated_at"]),
        }

    @staticmethod
    def _row_to_event(row) -> dict:
        return {
            "event_id": row["event_id"],
            "session_id": row["session_id"],
            "drone_id": row["drone_id"],
            "timestamp": float(row["timestamp"]),
            "timestamp_iso": _iso_utc(float(row["timestamp"])),
            "event_type": row["event_type"],
            "from_state": row["from_state"],
            "to_state": row["to_state"],
            "source": row["source"],
            "system_id": row["system_id"],
            "severity": row["severity"],
            "rule_id": row["rule_id"],
            "evidence_id": row["evidence_id"],
            "summary": row["summary"],
            "telemetry": json.loads(row["telemetry_json"] or "{}"),
            "metadata": json.loads(row["metadata_json"] or "{}"),
        }

    def recover_on_startup(self, reason: str = "Interrupted by application restart") -> List[str]:
        """Mark any leftover non-terminal sessions as INCOMPLETE so no phantom sessions stay active."""
        now = time.time()
        recovered: List[str] = []
        placeholders = ",".join("?" for _ in ACTIVE_SESSION_STATES)
        with self.db.connect() as conn:
            rows = conn.execute(
                f"SELECT session_id, state FROM flight_sessions WHERE state IN ({placeholders})",
                tuple(ACTIVE_SESSION_STATES),
            ).fetchall()
            for row in rows:
                sid = str(row["session_id"])
                prev = str(row["state"])
                conn.execute(
                    """
                    UPDATE flight_sessions
                    SET state='INCOMPLETE', completed=0, incomplete_reason=?, end_time=COALESCE(end_time, ?), updated_at=?
                    WHERE session_id=?
                    """,
                    (reason, now, now, sid),
                )
                self._insert_event(
                    conn,
                    session_id=sid,
                    drone_id="UAV-01",
                    ts=now,
                    event_type="SESSION_RECOVERED",
                    from_state=prev,
                    to_state="INCOMPLETE",
                    source="lifecycle-manager",
                    system_id=None,
                    severity="MEDIUM",
                    rule_id=None,
                    evidence_id=None,
                    summary=f"Session marked INCOMPLETE on startup: {reason}",
                    telemetry={},
                    metadata={"previous_state": prev},
                )
                recovered.append(sid)
        return recovered

    def get_active_session(self) -> Optional[dict]:
        placeholders = ",".join("?" for _ in ACTIVE_SESSION_STATES)
        with self.db.connect() as conn:
            row = conn.execute(
                f"SELECT * FROM flight_sessions WHERE state IN ({placeholders}) ORDER BY start_time DESC LIMIT 1",
                tuple(ACTIVE_SESSION_STATES),
            ).fetchone()
            return self._row_to_session(row) if row else None

    def create_session(
        self,
        *,
        drone_id: str,
        initial_mode: str,
        initial_state: dict,
        timestamp: Optional[float] = None,
    ) -> dict:
        """Create a new unique flight session, returning the existing active one if already open."""
        existing = self.get_active_session()
        if existing is not None:
            return existing

        ts = float(timestamp if timestamp is not None else time.time())
        stamp = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y%m%d-%H%M%S")
        with self.db.connect() as conn:
            # Double-check atomically inside lock to prevent duplicate active sessions.
            placeholders = ",".join("?" for _ in ACTIVE_SESSION_STATES)
            dup = conn.execute(
                f"SELECT * FROM flight_sessions WHERE state IN ({placeholders}) ORDER BY start_time DESC LIMIT 1",
                tuple(ACTIVE_SESSION_STATES),
            ).fetchone()
            if dup is not None:
                return self._row_to_session(dup)

            self._seq_cache += 1
            suffix = f"{self._seq_cache:03d}-{uuid.uuid4().hex[:4].upper()}"
            sid = f"FLT-{stamp}-{suffix}"
            conn.execute(
                """
                INSERT INTO flight_sessions (
                    session_id, drone_id, state, start_time, arm_time,
                    initial_mode, current_mode, initial_state_json, updated_at
                ) VALUES (?, ?, 'ARMED', ?, ?, ?, ?, ?, ?)
                """,
                (
                    sid,
                    drone_id,
                    ts,
                    ts,
                    initial_mode,
                    initial_mode,
                    json.dumps(initial_state or {}, default=str),
                    ts,
                ),
            )
            row = conn.execute("SELECT * FROM flight_sessions WHERE session_id=?", (sid,)).fetchone()
            return self._row_to_session(row)

    def update_session_state(
        self,
        session_id: str,
        *,
        state: str,
        timestamp: float,
        current_mode: Optional[str] = None,
        completed: Optional[bool] = None,
        incomplete_reason: Optional[str] = None,
        mark_end: bool = False,
        milestone_field: Optional[str] = None,
    ) -> Optional[dict]:
        sets = ["state=?", "updated_at=?"]
        params: List[Any] = [state, timestamp]
        if current_mode:
            sets.append("current_mode=?")
            params.append(current_mode)
        if completed is not None:
            sets.append("completed=?")
            params.append(1 if completed else 0)
        if incomplete_reason is not None:
            sets.append("incomplete_reason=?")
            params.append(incomplete_reason)
        if mark_end:
            sets.append("end_time=?")
            params.append(timestamp)
        if milestone_field in ("arm_time", "takeoff_time", "autopilot_time", "rth_time", "landing_time", "disarm_time"):
            sets.append(f"{milestone_field}=COALESCE({milestone_field}, ?)")
            params.append(timestamp)
        params.append(session_id)
        with self.db.connect() as conn:
            conn.execute(f"UPDATE flight_sessions SET {', '.join(sets)} WHERE session_id=?", tuple(params))
            row = conn.execute("SELECT * FROM flight_sessions WHERE session_id=?", (session_id,)).fetchone()
            return self._row_to_session(row) if row else None

    def update_session_metrics(
        self,
        session_id: str,
        *,
        max_alt_m: float,
        max_speed_ms: float,
        distance_m: float,
        current_mode: Optional[str] = None,
        peak_risk_score: Optional[float] = None,
    ) -> None:
        with self.db.connect() as conn:
            if peak_risk_score is not None:
                conn.execute(
                    """
                    UPDATE flight_sessions
                    SET max_alt_m=MAX(max_alt_m, ?),
                        max_speed_ms=MAX(max_speed_ms, ?),
                        distance_m=?,
                        current_mode=COALESCE(?, current_mode),
                        peak_risk_score=MAX(peak_risk_score, ?),
                        updated_at=?
                    WHERE session_id=?
                    """,
                    (max_alt_m, max_speed_ms, distance_m, current_mode, peak_risk_score, time.time(), session_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE flight_sessions
                    SET max_alt_m=MAX(max_alt_m, ?),
                        max_speed_ms=MAX(max_speed_ms, ?),
                        distance_m=?,
                        current_mode=COALESCE(?, current_mode),
                        updated_at=?
                    WHERE session_id=?
                    """,
                    (max_alt_m, max_speed_ms, distance_m, current_mode, time.time(), session_id),
                )

    def _insert_event(
        self,
        conn,
        *,
        session_id: Optional[str],
        drone_id: str,
        ts: float,
        event_type: str,
        from_state: Optional[str],
        to_state: Optional[str],
        source: str,
        system_id: Optional[int],
        severity: str,
        rule_id: Optional[str],
        evidence_id: Optional[str],
        summary: str,
        telemetry: dict,
        metadata: dict,
    ) -> str:
        eid = f"FEV-{int(ts * 1000)}-{uuid.uuid4().hex[:6].upper()}"
        conn.execute(
            """
            INSERT INTO flight_events (
                event_id, session_id, drone_id, timestamp, event_type,
                from_state, to_state, source, system_id, severity,
                rule_id, evidence_id, summary, telemetry_json, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                eid,
                session_id,
                drone_id,
                ts,
                event_type,
                from_state,
                to_state,
                source,
                system_id,
                severity,
                rule_id,
                evidence_id,
                summary,
                json.dumps(telemetry or {}, default=str),
                json.dumps(metadata or {}, default=str),
            ),
        )
        if session_id:
            if event_type == "SECURITY_ALERT":
                conn.execute(
                    "UPDATE flight_sessions SET event_count=event_count+1, alert_count=alert_count+1, updated_at=? WHERE session_id=?",
                    (ts, session_id),
                )
            else:
                conn.execute(
                    "UPDATE flight_sessions SET event_count=event_count+1, updated_at=? WHERE session_id=?",
                    (ts, session_id),
                )
        return eid

    def record_event(
        self,
        *,
        session_id: Optional[str],
        drone_id: str = "UAV-01",
        timestamp: Optional[float] = None,
        event_type: str,
        from_state: Optional[str] = None,
        to_state: Optional[str] = None,
        source: str = "lifecycle-manager",
        system_id: Optional[int] = None,
        severity: str = "INFO",
        rule_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        summary: str,
        telemetry: Optional[dict] = None,
        metadata: Optional[dict] = None,
    ) -> str:
        ts = float(timestamp if timestamp is not None else time.time())
        with self.db.connect() as conn:
            return self._insert_event(
                conn,
                session_id=session_id,
                drone_id=drone_id,
                ts=ts,
                event_type=event_type,
                from_state=from_state,
                to_state=to_state,
                source=source,
                system_id=system_id,
                severity=severity,
                rule_id=rule_id,
                evidence_id=evidence_id,
                summary=summary,
                telemetry=telemetry or {},
                metadata=metadata or {},
            )

    def record_telemetry_sample(self, session_id: str, sample: dict) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO flight_telemetry (
                    session_id, timestamp, flight_mode, armed,
                    lat, lon, alt_amsl, rel_alt,
                    vx, vy, vz, groundspeed, airspeed, climb_rate,
                    heading, roll, pitch, yaw,
                    voltage, current, remaining,
                    gps_fix, satellites, hdop, current_waypoint, source_ip
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    float(sample["timestamp"]),
                    sample.get("flight_mode"),
                    1 if sample.get("armed") else 0,
                    sample.get("lat"),
                    sample.get("lon"),
                    sample.get("alt_amsl"),
                    sample.get("rel_alt"),
                    sample.get("vx"),
                    sample.get("vy"),
                    sample.get("vz"),
                    sample.get("groundspeed"),
                    sample.get("airspeed"),
                    sample.get("climb_rate"),
                    sample.get("heading"),
                    sample.get("roll"),
                    sample.get("pitch"),
                    sample.get("yaw"),
                    sample.get("voltage"),
                    sample.get("current"),
                    sample.get("remaining"),
                    sample.get("gps_fix"),
                    sample.get("satellites"),
                    sample.get("hdop"),
                    sample.get("current_waypoint"),
                    sample.get("source_ip"),
                ),
            )
            conn.execute(
                "UPDATE flight_sessions SET telemetry_count=telemetry_count+1, updated_at=? WHERE session_id=?",
                (float(sample["timestamp"]), session_id),
            )

    def list_sessions(self, limit: int = 50) -> List[dict]:
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM flight_sessions ORDER BY start_time DESC LIMIT ?",
                (max(1, min(int(limit), 200)),),
            ).fetchall()
            return [self._row_to_session(r) for r in rows]

    def get_session(self, session_id: str) -> Optional[dict]:
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM flight_sessions WHERE session_id=?", (session_id,)).fetchone()
            return self._row_to_session(row) if row else None

    def get_session_events(self, session_id: str, limit: int = 500) -> List[dict]:
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM flight_events WHERE session_id=? ORDER BY timestamp ASC LIMIT ?",
                (session_id, max(1, min(int(limit), 2000))),
            ).fetchall()
            return [self._row_to_event(r) for r in rows]

    def get_idle_security_events(self, limit: int = 200) -> List[dict]:
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM flight_events WHERE session_id IS NULL ORDER BY timestamp DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
            return [self._row_to_event(r) for r in rows]

    def get_session_telemetry(self, session_id: str, limit: int = 1000) -> List[dict]:
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM flight_telemetry WHERE session_id=? ORDER BY timestamp ASC LIMIT ?",
                (session_id, max(1, min(int(limit), 5000))),
            ).fetchall()
            return [dict(r) for r in rows]

    def save_analysis_report(self, session_id: str, report: dict) -> str:
        ts = time.time()
        rid = f"FLR-{session_id}-{uuid.uuid4().hex[:6].upper()}"
        payload = {**report, "report_id": rid, "generated_at": ts, "generated_at_iso": _iso_utc(ts)}
        with self.db.connect() as conn:
            conn.execute(
                "INSERT INTO flight_analysis_reports (report_id, session_id, generated_at, report_json) VALUES (?, ?, ?, ?)",
                (rid, session_id, ts, json.dumps(payload, default=str)),
            )
            conn.execute(
                "UPDATE flight_sessions SET summary_json=?, updated_at=? WHERE session_id=?",
                (
                    json.dumps(
                        {
                            "last_report_id": rid,
                            "verdict": (payload.get("final_security_assessment") or {}).get("verdict"),
                            "analyzed_at": ts,
                        }
                    ),
                    ts,
                    session_id,
                ),
            )
        return rid

    def get_latest_analysis_report(self, session_id: str) -> Optional[dict]:
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM flight_analysis_reports WHERE session_id=? ORDER BY generated_at DESC LIMIT 1",
                (session_id,),
            ).fetchone()
            return json.loads(row["report_json"]) if row else None
