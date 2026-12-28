"""Lightweight thread-safe SQLite storage helper for AeroShield platform state.

Uses WAL mode and parameterized queries for assessment findings, persistent
incident records, and digital forensics metadata/chain-of-custody.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

DEFAULT_DB_PATH = Path(os.environ.get("AEROSHIELD_DB_PATH", "runs/aeroshield.db"))

_LOCK = threading.RLock()


class PlatformDB:
    """Thread-safe SQLite wrapper sharing a single file across AeroShield modules."""

    def __init__(self, db_path: Path | str | None = None):
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = _LOCK
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS assessment_runs (
                    run_id TEXT PRIMARY KEY,
                    started_at REAL NOT NULL,
                    completed_at REAL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    findings_total INTEGER NOT NULL DEFAULT 0,
                    confirmed_count INTEGER NOT NULL DEFAULT 0,
                    potential_count INTEGER NOT NULL DEFAULT 0,
                    informational_count INTEGER NOT NULL DEFAULT 0,
                    summary_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS vulnerability_findings (
                    finding_id TEXT PRIMARY KEY,
                    run_id TEXT,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    affected_component TEXT NOT NULL,
                    evidence_json TEXT NOT NULL DEFAULT '{}',
                    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
                    severity TEXT NOT NULL,
                    cvss_score REAL,
                    cvss_vector TEXT,
                    classification TEXT NOT NULL,
                    potential_impact TEXT NOT NULL,
                    recommended_mitigation TEXT NOT NULL,
                    verification_status TEXT NOT NULL DEFAULT 'OPEN',
                    analyst_note TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'automated-scan',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    drone_id TEXT NOT NULL,
                    primary_rule_id TEXT NOT NULL,
                    rule_ids_json TEXT NOT NULL DEFAULT '[]',
                    alert_ids_json TEXT NOT NULL DEFAULT '[]',
                    finding_ids_json TEXT NOT NULL DEFAULT '[]',
                    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
                    source_ips_json TEXT NOT NULL DEFAULT '[]',
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    tactic TEXT NOT NULL DEFAULT '',
                    technique TEXT NOT NULL DEFAULT '',
                    playbook TEXT NOT NULL DEFAULT '',
                    highest_severity TEXT NOT NULL,
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    risk_explanation_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'DETECTED',
                    analyst TEXT,
                    resolution_summary TEXT NOT NULL DEFAULT '',
                    notes_json TEXT NOT NULL DEFAULT '[]',
                    timeline_json TEXT NOT NULL DEFAULT '[]',
                    alert_count INTEGER NOT NULL DEFAULT 0,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS evidence_records (
                    evidence_id TEXT PRIMARY KEY,
                    seq INTEGER NOT NULL UNIQUE,
                    artifact_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    provenance_json TEXT NOT NULL DEFAULT '{}',
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    file_path TEXT,
                    file_sha256 TEXT,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    manifest_hmac TEXT NOT NULL,
                    finding_ids_json TEXT NOT NULL DEFAULT '[]',
                    incident_ids_json TEXT NOT NULL DEFAULT '[]',
                    timestamp REAL NOT NULL,
                    timestamp_iso TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS custody_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    evidence_id TEXT,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    timestamp_iso TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS flight_sessions (
                    session_id TEXT PRIMARY KEY,
                    drone_id TEXT NOT NULL DEFAULT 'UAV-01',
                    state TEXT NOT NULL,
                    start_time REAL NOT NULL,
                    arm_time REAL,
                    takeoff_time REAL,
                    autopilot_time REAL,
                    rth_time REAL,
                    landing_time REAL,
                    disarm_time REAL,
                    end_time REAL,
                    completed INTEGER NOT NULL DEFAULT 0,
                    incomplete_reason TEXT NOT NULL DEFAULT '',
                    initial_mode TEXT NOT NULL DEFAULT 'UNKNOWN',
                    current_mode TEXT NOT NULL DEFAULT 'UNKNOWN',
                    max_alt_m REAL NOT NULL DEFAULT 0.0,
                    max_speed_ms REAL NOT NULL DEFAULT 0.0,
                    distance_m REAL NOT NULL DEFAULT 0.0,
                    telemetry_count INTEGER NOT NULL DEFAULT 0,
                    event_count INTEGER NOT NULL DEFAULT 0,
                    alert_count INTEGER NOT NULL DEFAULT 0,
                    peak_risk_score REAL NOT NULL DEFAULT 0.0,
                    initial_state_json TEXT NOT NULL DEFAULT '{}',
                    summary_json TEXT NOT NULL DEFAULT '{}',
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS flight_events (
                    event_id TEXT PRIMARY KEY,
                    session_id TEXT,
                    drone_id TEXT NOT NULL DEFAULT 'UAV-01',
                    timestamp REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    from_state TEXT,
                    to_state TEXT,
                    source TEXT NOT NULL,
                    system_id INTEGER,
                    severity TEXT NOT NULL DEFAULT 'INFO',
                    rule_id TEXT,
                    evidence_id TEXT,
                    summary TEXT NOT NULL,
                    telemetry_json TEXT NOT NULL DEFAULT '{}',
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS flight_telemetry (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    flight_mode TEXT,
                    armed INTEGER NOT NULL DEFAULT 0,
                    lat REAL,
                    lon REAL,
                    alt_amsl REAL,
                    rel_alt REAL,
                    vx REAL,
                    vy REAL,
                    vz REAL,
                    groundspeed REAL,
                    airspeed REAL,
                    climb_rate REAL,
                    heading REAL,
                    roll REAL,
                    pitch REAL,
                    yaw REAL,
                    voltage REAL,
                    current REAL,
                    remaining INTEGER,
                    gps_fix INTEGER,
                    satellites INTEGER,
                    hdop REAL,
                    current_waypoint INTEGER,
                    source_ip TEXT
                );

                CREATE TABLE IF NOT EXISTS flight_analysis_reports (
                    report_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    generated_at REAL NOT NULL,
                    report_json TEXT NOT NULL
                );
                """
            )
            # Safe additive migrations for existing DBs (nullable session correlation).
            for table, column, ddl in (
                ("incidents", "flight_session_id", "TEXT"),
                ("evidence_records", "flight_session_id", "TEXT"),
            ):
                cols = {
                    r["name"]
                    for r in conn.execute(f"PRAGMA table_info({table})").fetchall()
                }
                if column not in cols:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
            conn.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_flight_sessions_state ON flight_sessions(state);
                CREATE INDEX IF NOT EXISTS idx_flight_events_session ON flight_events(session_id, timestamp);
                CREATE INDEX IF NOT EXISTS idx_flight_telemetry_session ON flight_telemetry(session_id, timestamp);
                CREATE INDEX IF NOT EXISTS idx_flight_reports_session ON flight_analysis_reports(session_id, generated_at);
                CREATE INDEX IF NOT EXISTS idx_incidents_session ON incidents(flight_session_id);
                CREATE INDEX IF NOT EXISTS idx_evidence_session ON evidence_records(flight_session_id);
                """
            )

    def health(self) -> dict:
        try:
            with self.connect() as conn:
                counts = {}
                for tbl in (
                    "assessment_runs",
                    "vulnerability_findings",
                    "incidents",
                    "evidence_records",
                    "custody_log",
                    "flight_sessions",
                    "flight_events",
                    "flight_telemetry",
                    "flight_analysis_reports",
                ):
                    row = conn.execute(f"SELECT COUNT(*) AS c FROM {tbl}").fetchone()
                    counts[tbl] = int(row["c"]) if row else 0
            return {"ok": True, "path": str(self.db_path), "counts": counts}
        except Exception as exc:
            return {"ok": False, "path": str(self.db_path), "error": str(exc)}
