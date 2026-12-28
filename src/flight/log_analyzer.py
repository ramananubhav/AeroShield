"""Read-only post-flight security log analyzer correlating telemetry, IDS, incidents, and forensics.

Upstream DVD's ``/opt/gcs/stages/post-flight-analysis.py`` is empty (0 bytes);
AeroShield implements real post-flight analysis strictly scoped to a single
``session_id`` without modifying original forensic evidence.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from typing import Any, Dict, List, Optional

from src.core.db import PlatformDB
from src.flight.session_manager import FlightSessionManager
from src.security.mitre_ics import get_mitre_for_rule

_TELEMETRY_ANOMALY_RULES = frozenset({"R001", "R002", "R003", "R007", "R009", "R011", "R013"})
_NETWORK_SECURITY_RULES = frozenset({"R004", "R005", "R006", "R008", "R010", "R012", "R014"})


def _downsample(items: List[dict], max_points: int = 240) -> List[dict]:
    if len(items) <= max_points:
        return items
    step = len(items) / float(max_points)
    return [items[int(i * step)] for i in range(max_points)]


class FlightLogAnalyzer:
    """Builds the 13-section Flight Security Analysis Report for a flight session."""

    def __init__(self, db: PlatformDB, sessions: FlightSessionManager):
        self.db = db
        self.sessions = sessions

    def analyze_session(self, session_id: str, persist: bool = True) -> Optional[dict]:
        session = self.sessions.get_session(session_id)
        if not session:
            return None

        events = self.sessions.get_session_events(session_id, limit=2000)
        telemetry = self.sessions.get_session_telemetry(session_id, limit=5000)

        t_start = float(session["start_time"])
        t_end = float(session["end_time"]) if session["end_time"] is not None else time.time()

        # Fetch correlated incidents and evidence (read-only; never overwrites originals!)
        with self.db.connect() as conn:
            inc_rows = conn.execute(
                """
                SELECT incident_id, primary_rule_id, title, category, highest_severity,
                       risk_score, status, source_ips_json, alert_count, first_seen, last_seen,
                       flight_session_id
                FROM incidents
                WHERE flight_session_id = ?
                ORDER BY first_seen ASC
                """,
                (session_id,),
            ).fetchall()

            ev_rows = conn.execute(
                """
                SELECT evidence_id, artifact_type, source, summary, payload_sha256,
                       entry_hash, timestamp, timestamp_iso, incident_ids_json, flight_session_id
                FROM evidence_records
                WHERE flight_session_id = ?
                ORDER BY timestamp ASC
                """,
                (session_id,),
            ).fetchall()

        incidents = [
            {
                "incident_id": r["incident_id"],
                "rule_id": r["primary_rule_id"],
                "title": r["title"],
                "category": r["category"],
                "severity": r["highest_severity"],
                "risk_score": float(r["risk_score"] or 0.0),
                "status": r["status"],
                "source_ips": json.loads(r["source_ips_json"] or "[]"),
                "alert_count": int(r["alert_count"] or 0),
                "first_seen": float(r["first_seen"]),
                "last_seen": float(r["last_seen"]),
                "correlation_basis": "explicit_session_id",
            }
            for r in inc_rows
        ]
        evidence_refs = [
            {
                "evidence_id": r["evidence_id"],
                "artifact_type": r["artifact_type"],
                "source": r["source"],
                "summary": r["summary"],
                "payload_sha256": r["payload_sha256"],
                "entry_hash": r["entry_hash"],
                "timestamp": float(r["timestamp"]),
                "timestamp_iso": r["timestamp_iso"],
                "incident_ids": json.loads(r["incident_ids_json"] or "[]"),
            }
            for r in ev_rows
        ]

        # Extract lifecycle milestones, modes, transitions, alerts
        mode_sequence: List[str] = []
        mode_transitions: List[dict] = []
        arm_events = [e for e in events if e["event_type"] == "ARM"]
        takeoff_events = [e for e in events if e["event_type"] == "TAKEOFF"]
        autopilot_events = [e for e in events if e["event_type"] in ("AUTOPILOT_ACTIVATED", "MISSION_WAYPOINT")]
        rth_events = [e for e in events if e["event_type"] in ("RTH_INITIATED", "LANDING_DETECTED", "DISARM")]
        alert_events = [e for e in events if e["event_type"] == "SECURITY_ALERT"]

        prev_mode: Optional[str] = None
        for row in telemetry:
            m = row.get("flight_mode")
            if m and m != prev_mode:
                mode_sequence.append(m)
                mode_transitions.append({
                    "timestamp": float(row["timestamp"]),
                    "from_mode": prev_mode,
                    "to_mode": m,
                    "rel_alt": row.get("rel_alt"),
                })
                prev_mode = m

        telemetry_anomalies = [e for e in alert_events if (e.get("rule_id") or "") in _TELEMETRY_ANOMALY_RULES]
        network_events = [
            e for e in alert_events
            if (e.get("rule_id") or "") in _NETWORK_SECURITY_RULES or e["event_type"] in ("CONNECTION_LOST", "CONNECTION_RESTORED")
        ]
        network_events.extend([e for e in events if e["event_type"] in ("CONNECTION_LOST", "CONNECTION_RESTORED")])
        network_events.sort(key=lambda x: x["timestamp"])

        # Triggered rules summary + MITRE ICS mapping
        rule_counts: Counter = Counter()
        rule_meta: Dict[str, dict] = {}
        risk_progression: List[dict] = []
        peak_risk = float(session.get("peak_risk_score") or 0.0)
        risk_values: List[float] = []

        for e in alert_events:
            rid = str(e.get("rule_id") or "UNKNOWN")
            rule_counts[rid] += 1
            meta = e.get("metadata") or {}
            rs = float(meta.get("risk_score") or 0.0)
            risk_values.append(rs)
            peak_risk = max(peak_risk, rs)
            risk_progression.append({
                "timestamp": e["timestamp"],
                "timestamp_iso": e["timestamp_iso"],
                "risk_score": round(rs, 2),
                "rule_id": rid,
                "severity": e["severity"],
                "summary": e["summary"],
            })
            if rid not in rule_meta:
                rule_meta[rid] = {
                    "rule_id": rid,
                    "count": 0,
                    "highest_severity": e["severity"],
                    "mitre_ics": get_mitre_for_rule(rid),
                    "first_seen": e["timestamp"],
                    "last_seen": e["timestamp"],
                }
            rule_meta[rid]["count"] = rule_counts[rid]
            rule_meta[rid]["last_seen"] = e["timestamp"]

        triggered_rules = sorted(rule_meta.values(), key=lambda x: (-x["count"], x["rule_id"]))
        attack_scenarios = [
            {
                "rule_id": r["rule_id"],
                "count": r["count"],
                "severity": r["highest_severity"],
                "mitre_ics": r["mitre_ics"],
                "source_ips": sorted({
                    str((e.get("metadata") or {}).get("source_ip"))
                    for e in alert_events
                    if e.get("rule_id") == r["rule_id"] and (e.get("metadata") or {}).get("source_ip")
                }),
            }
            for r in triggered_rules
        ]

        # Verdict & final security assessment
        if not session.get("completed") and session["state"] == "INCOMPLETE":
            verdict = "INCOMPLETE_SUSPICIOUS" if alert_events else "INCOMPLETE"
        elif any(e["severity"] in ("CRITICAL", "HIGH") for e in alert_events) or peak_risk >= 61.0:
            verdict = "COMPROMISED" if peak_risk >= 75.0 else "SUSPICIOUS"
        elif alert_events:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN"

        avg_risk = round(sum(risk_values) / len(risk_values), 2) if risk_values else 0.0
        recs: List[str] = []
        if triggered_rules:
            recs.append(f"Investigate triggered rule(s): {', '.join(r['rule_id'] for r in triggered_rules)} and verify source IP attribution.")
        if any(e.get("metadata", {}).get("unexpected_disarm") for e in events):
            recs.append("Mid-air disarm occurred; inspect flight controller failsafe logs and link authentication.")
        if any(e["event_type"] == "CONNECTION_LOST" for e in events):
            recs.append("Telemetry link interruption recorded; verify RF/network stability and MAVLink timeout settings.")
        if evidence_refs:
            recs.append(f"Run forensic hash-chain verification covering {len(evidence_refs)} session evidence record(s).")
        if not recs:
            recs.append("No anomalies detected during this flight session. Retain archived evidence for baseline comparison.")

        report: Dict[str, Any] = {
            "session_id": session_id,
            "drone_id": session["drone_id"],
            "session_state": session["state"],
            "completed": session["completed"],
            "start_time": t_start,
            "start_time_iso": session["start_time_iso"],
            "end_time": t_end if session["end_time"] is not None else None,
            "end_time_iso": session["end_time_iso"],
            "duration_s": round(max(0.0, t_end - t_start), 2),
            "arm_and_takeoff_events": arm_events + takeoff_events,
            "flight_modes": mode_sequence,
            "mode_transitions": mode_transitions,
            "autopilot_activity": autopilot_events,
            "rth_activity": rth_events,
            "telemetry_summary": {
                "sample_count": len(telemetry),
                "max_alt_m": session["max_alt_m"],
                "max_speed_ms": session["max_speed_ms"],
                "distance_m": session["distance_m"],
                "series": _downsample(telemetry, max_points=240),
            },
            "telemetry_anomalies": telemetry_anomalies,
            "network_security_events": network_events,
            "detected_attack_scenarios": attack_scenarios,
            "triggered_rules": triggered_rules,
            "risk_assessment": {
                "peak_risk_score": round(peak_risk, 2),
                "average_risk_score": avg_risk,
                "progression": risk_progression,
                "risk_level": (
                    "CRITICAL" if peak_risk >= 81 else
                    "HIGH" if peak_risk >= 61 else
                    "ELEVATED" if peak_risk >= 31 else
                    "LOW"
                ),
            },
            "correlated_incidents": incidents,
            "forensic_evidence_refs": evidence_refs,
            "timeline": sorted(events, key=lambda x: x["timestamp"]),
            "final_security_assessment": {
                "verdict": verdict,
                "summary": (
                    f"Flight {session_id} ({session['state']}, {round(max(0.0, t_end - t_start), 1)} s, "
                    f"max alt {session['max_alt_m']:.2f} m, {len(telemetry)} telemetry samples) recorded "
                    f"{len(alert_events)} security alert(s) across {len(triggered_rules)} rule(s) "
                    f"with peak risk {peak_risk:.1f}/100 and {len(evidence_refs)} forensic evidence record(s)."
                ),
                "recommendations": recs,
                "upstream_dvd_note": "DVD's /opt/gcs/stages/post-flight-analysis.py is empty; analysis generated by AeroShield.",
                "read_only_guarantee": "Original forensic evidence records and hashes were not modified during analysis.",
            },
        }

        if persist:
            rid = self.sessions.save_analysis_report(session_id, report)
            report["report_id"] = rid
            report["generated_at"] = time.time()
        return report
