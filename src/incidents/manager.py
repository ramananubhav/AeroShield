"""Persistent SQLite Incident Manager implementing the unified SOC lifecycle.

Lifecycle states:
  - ``DETECTED`` (maps legacy ``OPEN`` seamlessly)
  - ``CORRELATED`` (auto-promoted when multiple alerts, rules, or findings attach)
  - ``INVESTIGATING``
  - ``RESOLVED``
  - ``FALSE_POSITIVE``
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.core.db import PlatformDB

INCIDENT_STATUSES = ("DETECTED", "CORRELATED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE")
_LEGACY_MAP = {"OPEN": "DETECTED"}


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _normalize_status(status: str) -> str:
    s = str(status or "DETECTED").upper().strip()
    s = _LEGACY_MAP.get(s, s)
    if s not in INCIDENT_STATUSES:
        raise ValueError(f"Invalid incident status '{status}'. Valid: {', '.join(INCIDENT_STATUSES)}")
    return s


class IncidentManager:
    """SQLite-backed SOC incident lifecycle manager linked to findings & evidence."""

    def __init__(self, db: PlatformDB):
        self.db = db

    @staticmethod
    def _row_to_dict(row) -> dict:
        return {
            "incident_id": row["incident_id"],
            "drone_id": row["drone_id"],
            "primary_rule_id": row["primary_rule_id"],
            "rule_ids": json.loads(row["rule_ids_json"] or "[]"),
            "alert_ids": json.loads(row["alert_ids_json"] or "[]"),
            "finding_ids": json.loads(row["finding_ids_json"] or "[]"),
            "evidence_ids": json.loads(row["evidence_ids_json"] or "[]"),
            "source_ips": json.loads(row["source_ips_json"] or "[]"),
            "title": row["title"],
            "category": row["category"],
            "tactic": row["tactic"],
            "technique": row["technique"],
            "playbook": row["playbook"],
            "highest_severity": row["highest_severity"],
            "risk_score": row["risk_score"],
            "flight_session_id": row["flight_session_id"] if "flight_session_id" in row.keys() else None,
            "risk_explanation": json.loads(row["risk_explanation_json"] or "{}"),
            "status": row["status"],
            "analyst": row["analyst"],
            "resolution_summary": row["resolution_summary"],
            "notes": json.loads(row["notes_json"] or "[]"),
            "timeline": json.loads(row["timeline_json"] or "[]"),
            "alert_count": row["alert_count"],
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "first_seen_iso": _iso_utc(row["first_seen"]),
            "last_seen_iso": _iso_utc(row["last_seen"]),
            "updated_at": row["updated_at"],
        }

    def sync_from_soc_incidents(
        self,
        soc_incidents: List[dict],
        risk_score: float = 0.0,
        risk_explanation: Optional[dict] = None,
    ) -> None:
        """Upsert correlated incidents emitted by IDSService without clobbering analyst triage."""
        now = time.time()
        with self.db.connect() as conn:
            for inc in soc_incidents:
                iid = str(inc["incident_id"])
                existing = conn.execute(
                    "SELECT * FROM incidents WHERE incident_id = ?", (iid,)
                ).fetchone()
                count = int(inc.get("count") or 1)
                default_status = "CORRELATED" if count >= 2 else "DETECTED"
                inc_risk = float(inc.get("risk_score") or risk_score or 0.0)
                src_ips = sorted({str(x) for x in (inc.get("source_ips") or []) if x})
                rule_ids = sorted({str(inc.get("rule_id") or "")} - {""})
                latest_aid = str(inc.get("latest_alert_id") or "")

                if existing:
                    cur_status = existing["status"]
                    if cur_status == "DETECTED" and count >= 2:
                        cur_status = "CORRELATED"
                    e_aids = json.loads(existing["alert_ids_json"] or "[]")
                    if latest_aid and latest_aid not in e_aids:
                        e_aids.append(latest_aid)
                    e_ips = sorted(set(json.loads(existing["source_ips_json"] or "[]")) | set(src_ips))
                    e_rules = sorted(set(json.loads(existing["rule_ids_json"] or "[]")) | set(rule_ids))
                    timeline = json.loads(existing["timeline_json"] or "[]")
                    if existing["status"] == "DETECTED" and cur_status == "CORRELATED":
                        timeline.append({
                            "ts": now,
                            "ts_iso": _iso_utc(now),
                            "event": "AUTO_CORRELATED",
                            "actor": "risk-engine",
                            "detail": f"Grouped {count} related alerts across {len(e_ips)} source IP(s).",
                        })
                    conn.execute(
                        """
                        UPDATE incidents SET
                            rule_ids_json=?, alert_ids_json=?, source_ips_json=?,
                            highest_severity=?, risk_score=?, risk_explanation_json=?,
                            status=?, timeline_json=?, alert_count=?, last_seen=?, updated_at=?,
                            flight_session_id=COALESCE(flight_session_id, ?)
                        WHERE incident_id=?
                        """,
                        (
                            json.dumps(e_rules), json.dumps(e_aids[-100:]), json.dumps(e_ips),
                            inc.get("highest_severity") or existing["highest_severity"],
                            max(float(existing["risk_score"]), inc_risk),
                            json.dumps(risk_explanation or json.loads(existing["risk_explanation_json"] or "{}")),
                            cur_status, json.dumps(timeline[-100:]), count,
                            float(inc.get("last_seen") or now), now,
                            inc.get("flight_session_id"), iid,
                        ),
                    )
                else:
                    first_ts = float(inc.get("first_seen") or now)
                    last_ts = float(inc.get("last_seen") or now)
                    timeline = [{
                        "ts": first_ts,
                        "ts_iso": _iso_utc(first_ts),
                        "event": "DETECTED",
                        "actor": "ids-engine",
                        "detail": f"Incident created from {inc.get('rule_id')}: {inc.get('latest_description', '')}",
                    }]
                    if default_status == "CORRELATED":
                        timeline.append({
                            "ts": last_ts,
                            "ts_iso": _iso_utc(last_ts),
                            "event": "AUTO_CORRELATED",
                            "actor": "risk-engine",
                            "detail": f"Correlated {count} related detections.",
                        })
                    conn.execute(
                        """
                        INSERT INTO incidents (
                            incident_id, drone_id, primary_rule_id, rule_ids_json,
                            alert_ids_json, finding_ids_json, evidence_ids_json, source_ips_json,
                            title, category, tactic, technique, playbook, highest_severity,
                            risk_score, risk_explanation_json, status, analyst,
                            resolution_summary, notes_json, timeline_json, alert_count,
                            first_seen, last_seen, updated_at, flight_session_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            iid, str(inc.get("drone_id") or "UAV-01"),
                            str(inc.get("rule_id") or "UNKNOWN"),
                            json.dumps(rule_ids),
                            json.dumps([latest_aid] if latest_aid else []),
                            json.dumps([]), json.dumps([]), json.dumps(src_ips),
                            str(inc.get("rule_name") or inc.get("rule_id") or "Security Incident"),
                            str(inc.get("category") or "UNKNOWN"),
                            str(inc.get("tactic") or ""),
                            str(inc.get("technique") or ""),
                            str(inc.get("playbook") or ""),
                            str(inc.get("highest_severity") or "MEDIUM"),
                            inc_risk, json.dumps(risk_explanation or {}),
                            default_status, None, "", json.dumps([]),
                            json.dumps(timeline), count, first_ts, last_ts, now,
                            inc.get("flight_session_id"),
                        ),
                    )

    def transition(
        self,
        incident_id: str,
        status: str,
        analyst: str = "soc-analyst",
        note: str = "",
        resolution_summary: str = "",
    ) -> Optional[dict]:
        new_status = _normalize_status(status)
        now = time.time()
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            old_status = row["status"]
            notes = json.loads(row["notes_json"] or "[]")
            timeline = json.loads(row["timeline_json"] or "[]")
            if note.strip():
                notes.append({"timestamp": now, "ts_iso": _iso_utc(now), "analyst": analyst, "note": note.strip()})
            timeline.append({
                "ts": now,
                "ts_iso": _iso_utc(now),
                "event": f"STATUS_{new_status}",
                "actor": analyst,
                "detail": f"{old_status} -> {new_status}" + (f": {note.strip()}" if note.strip() else ""),
            })
            res_text = resolution_summary.strip() or (note.strip() if new_status in ("RESOLVED", "FALSE_POSITIVE") else row["resolution_summary"])
            conn.execute(
                """
                UPDATE incidents SET
                    status=?, analyst=?, resolution_summary=?, notes_json=?, timeline_json=?, updated_at=?
                WHERE incident_id=?
                """,
                (new_status, analyst, res_text, json.dumps(notes[-100:]), json.dumps(timeline[-100:]), now, incident_id),
            )
        return self.get_incident(incident_id)

    def link(
        self,
        incident_id: str,
        finding_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        actor: str = "soc-analyst",
    ) -> Optional[dict]:
        now = time.time()
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            fids = json.loads(row["finding_ids_json"] or "[]")
            eids = json.loads(row["evidence_ids_json"] or "[]")
            timeline = json.loads(row["timeline_json"] or "[]")
            changed = False
            if finding_id and finding_id not in fids:
                fids.append(finding_id)
                timeline.append({"ts": now, "ts_iso": _iso_utc(now), "event": "LINKED_FINDING", "actor": actor, "detail": f"Linked vulnerability finding {finding_id}"})
                changed = True
            if evidence_id and evidence_id not in eids:
                eids.append(evidence_id)
                timeline.append({"ts": now, "ts_iso": _iso_utc(now), "event": "LINKED_EVIDENCE", "actor": actor, "detail": f"Linked forensic evidence {evidence_id}"})
                changed = True
            if changed:
                conn.execute(
                    """
                    UPDATE incidents SET finding_ids_json=?, evidence_ids_json=?, timeline_json=?, updated_at=?
                    WHERE incident_id=?
                    """,
                    (json.dumps(sorted(fids)), json.dumps(sorted(eids)), json.dumps(timeline[-100:]), now, incident_id),
                )
        return self.get_incident(incident_id)

    def get_incident(self, incident_id: str) -> Optional[dict]:
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            return self._row_to_dict(row) if row else None

    def list_incidents(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        q: str = "",
        limit: int = 200,
    ) -> List[dict]:
        clauses: List[str] = []
        params: List[Any] = []
        if status and status.upper() != "ALL":
            norm = _LEGACY_MAP.get(status.upper().strip(), status.upper().strip())
            clauses.append("status = ?")
            params.append(norm)
        if severity and severity.upper() != "ALL":
            clauses.append("highest_severity = ?")
            params.append(severity.upper())
        if q.strip():
            like = f"%{q.strip()}%"
            clauses.append("(incident_id LIKE ? OR primary_rule_id LIKE ? OR title LIKE ? OR source_ips_json LIKE ?)")
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM incidents {where} ORDER BY last_seen DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self.db.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def summary_counts(self) -> Dict[str, int]:
        counts = {s: 0 for s in INCIDENT_STATUSES}
        with self.db.connect() as conn:
            rows = conn.execute("SELECT status, COUNT(*) AS c FROM incidents GROUP BY status").fetchall()
            for r in rows:
                counts[r["status"]] = int(r["c"])
        return counts
