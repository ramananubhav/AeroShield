"""Structured Vulnerability Assessment engine for Damn Vulnerable Drone (DVD).

Every automated finding is backed by an actual read-only check against the
running DVD environment (network discovery, TCP/HTTP port checks, MAVLink v2
signing observation, read-only ArduCopter parameter queries, and AeroShield
API posture). Findings explicitly distinguish:
  - ``CONFIRMED``: directly observed vulnerability on the active DVD lab.
  - ``POTENTIAL``: exposed attack surface requiring further exploitation test.
  - ``INFORMATIONAL``: posture/isolation note with no direct exploit score.
"""

from __future__ import annotations

import json
import socket
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

import httpx

from src.core.db import PlatformDB
from src.security.auth import get_auth_status

CLASSIFICATIONS = ("CONFIRMED", "POTENTIAL", "INFORMATIONAL")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
VERIFICATION_STATUSES = ("OPEN", "VERIFIED", "MITIGATED", "FALSE_POSITIVE", "ACCEPTED")


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _tcp_open(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _probe_http(url: str, timeout: float = 1.5) -> dict:
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            resp = client.get(url)
            title = ""
            ct = resp.headers.get("content-type", "")
            if "html" in ct.lower():
                low = resp.text.lower()
                i0 = low.find("<title>")
                i1 = low.find("</title>")
                if i0 != -1 and i1 != -1 and i1 > i0:
                    title = resp.text[i0 + 7 : i1].strip()[:120]
            return {
                "reachable": True,
                "status_code": resp.status_code,
                "auth_required": resp.status_code in (401, 403),
                "server": resp.headers.get("server", ""),
                "title": title,
            }
    except Exception as exc:
        return {"reachable": False, "error": str(exc)[:160]}


def _read_fc_security_params(conn_str: str = "tcp:10.13.0.3:5760", timeout_s: float = 3.5) -> dict:
    """Read security-relevant ArduCopter parameters without modifying FC state."""
    targets = ("FENCE_ENABLE", "FS_THR_ENABLE", "FS_BATT_ENABLE", "ARMING_CHECK", "MAV_GCS_SYSID")
    found: Dict[str, float] = {}
    master = None
    try:
        from pymavlink import mavutil

        master = mavutil.mavlink_connection(conn_str, source_system=1, source_component=195)
        if not master.wait_heartbeat(timeout=2.0):
            return {"reachable": False, "params": {}, "error": "no heartbeat"}
        for name in targets:
            master.mav.param_request_read_send(1, 1, name.encode("ascii"), -1)
        deadline = time.time() + timeout_s
        while time.time() < deadline and len(found) < len(targets):
            msg = master.recv_match(type="PARAM_VALUE", blocking=True, timeout=0.4)
            if msg is None:
                continue
            pid = str(msg.param_id).rstrip("\x00").strip()
            if pid in targets:
                found[pid] = float(msg.param_value)
        return {"reachable": True, "connection": conn_str, "params": found}
    except Exception as exc:
        return {"reachable": False, "params": found, "error": str(exc)[:160]}
    finally:
        if master is not None:
            try:
                master.close()
            except Exception:
                pass


class VulnerabilityAssessmentService:
    """Persistent vulnerability scanner and finding lifecycle manager."""

    def __init__(self, db: PlatformDB):
        self.db = db

    @staticmethod
    def _row_to_finding(row) -> dict:
        return {
            "finding_id": row["finding_id"],
            "run_id": row["run_id"],
            "title": row["title"],
            "description": row["description"],
            "affected_component": row["affected_component"],
            "evidence": json.loads(row["evidence_json"] or "{}"),
            "evidence_ids": json.loads(row["evidence_ids_json"] or "[]"),
            "severity": row["severity"],
            "cvss_score": row["cvss_score"],
            "cvss_vector": row["cvss_vector"],
            "classification": row["classification"],
            "potential_impact": row["potential_impact"],
            "recommended_mitigation": row["recommended_mitigation"],
            "verification_status": row["verification_status"],
            "analyst_note": row["analyst_note"],
            "source": row["source"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "created_at_iso": _iso_utc(row["created_at"]),
            "updated_at_iso": _iso_utc(row["updated_at"]),
        }

    def _upsert_finding(self, conn, rec: dict, now: float) -> dict:
        existing = conn.execute(
            "SELECT verification_status, analyst_note, evidence_ids_json, created_at FROM vulnerability_findings WHERE finding_id = ?",
            (rec["finding_id"],),
        ).fetchone()
        if existing:
            vstatus = existing["verification_status"]
            note = existing["analyst_note"]
            eids = sorted(set(json.loads(existing["evidence_ids_json"] or "[]")) | set(rec.get("evidence_ids") or []))
            created_at = existing["created_at"]
            conn.execute(
                """
                UPDATE vulnerability_findings SET
                    run_id=?, title=?, description=?, affected_component=?,
                    evidence_json=?, evidence_ids_json=?, severity=?, cvss_score=?,
                    cvss_vector=?, classification=?, potential_impact=?,
                    recommended_mitigation=?, verification_status=?, analyst_note=?,
                    source=?, updated_at=?
                WHERE finding_id=?
                """,
                (
                    rec.get("run_id"), rec["title"], rec["description"], rec["affected_component"],
                    json.dumps(rec.get("evidence") or {}), json.dumps(eids),
                    rec["severity"], rec.get("cvss_score"), rec.get("cvss_vector"),
                    rec["classification"], rec["potential_impact"], rec["recommended_mitigation"],
                    vstatus, note, rec.get("source", "automated-scan"), now, rec["finding_id"],
                ),
            )
            return {**rec, "created_at": created_at, "updated_at": now, "verification_status": vstatus}

        eids = sorted({str(x) for x in (rec.get("evidence_ids") or []) if x})
        conn.execute(
            """
            INSERT INTO vulnerability_findings (
                finding_id, run_id, title, description, affected_component,
                evidence_json, evidence_ids_json, severity, cvss_score, cvss_vector,
                classification, potential_impact, recommended_mitigation,
                verification_status, analyst_note, source, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec["finding_id"], rec.get("run_id"), rec["title"], rec["description"],
                rec["affected_component"], json.dumps(rec.get("evidence") or {}), json.dumps(eids),
                rec["severity"], rec.get("cvss_score"), rec.get("cvss_vector"),
                rec["classification"], rec["potential_impact"], rec["recommended_mitigation"],
                rec.get("verification_status", "OPEN"), rec.get("analyst_note", ""),
                rec.get("source", "automated-scan"), now, now,
            ),
        )
        return {**rec, "created_at": now, "updated_at": now}

    def run_dvd_scan(
        self,
        dvd_network: Optional[dict] = None,
        dvd_ports: Optional[List[dict]] = None,
        capture_status: Optional[dict] = None,
        recent_logs: Optional[List[dict]] = None,
        probe_params: bool = True,
        param_reader: Optional[Callable[[], dict]] = None,
        on_evidence: Optional[Callable[[dict], Optional[str]]] = None,
        actor: str = "soc-analyst",
    ) -> dict:
        """Execute a real read-only vulnerability assessment against the DVD environment."""
        started = time.time()
        run_id = f"VA-RUN-{int(started)}-{uuid.uuid4().hex[:6]}"
        net = dvd_network or {}
        ports = dvd_ports or []
        cap = capture_status or {}
        logs = recent_logs or []

        candidates: List[dict] = []
        now = time.time()

        # 1. MAVLink plaintext / unsigned control links
        open_mav_ports = []
        for p in ports:
            port_num = int(p.get("port") or 0)
            if p.get("proto") == "TCP" and port_num in (5760, 5762):
                if p.get("reachable") or _tcp_open("127.0.0.1", port_num):
                    open_mav_ports.append(f"TCP:{port_num} ({p.get('service', 'MAVLink')})")
            elif p.get("proto") == "UDP" and port_num in (14540, 14550, 14551, 14555, 14560):
                if p.get("reachable"):
                    open_mav_ports.append(f"UDP:{port_num} ({p.get('service', 'MAVLink')})")

        unsigned_frames = sum(
            1 for r in logs
            if str(r.get("magic") or "").lower() in ("0xfd", "0xfe")
            and not ((r.get("fields") or {}).get("incompat_flags_MAVLINK_IFLAG_SIGNED"))
        )
        if open_mav_ports or unsigned_frames > 0:
            candidates.append({
                "finding_id": "VA-MAV-001",
                "run_id": run_id,
                "title": "Unencrypted & Unsigned MAVLink Command/Telemetry Links",
                "description": (
                    "DVD exposes MAVLink v1/v2 control endpoints without transport encryption or "
                    "mandatory MAVLink v2 packet signing, allowing any node on the bridge subnet "
                    "to sniff telemetry or inject flight commands."
                ),
                "affected_component": "companion-computer (mavlink-routerd) / flight-controller (SITL)",
                "evidence": {
                    "open_endpoints": open_mav_ports,
                    "unsigned_frames_sampled": unsigned_frames,
                    "capture_mode": cap.get("mode"),
                },
                "severity": "HIGH",
                "cvss_score": 8.8,
                "cvss_vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "classification": "CONFIRMED",
                "potential_impact": "Unauthorized arming, mode overrides, waypoint injection, GPS/battery spoofing, or telemetry eavesdropping.",
                "recommended_mitigation": "Enable MAVLink v2 message signing with shared keys, wrap TCP/UDP links in WireGuard/TLS VPN tunnels, and restrict ingress via host firewall rules.",
                "source": "automated-scan",
            })

        # 2. Companion Computer Web UI (:3000) unauthenticated access
        comp_http = _probe_http("http://127.0.0.1:3000/")
        if comp_http.get("reachable"):
            unauth = not comp_http.get("auth_required") and comp_http.get("status_code") in (200, 301, 302)
            candidates.append({
                "finding_id": "VA-COMP-002",
                "run_id": run_id,
                "title": "Exposed Companion Computer Web Interface (HTTP :3000)",
                "description": (
                    "The companion computer Flask management UI responds over plaintext HTTP on port 3000"
                    + (" without requiring HTTP authentication on the landing page." if unauth else ".")
                ),
                "affected_component": "companion-computer (HTTP :3000)",
                "evidence": comp_http,
                "severity": "HIGH" if unauth else "MEDIUM",
                "cvss_score": 8.1 if unauth else 5.4,
                "cvss_vector": (
                    "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
                    if unauth
                    else "CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"
                ),
                "classification": "CONFIRMED" if unauth else "POTENTIAL",
                "potential_impact": "Telemetry disclosure, Wi-Fi/MAVLink router reconfiguration, or flight-log extraction via plaintext web requests.",
                "recommended_mitigation": "Enforce authentication and CSRF protection, serve over HTTPS, and bind management interfaces to an isolated admin VLAN.",
                "source": "automated-scan",
            })

        # 3. Companion Computer SSH (:2223)
        if _tcp_open("127.0.0.1", 2223):
            candidates.append({
                "finding_id": "VA-SSH-003",
                "run_id": run_id,
                "title": "Exposed Companion Computer SSH Service (TCP :2223)",
                "description": "TCP port 2223 (mapped to SSH on the DVD companion computer) is reachable from the host loopback interface.",
                "affected_component": "companion-computer (sshd :2223)",
                "evidence": {"host": "127.0.0.1", "port": 2223, "tcp_open": True},
                "severity": "MEDIUM",
                "cvss_score": 6.5,
                "cvss_vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                "classification": "POTENTIAL",
                "potential_impact": "Credential brute-force or default-account access could yield shell control over MAVLink routing and camera feeds.",
                "recommended_mitigation": "Disable password authentication, enforce Ed25519 keys, restrict source IPs, and remove unused port mappings outside lab maintenance.",
                "source": "automated-scan",
            })

        # 4. Onboard RTSP Camera (:554)
        if _tcp_open("127.0.0.1", 554):
            candidates.append({
                "finding_id": "VA-RTSP-004",
                "run_id": run_id,
                "title": "Exposed Onboard RTSP Camera Stream (TCP :554)",
                "description": "The DVD onboard RTSP server accepts TCP connections on port 554 without transport encryption (RTSPS).",
                "affected_component": "companion-computer (rtsp.py :554)",
                "evidence": {"host": "127.0.0.1", "port": 554, "tcp_open": True},
                "severity": "MEDIUM",
                "cvss_score": 5.3,
                "cvss_vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "classification": "POTENTIAL",
                "potential_impact": "Passive interception or unauthorized viewing of live onboard camera video.",
                "recommended_mitigation": "Enable RTSP digest auth over TLS/SRTP or tunnel video streams over WireGuard, and limit access to authorized GCS hosts.",
                "source": "automated-scan",
            })

        # 5. Simulator Management & Gazebo Web UI (:8000 / :8080)
        sim_http = _probe_http("http://127.0.0.1:8000/")
        gz_open = _tcp_open("127.0.0.1", 8080)
        if sim_http.get("reachable") or gz_open:
            candidates.append({
                "finding_id": "VA-SIM-005",
                "run_id": run_id,
                "title": "Unauthenticated Simulator Control & 3D Viewer (:8000 / :8080)",
                "description": "DVD Simulator Flask console (:8000) and Gazebo web viewer (:8080) are exposed for lab orchestration without authentication.",
                "affected_component": "simulator (Flask :8000, gzweb :8080)",
                "evidence": {"simulator_http": sim_http, "gzweb_tcp_8080_open": gz_open},
                "severity": "INFO",
                "cvss_score": None,
                "cvss_vector": None,
                "classification": "INFORMATIONAL",
                "potential_impact": "Expected in the isolated DVD training lab; would allow stage resets or world viewing if exposed beyond localhost.",
                "recommended_mitigation": "Bind Docker published ports strictly to 127.0.0.1 and never expose the training simulator on routable networks.",
                "source": "automated-scan",
            })

        # 6. Flight controller security parameters (read-only)
        if probe_params:
            fc_res = param_reader() if param_reader else _read_fc_security_params()
            if fc_res.get("reachable"):
                p = fc_res.get("params") or {}
                weak_items = []
                if p.get("FENCE_ENABLE", 1.0) == 0.0:
                    weak_items.append("FENCE_ENABLE=0 (geofence disabled)")
                if p.get("ARMING_CHECK", 1.0) == 0.0:
                    weak_items.append("ARMING_CHECK=0 (pre-arm safety checks disabled)")
                if p.get("FS_BATT_ENABLE", 1.0) == 0.0:
                    weak_items.append("FS_BATT_ENABLE=0 (battery failsafe disabled)")
                if p.get("FS_THR_ENABLE", 1.0) == 0.0:
                    weak_items.append("FS_THR_ENABLE=0 (throttle failsafe disabled)")
                if weak_items:
                    candidates.append({
                        "finding_id": "VA-FC-006",
                        "run_id": run_id,
                        "title": "Weak Flight Controller Safety / Failsafe Parameters",
                        "description": "Read-only inspection of DVD ArduCopter parameters revealed disabled safety/security controls: " + "; ".join(weak_items),
                        "affected_component": "flight-controller (ArduCopter SITL)",
                        "evidence": fc_res,
                        "severity": "HIGH" if any("FENCE_ENABLE" in x or "ARMING_CHECK" in x for x in weak_items) else "MEDIUM",
                        "cvss_score": 7.5,
                        "cvss_vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L",
                        "classification": "CONFIRMED",
                        "potential_impact": "Allows unsafe arming, flight outside operational bounds, or missed failsafe recovery during spoofing/jamming.",
                        "recommended_mitigation": "Enable FENCE_ENABLE=1, ARMING_CHECK=1, FS_BATT_ENABLE=2 (RTL), and monitor PARAM_VALUE changes via Rule R014.",
                        "source": "automated-scan",
                    })
                else:
                    candidates.append({
                        "finding_id": "VA-FC-006",
                        "run_id": run_id,
                        "title": "Flight Controller Security Parameters Inspected",
                        "description": "Queried ArduCopter safety parameters (FENCE_ENABLE, ARMING_CHECK, FS_BATT_ENABLE, FS_THR_ENABLE) with no disabled values returned.",
                        "affected_component": "flight-controller (ArduCopter SITL)",
                        "evidence": fc_res,
                        "severity": "INFO",
                        "cvss_score": None,
                        "cvss_vector": None,
                        "classification": "INFORMATIONAL",
                        "potential_impact": "Baseline verification only; verify parameter baseline integrity continuously.",
                        "recommended_mitigation": "Maintain baseline checksums and alert on unexpected PARAM_SET updates (Rule R014).",
                        "source": "automated-scan",
                    })

        # 7. Docker bridge isolation audit
        bridge_iface = net.get("bridge_interface")
        subnet = net.get("subnet")
        containers = net.get("containers") or []
        if net.get("available"):
            isolated = bool(bridge_iface and subnet and subnet != "0.0.0.0/0")
            candidates.append({
                "finding_id": "VA-NET-008",
                "run_id": run_id,
                "title": "DVD Docker Bridge Network Isolation Audit",
                "description": (
                    f"DVD runs on dedicated Docker bridge '{bridge_iface}' ({subnet}) with {len(containers)} container(s) detected."
                    if isolated
                    else "DVD Docker bridge isolation could not be confirmed; review container networking."
                ),
                "affected_component": f"Docker network ({net.get('network_name', 'simulator')})",
                "evidence": {
                    "network_name": net.get("network_name"),
                    "bridge_interface": bridge_iface,
                    "subnet": subnet,
                    "container_count": len(containers),
                },
                "severity": "INFO" if isolated else "MEDIUM",
                "cvss_score": None if isolated else 5.0,
                "cvss_vector": None if isolated else "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                "classification": "INFORMATIONAL" if isolated else "POTENTIAL",
                "potential_impact": "Containment check ensuring vulnerable DVD services stay isolated from production networks.",
                "recommended_mitigation": "Keep DVD on an internal bridge network and avoid host networking mode.",
                "source": "automated-scan",
            })

        # 8. AeroShield API self-audit
        auth_st = get_auth_status()
        if auth_st["mode"] != "enforced":
            candidates.append({
                "finding_id": "VA-API-009",
                "run_id": run_id,
                "title": "AeroShield API Running in Optional Local Auth Mode",
                "description": (
                    "AEROSHIELD_AUTH_MODE is 'optional' (no API keys configured). "
                    "Control, attack, triage, and GCS endpoints accept unauthenticated local requests."
                ),
                "affected_component": "AeroShield FastAPI backend (:5001)",
                "evidence": auth_st,
                "severity": "MEDIUM",
                "cvss_score": 6.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
                "classification": "POTENTIAL",
                "potential_impact": "Acceptable only on a single-user loopback lab; exposes triage and flight controls if shared over a LAN.",
                "recommended_mitigation": "Set AEROSHIELD_AUTH_MODE=enforced and configure strong viewer/analyst/admin API keys in .env behind TLS.",
                "source": "automated-scan",
            })

        # Optionally capture scan snapshot into forensic evidence store
        ev_id = None
        if on_evidence:
            ev_id = on_evidence({
                "run_id": run_id,
                "actor": actor,
                "findings_count": len(candidates),
                "findings": [
                    {
                        "finding_id": c["finding_id"],
                        "severity": c["severity"],
                        "classification": c["classification"],
                        "cvss_score": c["cvss_score"],
                        "evidence": c["evidence"],
                    }
                    for c in candidates
                ],
            })

        confirmed = sum(1 for c in candidates if c["classification"] == "CONFIRMED")
        potential = sum(1 for c in candidates if c["classification"] == "POTENTIAL")
        informational = sum(1 for c in candidates if c["classification"] == "INFORMATIONAL")

        with self.db.connect() as conn:
            for rec in candidates:
                if ev_id:
                    rec["evidence_ids"] = [ev_id]
                self._upsert_finding(conn, rec, now)
            conn.execute(
                """
                INSERT INTO assessment_runs (
                    run_id, started_at, completed_at, target, status,
                    findings_total, confirmed_count, potential_count, informational_count, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id, started, time.time(),
                    net.get("network_name") or "DVD Lab", "COMPLETED",
                    len(candidates), confirmed, potential, informational,
                    json.dumps({"actor": actor, "evidence_id": ev_id}),
                ),
            )

        return {
            "run_id": run_id,
            "evidence_id": ev_id,
            "findings_total": len(candidates),
            "confirmed_count": confirmed,
            "potential_count": potential,
            "informational_count": informational,
            "findings": self.list_findings(),
            "summary": self.get_summary(),
        }

    def create_finding(self, payload: dict, actor: str = "soc-analyst") -> dict:
        fid = str(payload.get("finding_id") or f"VA-MAN-{uuid.uuid4().hex[:6].upper()}").strip()
        sev = str(payload.get("severity") or "MEDIUM").upper()
        if sev not in SEVERITIES:
            raise ValueError(f"Invalid severity '{sev}'")
        cls = str(payload.get("classification") or "POTENTIAL").upper()
        if cls not in CLASSIFICATIONS:
            raise ValueError(f"Invalid classification '{cls}'")
        cvss = payload.get("cvss_score")
        if cvss is not None:
            cvss = float(cvss)
            if not (0.0 <= cvss <= 10.0):
                raise ValueError("cvss_score must be between 0.0 and 10.0")
        now = time.time()
        rec = {
            "finding_id": fid,
            "run_id": None,
            "title": str(payload["title"]).strip(),
            "description": str(payload["description"]).strip(),
            "affected_component": str(payload.get("affected_component") or "DVD UAV Lab").strip(),
            "evidence": payload.get("evidence") if isinstance(payload.get("evidence"), dict) else {"note": str(payload.get("evidence") or "")},
            "evidence_ids": list(payload.get("evidence_ids") or []),
            "severity": sev,
            "cvss_score": cvss,
            "cvss_vector": payload.get("cvss_vector"),
            "classification": cls,
            "potential_impact": str(payload.get("potential_impact") or "See description.").strip(),
            "recommended_mitigation": str(payload.get("recommended_mitigation") or "Apply defense-in-depth controls.").strip(),
            "verification_status": str(payload.get("verification_status") or "OPEN").upper(),
            "analyst_note": str(payload.get("analyst_note") or f"Created by {actor}").strip(),
            "source": "manual-entry",
        }
        if rec["verification_status"] not in VERIFICATION_STATUSES:
            rec["verification_status"] = "OPEN"
        with self.db.connect() as conn:
            self._upsert_finding(conn, rec, now)
        return self.get_finding(fid) or rec

    def update_finding(
        self,
        finding_id: str,
        verification_status: Optional[str] = None,
        analyst_note: Optional[str] = None,
        evidence_id: Optional[str] = None,
    ) -> Optional[dict]:
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM vulnerability_findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
            if not row:
                return None
            vs = row["verification_status"]
            if verification_status is not None:
                cand = verification_status.upper().strip()
                if cand not in VERIFICATION_STATUSES:
                    raise ValueError(f"Invalid verification_status '{cand}'")
                vs = cand
            note = row["analyst_note"] if analyst_note is None else analyst_note.strip()
            eids = json.loads(row["evidence_ids_json"] or "[]")
            if evidence_id and evidence_id not in eids:
                eids.append(evidence_id)
            conn.execute(
                """
                UPDATE vulnerability_findings
                SET verification_status = ?, analyst_note = ?, evidence_ids_json = ?, updated_at = ?
                WHERE finding_id = ?
                """,
                (vs, note, json.dumps(sorted(eids)), time.time(), finding_id),
            )
        return self.get_finding(finding_id)

    def get_finding(self, finding_id: str) -> Optional[dict]:
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM vulnerability_findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
            return self._row_to_finding(row) if row else None

    def list_findings(
        self,
        severity: Optional[str] = None,
        classification: Optional[str] = None,
        status: Optional[str] = None,
        q: str = "",
    ) -> List[dict]:
        clauses: List[str] = []
        params: List[Any] = []
        if severity and severity.upper() != "ALL":
            clauses.append("severity = ?")
            params.append(severity.upper())
        if classification and classification.upper() != "ALL":
            clauses.append("classification = ?")
            params.append(classification.upper())
        if status and status.upper() != "ALL":
            clauses.append("verification_status = ?")
            params.append(status.upper())
        if q.strip():
            like = f"%{q.strip()}%"
            clauses.append("(finding_id LIKE ? OR title LIKE ? OR description LIKE ? OR affected_component LIKE ?)")
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM vulnerability_findings {where} ORDER BY COALESCE(cvss_score, -1) DESC, updated_at DESC"
        with self.db.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_finding(r) for r in rows]

    def list_runs(self, limit: int = 20) -> List[dict]:
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM assessment_runs ORDER BY started_at DESC LIMIT ?",
                (max(1, min(int(limit), 100)),),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["summary"] = json.loads(d.pop("summary_json", "{}") or "{}")
                d["started_at_iso"] = _iso_utc(d["started_at"])
                if d.get("completed_at"):
                    d["completed_at_iso"] = _iso_utc(d["completed_at"])
                out.append(d)
            return out

    def get_summary(self) -> dict:
        findings = self.list_findings()
        by_sev: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        by_cls: Dict[str, int] = {"CONFIRMED": 0, "POTENTIAL": 0, "INFORMATIONAL": 0}
        by_status: Dict[str, int] = {}
        for f in findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
            by_cls[f["classification"]] = by_cls.get(f["classification"], 0) + 1
            by_status[f["verification_status"]] = by_status.get(f["verification_status"], 0) + 1
        runs = self.list_runs(limit=1)
        return {
            "total": len(findings),
            "by_severity": by_sev,
            "by_classification": by_cls,
            "by_status": by_status,
            "open_high_plus": sum(
                1 for f in findings
                if f["verification_status"] in ("OPEN", "VERIFIED")
                and f["severity"] in ("CRITICAL", "HIGH")
            ),
            "last_run": runs[0] if runs else None,
        }
