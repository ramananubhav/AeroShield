"""Transparent Security Posture Score (0-100) for the controlled DVD UAV lab.

Methodology (sum of 4 weighted pillars, all computed from real live data):
  1. Vulnerability Hygiene (35 pts max): penalizes open CONFIRMED/POTENTIAL
     findings weighted by severity (CRITICAL=12, HIGH=7, MEDIUM=3, LOW=1).
  2. Attack Surface Exposure (25 pts max): penalizes reachable unencrypted
     DVD control/management ports (:5760, :5762, :3000, :2223, :554, UDP links).
  3. Configuration Hardening (20 pts max): reflects live ArduCopter safety
     parameters (FENCE_ENABLE, ARMING_CHECK, FS_THR_ENABLE, FS_BATT_ENABLE)
     and AeroShield API auth mode.
  4. Detection & Forensics Readiness (20 pts max): rewards active passive
     tshark capture, verified forensic chain, and measured F1 evaluation score.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


def _grade(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def compute_security_posture(
    findings: List[dict],
    ports: List[dict],
    capture_running: bool,
    auth_mode: str,
    forensics_verified: Optional[bool],
    eval_f1: Optional[float] = None,
) -> Dict[str, Any]:
    # Pillar 1: Vulnerability Hygiene (35)
    sev_pen = {"CRITICAL": 12.0, "HIGH": 7.0, "MEDIUM": 3.0, "LOW": 1.0, "INFO": 0.0}
    vuln_penalty = 0.0
    open_vulns = 0
    for f in findings:
        if f.get("verification_status") in ("MITIGATED", "FALSE_POSITIVE"):
            continue
        if f.get("classification") == "INFORMATIONAL":
            continue
        open_vulns += 1
        vuln_penalty += sev_pen.get(str(f.get("severity") or "").upper(), 1.0)
    p_vuln = max(0.0, 35.0 - vuln_penalty)

    # Pillar 2: Attack Surface Exposure (25)
    sensitive_ports = {5760: 5.0, 5762: 5.0, 3000: 4.0, 2223: 3.0, 554: 3.0, 14550: 1.5, 14551: 1.5, 14555: 1.0}
    exposed_penalty = 0.0
    exposed_list = []
    for p in ports:
        pn = int(p.get("port") or 0)
        if pn in sensitive_ports and p.get("reachable"):
            exposed_penalty += sensitive_ports[pn]
            exposed_list.append(pn)
    p_surface = max(0.0, 25.0 - exposed_penalty)

    # Pillar 3: Configuration Hardening (20)
    p_config = 20.0
    config_notes: List[str] = []
    fc_finding = next((f for f in findings if f.get("finding_id") == "VA-FC-006"), None)
    if fc_finding and fc_finding.get("classification") == "CONFIRMED":
        params = (fc_finding.get("evidence") or {}).get("params") or {}
        if params.get("FENCE_ENABLE", 1.0) == 0.0:
            p_config -= 6.0
            config_notes.append("FENCE_ENABLE=0 (-6)")
        if params.get("ARMING_CHECK", 1.0) == 0.0:
            p_config -= 5.0
            config_notes.append("ARMING_CHECK=0 (-5)")
        if params.get("FS_BATT_ENABLE", 1.0) == 0.0:
            p_config -= 3.0
            config_notes.append("FS_BATT_ENABLE=0 (-3)")
        if params.get("FS_THR_ENABLE", 1.0) == 0.0:
            p_config -= 3.0
            config_notes.append("FS_THR_ENABLE=0 (-3)")
    elif not fc_finding:
        p_config -= 2.0
        config_notes.append("FC safety parameters not yet scanned (-2)")
    if auth_mode != "enforced":
        p_config -= 3.0
        config_notes.append("API auth mode optional (-3)")
    p_config = max(0.0, p_config)

    # Pillar 4: Detection & Forensics Readiness (20)
    p_ready = 0.0
    if capture_running:
        p_ready += 8.0
    if forensics_verified is True:
        p_ready += 6.0
    elif forensics_verified is None:
        p_ready += 2.0
    if eval_f1 is not None:
        p_ready += round(6.0 * max(0.0, min(1.0, float(eval_f1))), 2)
    else:
        p_ready += 2.0
    p_ready = min(20.0, p_ready)

    total = round(p_vuln + p_surface + p_config + p_ready, 1)
    return {
        "score": total,
        "grade": _grade(total),
        "max_score": 100.0,
        "methodology": "Weighted sum of Vulnerability Hygiene (35), Attack Surface Exposure (25), Configuration Hardening (20), and Detection/Forensics Readiness (20).",
        "pillars": [
            {
                "name": "Vulnerability Hygiene",
                "score": round(p_vuln, 1),
                "max": 35.0,
                "detail": f"{open_vulns} open confirmed/potential finding(s); penalty={round(vuln_penalty, 1)}",
            },
            {
                "name": "Attack Surface Exposure",
                "score": round(p_surface, 1),
                "max": 25.0,
                "detail": f"{len(exposed_list)} sensitive DVD port(s) exposed: {sorted(exposed_list)}",
            },
            {
                "name": "Configuration Hardening",
                "score": round(p_config, 1),
                "max": 20.0,
                "detail": "; ".join(config_notes) if config_notes else "All checked controls enabled",
            },
            {
                "name": "Detection & Forensics Readiness",
                "score": round(p_ready, 1),
                "max": 20.0,
                "detail": f"capture={'on' if capture_running else 'off'}, forensics={'verified' if forensics_verified else 'unchecked' if forensics_verified is None else 'failed'}, eval_f1={eval_f1 if eval_f1 is not None else 'n/a'}",
            },
        ],
    }
