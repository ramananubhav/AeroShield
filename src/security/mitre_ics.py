"""Justified MITRE ATT&CK for ICS mappings for AeroShield rules and findings.

Design principle: never force a mapping where no ICS technique genuinely fits.
Each entry includes ``mapped`` (bool), ``technique_id``, ``technique_name``,
``tactic``, and an explicit engineering ``justification``.
"""

from __future__ import annotations

from typing import Any, Dict

MITRE_ICS_RULES: Dict[str, Dict[str, Any]] = {
    "R001": {
        "mapped": True,
        "technique_id": "T0856",
        "technique_name": "Spoof Reporting Message",
        "tactic": "Impair Process Control",
        "justification": "Discontinuous position jumps (>25 m/s) indicate falsified or spoofed navigation reporting messages (GPS_RAW_INT / GLOBAL_POSITION_INT).",
    },
    "R002": {
        "mapped": True,
        "technique_id": "T0856",
        "technique_name": "Spoof Reporting Message",
        "tactic": "Impair Process Control",
        "justification": "Physically implausible reported ground/air speed indicates tampered telemetry reporting or abnormal propulsion override.",
    },
    "R003": {
        "mapped": True,
        "technique_id": "T0856",
        "technique_name": "Spoof Reporting Message",
        "tactic": "Impair Process Control",
        "justification": "Vertical climb/descent rates exceeding physical envelope indicate spoofed altitude/velocity reporting (or genuine free-fall event requiring cross-check).",
    },
    "R004": {
        "mapped": True,
        "technique_id": "T0855",
        "technique_name": "Unauthorized Command Message",
        "tactic": "Impair Process Control",
        "justification": "Frames from unauthorized MAVLink system/component IDs indicate rogue control nodes capable of injecting unauthorized commands on unsigned links.",
    },
    "R005": {
        "mapped": True,
        "technique_id": "T0814",
        "technique_name": "Denial of Service",
        "tactic": "Inhibit Response Function",
        "justification": "High-rate message floods (>100 Hz) degrade telemetry processing and saturate the UAV-to-GCS communication link.",
    },
    "R006": {
        "mapped": True,
        "technique_id": "T0858",
        "technique_name": "Change Operating Mode",
        "tactic": "Impair Process Control",
        "justification": "Unexpected flight-mode transitions, rapid oscillation, or in-flight disarm directly map to changing the cyber-physical controller operating mode.",
    },
    "R007": {
        "mapped": False,
        "technique_id": None,
        "technique_name": "No direct ICS ATT&CK technique mapped",
        "tactic": "Unmapped (Hardware vs. Spoof Ambiguity)",
        "justification": "Out-of-range battery voltage can reflect either a genuine power fault or spoofed SYS_STATUS/BATTERY_STATUS telemetry; without corroboration (e.g. T0856), mapping would overclaim attribution.",
    },
    "R008": {
        "mapped": True,
        "technique_id": "T0855",
        "technique_name": "Unauthorized Command Message",
        "tactic": "Impair Process Control",
        "justification": "Configuration commands (e.g. DO_SET_HOME, SET_MODE/config verbs) issued outside expected mission context map to unauthorized control commands.",
    },
    "R009": {
        "mapped": True,
        "technique_id": "T0856",
        "technique_name": "Spoof Reporting Message",
        "tactic": "Impair Process Control",
        "justification": "Cross-modal disagreement between GPS position/velocity/altitude and IMU/barometer indicates spoofed sensor reporting relative to physical inertia.",
    },
    "R010": {
        "mapped": True,
        "technique_id": "T0856",
        "technique_name": "Spoof Reporting Message",
        "tactic": "Impair Process Control",
        "justification": "Source-clock (time_boot_ms) or receive-timestamp regressions are consistent with replayed or out-of-order spoofed telemetry frames.",
    },
    "R011": {
        "mapped": True,
        "technique_id": "T0814",
        "technique_name": "Denial of Service",
        "tactic": "Inhibit Response Function",
        "justification": "Loss of GPS fix/satellites (or implausible altitude range) aligns with GNSS jamming/denial inhibiting navigation; sensor-fault ambiguity remains noted.",
    },
    "R012": {
        "mapped": True,
        "technique_id": "T0826",
        "technique_name": "Loss of Availability",
        "tactic": "Impact",
        "justification": "Sustained telemetry silence (>1.0 s gap) degrades operator situational awareness and link availability.",
    },
    "R013": {
        "mapped": True,
        "technique_id": "T0836",
        "technique_name": "Modify Parameter",
        "tactic": "Impair Process Control",
        "justification": "Deviation (>50 m) from uploaded mission waypoints reflects altered navigation targets or hijacked route parameters (waypoint injection).",
    },
    "R014": {
        "mapped": True,
        "technique_id": "T0836",
        "technique_name": "Modify Parameter",
        "tactic": "Impair Process Control",
        "justification": "Runtime modification of safety-critical parameters (FENCE_ENABLE, RTL_ALT, FS_BATT_ENABLE) directly maps to Modify Parameter (also relates to T0838 Modify Alarm Settings when disabling failsafes).",
    },
}

MITRE_ICS_FINDINGS: Dict[str, Dict[str, Any]] = {
    "VA-MAV-001": {
        "mapped": True,
        "technique_id": "T0830",
        "technique_name": "Adversary-in-the-Middle",
        "tactic": "Collection / Impair Process Control",
        "justification": "Plaintext unsigned MAVLink links allow passive interception (T0842) and unauthenticated command injection / AitM manipulation (T0830).",
    },
    "VA-COMP-002": {
        "mapped": True,
        "technique_id": "T0886",
        "technique_name": "Remote Services",
        "tactic": "Lateral Movement",
        "justification": "Exposed companion web management UI over HTTP (:3000) without enforced landing auth exposes remote control/configuration services.",
    },
    "VA-SSH-003": {
        "mapped": True,
        "technique_id": "T0886",
        "technique_name": "Remote Services",
        "tactic": "Lateral Movement",
        "justification": "Exposed SSH service (:2223) enables remote login attempts against the companion computer.",
    },
    "VA-RTSP-004": {
        "mapped": True,
        "technique_id": "T0842",
        "technique_name": "Network Sniffing",
        "tactic": "Discovery / Collection",
        "justification": "Unencrypted RTSP video stream (:554) allows passive eavesdropping on onboard camera feeds.",
    },
    "VA-FC-006": {
        "mapped": True,
        "technique_id": "T0838",
        "technique_name": "Modify Alarm Settings",
        "tactic": "Inhibit Response Function",
        "justification": "Disabled geofence, pre-arm checks, or failsafe parameters weaken protective alarm/recovery functions on the flight controller.",
    },
    "VA-SIM-005": {
        "mapped": False,
        "technique_id": None,
        "technique_name": "No direct ICS ATT&CK technique mapped",
        "tactic": "Lab Environment Exposure",
        "justification": "Training simulator management (:8000/:8080) is intentionally unauthenticated inside the isolated DVD lab.",
    },
    "VA-NET-008": {
        "mapped": False,
        "technique_id": None,
        "technique_name": "No direct ICS ATT&CK technique mapped",
        "tactic": "Architecture Audit",
        "justification": "Docker bridge isolation check is a defensive posture observation rather than an adversary technique.",
    },
    "VA-API-009": {
        "mapped": False,
        "technique_id": None,
        "technique_name": "No direct ICS ATT&CK technique mapped",
        "tactic": "Platform Hardening",
        "justification": "Optional local loopback auth mode is an AeroShield deployment configuration finding, not a UAV/ICS protocol technique.",
    },
}


def get_mitre_for_rule(rule_id: str) -> Dict[str, Any]:
    return dict(
        MITRE_ICS_RULES.get(
            (rule_id or "").upper(),
            {
                "mapped": False,
                "technique_id": None,
                "technique_name": "No direct ICS ATT&CK technique mapped",
                "tactic": "Unmapped",
                "justification": "No validated ICS ATT&CK mapping registered for this rule.",
            },
        )
    )


def get_mitre_for_finding(finding_id: str) -> Dict[str, Any]:
    return dict(
        MITRE_ICS_FINDINGS.get(
            (finding_id or "").upper(),
            {
                "mapped": False,
                "technique_id": None,
                "technique_name": "No direct ICS ATT&CK technique mapped",
                "tactic": "Unmapped",
                "justification": "No validated ICS ATT&CK mapping assigned to this finding.",
            },
        )
    )


def get_mitre_catalog() -> Dict[str, Any]:
    return {
        "framework": "MITRE ATT&CK for ICS",
        "note": "Mappings are restricted to defensible fits; unmapped items explicitly state why.",
        "rules": MITRE_ICS_RULES,
        "findings": MITRE_ICS_FINDINGS,
    }
