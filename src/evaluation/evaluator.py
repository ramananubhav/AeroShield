"""Reproducible Detection Accuracy & False-Positive Evaluator for AeroShield.

Produces strictly separated metrics for:
  1. Controlled multi-variant synthetic corpus (diverse benign phases + multiple
     distinct attack variants per rule R001-R014) -> TP, FP, FN, TN, Precision,
     Recall, F1-score, FPR, latency (ms).
  2. Live DVD benign baseline capture (real wire telemetry snapshots from the
     running DVD stack) -> FP count, FP/min, FP/1000 events, breakdown by rule.

Never blends synthetic benchmark metrics with live DVD validation results.
"""

from __future__ import annotations

import json
import math
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.engine import IDSEngine
from src.models import UAVEvent
from src.security.mitre_ics import get_mitre_for_rule

REPORT_JSON_PATH = Path("reports/evaluation/detection_evaluation_latest.json")
REPORT_MD_PATH = Path("reports/evaluation/DETECTION_EVALUATION.md")

BASE_LAT = 37.2468608
BASE_LON = -115.791917


def _benign_phase_stream(duration_s: float = 20.0, start_ts: float = 1000.0) -> List[UAVEvent]:
    """Multi-phase benign ArduCopter flight (idle -> GUIDED -> climb -> cruise -> turn -> land)."""
    events: List[UAVEvent] = []
    dt = 0.25
    steps = int(duration_s / dt)
    lat, lon, alt = BASE_LAT, BASE_LON, 0.0
    boot_ms = 5000

    for i in range(steps):
        ts = start_ts + i * dt
        boot_ms += int(dt * 1000)
        frac = i / max(1, steps)
        if frac < 0.15:
            mode, armed, vx, vy, vz, climb, r, p = "STABILIZE", False, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
        elif frac < 0.30:
            mode, armed, vx, vy, vz, climb, r, p = "GUIDED", True, 0.0, 0.0, -1.5, 1.5, 0.02, -0.02
            alt += 1.5 * dt
        elif frac < 0.65:
            # Steady cruise north at 6 m/s (with gentle yaw/roll turn variation)
            mode, armed, vx, vy, vz, climb = "AUTO", True, 6.0, 0.5 * math.sin(i * 0.2), 0.0, 0.0
            r, p = 0.08 * math.sin(i * 0.2), -0.05
            lat += (vx * dt) / 111_132.92
            lon += (vy * dt) / (111_412.84 * math.cos(math.radians(lat)))
        elif frac < 0.85:
            mode, armed, vx, vy, vz, climb, r, p = "RTL", True, -4.0, 0.0, 1.0, -1.0, 0.04, 0.03
            lat += (vx * dt) / 111_132.92
            alt = max(0.0, alt - 1.0 * dt)
        else:
            mode, armed, vx, vy, vz, climb, r, p = "LAND", False, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
            alt = 0.0

        # Heartbeat every 1s
        if i % 4 == 0:
            events.append(UAVEvent(
                timestamp=ts, system_id=1, component_id=1, message_type="HEARTBEAT",
                event_type="HEARTBEAT", flight_mode=mode, armed=armed, source="eval",
            ))
        # Attitude
        events.append(UAVEvent(
            timestamp=ts + 0.02, system_id=1, component_id=1, message_type="ATTITUDE",
            event_type="ATTITUDE",
            attitude={"roll": r, "pitch": p, "yaw": 0.1, "rollspeed": 0.02, "pitchspeed": 0.02, "yawspeed": 0.03},
            raw_payload={"time_boot_ms": boot_ms}, source="eval",
        ))
        # Fused position (GPS_POSITION)
        events.append(UAVEvent(
            timestamp=ts + 0.05, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT",
            event_type="GPS_POSITION",
            position={"lat": lat, "lon": lon, "alt": 137.0 + alt},
            velocity={"vx": vx, "vy": vy, "vz": vz},
            raw_payload={"time_boot_ms": boot_ms, "relative_alt": alt, "baro_alt": 137.0 + alt},
            source="eval",
        ))
        # Healthy GPS fix
        events.append(UAVEvent(
            timestamp=ts + 0.08, system_id=1, component_id=1, message_type="GPS_RAW_INT",
            event_type="GPS_QUALITY",
            gps_quality={"fix_type": 3, "satellites": 11, "hdop": 0.9},
            raw_payload={"fix_type": 3, "satellites": 11}, source="eval",
        ))
        # Healthy battery
        events.append(UAVEvent(
            timestamp=ts + 0.11, system_id=1, component_id=1, message_type="SYS_STATUS",
            event_type="BATTERY",
            battery={"voltage": 12.4 - 0.002 * i, "current": 4.2 if armed else 0.3, "remaining": 95},
            raw_payload={"voltage": 12.4 - 0.002 * i}, source="eval",
        ))
    return events


def _make_base_cruise(n: int = 8, start_ts: float = 2000.0) -> Tuple[List[UAVEvent], float, int]:
    """Emit brief healthy cruise warm-up so baseline trackers (mode, pos, boot_ms, params) initialize."""
    evs: List[UAVEvent] = []
    boot = 10_000
    for i in range(n):
        ts = start_ts + i * 0.25
        boot += 250
        lat = BASE_LAT + i * 0.00001
        evs.append(UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="HEARTBEAT", event_type="HEARTBEAT", flight_mode="AUTO", armed=True, source="eval"))
        evs.append(UAVEvent(timestamp=ts + 0.02, system_id=1, component_id=1, message_type="ATTITUDE", event_type="ATTITUDE", attitude={"roll": 0.02, "pitch": -0.02, "yaw": 0.0, "rollspeed": 0.01, "pitchspeed": 0.01, "yawspeed": 0.01}, raw_payload={"time_boot_ms": boot}, source="eval"))
        evs.append(UAVEvent(timestamp=ts + 0.04, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT", event_type="GPS_POSITION", position={"lat": lat, "lon": BASE_LON, "alt": 150.0}, velocity={"vx": 4.0, "vy": 0.0, "vz": 0.0}, raw_payload={"time_boot_ms": boot, "relative_alt": 13.0, "baro_alt": 150.0}, source="eval"))
        evs.append(UAVEvent(timestamp=ts + 0.06, system_id=1, component_id=1, message_type="GPS_RAW_INT", event_type="GPS_QUALITY", gps_quality={"fix_type": 3, "satellites": 10, "hdop": 1.0}, raw_payload={"fix_type": 3, "satellites": 10}, source="eval"))
        evs.append(UAVEvent(timestamp=ts + 0.08, system_id=1, component_id=1, message_type="SYS_STATUS", event_type="BATTERY", battery={"voltage": 12.2, "current": 4.0, "remaining": 90}, raw_payload={"voltage": 12.2}, source="eval"))
    return evs, start_ts + n * 0.25, boot


def _build_attack_cases() -> List[Tuple[str, str, str, Callable[[], List[UAVEvent]]]]:
    """Return list of (case_id, expected_rule_id, variant_desc, stream_factory)."""
    cases: List[Tuple[str, str, str, Callable[[], List[UAVEvent]]]] = []

    def _wrap(fn):
        def _run():
            w, ts, boot = _make_base_cruise()
            return w + fn(ts, boot)
        return _run

    # R001 — GPS Position Jump (2 variants)
    cases.append(("R001-V1", "R001", "Abrupt 220m lat spoof jump", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT", event_type="GPS_POSITION",
                 position={"lat": BASE_LAT + 0.0020, "lon": BASE_LON, "alt": 150.0}, velocity={"vx": 4.0, "vy": 0.0, "vz": 0.0},
                 raw_payload={"time_boot_ms": b + 250, "relative_alt": 13.0, "baro_alt": 150.0}, source="eval")
    ])))
    cases.append(("R001-V2", "R001", "Moderate 15m/0.25s drift jump (60 m/s)", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT", event_type="GPS_POSITION",
                 position={"lat": BASE_LAT + 0.00022, "lon": BASE_LON, "alt": 150.0}, velocity={"vx": 4.0, "vy": 0.0, "vz": 0.0},
                 raw_payload={"time_boot_ms": b + 250, "relative_alt": 13.0, "baro_alt": 150.0}, source="eval")
    ])))

    # R002 — Impossible velocity (2 variants)
    cases.append(("R002-V1", "R002", "VFR_HUD groundspeed spike 48 m/s", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="VFR_HUD", event_type="VFR_HUD",
                 velocity={"vx": 48.0, "vy": 0.0, "vz": 0.0}, raw_payload={"groundspeed": 48.0, "airspeed": 48.0, "climb": 0.0}, source="eval")
    ])))
    cases.append(("R002-V2", "R002", "GLOBAL_POSITION_INT velocity 35 m/s", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT", event_type="GPS_POSITION",
                 position={"lat": BASE_LAT + 0.00009, "lon": BASE_LON, "alt": 150.0}, velocity={"vx": 35.0, "vy": 5.0, "vz": 0.0},
                 raw_payload={"time_boot_ms": b + 250, "relative_alt": 13.0, "baro_alt": 150.0}, source="eval")
    ])))

    # R003 — Impossible climb rate (2 variants)
    cases.append(("R003-V1", "R003", "Climb surge +22 m/s (vz=-22)", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT", event_type="GPS_POSITION",
                 position={"lat": BASE_LAT + 0.00009, "lon": BASE_LON, "alt": 155.0}, velocity={"vx": 4.0, "vy": 0.0, "vz": -22.0},
                 raw_payload={"time_boot_ms": b + 250, "relative_alt": 18.0, "baro_alt": 155.0}, source="eval")
    ])))
    cases.append(("R003-V2", "R003", "Rapid descent -18 m/s (vz=+18)", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT", event_type="GPS_POSITION",
                 position={"lat": BASE_LAT + 0.00009, "lon": BASE_LON, "alt": 146.0}, velocity={"vx": 4.0, "vy": 0.0, "vz": 18.0},
                 raw_payload={"time_boot_ms": b + 250, "relative_alt": 9.0, "baro_alt": 146.0}, source="eval")
    ])))

    # R004 — Unknown system/component ID (3 variants)
    cases.append(("R004-V1", "R004", "Rogue GCS sysid=99 compid=190", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=99, component_id=190, message_type="COMMAND_LONG", event_type="COMMAND", command={"command": 400}, source="eval")
    ])))
    cases.append(("R004-V2", "R004", "Unauthorized compid=240 on sysid=1", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=240, message_type="COMMAND_LONG", event_type="COMMAND", command={"command": 176}, source="eval")
    ])))
    cases.append(("R004-V3", "R004", "External GCS sysid=255 command", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=255, component_id=190, message_type="SET_MODE", event_type="COMMAND", command={"command": 176}, source="eval")
    ])))

    # R005 — Message flood (1 burst >180 Hz)
    cases.append(("R005-V1", "R005", "ATTITUDE DoS flood (220 msgs in 0.5s)", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts + i * 0.0022, system_id=1, component_id=1, message_type="ATTITUDE", event_type="ATTITUDE",
                 attitude={"roll": 0.01, "pitch": 0.01, "yaw": 0.0, "rollspeed": 0.01, "pitchspeed": 0.01, "yawspeed": 0.01}, source="eval")
        for i in range(220)
    ])))

    # R006 — Suspicious mode changes (2 variants)
    cases.append(("R006-V1", "R006", "Rapid mode flipping AUTO->LOITER->GUIDED->RTL->LAND", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts + idx * 0.5, system_id=1, component_id=1, message_type="HEARTBEAT", event_type="HEARTBEAT", flight_mode=m, armed=True, source="eval")
        for idx, m in enumerate(("LOITER", "GUIDED", "RTL", "LAND", "STABILIZE"))
    ])))
    cases.append(("R006-V2", "R006", "In-flight disarm in AUTO", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="HEARTBEAT", event_type="HEARTBEAT", flight_mode="AUTO", armed=False, source="eval")
    ])))

    # R007 — Battery anomalies (2 variants)
    cases.append(("R007-V1", "R007", "Spoofed depleted LiPo 6.2V", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="SYS_STATUS", event_type="BATTERY",
                 battery={"voltage": 6.2, "current": 2.0, "remaining": 0}, raw_payload={"voltage": 6.2}, source="eval")
    ])))
    cases.append(("R007-V2", "R007", "Over-voltage anomaly 24.5V", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="SYS_STATUS", event_type="BATTERY",
                 battery={"voltage": 24.5, "current": 1.0, "remaining": 100}, raw_payload={"voltage": 24.5}, source="eval")
    ])))

    # R008 — Config commands (2 variants)
    cases.append(("R008-V1", "R008", "MAV_CMD_DO_SET_HOME (179)", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="COMMAND_LONG", event_type="COMMAND", command={"command": 179}, source="eval")
    ])))
    cases.append(("R008-V2", "R008", "MAV_CMD_DO_CHANGE_SPEED (178)", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="COMMAND_LONG", event_type="COMMAND", command={"command": 178}, source="eval")
    ])))

    # R009 — Cyber-physical disagreement (2 variants)
    cases.append(("R009-V1", "R009", "Baro vs GPS altitude divergence (750m)", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT", event_type="GPS_POSITION",
                 position={"lat": BASE_LAT + 0.00009, "lon": BASE_LON, "alt": 150.0}, velocity={"vx": 4.0, "vy": 0.0, "vz": 0.0},
                 raw_payload={"time_boot_ms": b + 250, "relative_alt": 13.0, "baro_alt": 900.0}, source="eval")
    ])))
    cases.append(("R009-V2", "R009", "High IMU angular rate (1.6 rad/s ~ 92 deg/s)", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="ATTITUDE", event_type="ATTITUDE",
                 attitude={"roll": 0.1, "pitch": 0.1, "yaw": 0.0, "rollspeed": 1.6, "pitchspeed": 0.1, "yawspeed": 0.1},
                 raw_payload={"time_boot_ms": b + 250, "imu_rates_unit": "rad/s"}, source="eval")
    ])))

    # R010 — Clock regression (1 variant)
    cases.append(("R010-V1", "R010", "time_boot_ms regression (-4000ms)", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT", event_type="GPS_POSITION",
                 position={"lat": BASE_LAT + 0.00009, "lon": BASE_LON, "alt": 150.0}, velocity={"vx": 4.0, "vy": 0.0, "vz": 0.0},
                 raw_payload={"time_boot_ms": b - 4000, "relative_alt": 13.0, "baro_alt": 150.0}, source="eval")
    ])))

    # R011 — GPS quality / alt range (2 variants)
    cases.append(("R011-V1", "R011", "GNSS jamming (fix=1, sats=2)", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="GPS_RAW_INT", event_type="GPS_QUALITY",
                 gps_quality={"fix_type": 1, "satellites": 2, "hdop": 9.9}, raw_payload={"fix_type": 1, "satellites": 2}, source="eval")
    ])))
    cases.append(("R011-V2", "R011", "Impossible altitude 15,000m", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT", event_type="GPS_POSITION",
                 position={"lat": BASE_LAT + 0.00009, "lon": BASE_LON, "alt": 15000.0}, velocity={"vx": 4.0, "vy": 0.0, "vz": 0.0},
                 raw_payload={"time_boot_ms": b + 250, "relative_alt": 15000.0, "baro_alt": 15000.0}, source="eval")
    ])))

    # R012 — Telemetry gap (1 variant)
    cases.append(("R012-V1", "R012", "2.5s silent link dropout", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts + 2.5, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT", event_type="GPS_POSITION",
                 position={"lat": BASE_LAT + 0.00009, "lon": BASE_LON, "alt": 150.0}, velocity={"vx": 4.0, "vy": 0.0, "vz": 0.0},
                 raw_payload={"time_boot_ms": b + 2500, "relative_alt": 13.0, "baro_alt": 150.0}, source="eval")
    ])))

    # R013 — Mission deviation (1 variant)
    def _r013_stream():
        w, ts, b = _make_base_cruise()
        plan = [
            UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="MISSION_ITEM_INT", event_type="MISSION_ITEM",
                     position={"lat": BASE_LAT, "lon": BASE_LON, "alt": 13.0}, command={"waypoint_seq": 0, "command": 16},
                     raw_payload={"waypoint_seq": 0, "seq": 0, "lat": BASE_LAT, "lon": BASE_LON, "alt": 13.0}, source="eval"),
            UAVEvent(timestamp=ts + 0.05, system_id=1, component_id=1, message_type="MISSION_ITEM_INT", event_type="MISSION_ITEM",
                     position={"lat": BASE_LAT + 0.001, "lon": BASE_LON, "alt": 13.0}, command={"waypoint_seq": 1, "command": 16},
                     raw_payload={"waypoint_seq": 1, "seq": 1, "lat": BASE_LAT + 0.001, "lon": BASE_LON, "alt": 13.0}, source="eval"),
        ]
        # Gradual eastward drift (~80 m off route) staying under R001 25 m/s limit
        drifts = [
            UAVEvent(timestamp=ts + 0.5 + k * 0.5, system_id=1, component_id=1, message_type="GLOBAL_POSITION_INT", event_type="GPS_POSITION",
                     position={"lat": BASE_LAT + 0.0001, "lon": BASE_LON + k * 0.00009, "alt": 150.0}, velocity={"vx": 0.0, "vy": 8.0, "vz": 0.0},
                     raw_payload={"time_boot_ms": b + 500 + k * 500, "relative_alt": 13.0, "baro_alt": 150.0}, source="eval")
            for k in range(1, 16)
        ]
        return w + plan + drifts

    cases.append(("R013-V1", "R013", "Lateral mission drift >50m off plan", _r013_stream))

    # R014 — Critical parameter tampering (2 variants)
    cases.append(("R014-V1", "R014", "FENCE_ENABLE flipped 0 -> 1", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="PARAM_VALUE", event_type="PARAM_VALUE",
                 raw_payload={"param_name": "FENCE_ENABLE", "param_value": 0.0}, source="eval"),
        UAVEvent(timestamp=ts + 0.5, system_id=1, component_id=1, message_type="PARAM_VALUE", event_type="PARAM_VALUE",
                 raw_payload={"param_name": "FENCE_ENABLE", "param_value": 1.0}, source="eval"),
    ])))
    cases.append(("R014-V2", "R014", "RTL_ALT modified 1500 -> 5000", _wrap(lambda ts, b: [
        UAVEvent(timestamp=ts, system_id=1, component_id=1, message_type="PARAM_VALUE", event_type="PARAM_VALUE",
                 raw_payload={"param_name": "RTL_ALT", "param_value": 1500.0}, source="eval"),
        UAVEvent(timestamp=ts + 0.5, system_id=1, component_id=1, message_type="PARAM_VALUE", event_type="PARAM_VALUE",
                 raw_payload={"param_name": "RTL_ALT", "param_value": 5000.0}, source="eval"),
    ])))

    return cases


def _percentile(values: List[float], pct: float) -> Optional[float]:
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil((pct / 100.0) * len(s)) - 1)))
    return round(float(s[idx]), 3)


def _safe_div(a: float, b: float) -> float:
    return round(a / b, 4) if b > 0 else 0.0


def run_controlled_evaluation(live_benign_stats: Optional[dict] = None) -> Dict[str, Any]:
    """Run controlled multi-variant evaluation and return full honest metrics + markdown."""
    cases = _build_attack_cases()
    per_rule: Dict[str, Dict[str, Any]] = {}
    all_rules = [f"R{i:03d}" for i in range(1, 15)]
    for rid in all_rules:
        per_rule[rid] = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "variants": 0, "latencies_ms": []}

    # 1. Benign multi-phase flight (3 independent runs = 60s simulated)
    benign_events_total = 0
    benign_fp_by_rule: Counter[str] = Counter()
    for run_idx in range(3):
        eng = IDSEngine()
        eng.throttle_disabled = True
        stream = _benign_phase_stream(duration_s=20.0, start_ts=1000.0 + run_idx * 100.0)
        benign_events_total += len(stream)
        fired_in_run: set[str] = set()
        for ev in stream:
            alerts = eng.process_event(ev)
            for a in alerts:
                fired_in_run.add(a.rule_id)
                benign_fp_by_rule[a.rule_id] += 1
        for rid in all_rules:
            if rid in fired_in_run:
                per_rule[rid]["fp"] += 1
            else:
                per_rule[rid]["tn"] += 1

    # 2. Attack variants
    case_results: List[dict] = []
    for cid, expected_rule, desc, factory in cases:
        eng = IDSEngine()
        eng.throttle_disabled = True
        stream = factory()
        t0 = time.perf_counter()
        fired: set[str] = set()
        first_hit_ms: Optional[float] = None
        for ev in stream:
            alerts = eng.process_event(ev)
            for a in alerts:
                fired.add(a.rule_id)
                if a.rule_id == expected_rule and first_hit_ms is None:
                    first_hit_ms = (time.perf_counter() - t0) * 1000.0
        per_rule[expected_rule]["variants"] += 1
        detected = expected_rule in fired
        if detected:
            per_rule[expected_rule]["tp"] += 1
            if first_hit_ms is not None:
                per_rule[expected_rule]["latencies_ms"].append(round(first_hit_ms, 3))
        else:
            per_rule[expected_rule]["fn"] += 1
        # Track unintended cross-rule hits honestly without masking them
        cross_rules = sorted(fired - {expected_rule})
        case_results.append({
            "case_id": cid,
            "expected_rule": expected_rule,
            "variant": desc,
            "detected": detected,
            "fired_rules": sorted(fired),
            "cross_fired_rules": cross_rules,
            "processing_ms": round(first_hit_ms, 3) if first_hit_ms is not None else None,
            "mitre_ics": get_mitre_for_rule(expected_rule),
        })

    # Aggregate overall & per-rule metrics
    tp_tot = sum(v["tp"] for v in per_rule.values())
    fp_tot = sum(v["fp"] for v in per_rule.values())
    fn_tot = sum(v["fn"] for v in per_rule.values())
    tn_tot = sum(v["tn"] for v in per_rule.values())
    prec = _safe_div(tp_tot, tp_tot + fp_tot)
    rec = _safe_div(tp_tot, tp_tot + fn_tot)
    f1 = _safe_div(2 * prec * rec, prec + rec)
    fpr = _safe_div(fp_tot, fp_tot + tn_tot)

    rule_rows = []
    for rid in all_rules:
        m = per_rule[rid]
        p = _safe_div(m["tp"], m["tp"] + m["fp"])
        r = _safe_div(m["tp"], m["tp"] + m["fn"])
        rf1 = _safe_div(2 * p * r, p + r)
        rfpr = _safe_div(m["fp"], m["fp"] + m["tn"])
        lats = m["latencies_ms"]
        rule_rows.append({
            "rule_id": rid,
            "variants": m["variants"],
            "tp": m["tp"],
            "fp": m["fp"],
            "fn": m["fn"],
            "tn": m["tn"],
            "precision": p,
            "recall": r,
            "f1_score": rf1,
            "fpr": rfpr,
            "avg_processing_ms": round(sum(lats) / len(lats), 3) if lats else None,
            "p50_processing_ms": _percentile(lats, 50),
            "p95_processing_ms": _percentile(lats, 95),
            "p99_processing_ms": _percentile(lats, 99),
            "mitre_ics": get_mitre_for_rule(rid),
        })

    all_lats = [float(x["processing_ms"]) for x in case_results if x.get("processing_ms") is not None]
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "methodology_note": (
            "Dataset A (synthetic multi-variant corpus) and Dataset B (live DVD benign wire baseline) "
            "are reported separately. Results represent controlled lab evaluation, NOT physical UAV field accuracy."
        ),
        "controlled_synthetic": {
            "benign_runs": 3,
            "benign_simulated_seconds": 60.0,
            "benign_events_total": benign_events_total,
            "benign_raw_fp_events": dict(benign_fp_by_rule),
            "attack_cases_total": len(cases),
            "tp": tp_tot,
            "fp": fp_tot,
            "fn": fn_tot,
            "tn": tn_tot,
            "precision": prec,
            "recall": rec,
            "f1_score": f1,
            "fpr": fpr,
            "latency_p50_ms": _percentile(all_lats, 50),
            "latency_p95_ms": _percentile(all_lats, 95),
            "latency_p99_ms": _percentile(all_lats, 99),
            "per_rule": rule_rows,
            "cases": case_results,
        },
        "live_dvd_benign_baseline": live_benign_stats or {"measured": False, "note": "No live benign capture attached."},
    }
    return report


def save_evaluation_report(report: Dict[str, Any], json_path: Path = REPORT_JSON_PATH, md_path: Path = REPORT_MD_PATH) -> None:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    cs = report["controlled_synthetic"]
    live = report["live_dvd_benign_baseline"]
    lines = [
        "# AeroShield Detection Accuracy Evaluation Report",
        "",
        f"Generated: `{report['generated_at']}`",
        "",
        f"> {report['methodology_note']}",
        "",
        "## 1. Controlled Multi-Variant Synthetic Corpus (Dataset A)",
        "",
        f"- Benign multi-phase runs: **{cs['benign_runs']}** ({cs['benign_simulated_seconds']} s, {cs['benign_events_total']} events)",
        f"- Attack variants tested: **{cs['attack_cases_total']}** across R001–R014",
        f"- **TP:** {cs['tp']} | **FP:** {cs['fp']} | **FN:** {cs['fn']} | **TN:** {cs['tn']}",
        f"- **Precision:** {cs['precision']:.4f} | **Recall:** {cs['recall']:.4f} | **F1-score:** {cs['f1_score']:.4f} | **FPR:** {cs['fpr']:.4f}",
        f"- **Processing Latency (Dataset A):** p50 `{cs.get('latency_p50_ms')} ms` | p95 `{cs.get('latency_p95_ms')} ms` | p99 `{cs.get('latency_p99_ms')} ms`",
        "",
        "| Rule | Variants | TP | FP | FN | TN | Precision | Recall | F1 | FPR | p50/p95 ms | MITRE ATT&CK (ICS) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for r in cs["per_rule"]:
        mi = r["mitre_ics"]
        mt = f"{mi['technique_id']} ({mi['technique_name']})" if mi.get("mapped") else "Unmapped"
        lat_cell = f"{r.get('p50_processing_ms')}/{r.get('p95_processing_ms')}" if r.get("p50_processing_ms") is not None else "—"
        lines.append(
            f"| {r['rule_id']} | {r['variants']} | {r['tp']} | {r['fp']} | {r['fn']} | {r['tn']} "
            f"| {r['precision']:.2f} | {r['recall']:.2f} | {r['f1_score']:.2f} | {r['fpr']:.2f} | {lat_cell} | {mt} |"
        )
    lines.extend([
        "",
        "## 2. Live DVD Benign Wire Baseline (Dataset B)",
        "",
    ])
    if live.get("measured"):
        lines.extend([
            f"- Window: **{live.get('duration_s')} s** ({live.get('events_observed')} events, {live.get('capture_mode')})",
            f"- Total alerts observed during benign window: **{live.get('total_alerts')}**",
            f"- False-positive alerts / min: **{live.get('fp_per_min')}**",
            f"- False-positive alerts / 1,000 events: **{live.get('fp_per_1000_events')}**",
            f"- Alerts by rule: `{live.get('alerts_by_rule')}`",
            f"- Notes: {live.get('note', '')}",
        ])
    else:
        lines.append("- Not measured in this run.")

    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_latest_evaluation(json_path: Path = REPORT_JSON_PATH) -> Optional[Dict[str, Any]]:
    if not json_path.exists():
        return None
    try:
        return json.loads(json_path.read_text(encoding="utf-8"))
    except Exception:
        return None
