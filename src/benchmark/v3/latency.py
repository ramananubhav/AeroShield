"""
AERO-SHIELD Benchmark v3 — official detection-latency methodology

Official competition-facing definition (see also §8 of the Step 9 protocol):

    detection_latency_ms  =  (T_alert - T_attack) * 1000         (official)
    = injection_to_alert_ms

Explicit timestamps captured for every attack scenario:

    T_attack  — ground-truth attack injection time (wall), gt.injection_wall
    T_receive — wall time the FIRST attack-window event was received by
                AERO-SHIELD (first receive_ts at/after attack_start_index)
    T_detect  — wall time the first canonical detector triggered the EXPECTED
                rule (min over expected rules of first_detection_by_rule)
    T_alert   — wall time the first canonical alert for an expected rule was
                generated (min over first_alert_ts_by_rule)

Reported separately (never substituted for one another):

    injection_to_receive_ms    = T_receive - T_attack
    receive_to_detection_ms    = T_detect  - T_receive
    receive_to_alert_ms        = T_alert   - T_receive
    injection_to_alert_ms      = T_alert   - T_attack   (== official)

For R013-style ACCUMULATION attacks the period (T_detect - T_attack) is the
time to cross the deviation threshold (attack-to-threshold), NOT engine
computation time. Engine compute is reported independently as
``engine_processing_latency_ms`` (per-event detector+fusion+alert from the
engine's EventTiming side-map). ``processing_*`` statistics measure engine
computation per event and are never presented as detection latency.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from src.benchmark.v3.association import AssociationSummary


@dataclass
class LatencyReport:
    t_attack: Optional[float] = None
    t_receive: Optional[float] = None
    t_detect: Optional[float] = None
    t_alert: Optional[float] = None

    injection_to_receive_ms: Optional[float] = None
    receive_to_detection_ms: Optional[float] = None
    receive_to_alert_ms: Optional[float] = None
    official_detection_latency_ms: Optional[float] = None  # injection_to_alert
    attack_to_threshold_ms: Optional[float] = None         # accumulation walks
    engine_processing_latency_ms: Optional[float] = None

    per_rule: Dict[str, dict] = field(default_factory=dict)

    @property
    def injection_to_alert_ms(self) -> Optional[float]:
        return self.official_detection_latency_ms

    def to_dict(self) -> dict:
        return {
            "t_attack": self.t_attack,
            "t_receive": self.t_receive,
            "t_detect": self.t_detect,
            "t_alert": self.t_alert,
            "injection_to_receive_ms": self.injection_to_receive_ms,
            "receive_to_detection_ms": self.receive_to_detection_ms,
            "receive_to_alert_ms": self.receive_to_alert_ms,
            "injection_to_alert_ms": self.injection_to_alert_ms,
            "official_detection_latency_ms": self.official_detection_latency_ms,
            "attack_to_threshold_ms": self.attack_to_threshold_ms,
            "engine_processing_latency_ms": self.engine_processing_latency_ms,
            "per_rule": self.per_rule,
        }


def _ms(a: Optional[float], b: Optional[float]) -> Optional[float]:
    if a is None or b is None:
        return None
    return float(a - b) * 1000.0


def _first_receive(gt, result) -> Optional[float]:
    """Wall time the first attack-window event was received."""
    if not result.receive_ts_by_index:
        return None
    for idx in sorted(result.receive_ts_by_index):
        if idx >= gt.attack_start_index:
            return result.receive_ts_by_index[idx]
    return None


def _engine_processing_latency(associated_rows) -> Optional[float]:
    """Per-event end-to-end engine time of the alert-QUALIFYING event(s)."""
    totals = [r.total_processing_ms for r in associated_rows
              if r.total_processing_ms is not None]
    return min(totals) if totals else None


def compute_latency(gt, result, association: AssociationSummary) -> LatencyReport:
    report = LatencyReport()
    t_attack = gt.injection_wall
    t_receive = _first_receive(gt, result) if t_attack > 0 else None
    report.t_attack = t_attack or None
    report.t_receive = t_receive

    per_rule: Dict[str, dict] = {}
    for rule in gt.expected_rule_ids:
        t_detect_r = result.first_detection_by_rule.get(rule)
        t_alert_r = association.first_alert_ts_by_rule.get(rule)
        per_rule[rule] = {
            "expected": True,
            "t_detect": t_detect_r,
            "t_alert": t_alert_r,
            "injection_to_receive_ms": _ms(t_receive, t_attack),
            "receive_to_detection_ms": _ms(t_detect_r, t_receive),
            "receive_to_alert_ms": _ms(t_alert_r, t_receive),
            "injection_to_alert_ms": _ms(t_alert_r, t_attack),
        }

    detects = [v["t_detect"] for v in per_rule.values() if v["t_detect"]]
    alerts = [v["t_alert"] for v in per_rule.values() if v["t_alert"]]
    t_detect = min(detects) if detects else None
    t_alert = min(alerts) if alerts else None
    report.t_detect = t_detect
    report.t_alert = t_alert

    report.injection_to_receive_ms = _ms(t_receive, t_attack)
    report.receive_to_detection_ms = _ms(t_detect, t_receive)
    report.receive_to_alert_ms = _ms(t_alert, t_receive)
    report.official_detection_latency_ms = _ms(t_alert, t_attack)
    report.attack_to_threshold_ms = _ms(t_detect, t_attack)
    report.engine_processing_latency_ms = _engine_processing_latency(
        association.associated)
    report.per_rule = per_rule
    return report


def assert_ordering(report: LatencyReport, tolerance_ms: float = 250.0) -> bool:
    """Ordering invariant: T_attack <= T_receive <= T_detect <= T_alert.

    Tolerance absorbs scheduler jitter between the wall markers (all markers
    share a single clock; each marker may be off by up to ~a spin-wait period).
    """
    seq = [report.t_attack, report.t_receive, report.t_detect, report.t_alert]
    if report.t_attack is None:
        return True
    prev = seq[0]
    for cur in seq[1:]:
        if cur is None:
            continue
        if cur + tolerance_ms / 1000.0 < prev - tolerance_ms / 1000.0:
            return False
        prev = cur
    return True